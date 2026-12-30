//! Which way ROS messages may take, and which one they take.
//!
//! The user asks for a [`Mode`]; it is stored for one connection, for a
//! device or for all of them ([`Settings`]), and the nearest one counts. A
//! mode is a promise: [`Profile::relay`] and [`permits`] are the only two
//! places that decide whether something stored may still be used, so a
//! relay cannot run for a connection that asked for DDS, whatever else is
//! on disk. Without any setting a connection behaves as it did before modes
//! existed.
//!
//! `dds` and `direct` use the same path, DDS from node to node; LabLink
//! forwards nothing in either. They differ in who configures it: `dds`
//! leaves an environment alone that works, `direct` always builds one.

use crate::plan::Permission;
use crate::store::{Profile, Store};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    Dds,
    Direct,
    Relay,
    Auto,
}

impl Mode {
    pub const ALL: [Mode; 4] = [Mode::Dds, Mode::Direct, Mode::Relay, Mode::Auto];

    pub fn name(self) -> &'static str {
        match self {
            Mode::Dds => "dds",
            Mode::Direct => "direct",
            Mode::Relay => "relay",
            Mode::Auto => "auto",
        }
    }

    pub fn parse(s: &str) -> Option<Mode> {
        Mode::ALL.into_iter().find(|m| m.name() == s)
    }

    pub fn explain(self) -> &'static str {
        match self {
            Mode::Dds => "native DDS only: your own ROS environment if it works, else one LabLink configures; never a relay",
            Mode::Direct => "DDS in an environment LabLink configures; never a relay",
            Mode::Relay => "LabLink's relay through SSH only (needs the relay permission); never DDS between the machines",
            Mode::Auto => "native DDS if it is healthy, else DDS configured by LabLink, else the relay if you permitted it",
        }
    }

    pub fn allows_dds(self) -> bool {
        self != Mode::Relay
    }
    pub fn allows_relay(self) -> bool {
        matches!(self, Mode::Relay | Mode::Auto)
    }
    /// The user's own environment is tested first, and kept if it works.
    pub fn tries_own(self) -> bool {
        matches!(self, Mode::Dds | Mode::Auto)
    }
}

/// Where a request comes from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Source {
    Connection,
    Device,
    Global,
    /// Nobody asked for anything.
    #[default]
    BuiltIn,
}

/// `mode: None`: as before modes existed, an environment LabLink configures
/// and then a permitted relay, or the other way round after `--via relay`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Requested {
    pub mode: Option<Mode>,
    pub source: Source,
    /// What programs here may send to the robot is limited to named topics
    /// ([`Profile::send`]). Only a relay can keep that: DDS has no gate, so
    /// it is no way for this connection, whatever the mode.
    pub limited: bool,
}

/// Whether anything holds back what programs here send to the robot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Commands {
    /// A relay: nothing, or the named topics only.
    NamedTopics,
    /// DDS: every ROS program here can publish, call and command.
    NotLimited,
}

impl Commands {
    pub fn label(self) -> &'static str {
        match self {
            Commands::NamedTopics => "only what is named with --send and --call",
            Commands::NotLimited => "NOT limited: every ROS program here can send to the robot",
        }
    }
}

impl Requested {
    /// The mode excludes the only way that keeps the limit.
    pub fn impossible(&self) -> bool {
        self.limited && self.mode.is_some_and(|m| !m.allows_relay())
    }

    pub fn name(&self) -> &'static str {
        self.mode.map_or("default", Mode::name)
    }
}

/// What applies to connections that do not say it themselves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    pub schema_version: u32,
    #[serde(default)]
    pub global: Option<Mode>,
    #[serde(default)]
    pub devices: BTreeMap<String, Mode>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            schema_version: 1,
            global: None,
            devices: BTreeMap::new(),
        }
    }
}

impl Settings {
    pub fn requested(&self, p: &Profile) -> Requested {
        let limited = !p.send.is_empty() || !p.call.is_empty();
        let r = |mode, source| Requested {
            mode,
            source,
            limited,
        };
        if p.mode.is_some() || p.prefer_relay {
            // `--via relay` is a wish of this connection, too.
            return r(p.mode, Source::Connection);
        }
        if let Some(m) = self.devices.get(&p.device) {
            return r(Some(*m), Source::Device);
        }
        match self.global {
            Some(m) => r(Some(m), Source::Global),
            None => r(None, Source::BuiltIn),
        }
    }
}

/// What carries the messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Effective {
    /// DDS in the user's own environment, which LabLink did not change.
    NativeDds,
    /// DDS in an environment LabLink configured.
    ManagedDds,
    /// The same, asked for as `direct` or by a connection without a mode.
    Direct,
    Relay,
}

impl Effective {
    pub fn label(self) -> &'static str {
        match self {
            Effective::NativeDds => "native DDS, your own configuration",
            Effective::ManagedDds => "native DDS, configured by LabLink",
            Effective::Direct => "direct (DDS configured by LabLink)",
            Effective::Relay => "relay through SSH",
        }
    }
}

/// How far a configuration has come. Only messages make it `Verified`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Configuration {
    /// Nothing is configured and nothing is waiting.
    None,
    /// LabLink knows what to do and waits for a permission or a person.
    Proposed,
    /// In place, but not proven to work now.
    Applied,
    /// Messages went both ways through it recently.
    Verified,
}

/// What a message test last found, kept for display.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Flow {
    pub at_ms: u64,
    /// This computer found the robot's test node, and the other way round.
    pub found_robot: bool,
    pub found_here: bool,
    pub to_here: bool,
    pub to_robot: bool,
    pub large: bool,
    /// Median round trip of small test messages, both programs included.
    pub rtt_us: Option<u64>,
    /// A message of the robot's own topics arrived too.
    #[serde(default)]
    pub live: bool,
    /// Messages of its topics arrived, and not proven from whom.
    #[serde(default)]
    pub unproven: bool,
}

/// One connection as every client shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub requested: String,
    pub source: Source,
    /// Commands were limited to named topics, so only a relay is used.
    pub limited: bool,
    /// What holds for the transport in use; `None` when nothing is.
    pub commands: Option<Commands>,
    /// `None`: nothing carries messages now.
    pub effective: Option<Effective>,
    pub bridge_active: bool,
    pub configuration: Configuration,
    pub middleware_here: Option<String>,
    pub middleware_robot: Option<String>,
    pub interface: Option<String>,
    pub flow: Option<Flow>,
}

/// Something stored may be used under this request.
pub fn permits(r: &Requested, relay: bool) -> bool {
    if !relay && r.limited {
        return false;
    }
    r.mode.is_none_or(|m| {
        if relay {
            m.allows_relay()
        } else {
            m.allows_dds()
        }
    })
}

impl Profile {
    /// The stored connection contradicts the requested transport.
    pub fn contradicts(&self) -> bool {
        match (&self.verified, &self.native) {
            (Some(v), _) => !permits(&self.requested, v.spec.relay),
            // An untouched environment is not what `direct` means.
            (None, Some(_)) => {
                self.requested.limited || self.requested.mode.is_some_and(|m| !m.tries_own())
            }
            (None, None) => false,
        }
    }

    /// Why DDS is no way for this connection, and what the choice is.
    pub fn limit_text(&self) -> String {
        format!(
            "commands to the robot are limited to {}, and only the relay can keep that limit: with native DDS every ROS program here can send anything. Keep the limit with `lablink ros connect {d} --mode relay --allow relay`, or give it up with `lablink ros connect {d} --send none --call none`",
            self.send.iter().chain(&self.call).cloned().collect::<Vec<_>>().join(", "),
            d = self.device
        )
    }

    /// Why a connection that [`Profile::contradicts`] is not used.
    pub fn contradiction(&self) -> String {
        if self.requested.limited && !self.verified.as_ref().is_some_and(|v| v.spec.relay) {
            return format!("the direct connection is not used: {}", self.limit_text());
        }
        if self.requested.impossible() {
            return format!(
                "the relay is not used: the transport is set to `{}`, but {}",
                self.requested.name(),
                self.limit_text()
            );
        }
        format!(
            "the transport is set to `{}`, and this connection was made another way, so it is not used; connect again",
            self.requested.name()
        )
    }

    /// What carries messages, for a profile that went through
    /// [`Store::shown`].
    pub fn effective(&self, now: u64) -> Option<Effective> {
        if !self.state.works() || !self.is_fresh(now) || self.contradicts() {
            return None;
        }
        match (&self.verified, &self.native) {
            (Some(v), _) if v.spec.relay => Some(Effective::Relay),
            (Some(_), _) => Some(match self.requested.mode {
                Some(Mode::Dds | Mode::Auto) => Effective::ManagedDds,
                _ => Effective::Direct,
            }),
            (None, Some(_)) => Some(Effective::NativeDds),
            // A check found that the user's own environment works.
            (None, None) => (!self.requested.limited
                && self.requested.mode.is_none_or(Mode::tries_own))
            .then_some(Effective::NativeDds),
        }
    }
}

/// The one description of a connection's transport. `p`: from
/// [`Store::shown`].
pub fn report(store: &Store, p: &Profile, now: u64) -> Report {
    let ends = p.ends.as_ref();
    let effective = p.effective(now);
    Report {
        requested: p.requested.name().into(),
        source: p.requested.source,
        limited: p.requested.limited,
        commands: effective.map(|e| match e {
            Effective::Relay => Commands::NamedTopics,
            _ => Commands::NotLimited,
        }),
        effective,
        // From the relay's own reports, whether or not it should run.
        bridge_active: store
            .relay_status(&p.device)
            .is_some_and(|s| s.is_up(&s.key, now)),
        configuration: if effective.is_some() {
            Configuration::Verified
        } else if p.verified.is_some() && !p.contradicts() {
            Configuration::Applied
        } else if p
            .needs
            .iter()
            .any(|n| n.permission.is_some_and(|x| x != Permission::CrossDistro))
        {
            Configuration::Proposed
        } else {
            Configuration::None
        },
        middleware_here: ends.map(|e| e.here.rmw.clone()),
        middleware_robot: ends.map(|e| e.robot.rmw.clone()),
        interface: match (&p.verified, &p.native) {
            (Some(v), _) => Some(v.spec.interface.clone()),
            (None, Some(n)) => Some(n.interface.clone()),
            _ => ends
                .and_then(|e| e.path.as_ref())
                .map(|x| x.here_interface.clone()),
        },
        flow: p.flow,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_nearest_setting_counts() {
        let mut s = Settings::default();
        let mut p = Profile::new("lab/orin");
        assert_eq!(s.requested(&p), Requested::default());
        s.global = Some(Mode::Relay);
        assert_eq!(s.requested(&p).source, Source::Global);
        s.devices.insert("lab/orin".into(), Mode::Direct);
        assert_eq!(s.requested(&p).mode, Some(Mode::Direct));
        // What this connection was told before modes existed still holds.
        p.prefer_relay = true;
        assert_eq!(
            s.requested(&p),
            Requested {
                mode: None,
                source: Source::Connection,
                limited: false,
            }
        );
        p.mode = Some(Mode::Dds);
        assert_eq!(s.requested(&p).mode, Some(Mode::Dds));
    }

    /// DDS cannot hold anything back, so naming topics rules it out in every
    /// mode, and with a mode that has no relay nothing is left.
    #[test]
    fn a_limit_on_commands_rules_dds_out() {
        let mut p = Profile::new("lab/orin");
        for m in Mode::ALL.map(Some).into_iter().chain([None]) {
            p.mode = m;
            p.send = vec![];
            let free = Settings::default().requested(&p);
            assert_eq!(permits(&free, false), m != Some(Mode::Relay));
            p.send = vec!["/goal".into()];
            let r = Settings::default().requested(&p);
            assert!(!permits(&r, false), "{m:?}");
            assert_eq!(permits(&r, true), !r.impossible(), "{m:?}");
            // A service or an action is a command like any other.
            (p.send, p.call) = (vec![], vec!["/navigate_to_pose".into()]);
            assert!(!permits(&Settings::default().requested(&p), false));
            (p.send, p.call) = (vec!["/goal".into()], vec![]);
        }
        assert!(p.limit_text().contains("/goal") && p.limit_text().contains("--send none"));
    }

    #[test]
    fn names_round_trip_and_modes_are_strict() {
        for m in Mode::ALL {
            assert_eq!(Mode::parse(m.name()), Some(m));
            assert!(m.allows_dds() || m.allows_relay());
        }
        assert!(!Mode::Dds.allows_relay() && !Mode::Direct.allows_relay());
        assert!(!Mode::Relay.allows_dds());
        assert_eq!(Mode::parse("bridge"), None);
    }
}
