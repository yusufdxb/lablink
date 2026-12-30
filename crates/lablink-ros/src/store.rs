//! Connection profiles: `<state dir>/ros/<id>/`, private to the user.
//!
//! `profile.json` holds the last verified configuration, what the user
//! allowed, changes made outside LabLink's files (written before they are
//! applied, so an interrupted repair can always be undone) and a bounded
//! history. `env.sh` and its companions are the verified environment. A
//! connection without a profile costs nothing.

use crate::diagnose::{Cause, Check, NetPath};
use crate::plan::{Action, Permission};
use crate::relay::{Plan, Shape, Status};
use crate::script::QueryEnv;
use crate::spec::{EnvSpec, KEYS, RELAY_PROFILE};
use crate::transport::{Flow, Mode, Requested, Settings};
use lablink_core::time::now_ms;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Write;
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const HISTORY: usize = 100;
/// A verified result older than this is reported as such, not as current.
pub const FRESH_MS: u64 = 15 * 60 * 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum State {
    /// Messages went both ways, the robot's nodes are visible, nothing is
    /// known to be missing.
    Connected,
    /// Messages went both ways, with the limits listed.
    Limited,
    /// LabLink knows what to do and is not allowed to, or only the user can.
    ActionRequired,
    /// Every environment LabLink could try failed.
    Failed,
    /// The robot could not be reached over SSH; ROS was not evaluated.
    Unreachable,
    /// The robot's host key does not match its pin: nothing was run.
    IdentityMismatch,
    /// Never verified.
    Unverified,
}

impl State {
    pub fn label(self) -> &'static str {
        match self {
            State::Connected => "CONNECTED",
            State::Limited => "LIMITED",
            State::ActionRequired => "ACTION REQUIRED",
            State::Failed => "FAILED",
            State::Unreachable => "UNREACHABLE",
            State::IdentityMismatch => "IDENTITY MISMATCH",
            State::Unverified => "NOT VERIFIED",
        }
    }
    pub fn works(self) -> bool {
        matches!(self, State::Connected | State::Limited)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Policy {
    /// Allowed for this connection without asking again.
    pub allow: Vec<Permission>,
    /// When a permission ends (ms since the epoch), by name. One without an
    /// entry does not end.
    pub until: BTreeMap<String, u64>,
    /// The daemon re-verifies this connection.
    pub monitor: bool,
    /// The daemon may repair it, within LabLink's own files and `allow`.
    pub auto_repair: bool,
    pub verify_interval_s: u64,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            allow: vec![],
            until: BTreeMap::new(),
            monitor: true,
            auto_repair: true,
            verify_interval_s: 600,
        }
    }
}

impl Policy {
    pub fn expired(&self, p: Permission, now: u64) -> bool {
        self.until.get(p.name()).is_some_and(|t| now >= *t)
    }

    /// Stored permissions that are still valid.
    pub fn granted(&self, now: u64) -> Vec<Permission> {
        self.allow
            .iter()
            .filter(|p| !self.expired(**p, now))
            .copied()
            .collect()
    }
}

/// Something only the user can allow or do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Need {
    /// Set when `--allow <permission>` lets LabLink do it.
    pub permission: Option<Permission>,
    pub what: String,
}

/// The two ends as last seen, for display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ends {
    pub here: End,
    pub robot: End,
    pub path: Option<NetPath>,
    pub domain: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct End {
    pub distro: Option<String>,
    pub rmw: String,
    /// ROS nodes running there (LabLink's own excluded).
    pub nodes: u32,
    pub isolated: bool,
}

/// A change outside LabLink's own files on this computer. Only what was
/// absent before is recorded, so undoing never removes someone else's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Applied {
    pub action: Action,
    /// Written before the change; `true` once it is meant to stay.
    pub committed: bool,
    pub at_ms: u64,
    /// When the permission it rests on ends; none for one without an end.
    #[serde(default)]
    pub until: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verified {
    pub spec: EnvSpec,
    pub at_ms: u64,
    pub limits: Vec<String>,
    /// For a relay: the environment its end on the robot runs in.
    #[serde(default)]
    pub robot: Option<QueryEnv>,
    /// And the robot's processor (`uname -m`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub robot_arch: Option<String>,
}

/// The user's own ROS environment, found to reach the robot. LabLink changed
/// nothing; this is what it tested, to test the same again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Native {
    pub env: QueryEnv,
    pub at_ms: u64,
    pub interface: String,
    pub address: Ipv4Addr,
    #[serde(default)]
    pub limits: Vec<String>,
}

/// What was asked for when a connection was made.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Made {
    pub mode: Option<Mode>,
    #[serde(default)]
    pub prefer_relay: bool,
}

/// What a connection was before it changed, for `ros rollback`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Previous {
    pub mode: Option<Mode>,
    pub prefer_relay: bool,
    pub verified: Option<Verified>,
    pub native: Option<Native>,
    /// Changes outside LabLink's files that were in effect then.
    #[serde(default)]
    pub changes: Vec<Action>,
    /// The ROS system it was with.
    #[serde(default)]
    pub source: Chosen,
    #[serde(default)]
    pub made_in: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub at_ms: u64,
    /// `check`, `connect`, `recover`, `disconnect`, `rollback`.
    pub event: String,
    pub state: State,
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Retry {
    pub failures: u32,
    /// `None` after the last allowed retry: only an event or the user
    /// starts another.
    pub next_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    pub schema_version: u32,
    /// Canonical `site/name`.
    pub device: String,
    pub state: State,
    pub summary: String,
    pub checked_ms: Option<u64>,
    #[serde(default)]
    pub verified: Option<Verified>,
    #[serde(default)]
    pub policy: Policy,
    #[serde(default)]
    pub watch: Vec<String>,
    /// Topics a relay carries to the robot. Empty unless the user names some.
    #[serde(default)]
    pub send: Vec<String>,
    /// Services, actions and nodes (their parameters) a relay lets programs
    /// here call. Empty unless the user names some.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub call: Vec<String>,
    /// The ROS system `send` and `call` were named for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commands_for: Option<Chosen>,
    /// And on which computer: its pinned host keys (fingerprints) then. A name
    /// can be given to another one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub commands_host: Vec<String>,
    /// A person connected since it was named, and exactly that system on that
    /// computer was found and tested. Until then nothing may be sent.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub commands_ok: bool,
    /// The container a connection by DDS was made with ([`HOST`]: none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub made_in: Option<String>,
    /// Topics to send, and names to call, were given with this change, if only
    /// the same ones again.
    #[serde(skip)]
    pub named_send: bool,
    #[serde(skip)]
    pub named_call: bool,
    /// The domain or the container was chosen with this change.
    #[serde(skip)]
    pub named_source: bool,
    /// What a relay leaves out to save bandwidth.
    #[serde(default)]
    pub shape: Shape,
    /// Which of the ROS systems on that machine is meant, when the user said.
    #[serde(default, skip_serializing_if = "Chosen::is_empty")]
    pub source: Chosen,
    /// Use a relay although ROS could connect directly.
    #[serde(default)]
    pub prefer_relay: bool,
    // The fields from here to `requested` are newer than the first release
    // with profiles. An older LabLink ignores them, so none of them may be
    // needed to undo something, and no enum above may get a new value.
    /// The transport this connection asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<Mode>,
    /// Set instead of `verified` when nothing had to be configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native: Option<Native>,
    /// The setting the stored connection was made under. `mode` can have
    /// changed since; this has not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub made: Option<Made>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<Box<Previous>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<Flow>,
    /// What applies, from here, the device or the global setting. Filled in
    /// by [`Store::load`].
    #[serde(skip)]
    pub requested: Requested,
    #[serde(default)]
    pub overlays: Vec<String>,
    #[serde(default)]
    pub applied: Vec<Applied>,
    #[serde(default)]
    pub causes: Vec<Cause>,
    #[serde(default)]
    pub checks: Vec<Check>,
    #[serde(default)]
    pub needs: Vec<Need>,
    #[serde(default)]
    pub ends: Option<Ends>,
    #[serde(default)]
    pub retry: Retry,
    #[serde(default)]
    pub history: Vec<Entry>,
}

impl Profile {
    pub fn new(device: &str) -> Profile {
        Profile {
            schema_version: 1,
            device: device.into(),
            state: State::Unverified,
            summary: "not checked yet".into(),
            checked_ms: None,
            verified: None,
            policy: Policy::default(),
            watch: vec![],
            send: vec![],
            shape: Shape::default(),
            call: vec![],
            commands_for: None,
            commands_host: vec![],
            commands_ok: false,
            made_in: None,
            named_send: false,
            named_call: false,
            named_source: false,
            source: Chosen::default(),
            prefer_relay: false,
            mode: None,
            native: None,
            made: None,
            previous: None,
            flow: None,
            requested: Requested::default(),
            overlays: vec![],
            applied: vec![],
            causes: vec![],
            checks: vec![],
            needs: vec![],
            ends: None,
            retry: Retry::default(),
            history: vec![],
        }
    }

    /// Store a permission, until `until` or for good. Changes that rest on
    /// it follow.
    pub fn grant(&mut self, p: Permission, until: Option<u64>) {
        if !self.policy.allow.contains(&p) {
            self.policy.allow.push(p);
            self.policy.allow.sort();
        }
        match until {
            Some(t) => self.policy.until.insert(p.name().into(), t),
            None => self.policy.until.remove(p.name()),
        };
        for a in &mut self.applied {
            if a.action.permission() == p {
                a.until = until;
            }
        }
    }

    /// Take a stored permission back: what rests on it ends now.
    pub fn withdraw(&mut self, p: Permission) {
        if !self.policy.allow.contains(&p) {
            return;
        }
        self.policy.allow.retain(|x| *x != p);
        self.policy.until.remove(p.name());
        for a in &mut self.applied {
            if a.action.permission() == p {
                a.until = Some(0);
            }
        }
    }

    /// What the user asks for now.
    pub fn asked(&self) -> Made {
        Made {
            mode: self.mode,
            prefer_relay: self.prefer_relay,
        }
    }

    /// What was asked for when the stored connection was made. One without a
    /// record is older than any change of the setting.
    pub fn made(&self) -> Made {
        self.made.unwrap_or_else(|| self.asked())
    }

    /// Whether only the setting changed since the stored connection was made:
    /// what it asked for never worked, or was never tried.
    pub fn only_asked(&self) -> bool {
        (self.verified.is_some() || self.native.is_some()) && self.made() != self.asked()
    }

    /// Whether `ros rollback` would lead to a relay while the transport in
    /// force excludes one. It never does; a relay is then asked for by name.
    pub fn back_is_barred(&self) -> bool {
        let (to, _) = self.back_to();
        to.is_some_and(|v| v.spec.relay) && self.requested.mode.is_some_and(|m| !m.allows_relay())
    }

    /// Whether it would lead to DDS while commands are limited to named
    /// topics, which DDS cannot keep.
    pub fn back_is_unlimited(&self) -> bool {
        let (to, own) = self.back_to();
        self.requested.limited && (own || to.is_some_and(|v| !v.spec.relay))
    }

    /// Whether `ros rollback` takes a relay away and puts DDS in its place.
    pub fn back_opens(&self) -> bool {
        let (to, own) = self.back_to();
        self.verified.as_ref().is_some_and(|v| v.spec.relay)
            && (own || to.is_some_and(|v| !v.spec.relay))
    }

    fn back_to(&self) -> (Option<&Verified>, bool) {
        if self.only_asked() {
            (self.verified.as_ref(), self.native.is_some())
        } else {
            let o = self.previous.as_ref();
            (
                o.and_then(|o| o.verified.as_ref()),
                o.is_some_and(|o| o.native.is_some()),
            )
        }
    }

    /// Whether `ros rollback` has something to go back to.
    pub fn can_go_back(&self) -> bool {
        (self.previous.is_some() || self.only_asked())
            && !self.back_is_barred()
            && !self.back_is_unlimited()
    }

    /// Keep the connection there is now for `ros rollback`, before another
    /// takes its place.
    pub fn remember(&mut self) {
        if self.verified.is_none() && self.native.is_none() {
            return;
        }
        let made = self.made();
        let source = match self.source.is_empty() {
            true => Chosen::default(),
            false => self.made_with(),
        };
        self.previous = Some(Box::new(Previous {
            source,
            made_in: self.made_in.clone(),
            mode: made.mode,
            prefer_relay: made.prefer_relay,
            verified: self.verified.clone(),
            native: self.native.clone(),
            changes: self
                .applied
                .iter()
                .filter(|a| a.committed && !a.action.on_robot())
                .map(|a| a.action.clone())
                .collect(),
        }));
    }

    /// The relay this connection runs on, if it is one and may be one.
    /// The domain on the source this connection was made with. One machine can
    /// run several ROS systems, and which has the most nodes changes: a
    /// connection must not move to another robot because of that.
    pub fn source_domain(&self) -> Option<u32> {
        match (&self.verified, &self.native) {
            (Some(v), _) if v.spec.relay => v.robot.as_ref().map(|r| r.domain.unwrap_or(0)),
            (Some(v), _) => Some(v.spec.domain),
            (None, Some(n)) => Some(n.env.domain.unwrap_or(0)),
            _ => None,
        }
    }

    /// The container on the source it was made with; `Some(None)`: none, the
    /// computer itself. `None`: not known.
    pub fn source_container(&self) -> Option<Option<&str>> {
        match &self.verified {
            Some(v) if v.spec.relay => {
                let r = v.robot.as_ref()?;
                Some(r.container.as_ref().map(|c| c.name.as_str()))
            }
            None if self.native.is_none() => None,
            _ => {
                let c = self.made_in.as_deref()?;
                Some(Some(c).filter(|c| *c != HOST))
            }
        }
    }

    /// Something may be sent to the source or called there.
    pub fn commands(&self) -> bool {
        !self.send.is_empty() || !self.call.is_empty()
    }

    /// The ROS system this was made with, as far as it is known.
    pub fn made_with(&self) -> Chosen {
        Chosen {
            domain: self.source_domain(),
            container: self
                .source_container()
                .map(|c| c.unwrap_or(HOST).to_string()),
        }
    }

    /// The ROS system to connect to. What is left open, nobody has said. What
    /// may be sent goes to the one it was named for and to no other.
    pub fn target(&self) -> Chosen {
        match self.commands() {
            true => self.commands_for.clone().unwrap_or_default(),
            false => self.source.clone(),
        }
    }

    /// Another ROS system is chosen now than the one that what may be sent was
    /// named for: it has to be named again.
    pub fn conflict(&self) -> bool {
        let c = self.target();
        let other = |a: bool, b: bool, ne: bool| a && b && ne;
        self.commands()
            && (other(
                self.source.domain.is_some(),
                c.domain.is_some(),
                self.source.domain != c.domain,
            ) || other(
                self.source.container.is_some(),
                c.container.is_some(),
                self.source.container != c.container,
            ))
    }

    /// The destination of what may be sent is established: a relay to exactly
    /// that domain and container was verified, on a computer whose key is known.
    pub fn established(&self) -> bool {
        let t = self.target();
        self.commands()
            && self.commands_ok
            && t.domain.is_some()
            && t.container.is_some()
            && t == self.made_with()
            && !self.commands_host.is_empty()
            && self.verified.as_ref().is_some_and(|v| v.spec.relay)
    }

    /// Notes for which system the commands are. `before`: the profile as it
    /// was before the user's last change; `host`: the keys pinned for the
    /// computer now.
    ///
    /// An error: to another system or computer goes only what is named for it,
    /// and what is not named is not given up in silence, because with the last
    /// name the limit on commands would go as well.
    pub fn name_commands(&mut self, before: &Profile, host: &[String]) -> Result<(), String> {
        let send = self.named_send || self.send != before.send;
        let call = self.named_call || self.call != before.call;
        if self.commands() && !send && !call {
            // Only the choice changed. It answers what was open, and does not
            // take what was permitted for one system to another.
            if let Some(c) = &mut self.commands_for {
                c.domain = c.domain.or(self.source.domain);
                if c.container.is_none() {
                    c.container = self.source.container.clone();
                }
            }
            return Ok(());
        }
        // Nothing chosen: the one they were for until now, else the one that
        // is connected. Of another computer nothing is known.
        let same = crate::same_host(&before.commands_host, host);
        if before.commands() && !same && !self.named_source {
            self.source = Chosen::default();
        }
        let was = before.target();
        let now = match before.commands() {
            true if same => was.clone(),
            true => Chosen::default(),
            false => before.made_with(),
        };
        let other_domain = self.source.domain.is_some_and(|d| now.domain != Some(d));
        let other_container = self
            .source
            .container
            .as_ref()
            .is_some_and(|c| now.container.as_ref() != Some(c));
        // One of the two alone says nothing about the other.
        let to = Chosen {
            domain: self
                .source
                .domain
                .or(now.domain.filter(|_| !other_container)),
            container: self
                .source
                .container
                .clone()
                .or(now.container.filter(|_| !other_domain)),
        };
        let moved = !same
            || was.domain.is_some() && was.domain != to.domain
            || was.container.is_some() && was.container != to.container;
        let rest: Vec<&str> = [(send, &self.send), (call, &self.call)]
            .iter()
            .filter(|(named, _)| !named)
            .flat_map(|(_, l)| l.iter().map(String::as_str))
            .collect();
        if before.commands() && moved && !rest.is_empty() {
            return Err(format!(
                "nothing was changed: {} was permitted for {}{}. Name both `--send` and `--call` for another one, with `none` for what you give up",
                rest.join(", "),
                was.describe(),
                if same { "" } else { " on a computer with another host key" }
            ));
        }
        if !self.commands() {
            (self.commands_for, self.commands_host) = (None, vec![]);
            self.commands_ok = false;
            return Ok(());
        }
        self.commands_ok = before.commands_ok && before.commands() && same && to == was;
        self.commands_for = Some(to);
        self.commands_host = host.to_vec();
        Ok(())
    }

    /// Whoever runs a relay asks here.
    pub fn relay(&self) -> Option<Plan> {
        // Not to another system than the one they were named for, not for a
        // moment, and not while it is uncertain which one that is.
        if self.commands() && !self.established() {
            return None;
        }
        let v = self
            .verified
            .as_ref()
            .filter(|v| v.spec.relay && !self.contradicts())?;
        Some(Plan {
            spec: v.spec.clone(),
            robot: v.robot.clone()?,
            send: self.send.clone(),
            call: self.call.clone(),
            shape: self.shape.clone(),
            robot_arch: v.robot_arch.clone(),
            host: match self.commands() {
                true => self.commands_host.clone(),
                false => vec![],
            },
        })
    }

    pub fn record(&mut self, event: &str, detail: impl Into<String>) {
        let detail = detail.into();
        // Repeated identical background results only update the time.
        if let Some(l) = self.history.last_mut() {
            if l.event == event && l.state == self.state && l.detail == detail {
                l.at_ms = now_ms();
                return;
            }
        }
        self.history.push(Entry {
            at_ms: now_ms(),
            event: event.into(),
            state: self.state,
            detail,
        });
        let extra = self.history.len().saturating_sub(HISTORY);
        self.history.drain(..extra);
    }

    /// The state to show now: an old success is not a current one.
    pub fn is_fresh(&self, now: u64) -> bool {
        self.checked_ms
            .is_some_and(|t| now.saturating_sub(t) <= FRESH_MS)
    }
}

/// [`Chosen::container`]: the computer itself, not a container.
pub const HOST: &str = "none";

/// One machine can run several ROS systems: in containers, or in domains of
/// their own. Empty: LabLink takes the one that most of its nodes belong to.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Chosen {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<u32>,
}

impl Chosen {
    /// For a person.
    pub fn describe(&self) -> String {
        let d = self.domain.map(|d| format!("ROS domain {d}"));
        let c = match self.container.as_deref() {
            Some(HOST) => Some("on the computer itself".to_string()),
            c => c.map(|c| format!("in the container {c}")),
        };
        match (d, c) {
            (Some(d), Some(c)) => format!("{d} {c}"),
            (d, c) => d.or(c).unwrap_or("a ROS system that was not named".into()),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.container.is_none() && self.domain.is_none()
    }
}

/// The ROS domains one connection uses. Written before its first test
/// message, so that two commands running at once see each other.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claim {
    /// The domain of the robot's own nodes.
    pub robot: u32,
    /// Domains on this computer: the robot's own when ROS reaches it
    /// directly, one of its own for a relay.
    pub here: Vec<u32>,
}

/// By device.
pub type Claims = BTreeMap<String, Claim>;

/// Domains a relay may get: every platform keeps their ports free of
/// short-lived sockets, and 0 is where everything without a setting is.
const PRIVATE_DOMAINS: std::ops::RangeInclusive<u32> = 1..=101;

/// The directory of all connections.
#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
}

fn make_private(p: &Path) -> std::io::Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(p)
}

fn enclave(keys: &Path) -> PathBuf {
    keys.join("enclaves").join(crate::script::ENCLAVE)
}

/// As ROS looks for them in a keystore.
fn put_keys(d: &Path, keys: &[(&str, Vec<u8>)]) -> std::io::Result<()> {
    let e = enclave(d);
    make_private(&e)?;
    keys.iter()
        .try_for_each(|(n, data)| write_private(&e.join(n), data))
}

/// Replace `path` atomically with a private file.
fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension(format!("new-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let r = (|| {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

fn claim_of(p: &Profile) -> Option<Claim> {
    if let (None, Some(n)) = (&p.verified, &p.native) {
        let d = n.env.domain.unwrap_or(0);
        return Some(Claim {
            robot: d,
            here: vec![d],
        });
    }
    let v = p.verified.as_ref()?;
    Some(Claim {
        robot: v
            .robot
            .as_ref()
            .map_or(v.spec.domain, |q| q.domain.unwrap_or(0)),
        here: vec![v.spec.domain],
    })
}

/// Longer than one trial.
const HOLD_MS: u64 = 180_000;

/// See [`Store::hold_relay`].
pub struct Hold(PathBuf);

impl Drop for Hold {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Held while a connection is being checked or changed, by any process.
pub struct Lock(#[allow(dead_code)] std::fs::File);

impl Store {
    pub fn new(state_dir: &Path) -> Store {
        Store {
            root: state_dir.join("ros"),
        }
    }

    /// `site/name` is unique and its parts are plain names; the file name
    /// must be unambiguous too, so the separator is one names cannot hold.
    pub fn dir(&self, device: &str) -> Result<PathBuf, String> {
        let ok = device.split('/').count() <= 2
            && device.split('/').all(lablink_core::config::valid_name)
            && !device.split('/').any(|p| p.starts_with('.'));
        if !ok {
            return Err(format!("invalid device id '{device}'"));
        }
        Ok(self.root.join(device.replace('/', "+")))
    }

    pub fn load(&self, device: &str) -> Result<Option<Profile>, String> {
        let p = self.dir(device)?.join("profile.json");
        let text = match std::fs::read_to_string(&p) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("cannot read {}: {e}", p.display())),
        };
        let mut v: Profile = serde_json::from_str(&text)
            .map_err(|e| format!("{} is not a ROS connection profile: {e}", p.display()))?;
        if !(1..=2).contains(&v.schema_version) {
            return Err(format!(
                "{} was written by a newer LabLink (schema {})",
                p.display(),
                v.schema_version
            ));
        }
        v.requested = self.settings()?.requested(&v);
        Ok(Some(v))
    }

    /// The stored connection, or a new one.
    pub fn load_or_new(&self, device: &str) -> Result<Profile, String> {
        if let Some(p) = self.load(device)? {
            return Ok(p);
        }
        let mut p = Profile::new(device);
        p.requested = self.settings()?.requested(&p);
        Ok(p)
    }

    /// The transports asked for globally and per device. A damaged file is
    /// an error, never "nothing asked for": that could start a relay.
    pub fn settings(&self) -> Result<Settings, String> {
        let p = self.root.join("transport.json");
        let s: Settings = match std::fs::read(&p) {
            Ok(t) => serde_json::from_slice(&t)
                .map_err(|e| format!("{} is damaged: {e}", p.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Settings::default()),
            Err(e) => return Err(format!("cannot read {}: {e}", p.display())),
        };
        if s.schema_version != 1 {
            return Err(format!("{} was written by a newer LabLink", p.display()));
        }
        Ok(s)
    }

    /// Change them as the only one doing so.
    pub fn change_settings(&self, f: impl FnOnce(&mut Settings)) -> Result<Settings, String> {
        self.with_claims(|_, _| {
            let mut s = self.settings()?;
            f(&mut s);
            let p = self.root.join("transport.json");
            let text = serde_json::to_vec_pretty(&s).map_err(|e| e.to_string())?;
            write_private(&p, &text).map_err(|e| format!("cannot write {}: {e}", p.display()))?;
            Ok(s)
        })?
    }

    /// Delete the managed environment's files; the profile stays.
    pub fn clear_env(&self, device: &str) -> Result<(), String> {
        let d = self.dir(device)?;
        for f in ["env.sh", "fastdds.xml", RELAY_PROFILE] {
            match std::fs::remove_file(d.join(f)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    return Err(format!("cannot remove {}: {e}", d.join(f).display()))
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub fn save(&self, p: &Profile) -> Result<(), String> {
        let d = self.dir(&p.device)?;
        make_private(&d).map_err(|e| format!("cannot create {}: {e}", d.display()))?;
        // What an older LabLink would misread it must not read: it would run a
        // container's relay on the computer itself, or take a connection that
        // may only call one service for one without a limit.
        let mut p = p.clone();
        let inside = |v: &Option<Verified>| {
            let r = v.as_ref().and_then(|v| v.robot.as_ref());
            r.is_some_and(|r| r.container.is_some())
        };
        let inside = p.source.container.is_some()
            || inside(&p.verified)
            || p.previous.as_ref().is_some_and(|x| inside(&x.verified));
        // Nor does it know for whom commands are.
        p.schema_version = if inside || p.commands() { 2 } else { 1 };
        let text = serde_json::to_vec_pretty(&p).map_err(|e| e.to_string())?;
        write_private(&d.join("profile.json"), &text)
            .map_err(|e| format!("cannot write the profile of {}: {e}", p.device))
    }

    /// Render `spec` into `sub` of the connection's directory (`""`: the
    /// verified environment itself) and return that directory.
    pub fn private_dir(&self, device: &str) -> Result<PathBuf, String> {
        let d = self.dir(device)?;
        make_private(&d).map_err(|e| format!("cannot make {}: {e}", d.display()))?;
        Ok(d)
    }

    pub fn write_env(&self, device: &str, sub: &str, spec: &EnvSpec) -> Result<PathBuf, String> {
        let base = self.dir(device)?;
        let d = if sub.is_empty() { base } else { base.join(sub) };
        let fail = |e: std::io::Error| format!("cannot write {}: {e}", d.display());
        make_private(&d).map_err(fail)?;
        if spec.relay && !sub.is_empty() {
            let from = self.dir(device)?.join(KEYS);
            let mut keys = Vec::new();
            for n in crate::keys::FILES {
                keys.push((n, std::fs::read(enclave(&from).join(n)).map_err(fail)?));
            }
            put_keys(&d.join(KEYS), &keys).map_err(fail)?;
        }
        let files = spec.files(&d);
        // env.sh refers to its companions, so it goes last.
        for (name, text) in files.iter().rev() {
            write_private(&d.join(name), text.as_bytes()).map_err(fail)?;
        }
        for n in ["fastdds.xml", RELAY_PROFILE] {
            if !files.iter().any(|(f, _)| *f == n) {
                let _ = std::fs::remove_file(d.join(n));
            }
        }
        Ok(d)
    }

    /// The keys of `device`'s local ROS domain exist and are for `domain`.
    pub fn has_keys(&self, device: &str, domain: u32) -> bool {
        let Ok(d) = self.dir(device).map(|d| d.join(KEYS)) else {
            return false;
        };
        crate::keys::complete(&d)
            && std::fs::read_to_string(d.join("domain")).is_ok_and(|t| t == domain.to_string())
    }

    pub fn write_keys(
        &self,
        device: &str,
        domain: u32,
        keys: &[(&str, Vec<u8>)],
    ) -> Result<(), String> {
        let d = self.dir(device)?.join(KEYS);
        let fail = |e: std::io::Error| format!("cannot write {}: {e}", d.display());
        match std::fs::remove_dir_all(&d) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(fail(e)),
            _ => {}
        }
        put_keys(&d, keys)
            .and_then(|_| write_private(&d.join("domain"), domain.to_string().as_bytes()))
            .map_err(fail)
    }

    pub fn relay_status(&self, device: &str) -> Option<Status> {
        let t = std::fs::read(self.dir(device).ok()?.join("relay.json")).ok()?;
        serde_json::from_slice(&t).ok()
    }

    /// Written every few seconds: atomic, but not synced to disk.
    pub fn write_relay_status(&self, device: &str, s: &Status) {
        let Ok(d) = self.dir(device) else { return };
        let (tmp, text) = (d.join(".relay.json.new"), serde_json::to_vec(s));
        let _ = std::fs::remove_file(&tmp);
        let f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp);
        if let (Ok(mut f), Ok(text)) = (f, text) {
            if f.write_all(&text).is_ok() {
                let _ = std::fs::rename(&tmp, d.join("relay.json"));
            }
        }
    }

    /// The relay's status as it is now: an old report, or one of another
    /// relay, is not "up".
    pub fn relay_now(&self, p: &Profile, now: u64) -> Option<Status> {
        let plan = p.relay()?;
        let mut s = self.relay_status(&p.device)?;
        s.up = s.is_up(&plan.key(), now) && p.policy.granted(now).contains(&Permission::Relay);
        Some(s)
    }

    /// Waits until no relay of `id` runs, after what wanted one is gone and
    /// the daemon was told. Until then a program here can still send to the
    /// robot, so nobody may be told before that it is over.
    pub fn relay_gone(&self, id: &str) -> Result<(), String> {
        let t0 = std::time::Instant::now();
        while self.relay_lock(id)?.is_none() {
            if t0.elapsed().as_secs() >= 25 {
                return Err(format!(
                    "the relay to {id} has not ended: programs here may still send to the robot"
                ));
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        Ok(())
    }

    /// While this lives, the daemon keeps its relay for `device` stopped: a
    /// trial must be the only one.
    pub fn hold_relay(&self, device: &str) -> Result<Hold, String> {
        let d = self.dir(device)?;
        make_private(&d).map_err(|e| format!("cannot create {}: {e}", d.display()))?;
        let f = d.join("relay.hold");
        write_private(&f, now_ms().to_string().as_bytes()).map_err(|e| e.to_string())?;
        Ok(Hold(f))
    }

    pub fn relay_held(&self, device: &str, now: u64) -> bool {
        self.dir(device)
            .ok()
            .and_then(|d| std::fs::read_to_string(d.join("relay.hold")).ok())
            .and_then(|t| t.parse::<u64>().ok())
            // One left by a killed command does not hold for ever.
            .is_some_and(|t| now.saturating_sub(t) < HOLD_MS)
    }

    /// The relay of this connection runs now.
    pub fn relay_up(&self, p: &Profile, now: u64) -> bool {
        p.relay().is_some_and(|plan| {
            self.relay_status(&p.device)
                .is_some_and(|s| s.is_up(&plan.key(), now))
        })
    }

    /// `p` as it is to be shown: a relay that does not run is no connection,
    /// however recent the last check.
    pub fn shown(&self, mut p: Profile, now: u64) -> Profile {
        if p.contradicts() && p.state != State::IdentityMismatch {
            // Asked for since it was made: not used, and not replaced
            // without a word either.
            p.state = State::ActionRequired;
            p.summary = p.contradiction();
            return p;
        }
        if !p.verified.as_ref().is_some_and(|v| v.spec.relay) || p.state == State::IdentityMismatch
        {
            return p;
        }
        if !p.policy.granted(now).contains(&Permission::Relay) {
            p.state = State::ActionRequired;
            p.summary = "the permission for the relay has expired or was withdrawn".into();
        } else if p.state.works() && !self.relay_up(&p, now) {
            let why = self
                .relay_status(&p.device)
                .and_then(|s| s.error)
                .unwrap_or_else(|| "it is not running".into());
            p.state = State::Unreachable;
            p.summary = format!("the relay to the robot is down: {why}");
        } else if let Some(s) = self.relay_now(&p, now).filter(|s| s.up) {
            for w in s.warnings() {
                p.summary = format!("{}; WARNING: {w}", p.summary);
            }
        }
        p
    }

    pub fn discard_env(&self, device: &str, sub: &str) {
        if let Ok(d) = self.dir(device) {
            if !sub.is_empty() {
                let _ = std::fs::remove_dir_all(d.join(sub));
            }
        }
    }

    pub fn remove(&self, device: &str) -> Result<(), String> {
        let d = self.dir(device)?;
        match std::fs::remove_dir_all(&d) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(format!("cannot remove {}: {e}", d.display()))
            }
            _ => {}
        }
        self.with_claims(|c, _| c.remove(device)).map(|_| ())
    }

    /// Read and change the claims as the only one doing so. `f` also gets
    /// the problem of a connection whose domain cannot be known.
    fn with_claims<T>(
        &self,
        f: impl FnOnce(&mut Claims, Option<String>) -> T,
    ) -> Result<T, String> {
        make_private(&self.root)
            .map_err(|e| format!("cannot create {}: {e}", self.root.display()))?;
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(self.root.join(".claims.lock"))
            .map_err(|e| format!("cannot lock the ROS domains in use: {e}"))?;
        // Held for a few file operations only, so waiting is fine.
        // SAFETY: flock on a valid descriptor owned by `lock`.
        while unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() != std::io::ErrorKind::Interrupted {
                return Err(format!("cannot lock the ROS domains in use: {e}"));
            }
        }
        let path = self.root.join("claims.json");
        let old: Claims = match std::fs::read(&path) {
            Ok(t) => serde_json::from_slice(&t)
                .map_err(|e| format!("{} is damaged: {e}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Claims::new(),
            Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
        };
        let mut new = old.clone();
        // A connection without a claim: from its profile.
        let mut unknown = None;
        for id in self.names() {
            if !new.contains_key(&id) {
                match self.load(&id) {
                    Ok(p) => new.extend(p.and_then(|p| claim_of(&p)).map(|c| (id, c))),
                    Err(e) => unknown = Some(e),
                }
            }
        }
        let r = f(&mut new, unknown);
        if new != old {
            let text = serde_json::to_vec_pretty(&new).map_err(|e| e.to_string())?;
            write_private(&path, &text)
                .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        }
        Ok(r)
    }

    pub fn claims(&self) -> Result<Claims, String> {
        self.with_claims(|c, _| c.clone())
    }

    /// Say which domains `device` is about to use here: the robot's own
    /// (`direct`), and with `avoid` also one that nobody else uses, which is
    /// returned. It stays the same while it is free.
    pub fn claim(
        &self,
        device: &str,
        robot: u32,
        direct: bool,
        avoid: Option<&[u32]>,
    ) -> Result<Option<u32>, String> {
        self.with_claims(|c, unknown| {
            // It could be in any domain, so none may be called free.
            if let (Some(e), Some(_)) = (unknown, avoid) {
                return Err(e);
            }
            let had = c.remove(device).unwrap_or_default();
            let used = |d: &u32| {
                *d == robot
                    || avoid.is_some_and(|a| a.contains(d))
                    || c.values().any(|x| x.robot == *d || x.here.contains(d))
            };
            // Spread by name, so that a lost claim is likely found again.
            let n = *PRIVATE_DOMAINS.end();
            let h = device.bytes().fold(2_166_136_261u32, |h, b| {
                (h ^ u32::from(b)).wrapping_mul(16_777_619)
            }) % n;
            let own = had
                .here
                .iter()
                .copied()
                .chain((0..n).map(|i| 1 + (h + i) % n))
                .find(|d| PRIVATE_DOMAINS.contains(d) && !used(d))
                .filter(|_| avoid.is_some());
            // What it used so far stays taken until this connect has ended:
            // its old relay may still run.
            let mut here: Vec<u32> = direct.then_some(robot).into_iter().chain(own).collect();
            for d in had.here {
                if !here.contains(&d) {
                    here.push(d);
                }
            }
            c.insert(device.to_string(), Claim { robot, here });
            if avoid.is_some() && own.is_none() {
                return Err(
                    "every ROS domain from 1 to 101 is in use by another connection".to_string(),
                );
            }
            Ok(own)
        })?
    }

    /// Whoever runs a relay for `device` holds this for as long as its
    /// processes live; `None`: somebody does. The kernel releases it when the
    /// holder dies, and a report that is old or missing proves nothing.
    pub fn relay_lock(&self, device: &str) -> Result<Option<Lock>, String> {
        make_private(&self.root)
            .map_err(|e| format!("cannot create {}: {e}", self.root.display()))?;
        // Outside the connection's directory: `disconnect` removes that.
        let name = format!(
            ".{}.relay",
            self.dir(device)?.file_name().unwrap().to_string_lossy()
        );
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(self.root.join(name))
            .map_err(|e| format!("cannot lock the relay of {device}: {e}"))?;
        // SAFETY: flock on a valid descriptor owned by `f`.
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(Some(Lock(f)));
        }
        let e = std::io::Error::last_os_error();
        match e.kind() {
            std::io::ErrorKind::WouldBlock => Ok(None),
            _ => Err(format!("cannot lock the relay of {device}: {e}")),
        }
    }

    /// Another connection uses the domain of this relay on this computer.
    pub fn relay_shares(&self, p: &Profile, claims: &Claims) -> bool {
        p.relay().is_some_and(|r| {
            claims
                .iter()
                .any(|(d, c)| *d != p.device && c.here.contains(&r.spec.domain))
        })
    }

    /// Reduce the claim of `device` to what its stored connection uses.
    pub fn settle_claim(&self, device: &str) -> Result<(), String> {
        let now = self.load(device)?.and_then(|p| claim_of(&p));
        self.with_claims(|c, _| match now {
            Some(x) => c.insert(device.to_string(), x),
            None => c.remove(device),
        })
        .map(|_| ())
    }

    /// The connections there are, readable or not.
    fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&self.root)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.path().join("profile.json").is_file())
            .map(|e| e.file_name().to_string_lossy().replace('+', "/"))
            .collect();
        names.sort();
        names
    }

    /// Every profile; unreadable ones as errors.
    pub fn list(&self) -> Vec<Result<Profile, String>> {
        self.names()
            .iter()
            .filter_map(|n| self.load(n).transpose())
            .collect()
    }

    /// One writer per connection. `Err` when another process has it.
    pub fn lock(&self, device: &str) -> Result<Lock, String> {
        // Outside the connection's directory: `disconnect` removes that.
        make_private(&self.root)
            .map_err(|e| format!("cannot create {}: {e}", self.root.display()))?;
        let name = format!(
            ".{}.lock",
            self.dir(device)?.file_name().unwrap().to_string_lossy()
        );
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(self.root.join(name))
            .map_err(|e| format!("cannot lock {device}: {e}"))?;
        // SAFETY: flock on a valid descriptor owned by `f`.
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(format!(
                "LabLink is already working on the ROS connection to {device}"
            ));
        }
        Ok(Lock(f))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn profiles_round_trip_privately() {
        let t = tempfile::tempdir().unwrap();
        let s = Store::new(t.path());
        assert!(s.list().is_empty() && s.load("lab/orin").unwrap().is_none());
        let mut p = Profile::new("lab/orin");
        p.record("connect", "x");
        s.save(&p).unwrap();
        assert_eq!(s.load("lab/orin").unwrap().unwrap(), p);
        assert_eq!(s.list().len(), 1);
        let d = s.dir("lab/orin").unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&d), mode(&d.join("profile.json"))), (0o700, 0o600));
        s.remove("lab/orin").unwrap();
        assert!(s.list().is_empty());
    }

    #[test]
    fn names_cannot_escape() {
        let s = Store::new(Path::new("/x"));
        for bad in ["../a", "a/../b", "a/b/c", "", "a/", ".hidden", "a+b"] {
            assert!(s.dir(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn commands_at_once_never_get_the_same_domain() {
        let d = tempfile::tempdir().unwrap();
        let s = Store::new(d.path());
        let mut got: Vec<u32> = std::thread::scope(|t| {
            let h: Vec<_> = (0..40)
                .map(|i| {
                    let s = &s;
                    t.spawn(move || s.claim(&format!("lab/r{i}"), 0, true, Some(&[5])).unwrap())
                })
                .collect();
            h.into_iter().map(|h| h.join().unwrap().unwrap()).collect()
        });
        assert!(got.iter().all(|d| PRIVATE_DOMAINS.contains(d) && *d != 5));
        let one = s.claim("lab/r3", 0, false, Some(&[5])).unwrap().unwrap();
        assert!(got.contains(&one), "stable");
        got.sort_unstable();
        got.dedup();
        assert_eq!(got.len(), 40);
        // A robot that moves into a domain makes its relay's user give way.
        s.claim("lab/new", one, true, None).unwrap();
        assert_ne!(s.claim("lab/r3", 0, false, Some(&[])).unwrap(), Some(one));
        // The old relay may run until the connect ends: still taken.
        assert!(s.claims().unwrap()["lab/r3"].here.contains(&one));
        // None is left: said, never shared.
        for i in 40..100 {
            let _ = s.claim(&format!("lab/r{i}"), 0, false, Some(&[]));
        }
        assert!((0..5).any(|i| s.claim(&format!("lab/x{i}"), 0, false, Some(&[])).is_err()));
        s.settle_claim("lab/r3").unwrap();
        assert!(!s.claims().unwrap().contains_key("lab/r3"));
        // A damaged connection could be in any domain.
        std::fs::create_dir(d.path().join("ros/lab+bad")).unwrap();
        std::fs::write(d.path().join("ros/lab+bad/profile.json"), "{").unwrap();
        assert!(s.claim("lab/r3", 0, false, Some(&[])).is_err());
    }

    #[test]
    fn one_writer_at_a_time() {
        let t = tempfile::tempdir().unwrap();
        let s = Store::new(t.path());
        let l = s.lock("lab/orin").unwrap();
        assert!(s.lock("lab/orin").is_err());
        s.lock("lab/other").unwrap();
        drop(l);
        // A program that another test starts now has a copy until it runs.
        assert!((0..200).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(5));
            s.lock("lab/orin").is_ok()
        }));
    }

    /// What may be sent belongs to one ROS system on that computer, whatever
    /// is chosen, fails or is taken back afterwards.
    #[test]
    fn commands_go_only_where_they_were_named_for() {
        use crate::script::{Container, QueryEnv};
        let relay = |domain, container: Option<&str>| Verified {
            spec: EnvSpec {
                relay: true,
                rmw: "rmw_fastrtps_cpp".into(),
                domain: 74,
                ..crate::spec::tests::spec()
            },
            at_ms: 1,
            limits: vec![],
            robot: Some(QueryEnv {
                domain,
                container: container.map(|n| Container {
                    engine: "docker".into(),
                    name: n.into(),
                    host_network: true,
                }),
                ..QueryEnv::new("humble")
            }),
            robot_arch: None,
        };
        let is = |domain, container: Option<&str>| Chosen {
            domain,
            container: container.map(Into::into),
        };
        // A connection that only receives, made with `v`; then one change.
        let host = vec!["SHA256:a".to_string()];
        let made = |v: &Verified| {
            let mut p = Profile::new("lab/robot");
            p.verified = Some(v.clone());
            p
        };
        let change = |p: &Profile, f: &dyn Fn(&mut Profile)| {
            let mut q = p.clone();
            f(&mut q);
            q.name_commands(p, &host).unwrap();
            (q.named_send, q.named_call) = (false, false);
            q
        };
        let cmd = || vec!["/cmd".to_string()];
        let p = made(&relay(Some(5), None));
        assert!(p.relay().is_some());
        // For the one that is connected.
        let on = change(&p, &|p| p.send = cmd());
        assert_eq!(on.target(), is(Some(5), Some(HOST)));
        // Not before a person connected and that system was tested.
        assert!(on.relay().is_none());
        let on = Profile {
            commands_ok: true,
            ..on
        };
        assert_eq!(on.relay().unwrap().host, host);
        // Another one is chosen: it is not taken there without being named.
        let q = change(&on, &|p| p.source.domain = Some(7));
        assert!(q.conflict() && q.target().domain == Some(5));
        let q = change(&q, &|p| p.named_send = true);
        assert!(!q.conflict() && q.target() == is(Some(7), None) && q.relay().is_none());
        // Named for another one at once: the relay to 5 must not carry it, and
        // that stays so when the choice is given up or a topic is added.
        let q = change(&p, &|p| {
            (p.source.domain, p.call) = (Some(7), vec!["/arm".into()])
        });
        assert_eq!(q.target(), is(Some(7), None));
        let q = change(&q, &|p| p.source = Chosen::default());
        assert!(q.relay().is_none() && q.target().domain == Some(7));
        let q = change(&q, &|p| p.send = cmd());
        assert!(q.relay().is_none() && q.target().domain == Some(7));
        // Until 5 is named with it, or nothing may be sent.
        let r = change(&q, &|p| {
            (p.source, p.named_send, p.named_call) = (is(Some(5), Some(HOST)), true, true)
        });
        assert!(r.relay().is_none() && r.target() == is(Some(5), Some(HOST)));
        let r = change(&q, &|p| (p.send, p.call) = (vec![], vec![]));
        assert!(r.relay().is_some() && r.commands_for.is_none());
        // Another container: its domain is not the old one's. An answer to
        // what is open needs no second naming.
        let q = change(&p, &|p| {
            (p.source.container, p.send) = (Some("nav".into()), cmd())
        });
        assert_eq!(q.target(), is(None, Some("nav")));
        assert!(q.relay().is_none());
        let q = change(&q, &|p| p.source.domain = Some(3));
        assert!(!q.conflict() && q.target() == is(Some(3), Some("nav")));
        // DDS: the container is known there, too, also after it was put aside.
        let mut dds = made(&relay(Some(5), None));
        dds.verified.as_mut().unwrap().spec.relay = false;
        dds.verified.as_mut().unwrap().spec.domain = 5;
        dds.made_in = Some(HOST.into());
        let mut q = change(&dds, &|p| p.send = cmd());
        q.verified = None;
        assert_eq!(q.target(), is(Some(5), Some(HOST)));
        // 0.4.6 did not note for whom they were, and may have gone astray: no
        // relay until a person connects again. Nor without the computer's key.
        let mut old = made(&relay(None, None));
        old.send = cmd();
        assert!(old.relay().is_none() && old.target().is_empty());
        let mut q = on.clone();
        q.commands_host.clear();
        assert!(q.relay().is_none());
        // Nothing of this may be read by a version that ignores it.
        let t = tempfile::tempdir().unwrap();
        let s = Store::new(t.path());
        s.save(&on).unwrap();
        let on2 = s.load("lab/robot").unwrap().unwrap();
        assert!(on2.schema_version == 2 && on2.established());
    }

    #[test]
    fn a_newer_or_damaged_profile_is_refused_not_overwritten() {
        let t = tempfile::tempdir().unwrap();
        let s = Store::new(t.path());
        let mut p = Profile::new("orin");
        let file = s.dir("orin").unwrap().join("profile.json");
        // An older LabLink may read what it understands, and nothing else.
        s.save(&p).unwrap();
        assert_eq!(s.load("orin").unwrap().unwrap().schema_version, 1);
        p.call = vec!["/arm".into()];
        s.save(&p).unwrap();
        assert_eq!(s.load("orin").unwrap().unwrap().schema_version, 2);
        let t2 = std::fs::read_to_string(&file).unwrap();
        std::fs::write(
            &file,
            t2.replace("\"schema_version\": 2", "\"schema_version\": 3"),
        )
        .unwrap();
        assert!(s.load("orin").unwrap_err().contains("newer"));
        std::fs::write(s.dir("orin").unwrap().join("profile.json"), "{").unwrap();
        assert!(s.load("orin").is_err() && s.list()[0].is_err());
    }

    #[test]
    fn history_is_bounded_and_old_success_is_not_current() {
        let mut p = Profile::new("orin");
        for i in 0..250 {
            p.record("check", format!("{i}"));
        }
        p.record("check", "249");
        assert_eq!(p.history.len(), HISTORY);
        assert_eq!(p.history.last().unwrap().detail, "249");
        p.checked_ms = Some(1000);
        assert!(p.is_fresh(1000 + FRESH_MS) && !p.is_fresh(1001 + FRESH_MS));
    }
}
