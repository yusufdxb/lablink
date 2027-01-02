//! The repair engine: observe, plan, try, verify, keep or roll back.
//!
//! A repair is a transaction. Each candidate environment is rendered into a
//! directory of its own and tested with real messages; only a verified one
//! replaces the previous environment. Changes outside LabLink's files are
//! recorded before they are made and undone when they did not lead to a
//! verified connection, also after a crash.

use crate::diagnose::{self, Cause, Check, Code, Facts, PathKind, Side};
use crate::inspect::{self, As};
use crate::plan::{self, Action, Candidate, Containers, Permission};
use crate::probe::{self, Delivery, DeliveryPlan, HereEnv, MsgDefs, ProbeError};
use crate::relay::{Plan, Relay, Session};
use crate::script::{valid_topic, QueryEnv};
use crate::spec::{EnvSpec, Runtime};
use crate::store::{
    Applied, End, Ends, Hold, Native, Need, Previous, Profile, State, Store, Verified,
};
use crate::transport::{Flow, Mode};
use crate::{Remote, RemoteError};
use lablink_core::time::now_ms;
use serde::Serialize;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Environments tried in one repair, the remembered one included.
const MAX_ATTEMPTS: usize = 5;
/// Time for the ROS graph to fill once messages pass.
const SETTLE_S: f32 = 1.5;
/// Shorter settle window for relay verification (node names do not cross a relay).
const RELAY_SETTLE_S: f32 = 0.25;
/// Longer than any background check takes.
const LOCK_WAIT: Duration = Duration::from_secs(300);
/// A relay allowed without saying for how long.
const RELAY_GRANT_MS: u64 = 8 * 3600 * 1000;
/// A trial needs this much of the permission left, so that it never outlives it.
const RELAY_TRIAL_MS: u64 = 45_000;
const RELAY_START: Duration = Duration::from_secs(25);
const INSPECT_LIMIT: Duration = Duration::from_secs(30);
const BUILD_LIMIT: Duration = Duration::from_secs(20 * 60);

/// Where the device is, from LabLink's daemon.
#[derive(Debug, Clone)]
pub struct Located {
    /// Canonical `site/name`.
    pub id: String,
    pub ip: Option<Ipv4Addr>,
    pub via_gateway: bool,
    /// Fingerprints of the keys pinned for it.
    pub host: Vec<String>,
}

/// What the engine works with. Tests replace the remotes.
pub struct Engine<'a> {
    pub here: &'a dyn Remote,
    pub robot: &'a dyn Remote,
    pub store: &'a Store,
    pub relay: &'a dyn Relay,
    /// Nobody is there to be asked and `sudo` is not available (the
    /// daemon): firewall changes are left alone, also undoing them.
    pub unattended: bool,
    /// Called with one line per step.
    pub progress: &'a (dyn Fn(&str) + Sync),
    /// Stop before the next step (the daemon is shutting down).
    pub cancel: Option<&'a AtomicBool>,
}

#[derive(Debug, Clone, Default)]
pub struct ConnectOptions {
    /// Allowed for this run, on top of the stored policy.
    pub allow: Vec<Permission>,
    /// Started by the daemon: never downloads and never changes a firewall,
    /// whatever the policy says.
    pub background: bool,
    /// Keep a relay a relay, whatever else would work: DDS in its place would
    /// no longer hold commands back, and that was not asked for.
    pub keep_relay: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AttemptResult {
    Verified,
    Failed,
    /// Works in a test, but the robot's nodes must be started differently.
    RobotMustChange,
    NotAllowed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Attempt {
    pub environment: String,
    pub fixes: Vec<Code>,
    pub result: AttemptResult,
    pub detail: String,
    pub rolled_back: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Outcome {
    pub device: String,
    pub state: State,
    pub summary: String,
    pub causes: Vec<Cause>,
    pub checks: Vec<Check>,
    pub attempts: Vec<Attempt>,
    pub needs: Vec<Need>,
    pub ends: Option<Ends>,
    /// The environment in use after this run (the previous one when a
    /// repair failed).
    pub environment: Option<EnvSpec>,
    pub env_file: Option<String>,
    /// What the last message test found.
    pub flow: Option<Flow>,
    /// Programs that run here now and keep the settings they were started
    /// with: this environment does not reach them.
    pub restart: Vec<Running>,
    pub duration_ms: u64,
}

/// A ROS program on this computer that was started with other settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Running {
    pub pid: u32,
    pub name: String,
    pub differs: Vec<String>,
}

/// An environment LabLink would try, not in place and not tested.
#[derive(Debug, Clone, Serialize)]
pub struct Proposal {
    pub environment: String,
    pub spec: EnvSpec,
    /// Name and content of every file, as they would be written.
    pub files: Vec<(String, String)>,
    pub needs: Vec<Permission>,
    /// Changes outside LabLink's own files.
    pub changes: Vec<String>,
    /// What the robot's nodes would have to be started with.
    pub robot_file: Option<String>,
    pub restart: Vec<Running>,
}

/// Both ends of a connection, examined and not changed.
#[derive(Debug, Clone, Serialize)]
pub struct Diagnosis {
    pub device: String,
    /// What `native` and `managed` say together.
    pub healthy: bool,
    pub summary: String,
    /// The user's own environment, with LabLink out of the way.
    pub native: Tested,
    /// The environment LabLink configured, when there is one.
    pub managed: Option<Tested>,
    pub causes: Vec<Cause>,
    /// By index into `causes`.
    pub remedies: Vec<Option<diagnose::Remedy>>,
    pub checks: Vec<Check>,
    pub ends: Option<Ends>,
    pub proposals: Vec<Proposal>,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Tested {
    /// `false`: `why` says what stood in the way, and nothing is claimed.
    pub tested: bool,
    pub works: bool,
    pub why: String,
    pub flow: Option<Flow>,
}

/// Why no state could be determined at all (usage, storage).
pub type EngineError = String;

struct Judged {
    state: State,
    limits: Vec<String>,
    summary: String,
}

/// A relay of this process, and what keeps the daemon's away meanwhile.
type Trialed = (Box<dyn Session>, Hold, crate::store::Lock);

/// One environment under test.
struct Trial<'a> {
    spec: &'a EnvSpec,
    /// Where its files are.
    dir: &'a Path,
    /// What the robot's end of the test runs in.
    robot: &'a QueryEnv,
    /// That end listens on a well-known port, unlike the robot's nodes.
    indexed: bool,
    /// The robot's nodes would have to be started anew with `robot`: that
    /// they are not seen now is known, and not waited for.
    restart: bool,
    limits: &'a [String],
    watch: &'a [String],
    /// Topics carried to the robot, so never offered here.
    send: &'a [String],
    /// The relay it runs over, when the daemon's own is not the one.
    relay: Option<&'a dyn crate::relay::Session>,
}

/// Which ways one run may take.
struct Ways {
    own: bool,
    dds: bool,
    relay: bool,
    /// The relay before DDS, and also when nothing is in the way of DDS.
    relay_first: bool,
}

impl Ways {
    fn of(p: &Profile, background: bool, keep_relay: bool) -> Ways {
        let on_relay = p.verified.as_ref().is_some_and(|v| v.spec.relay);
        // From a relay to DDS a program here may suddenly send anything to
        // the robot: that is a person's decision.
        let stay = (background || keep_relay) && on_relay;
        if p.requested.limited {
            // Only a relay can keep commands to the topics that were named.
            return Ways {
                own: false,
                dds: false,
                relay: !p.requested.impossible() && !(background && !on_relay),
                relay_first: true,
            };
        }
        let Some(m) = p.requested.mode else {
            return Ways {
                own: false,
                dds: !stay,
                relay: true,
                relay_first: p.prefer_relay || stay,
            };
        };
        // By itself LabLink repairs what there is; another transport is a
        // person's decision, also when any would do.
        let keep = background && m == Mode::Auto;
        Ways {
            own: m.tries_own() && !stay,
            dds: m.allows_dds() && !stay,
            relay: m.allows_relay() && !(keep && !on_relay),
            relay_first: m == Mode::Relay || stay,
        }
    }
}

impl Engine<'_> {
    fn say(&self, m: &str) {
        (self.progress)(m);
    }

    /// One writer per connection. A person's command waits for a background
    /// check to end (withdrawing a permission must not fail because of
    /// one); the daemon does not wait, it comes again.
    fn lock(&self, id: &str) -> Result<crate::store::Lock, EngineError> {
        let t0 = Instant::now();
        let mut told = false;
        loop {
            match self.store.lock(id) {
                Err(_) if !self.unattended && t0.elapsed() < LOCK_WAIT => {
                    if !told {
                        self.say("Waiting for a check that is already running");
                        told = true;
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
                r => return r,
            }
        }
    }

    fn cancelled(&self) -> bool {
        self.cancel.is_some_and(|c| c.load(Ordering::Relaxed))
    }
}

mod actions;
mod attempt;
mod connect;
mod diagnostics;
mod judge;
mod observe;
mod profile;
mod verify;

#[cfg(test)]
mod tests;

pub use profile::learn_graph;

use judge::{
    advice, ambiguous, arch, attempt, broken, container_name, ends, held_back, judge,
    limits_connection, opened, own_attempt, own_env, refused, remembered_first, running,
    topics_missing, unreachable, whole, withheld, ActionNeeded,
};
#[cfg(test)]
use profile::forget_script;
