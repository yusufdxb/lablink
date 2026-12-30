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

    // ---- observe -----------------------------------------------------------

    /// Both machines and the network between them. Reads only; the network
    /// test sends a few UDP datagrams of its own.
    pub fn facts(&self, at: &Located) -> Result<Facts, RemoteError> {
        self.facts_as(at, As::Found)
    }

    /// `whose`: the environment of this computer that is judged.
    fn facts_as(&self, at: &Located, whose: As) -> Result<Facts, RemoteError> {
        self.facts_with(at, whose, true)
    }

    /// `probe_net`: when false (explicit `--mode relay`), skips WAN UDP/multicast
    /// discovery probes and inspects both ends in parallel while preserving
    /// SSH host-key verification and full ROS environment inspection.
    fn facts_with(&self, at: &Located, whose: As, probe_net: bool) -> Result<Facts, RemoteError> {
        self.say("Reading the ROS setup of both machines");
        self.robot.enter(None);
        let known = self.store.load(&at.id).ok().flatten();
        let bound = known.as_ref().is_some_and(Profile::commands);
        let made = known.as_ref().map(Profile::made_with).unwrap_or_default();
        let made_with = made.domain;
        let want = known.map(|p| p.target()).unwrap_or_default();
        let source = |back| {
            let read = |want: &crate::store::Chosen| {
                self.robot.enter(None);
                let host =
                    inspect::inspect_source(self.robot, &at.id, back, INSPECT_LIMIT, want.domain)?;
                self.source(at, want, host, back, bound)
            };
            // One that only receives stays in its container while that runs;
            // by itself LabLink does not leave it.
            let inside = made.container.clone().filter(|c| {
                want.is_empty() && !bound && (self.unattended || c != crate::store::HOST)
            });
            let found = match inside {
                Some(c) => {
                    let stay = crate::store::Chosen {
                        container: Some(c),
                        domain: None,
                    };
                    match read(&stay) {
                        Err(RemoteError::Failed(_)) if !self.unattended => read(&want)?,
                        r => r?,
                    }
                }
                None => read(&want)?,
            };
            // It stays with its robot for as long as that runs. By itself it
            // follows only where nothing else can be meant: that domain is
            // gone, and there is one other.
            // The old domain says nothing about another container, and with
            // something to send a domain that nobody named is asked for.
            let stay = made_with.filter(|d| {
                let there = found.domains_in_use();
                !bound
                    && want.is_empty()
                    && *d != found.effective_domain()
                    && (there.contains(d) || self.unattended && there.len() != 1)
            });
            match stay {
                Some(d) => read(&crate::store::Chosen {
                    domain: Some(d),
                    container: want.container.clone().or(match &found.container {
                        Some(c) => Some(c.name.clone()),
                        None => Some(crate::store::HOST.into()),
                    }),
                }),
                None => Ok(found),
            }
        };
        let (here, robot) = if probe_net {
            let here =
                inspect::inspect_as(self.here, "this computer", at.ip, INSPECT_LIMIT, whose)?;
            let back = here.peer_route.as_ref().map(|(_, a)| *a);
            (here, source(back)?)
        } else {
            std::thread::scope(|s| {
                let h = s.spawn(|| {
                    inspect::inspect_as(self.here, "this computer", at.ip, INSPECT_LIMIT, whose)
                });
                let r = source(None);
                let here = h.join().unwrap_or_else(|_| {
                    Err(RemoteError::Failed(
                        "local inspection thread panicked".into(),
                    ))
                })?;
                let robot = r?;
                Ok::<_, RemoteError>((here, robot))
            })?
        };
        // A container with a network of its own is reached like a machine
        // behind a gateway: through the session, not by DDS.
        let via_gateway =
            at.via_gateway || robot.container.as_ref().is_some_and(|c| !c.host_network);
        let paths = if via_gateway {
            vec![]
        } else {
            diagnose::paths(&here, &robot, at.ip)
        };
        let mut f = Facts {
            device: at.id.clone(),
            path: paths.first().cloned(),
            here,
            robot,
            robot_ip: at.ip,
            via_gateway,
            net: None,
            net_error: None,
            // The unit tests simulate the network: not this Mac's permission.
            local_network_denied: probe_net
                && !cfg!(test)
                && lablink_platform::local_network_denied(),
        };
        if !probe_net {
            return Ok(f);
        }
        if !f.here.host.python3 || !f.robot.host.python3 {
            f.net_error = Some("python3 is missing on one of the machines".into());
            return Ok(f);
        }
        self.say("Testing unicast, multicast and large datagrams between them");
        let domain = f.robot.effective_domain();
        for p in &paths {
            match probe::run_net(
                self.here,
                self.robot,
                &at.id,
                p.here_address,
                p.robot_address,
                domain,
            ) {
                Ok(n) => {
                    let works = n.unicast();
                    if works || f.net.is_none() {
                        f.path = Some(p.clone());
                        f.net = Some(n);
                    }
                    if works {
                        break;
                    }
                }
                Err(ProbeError::Remote(e @ RemoteError::Mismatch(_))) => return Err(e),
                Err(e) => f.net_error = Some(e.to_string()),
            }
        }
        Ok(f)
    }

    /// The ROS system on that machine that is meant: its own, or one in a
    /// container there. From then on the engine works inside.
    fn source(
        &self,
        at: &Located,
        want: &crate::store::Chosen,
        host: inspect::Inspection,
        back: Option<Ipv4Addr>,
        all: bool,
    ) -> Result<inspect::Inspection, RemoteError> {
        let nodes = host.effective_source == crate::env::EnvSource::RunningNodes;
        let usable = host
            .distro
            .as_ref()
            .is_some_and(|d| host.distros.iter().any(|x| x.name == *d));
        let itself = want.container.as_deref() == Some(crate::store::HOST);
        if itself && !all {
            return Ok(host);
        }
        // `all`: something may be sent, so other systems there matter.
        if want.container.is_none() && nodes && usable && !all {
            return Ok(host);
        }
        let out = self
            .robot
            .run(&at.id, crate::script::CONTAINERS, INSPECT_LIMIT)?;
        let (found, contained, unseen) = inspect::parse_containers(&out);
        let mut host = host;
        host.contained = contained;
        host.unseen = unseen;
        host.containers = found.clone();
        if itself {
            return Ok(host);
        }
        let chosen = match &want.container {
            Some(n) => match found.iter().filter(|c| c.container.name == *n).count() {
                1 => found.iter().find(|c| c.container.name == *n),
                2.. => {
                    return Err(RemoteError::Failed(format!(
                        "both docker and podman have a container '{n}' on {}: LabLink cannot tell which is meant",
                        at.id
                    )))
                }
                0 => {
                    return Err(RemoteError::Failed(format!(
                        "no running container '{n}' with ROS 2 on {}{}; `--container auto` lets LabLink look for the right one, `--container none` takes the computer's own ROS",
                        at.id,
                        match found.is_empty() {
                            true => String::new(),
                            false => format!(
                                " (there are {})",
                                found.iter().map(|c| c.container.name.as_str()).collect::<Vec<_>>().join(", ")
                            ),
                        }
                    )))
                }
            },
            None if nodes && usable => None,
            None => {
                let mut busy: Vec<_> = found.iter().filter(|c| c.nodes > 0).collect();
                if busy.is_empty() {
                    busy = found.iter().filter(|c| c.programs > 0).collect();
                }
                match (&busy[..], &found[..]) {
                    ([one], _) => Some(*one),
                    // Nothing says which: the machine's own ROS, if any.
                    ([], [one]) if !usable => Some(one),
                    _ => None,
                }
            }
        };
        let Some(c) = chosen.map(|c| c.container.clone()) else {
            return Ok(host);
        };
        self.say(&format!(
            "Reading the ROS setup in the container {}",
            c.name
        ));
        self.robot.enter(Some(&c));
        // The computer's own programs, seen by their ports: they are not the
        // container's, which has a network of its own.
        let beside = !c.host_network && host.own_domains();
        let mut ins =
            inspect::inspect_source(self.robot, &at.id, back, INSPECT_LIMIT, want.domain)?;
        if c.host_network {
            // The same network, and the machine has the tools to describe it.
            ins.links = host.links;
            ins.addresses = host.addresses;
            ins.routes = host.routes;
            ins.multicast_route = host.multicast_route;
            ins.ip_tool = host.ip_tool;
            ins.firewall = host.firewall;
            ins.udp_buffer = host.udp_buffer;
            ins.peer_route = host.peer_route;
        }
        ins.containers = host.containers;
        ins.contained = host.contained;
        ins.unseen = host.unseen;
        ins.container = Some(c);
        ins.beside = beside;
        Ok(ins)
    }

    fn containers(&self, distro: &str) -> Containers {
        let list: Vec<String> = plan::known_images(distro)
            .into_iter()
            .map(|(i, _)| i)
            .filter(|i| crate::spec::valid_image(i))
            .collect();
        let s = format!(
            "for e in docker podman; do command -v $e >/dev/null 2>&1 || continue\ntimeout 10 $e version >/dev/null 2>&1 || continue\necho \"engine=$e\"\nfor i in {}; do timeout 10 $e image inspect \"$i\" >/dev/null 2>&1 && echo \"image=$i\"; done\nbreak\ndone\n",
            list.join(" ")
        );
        let mut c = Containers {
            managed: self.here.managed_prefix(distro),
            ..Containers::default()
        };
        // Where LabLink brings ROS itself, an engine runs in a virtual machine
        // whose network is not this computer's.
        if c.managed.is_some() {
            return c;
        }
        for l in self
            .here
            .run("", &s, Duration::from_secs(70))
            .unwrap_or_default()
            .lines()
        {
            if let Some(e) = l.strip_prefix("engine=") {
                c.engine = Some(e.to_string());
            } else if let Some(i) = l.strip_prefix("image=") {
                c.images.push(i.to_string());
            }
        }
        c
    }

    /// Exchange messages. That the robot's own data does not arrive is said
    /// only after a second, longer look.
    fn deliver(
        &self,
        f: &Facts,
        here: HereEnv,
        robot: &QueryEnv,
        watch: &[String],
        settle: f32,
    ) -> Result<Delivery, ProbeError> {
        let once = |live_s| {
            let here = match &here {
                HereEnv::Managed(s, d) => HereEnv::Managed(s, d),
                HereEnv::AsIs(q) => HereEnv::AsIs(q),
            };
            self.deliver_once(f, here, robot, watch, settle, live_s)
        };
        let d = once(probe::LIVE_S)?;
        if !(d.both_ways() && d.suspect()) {
            return Ok(d);
        }
        self.say("Test messages pass; waiting for the robot's own topics");
        Ok(once(probe::LIVE_LONG_S)
            .ok()
            .filter(Delivery::both_ways)
            .unwrap_or(d))
    }

    fn deliver_once(
        &self,
        f: &Facts,
        here: HereEnv,
        robot: &QueryEnv,
        watch: &[String],
        settle: f32,
        live_s: u32,
    ) -> Result<Delivery, ProbeError> {
        let own = |i: &inspect::Inspection| i.addresses.iter().map(|a| a.net.addr()).collect();
        let p = DeliveryPlan {
            domain: f.robot.effective_domain(),
            addresses: [own(&f.here), own(&f.robot)],
            settle,
            live_s,
            device: &f.device,
            here,
            robot,
            watch,
            send: &self
                .store
                .load(&f.device)
                .ok()
                .flatten()
                .map(|p| p.send)
                .unwrap_or_default(),
            expected: f
                .robot
                .processes
                .iter()
                .filter(|p| p.is_node())
                .filter_map(|p| p.node.clone())
                .collect(),
        };
        probe::run_delivery(self.here, self.robot, &p)
    }

    /// The definitions of the message types in use, on both machines.
    fn definitions(
        &self,
        f: &Facts,
        here: (&QueryEnv, Option<(&EnvSpec, &Path)>),
        d: &Delivery,
    ) -> Option<(MsgDefs, MsgDefs)> {
        let mut types: Vec<String> = d
            .robot
            .topics
            .iter()
            .chain(&d.here.topics)
            .flat_map(|t| t.types.iter().cloned())
            .collect();
        types.sort();
        types.dedup();
        if types.is_empty() {
            return None;
        }
        let a = probe::msgdefs_script(here.0, &types, &[]).ok()?;
        let a = match here.1 {
            Some((spec, dir)) => {
                spec.wrap(dir, &a, &format!("lablink-ros-types-{}", probe::token()))
            }
            None => a,
        };
        let prefixes: Vec<String> = f
            .robot
            .processes
            .iter()
            .flat_map(|p| p.env.prefixes())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        let b = probe::msgdefs_script(&f.robot_env()?, &types, &prefixes).ok()?;
        let t = Duration::from_secs(30);
        let a = probe::parse_msgdefs(self.here.run("", &a, t)).ok()?;
        let b = probe::parse_msgdefs(self.robot.run(&f.device, &b, t)).ok()?;
        Some((a, b))
    }

    // ---- verify ------------------------------------------------------------

    /// Run messages through `spec` (rendered in `dir`) and judge the result.
    /// The only way to a working state.
    fn verify(&self, f: &Facts, t: &Trial) -> (Judged, Vec<Cause>, Option<Delivery>) {
        let (spec, dir, robot, watch) = (t.spec, t.dir, t.robot, t.watch);
        self.say("Exchanging test messages with the robot");
        let settle = if spec.relay { RELAY_SETTLE_S } else { SETTLE_S };
        let mut d = self.deliver(f, HereEnv::Managed(spec, dir), robot, watch, settle);
        let further = |d: &Delivery| {
            diagnose::delivery_causes(f, true, &Ok(d.clone()), None)
                .iter()
                .any(|c| c.finding.as_deref() == Some(diagnose::ELSEWHERE))
        };
        if !spec.relay
            && !t.restart
            && !matches!(&d, Ok(x) if further(x))
            && matches!(&d, Ok(x) if x.both_ways() && x.graph_visible() == Some(false))
        {
            // Graph information of a busy robot can arrive late.
            self.say("Messages pass; looking again for the robot's nodes");
            let again = self.deliver(f, HereEnv::Managed(spec, dir), robot, watch, 3.0 * SETTLE_S);
            if matches!(&again, Ok(x) if x.both_ways()) {
                d = again;
            }
        }
        let defs = match &d {
            Ok(x) if x.both_ways() => {
                self.definitions(f, (&spec.query_env(dir), Some((spec, dir))), x)
            }
            _ => None,
        };
        // Node names do not cross a relay.
        let same = !spec.relay && f.robot_distro() == Some(spec.distro.as_str());
        let mut causes = diagnose::delivery_causes(f, same, &d, defs.as_ref().map(|(a, b)| (a, b)));
        if spec.relay {
            // Its two ends compare the types they carry themselves, below.
            causes.retain(|c| c.code != Code::TypeDefinitionMismatch);
        }
        if spec.relay || t.restart {
            causes.retain(|c| c.code != Code::GraphHidden);
        }
        if spec.relay {
            if let Some(c) = d.as_ref().ok().and_then(|d| topics_missing(f, d, t.send)) {
                causes.push(c);
            }
            let s = t.relay.map(|s| s.status());
            if let Some(s) = s.or_else(|| self.store.relay_status(&f.device)) {
                for c in diagnose::relay_types(&f.device, &s) {
                    if !causes.iter().any(|x| x.summary == c.summary) {
                        causes.push(c);
                    }
                }
            }
        }
        if !spec.relay && !causes.iter().any(|c| c.code == Code::LargeMessagesLost) {
            causes.extend(diagnose::lossy(f));
        }
        if let Ok(x) = &d {
            if x.both_ways() {
                match self.store.claims() {
                    Ok(c) => causes.extend(diagnose::shared_domain(
                        &f.device,
                        spec,
                        f.robot.effective_domain(),
                        &c,
                    )),
                    Err(e) => causes.push(Cause {
                        code: Code::SharedDomain,
                        side: Side::Here,
                        blocking: spec.relay,
                        summary: format!(
                            "not known whether another robot shares this ROS domain: {e}"
                        ),
                        evidence: vec![],
                        hint: None,
                        finding: None,
                    }),
                }
            }
        }
        let j = judge(f, spec, d.as_ref().ok(), &causes, t.indexed, t.limits);
        (j, causes, d.ok())
    }

    /// Messages in the user's own environment `q`, exactly as it is.
    /// `known`: what is known about the two machines already.
    fn test_own(
        &self,
        f: &Facts,
        q: &QueryEnv,
        robot: &QueryEnv,
        watch: &[String],
        known: &[Cause],
    ) -> (Judged, Vec<Cause>, Option<Delivery>) {
        self.say("Exchanging test messages in your current ROS environment");
        let same = f.robot_distro() == Some(q.distro.as_str());
        let d = self.deliver(f, HereEnv::AsIs(q), robot, watch, 2.0 * SETTLE_S);
        let defs = match &d {
            Ok(x) if x.both_ways() => self.definitions(f, (q, None), x),
            _ => None,
        };
        let mut c = diagnose::delivery_causes(f, same, &d, defs.as_ref().map(|(a, b)| (a, b)));
        if q.discovery_server.is_some() {
            // Its clients are told only about topics they use: not seeing
            // the robot's nodes is how it works.
            c.iter_mut()
                .filter(|c| c.code == Code::GraphHidden)
                .for_each(|c| c.blocking = false);
        }
        c.extend(diagnose::lossy(f));
        let d = d.ok();
        let ok = d.as_ref().is_some_and(Delivery::both_ways) && !c.iter().any(|c| c.blocking);
        let all: Vec<Cause> = known.iter().chain(&c).cloned().collect();
        if !ok {
            return (broken(&all, "no message passed in both directions"), c, d);
        }
        let limits: Vec<String> = all
            .iter()
            .filter(|c| limits_connection(c))
            .map(|c| c.summary.clone())
            .collect();
        let j = Judged {
            state: if limits.is_empty() {
                State::Connected
            } else {
                State::Limited
            },
            summary: format!(
                "your current ROS environment reaches the robot; LabLink manages nothing; {}",
                d.as_ref().map(|d| d.live().describe()).unwrap_or_default()
            ),
            limits,
        };
        (j, c, d)
    }

    // ---- check -------------------------------------------------------------

    /// Diagnose without changing anything. With a verified environment, it
    /// is tested; without one, the user's own environment is.
    pub fn check(&self, at: &Located) -> Result<Outcome, EngineError> {
        let _lock = self.lock(&at.id)?;
        let mut p = self.open(at)?;
        let o = self.check_locked(at, &mut p)?;
        self.finish(&mut p, &o, "check")?;
        Ok(o)
    }

    fn check_locked(&self, at: &Located, p: &mut Profile) -> Result<Outcome, EngineError> {
        let t0 = Instant::now();
        // The user's environment that was found to work, not the one this
        // command happens to run in.
        let whose = match &p.native {
            Some(n) => As::Env(n.env.as_found()),
            None => As::Found,
        };
        let relay_only = (p.requested.mode == Some(Mode::Relay) || p.requested.limited)
            && p.verified.as_ref().is_some_and(|v| v.spec.relay);
        let f = match self.facts_with(at, whose, !relay_only) {
            Ok(f) => f,
            Err(e) => return Ok(unreachable(p, at, &e, t0)),
        };
        let spec = p.verified.as_ref().map(|v| v.spec.clone());
        let limits = p
            .verified
            .as_ref()
            .map(|v| v.limits.clone())
            .unwrap_or_default();
        let mut causes = diagnose::static_causes(&f, spec.as_ref());
        let old = match (&p.verified, &p.native) {
            (Some(v), _) if !v.spec.relay => diagnose::moved(
                &f,
                &v.spec.interface,
                v.spec.address,
                Some(v.spec.robot_address),
            ),
            (None, Some(n)) => diagnose::moved(&f, &n.interface, n.address, None),
            _ => None,
        };
        causes.extend(old.filter(|_| p.requested.mode.is_some()));
        let mut delivery = None;
        let j = match (&spec, f.robot_env()) {
            (None, _) if p.native.is_none() && p.requested.limited => Judged {
                state: State::ActionRequired,
                limits: vec![],
                summary: format!("there is no relay to test; {}", p.limit_text()),
            },
            // Nothing was connected yet, and the user's own environment is
            // neither a relay nor one LabLink configured.
            (None, _) if p.native.is_none() && p.requested.mode.is_some_and(|m| !m.tries_own()) => {
                Judged {
                    state: State::Failed,
                    limits: vec![],
                    summary: format!("there is no connection over `{}` to test; connect first", p.requested.name()),
                }
            }
            _ if p.contradicts() => Judged {
                state: State::ActionRequired,
                limits: vec![],
                summary: p.contradiction(),
            },
            (_, None) => broken(&causes, "the robot's ROS cannot be tested"),
            // Two names for a discovery server do not make it two servers:
            // the user's own environment is tested in spite of that.
            _ if plan::fatal(&causes).iter().any(|c| {
                c.code != Code::DiscoveryServer
                    || p.verified.is_some()
                    || p.requested.mode.is_none()
            }) =>
            {
                broken(&causes, "")
            }
            (Some(s), _) if plan::forbidden(s, f.robot_distro()) => Judged {
                state: State::Unverified,
                limits: vec![],
                summary: format!("messages were not tested: programs of this connection's environment (ROS 2 {}, Fast DDS) can crash the robot's Cyclone DDS nodes; connect again for another one", s.distro),
            },
            // The robot may run another distribution by now, and a
            // permission for one run does not cover later ones.
            (Some(s), _)
                if !s.relay
                    && f.robot_distro() != Some(s.distro.as_str())
                    && !p.policy.granted(now_ms()).contains(&Permission::CrossDistro) =>
            {
                Judged {
                    state: State::Unverified,
                    limits: vec![],
                    summary: format!("messages were not tested: {} runs another ROS distribution than this connection's environment, and testing across distributions needs a stored permission (`lablink ros policy {} --allow cross-distro`)", at.id, at.id),
                }
            }
            (Some(s), _) if s.relay && !self.store.relay_up(p, now_ms()) => {
                let allowed = p.policy.granted(now_ms()).contains(&Permission::Relay);
                let summary = if allowed {
                    let e = self.store.relay_status(&at.id).and_then(|s| s.error);
                    format!("the relay is not running{}", e.map(|e| format!(" ({e})")).unwrap_or_default())
                } else {
                    "the relay is stopped: its permission has expired or was withdrawn".into()
                };
                causes.push(Cause {
                    code: Code::RelayDown,
                    side: Side::Between,
                    blocking: true,
                    summary: summary.clone(),
                    evidence: vec![],
                    hint: allowed.then(|| "The daemon (lablinkd) runs the relay and keeps restarting it while the robot is reachable.".into()),
                    finding: None,
                });
                Judged {
                    state: if allowed { State::Failed } else { State::ActionRequired },
                    limits: vec![],
                    summary,
                }
            }
            (Some(s), Some(_)) => {
                // Judged as it is stored: `connect` is what adapts it.
                s.validate()
                    .map_err(|e| format!("the stored environment is invalid: {e}"))?;
                let dir = self.store.dir(&at.id)?;
                let indexed = !s.multicast && s.cyclone();
                let robot = plan::robot_probe_env(&f, indexed).ok_or("no robot environment")?;
                let (j, c, d) = self.verify(
                    &f,
                    &Trial {
                        spec: s,
                        dir: &dir,
                        robot: &robot,
                        indexed,
                        restart: false,
                        limits: &limits,
                        watch: &p.watch,
                        send: &p.send,
                        relay: None,
                    },
                );
                causes.extend(c);
                delivery = d;
                j
            }
            (None, Some(robot)) => {
                let q = p.native.as_ref().map(|n| n.env.clone()).or_else(|| {
                    let mut q = own_env(&f)?;
                    if p.requested.mode.is_none() {
                        (q.prefixes, q.super_client) = (vec![], false);
                    }
                    Some(q)
                });
                // The robot may run another distribution than it did then.
                let mixed = q.as_ref().map(|q| q.distro.as_str()) != f.robot_distro();
                let lost = match &q {
                    Some(q) if p.native.is_none() && p.requested.mode.is_some() => whole(q, &f),
                    _ => Ok(()),
                };
                match q {
                    _ if lost.is_err() => broken(&[], &lost.unwrap_err()),
                    // A test node of another distribution can break graph
                    // queries on the robot, so a plain check never sends one.
                    Some(_) if mixed => {
                        broken(&causes, "different distributions; messages were not tested")
                    }
                    Some(q) => {
                        let (j, c, d) = self.test_own(&f, &q, &robot, &p.watch, &causes);
                        if j.state.works() {
                            // Messages say more than what the files suggest.
                            causes.iter_mut().for_each(|c| c.blocking = false);
                        }
                        causes.extend(c);
                        delivery = d;
                        j
                    }
                    None => broken(&causes, ""),
                }
            }
        };
        let checks = diagnose::checks(&f, spec.as_ref(), &causes, delivery.as_ref());
        let state = if j.state.works() || p.verified.is_some() || p.native.is_some() {
            j.state
        } else if plan::fatal(&causes).is_empty() {
            State::Unverified
        } else {
            State::ActionRequired
        };
        let needs = if state.works() {
            vec![]
        } else {
            advice(&causes)
        };
        Ok(Outcome {
            device: at.id.clone(),
            state,
            summary: j.summary,
            causes,
            checks,
            attempts: vec![],
            needs,
            ends: Some(ends(&f, spec.as_ref())),
            env_file: self.env_file(&at.id, spec.is_some() && !p.contradicts()),
            flow: delivery.as_ref().map(Delivery::flow),
            restart: vec![],
            environment: spec,
            duration_ms: t0.elapsed().as_millis() as u64,
        })
    }

    // ---- connect -----------------------------------------------------------

    /// Why it is not certain which ROS system there is meant, when something may
    /// be sent. `None`: it is certain, or nothing may be sent.
    fn uncertain(&self, p: &Profile, f: &Facts) -> Option<String> {
        if !p.commands() {
            return None;
        }
        let r = &f.robot;
        let target = p.target();
        // Whatever led here: what was found is what was named, or nothing goes.
        let found = crate::store::Chosen {
            domain: Some(r.effective_domain()),
            container: Some(container_name(f)),
        };
        if target.domain.is_some() && target.domain != found.domain
            || target.container.is_some() && target.container != found.container
        {
            return Some(format!(
                "{} was found, not {}",
                found.describe(),
                target.describe()
            ));
        }
        if p.established() {
            return None;
        }
        let domains = r.domains_in_use();
        let list = domains.iter().map(u32::to_string).collect::<Vec<_>>();
        let list = list.join(", ");
        let inside = r.container.as_ref().map(|c| c.name.as_str());
        // Being connected to one of several is no answer: LabLink chose it.
        if p.source.domain.is_none() && domains.len() > 1 {
            return Some(format!("ROS runs in the domains {list}"));
        }
        if let Some(d) = target.domain {
            if !domains.is_empty() && !domains.contains(&d) {
                let at = inside.map_or(String::new(), |c| format!(" in the container {c}"));
                return Some(format!(
                    "ROS runs{at} in the domain(s) {list} and not in {d}, which was named"
                ));
            }
        }
        let named = p.source.domain.is_some() && p.source.container.is_some();
        if r.unreadable_processes > 0 && !named && !r.others_seen() {
            return Some(format!(
                "{} ROS process(es) of another account run, whose domain cannot be seen",
                r.unreadable_processes
            ));
        }
        // Named by the user for just this, not taken over from a connection.
        if p.source.container.is_some() && p.source.container == target.container {
            return None;
        }
        let used = inside.map_or("on the computer itself".into(), |c| {
            format!("in the container {c}")
        });
        let others: Vec<&str> = r
            .containers
            .iter()
            .filter(|c| Some(&c.container) != r.container.as_ref())
            .map(|c| c.container.name.as_str())
            .collect();
        if !others.is_empty() {
            return Some(format!(
                "ROS is {used} and in the container(s) {}",
                others.join(", ")
            ));
        }
        if r.beside {
            return Some(format!("ROS runs {used} and on the computer itself"));
        }
        if r.contained && r.container.is_none() || r.unseen {
            return Some(format!(
                "ROS is {used}, and containers run there that LabLink cannot look into"
            ));
        }
        if target.domain.is_some() && target.container.is_none() && inside.is_some() {
            return Some(format!("ROS runs {used}, which was not named"));
        }
        None
    }

    /// Establish or repair the connection.
    pub fn connect(&self, at: &Located, o: &ConnectOptions) -> Result<Outcome, EngineError> {
        let _lock = self.lock(&at.id)?;
        let mut p = self.open(at)?;
        let r = self.connect_locked(at, o, &mut p).and_then(|out| {
            self.finish(&mut p, &out, "connect")?;
            Ok(out)
        });
        self.settled(&at.id, r)
    }

    /// What the daemon does when a check is due: verify, and repair within
    /// the stored policy when that fails. Never asks, never downloads, never
    /// changes a firewall. `changed`: something new happened, so earlier
    /// failures no longer count.
    pub fn recover(&self, at: &Located, changed: bool) -> Result<Outcome, EngineError> {
        let _lock = self.lock(&at.id)?;
        let mut p = self.open(at)?;
        if changed {
            p.retry = Default::default();
        }
        let mut o = self.check_locked(at, &mut p)?;
        let mut event = "monitor";
        // One that the setting excludes by now waits for a person: a repair
        // would put another transport in its place.
        let repairable = !o.state.works()
            && !matches!(o.state, State::Unreachable | State::IdentityMismatch)
            && !p.contradicts();
        if repairable && p.policy.auto_repair && !self.cancelled() {
            event = "recover";
            let opts = ConnectOptions {
                background: true,
                ..Default::default()
            };
            let r = self.connect_locked(at, &opts, &mut p).and_then(|o| {
                self.store.save(&p)?;
                Ok(o)
            });
            o = self.settled(&at.id, r)?;
        }
        if !o.state.works() {
            p.retry = crate::monitor::after_failure(&p.retry, now_ms());
        }
        self.finish(&mut p, &o, event)?;
        Ok(o)
    }

    /// The daemon lost the robot: a working state is no longer current.
    pub fn lost(&self, id: &str, state: State, why: &str) -> Result<(), EngineError> {
        let _lock = self.lock(id)?;
        if let Some(mut p) = self.store.load(id)?.filter(|p| p.state.works()) {
            p.state = state;
            p.summary = why.into();
            p.record("monitor", why);
            self.store.save(&p)?;
        }
        Ok(())
    }

    fn connect_locked(
        &self,
        at: &Located,
        o: &ConnectOptions,
        p: &mut Profile,
    ) -> Result<Outcome, EngineError> {
        let t0 = Instant::now();
        let mode = p.requested.mode;
        let relayed = p.verified.as_ref().is_some_and(|v| v.spec.relay);
        if mode.is_some() || p.requested.limited {
            self.leave(at, p)?;
        }
        if p.requested.impossible() {
            return Ok(refused(p, at, t0));
        }
        if let Some(why) = withheld(p, at, o.background) {
            return Ok(ActionNeeded::from(why).outcome(p, at, t0));
        }
        if p.commands() {
            // What is read next is looked for by what is stored.
            self.store.save(p)?;
        }
        let ways = Ways::of(p, o.background, o.keep_relay);
        let whose = match &p.native {
            _ if !ways.own => As::Found,
            // The daemon runs in no ROS environment of the user's.
            Some(n) if self.unattended => As::Env(n.env.as_found()),
            _ => As::Session,
        };
        let probe_net = ways.dds || ways.own;
        let f = match self.facts_with(at, whose, probe_net) {
            Ok(f) => f,
            Err(e) => return Ok(unreachable(p, at, &e, t0)),
        };
        // Which robot gets the commands is not LabLink's to guess.
        if let Some(why) = self.uncertain(p, &f) {
            return Ok(ambiguous(p, at, &f, why, t0));
        }
        // What was wrong is judged against the user's own environment, so
        // the report explains why ROS did not work by itself.
        let mut causes = diagnose::static_causes(&f, None);
        if !probe_net {
            // Explicit relay mode intentionally skipped WAN UDP probing.
            causes.retain(|c| c.code != Code::NetworkUntested);
        }
        // Asked again before every step: a permission can end meanwhile.
        let allowed = |p: &Profile, ahead: u64| {
            let mut v = p.policy.granted(now_ms() + ahead);
            v.extend(&o.allow);
            if o.background {
                v.retain(|x| !matches!(x, Permission::Download | Permission::Firewall));
            }
            v
        };
        let containers = f
            .robot_distro()
            .filter(|d| {
                // Skip container engine probes in explicit relay mode when
                // the matching native ROS distro is already installed locally.
                probe_net || !f.here.distros.iter().any(|x| x.name == *d)
            })
            .map(|d| self.containers(d))
            .unwrap_or_default();
        let servers = mode.and_then(|_| plan::joinable_servers(&f));
        let mut list = if ways.dds {
            plan::candidates(&f, &causes, &containers, &p.overlays, servers.as_deref())
        } else {
            vec![]
        };
        // Asked for `auto`, a permitted relay is the last resort whatever is
        // known by now: that the robot's own nodes cannot be reached often
        // shows only when messages were exchanged.
        let resort = ways.relay_first || mode == Some(Mode::Auto);
        // Claimed before the first message is sent; `settled` narrows it.
        let relay = ways.relay && plan::relay_possible(&causes, resort);
        // Its end here is of the robot's distribution; nothing else fits.
        let relay_runs = plan::relay_runs(&f, &containers);
        let mine = [f.here.effective_domain()];
        let own = self.store.claim(
            &at.id,
            f.robot.effective_domain(),
            !list.is_empty() || ways.own,
            relay.then_some(&mine[..]),
        )?;
        if let Some(d) = own {
            list.extend(plan::relay_candidates(
                &f,
                &causes,
                &containers,
                &p.overlays,
                d,
                resort,
            ));
        }
        if let Some(v) = &p.verified {
            remembered_first(&mut list, &v.spec);
        }
        if ways.relay_first {
            list.sort_by_key(|c| !c.spec.relay);
        } else if mode.is_some() {
            // Whatever worked last: DDS before the relay. Only what cannot
            // connect before somebody restarts the robot's nodes comes after
            // a relay that may be used now.
            let may = allowed(p, RELAY_TRIAL_MS).contains(&Permission::Relay);
            list.sort_by_key(|c| match c.spec.relay {
                true => 1,
                false if may && c.robot_change.is_some() => 2,
                false => 0,
            });
        }

        let mut attempts: Vec<Attempt> = Vec::new();
        let mut last_flow = None;
        // The user's own environment first. It is kept at once when nothing
        // LabLink configures could be better, and in the end when nothing is.
        let mut fallback = None;
        if ways.own {
            match self.try_own(&f, p, &causes, &allowed(p, 0)) {
                Err(why) => attempts.push(own_attempt(AttemptResult::Failed, why)),
                Ok((q, j, cs, d)) => {
                    let works = j.state.works();
                    attempts.push(own_attempt(
                        if works {
                            AttemptResult::Verified
                        } else {
                            AttemptResult::Failed
                        },
                        j.summary.clone(),
                    ));
                    last_flow = d.as_ref().map(Delivery::flow);
                    let improvable = causes.iter().chain(&cs).any(|c| {
                        matches!(
                            c.code,
                            Code::RmwMismatch
                                | Code::DistroMismatch
                                | Code::GraphHidden
                                | Code::GraphBroken
                                | Code::LargeMessagesLost
                        )
                    });
                    if works && !improvable {
                        return self
                            .keep_own(at, p, &f, t0, causes, attempts, (q, j, cs, d))
                            .map(|o| opened(o, relayed));
                    }
                    if works {
                        fallback = Some((q, j, cs, d));
                    }
                }
            }
        }
        let mut needs: Vec<Need> = Vec::new();
        let mut best: Option<(Judged, Candidate, Vec<Cause>, Delivery)> = None;
        let mut robot_must: Option<QueryEnv> = None;
        let mut last: Vec<Cause> = vec![];
        let mut last_d: Option<Delivery> = None;
        // Settings under which test messages passed and the robot's own nodes
        // still were not there. Another program with the same ones, the
        // container instead of this computer's ROS, does not change that.
        let mut hidden: Vec<(bool, String)> = vec![];
        for (i, c) in list.iter().enumerate() {
            let way = (c.spec.multicast, c.spec.rmw.clone());
            // No setting makes a way to a network that this computer is not on.
            let further = |c: &Cause| c.finding.as_deref() == Some(diagnose::ELSEWHERE);
            if !c.spec.relay
                && (robot_must.is_some() || hidden.contains(&way) || last.iter().any(further))
            {
                continue;
            }
            if c.spec.relay && fallback.is_some() && !ways.relay_first {
                // DDS works, if not perfectly: a relay is no improvement.
                continue;
            }
            let missing: Vec<Permission> = c
                .needs
                .iter()
                .filter(|n| {
                    let ahead = if **n == Permission::Relay {
                        RELAY_TRIAL_MS
                    } else {
                        0
                    };
                    !allowed(p, ahead).contains(n)
                })
                .copied()
                .collect();
            if !missing.is_empty() {
                for m in &missing {
                    let what = c
                        .actions
                        .iter()
                        .find(|a| a.permission() == *m)
                        .map(|a| a.describe())
                        .unwrap_or_else(|| m.explain().to_string());
                    if !needs.iter().any(|n| n.permission == Some(*m)) {
                        needs.push(Need {
                            permission: Some(*m),
                            what,
                        });
                    }
                }
                let detail = format!(
                    "needs permission: {}",
                    missing
                        .iter()
                        .map(|m| m.name())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                attempts.push(attempt(c, AttemptResult::NotAllowed, detail));
                continue;
            }
            let tried = attempts
                .iter()
                .filter(|a| a.result != AttemptResult::NotAllowed)
                .count();
            // Another transport was asked for meanwhile: what is left is not
            // wanted any more, and the report says what was tried.
            if self.cancelled() || i > 0 && self.still_wanted(p, c.spec.relay).is_err() {
                break;
            }
            if tried >= MAX_ATTEMPTS && !c.spec.relay {
                continue;
            }
            self.say(&format!("Trying {}", c.spec.describe()));
            let sub = format!("try-{i}");
            let r = self.attempt(at, &f, p, c, &sub);
            self.store.discard_env(&at.id, &sub);
            let (j, cs, d, a) = r?;
            attempts.push(a);
            last = cs.clone();
            if d.is_some() {
                last_flow = d.as_ref().map(Delivery::flow);
                last_d = d.clone();
            }
            if !j.state.works() {
                let gone = |c: &Cause| c.code == Code::GraphHidden && c.blocking;
                if !c.spec.relay && c.robot_change.is_none() && last.iter().any(gone) {
                    hidden.push(way);
                }
                continue;
            }
            if c.robot_change.is_some() {
                // Only a relay reaches its nodes as they run now.
                robot_must = c.robot_change.clone();
                continue;
            }
            if let Some(d) = d {
                best = Some((j, c.clone(), cs, d));
                break;
            }
        }

        if best.is_none()
            && ways.relay
            && !allowed(p, RELAY_TRIAL_MS).contains(&Permission::Relay)
            && last
                .iter()
                .any(|c| c.finding.as_deref() == Some(diagnose::ELSEWHERE))
            && !needs
                .iter()
                .any(|n| n.permission == Some(Permission::Relay))
        {
            needs.push(Need {
                permission: Some(Permission::Relay),
                what: Permission::Relay.explain().to_string(),
            });
        }

        let dur = || t0.elapsed().as_millis() as u64;
        if let Some((j, c, cs, d)) = best {
            // Verified: only now does it replace what was there.
            let changed = p.native.is_some() || p.verified.as_ref().is_some_and(|v| v.spec != c.spec)
                    // Two robots can have the same settings here.
                    || p.source_domain().is_some_and(|d| d != f.robot.effective_domain())
                    || p.source_container().is_some_and(|c| {
                        c != f.robot.container.as_ref().map(|x| x.name.as_str())
                    });
            let old = p.verified.as_ref().map(|v| v.spec.clone());
            if changed || p.made() != p.asked() {
                p.remember();
            }
            p.made = Some(p.asked());
            self.store.write_env(&at.id, "", &c.spec)?;
            p.native = None;
            p.verified = Some(Verified {
                spec: c.spec.clone(),
                at_ms: now_ms(),
                limits: c.limits.clone(),
                robot: c.spec.relay.then(|| c.robot_env(&f)).flatten(),
                robot_arch: c.spec.relay.then(|| arch(&f)).flatten(),
            });
            p.made_in = Some(container_name(&f));
            if p.commands() && !o.background {
                // A person connects, and nothing was uncertain.
                p.commands_for = Some(p.made_with());
                p.commands_host = at.host.clone();
                p.commands_ok = true;
            }
            // Only what a person just allowed is stored, never by the daemon
            // and never in place of an end they chose.
            if c.spec.relay && !o.background && o.allow.contains(&Permission::Relay) {
                let end = now_ms() + RELAY_GRANT_MS;
                let longer = p.policy.allow.contains(&Permission::Relay)
                    && p.policy
                        .until
                        .get(Permission::Relay.name())
                        .is_none_or(|t| *t > end);
                if !longer {
                    p.grant(Permission::Relay, Some(end));
                }
            }
            if mode.is_some() && !c.spec.relay {
                self.relay_ended(p)?;
            }
            let (granted, until) = (p.policy.granted(now_ms()), p.policy.until.clone());
            for a in &mut p.applied {
                if c.actions.contains(&a.action) && !a.committed {
                    a.committed = true;
                    let perm = a.action.permission();
                    a.until = until
                        .get(perm.name())
                        .copied()
                        .filter(|_| granted.contains(&perm));
                }
            }
            let mut now = diagnose::static_causes(&f, Some(&c.spec));
            now.extend(cs);
            let checks = diagnose::checks(&f, Some(&c.spec), &now, Some(&d));
            // Keep what was repaired, for the report; it no longer blocks.
            let mut causes = causes;
            causes.retain(|x| !now.iter().any(|n| n.code == x.code && n.side == x.side));
            causes.iter_mut().for_each(|c| c.blocking = false);
            causes.extend(now);
            let mut summary = j.summary;
            if !j.limits.is_empty() {
                summary = format!("{summary}; limits: {}", j.limits.join("; "));
            }
            if let Some(old) = old.filter(|x| x.domain != c.spec.domain) {
                self.forget_graph(&old);
            }
            if changed || !o.background {
                self.forget_graph(&c.spec);
            }
            let direct = !c.spec.relay;
            let out = Outcome {
                device: at.id.clone(),
                state: j.state,
                summary,
                causes,
                checks,
                attempts,
                needs: vec![],
                ends: Some(ends(&f, Some(&c.spec))),
                env_file: self.env_file(&at.id, true),
                flow: Some(d.flow()),
                restart: if c.spec.relay {
                    vec![]
                } else {
                    running(&f, &c.spec, &self.store.dir(&at.id)?)
                },
                environment: Some(c.spec),
                duration_ms: dur(),
            };
            return Ok(opened(out, relayed && direct));
        }

        if let Some(own) = fallback {
            return self
                .keep_own(at, p, &f, t0, causes, attempts, own)
                .map(|o| opened(o, relayed));
        }

        if mode.is_some() {
            let more = last_d.iter().flat_map(|d| diagnose::locators(&f, d));
            last.extend(more);
            last.extend(diagnose::competing_interfaces(&f));
        }
        let mut all = causes;
        for c in &last {
            if !all.iter().any(|x| x.code == c.code && x.side == c.side) {
                all.push(c.clone());
            }
        }
        let checks = diagnose::checks(&f, None, &all, None);
        let (state, summary) = if let Some(q) = &robot_must {
            self.offer_robot_env(at, p, q, &allowed(p, 0), &mut needs)?;
            if attempts
                .iter()
                .any(|a| a.result == AttemptResult::NotAllowed)
                && resort
            {
                needs.push(Need {
                    permission: Some(Permission::Relay),
                    what: Permission::Relay.explain().to_string(),
                });
            }
            (
                State::ActionRequired,
                format!("the network and this computer are ready, but {}'s running nodes cannot be reached with their current settings; start them with the environment below (LabLink restarts nothing)", at.id),
            )
        } else {
            let tried = attempts.iter().any(|a| a.result == AttemptResult::Failed);
            if last_d.is_some() {
                // Installed or fetched meanwhile: it did run here.
                all.retain(|c| c.code != Code::RosMissingHere);
            }
            if cfg!(target_os = "macos") && held_back(&f, &last) {
                needs.push(Need {
                    permission: None,
                    what: "If macOS asks whether LabLink may find devices on local networks, choose Allow, then connect again. Until you answer, macOS holds back the ROS that LabLink starts. The setting is in System Settings, Privacy & Security, Local Network.".into(),
                });
            }
            needs.extend(advice(&all));
            // What the last attempt still ran into says more than what the
            // user's own environment had wrong.
            let lead = last
                .iter()
                .find(|c| c.blocking && c.code != Code::NoDelivery)
                .or_else(|| all.iter().find(|c| c.blocking))
                .map(|c| c.summary.clone());
            // The path works; only a restart of the robot's nodes is left.
            let nodes = all
                .iter()
                .any(|c| c.code == Code::GraphHidden && c.blocking);
            let state = if needs.iter().any(|n| n.permission.is_some()) || !tried || nodes {
                State::ActionRequired
            } else {
                State::Failed
            };
            let lead = lead.unwrap_or_else(|| "no environment led to a verified connection".into());
            (state, lead)
        };
        let mut lead = summary;
        if relay && !relay_runs {
            let what = plan::relay_lacks(&f);
            if !ways.dds {
                lead = what.clone();
            }
            needs.push(Need {
                permission: None,
                what,
            });
        }
        if mode.is_some_and(|m| !m.allows_relay()) && plan::relay_possible(&all, true) {
            lead = format!(
                "{lead}; nothing else was used, because the transport is set to `{}`",
                p.requested.name()
            );
        }
        if mode.is_some_and(|m| !m.allows_relay()) && plan::relay_possible(&all, true) && relay_runs
        {
            needs.push(Need {
                permission: None,
                what: format!("Or carry topics through SSH, which works here: `lablink ros connect {} --mode relay --allow relay`. It is a relay, not DDS: topics, and only the services and actions you name with --call.", at.id),
            });
        }
        if p.requested.limited {
            lead = format!(
                "{lead}; native DDS was not used, because {}",
                p.limit_text()
            );
        } else if mode == Some(Mode::Auto)
            && needs
                .iter()
                .any(|n| n.permission == Some(Permission::Relay))
        {
            lead = format!(
                "{lead}; a relay through SSH may be the way around it, and that needs your permission: `lablink ros connect {} --mode auto --allow relay`",
                at.id
            );
        }
        let summary = lead;
        let env = p.verified.as_ref().map(|v| v.spec.clone());
        Ok(Outcome {
            device: at.id.clone(),
            state,
            summary,
            causes: all,
            checks,
            attempts,
            needs,
            ends: Some(ends(&f, env.as_ref())),
            env_file: self.env_file(&at.id, env.is_some()),
            flow: last_flow,
            restart: vec![],
            environment: env,
            duration_ms: dur(),
        })
    }

    /// A connection that the requested transport does not allow is put
    /// aside before anything else happens, and its relay has ended when this
    /// returns: whatever comes next, it is not carried on in secret.
    fn leave(&self, at: &Located, p: &mut Profile) -> Result<(), EngineError> {
        if p.contradicts() {
            self.say("Putting the connection over another transport aside");
            let old = p.verified.as_ref().map(|v| v.spec.clone());
            p.remember();
            p.verified = None;
            p.native = None;
            p.flow = None;
            p.state = State::Unverified;
            p.summary = "the transport was changed".into();
            self.store.clear_env(&at.id)?;
            self.store.save(p)?;
            if let Some(old) = old {
                self.forget_graph(&old);
            }
        }
        if p.requested.mode.is_some_and(|m| !m.allows_relay()) {
            self.relay_ended(p)?;
        }
        Ok(())
    }

    /// Returns when no process of a relay for this connection is left, in
    /// this program or any other, and none can start: whoever runs one holds
    /// its lock, and asks the stored connection again once it has it.
    fn relay_ended(&self, p: &Profile) -> Result<(), EngineError> {
        let ended = || -> Result<bool, EngineError> {
            // A daemon of an earlier version knows no lock, but reports.
            let up = self
                .store
                .relay_status(&p.device)
                .is_some_and(|s| s.is_up(&s.key, now_ms()));
            Ok(!up && self.store.relay_lock(&p.device)?.is_some())
        };
        // Saved first: from here on no relay may start for it.
        self.store.save(p)?;
        if ended()? {
            return Ok(());
        }
        self.say("Waiting for the relay to end");
        let t0 = Instant::now();
        while !ended()? {
            if t0.elapsed() > RELAY_START || self.cancelled() {
                return Err("the relay of this connection did not end, so nothing else was started: two ways to the robot at once could deliver a command twice".into());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(())
    }

    /// The transport can be changed for a device or for all while a connect
    /// runs, and what is asked for now is what counts.
    fn still_wanted(&self, p: &Profile, relay: bool) -> Result<(), String> {
        let now = self.store.settings()?.requested(p);
        if crate::transport::permits(&now, relay) {
            return Ok(());
        }
        Err(format!(
            "the transport was set to `{}` meanwhile",
            now.name()
        ))
    }

    /// Test the user's own environment. `Err`: why it was not.
    #[allow(clippy::type_complexity)]
    fn try_own(
        &self,
        f: &Facts,
        p: &Profile,
        causes: &[Cause],
        allowed: &[Permission],
    ) -> Result<(QueryEnv, Judged, Vec<Cause>, Option<Delivery>), String> {
        // Settings of this computer that exclude every message. All others
        // are tested: LabLink's reading of a configuration can be wrong.
        const CERTAIN: [Code; 6] = [
            Code::DomainMismatch,
            Code::DomainInvalid,
            Code::LocalhostOnly,
            Code::DiscoveryRange,
            Code::SharedMemoryOnly,
            Code::RmwNotInstalled,
        ];
        let fatal = plan::fatal(causes);
        // How each side names a discovery server is no proof of which one it
        // is, so that alone is tested.
        if let Some(c) = fatal.iter().find(|c| c.code != Code::DiscoveryServer) {
            return Err(format!("not tested: {}", c.summary));
        }
        if let Some(c) = causes
            .iter()
            .find(|c| c.blocking && c.side != Side::Robot && CERTAIN.contains(&c.code))
        {
            return Err(format!("not tested: {}", c.summary));
        }
        let q = own_env(f).ok_or("no ROS 2 environment of your own on this computer")?;
        q.validate()?;
        whole(&q, f)?;
        let robot = f.robot_env().ok_or("the robot's ROS cannot be tested")?;
        if f.robot_distro() != Some(q.distro.as_str()) {
            if plan::crashes_robot(&q.distro, &f.here.effective_rmw(), f.robot_distro()) {
                return Err("not tested: programs of your ROS 2 installation can crash the robot's Cyclone DDS nodes".into());
            }
            if !allowed.contains(&Permission::CrossDistro) {
                return Err("not tested: your ROS 2 distribution is not the robot's, and joining its domain needs the cross-distro permission".into());
            }
        }
        let (j, c, d) = self.test_own(f, &q, &robot, &p.watch, causes);
        Ok((q, j, c, d))
    }

    /// The user's own environment is the connection. Nothing is written but
    /// the record of it.
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn keep_own(
        &self,
        at: &Located,
        p: &mut Profile,
        f: &Facts,
        t0: Instant,
        mut causes: Vec<Cause>,
        attempts: Vec<Attempt>,
        (env, j, found, d): (QueryEnv, Judged, Vec<Cause>, Option<Delivery>),
    ) -> Result<Outcome, EngineError> {
        let old = p.verified.as_ref().map(|v| v.spec.clone());
        if p.verified.is_some() || p.made() != p.asked() {
            p.remember();
        }
        p.made = Some(p.asked());
        let path = f.path.as_ref().ok_or("no network path")?;
        p.verified = None;
        p.made_in = Some(container_name(f));
        p.native = Some(Native {
            env,
            at_ms: now_ms(),
            interface: path.here_interface.clone(),
            address: path.here_address,
            limits: j.limits.clone(),
        });
        self.relay_ended(p)?;
        self.store.clear_env(&at.id)?;
        if let Some(old) = old {
            self.forget_graph(&old);
        }
        causes.iter_mut().for_each(|c| c.blocking = false);
        causes.extend(found);
        let checks = diagnose::checks(f, None, &causes, d.as_ref());
        // A firewall rule lets the user's own programs through as well: it
        // stays, and it is not passed over.
        let rests: Vec<String> = p
            .applied
            .iter()
            .filter(|a| !a.action.on_robot())
            .map(|a| a.action.describe())
            .collect();
        let mut summary = format!(
            "your own ROS environment reaches {} in both directions; {}",
            at.id,
            if rests.is_empty() {
                "LabLink changed nothing".into()
            } else {
                format!("it needs what you allowed before: {}", rests.join("; "))
            }
        );
        if !j.limits.is_empty() {
            summary = format!("{summary}; limits: {}", j.limits.join("; "));
        }
        Ok(Outcome {
            device: at.id.clone(),
            state: j.state,
            summary,
            causes,
            checks,
            attempts,
            needs: vec![],
            ends: Some(ends(f, None)),
            environment: None,
            env_file: None,
            flow: d.as_ref().map(Delivery::flow),
            restart: vec![],
            duration_ms: t0.elapsed().as_millis() as u64,
        })
    }

    // ---- look without changing -----------------------------------------------

    /// What `connect` would try, in order, with every file. Sends no ROS
    /// message and writes nothing.
    pub fn preview(&self, at: &Located) -> Result<Vec<Proposal>, EngineError> {
        let p = self.store.load_or_new(&at.id)?;
        let f = self.facts(at).map_err(|e| e.to_string())?;
        let causes = diagnose::static_causes(&f, None);
        self.proposals(&p, &f, &causes)
    }

    fn proposals(
        &self,
        p: &Profile,
        f: &Facts,
        causes: &[Cause],
    ) -> Result<Vec<Proposal>, EngineError> {
        let ways = Ways::of(p, false, false);
        if !ways.dds {
            return Ok(vec![]);
        }
        let containers = f
            .robot_distro()
            .map(|d| self.containers(d))
            .unwrap_or_default();
        let servers = p.requested.mode.and_then(|_| plan::joinable_servers(f));
        let dir = self.store.dir(&p.device)?;
        let list = plan::candidates(f, causes, &containers, &p.overlays, servers.as_deref());
        Ok(list
            .into_iter()
            .take(MAX_ATTEMPTS)
            .map(|c| Proposal {
                environment: c.spec.describe(),
                files: c
                    .spec
                    .files(&dir)
                    .into_iter()
                    .map(|(n, t)| (dir.join(n).display().to_string(), t))
                    .collect(),
                changes: c.actions.iter().map(Action::describe).collect(),
                robot_file: c.robot_change.as_ref().map(plan::robot_env_file),
                restart: running(f, &c.spec, &dir),
                needs: c.needs,
                spec: c.spec,
            })
            .collect())
    }

    /// Examine both ends. The user's own environment is tested whatever the
    /// connection uses, and so is LabLink's when there is one. Stores
    /// nothing: the connection stays as it is.
    pub fn doctor(&self, at: &Located) -> Result<Diagnosis, EngineError> {
        let _lock = self.lock(&at.id)?;
        let t0 = Instant::now();
        let p = self.store.load_or_new(&at.id)?;
        let f = self.facts_as(at, As::Session).map_err(|e| match e {
            RemoteError::Mismatch(m) => format!("identity mismatch, nothing was run: {m}"),
            e => format!("ROS was not evaluated: {e}"),
        })?;
        let mut causes = diagnose::static_causes(&f, None);
        let allowed = p.policy.granted(now_ms());
        let mut seen: Vec<Delivery> = vec![];
        let mut native = Tested::default();
        match self.try_own(&f, &p, &causes, &allowed) {
            Err(why) => native.why = why,
            Ok((_, j, cs, d)) => {
                native = Tested {
                    tested: true,
                    works: j.state.works(),
                    why: j.summary,
                    flow: d.as_ref().map(Delivery::flow),
                };
                causes.extend(cs);
                seen.extend(d);
            }
        }
        let mut managed = None;
        let dir = self.store.dir(&at.id)?;
        if let Some(v) = p.verified.as_ref().filter(|v| {
            !v.spec.relay
                && !p.contradicts()
                && !plan::forbidden(&v.spec, f.robot_distro())
                && (f.robot_distro() == Some(v.spec.distro.as_str())
                    || allowed.contains(&Permission::CrossDistro))
        }) {
            let indexed = !v.spec.multicast && v.spec.cyclone();
            if let Some(robot) = plan::robot_probe_env(&f, indexed) {
                let trial = Trial {
                    spec: &v.spec,
                    dir: &dir,
                    robot: &robot,
                    indexed,
                    restart: false,
                    limits: &v.limits,
                    watch: &p.watch,
                    send: &p.send,
                    relay: None,
                };
                let (j, cs, d) = self.verify(&f, &trial);
                managed = Some(Tested {
                    tested: true,
                    works: j.state.works(),
                    why: j.summary,
                    flow: d.as_ref().map(Delivery::flow),
                });
                for c in cs {
                    if !causes.iter().any(|x| x.summary == c.summary) {
                        causes.push(c);
                    }
                }
                seen.extend(d);
            }
        }
        if native.works {
            // It works in spite of them.
            causes.iter_mut().for_each(|c| c.blocking = false);
        } else {
            for d in &seen {
                for c in diagnose::locators(&f, d) {
                    if !causes.iter().any(|x| x.summary == c.summary) {
                        causes.push(c);
                    }
                }
            }
        }
        causes.extend(diagnose::competing_interfaces(&f));
        let mut buffers = diagnose::receive_buffers(&f);
        buffers.iter_mut().for_each(|c| c.blocking &= !native.works);
        causes.extend(buffers);
        causes.sort_by_key(|c| !c.blocking);
        let healthy = native.works || managed.as_ref().is_some_and(|m| m.works);
        let summary = match (&native, &managed) {
            (n, _) if n.works => "native DDS works in your own environment".to_string(),
            (_, Some(m)) if m.works => {
                "native DDS works in the environment LabLink configured, not in your own".into()
            }
            _ => causes
                .iter()
                .find(|c| c.blocking)
                .map(|c| c.summary.clone())
                .unwrap_or_else(|| format!("native DDS was not shown to work: {}", native.why)),
        };
        let proposals = if healthy {
            vec![]
        } else {
            let before = diagnose::static_causes(&f, None);
            self.proposals(&p, &f, &before)?
        };
        Ok(Diagnosis {
            device: at.id.clone(),
            healthy,
            summary,
            native,
            managed,
            remedies: causes.iter().map(diagnose::remedy).collect(),
            checks: diagnose::checks(&f, None, &causes, seen.last()),
            causes,
            ends: Some(ends(&f, None)),
            proposals,
            duration_ms: t0.elapsed().as_millis() as u64,
        })
    }

    /// Measure the connection in use, or with `own` the user's environment
    /// without LabLink. Changes nothing.
    pub fn benchmark(
        &self,
        at: &Located,
        load: &probe::Load,
        own: bool,
    ) -> Result<(String, serde_json::Value, serde_json::Value), EngineError> {
        load.validate()?;
        let _lock = self.lock(&at.id)?;
        let p = self.store.load_or_new(&at.id)?;
        if p.contradicts() && !own {
            return Err(
                "the connection does not match the requested transport; connect first".into(),
            );
        }
        let f = self.facts(at).map_err(|e| e.to_string())?;
        let why = |e: ProbeError| e.to_string();
        let say = "Measuring; do not judge the network by anything else meanwhile";
        let iface = f.path.as_ref().map_or("", |p| p.here_interface.as_str());
        let v = p.verified.as_ref().filter(|_| !own);
        if v.is_none() && p.native.is_none() && !own {
            return Err(
                "nothing is connected; connect first, or measure your own environment (--own)"
                    .into(),
            );
        }
        let Some(v) = v else {
            let robot = f.robot_env().ok_or("the robot's ROS cannot be tested")?;
            let q = p
                .native
                .as_ref()
                .filter(|_| !own)
                .map(|n| n.env.clone())
                .or_else(|| own_env(&f))
                .ok_or("no ROS 2 environment of your own on this computer")?;
            let rmw = q
                .rmw
                .clone()
                .unwrap_or_else(|| crate::env::default_rmw(Some(&q.distro)).into());
            if plan::crashes_robot(&q.distro, &rmw, f.robot_distro()) {
                return Err("programs of your ROS 2 installation can crash the robot's Cyclone DDS nodes; nothing was started".into());
            }
            if f.robot_distro() != Some(q.distro.as_str())
                && !p
                    .policy
                    .granted(now_ms())
                    .contains(&Permission::CrossDistro)
            {
                return Err("your ROS 2 distribution is not the robot's; joining its domain needs the stored permission cross-distro".into());
            }
            if own || p.native.is_none() {
                whole(&q, &f)?;
            }
            self.say(say);
            let r = probe::run_bench(
                self.here,
                self.robot,
                &at.id,
                &HereEnv::AsIs(&q),
                &robot,
                iface,
                load,
            );
            return r.map_err(why).map(|(a, b)| ("native-dds".into(), a, b));
        };
        if v.spec.relay && !self.store.relay_up(&p, now_ms()) {
            return Err("the relay is not running".into());
        }
        if plan::forbidden(&v.spec, f.robot_distro()) {
            return Err(
                "programs of this environment can crash the robot's nodes; connect again".into(),
            );
        }
        let robot =
            plan::robot_probe_env(&f, !v.spec.multicast && v.spec.cyclone() && !v.spec.relay)
                .ok_or("the robot's ROS cannot be tested")?;
        let dir = self.store.dir(&at.id)?;
        self.say(say);
        let name = match (v.spec.relay, p.requested.mode) {
            (true, _) => "relay",
            (_, Some(Mode::Dds | Mode::Auto)) => "managed-dds",
            _ => "direct",
        };
        let env = HereEnv::Managed(&v.spec, &dir);
        let r = probe::run_bench(self.here, self.robot, &at.id, &env, &robot, iface, load);
        r.map_err(why).map(|(a, b)| (name.into(), a, b))
    }

    /// Go back to the connection before the last change: its transport and
    /// its environment, byte for byte. It is not called working until a
    /// check has shown it.
    pub fn restore(&self, at: &Located) -> Result<Profile, EngineError> {
        let _lock = self.lock(&at.id)?;
        let mut p = self.open(at)?;
        p.requested = self.store.settings()?.requested(&p);
        if p.back_is_barred() {
            return Err(format!("the connection before this was a relay, and `{}` is in force, which never uses one, so it was not taken up. To use the relay: lablink ros connect {} --mode relay --allow relay", p.requested.name(), at.id));
        }
        if p.back_is_unlimited() {
            return Err(format!(
                "the connection before this was a direct one, so it was not taken up: {}",
                p.limit_text()
            ));
        }
        if p.only_asked() {
            // The step back is to the connection that is still here, not to
            // the one before it.
            p.remember();
            p.made = Some(p.asked());
        }
        if p.commands() {
            // Where the step back leads, below: to what is here, or before it.
            let mut back = p.clone();
            if let Some(o) = p.previous.as_ref().filter(|_| !p.only_asked()) {
                (back.verified, back.native) = (o.verified.clone(), o.native.clone());
            }
            if back.made_with() != p.target() {
                return Err(format!("it leads to another ROS system on {0} than the one that what may be sent was named for, so it was not taken up; `lablink ros connect {0} --send none --call none` first", at.id));
            }
        }
        let own = |p: &Profile| p.mode.is_none_or(|m| m.allows_relay());
        let (strict, own_strict) = (!crate::transport::permits(&p.requested, true), !own(&p));
        let Some(old) = p.previous.take() else {
            return Err("nothing to go back to: this connection was not changed since it was made (`lablink ros disconnect` undoes it as a whole)".into());
        };
        let Previous {
            mode,
            prefer_relay,
            verified,
            native,
            changes,
            source,
            made_in,
        } = *old;
        let left = p.verified.as_ref().map(|v| v.spec.clone());
        p.remember();
        (p.mode, p.prefer_relay) = (mode, prefer_relay);
        (p.source, p.made_in) = (source, made_in);
        p.made = Some(p.asked());
        (p.verified, p.native) = (verified, native);
        p.requested = self.store.settings()?.requested(&p);
        p.flow = None;
        p.state = State::Unverified;
        p.summary = "the previous configuration is back; not tested yet".into();
        // The earlier setting may allow what the one that is left did not.
        // A repair in the background must not use that by itself.
        if (strict && crate::transport::permits(&p.requested, true) || own_strict && own(&p))
            && p.policy.allow.contains(&Permission::Relay)
        {
            p.withdraw(Permission::Relay);
            p.summary.push_str(
                "; the permission for the relay was withdrawn, `--allow relay` gives it again",
            );
        }
        // First the relay, in case the one that is left was one.
        self.store.save(&p)?;
        if p.relay().is_none() {
            self.relay_ended(&p)?;
        }
        if let Some(left) = left {
            self.forget_graph(&left);
        }
        match &p.verified {
            Some(v) => {
                self.store.write_env(&at.id, "", &v.spec)?;
                self.forget_graph(&v.spec);
            }
            None => self.store.clear_env(&at.id)?,
        }
        // Outside LabLink's files, too: what came later goes, and what is
        // missing now is said. Adding it again is a matter of permission.
        let log = self.undo(at, &mut p, |x| {
            !x.action.on_robot() && !changes.contains(&x.action)
        })?;
        let open: Vec<String> = log
            .iter()
            .filter(|l| l.starts_with("NOT"))
            .cloned()
            .collect();
        let missing: Vec<String> = changes
            .iter()
            .filter(|a| !p.applied.iter().any(|x| x.action == **a))
            .map(|a| format!("it also rested on this change, which is not in effect: {}; `lablink ros connect {} --allow {}` makes it again", a.describe(), at.id, a.permission().name()))
            .collect();
        for m in open.iter().chain(&missing) {
            p.summary = format!("{}; {m}", p.summary);
        }
        let _ = self.store.settle_claim(&at.id);
        p.record("rollback", "back to the previous configuration");
        self.store.save(&p)?;
        Ok(p)
    }

    /// One candidate: apply, verify, and undo unless it works.
    #[allow(clippy::type_complexity)]
    fn attempt(
        &self,
        at: &Located,
        f: &Facts,
        p: &mut Profile,
        c: &Candidate,
        sub: &str,
    ) -> Result<(Judged, Vec<Cause>, Option<Delivery>, Attempt), EngineError> {
        let failed = |why: String| Judged {
            state: State::Failed,
            limits: vec![],
            summary: why,
        };
        c.spec.validate()?;
        let Some(robot) = c.robot_env(f) else {
            return Err("the robot's environment is unknown".into());
        };
        if c.needs.contains(&Permission::Download) {
            if let Err(e) = self.build_image(&c.spec) {
                let a = attempt(c, AttemptResult::Failed, e.clone());
                return Ok((failed(e), vec![], None, a));
            }
        }
        self.still_wanted(p, c.spec.relay)?;
        if c.spec.relay {
            if let Err(e) = self.keys(&at.id, &c.spec) {
                let a = attempt(c, AttemptResult::Failed, e.clone());
                return Ok((failed(e), vec![], None, a));
            }
        }
        let dir = self.store.write_env(&at.id, sub, &c.spec)?;
        for a in &c.actions {
            if let Err(e) = self.apply(at, p, a) {
                let rolled_back = self.rollback(at, p)?;
                let mut x = attempt(c, AttemptResult::Failed, e.clone());
                x.rolled_back = rolled_back;
                return Ok((failed(e), vec![], None, x));
            }
        }
        // Kept until the messages were judged; the daemon runs its own.
        let relay = if c.spec.relay {
            match self.start_relay(at, p, &c.spec, (&robot, arch(f)), &dir) {
                Ok(s) => s,
                Err(e) => {
                    let a = attempt(c, AttemptResult::Failed, e.clone());
                    return Ok((failed(e), vec![], None, a));
                }
            }
        } else {
            None
        };
        let trial = Trial {
            spec: &c.spec,
            dir: &dir,
            robot: &robot,
            indexed: c.probe_index,
            restart: c.robot_change.is_some(),
            limits: &c.limits,
            watch: &p.watch,
            send: &p.send,
            relay: relay.as_ref().map(|(s, _, _)| &**s),
        };
        let (j, causes, d) = self.verify(f, &trial);
        let result = match (j.state.works(), c.robot_change.is_some()) {
            (false, _) => AttemptResult::Failed,
            (true, true) => AttemptResult::RobotMustChange,
            (true, false) => AttemptResult::Verified,
        };
        let mut a = attempt(c, result, j.summary.clone());
        if a.result != AttemptResult::Verified {
            a.rolled_back = self.rollback(at, p)?;
        }
        Ok((j, causes, d, a))
    }

    /// The keys of the relay's local ROS domain. Kept while the connection
    /// is, so that programs that run stay in it over a repair.
    fn keys(&self, id: &str, spec: &EnvSpec) -> Result<(), String> {
        if self.store.has_keys(id, spec.domain) {
            return Ok(());
        }
        self.say("Making the keys of the local ROS domain");
        let dir = self.store.private_dir(id)?;
        let script = spec.wrap(
            &dir,
            &crate::keys::make_script(spec),
            &format!("lablink-ros-keys-{}", probe::token()),
        );
        let out = self
            .here
            .run("", &script, Duration::from_secs(75))
            .map_err(|e| e.to_string())?;
        self.store
            .write_keys(id, spec.domain, &crate::keys::parse(&out)?)
    }

    fn start_relay(
        &self,
        at: &Located,
        p: &Profile,
        spec: &EnvSpec,
        (robot, robot_arch): (&QueryEnv, Option<String>),
        dir: &Path,
    ) -> Result<Option<Trialed>, String> {
        // What is not verified yet carries no command: only test messages, and
        // the robot's topics. The daemon's relay does, once this is stored.
        let plan = Plan {
            spec: spec.clone(),
            robot: robot.clone(),
            send: vec![],
            call: vec![],
            shape: p.shape.clone(),
            robot_arch: robot_arch.clone(),
            host: vec![],
        };
        let real = Plan {
            send: p.send.clone(),
            call: p.call.clone(),
            host: p.commands_host.clone(),
            ..plan.clone()
        };
        let running = |now| {
            self.store
                .relay_status(&at.id)
                .filter(|s| s.is_up(&s.key, now))
        };
        if running(now_ms()).is_some_and(|s| s.key == real.key()) {
            // The daemon's own is exactly this one: test that.
            return Ok(None);
        }
        self.say("Starting a relay through the SSH session");
        let hold = self.store.hold_relay(&at.id)?;
        let t0 = Instant::now();
        while running(now_ms()).is_some() {
            if t0.elapsed() > RELAY_START || self.cancelled() {
                return Err("the relay that is running did not stop".into());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        // Its processes may outlive its last report.
        let lock = loop {
            if let Some(l) = self.store.relay_lock(&at.id)? {
                break l;
            }
            if t0.elapsed() > RELAY_START || self.cancelled() {
                return Err("the relay that is running did not stop".into());
            }
            std::thread::sleep(Duration::from_millis(100));
        };
        // Asked again before every start, and while it comes up: the setting
        // can be changed without waiting for this connect.
        let start = || {
            self.still_wanted(p, true)?;
            self.relay.start(&at.id, &plan, dir)
        };
        let t0 = Instant::now();
        let mut tries = 0;
        let mut s = start()?;
        while !s.status().up {
            self.still_wanted(p, true)?;
            if let Some(e) = s.ended() {
                let dropped = e
                    .split("; ")
                    .filter_map(|x| x.strip_prefix("robot: "))
                    .any(lablink_ssh::dropped_before_login);
                tries += 1;
                if !dropped || tries > 4 {
                    return Err(format!("the relay ended: {e}"));
                }
                drop(s);
                std::thread::sleep(lablink_ssh::next_try(tries));
                s = start()?;
            }
            if t0.elapsed() > RELAY_START || self.cancelled() {
                return Err("the relay did not come up in time".into());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(Some((s, hold, lock)))
    }

    /// After a connect, whatever came of it: claim only the domains that
    /// the stored connection uses.
    fn settled<T>(&self, id: &str, r: Result<T, EngineError>) -> Result<T, EngineError> {
        let s = self.store.settle_claim(id);
        let v = r?;
        s?;
        Ok(v)
    }

    fn build_image(&self, spec: &EnvSpec) -> Result<(), String> {
        if let Runtime::Prefix { managed: true, .. } = &spec.runtime {
            let stop = || self.cancelled();
            return crate::managed::Home::default()
                .install(&spec.distro, &|m| self.say(m), &stop)
                .map(|_| ());
        }
        let Runtime::Container { engine, image } = &spec.runtime else {
            return Ok(());
        };
        if *image != plan::managed_image(&spec.distro) {
            return Ok(());
        }
        self.say(
            "Downloading and building the isolated ROS environment (this can take several minutes)",
        );
        let s = format!(
            "printf '%s' {} | timeout --foreground {} {engine} build -t {image} - 2>&1 | tail -n 5\n{engine} image inspect {image} >/dev/null 2>&1 && echo @@ok\n",
            lablink_ssh::shell_quote(&plan::managed_dockerfile(&spec.distro)),
            BUILD_LIMIT.as_secs()
        );
        let out = self
            .here
            .run("", &s, BUILD_LIMIT + Duration::from_secs(30))
            .map_err(|e| e.to_string())?;
        if out.lines().any(|l| l == "@@ok") {
            Ok(())
        } else {
            Err(format!(
                "the container image could not be built: {}",
                out.lines().last().unwrap_or("no output")
            ))
        }
    }

    // ---- changes outside LabLink's files -------------------------------------

    fn run_action(&self, at: &Located, a: &Action, script: &str) -> Result<String, String> {
        let t = Duration::from_secs(30);
        let out = if a.on_robot() {
            self.robot.run(&at.id, script, t)
        } else {
            self.here.run("", script, t)
        }
        .map_err(|e| e.to_string())?;
        if out.lines().any(|l| l == "@@ok") {
            Ok(out)
        } else {
            Err(out
                .lines()
                .rfind(|l| !l.trim().is_empty() && !l.starts_with("@@"))
                .unwrap_or("no confirmation")
                .to_string())
        }
    }

    fn present(&self, at: &Located, a: &Action) -> Result<bool, String> {
        let out = self.run_action(at, a, &a.scripts()?.query)?;
        Ok(out.lines().any(|l| l == "@@present"))
    }

    fn apply(&self, at: &Located, p: &mut Profile, a: &Action) -> Result<(), String> {
        let fail = |e: String| format!("could not {}: {e}", a.describe());
        // Looking first needs the same privileges, so a missing one is
        // found before anything is recorded or changed.
        if self.present(at, a).map_err(fail)? {
            return Ok(());
        }
        self.say(&format!("Applying: {}", a.describe()));
        // On record before it happens: if LabLink dies now, the next run
        // undoes it. A committed change that got lost starts over.
        p.applied.retain(|x| x.action != *a);
        p.applied.push(Applied {
            action: a.clone(),
            committed: false,
            at_ms: now_ms(),
            until: None,
        });
        self.store.save(p)?;
        self.run_action(at, a, &a.scripts()?.apply)
            .map(|_| ())
            .map_err(fail)
    }

    /// Undo every change that no verified connection uses. A change that
    /// cannot be undone stays on record and is reported.
    fn rollback(&self, at: &Located, p: &mut Profile) -> Result<Vec<String>, EngineError> {
        self.undo(at, p, |x| !x.committed)
    }

    fn undo(
        &self,
        at: &Located,
        p: &mut Profile,
        which: impl Fn(&Applied) -> bool,
    ) -> Result<Vec<String>, EngineError> {
        let mut log = Vec::new();
        let mut keep = Vec::new();
        for x in std::mem::take(&mut p.applied) {
            let hands_off = self.unattended && x.action.permission() == Permission::Firewall;
            if !which(&x) || hands_off {
                keep.push(x);
                continue;
            }
            let r = match self.present(at, &x.action) {
                Ok(false) => continue,
                Ok(true) => x
                    .action
                    .scripts()
                    .and_then(|s| self.run_action(at, &x.action, &s.undo)),
                Err(e) => Err(e),
            };
            match r {
                Ok(_) => log.push(format!("undone: {}", x.action.describe())),
                Err(e) => {
                    log.push(format!("NOT undone: {}: {e}", x.action.describe()));
                    keep.push(x);
                }
            }
        }
        p.applied = keep;
        if !log.is_empty() {
            log.iter().for_each(|l| self.say(l));
            p.record("rollback", log.join("; "));
        }
        self.store.save(p)?;
        Ok(log)
    }

    /// The environment the robot's nodes need: written there when allowed,
    /// shown otherwise. Never used by anything until the user does.
    fn offer_robot_env(
        &self,
        at: &Located,
        p: &mut Profile,
        q: &QueryEnv,
        allow: &[Permission],
        needs: &mut Vec<Need>,
    ) -> Result<(), EngineError> {
        needs.clear();
        let content = plan::robot_env_file(q);
        // A name of its own: other computers may connect to the same robot.
        let old = p.applied.iter().find_map(|x| match &x.action {
            Action::RobotEnvFile { name, .. } => Some(name.clone()),
            _ => None,
        });
        let name = old.unwrap_or_else(|| format!("connection-{}.sh", &probe::token()[..8]));
        let source = format!("source ~/.local/state/lablink/ros-env/{name}");
        let a = Action::RobotEnvFile {
            name,
            content: content.clone(),
        };
        if allow.contains(&Permission::RobotEnv) {
            // Ours with other content: replace it.
            self.undo(at, p, |x| x.action.on_robot() && x.action != a)?;
            match self.apply(at, p, &a) {
                Ok(()) => {
                    p.applied
                        .iter_mut()
                        .for_each(|x| x.committed |= x.action == a);
                    self.store.save(p)?;
                    needs.push(Need {
                        permission: None,
                        what: format!("on the robot, when it is safe to restart its nodes: `{source}` before starting them, then run `lablink ros connect` again"),
                    });
                    return Ok(());
                }
                Err(e) => {
                    self.rollback(at, p)?;
                    needs.push(Need {
                        permission: None,
                        what: e,
                    });
                }
            }
        }
        needs.push(Need {
            permission: Some(Permission::RobotEnv),
            what: a.describe(),
        });
        needs.push(Need {
            permission: None,
            what: format!("or set this yourself before starting the robot's nodes:\n{content}"),
        });
        Ok(())
    }

    // ---- profile -------------------------------------------------------------

    /// The connection's profile, after undoing whatever an interrupted
    /// repair left behind.
    fn open(&self, at: &Located) -> Result<Profile, EngineError> {
        let mut p = self.store.load_or_new(&at.id)?;
        self.no_open_way_round(&p)?;
        if p.applied.iter().any(|a| !a.committed) {
            self.say("Undoing an interrupted repair");
            self.rollback(at, &mut p)?;
        }
        let now = now_ms();
        let over = |a: &Applied| a.until.is_some_and(|t| t <= now);
        if p.applied.iter().any(over) {
            self.say("Undoing a change whose permission has ended");
            self.undo(at, &mut p, over)?;
        }
        Ok(p)
    }

    /// Commands are limited now, and the files of a direct connection from
    /// before would let a program that reads them send anything.
    fn no_open_way_round(&self, p: &Profile) -> Result<(), EngineError> {
        if p.requested.limited && p.verified.as_ref().is_some_and(|v| !v.spec.relay) {
            self.store.clear_env(&p.device)?;
        }
        Ok(())
    }

    fn finish(&self, p: &mut Profile, o: &Outcome, event: &str) -> Result<(), EngineError> {
        p.state = o.state;
        p.summary = o.summary.clone();
        p.causes = o.causes.clone();
        p.checks = o.checks.clone();
        p.needs = o.needs.clone();
        p.ends = o.ends.clone();
        p.flow = o.flow;
        p.checked_ms = Some(now_ms());
        if o.state.works() {
            p.retry = Default::default();
            if let Some(v) = p.verified.as_mut() {
                v.at_ms = now_ms();
            }
            if let Some(n) = p.native.as_mut() {
                n.at_ms = now_ms();
            }
        }
        p.record(event, o.summary.clone());
        self.store.save(p)
    }

    fn env_file(&self, id: &str, exists: bool) -> Option<String> {
        let d = self.store.dir(id).ok().filter(|_| exists)?;
        Some(d.join("env.sh").display().to_string())
    }

    /// Change the stored settings of a connection.
    pub fn configure(
        &self,
        at: &Located,
        change: impl FnOnce(&mut Profile) -> Result<(), String>,
    ) -> Result<Profile, EngineError> {
        let _lock = self.lock(&at.id)?;
        let mut p = self.store.load_or_new(&at.id)?;
        // Fixed before the setting changes.
        p.made = Some(p.made());
        let (mode, send, call) = (p.mode, p.send.clone(), p.call.clone());
        let before = p.clone();
        (p.named_send, p.named_call, p.named_source) = (false, false, false);
        change(&mut p)?;
        p.name_commands(&before, &at.host)?;
        p.requested = self.store.settings()?.requested(&p);
        if p.watch.len() > 5 || !p.watch.iter().all(|t| valid_topic(t)) {
            return Err("at most 5 topics, each an absolute ROS name such as /camera/image".into());
        }
        if p.send.len() > 20 || !p.send.iter().all(|t| valid_topic(t)) {
            return Err(
                "at most 20 topics to send, each an absolute ROS name such as /goal".into(),
            );
        }
        if p.call.len() > 20 || !p.call.iter().all(|t| valid_topic(t)) {
            return Err("at most 20 names to call, each an absolute ROS name such as /navigate_to_pose: letters, digits and underscores".into());
        }
        // Asked for in one breath, or against what is stored: nothing is
        // changed, and what runs now goes on.
        if (p.mode, &p.send, &p.call) != (mode, &send, &call) && p.requested.impossible() {
            return Err(format!(
                "`{}` was not set: {}",
                p.requested.name(),
                p.limit_text()
            ));
        }
        p.shape.validate(&p.send)?;
        if !p
            .overlays
            .iter()
            .all(|o| crate::env::valid_path(o) && o.ends_with("/setup.bash"))
        {
            return Err("an overlay is the absolute path of a workspace's setup.bash".into());
        }
        if !(60..=86_400).contains(&p.policy.verify_interval_s) {
            return Err("the verification interval must be 60 to 86400 seconds".into());
        }
        self.store.save(&p)?;
        self.no_open_way_round(&p)?;
        Ok(p)
    }

    /// Undo what no permission covers any more, now.
    pub fn settle(&self, at: &Located) -> Result<(), EngineError> {
        let _lock = self.lock(&at.id)?;
        if self.store.load(&at.id)?.is_some() {
            self.open(at)?;
        }
        Ok(())
    }

    /// Undo everything LabLink did for this connection and forget it.
    pub fn disconnect(&self, at: &Located) -> Result<Vec<String>, EngineError> {
        let _lock = self.lock(&at.id)?;
        let Some(mut p) = self.store.load(&at.id)? else {
            return Ok(vec![]);
        };
        let old = p.verified.as_ref().map(|v| v.spec.clone());
        let log = self.undo(at, &mut p, |_| true)?;
        if !p.applied.is_empty() {
            return Err(format!(
                "kept the connection, because not everything could be undone: {}",
                log.join("; ")
            ));
        }
        self.store.remove(&at.id)?;
        if let Some(old) = old {
            self.forget_graph(&old);
        }
        Ok(log)
    }

    /// The `ros2` command line keeps a helper for each domain that remembers
    /// the graph, with the keys and the DDS settings it was started with. After
    /// a connection was made, changed or removed it would go on showing the old
    /// one. Only this user's helper in the connection's domain here is ended;
    /// `ros2` starts another when it needs one. Never on the robot, and never
    /// a reason for a connection to fail.
    fn forget_graph(&self, spec: &EnvSpec) {
        if !spec.runtime.is_here() || spec.validate().is_err() {
            return;
        }
        let script = forget_script(spec);
        let _ = self.here.run("", &script, Duration::from_secs(15));
    }
}

/// Only this user's own helper counts. `ros2 daemon stop` asks whoever holds
/// the domain's port, so it runs only when that is ours; and the pattern does
/// not match the shell that looks for it.
fn forget_script(spec: &EnvSpec) -> String {
    let env = QueryEnv {
        root: spec.runtime.root().map(str::to_string),
        domain: Some(spec.domain),
        ..QueryEnv::new(&spec.distro)
    };
    if cfg!(target_os = "macos") {
        return format!(
            "cd /; pgrep -U \"$(id -u)\" -f -- '--name [r]os2-daemon --ros-domain-id {} ' >/dev/null && \
             timeout -k 2 10 bash --norc --noprofile -c {} >/dev/null 2>&1; echo {}\n",
            spec.domain,
            lablink_ssh::shell_quote(&format!("{}exec ros2 daemon stop", env.tool_prelude())),
            crate::script::END
        );
    }
    format!(
        "cd /; for d in /proc/[0-9]*; do [ -O \"$d\" ] || continue; \
         tr '\\0' ' ' < \"$d/cmdline\" 2>/dev/null | grep -q -- '--name [r]os2-daemon --ros-domain-id {} ' || continue; \
         timeout -k 2 10 bash --norc --noprofile -c {} >/dev/null 2>&1; break; done\necho {}\n",
        spec.domain,
        lablink_ssh::shell_quote(&format!("{}exec ros2 daemon stop", env.tool_prelude())),
        crate::script::END
    )
}

/// Ends the script where another person has an account on this computer, or
/// where accounts come from a directory and cannot be counted.
const UNLESS_SHARED: &str = concat!(
    "if grep -qE '^passwd:.*(sss|ldap|nis|winbind)' /etc/nsswitch.conf 2>/dev/null || ",
    "awk -F: -v me=\"$(id -u)\" '$3 >= 1000 && $3 < 65000 && $3 != me && $7 !~ /(nologin|false)$/ { f = 1 } END { exit !f }' /etc/passwd; ",
    "then echo @@ll:end@@; exit 0; fi\n"
);

/// The same on macOS, where people's accounts start at 501. Not knowing counts
/// as shared.
const UNLESS_SHARED_MAC: &str = "l=$(dscl . -list /Users UniqueID 2>/dev/null); if [ -z \"$l\" ] || dscl /Search -read / CSPSearchPath 2>/dev/null | grep -qE '/(LDAPv3|Active Directory)' || printf '%s\\n' \"$l\" | awk -v me=\"$(id -u)\" '$2 >= 501 && $2 != me && $1 !~ /^_/ { f = 1 } END { exit !f }'; then echo @@ll:end@@; exit 0; fi\n";

/// Start the `ros2` helper in a connection a person just made, and wait until
/// it knows the robot. Left to `ros2` itself, the first command starts it, and
/// one that follows at once is told that there are no topics. `here`: this
/// computer; the connection must be up.
///
/// The helper tells every account on this computer the names of the topics,
/// without any key. For a relay, whose keys keep other accounts out, LabLink
/// therefore starts none where somebody else may log in.
pub fn learn_graph(here: &dyn Remote, store: &Store, p: &Profile) {
    let (Ok(dir), Some(v)) = (store.dir(&p.device), &p.verified) else {
        return;
    };
    let env = v.spec.query_env(&dir);
    if !v.spec.runtime.is_here() || !p.state.works() || env.validate().is_err() {
        return;
    }
    // Two equal answers that name more than ROS's own topics; a robot
    // without any has nothing to wait for.
    let body = format!(
        "{}ros2 daemon start; old=; for i in 1 2 3 4 5 6 7 8 9 10; do \
         new=$(ros2 topic list 2>/dev/null | grep -vxF -e /rosout -e /parameter_events); \
         [ -n \"$new\" ] && [ \"$new\" = \"$old\" ] && break; old=$new; sleep 0.2; done",
        env.tool_prelude()
    );
    let guard = match v.spec.relay {
        true if cfg!(target_os = "macos") => UNLESS_SHARED_MAC,
        true => UNLESS_SHARED,
        false => "",
    };
    let script = format!(
        "{guard}cd /; timeout -k 2 12 bash --norc --noprofile -c {} >/dev/null 2>&1 </dev/null\necho {}\n",
        lablink_ssh::shell_quote(&body),
        crate::script::END
    );
    let _ = here.run("", &script, Duration::from_secs(16));
}

fn arch(f: &Facts) -> Option<String> {
    Some(f.robot.host.arch.clone()).filter(|a| !a.is_empty())
}

fn ends(f: &Facts, spec: Option<&EnvSpec>) -> Ends {
    let end = |i: &inspect::Inspection| End {
        distro: i.distro.clone(),
        rmw: i.effective_rmw(),
        nodes: i.processes.iter().filter(|p| p.is_node()).count() as u32,
        isolated: false,
    };
    let mut here = end(&f.here);
    if let Some(s) = spec {
        here.distro = Some(s.distro.clone());
        here.rmw = s.rmw.clone();
        here.isolated = !s.runtime.is_here();
    }
    Ends {
        here,
        robot: end(&f.robot),
        path: f.path.clone(),
        domain: f.robot.effective_domain(),
    }
}

/// `q` is all of the user's environment. Tested without a part of it, the
/// result would be about another one.
fn whole(q: &QueryEnv, f: &Facts) -> Result<(), String> {
    let lost = q.left_out(&f.here.effective);
    if lost.is_empty() {
        return Ok(());
    }
    Err(format!(
        "not tested: LabLink cannot use your setting of {} (a path with spaces, or ROS security?), and a test without it would say nothing about your environment",
        lost.join(", ")
    ))
}

/// The user's own ROS environment on this computer, when it has one.
fn own_env(f: &Facts) -> Option<QueryEnv> {
    let d = f
        .here
        .distro
        .as_deref()
        .filter(|d| f.here.distros.iter().any(|x| x.name == *d))?;
    let mut q = QueryEnv::from_env(d, &f.here.effective);
    q.root = f
        .here
        .distros
        .iter()
        .find(|x| x.name == d)
        .and_then(|x| x.prefix.clone());
    q.setup = f.here.installation().and_then(|x| x.setup.clone());
    q.super_client = f
        .here
        .effective
        .get("ROS_SUPER_CLIENT")
        .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");
    // Their own message packages, from their workspaces.
    q.prefixes = f.here.effective.prefixes();
    q.prefixes
        .retain(|p| !p.starts_with("/opt/ros/") && Some(p) != q.root.as_ref());
    Some(q)
}

fn own_attempt(result: AttemptResult, detail: String) -> Attempt {
    Attempt {
        environment: "your own ROS environment, as it is".into(),
        fixes: vec![],
        result,
        detail,
        rolled_back: vec![],
    }
}

/// ROS programs of the user that run here with other settings than `spec`.
/// A DDS configuration is read once, at the start.
fn running(f: &Facts, spec: &EnvSpec, dir: &Path) -> Vec<Running> {
    let want = spec.query_env(dir);
    let mut out: Vec<Running> = f
        .here
        .processes
        .iter()
        .filter(|p| p.is_node())
        .filter_map(|p| {
            let d = p.env.distro().unwrap_or(&spec.distro);
            let has = QueryEnv::from_env(d, &p.env);
            let rmw = has
                .rmw
                .clone()
                .unwrap_or_else(|| crate::env::default_rmw(Some(d)).into());
            let mut differs = vec![];
            for (what, differ) in [
                ("distribution", d != spec.distro),
                ("domain", has.domain.unwrap_or(0) != spec.domain),
                ("middleware", rmw != spec.rmw),
                (
                    "DDS configuration",
                    has.cyclone_uri != want.cyclone_uri
                        || has.fastdds_profile != want.fastdds_profile
                        || has.discovery_server != want.discovery_server,
                ),
            ] {
                if differ {
                    differs.push(what.to_string());
                }
            }
            (!differs.is_empty()).then(|| Running {
                pid: p.pid,
                name: p.node.clone().unwrap_or_else(|| p.comm.clone()),
                differs,
            })
        })
        .collect();
    out.truncate(50);
    out
}

fn attempt(c: &Candidate, result: AttemptResult, detail: String) -> Attempt {
    Attempt {
        environment: c.spec.describe(),
        fixes: c.fixes.clone(),
        result,
        detail,
        rolled_back: vec![],
    }
}

/// The last verified way to connect goes first, adapted to today's
/// addresses: the candidates are always built from current facts.
fn remembered_first(list: &mut [Candidate], old: &EnvSpec) {
    list.sort_by_key(|c| {
        !(c.spec.distro == old.distro
            && c.spec.runtime == old.runtime
            && c.spec.rmw == old.rmw
            && c.spec.multicast == old.multicast
            && c.spec.relay == old.relay)
    });
}

/// Causes that make a working connection a limited one.
fn limits_connection(c: &Cause) -> bool {
    matches!(
        c.code,
        Code::FragmentsLost
            | Code::LargeMessagesLost
            | Code::GraphHidden
            | Code::GraphBroken
            | Code::DistroMismatch
            | Code::RmwMismatch
            | Code::SharedDomain
            | Code::TypeDefinitionMismatch
            | Code::MissingMessageType
            | Code::TopicNotPublished
            | Code::TopicSilent
            | Code::QosIncompatible
            | Code::TypeNameMismatch
    )
}

/// The robot's nodes publish, but none of it is offered here.
fn topics_missing(f: &Facts, d: &Delivery, send: &[String]) -> Option<Cause> {
    let theirs: Vec<&str> = d
        .robot
        .topics
        .iter()
        .filter(|t| !["/rosout", "/parameter_events"].contains(&t.name.as_str()))
        // Hidden ones, those of actions above all, are not offered.
        .filter(|t| !t.name.contains("/_"))
        .filter(|t| !send.contains(&t.name))
        .filter(|t| t.pubs.iter().any(|p| !p.node.contains("/_lablink_")))
        .map(|t| t.name.as_str())
        .collect();
    let seen = theirs
        .iter()
        .any(|n| d.here.topics.iter().any(|t| t.name == *n));
    (!theirs.is_empty() && !seen).then(|| Cause {
        code: Code::GraphHidden,
        side: Side::Between,
        blocking: true,
        summary: format!(
            "test messages pass the relay, but none of {}'s topics is offered here",
            f.device
        ),
        evidence: theirs.iter().take(6).map(|t| t.to_string()).collect(),
        hint: None,
        finding: None,
    })
}

/// The state a delivery probe proves. `causes`: what the probe found.
fn judge(
    f: &Facts,
    spec: &EnvSpec,
    d: Option<&Delivery>,
    causes: &[Cause],
    indexed: bool,
    limits: &[String],
) -> Judged {
    let Some(d) = d.filter(|d| d.both_ways()) else {
        return broken(causes, "no message passed in both directions");
    };
    if causes.iter().any(|c| c.blocking) {
        return broken(causes, "");
    }
    let mut limits = limits.to_vec();
    if indexed && d.graph_visible().is_none() {
        // The probe listened on a well-known port, nodes will not: only
        // seeing nodes themselves shows that they are reachable.
        limits.push("the robot runs no ROS nodes yet; without multicast, its nodes are found only after LabLink checks again once they run".into());
    }
    if !spec.relay
        && d.graph_visible().is_none()
        && f.robot.processes.iter().any(|p| p.is_node())
        && !indexed
    {
        limits.push("the robot runs ROS nodes, but their names could not be read, so it is not known whether they are visible here".into());
    }
    limits.extend(
        causes
            .iter()
            .filter(|c| limits_connection(c))
            .map(|c| c.summary.clone()),
    );
    limits.dedup();
    let nodes = d.robot.real_nodes().len().max(d.expected.len());
    Judged {
        state: if limits.is_empty() {
            State::Connected
        } else {
            State::Limited
        },
        limits,
        summary: format!(
            "messages pass in both directions to {} ({}; {nodes} robot node(s)); {}",
            f.device,
            spec.describe(),
            d.live().describe()
        ),
    }
}

fn broken(causes: &[Cause], fallback: &str) -> Judged {
    let lead = causes.iter().find(|c| c.blocking);
    Judged {
        state: State::Failed,
        limits: vec![],
        summary: lead
            .map(|c| c.summary.clone())
            .unwrap_or_else(|| fallback.to_string()),
    }
}

/// The network lets the small probes through in both directions and ROS not:
/// on macOS that is what an unanswered question about the local network looks
/// like. No program can ask whether one is open.
fn held_back(f: &Facts, last: &[Cause]) -> bool {
    f.path.as_ref().is_some_and(|p| p.kind == PathKind::Lan)
        && f.net.as_ref().is_some_and(|n| n.unicast())
        && last.iter().any(|c| {
            matches!(
                c.code,
                Code::NoDelivery | Code::OneWayDelivery | Code::GraphHidden
            )
        })
}

/// What a person can do about the blocking causes.
fn advice(causes: &[Cause]) -> Vec<Need> {
    causes
        .iter()
        .filter(|c| c.blocking && c.side != Side::Here || c.code == Code::FirewallHere)
        .filter_map(|c| c.hint.clone())
        .map(|what| Need {
            permission: None,
            what,
        })
        .collect()
}

/// A limit that no permitted way can keep: nothing was tried.
fn refused(p: &Profile, at: &Located, t0: Instant) -> Outcome {
    Outcome {
        state: State::ActionRequired,
        summary: format!(
            "nothing was connected: the transport is set to `{}`, but {}",
            p.requested.name(),
            p.limit_text()
        ),
        ..unreachable(p, at, &RemoteError::Failed(String::new()), t0)
    }
}

/// Something may be sent, and it is not certain to whom. Before anything is
/// looked at: what is stored says so. Changes the profile only to answer what a
/// person says by connecting.
fn withheld(p: &mut Profile, at: &Located, background: bool) -> Option<String> {
    if !p.commands() {
        return None;
    }
    let what: Vec<&str> = p.send.iter().chain(&p.call).map(String::as_str).collect();
    let what = what.join(", ");
    let again = format!("name it again with `lablink ros connect {} --send TOPIC` (or `--call NAME`), or give it up with `--send none --call none`", at.id);
    if background {
        // By itself LabLink never decides where commands go.
        return (!p.established() || p.conflict() || !crate::same_host(&p.commands_host, &at.host)).then(|| format!("what may be sent ({what}) waits until you connect: it is not established for which ROS system it is"));
    }
    if at.host.is_empty() {
        return Some(format!("the host key of {} cannot be read, so it is not certain that it is the computer that what may be sent ({what}) is for", at.id));
    }
    if p.commands_for.is_none() {
        // Made by a version that did not note it: from here on this choice.
        p.commands_for = Some(p.source.clone());
        p.commands_host = at.host.clone();
    }
    if !crate::same_host(&p.commands_host, &at.host) {
        return Some(format!("{} has another host key than the computer that what may be sent ({what}) was permitted for; {again}", at.id));
    }
    p.conflict().then(|| {
        let c = p.target();
        format!("what may be sent ({what}) was permitted for {}, and another ROS system is chosen now; {again}", c.describe())
    })
}

/// Nothing was connected, and a person has to say something.
struct ActionNeeded(String);

impl From<String> for ActionNeeded {
    fn from(s: String) -> Self {
        ActionNeeded(s)
    }
}

impl ActionNeeded {
    fn outcome(self, p: &Profile, at: &Located, t0: Instant) -> Outcome {
        Outcome {
            state: State::ActionRequired,
            summary: match p.established() && crate::same_host(&p.commands_host, &at.host) {
                true => format!(
                    "nothing was changed, the connection to {} stays: {}",
                    p.target().describe(),
                    self.0
                ),
                false => format!("nothing was connected: {}", self.0),
            },
            needs: vec![Need {
                permission: None,
                what: self.0,
            }],
            ..unreachable(p, at, &RemoteError::Failed(String::new()), t0)
        }
    }
}

/// Several ROS systems run on that computer, or may run there, and it was not
/// said which one is meant.
fn ambiguous(p: &Profile, at: &Located, f: &Facts, there: String, t0: Instant) -> Outcome {
    let causes = diagnose::static_causes(f, None);
    Outcome {
        causes: causes
            .into_iter()
            .filter(|c| c.code == Code::NodesDisagree && c.side == Side::Robot)
            .collect(),
        ..ActionNeeded(format!(
            "on {0} {there}, and what you permitted to be sent could reach the wrong one; choose with `lablink ros connect {0} --domain N` and `--container NAME` (`none`: the computer's own ROS), together with `--send` or `--call`, in the app under Advanced connection settings",
            at.id
        ))
        .outcome(p, at, t0)
    }
}

/// The container the ROS system there runs in, or [`crate::store::HOST`].
fn container_name(f: &Facts) -> String {
    let c = f.robot.container.as_ref();
    c.map_or(crate::store::HOST, |c| &c.name).to_string()
}

/// A relay gave way to DDS because a person connected again: what that means
/// for commands is said, not left to be found out.
fn opened(mut o: Outcome, was_relay: bool) -> Outcome {
    if was_relay && o.state.works() {
        o.summary.push_str("; this replaces the relay, and unlike it does not limit what ROS programs here send to the robot (`--mode relay` keeps the relay)");
    }
    o
}

fn unreachable(p: &Profile, at: &Located, e: &RemoteError, t0: Instant) -> Outcome {
    let state = match e {
        RemoteError::Mismatch(_) => State::IdentityMismatch,
        _ => State::Unreachable,
    };
    Outcome {
        device: at.id.clone(),
        state,
        summary: format!("ROS was not evaluated: {e}"),
        causes: vec![],
        checks: vec![],
        attempts: vec![],
        needs: vec![],
        ends: p.ends.clone(),
        environment: p.verified.as_ref().map(|v| v.spec.clone()),
        env_file: None,
        flow: None,
        restart: vec![],
        duration_ms: t0.elapsed().as_millis() as u64,
    }
}

#[cfg(test)]
mod tests;
