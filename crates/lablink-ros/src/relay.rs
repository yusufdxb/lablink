//! ROS over the pinned SSH session, for machines that DDS cannot connect:
//! no route, a firewall that must stay as it is, a tailnet that only
//! carries TCP. Two hidden nodes, one per machine, exchange serialized
//! messages through the session's stdin and stdout ([`RELAY_PY`]). The two
//! processes are joined by their pipes, so nothing passes through LabLink.
//!
//! It keeps a process on the robot while it runs, so it needs
//! [`crate::plan::Permission::Relay`], and it ends when that ends.

use crate::helper::Helper;
use crate::script::QueryEnv;
use crate::spec::{EnvSpec, Runtime};
use lablink_core::ssh::shell_quote;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const RELAY_PY: &str = include_str!("py/relay.py");
/// Each end gives up after this long without a sign of the other.
pub const DEAD_S: u32 = 10;
/// A status older than this says nothing about the relay any more.
pub const STATUS_FRESH_MS: u64 = 15_000;
/// A session that just started subscribes to its topics within this time.
pub const SETUP_MS: u64 = 3_000;

/// What the local end reports, and what the daemon stores for clients.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Status {
    /// Which program runs here and which on the robot, as each says of
    /// itself: `native-cpp` or `python`.
    pub runtime: Option<String>,
    pub robot_runtime: Option<String>,
    /// Why the Python one runs where it does, when that was not asked for.
    pub fallbacks: Vec<String>,
    pub up: bool,
    pub rtt_ms: Option<u64>,
    /// Topics offered by the robot, and how many are listened to now.
    pub topics: u32,
    pub active: u32,
    /// Services that can be called here, those of actions included.
    pub services: u32,
    pub messages_in: u64,
    pub messages_out: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// Known to be lost, in either direction, wherever: `lost_before` this
    /// connection could read them, `lost_link` between the two computers.
    pub dropped: u64,
    pub lost_before: u64,
    pub lost_link: u64,
    /// Published on the other computer, which said so.
    pub delivered: u64,
    /// Refused because they arrived too late (part of `dropped`).
    pub lost_late: u64,
    /// Not lost, but not in order either; `duplicates` were not published.
    pub delayed: u64,
    pub reordered: u64,
    pub duplicates: u64,
    /// Messages, or occasions, whose fate cannot be known.
    pub unknown: u64,
    /// Why messages lost before LabLink could read them are not counted.
    pub uncounted: Vec<String>,
    /// Sessions that broke, and how long nothing was carried: what the robot
    /// published meanwhile is in no count.
    pub interruptions: u32,
    pub uncounted_ms: u64,
    /// Nothing is carried since then.
    pub down_ms: Option<u64>,
    pub missing_types: Vec<String>,
    /// Types the robot's end cannot load; their topics are not offered.
    pub missing_on_robot: Vec<String>,
    /// Types defined differently at the two ends; their topics are not carried.
    pub different_types: Vec<String>,
    /// What the link from the robot carries now.
    pub rate_bps: u64,
    /// Messages were dropped in the last two seconds: `rate_bps` is all the
    /// link can do.
    pub link_full: bool,
    /// By topic, the largest five.
    pub traffic_bps: BTreeMap<String, u64>,
    pub dropped_by: BTreeMap<String, u64>,
    /// Left out because of the user's own rate limits.
    pub thinned: u64,
    /// Meant for the robot: read here, published there, known not to be.
    pub commands_read: u64,
    pub commands_confirmed: u64,
    pub commands_lost: u64,
    /// Not answered yet; still so when the session ends: unknown.
    pub commands_pending: u64,
    pub commands_unknown: u64,
    /// Published for sure, neither read nor known to be lost yet.
    pub open: u64,
    /// Since the other end was last heard.
    pub silent_ms: u64,
    /// Why something asked for is not done.
    pub unsupported: Vec<String>,
    /// Not sent to the robot, because another relay publishes them here:
    /// one robot must not steer another.
    pub conflicts: Vec<String>,
    /// Filled in by the supervisor.
    pub key: String,
    pub restarts: u32,
    pub updated_ms: u64,
    pub since_ms: Option<u64>,
    pub error: Option<String>,
}

impl Status {
    pub fn is_up(&self, key: &str, now: u64) -> bool {
        self.up && self.key == key && now.saturating_sub(self.updated_ms) <= STATUS_FRESH_MS
    }

    /// Whether every message is accounted for, for a person. "None lost" is
    /// said only when it is known.
    pub fn accounting(&self) -> String {
        let mut open = vec![];
        if self.unknown > 0 {
            open.push(format!("{} or more of unknown fate", self.unknown));
        }
        if self.interruptions > 0 {
            open.push(format!(
                "not counted while interrupted ({} time(s), {:.0} s)",
                self.interruptions,
                self.uncounted_ms as f64 / 1e3
            ));
        }
        if self.commands_pending + self.open > 0 {
            open.push(format!(
                "{} not known yet",
                self.commands_pending + self.open
            ));
        }
        if let Some(t) = self.down_ms {
            open.push(format!(
                "nothing carried or counted for {:.0} s now",
                lablink_core::time::now_ms().saturating_sub(t) as f64 / 1e3
            ));
        }
        if !self.uncounted.is_empty() {
            open.push(format!(
                "losses before LabLink may be missing here ({})",
                self.uncounted.join("; ")
            ));
        }
        let known = format!("{} delivered, {} lost", self.delivered, self.dropped);
        match (open.is_empty(), self.dropped) {
            (true, 0) => format!("{} delivered, none lost", self.delivered),
            (true, _) => known,
            _ => format!("{known}, {}", open.join(", ")),
        }
    }

    /// Which programs carry the messages, and why not the compiled ones.
    pub fn programs(&self) -> String {
        let name = |r: &Option<String>| match r.as_deref() {
            Some("native-cpp") => "compiled",
            Some("python") => "Python",
            _ => "not known",
        };
        let mut s = format!(
            "{} here, {} on the robot",
            name(&self.runtime),
            name(&self.robot_runtime)
        );
        if !self.fallbacks.is_empty() {
            s.push_str(&format!(" ({})", self.fallbacks.join("; ")));
        }
        s
    }

    /// What a person should know about the link, most serious first.
    pub fn warnings(&self) -> Vec<String> {
        let mut out = vec![];
        if self.commands_lost > 0 {
            out.push(format!(
                "{} message(s) sent to the robot were NOT delivered (late, too many, or not of the type the robot has)",
                self.commands_lost
            ));
        }
        if self.commands_unknown > 0 {
            out.push(format!(
                "{} message(s) sent to the robot are UNCONFIRMED: they were under way when the connection broke, or their number is not known; they may or may not have been carried out, and are not sent again",
                self.commands_unknown
            ));
        }
        if self.link_full {
            let top = |m: &BTreeMap<String, u64>| {
                m.iter().max_by_key(|(_, n)| **n).map(|(t, _)| t.clone())
            };
            let what = top(&self.traffic_bps)
                .map(|t| format!(", most of it {t}"))
                .unwrap_or_default();
            out.push(format!(
                "the link is full at {:.1} Mbit/s{what}: messages are being dropped; limit topics with --rate TOPIC=HZ, or a camera with --jpeg TOPIC",
                self.rate_bps as f64 / 1e6
            ));
        }
        out.extend(self.unsupported.iter().cloned());
        out
    }
}

/// The counts of a connection over all its sessions.
#[derive(Debug, Default)]
pub struct Counts {
    sum: Status,
    down: Option<u64>,
}

impl Counts {
    /// Go on from what the relay before it wrote, of this daemon or of an
    /// earlier one: restarted, updated, killed or with another plan, what
    /// was published meanwhile must not go unsaid. `ros disconnect` removes
    /// the file.
    pub fn resume(old: Option<Status>) -> Self {
        let Some(old) = old else {
            return Self::default();
        };
        let mut c = Self::default();
        c.end(&old, old.updated_ms);
        c.sum.interruptions = old.interruptions;
        c.sum.uncounted_ms = old.uncounted_ms;
        c.down = c.down.or(old.down_ms);
        c
    }

    /// A session works again, for so long that the topics are subscribed.
    pub fn up(&mut self, now: u64) {
        if let Some(t) = self.down.take() {
            self.sum.interruptions += 1;
            self.sum.uncounted_ms += now.saturating_sub(t);
        }
    }

    /// A session ended; `last` is what it said at the end. What was still on
    /// its way to the robot may have arrived or not. Returns how many.
    pub fn end(&mut self, last: &Status, now: u64) -> u64 {
        let mut s = self.with(last.clone());
        s.unknown += last.commands_pending + last.open;
        s.open = 0;
        s.commands_unknown += last.commands_pending;
        s.commands_pending = 0;
        self.sum = s;
        if last.up {
            // Its last report may be older than its end.
            // One that ended before it was counted belongs to the same gap.
            let t = now.min(last.updated_ms.max(1));
            self.down.get_or_insert(t.saturating_sub(last.silent_ms));
        }
        last.commands_pending
    }

    /// `s` of the current session, and what came before it.
    pub fn with(&self, mut s: Status) -> Status {
        let a = &self.sum;
        for (x, y) in [
            (&mut s.dropped, a.dropped),
            (&mut s.lost_before, a.lost_before),
            (&mut s.lost_link, a.lost_link),
            (&mut s.lost_late, a.lost_late),
            (&mut s.delivered, a.delivered),
            (&mut s.delayed, a.delayed),
            (&mut s.reordered, a.reordered),
            (&mut s.duplicates, a.duplicates),
            (&mut s.unknown, a.unknown),
            (&mut s.thinned, a.thinned),
            (&mut s.commands_read, a.commands_read),
            (&mut s.commands_confirmed, a.commands_confirmed),
            (&mut s.commands_lost, a.commands_lost),
            (&mut s.commands_unknown, a.commands_unknown),
        ] {
            *x += y;
        }
        s.down_ms = self.down;
        s.interruptions = a.interruptions;
        s.uncounted_ms = a.uncounted_ms;
        if s.uncounted.is_empty() {
            s.uncounted = a.uncounted.clone();
        }
        s
    }
}

/// Also what a connection made by an earlier development version gets: its
/// relay's local end was open to other computers.
const NO_KEYS: &str = "the keys of its local ROS domain are missing, so it is not started: connect again with `lablink ros connect`";

/// Everything a relay is started from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub spec: EnvSpec,
    /// The robot nodes' own environment.
    pub robot: QueryEnv,
    /// Topics carried from here to the robot, as named by the user.
    pub send: Vec<String>,
    /// Services, actions and nodes (their parameters) programs here may call.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub call: Vec<String>,
    #[serde(default)]
    pub shape: Shape,
    /// The robot's processor, as `uname -m` says it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub robot_arch: Option<String>,
    /// With commands: the keys of the computer they were permitted for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host: Vec<String>,
}

/// What the user asked to save on the link. It concerns only what the robot
/// sends; nothing meant for the robot is ever thinned or changed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Shape {
    /// At most this many messages per 1000 seconds, by topic.
    pub rates_mhz: BTreeMap<String, u32>,
    /// Cameras that are offered as JPEG too, as `<topic>/compressed`.
    pub jpeg: Vec<String>,
}

impl Shape {
    pub fn is_empty(&self) -> bool {
        self.rates_mhz.is_empty() && self.jpeg.is_empty()
    }

    /// `send`: topics to the robot, which must stay as they are.
    pub fn validate(&self, send: &[String]) -> Result<(), String> {
        use crate::script::valid_topic;
        for t in self.rates_mhz.keys().chain(&self.jpeg) {
            if !valid_topic(t) {
                return Err(format!("'{t}' is not an absolute ROS topic name"));
            }
            if send.contains(t) {
                return Err(format!(
                    "{t} is sent to the robot: LabLink never thins or changes what you send"
                ));
            }
        }
        if self.rates_mhz.len() > 20 || self.jpeg.len() > 5 {
            return Err("at most 20 rate limits and 5 JPEG topics".into());
        }
        if !self
            .rates_mhz
            .values()
            .all(|r| (100..=1_000_000).contains(r))
        {
            return Err("a rate limit is 0.1 to 1000 messages per second".into());
        }
        Ok(())
    }

    /// For a person: `/scan at most 5 Hz`.
    pub fn describe(&self) -> Vec<String> {
        self.rates_mhz
            .iter()
            .map(|(t, r)| format!("{t} at most {} Hz", f64::from(*r) / 1000.0))
            .chain(self.jpeg.iter().map(|t| format!("{t}/compressed added")))
            .collect()
    }
}

impl Plan {
    /// Identifies the plan, so a status can be matched to it.
    pub fn key(&self) -> String {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        serde_json::to_string(self).unwrap_or_default().hash(&mut h);
        format!("{:016x}", h.finish())
    }

    /// Which compiled programs can run here and on the robot, or why not.
    fn helpers(&self) -> Programs {
        if !self.shape.is_empty() {
            let why = "--rate and --jpeg need the Python relay";
            return Programs {
                here: Err(why.into()),
                robot: Err(why.into()),
            };
        }
        let find = crate::helper::find;
        Programs {
            here: crate::helper::find_here(&self.spec),
            robot: find(&self.robot.distro, self.robot_arch.as_deref()),
        }
    }

    fn config(&self, side: &str, hex: &str) -> Result<String, String> {
        if let Some(t) = self
            .send
            .iter()
            .chain(&self.call)
            .find(|t| !crate::script::valid_topic(t))
        {
            return Err(format!("invalid name '{t}'"));
        }
        self.shape.validate(&self.send)?;
        let rates: BTreeMap<&String, f64> = self
            .shape
            .rates_mhz
            .iter()
            .map(|(t, r)| (t, f64::from(*r) / 1000.0))
            .collect();
        // `node`: what an inspection knows LabLink's own programs by.
        let cfg = json!({"side": side, "hex": hex, "send": self.send, "call": self.call, "dead_s": DEAD_S,
                         "rates": rates, "jpeg": self.shape.jpeg, "node": "_lablink_relay_",
                         // Linux ends it with its parent; elsewhere it looks.
                         "parent": if side == "here" && !cfg!(target_os = "linux") { std::process::id() } else { 0 }});
        Ok(shell_quote(&cfg.to_string()))
    }

    /// `native`: `bash` that becomes the compiled relay, or goes on.
    fn script(
        env: &QueryEnv,
        prelude: &str,
        first: &str,
        native: &str,
        cfg: &str,
    ) -> Result<String, String> {
        env.validate()?;
        let body = format!(
            "{first}{prelude}{native}exec python3 -c {} {cfg}",
            shell_quote(RELAY_PY)
        );
        Ok(format!(
            "cd /; exec bash --norc --noprofile -c {}",
            shell_quote(&body)
        ))
    }

    /// The robot's end, as an sh script for the SSH session.
    fn robot_script(&self, p: &Programs) -> Result<String, String> {
        let cfg = self.config("robot", &crate::probe::token())?;
        let native = match &p.robot {
            Ok(h) => h.exec_from_stdin(&cfg),
            Err(why) => crate::helper::fallback(why),
        };
        // As the robot's own programs: `--jpeg` may need a package of its user.
        let s = Self::script(&self.robot, &self.robot.prelude(), "", &native, &cfg)?;
        Ok(match &self.robot.container {
            Some(c) => c.wrap(&s),
            None => s,
        })
    }

    /// This computer's end, as a program with arguments. It first writes the
    /// robot's program into the session, when the robot expects one.
    fn local_command(&self, dir: &Path, p: &Programs) -> Result<Vec<String>, String> {
        self.spec.validate()?;
        if let Some(root) = self.spec.runtime.root() {
            crate::managed::trusted_prefix(Path::new(root))?;
        }
        let hex = crate::probe::token();
        let cfg = self.config("here", &hex)?;
        let container = matches!(self.spec.runtime, Runtime::Container { .. });
        let mut mounts = vec![];
        let mut at = |h: &Helper, inside: &str| {
            if !container {
                return h.path.display().to_string();
            }
            mounts.extend(crate::spec::read_only(
                &h.path.display().to_string(),
                inside,
            ));
            inside.to_string()
        };
        let first = match &p.robot {
            Ok(h) => format!(
                "cat {} || exit 5; ",
                shell_quote(&at(h, "/lablink-relay-robot"))
            ),
            Err(_) => String::new(),
        };
        let native = match &p.here {
            Ok(h) => h.exec_here(&at(h, "/lablink-relay-here"), &cfg),
            Err(why) => crate::helper::fallback(why),
        };
        let mut env = self.spec.query_env(dir);
        if !self.spec.cyclone() {
            env.fastdds_profile = Some(dir.join(crate::spec::RELAY_PROFILE).display().to_string());
        }
        let s = Self::script(&env, &env.tool_prelude(), &first, &native, &cfg)?;
        let sh = vec!["sh".to_string(), "-c".into(), s];
        if !container {
            return Ok(sh);
        }
        let mut c = self
            .spec
            .container_command(dir, &format!("lablink-ros-relay-{hex}"), sh);
        // After `<engine> run`: it handles what the robot sends.
        mounts.push("--memory=1g".into());
        c.splice(2..2, mounts);
        Ok(c)
    }
}

/// See [`Plan::helpers`].
struct Programs {
    here: Result<Helper, String>,
    robot: Result<Helper, String>,
}

/// A running relay. Dropping it stops both ends.
pub trait Session: Send {
    fn status(&self) -> Status;
    /// Why it ended, once it did.
    fn ended(&mut self) -> Option<String>;
}

/// Starts relays. Tests use a fake. A session must not outlive the thread
/// that started it: its processes end with that thread (`PR_SET_PDEATHSIG`).
pub trait Relay: Sync {
    fn start(&self, device: &str, plan: &Plan, dir: &Path) -> Result<Box<dyn Session>, String>;
}

/// Over the daemon-resolved, pinned-key SSH path.
pub struct SshRelay<'a> {
    pub client: &'a lablink_core::client::Client,
}

struct Running {
    ssh: Child,
    local: Child,
    status: Arc<Mutex<Status>>,
    ends: Arc<Mutex<Vec<String>>>,
}

impl Relay for SshRelay<'_> {
    fn start(&self, device: &str, plan: &Plan, dir: &Path) -> Result<Box<dyn Session>, String> {
        if !(plan.send.is_empty() && plan.call.is_empty()) {
            let now = crate::host_keys(self.client, device);
            if !crate::same_host(&plan.host, &now) {
                return Err(crate::OTHER_HOST.into());
            }
        }
        let programs = plan.helpers();
        let (ssh_bin, ssh_args) = lablink_core::doctor::pinned_stream_command(
            self.client,
            device,
            &plan.robot_script(&programs)?,
        )
        .map_err(|e| e.to_string())?;
        if !crate::keys::complete(&dir.join(crate::spec::KEYS)) {
            return Err(NO_KEYS.into());
        }
        let local = plan.local_command(dir, &programs)?;
        let run = |bin: &str, args: &[String]| {
            let mut c = lablink_core::program::command(bin)?;
            c.args(args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .process_group(0);
            // A daemon that is killed must not leave a relay behind: beside
            // the next one it would send every command twice.
            // SAFETY: prctl is async-signal-safe and touches only the child.
            #[cfg(target_os = "linux")]
            unsafe {
                c.pre_exec(|| {
                    libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
                    Ok(())
                });
            }
            Ok::<Command, std::io::Error>(c)
        };
        let fail = |e: std::io::Error| format!("cannot start the relay: {e}");
        let mut l = run(&local[0], &local[1..])
            .and_then(|mut c| c.stdin(Stdio::piped()).spawn())
            .map_err(fail)?;
        // ssh reads what the local end writes, and writes what it reads.
        let (Some(to_local), Some(from_local)) = (l.stdin.take(), l.stdout.take()) else {
            stop(&mut l);
            return Err("cannot start the relay: no pipes".into());
        };
        let mut s = match run(&ssh_bin, &ssh_args).and_then(|mut c| {
            c.stdin(Stdio::from(from_local))
                .stdout(Stdio::from(to_local))
                .spawn()
        }) {
            Ok(s) => s,
            Err(e) => {
                stop(&mut l);
                return Err(fail(e));
            }
        };
        let status = Arc::new(Mutex::new(Status::default()));
        let ends = Arc::new(Mutex::new(Vec::new()));
        listen(l.stderr.take(), "here", &status, &ends);
        listen(s.stderr.take(), "robot", &status, &ends);
        Ok(Box::new(Running {
            ssh: s,
            local: l,
            status,
            ends,
        }))
    }
}

/// Follow one end's stderr: status lines, the reason it ended, and the last
/// other line in case it dies without one.
fn listen<R: Read + Send + 'static>(
    r: Option<R>,
    side: &'static str,
    status: &Arc<Mutex<Status>>,
    ends: &Arc<Mutex<Vec<String>>>,
) {
    let Some(r) = r else { return };
    let (status, ends) = (status.clone(), ends.clone());
    std::thread::spawn(move || {
        let mut last = String::new();
        let mut r = BufReader::new(r);
        loop {
            let mut line = Vec::new();
            // The robot's text: never read an endless line into memory.
            match r.by_ref().take(64 * 1024).read_until(b'\n', &mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
            let line = String::from_utf8_lossy(&line);
            let line = line.trim();
            if let Some(j) = line.strip_prefix("@@relay ").filter(|_| side == "here") {
                if let Ok(mut s) = serde_json::from_str::<Status>(j) {
                    s.updated_ms = lablink_core::time::now_ms();
                    let mut now = status.lock().unwrap_or_else(|p| p.into_inner());
                    s.fallbacks = std::mem::take(&mut now.fallbacks);
                    *now = s;
                }
            } else if let Some(why) = line.strip_prefix("@@relay-fallback ") {
                let mut now = status.lock().unwrap_or_else(|p| p.into_inner());
                if now.fallbacks.len() < 4 {
                    let why: String = why.chars().take(300).collect();
                    now.fallbacks
                        .push(format!("{side}: {}", lablink_core::printable(&why)));
                }
            } else if let Some(j) = line.strip_prefix("@@relay-end ") {
                last = serde_json::from_str::<String>(j).unwrap_or_default();
                break;
            } else if !line.is_empty() {
                last = line.chars().take(300).collect();
            }
        }
        ends.lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(format!("{side}: {last}"));
    });
}

fn stop(c: &mut Child) {
    let pid = c.id() as i32;
    // SAFETY: signals to the process group created for this child, which
    // is not reaped yet, so the id cannot belong to anything else.
    unsafe { libc::kill(-pid, libc::SIGTERM) };
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(3) {
        if !matches!(c.try_wait(), Ok(None)) {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    // SAFETY: as above.
    unsafe { libc::kill(-pid, libc::SIGKILL) };
    let _ = c.wait();
}

impl Session for Running {
    fn status(&self) -> Status {
        self.status
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn ended(&mut self) -> Option<String> {
        let done =
            !matches!(self.ssh.try_wait(), Ok(None)) || !matches!(self.local.try_wait(), Ok(None));
        if !done {
            return None;
        }
        // Both ends say why, and this one gives its last count: without the
        // other end it ends by itself.
        let t = Instant::now();
        while t.elapsed() < Duration::from_secs(3)
            && !self
                .ends
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .iter()
                .any(|e| e.starts_with("here"))
        {
            std::thread::sleep(Duration::from_millis(20));
        }
        std::thread::sleep(Duration::from_millis(100));
        let e = self.ends.lock().unwrap_or_else(|p| p.into_inner());
        Some(if e.is_empty() {
            "the relay ended".into()
        } else {
            e.join("; ")
        })
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        // The robot's end sees its input close and exits by itself. Waited
        // for: what is still on the way may be a command. Longer than a
        // command is valid (STALE_S), so none is carried out after this.
        stop(&mut self.local);
        let t = Instant::now();
        while t.elapsed() < Duration::from_millis(1500) && matches!(self.ssh.try_wait(), Ok(None)) {
            std::thread::sleep(Duration::from_millis(10));
        }
        stop(&mut self.ssh);
    }
}

/// Seconds before restart `n` (from 0): quick at first, never a storm.
pub fn backoff(n: u32) -> Duration {
    Duration::from_secs([1, 2, 5, 10, 20, 30][(n as usize).min(5)])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan() -> Plan {
        let mut spec = crate::spec::tests::spec();
        spec.relay = true;
        spec.rmw = crate::spec::RELAY_RMW.into();
        Plan {
            spec,
            robot: QueryEnv::new("humble"),
            send: vec!["/from_ws".into()],
            call: vec![],
            host: vec![],
            shape: Shape::default(),
            robot_arch: Some("aarch64".into()),
        }
    }

    fn robot(p: &Plan) -> Result<String, String> {
        p.robot_script(&p.helpers())
    }

    #[test]
    fn what_is_sent_to_the_robot_is_never_thinned() {
        let mut p = plan();
        p.shape.rates_mhz.insert("/scan".into(), 5000);
        p.shape.jpeg.push("/camera/image_raw".into());
        assert!(robot(&p).unwrap().contains("\"/scan\":5.0"));
        assert_eq!(p.shape.describe()[0], "/scan at most 5 Hz");
        p.shape.rates_mhz.insert("/from_ws".into(), 5000);
        assert!(robot(&p).unwrap_err().contains("never thins"));
        for (t, r) in [("/a b", 5000), ("/a", 0), ("/a", 2_000_000)] {
            let mut s = Shape::default();
            s.rates_mhz.insert(t.into(), r);
            assert!(s.validate(&[]).is_err());
        }
    }

    #[test]
    fn a_full_link_and_lost_commands_are_said() {
        let mut s = Status::default();
        assert!(s.warnings().is_empty());
        s.link_full = true;
        s.rate_bps = 24_000_000;
        s.traffic_bps = [("/camera".to_string(), 20), ("/scan".to_string(), 1)].into();
        s.commands_lost = 3;
        let w = s.warnings();
        assert!(w[0].contains("3 message(s) sent to the robot were NOT delivered"));
        assert!(w[1].contains("24.0 Mbit/s, most of it /camera"));
    }

    #[test]
    fn none_lost_is_said_only_when_it_is_known() {
        let mut s = Status {
            delivered: 7,
            ..Default::default()
        };
        assert_eq!(s.accounting(), "7 delivered, none lost");
        for f in [
            (|s| s.unknown = 1) as fn(&mut Status),
            |s| s.interruptions = 1,
            |s| s.commands_pending = 1,
            |s| s.open = 1,
            |s| s.down_ms = Some(1),
            |s| s.uncounted = vec!["robot: x".into()],
        ] {
            let mut t = s.clone();
            f(&mut t);
            assert!(!t.accounting().contains("none lost"), "{}", t.accounting());
        }
        s.dropped = 2;
        assert_eq!(s.accounting(), "7 delivered, 2 lost");
    }

    #[test]
    fn counts_go_on_over_sessions_and_what_was_under_way_is_unknown() {
        let mut c = Counts::default();
        c.up(1000);
        let one = Status {
            up: true,
            delivered: 10,
            dropped: 1,
            commands_read: 9,
            commands_confirmed: 5,
            commands_lost: 1,
            commands_pending: 3,
            silent_ms: 4000,
            updated_ms: 20_000,
            ..Default::default()
        };
        assert_eq!(c.with(one.clone()).interruptions, 0);
        assert_eq!(c.end(&one, 20_000), 3);
        // A start that failed is not another interruption.
        assert_eq!(c.end(&Status::default(), 25_000), 0);
        c.up(30_000);
        let s = c.with(Status {
            up: true,
            delivered: 2,
            commands_read: 2,
            commands_confirmed: 2,
            ..Default::default()
        });
        assert_eq!((s.delivered, s.dropped, s.unknown), (12, 1, 3));
        assert_eq!((s.interruptions, s.uncounted_ms), (1, 14_000));
        assert_eq!(
            s.commands_read,
            s.commands_confirmed + s.commands_lost + s.commands_unknown + s.commands_pending
        );
        assert!(s.warnings()[1].contains("3 message(s) sent to the robot are UNCONFIRMED"));
    }

    #[test]
    fn counts_outlive_the_daemon() {
        let old = Status {
            key: "k".into(),
            up: true,
            delivered: 50,
            dropped: 2,
            commands_pending: 1,
            silent_ms: 500,
            updated_ms: 100_000,
            interruptions: 1,
            uncounted_ms: 700,
            ..Default::default()
        };
        // Killed: it was up when it last wrote.
        let mut c = Counts::resume(Some(old.clone()));
        c.up(110_000);
        let s = c.with(Status::default());
        assert_eq!((s.delivered, s.dropped, s.commands_unknown), (50, 2, 1));
        assert_eq!((s.interruptions, s.uncounted_ms), (2, 11_200));
        // Ended in order: it wrote since when nothing is carried.
        let mut c = Counts::default();
        c.up(0);
        c.end(&old, 100_000);
        let wrote = Status {
            key: "k".into(),
            ..c.with(Status::default())
        };
        assert_eq!(wrote.down_ms, Some(99_500));
        let mut c = Counts::resume(Some(wrote));
        c.up(120_000);
        assert_eq!(c.with(Status::default()).uncounted_ms, 20_500);
        // Disconnected before: from zero.
        let c = Counts::resume(None);
        assert_eq!(c.with(Status::default()), Status::default());
    }

    #[test]
    fn the_robot_side_gets_only_named_topics() {
        let s = robot(&plan()).unwrap();
        assert!(s.contains("/from_ws") && s.starts_with("cd /; exec bash"));
        let mut p = plan();
        p.send = vec!["/a\"]; import os".into()];
        assert!(robot(&p).is_err());
        // The program itself never names a topic to publish on.
        for bad in [
            "cmd_vel",
            "create_client",
            "create_service",
            "daemon stop",
            "kill(",
        ] {
            assert!(!RELAY_PY.contains(bad), "{bad}");
        }
    }

    #[test]
    fn a_status_counts_only_for_its_plan_and_briefly() {
        let p = plan();
        let s = Status {
            up: true,
            key: p.key(),
            updated_ms: 1000,
            ..Default::default()
        };
        assert!(s.is_up(&p.key(), 2000));
        assert!(!s.is_up(&p.key(), 1001 + STATUS_FRESH_MS));
        let mut q = p.clone();
        q.robot.domain = Some(9);
        assert!(!s.is_up(&q.key(), 2000));
        assert_eq!(p.key(), plan().key(), "stable");
    }

    #[test]
    fn restarts_are_rate_limited() {
        assert_eq!(backoff(0), Duration::from_secs(1));
        assert_eq!(backoff(500), Duration::from_secs(30));
    }

    fn helper(name: &str) -> Result<Helper, String> {
        Ok(Helper {
            name: name.into(),
            path: format!("/usr/lib/lablink/{name}").into(),
            sha256: "ab".repeat(32),
            size: 4321,
        })
    }

    /// F2 of the qualification of 9d28aff: the robot's end was looked for on
    /// the robot, where nothing had put it, and nobody was told.
    #[test]
    fn the_robots_program_goes_first_through_the_session() {
        let mut p = plan();
        let both = Programs {
            here: helper("lablink-ros-relay-humble-x86_64"),
            robot: helper("lablink-ros-relay-humble-aarch64"),
        };
        let here = p.local_command(Path::new("/st"), &both).unwrap().join(" ");
        let cat = here.find("cat /usr/lib/lablink/lablink-ros-relay-humble-aarch64");
        assert!(cat.unwrap() < here.find("/opt/ros/humble/setup.bash").unwrap());
        let there = p.robot_script(&both).unwrap();
        assert!(there.contains("head -c 4321") && there.contains(&"ab".repeat(32)));
        assert!(there.contains("exec -a lablink-ros-relay-humble-aarch64"));
        // A container sees only what it is given.
        p.spec.runtime = Runtime::Container {
            engine: "docker".into(),
            image: "lablink-ros-env:humble".into(),
        };
        let c = p.local_command(Path::new("/st"), &both).unwrap();
        assert_eq!(c[1], "run");
        let j = c.join(" ");
        assert!(j.contains("-humble-aarch64,target=/lablink-relay-robot,readonly"));
        assert!(j.contains("-humble-x86_64,target=/lablink-relay-here,readonly"));
        assert!(j.contains("cat /lablink-relay-robot"));
        // Without one, nothing is written before the stream, and why is said.
        let none = Programs {
            here: helper("x"),
            robot: Err("no compiled relay for ROS 2 rolling on x86_64".into()),
        };
        let j = p.local_command(Path::new("/st"), &none).unwrap().join(" ");
        assert!(!j.contains("cat /"));
        let there = p.robot_script(&none).unwrap();
        assert!(!there.contains("head -c"));
        assert!(there.contains("@@relay-fallback no compiled relay for ROS 2 rolling"));
    }

    #[test]
    fn which_program_runs_is_said_with_the_reason() {
        let status = Arc::new(Mutex::new(Status::default()));
        let ends = Arc::new(Mutex::new(vec![]));
        let said = "@@relay-fallback it does not run here: x\n@@relay {\"runtime\":\"python\",\"robot_runtime\":\"native-cpp\",\"up\":true}\n@@relay {\"runtime\":\"python\",\"robot_runtime\":\"native-cpp\",\"up\":true}\n@@relay-end \"stopped\"\n";
        listen(Some(said.as_bytes()), "here", &status, &ends);
        let t = Instant::now();
        while ends.lock().unwrap().is_empty() && t.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            status.lock().unwrap().programs(),
            "Python here, compiled on the robot (here: it does not run here: x)"
        );
        assert!(Status::default().programs().starts_with("not known here"));
    }
}
