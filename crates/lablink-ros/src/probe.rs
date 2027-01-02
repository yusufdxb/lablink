//! What actually gets through. Two probes run on both machines at once:
//!
//! - [`run_net`]: plain UDP, no ROS: unicast, multicast and fragmented
//!   datagrams in the ROS domain's port range, plus ping;
//! - [`run_delivery`]: a ROS node on each side, each in the environment
//!   under test, exchanging nonces on topics of LabLink's own. Only this
//!   one can show that a connection works.
//!
//! Neither publishes on an existing topic. The delivery probe joins the
//! robot's domain as a hidden node for a few seconds, then leaves.

use crate::script::{valid_topic, QueryEnv, END};
use crate::spec::{port_range, EnvSpec};
use crate::{Remote, RemoteError};
use lablink_core::ssh::shell_quote;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;

const PROBE_PY: &str = include_str!("py/probe.py");
const BENCH_PY: &str = include_str!("py/bench.py");
const NET_PY: &str = include_str!("py/netprobe.py");
const MSGDEFS_PY: &str = include_str!("py/msgdefs.py");
/// Seconds a delivery probe looks for the other end before it gives up.
pub const DELIVERY_S: u32 = 12;
/// Seconds for messages to pass, at least, once the two found each other.
const EXCHANGE_S: u32 = 6;
/// Seconds to see whether ROS works on one machine alone, after a failure.
const LOCAL_S: u32 = 10;
/// Seconds to hear a message of the robot's own topics. It ends with the first.
pub const LIVE_S: u32 = 4;
/// And before it is said that they do not arrive. Without multicast, Cyclone
/// DDS introduces a new listener to running nodes every 8 s.
pub const LIVE_LONG_S: u32 = 14;
const NET_S: u32 = 3;
/// Larger than one datagram: shows whether fragments survive the path.
const BIG: u32 = 60_000;

/// 16 random hex digits (std only: `RandomState` is randomly keyed).
pub fn token() -> String {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
    );
    h.write_u32(std::process::id());
    format!("{:016x}", h.finish())
}

/// The JSON a probe printed, or why there is none.
fn payload<T: serde::de::DeserializeOwned>(
    out: Result<String, RemoteError>,
) -> Result<T, ProbeError> {
    let out = out.map_err(ProbeError::Remote)?;
    let line = out
        .lines()
        .rev()
        .find_map(|l| l.strip_prefix("@@probe "))
        .filter(|l| l.len() <= 2 * 1024 * 1024);
    match line {
        Some(l) => serde_json::from_str(l)
            .map_err(|e| ProbeError::Failed(format!("unreadable probe result: {e}"))),
        None => {
            let tail: Vec<&str> = out
                .lines()
                .filter(|l| !l.trim().is_empty() && !l.starts_with("@@ll:"))
                .collect();
            let from = tail.len().saturating_sub(4);
            Err(ProbeError::Failed(if tail.is_empty() {
                "the probe produced no output (killed by its time limit?)".into()
            } else {
                tail[from..].join(" | ").chars().take(500).collect()
            }))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeError {
    /// SSH or this computer refused the session (identity, login, timeout).
    Remote(RemoteError),
    /// It ran and broke.
    Failed(String),
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProbeError::Remote(e) => write!(f, "{e}"),
            ProbeError::Failed(m) => f.write_str(m),
        }
    }
}

// ---- network ---------------------------------------------------------------

/// What one end received.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetSide {
    pub unicast_rx: u32,
    pub multicast_rx: u32,
    pub large_rx: u32,
    /// Large datagrams sent with each small one.
    pub large_each: u32,
    pub sent: u32,
    pub ping: Option<bool>,
    pub send_error: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetResult {
    pub here_address: Ipv4Addr,
    pub robot_address: Ipv4Addr,
    /// What this computer received from the robot, and the other way round.
    pub here: NetSide,
    pub robot: NetSide,
}

impl NetResult {
    pub fn unicast(&self) -> bool {
        self.here.unicast_rx > 0 && self.robot.unicast_rx > 0
    }
    pub fn multicast(&self) -> bool {
        self.here.multicast_rx > 0 && self.robot.multicast_rx > 0
    }
    pub fn large(&self) -> bool {
        self.here.large_rx > 0 && self.robot.large_rx > 0
    }
    /// The worse direction's share (percent) of large datagrams that got
    /// lost while small ones passed.
    pub fn large_loss(&self) -> u32 {
        [&self.here, &self.robot]
            .iter()
            .map(|s| {
                let sent = s.unicast_rx * s.large_each;
                (sent.saturating_sub(s.large_rx) * 100)
                    .checked_div(sent)
                    .unwrap_or(0)
            })
            .max()
            .unwrap_or(0)
    }
    pub fn ping(&self) -> bool {
        self.here.ping == Some(true) || self.robot.ping == Some(true)
    }
}

/// A port for one test, and the one after it: in the domain's range, where
/// nothing listens unless a machine runs more than 60 participants. `pick`
/// spreads the tests of several people who connect to a robot at once.
pub fn net_port(domain: u32, pick: u32) -> u32 {
    let (lo, hi) = port_range(domain);
    let first = lo + 130;
    first + 2 * (pick % ((hi.min(65_535) - first).div_ceil(2)).max(1))
}

fn net_script(cfg: &serde_json::Value) -> String {
    format!(
        "cd /; timeout -k 2 {} python3 -I -c {} {} 2>&1\n",
        NET_S + 8,
        shell_quote(NET_PY),
        shell_quote(&cfg.to_string())
    )
}

pub fn run_net(
    here: &dyn Remote,
    robot: &dyn Remote,
    device: &str,
    here_address: Ipv4Addr,
    robot_address: Ipv4Addr,
    domain: u32,
) -> Result<NetResult, ProbeError> {
    let mut tries = 0;
    loop {
        let r = try_net(here, robot, device, here_address, robot_address, domain)?;
        let busy = |s: &NetSide| {
            s.error.as_ref().is_some_and(|e| {
                e.contains("Errno 98]")
                    || e.contains("os error 98")
                    || e.contains("Address already in use")
            })
        };
        tries += 1;
        if !(busy(&r.here) || busy(&r.robot)) || tries == 8 {
            return Ok(r);
        }
        // Somebody else's test has the port; another one, a little later.
        std::thread::sleep(Duration::from_millis(u64::from(random() % 700)));
    }
}

fn random() -> u32 {
    u32::from_str_radix(&token()[..8], 16).unwrap_or(0)
}

fn try_net(
    here: &dyn Remote,
    robot: &dyn Remote,
    device: &str,
    here_address: Ipv4Addr,
    robot_address: Ipv4Addr,
    domain: u32,
) -> Result<NetResult, ProbeError> {
    let (na, nb) = (token(), token());
    let port = net_port(domain, random());
    let cfg = |me: Ipv4Addr, peer: Ipv4Addr, tx: &str, rx: &str| {
        // Both ends start at different times (SSH, a login shell): they
        // send for the whole window and need to overlap only briefly.
        json!({"me": me, "peer": peer, "port": port, "tx_nonce": tx,
               "rx_nonce": rx, "duration": NET_S})
    };
    let sr = net_script(&cfg(robot_address, here_address, &nb, &na));
    let t = Duration::from_secs(u64::from(NET_S) + 20);
    if here.is_local_native() {
        let native_cfg = crate::netprobe::NetProbeConfig {
            me: here_address,
            peer: robot_address,
            port: port as u16,
            tx_nonce: na,
            rx_nonce: nb,
            duration: f64::from(NET_S),
        };
        let (h, r) = both(
            || crate::netprobe::run_native(&native_cfg),
            || robot.run(device, &sr, t),
        );
        return Ok(NetResult {
            here_address,
            robot_address,
            here: h,
            robot: payload(r)?,
        });
    }
    let sh = net_script(&cfg(here_address, robot_address, &na, &nb));
    let (h, r) = both(|| here.run("", &sh, t), || robot.run(device, &sr, t));
    Ok(NetResult {
        here_address,
        robot_address,
        here: payload(h)?,
        robot: payload(r)?,
    })
}

fn both<A: Send, B: Send>(a: impl FnOnce() -> A, b: impl FnOnce() -> B + Send) -> (A, B) {
    std::thread::scope(|s| {
        let hb = s.spawn(b);
        let ra = a();
        match hb.join() {
            Ok(rb) => (ra, rb),
            Err(p) => std::panic::resume_unwind(p),
        }
    })
}

// ---- delivery --------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Endpoint {
    pub node: String,
    #[serde(rename = "type")]
    pub type_name: String,
    pub reliability: String,
    pub durability: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Topic {
    pub name: String,
    pub types: Vec<String>,
    pub pubs: Vec<Endpoint>,
    pub subs: Vec<Endpoint>,
}

/// A topic the user wants to rely on, checked by listening to it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Watched {
    pub topic: String,
    #[serde(rename = "type")]
    pub type_name: Option<String>,
    pub publishers: u32,
    pub received: u32,
    /// Ids of its publishers, and of those that this machine can prove to be
    /// programs of its own.
    pub gids: Vec<String>,
    pub own: Vec<String>,
    /// `no-publisher`, `missing-type` or `failed`.
    pub error: Option<String>,
    pub detail: Option<String>,
}

/// What one end's ROS node saw.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DeliverySide {
    pub stage: String,
    pub rmw: String,
    pub small_rx: u32,
    pub big_rx: u32,
    /// When it had found the other end, and when a message arrived.
    pub matched_ms: Option<u64>,
    pub first_rx_ms: Option<u64>,
    pub nodes: Vec<String>,
    pub topics: Vec<Topic>,
    pub watched: Vec<Watched>,
    /// Topics of the robot's own that were listened to for a moment.
    pub live: Vec<Watched>,
    pub graph_error: Option<String>,
    pub error: Option<String>,
    /// Messages between a publisher and a subscriber on this machine alone.
    pub self_rx: Option<u32>,
    /// It found the other end's publisher, and its subscriber.
    pub saw_pub: bool,
    pub saw_sub: bool,
    /// Median round trip of small test messages.
    pub rtt_us: Option<u64>,
    /// Participants whose multicast announcements this machine received.
    pub announced: Vec<Announced>,
}

/// One DDS participant, as it describes itself.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Announced {
    /// The address its announcement came from.
    pub from: String,
    pub vendor: String,
    /// Where it wants to be reached (IPv4).
    pub addresses: Vec<String>,
}

impl DeliverySide {
    /// Nodes other than LabLink's and `ros2` command-line ones.
    pub fn real_nodes(&self) -> Vec<&str> {
        self.nodes
            .iter()
            .map(String::as_str)
            .filter(|n| {
                let base = n.rsplit('/').next().unwrap_or(n);
                !base.starts_with("_lablink_") && !base.starts_with("_ros2cli")
            })
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Delivery {
    pub here: DeliverySide,
    pub robot: DeliverySide,
    /// Nodes the robot's process list names, whether or not its own graph
    /// query found them.
    #[serde(default)]
    pub expected: Vec<String>,
    /// Through LabLink's relay, not by DDS.
    #[serde(default)]
    pub relay: bool,
}

/// What was heard of the robot's own topics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Live {
    /// A message of this topic arrived here.
    Arrives(String),
    /// Messages of this topic arrived, but it is not proven that the robot
    /// publishes them: another computer in the domain, or a program here, may.
    Unproven(String),
    /// Messages of this topic were heard on the robot, none arrived here.
    Lost(String),
    /// These topics have publishers, but nobody heard a message.
    Silent(Vec<String>),
    /// Nothing is published there.
    Nothing,
}

impl Live {
    /// For a person.
    pub fn describe(&self) -> String {
        match self {
            Live::Arrives(t) => format!("live data arrives ({t})"),
            Live::Unproven(t) => format!("messages arrive on {t}; it is not proven that the robot itself publishes them, another program in this ROS domain may"),
            Live::Lost(t) => format!("{t} speaks on the robot and does not arrive here"),
            Live::Silent(t) => format!(
                "only test messages so far: no message of {} was seen here yet",
                t.iter().take(3).cloned().collect::<Vec<_>>().join(", ")
            ),
            Live::Nothing => {
                "only test messages so far: nothing publishes a topic there yet".into()
            }
        }
    }
}

impl Delivery {
    pub fn to_here(&self) -> bool {
        self.here.small_rx > 0
    }
    pub fn to_robot(&self) -> bool {
        self.robot.small_rx > 0
    }
    /// For display.
    pub fn flow(&self) -> crate::transport::Flow {
        crate::transport::Flow {
            at_ms: lablink_core::time::now_ms(),
            found_robot: self.here.matched_ms.is_some(),
            found_here: self.robot.matched_ms.is_some(),
            to_here: self.to_here(),
            to_robot: self.to_robot(),
            large: self.large(),
            rtt_us: self.here.rtt_us.or(self.robot.rtt_us),
            live: matches!(self.live(), Live::Arrives(_)),
            unproven: matches!(self.live(), Live::Unproven(_)),
        }
    }
    /// A topic was heard there and not here, if only once: look longer.
    pub fn suspect(&self) -> bool {
        !matches!(self.live(), Live::Arrives(_) | Live::Unproven(_))
            && self.robot.live.iter().any(|r| {
                let here = |h: &Watched| h.topic == r.topic && h.error.is_none();
                r.received > 0 && self.here.live.iter().any(here)
            })
    }

    /// Whether the robot's own data arrives.
    pub fn live(&self) -> Live {
        // By relay all that is offered here was read in the robot's own ROS
        // domain, through the session with that computer.
        let relay = self.relay;
        // Not whatever else speaks here: a bag, or a node of this computer.
        // Every publisher of the topic has to be one that the robot's end knows
        // to be a program of its own.
        let robots = |h: &Watched| {
            let own = self.robot.live.iter().find(|w| w.topic == h.topic);
            !h.gids.is_empty() && own.is_some_and(|w| h.gids.iter().all(|g| w.own.contains(g)))
        };
        let heard = |h: &&Watched| h.received > 0;
        if let Some(h) = self
            .here
            .live
            .iter()
            .filter(heard)
            .find(|h| relay || robots(h))
        {
            return Live::Arrives(h.topic.clone());
        }
        if let Some(h) = self.here.live.iter().find(heard) {
            return Live::Unproven(h.topic.clone());
        }
        // Heard there while this computer listened to the same topic.
        let lost = self.robot.live.iter().find(|r| {
            r.received > 1
                && self
                    .here
                    .live
                    .iter()
                    .any(|h| h.topic == r.topic && h.error.is_none())
        });
        if let Some(r) = lost {
            return Live::Lost(r.topic.clone());
        }
        let known: Vec<String> = self
            .robot
            .live
            .iter()
            .chain(&self.here.live)
            .map(|w| w.topic.clone())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        match known.is_empty() {
            true => Live::Nothing,
            false => Live::Silent(known),
        }
    }
    pub fn both_ways(&self) -> bool {
        self.to_here() && self.to_robot()
    }
    pub fn large(&self) -> bool {
        self.here.big_rx > 0 && self.robot.big_rx > 0
    }
    /// This computer's graph shows nodes of the robot (`None`: none are
    /// known to run there).
    pub fn graph_visible(&self) -> Option<bool> {
        let ours = self.here.real_nodes();
        let base = |n: &str| n.rsplit('/').next().unwrap_or(n).to_string();
        let theirs = self.robot.real_nodes();
        if theirs.is_empty() && self.expected.is_empty() {
            return None;
        }
        Some(
            theirs.iter().any(|n| ours.contains(n))
                || self
                    .expected
                    .iter()
                    .any(|n| ours.iter().any(|o| base(o) == base(n))),
        )
    }
}

/// On this computer LabLink's programs run apart from what the user installed.
fn as_tool(env: &QueryEnv) -> (&QueryEnv, String) {
    (env, env.tool_prelude())
}

/// On the robot they run as its own ROS programs do.
fn as_robot(env: &QueryEnv) -> (&QueryEnv, String) {
    (env, env.prelude())
}

/// An sh script that runs a Python program inside `env`, bounded by
/// `limit` seconds. It writes no file.
fn ros_python(
    (env, prelude): (&QueryEnv, String),
    src: &str,
    cfg: &serde_json::Value,
    limit: u32,
) -> Result<String, String> {
    env.validate()?;
    let cmd = format!(
        "{prelude}exec python3 -c {} {}",
        shell_quote(src),
        shell_quote(&cfg.to_string())
    );
    Ok(format!(
        "cd /; timeout -k 2 {limit} bash --norc --noprofile -c {} 2>&1\necho {END}\n",
        shell_quote(&cmd)
    ))
}

/// Both ends of a delivery probe.
pub struct DeliveryPlan<'a> {
    pub device: &'a str,
    /// This computer: a spec with its rendered files in `dir`, or the
    /// user's own environment as it is.
    pub here: HereEnv<'a>,
    pub robot: &'a QueryEnv,
    pub watch: &'a [String],
    /// Seconds to hear a message of the robot's own topics ([`LIVE_S`]).
    pub live_s: u32,
    /// Topics that go to the robot: no data of its own.
    pub send: &'a [String],
    /// Names of nodes known to run on the robot.
    pub expected: Vec<String>,
    /// Seconds to keep listening after messages passed, for the graph.
    pub settle: f32,
    /// Where to listen for announcements: the domain, and each machine's
    /// own addresses.
    pub domain: u32,
    pub addresses: [Vec<Ipv4Addr>; 2],
}

#[derive(Clone, Copy)]
pub enum HereEnv<'a> {
    Managed(&'a EnvSpec, &'a Path),
    AsIs(&'a QueryEnv),
}

pub fn run_delivery(
    here: &dyn Remote,
    robot: &dyn Remote,
    p: &DeliveryPlan,
) -> Result<Delivery, ProbeError> {
    if let Some(t) = p.watch.iter().find(|t| !valid_topic(t)) {
        return Err(ProbeError::Failed(format!("invalid topic name '{t}'")));
    }
    let (hex, na, nb) = (token(), token(), token());
    let cfg = |side: &str,
               tx: &str,
               rx: &str,
               tn: &str,
               rn: &str,
               watch: &[String],
               join: &[Ipv4Addr]| {
        json!({"hex": hex, "side": side,
               "tx": format!("/lablink_probe_{hex}_{tx}"),
               "rx": format!("/lablink_probe_{hex}_{rx}"),
               "tx_nonce": tn, "rx_nonce": rn, "big": BIG, "duration": DELIVERY_S, "exchange": EXCHANGE_S,
               "settle": p.settle, "live_s": p.live_s, "send": p.send, "watch": watch, "watch_s": 6,
               "spdp_port": port_range(p.domain).0, "join": join,
               "relay": matches!(&p.here, HereEnv::Managed(s, _) if s.relay)})
    };
    let limit = DELIVERY_S + EXCHANGE_S + LOCAL_S + p.live_s + 18;
    let ca = cfg(
        "here",
        "to_robot",
        "to_here",
        &na,
        &nb,
        p.watch,
        &p.addresses[0],
    );
    let cb = cfg(
        "robot",
        "to_here",
        "to_robot",
        &nb,
        &na,
        &[],
        &p.addresses[1],
    );
    let name = format!("lablink-ros-probe-{hex}");
    let sa = match &p.here {
        HereEnv::Managed(spec, dir) => ros_python(as_tool(&spec.query_env(dir)), PROBE_PY, &ca, limit)
            // What `ros shell` will source must be readable in there, too
            // (a rootless engine can map you to another user).
            .map(|s| {
                let f = shell_quote(&dir.join("env.sh").display().to_string());
                let s = format!("[ -r {f} ] || {{ echo \"the environment file is not readable inside the container\"; exit 1; }}\n{s}");
                spec.wrap(dir, &s, &name)
            }),
        HereEnv::AsIs(q) => ros_python(as_tool(q), PROBE_PY, &ca, limit),
    }
    .map_err(ProbeError::Failed)?;
    let sb = ros_python(as_robot(p.robot), PROBE_PY, &cb, limit).map_err(ProbeError::Failed)?;
    let t = Duration::from_secs(u64::from(limit) + 15);
    let (a, b) = both(|| here.run("", &sa, t), || robot.run(p.device, &sb, t));
    let bounded = |mut s: DeliverySide| {
        s.nodes.truncate(300);
        s.topics.truncate(300);
        s.announced.truncate(100);
        s.live.truncate(4);
        s.announced
            .iter_mut()
            .for_each(|a| a.addresses.truncate(16));
        for t in &mut s.topics {
            t.types.truncate(4);
            t.pubs.truncate(16);
            t.subs.truncate(16);
        }
        s
    };
    Ok(Delivery {
        here: bounded(payload(a)?),
        robot: bounded(payload(b)?),
        expected: p.expected.clone(),
        relay: matches!(&p.here, HereEnv::Managed(s, _) if s.relay),
    })
}

// ---- benchmark --------------------------------------------------------------

/// What a benchmark sends. Small messages go to the robot and back; the
/// stream, when it has a rate, comes from the robot meanwhile.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Load {
    pub seconds: u32,
    pub size: u32,
    pub hz: u32,
    pub stream_size: u32,
    pub stream_hz: u32,
}

impl Load {
    pub fn validate(&self) -> Result<(), String> {
        let ok = (3..=300).contains(&self.seconds)
            && (30..=1_000_000).contains(&self.size)
            && (1..=1000).contains(&self.hz)
            && (1..=8_000_000).contains(&self.stream_size)
            && self.stream_hz <= 200;
        // More is not a measurement but an attack on a shared network.
        let bps = 8
            * (u64::from(self.size) * u64::from(self.hz)
                + u64::from(self.stream_size) * u64::from(self.stream_hz));
        match ok {
            false => Err("3 to 300 seconds, messages of 30 to 1000000 bytes at 1 to 1000 Hz, a stream of at most 8000000 bytes at 200 Hz".into()),
            true if bps > 1_000_000_000 => Err("at most 1 Gbit/s in all".into()),
            true => Ok(()),
        }
    }
}

/// Both ends' reports, as they wrote them.
pub fn run_bench(
    here: &dyn Remote,
    robot: &dyn Remote,
    device: &str,
    env: &HereEnv,
    robot_env: &QueryEnv,
    interface: &str,
    load: &Load,
) -> Result<(serde_json::Value, serde_json::Value), ProbeError> {
    let (hex, hex2) = (token(), token());
    let cfg = |side: &str| {
        json!({"side": side, "hex": hex, "hex2": hex2, "seconds": load.seconds,
               "size": load.size, "hz": load.hz, "stream_size": load.stream_size,
               "stream_hz": load.stream_hz, "interface": interface})
    };
    let limit = load.seconds + 60;
    let a = match env {
        HereEnv::Managed(spec, dir) => {
            ros_python(as_tool(&spec.query_env(dir)), BENCH_PY, &cfg("here"), limit)
                .map(|s| spec.wrap(dir, &s, &format!("lablink-ros-bench-{hex}")))
        }
        HereEnv::AsIs(q) => ros_python(as_tool(q), BENCH_PY, &cfg("here"), limit),
    }
    .map_err(ProbeError::Failed)?;
    let b = ros_python(as_robot(robot_env), BENCH_PY, &cfg("robot"), limit)
        .map_err(ProbeError::Failed)?;
    let t = Duration::from_secs(u64::from(limit) + 15);
    let (a, b) = both(|| here.run("", &a, t), || robot.run(device, &b, t));
    let failed = |v: &serde_json::Value| v["error"].as_str().map(str::to_string);
    let (a, b): (serde_json::Value, serde_json::Value) = (payload(a)?, payload(b)?);
    match failed(&a).or(failed(&b)) {
        Some(e) => Err(ProbeError::Failed(e)),
        None => Ok((a, b)),
    }
}

// ---- message definitions ---------------------------------------------------

/// Type name -> fingerprint of its definition (`None`: not installed).
pub type MsgDefs = BTreeMap<String, Option<String>>;

fn valid_type(t: &str) -> bool {
    t.len() <= 200
        && t.split('/').count() == 3
        && t.contains("/msg/")
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '/')
}

/// The definitions `types` have in `env`. `prefixes` replaces the sourced
/// ones when given: where the robot's running nodes really look.
pub fn msgdefs_script(
    env: &QueryEnv,
    types: &[String],
    prefixes: &[String],
) -> Result<String, String> {
    env.validate()?;
    let types: Vec<&String> = types.iter().filter(|t| valid_type(t)).take(80).collect();
    let cmd = format!(
        "{}exec python3 -I -c {} {}",
        env.prelude(),
        shell_quote(MSGDEFS_PY),
        shell_quote(&json!({"types": types, "prefixes": prefixes}).to_string())
    );
    Ok(format!(
        "cd /; timeout -k 2 15 bash --norc --noprofile -c {} 2>&1\n",
        shell_quote(&cmd)
    ))
}

pub fn parse_msgdefs(out: Result<String, RemoteError>) -> Result<MsgDefs, ProbeError> {
    payload(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_tests_of_several_people_do_not_collide() {
        for d in 0..=232 {
            let (lo, hi) = port_range(d);
            for k in 0..200 {
                let p = net_port(d, k);
                assert!(p >= lo + 130 && p < hi, "domain {d}: {p}");
            }
        }
        // The first port is taken by somebody else: another one is tried.
        struct Taken(std::sync::Mutex<Vec<String>>);
        impl Remote for Taken {
            fn run(&self, _: &str, s: &str, _: Duration) -> Result<String, RemoteError> {
                let mut v = self.0.lock().unwrap();
                v.push(s.into());
                Ok(if v.len() == 1 {
                    "@@probe {\"error\":\"OSError: [Errno 98] Address already in use\"}\n".into()
                } else {
                    "@@probe {\"unicast_rx\":3}\n".into()
                })
            }
        }
        let (a, b) = (Taken(Default::default()), Taken(Default::default()));
        let ip = Ipv4Addr::LOCALHOST;
        let r = run_net(&a, &b, "x", ip, ip, 0).unwrap();
        assert_eq!((r.here.unicast_rx, a.0.lock().unwrap().len()), (3, 2));
    }

    #[test]
    fn scripts_are_bounded_and_touch_only_their_own_topics() {
        for bad in [
            "cmd_vel",
            "ros2 ",
            "daemon",
            "create_client",
            "call_service",
            "kill(",
        ] {
            assert!(!PROBE_PY.contains(bad), "{bad}");
        }
        // Its own two topics, and one between two processes of one machine.
        assert_eq!(PROBE_PY.matches("create_publisher(").count(), 2);
        assert!(PROBE_PY.contains("create_publisher(String, C[\"tx\"], q)"));
        assert!(PROBE_PY.contains("create_publisher(String, sys.argv[1], 10)"));
        assert!(PROBE_PY.contains("LOCAL, t]") && PROBE_PY.contains("t = C[\"tx\"] + \"_self\""));
        let s = ros_python(as_tool(&QueryEnv::new("humble")), "x", &json!({}), 20).unwrap();
        assert!(s.contains("timeout -k 2 20 bash") && !s.contains("mktemp"));
        assert!(ros_python(as_robot(&QueryEnv::new("a;b")), "x", &json!({}), 20).is_err());
    }

    #[test]
    fn probe_output_is_found_among_noise() {
        let ok: DeliverySide = payload(Ok(
            "[WARN] something\n\n@@probe {\"small_rx\":3,\"future\":1}\n@@ll:end@@\n".into(),
        ))
        .unwrap();
        assert_eq!(ok.small_rx, 3);
        let e = payload::<DeliverySide>(Ok("Traceback\nboom\n@@ll:end@@\n".into())).unwrap_err();
        assert!(e.to_string().contains("boom"));
        assert!(matches!(
            payload::<DeliverySide>(Err(RemoteError::Mismatch("m".into()))),
            Err(ProbeError::Remote(RemoteError::Mismatch(_)))
        ));
    }

    #[test]
    fn delivery_needs_both_directions() {
        let mut d = Delivery {
            here: DeliverySide::default(),
            robot: DeliverySide::default(),
            expected: vec![],
            relay: false,
        };
        d.here.small_rx = 5;
        assert!(!d.both_ways());
        d.robot.small_rx = 1;
        assert!(d.both_ways() && !d.large());
        assert_eq!(d.graph_visible(), None);
        d.robot.nodes = vec!["/_lablink_probe_1_robot".into(), "/talker".into()];
        assert_eq!(d.graph_visible(), Some(false));
        d.here.nodes = vec!["/talker".into()];
        assert_eq!(d.graph_visible(), Some(true));
        // The robot's own query found nothing, its process list does.
        d.robot.nodes.clear();
        d.expected = vec!["talker".into()];
        assert_eq!(d.graph_visible(), Some(true));
        d.here.nodes.clear();
        assert_eq!(d.graph_visible(), Some(false));
    }

    #[test]
    fn test_messages_are_not_taken_for_the_robots_data() {
        let w = |t: &str, n: u32| Watched {
            topic: t.into(),
            received: n,
            ..Default::default()
        };
        let live = |here: Vec<Watched>, robot: Vec<Watched>| {
            let side = |live| DeliverySide {
                small_rx: 3,
                live,
                ..Default::default()
            };
            Delivery {
                here: side(here),
                robot: side(robot),
                expected: vec![],
                relay: false,
            }
            .live()
        };
        let p = |t: &str, n: u32, gids: &[&str], own: &[&str]| Watched {
            gids: gids.iter().map(|g| g.to_string()).collect(),
            own: own.iter().map(|g| g.to_string()).collect(),
            ..w(t, n)
        };
        assert_eq!(live(vec![], vec![]), Live::Nothing);
        // The robot proves that the only publisher is its own.
        assert_eq!(
            live(
                vec![p("/scan", 1, &["a"], &[])],
                vec![p("/scan", 0, &["a"], &["a"])]
            ),
            Live::Arrives("/scan".into())
        );
        // A bag that plays somewhere else, alone or beside the robot, and a
        // robot that cannot tell: messages, and no claim whose they are.
        for (here, robot, own) in [
            (vec!["b"], vec!["b"], vec![]),
            (vec!["a", "b"], vec!["a", "b"], vec!["a"]),
            (vec!["a"], vec!["a"], vec![]),
            (vec![], vec!["a"], vec!["a"]),
        ] {
            assert_eq!(
                live(
                    vec![p("/scan", 9, &here, &[])],
                    vec![p("/scan", 9, &robot, &own)]
                ),
                Live::Unproven("/scan".into())
            );
        }
        assert_eq!(
            live(vec![w("/scan", 9)], vec![]),
            Live::Unproven("/scan".into())
        );
        assert_eq!(
            live(vec![w("/scan", 0)], vec![w("/scan", 9)]),
            Live::Lost("/scan".into())
        );
        // One message may have come before this end listened, and a topic this
        // end did not listen to proves nothing.
        assert_eq!(
            live(vec![w("/a", 0)], vec![w("/a", 1)]),
            Live::Silent(vec!["/a".into()])
        );
        assert!(matches!(
            live(vec![w("/a", 0)], vec![w("/b", 5)]),
            Live::Silent(_)
        ));
    }

    #[test]
    fn invalid_types_are_not_looked_up() {
        assert!(valid_type("std_msgs/msg/String"));
        assert!(!valid_type("../../etc/passwd") && !valid_type("a/srv/B"));
        let s =
            msgdefs_script(&QueryEnv::new("humble"), &["a/msg/B'; reboot".into()], &[]).unwrap();
        assert!(!s.contains("reboot"));
    }
}
