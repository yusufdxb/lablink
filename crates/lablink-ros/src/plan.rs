//! Which environments to try, in which order. Deterministic: the same facts
//! give the same list. A candidate is only a proposal; [`crate::engine`]
//! keeps one if messages arrive through it and discards it otherwise.
//!
//! Order: this computer's own ROS of the robot's distribution, an isolated
//! container of it, then the compromises, which are labeled as such.

use crate::diagnose::{Cause, Code, Facts, PathKind, Side};
use crate::script::QueryEnv;
use crate::spec::{port_range, EnvSpec, Runtime, RELAY_RMW};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

/// What a repair may do beyond LabLink's own files on this computer.
/// Nothing here happens unless the user (or a policy they stored) allowed
/// it for this connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Permission {
    /// Download a ROS container image and build LabLink's on top of it.
    Download,
    /// Join the robot's domain with a different ROS distribution.
    CrossDistro,
    /// Add one firewall rule on this computer, limited to the robot's
    /// address and the DDS ports of its domain.
    Firewall,
    /// Write an environment file for the robot's nodes into LabLink's own
    /// directory on the robot. Nothing is restarted.
    RobotEnv,
    /// Keep a relay running between the machines over SSH.
    Relay,
}

impl Permission {
    pub const ALL: [Permission; 5] = [
        Permission::Download,
        Permission::CrossDistro,
        Permission::Firewall,
        Permission::RobotEnv,
        Permission::Relay,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Permission::Download => "download",
            Permission::CrossDistro => "cross-distro",
            Permission::Firewall => "firewall",
            Permission::RobotEnv => "robot-env",
            Permission::Relay => "relay",
        }
    }

    pub fn parse(s: &str) -> Option<Permission> {
        Permission::ALL.into_iter().find(|p| p.name() == s)
    }

    pub fn explain(self) -> &'static str {
        match self {
            Permission::Download if crate::managed::supported() => "download ROS 2 for the robot's distribution (about 600 MB) into a folder of LabLink's own; nothing else on this Mac is changed",
            Permission::Download => "download the official ROS container image for the robot's distribution (several hundred MB) and add its middleware; no package is installed on this computer",
            Permission::CrossDistro => "join the robot's ROS domain with a different distribution; while connected, `ros2 node list` may fail on the robot",
            Permission::Firewall => "add one rule to this computer's firewall: UDP from the robot's address to the DDS ports of its domain (needs passwordless sudo)",
            Permission::RobotEnv => "write a ROS environment file into LabLink's directory on the robot; its nodes use it only when you start them with it",
            Permission::Relay => "keep a hidden ROS node running on the robot for as long as the permission lasts, joined to one here through the SSH session; it carries topics, installs nothing and opens no port",
        }
    }
}

/// A change outside LabLink's files, with its exact inverse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "kind")]
pub enum Action {
    AllowUdp {
        tool: String,
        from: Ipv4Addr,
        low: u32,
        high: u32,
    },
    RobotEnvFile {
        name: String,
        content: String,
    },
}

impl Action {
    pub fn permission(&self) -> Permission {
        match self {
            Action::AllowUdp { .. } => Permission::Firewall,
            Action::RobotEnvFile { .. } => Permission::RobotEnv,
        }
    }

    /// It changes the robot, not this computer.
    pub fn on_robot(&self) -> bool {
        matches!(self, Action::RobotEnvFile { .. })
    }

    pub fn describe(&self) -> String {
        match self {
            Action::AllowUdp {
                tool,
                from,
                low,
                high,
            } => {
                format!("allow UDP {low}-{high} from {from} in {tool} on this computer")
            }
            Action::RobotEnvFile { name, .. } => {
                format!("write ~/.local/state/lablink/ros-env/{name} on the robot")
            }
        }
    }

    /// The sh scripts of this change. All are bounded and end in `@@ok`;
    /// `query` prints `@@present` or `@@absent` before it.
    pub fn scripts(&self) -> Result<Scripts, String> {
        const ROOT: &str = "s=; [ \"$(id -u)\" = 0 ] || s='sudo -n'\n";
        match self {
            Action::AllowUdp {
                tool,
                from,
                low,
                high,
            } => match tool.as_str() {
                "ufw" => {
                    let rule = format!("allow proto udp from {from} to any port {low}:{high}");
                    let shown = format!(
                        "ufw allow from {} to any port {low}:{high} proto udp",
                        from.to_string().replace('.', "\\.")
                    );
                    Ok(Scripts {
                        query: format!("{ROOT}o=$(LC_ALL=C $s ufw show added 2>&1) || {{ echo \"$o\"; exit 1; }}\nif printf '%s\\n' \"$o\" | grep -Eq '^{shown}( comment .*)?$'; then echo @@present; else echo @@absent; fi\necho @@ok\n"),
                        apply: format!("{ROOT}LC_ALL=C $s ufw {rule} 2>&1 && echo @@ok\n"),
                        undo: format!("{ROOT}LC_ALL=C $s ufw delete {rule} 2>&1 && echo @@ok\n"),
                    })
                }
                "firewalld" => {
                    let rule = format!("rule family=\"ipv4\" source address=\"{from}\" port port=\"{low}-{high}\" protocol=\"udp\" accept");
                    Ok(Scripts {
                        query: format!("{ROOT}o=$($s firewall-cmd --query-rich-rule='{rule}' 2>&1)\ncase \"$o\" in yes) echo @@present;; no) echo @@absent;; *) echo \"$o\"; exit 1;; esac\necho @@ok\n"),
                        apply: format!("{ROOT}$s firewall-cmd --add-rich-rule='{rule}' 2>&1 && echo @@ok\n"),
                        undo: format!("{ROOT}$s firewall-cmd --remove-rich-rule='{rule}' 2>&1 && echo @@ok\n"),
                    })
                }
                t => Err(format!("LabLink cannot change {t} rules")),
            },
            Action::RobotEnvFile { name, content } => {
                if name.is_empty()
                    || name.contains("..")
                    || !name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
                {
                    return Err("invalid file name".into());
                }
                let q = lablink_core::ssh::shell_quote(content);
                let dir = "$HOME/.local/state/lablink/ros-env";
                Ok(Scripts {
                    query: format!("if [ -e \"{dir}/{name}\" ]; then echo @@present; else echo @@absent; fi\necho @@ok\n"),
                    apply: format!("umask 077; d=\"{dir}\"; mkdir -p \"$d\" && printf %s {q} > \"$d/.{name}.new\" && mv \"$d/.{name}.new\" \"$d/{name}\" && echo @@ok\n"),
                    undo: format!("rm -f \"{dir}/{name}\" \"{dir}/.{name}.new\" && echo @@ok\n"),
                })
            }
        }
    }
}

/// See [`Action::scripts`].
pub struct Scripts {
    pub query: String,
    pub apply: String,
    pub undo: String,
}

/// Container engine and ROS images found on this computer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Containers {
    pub engine: Option<String>,
    pub images: Vec<String>,
    /// Where LabLink would install ROS itself ([`crate::managed`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub managed: Option<String>,
}

/// The image LabLink builds: the official base plus Cyclone DDS.
pub fn managed_image(distro: &str) -> String {
    format!("lablink-ros-env:{distro}")
}

pub fn managed_dockerfile(distro: &str) -> String {
    format!("FROM docker.io/library/ros:{distro}-ros-base\nLABEL lablink.ros.managed=1\nRUN apt-get update -qq && apt-get install -y -qq --no-install-recommends ros-{distro}-rmw-cyclonedds-cpp ros-{distro}-rmw-fastrtps-cpp && rm -rf /var/lib/apt/lists/*\n")
}

/// Images looked for, best first, with whether they carry Cyclone DDS.
pub fn known_images(distro: &str) -> Vec<(String, bool)> {
    vec![
        (managed_image(distro), true),
        (format!("ros:{distro}-ros-base"), false),
        (format!("ros:{distro}"), false),
        (format!("osrf/ros:{distro}-desktop"), false),
    ]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Candidate {
    pub spec: EnvSpec,
    /// Causes this candidate is meant to remove.
    pub fixes: Vec<Code>,
    pub needs: Vec<Permission>,
    pub actions: Vec<Action>,
    /// The robot's nodes cannot connect as they run now; this is the
    /// environment they need (tested by a probe, never forced on them).
    pub robot_change: Option<QueryEnv>,
    /// The robot-side probe gets a well-known port, because its nodes'
    /// random ports are read from the running nodes instead.
    pub probe_index: bool,
    /// Why the result would be a compromise.
    pub limits: Vec<String>,
}

impl Candidate {
    /// The robot side of the delivery probe.
    pub fn robot_env(&self, f: &Facts) -> Option<QueryEnv> {
        let mut q = match &self.robot_change {
            Some(q) => q.clone(),
            None => robot_probe_env(f, self.probe_index)?,
        };
        if self.spec.relay {
            // It needs the message packages of the nodes it speaks for.
            q.prefixes = f.robot_prefixes();
            // When the robot uses default CycloneDDS (no custom CYCLONEDDS_URI
            // pinning a specific interface), add non-intrusive local unicast
            // peers alongside default multicast so robot-side relay and probe
            // still discover each other over loopback even when external NICs
            // drop multicast or UDP.
            if f.robot.effective_rmw().contains("cyclone") && q.cyclone_uri.is_none() {
                q.cyclone_uri = Some(relay_robot_cyclone_xml(f));
            }
        }
        Some(q)
    }
}

/// Non-intrusive CycloneDDS XML for the robot-side relay when the robot has no
/// custom `CYCLONEDDS_URI`: preserves default multicast while adding loopback
/// and local interface unicast peers so local discovery never stalls when
/// external interfaces block multicast or UDP.
fn relay_robot_cyclone_xml(f: &Facts) -> String {
    use std::fmt::Write as _;
    let mut peers = String::from("<Peer address=\"127.0.0.1\"/>");
    let mut added: Vec<Ipv4Addr> = Vec::new();
    for a in &f.robot.addresses {
        let ip = a.net.addr();
        if !ip.is_loopback() && !added.contains(&ip) && added.len() < 4 {
            added.push(ip);
            let _ = write!(peers, "<Peer address=\"{ip}\"/>");
        }
    }
    let port_host = added.first().copied().unwrap_or(Ipv4Addr::LOCALHOST);
    for port in f.robot_ports().into_iter().take(16) {
        let _ = write!(peers, "<Peer address=\"{port_host}:{port}\"/>");
    }
    format!(
        "<CycloneDDS><Domain id=\"any\"><General><AllowMulticast>spdp</AllowMulticast></General><Discovery><ParticipantIndex>auto</ParticipantIndex><MaxAutoParticipantIndex>60</MaxAutoParticipantIndex><SPDPInterval>500ms</SPDPInterval><Peers>{peers}</Peers></Discovery></Domain></CycloneDDS>"
    )
}

/// The robot nodes' environment, for a probe. `index`: with a well-known
/// discovery port.
pub fn robot_probe_env(f: &Facts, index: bool) -> Option<QueryEnv> {
    let mut q = f.robot_env()?;
    if index {
        q.cyclone_uri = Some(with_participant_index(q.cyclone_uri.as_deref()));
    }
    Some(q)
}

/// `uri` plus a participant index, leaving everything else as it is.
fn with_participant_index(uri: Option<&str>) -> String {
    const IDX: &str = "<Discovery><ParticipantIndex>auto</ParticipantIndex><MaxAutoParticipantIndex>60</MaxAutoParticipantIndex></Discovery>";
    let extra = format!("<CycloneDDS><Domain id=\"any\">{IDX}</Domain></CycloneDDS>");
    match uri.map(str::trim) {
        None | Some("") => extra,
        // Cyclone DDS refuses to start with two.
        Some(u) if u.starts_with('<') && u.contains("<ParticipantIndex>") => u.to_string(),
        Some(u) if u.starts_with('<') => match u.rfind("</Domain>") {
            Some(i) => format!("{}{IDX}{}", &u[..i], &u[i..]),
            None => extra,
        },
        Some(u) => format!("{u},{extra}"),
    }
}

/// Robot-side settings that keep its running nodes from being reached.
const ROBOT_FIXABLE: [Code; 7] = [
    Code::LocalhostOnly,
    Code::DiscoveryRange,
    Code::SharedMemoryOnly,
    Code::DdsConfigUnreadable,
    Code::InterfaceMissing,
    Code::InterfaceDown,
    Code::InterfaceWrong,
];

/// Causes no environment can work around.
const FATAL: [Code; 9] = [
    Code::BehindGateway,
    Code::NoRoute,
    Code::ClientIsolation,
    Code::FirewallRobot,
    Code::RosMissingRobot,
    Code::SecurityEnabled,
    Code::DomainInvalid,
    Code::DiscoveryServer,
    Code::RmwNotInstalled,
];

/// Causes that end the attempt before it starts. A setting of this
/// computer is never one: the managed environment replaces it.
pub fn fatal(causes: &[Cause]) -> Vec<&Cause> {
    causes
        .iter()
        .filter(|c| c.blocking && c.side != Side::Here && FATAL.contains(&c.code))
        .collect()
}

struct Choice {
    distro: String,
    runtime: Runtime,
    rmw: String,
    needs: Vec<Permission>,
    limits: Vec<String>,
}

/// What a link between two distributions lacks, as measured with recorded
/// GO2 data (docs/ROS.md): Humble and later releases do not see each other's
/// nodes; later ones among themselves do.
fn mixed(here: &str, robot: &str) -> String {
    let graph = if here == "humble" || robot == "humble" {
        "nodes are invisible to each other and "
    } else {
        ""
    };
    format!("ROS 2 {here} here, {robot} on the robot: messages pass, but {graph}services, actions and changed message types may fail")
}

/// Fast DDS programs of these distributions were in the domain of Cyclone DDS
/// nodes without harm. From Lyrical on they are not: once one subscribes to a
/// Humble or Jazzy robot's topics and a second one starts, the robot's Cyclone
/// DDS programs die with a segmentation fault (tests/ros-campaign/crash.py).
const FAST_DDS_BESIDE_CYCLONE: [&str; 5] = ["foxy", "galactic", "humble", "iron", "jazzy"];

/// Programs of `distro` on `rmw` can crash nodes that run on the robot. What
/// the robot runs is not asked: LabLink cannot see every program there (root's
/// services, the robot's own firmware), and one of them on Cyclone is enough.
pub fn crashes_robot(distro: &str, rmw: &str, robot: Option<&str>) -> bool {
    !rmw.contains("cyclone") && robot != Some(distro) && !FAST_DDS_BESIDE_CYCLONE.contains(&distro)
}

/// The same for an environment in use. A relay's is of the robot's own
/// distribution and stays on this computer.
pub fn forbidden(spec: &EnvSpec, robot: Option<&str>) -> bool {
    !spec.relay && crashes_robot(&spec.distro, &spec.rmw, robot)
}

fn installed(d: &crate::inspect::Distro) -> Runtime {
    match &d.prefix {
        None => Runtime::Native,
        Some(p) => Runtime::Prefix {
            prefix: p.clone(),
            managed: d.managed,
        },
    }
}

/// The setup file of `distro` on this computer, when it was built from source.
fn setup_of(f: &Facts, runtime: &Runtime, distro: &str) -> Option<String> {
    f.here
        .distros
        .iter()
        .find(|d| *runtime == Runtime::Native && d.name == distro)
        .and_then(|d| d.setup.clone())
}

fn runtimes(f: &Facts, distro: &str, rmw: &str, containers: &Containers) -> Vec<Choice> {
    let mut v = Vec::new();
    let native = f
        .here
        .distros
        .iter()
        .find(|d| d.name == distro)
        .filter(|_| f.here.host.python3 && f.here.host.bash);
    let choice = |distro: &str, runtime, rmw: &str| Choice {
        distro: distro.into(),
        runtime,
        rmw: rmw.into(),
        needs: vec![],
        limits: vec![],
    };
    if let Some(d) = native.filter(|d| d.rmws.iter().any(|r| r == rmw)) {
        v.push(choice(distro, installed(d), rmw));
    }
    if let Some(prefix) = containers.managed.clone().filter(|_| native.is_none()) {
        let managed = Runtime::Prefix {
            prefix,
            managed: true,
        };
        v.push(Choice {
            needs: vec![Permission::Download],
            ..choice(distro, managed, rmw)
        });
    }
    if let Some(engine) = &containers.engine {
        let have = known_images(distro)
            .into_iter()
            .find(|(i, cyc)| containers.images.contains(i) && (*cyc || rmw == "rmw_fastrtps_cpp"));
        let run = |image| Runtime::Container {
            engine: engine.clone(),
            image,
        };
        match have {
            Some((i, _)) => v.push(choice(distro, run(i), rmw)),
            None => v.push(Choice {
                needs: vec![Permission::Download],
                ..choice(distro, run(managed_image(distro)), rmw)
            }),
        }
    }
    if let Some(other) = native
        .filter(|d| !d.rmws.iter().any(|r| r == rmw))
        .and_then(|d| d.rmws.first())
    {
        v.push(Choice {
            limits: vec![format!("this computer uses {other}, the robot {rmw}: ROS 2 does not support mixing DDS vendors, and some messages may never arrive")],
            ..choice(distro, native.map_or(Runtime::Native, installed), other)
        });
    }
    if native.is_none() {
        // Never by default: it can break graph queries on the robot.
        for d in f.here.distros.iter().filter(|d| d.name != distro) {
            let Some(r) = d.rmws.iter().find(|r| *r == rmw).or(d.rmws.first()) else {
                continue;
            };
            // No permission covers this: it would stop the robot's nodes.
            if crashes_robot(&d.name, r, Some(distro)) {
                continue;
            }
            v.push(Choice {
                needs: vec![Permission::CrossDistro],
                limits: vec![mixed(&d.name, distro)],
                ..choice(&d.name, installed(d), r)
            });
        }
    }
    // What needs no permission first, then what is not a compromise.
    v.sort_by_key(|c| (c.needs.len(), c.limits.len()));
    v
}

/// The discovery servers the robot's nodes use, as this computer reaches
/// them. A robot often names its own as 127.0.0.1. Fast DDS 3 (Kilted and
/// later) has another profile format, which is not written.
pub fn joinable_servers(f: &Facts) -> Option<String> {
    let path = f.path.as_ref()?;
    let list = f.robot.effective.get("ROS_DISCOVERY_SERVER")?;
    if f.robot.effective_rmw() != "rmw_fastrtps_cpp"
        || !["humble", "iron", "jazzy"].contains(&f.robot_distro()?)
    {
        return None;
    }
    let mut out = String::new();
    let mut at = 0;
    for (id, ip, port) in crate::spec::servers(list)? {
        while at < id {
            out.push(';');
            at += 1;
        }
        let ip = if ip.is_loopback() || ip.is_unspecified() {
            path.robot_address
        } else {
            ip
        };
        out.push_str(&format!("{ip}:{port}"));
    }
    Some(out)
}

/// The environments to try. `causes` are the static ones, judged against
/// the user's own environment. `servers`: join the robot's discovery
/// servers ([`joinable_servers`]).
pub fn candidates(
    f: &Facts,
    causes: &[Cause],
    containers: &Containers,
    overlays: &[String],
    servers: Option<&str>,
) -> Vec<Candidate> {
    let (Some(path), Some(distro)) = (&f.path, f.robot_distro()) else {
        return vec![];
    };
    if fatal(causes)
        .iter()
        .any(|c| servers.is_none() || c.code != Code::DiscoveryServer)
    {
        return vec![];
    }
    let firewall = causes.iter().any(|c| c.code == Code::FirewallHere);
    // On macOS a relay is the way around a blocked direction.
    if firewall && f.here.firewall.macos {
        return vec![];
    }
    // A rule is only ever for the address LabLink authenticated the robot
    // at, not for one that the robot merely claims to have.
    if firewall && f.robot_ip != Some(path.robot_address) {
        return vec![];
    }
    let rmw = f.robot.effective_rmw();
    let domain = f.robot.effective_domain();
    let cyclone = rmw.contains("cyclone");
    let fixes: Vec<Code> = causes
        .iter()
        .filter(|c| c.blocking || matches!(c.code, Code::DistroMismatch | Code::RmwMismatch))
        .map(|c| c.code)
        .collect();
    let no_multicast = path.kind != PathKind::Lan
        || f.net
            .as_ref()
            .is_some_and(|n| n.unicast() && !n.multicast());
    // How a container is started is not LabLink's to change, and a file written
    // into one is gone with it.
    let fixable =
        |c: &&Cause| c.side == Side::Robot && c.blocking && ROBOT_FIXABLE.contains(&c.code);
    if f.robot.container.is_some() && causes.iter().any(|c| fixable(&c)) {
        return vec![];
    }
    let robot_change = causes
        .iter()
        .any(|c| c.side == Side::Robot && c.blocking && ROBOT_FIXABLE.contains(&c.code))
        .then(|| robot_change(f, distro, &rmw, domain, no_multicast));

    let mut out = Vec::new();
    for ch in runtimes(f, distro, &rmw, containers) {
        let mut needs = ch.needs.clone();
        let mut actions = Vec::new();
        if firewall {
            let (low, high) = port_range(domain);
            needs.push(Permission::Firewall);
            let active = f.here.firewall.active();
            actions.push(Action::AllowUdp {
                // ufw and firewalld are front ends of nftables.
                tool: ["ufw", "firewalld"]
                    .into_iter()
                    .find(|t| active.iter().any(|a| a == t))
                    .unwrap_or("nftables")
                    .into(),
                from: path.robot_address,
                low,
                high,
            });
        }
        if servers.is_some() && ch.rmw != "rmw_fastrtps_cpp" {
            continue;
        }
        for multicast in [true, false] {
            if multicast && (no_multicast || servers.is_some()) {
                continue;
            }
            out.push(Candidate {
                spec: EnvSpec {
                    distro: ch.distro.clone(),
                    runtime: ch.runtime.clone(),
                    domain,
                    rmw: ch.rmw.clone(),
                    interface: path.here_interface.clone(),
                    address: path.here_address,
                    robot_address: path.robot_address,
                    multicast,
                    robot_ports: if multicast || robot_change.is_some() {
                        vec![]
                    } else {
                        f.robot_ports()
                    },
                    overlays: overlays.to_vec(),
                    relay: false,
                    discovery_server: servers.map(str::to_string),
                    setup: setup_of(f, &ch.runtime, &ch.distro),
                },
                fixes: fixes.clone(),
                needs: needs.clone(),
                actions: actions.clone(),
                robot_change: robot_change.clone(),
                // Without multicast, a Humble Cyclone node listens where
                // only its own process knows.
                probe_index: !multicast && cyclone && robot_change.is_none(),
                limits: ch.limits.clone(),
            });
        }
    }
    out
}

/// Causes a relay gets around: DDS cannot pass, or the robot's nodes keep
/// to themselves. Its ends join each machine's ROS from the inside.
pub fn relay_helps(c: &Cause) -> bool {
    c.blocking
        && (matches!(
            c.code,
            Code::BehindGateway
                | Code::NoRoute
                | Code::ClientIsolation
                | Code::FirewallHere
                | Code::FirewallRobot
        ) || (c.side == Side::Robot
            && matches!(
                c.code,
                Code::LocalhostOnly
                    | Code::DiscoveryRange
                    | Code::SharedMemoryOnly
                    | Code::InterfaceDown
                    | Code::InterfaceWrong
            )))
}

/// A relay gets around everything that is in the way.
/// `wanted`: the user prefers one, whether or not something is in the way.
pub fn relay_possible(causes: &[Cause], wanted: bool) -> bool {
    (wanted || causes.iter().any(relay_helps)) && fatal(causes).iter().all(|c| relay_helps(c))
}

/// Relays, for when nothing better is possible. They come after every
/// candidate that lets ROS connect directly. `domain`: the one the relay
/// uses on this computer, never the robot's: two robots in one local domain
/// would share topics, and so would a simulator someone runs here.
pub fn relay_candidates(
    f: &Facts,
    causes: &[Cause],
    containers: &Containers,
    overlays: &[String],
    domain: u32,
    wanted: bool,
) -> Vec<Candidate> {
    let Some(distro) = f.robot_distro().filter(|_| relay_possible(causes, wanted)) else {
        return vec![];
    };
    let lo = Ipv4Addr::LOCALHOST;
    let here = f.here.distros.iter().find(|d| d.name == distro);
    let prefix = here.map_or(containers.managed.is_some(), |d| d.prefix.is_some());
    // As `Runtime::relay_rmw` has it, for what is installed or would be.
    let rmw = if prefix {
        "rmw_cyclonedds_cpp"
    } else {
        RELAY_RMW
    };
    let mut ways: Vec<Choice> = runtimes(f, distro, rmw, containers)
        .into_iter()
        .filter(|ch| ch.distro == distro && ch.rmw == ch.runtime.relay_rmw())
        .collect();
    // Or whatever ROS there is on this computer. Each end speaks DDS only on
    // its own machine, so the two distributions never meet in one domain; what
    // passes are messages, and only of types that both lay out alike.
    if f.here.host.python3 && f.here.host.bash {
        ways.extend(
            f.here
                .distros
                .iter()
                .filter(|d| d.name != distro)
                .map(|d| (d, installed(d)))
                .filter(|(d, r)| d.rmws.iter().any(|x| x == r.relay_rmw()))
                .map(|(d, runtime)| Choice {
                    distro: d.name.clone(),
                    rmw: runtime.relay_rmw().into(),
                    runtime,
                    needs: vec![],
                    limits: vec![format!("ROS 2 {} here, {distro} there: topics whose message type the two define differently are left out", d.name)],
                }),
        );
    }
    ways.sort_by_key(|c| (c.needs.len(), c.limits.len()));
    ways.into_iter()
        .map(|ch| {
            let mut needs = ch.needs;
            needs.push(Permission::Relay);
            let setup = setup_of(f, &ch.runtime, &ch.distro);
            let mut limits = ch.limits;
            limits.push("relayed through the SSH session: topics, and only the services, actions and parameters you name with --call; no node names".into());
            Candidate {
                spec: EnvSpec {
                    distro: ch.distro,
                    runtime: ch.runtime,
                    domain,
                    rmw: ch.rmw,
                    setup,
                    interface: if prefix && cfg!(target_os = "macos") {
                        "lo0".into()
                    } else {
                        "lo".into()
                    },
                    address: lo,
                    robot_address: lo,
                    multicast: false,
                    robot_ports: vec![],
                    overlays: overlays.to_vec(),
                    relay: true,
                    discovery_server: None,
                },
                fixes: causes.iter().filter(|c| c.blocking).map(|c| c.code).collect(),
                needs,
                actions: vec![],
                robot_change: None,
                probe_index: false,
                // Each end uses its own DDS: mixing vendors does not arise.
                limits,
            }
        })
        .collect()
}

/// This computer can run the relay's end: ROS 2 of the robot's distribution,
/// or a container of it.
pub fn relay_runs(f: &Facts, containers: &Containers) -> bool {
    !relay_candidates(f, &[], containers, &[], 0, true).is_empty()
}

/// What to do when it cannot.
pub fn relay_lacks(f: &Facts) -> String {
    let distro = f.robot_distro().unwrap_or("of the robot");
    if f.here.distros.iter().any(|d| d.name == distro) {
        let rmw = RELAY_RMW.replace('_', "-");
        return format!("The relay needs the package ros-{distro}-{rmw} on this computer: `sudo apt install ros-{distro}-{rmw}`.");
    }
    format!("The relay needs ROS 2 on this computer, best {distro}, the robot's distribution. Install it, or install Docker or Podman and let your account use it: LabLink then runs a container of ROS 2 {distro}.")
}

/// The environment the robot's nodes would need to be reachable.
fn robot_change(f: &Facts, distro: &str, rmw: &str, domain: u32, no_multicast: bool) -> QueryEnv {
    let mut q = QueryEnv {
        domain: Some(domain),
        rmw: Some(rmw.to_string()),
        ..QueryEnv::new(distro)
    };
    if let (true, Some(p)) = (rmw.contains("cyclone"), &f.path) {
        q.cyclone_uri = Some(
            EnvSpec {
                distro: distro.into(),
                runtime: Runtime::Native,
                domain,
                rmw: rmw.into(),
                interface: p.robot_interface.clone(),
                address: p.robot_address,
                robot_address: p.here_address,
                multicast: !no_multicast,
                robot_ports: vec![],
                overlays: vec![],
                relay: false,
                discovery_server: None,
                setup: None,
            }
            .cyclone_xml(),
        );
    }
    q
}

/// The file [`Permission::RobotEnv`] writes.
pub fn robot_env_file(q: &QueryEnv) -> String {
    let mut s = String::from("# Written by LabLink. Source it before starting ROS nodes that should be\n# reachable from the other computer. Delete it to go back; nothing else uses it.\nunset ROS_LOCALHOST_ONLY ROS_AUTOMATIC_DISCOVERY_RANGE ROS_STATIC_PEERS FASTDDS_BUILTIN_TRANSPORTS CYCLONEDDS_URI FASTRTPS_DEFAULT_PROFILES_FILE FASTDDS_DEFAULT_PROFILES_FILE\n");
    for e in q.exports() {
        s.push_str(&e);
        s.push('\n');
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diagnose::static_causes;
    use crate::diagnose::tests::{facts, net, with_env, with_ros};

    fn plan(f: &Facts, c: &Containers) -> Vec<Candidate> {
        candidates(f, &static_causes(f, None), c, &[], None)
    }
    fn docker(images: &[&str]) -> Containers {
        Containers {
            engine: Some("docker".into()),
            images: images.iter().map(|s| s.to_string()).collect(),
            managed: None,
        }
    }

    #[test]
    fn same_distribution_is_native_and_needs_nothing() {
        let f = facts("humble", "humble");
        let c = docker(&["lablink-ros-env:humble"]);
        let p = plan(&f, &c);
        assert_eq!(p[0].spec.runtime, Runtime::Native);
        assert!(p[0].needs.is_empty() && p[0].limits.is_empty() && p[0].spec.multicast);
        assert!(!p[1].spec.multicast, "unicast next");
        assert_eq!(p, plan(&f, &c), "deterministic");
    }

    #[test]
    fn mixed_distributions_prefer_isolation_over_a_direct_link() {
        let f = facts("jazzy", "humble");
        let p = plan(&f, &docker(&["ros:humble-ros-base"]));
        assert!(
            matches!(&p[0].spec.runtime, Runtime::Container { image, .. } if image == "ros:humble-ros-base")
        );
        assert_eq!(p[0].spec.distro, "humble");
        assert!(p[0].needs.is_empty());
        let p = plan(&f, &docker(&[]));
        assert!(
            p.iter().all(|c| !c.needs.is_empty()),
            "nothing without permission"
        );
        let p = plan(&f, &Containers::default());
        assert!(!p.is_empty());
        assert!(p
            .iter()
            .all(|c| c.needs == [Permission::CrossDistro] && !c.limits.is_empty()));
    }

    #[test]
    fn matching_vendors_do_not_make_mixed_distributions_compatible() {
        let mut f = facts("jazzy", "humble");
        with_env(&mut f.here, "RMW_IMPLEMENTATION=rmw_cyclonedds_cpp");
        with_env(&mut f.robot, "RMW_IMPLEMENTATION=rmw_cyclonedds_cpp");
        for c in plan(&f, &Containers::default()) {
            assert_eq!(c.needs, [Permission::CrossDistro]);
        }
    }

    #[test]
    fn cyclone_robot_needs_an_image_that_has_it() {
        let mut f = facts("jazzy", "humble");
        with_env(&mut f.robot, "RMW_IMPLEMENTATION=rmw_cyclonedds_cpp");
        let p = plan(&f, &docker(&["ros:humble-ros-base"]));
        assert!(p.iter().any(|c| c.needs == [Permission::Download]));
        assert!(!p.iter().any(|c| c.needs.is_empty()));
        let p = plan(
            &f,
            &docker(&["ros:humble-ros-base", "lablink-ros-env:humble"]),
        );
        assert!(p[0].needs.is_empty());
    }

    #[test]
    fn blocked_multicast_goes_straight_to_unicast_with_observed_ports() {
        let mut f = facts("humble", "humble");
        with_env(&mut f.robot, "RMW_IMPLEMENTATION=rmw_cyclonedds_cpp");
        f.robot.processes[0].udp = vec![
            ("0.0.0.0".parse().unwrap(), 7400),
            ("0.0.0.0".parse().unwrap(), 56236),
            ("10.9.0.11".parse().unwrap(), 52064),
        ];
        f.net = Some(net(true, false));
        let p = plan(&f, &Containers::default());
        assert_eq!(p.len(), 1);
        assert!(!p[0].spec.multicast && p[0].probe_index);
        assert_eq!(p[0].spec.robot_ports, [56236], "not the sending socket");
        let q = p[0].robot_env(&f).unwrap();
        q.validate().unwrap();
        assert!(q.cyclone_uri.unwrap().contains("ParticipantIndex"));
        assert!(with_participant_index(Some("file:///a.xml")).starts_with("file:///a.xml,<"));
        let own = "<CycloneDDS><Domain><General/></Domain></CycloneDDS>";
        let set = "<CycloneDDS><Domain><Discovery><ParticipantIndex>auto</ParticipantIndex></Discovery></Domain></CycloneDDS>";
        assert_eq!(with_participant_index(Some(set)), set);
        assert!(
            with_participant_index(Some(own)).starts_with("<CycloneDDS><Domain><General/><Disc")
        );
    }

    #[test]
    fn a_robot_that_must_change_is_never_changed_silently() {
        let mut f = facts("humble", "humble");
        with_env(&mut f.robot, "ROS_LOCALHOST_ONLY=1");
        let p = plan(&f, &Containers::default());
        let q = p[0].robot_change.as_ref().unwrap();
        assert!(!q.localhost_only);
        let file = robot_env_file(q);
        assert!(file.contains("unset ROS_LOCALHOST_ONLY"));
        for bad in ["restart", "kill", "systemctl"] {
            assert!(!file.contains(bad));
        }
    }

    #[test]
    fn unfixable_causes_give_no_candidates() {
        let none = |f: &Facts| assert!(plan(f, &docker(&["lablink-ros-env:humble"])).is_empty());
        let mut f = facts("humble", "humble");
        f.net = Some(net(false, false));
        none(&f);
        let mut f = facts("humble", "humble");
        with_env(&mut f.robot, "ROS_SECURITY_ENABLE=true");
        none(&f);
        let mut f = facts("humble", "humble");
        with_ros(&mut f.robot, None);
        none(&f);
        // The same setting here does not matter: it is replaced.
        let mut f = facts("humble", "humble");
        with_env(&mut f.here, "ROS_DOMAIN_ID=abc");
        assert!(!plan(&f, &Containers::default()).is_empty());
    }

    #[test]
    fn a_relay_needs_ros_here_best_the_robots_distribution() {
        let f = facts("jazzy", "humble");
        // Its ends never meet in one domain: another distribution will do.
        let r = relay_candidates(&f, &[], &Containers::default(), &[], 33, true);
        assert_eq!((r.len(), r[0].spec.distro.as_str()), (1, "jazzy"));
        assert_eq!(
            r[0].needs,
            [Permission::Relay],
            "nobody joins the robot's domain"
        );
        assert!(r[0].limits[0].contains("define differently"));
        // The robot's own, when it can be had without a download.
        let r = relay_candidates(&f, &[], &docker(&["lablink-ros-env:humble"]), &[], 33, true);
        assert_eq!(r[0].spec.distro, "humble");
        let r = relay_candidates(&f, &[], &docker(&[]), &[], 33, true);
        assert_eq!(r[0].spec.distro, "jazzy");
        let mut none = facts("humble", "humble");
        none.here.distros.clear();
        assert!(!relay_runs(&none, &Containers::default()));
        assert!(relay_lacks(&none).contains("Install it, or install Docker"));
        // ROS is there, but not the middleware the relay's end uses.
        let mut bare = facts("humble", "humble");
        bare.here.distros[0].rmws = vec!["rmw_cyclonedds_cpp".into()];
        assert!(!relay_runs(&bare, &Containers::default()));
        assert!(relay_lacks(&bare).contains("sudo apt install ros-humble-rmw-fastrtps-cpp"));
        assert!(relay_runs(&f, &docker(&["lablink-ros-env:humble"])));
        assert!(relay_runs(&f, &docker(&[])), "its image can be had");
        assert!(relay_runs(
            &facts("humble", "humble"),
            &Containers::default()
        ));
    }

    #[test]
    fn a_relay_is_offered_only_when_ros_cannot_connect_and_needs_permission() {
        let c = docker(&["lablink-ros-env:humble"]);
        let relays = |f: &Facts| relay_candidates(f, &static_causes(f, None), &c, &[], 33, false);
        assert!(relays(&facts("humble", "humble")).is_empty());
        let changes: [fn(&mut Facts); 4] = [
            |f| f.via_gateway = true,
            |f| f.path = None,
            |f| f.net = Some(net(false, false)),
            |f| with_env(&mut f.robot, "ROS_LOCALHOST_ONLY=1"),
        ];
        for change in changes {
            let mut f = facts("jazzy", "humble");
            change(&mut f);
            let r = relays(&f);
            assert_eq!(r.len(), 2, "the robot's distribution, then this computer's");
            assert_eq!(r[0].spec.distro, "humble");
            assert!(r[0].needs == [Permission::Relay] && !r[0].limits.is_empty());
            r[0].spec.validate().unwrap();
            let q = r[0].spec.query_env(std::path::Path::new("/d"));
            assert!(q.security.is_some(), "ROS stays with this user here");
            // It does not get around everything.
            with_env(&mut f.robot, "ROS_SECURITY_ENABLE=true");
            assert!(relays(&f).is_empty());
        }
    }

    #[test]
    fn firewall_rule_is_narrow_permissioned_and_reversible() {
        let mut f = facts("humble", "humble");
        f.here.firewall.ufw_enabled = Some(true);
        let mut n = net(true, true);
        n.here.unicast_rx = 0;
        n.here.multicast_rx = 0;
        f.net = Some(n);
        let p = plan(&f, &Containers::default());
        assert!(!p.is_empty());
        assert!(p.iter().all(|c| c.needs.contains(&Permission::Firewall)));
        let Scripts { query, apply, undo } = p[0].actions[0].scripts().unwrap();
        assert!(query.contains("ufw show added") && !query.contains("ufw allow proto"));
        let rule = "allow proto udp from 10.9.0.11 to any port 7400:7649";
        assert!(apply.contains(&format!("ufw {rule}")));
        assert!(undo.contains(&format!("ufw delete {rule}")));
        assert!(apply.contains("sudo -n") && !apply.contains("ufw disable"));
        let mut mac = f.clone();
        mac.here.firewall = crate::inspect::parse_firewall(&["macos=1".into()]);
        assert!(
            plan(&mac, &Containers::default()).is_empty(),
            "no Linux rule on a Mac"
        );
        let causes = static_causes(&mac, None);
        assert!(relay_possible(&causes, false));
        let c = causes
            .iter()
            .find(|c| c.code == Code::FirewallHere)
            .unwrap();
        assert!(!c.hint.as_ref().unwrap().contains("sudo"), "{c:?}");
        assert_eq!(crate::diagnose::remedy(c).unwrap().permission, None);
        f.robot_ip = Some("10.9.0.99".parse().unwrap());
        assert!(
            plan(&f, &Containers::default()).is_empty(),
            "no rule for an address the robot only claims"
        );
        let a = Action::RobotEnvFile {
            name: "../../.bashrc".into(),
            content: String::new(),
        };
        assert!(a.scripts().is_err());
    }

    #[test]
    fn relay_robot_env_adds_spdp_local_peers_for_default_cyclone_only() {
        let mut f = facts("humble", "humble");
        with_env(&mut f.robot, "RMW_IMPLEMENTATION=rmw_cyclonedds_cpp");
        let r = relay_candidates(
            &f,
            &static_causes(&f, None),
            &Containers::default(),
            &[],
            33,
            true,
        );
        assert_eq!(r.len(), 1);
        let q = r[0].robot_env(&f).unwrap();
        let uri = q.cyclone_uri.as_deref().unwrap();
        assert!(
            uri.contains("<AllowMulticast>spdp</AllowMulticast>"),
            "uri={uri}"
        );
        assert!(uri.contains("<Peer address=\"127.0.0.1\"/>"), "uri={uri}");
        assert!(
            uri.contains("<ParticipantIndex>auto</ParticipantIndex>"),
            "uri={uri}"
        );
        q.validate().unwrap();

        // Explicit robot CYCLONEDDS_URI (e.g. Jetson wired GO2 XML) must NEVER be overwritten.
        let mut f2 = facts("humble", "humble");
        with_env(&mut f2.robot, "RMW_IMPLEMENTATION=rmw_cyclonedds_cpp");
        with_env(
            &mut f2.robot,
            "CYCLONEDDS_URI=file:///etc/cyclonedds_jetson.xml",
        );
        let r2 = relay_candidates(
            &f2,
            &static_causes(&f2, None),
            &Containers::default(),
            &[],
            33,
            true,
        );
        let q2 = r2[0].robot_env(&f2).unwrap();
        assert_eq!(
            q2.cyclone_uri.as_deref(),
            Some("file:///etc/cyclonedds_jetson.xml")
        );

        // FastDDS robot must not receive a CycloneDDS URI.
        let mut f3 = facts("humble", "humble");
        with_env(&mut f3.robot, "RMW_IMPLEMENTATION=rmw_fastrtps_cpp");
        let r3 = relay_candidates(
            &f3,
            &static_causes(&f3, None),
            &Containers::default(),
            &[],
            33,
            true,
        );
        let q3 = r3[0].robot_env(&f3).unwrap();
        assert!(q3.cyclone_uri.is_none());
    }
}
