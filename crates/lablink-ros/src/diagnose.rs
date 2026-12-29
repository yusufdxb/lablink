//! From facts to causes. Everything here is pure: the same facts always
//! give the same causes in the same order, and every cause names the check
//! it fails, the side it is on and the evidence for it.

use crate::dds::{IfaceSel, Vendor};
use crate::env::{default_rmw, EnvSource};
use crate::inspect::Inspection;
use crate::plan::Permission;
use crate::probe::{Delivery, MsgDefs, NetResult, ProbeError, Topic};
use crate::redact::redact_secrets;
use crate::script::QueryEnv;
use crate::spec::{port_range, EnvSpec};
use crate::store::Claims;
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Side {
    Here,
    Robot,
    /// The network, or the two sides together.
    Between,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Code {
    // routing
    BehindGateway,
    NoRoute,
    TailscalePath,
    RoutedPath,
    ClientIsolation,
    FirewallHere,
    FirewallRobot,
    MulticastBlocked,
    FragmentsLost,
    NetworkUntested,
    RelayDown,
    // environment
    RosMissingHere,
    RosMissingRobot,
    DomainInvalid,
    DomainMismatch,
    SharedDomain,
    LocalhostOnly,
    DiscoveryRange,
    SharedMemoryOnly,
    SecurityEnabled,
    DiscoveryServer,
    StaleShellEnv,
    StaleDaemon,
    NodesDisagree,
    UnreadableNodes,
    // DDS
    DdsConfigUnreadable,
    InterfaceMissing,
    InterfaceDown,
    InterfaceWrong,
    MulticastDisabled,
    StalePeers,
    ReceiveBuffer,
    // middleware and distribution
    RmwNotInstalled,
    RmwMismatch,
    DistroMismatch,
    // observed over ROS
    ProbeFailed,
    NoDelivery,
    OneWayDelivery,
    LargeMessagesLost,
    GraphHidden,
    GraphBroken,
    QosIncompatible,
    TypeNameMismatch,
    TypeDefinitionMismatch,
    MissingMessageType,
    TopicNotPublished,
    TopicSilent,
}

/// The checks, in the order they are reported.
pub const CHECKS: [(&str, &str); 12] = [
    ("routing", "Network path"),
    ("isolation", "Client isolation"),
    ("firewall", "Unicast UDP and firewalls"),
    ("multicast", "Multicast"),
    ("ros", "ROS installation"),
    ("environment", "ROS environment"),
    ("dds", "DDS configuration and interfaces"),
    ("middleware", "Distribution and RMW"),
    ("delivery", "Message delivery"),
    ("discovery", "ROS graph"),
    ("types", "Message definitions"),
    ("qos", "Topics and QoS"),
];

impl Code {
    pub fn check(self) -> &'static str {
        use Code::*;
        match self {
            BehindGateway | NoRoute | TailscalePath | RoutedPath | NetworkUntested | RelayDown => {
                "routing"
            }
            ClientIsolation => "isolation",
            FirewallHere | FirewallRobot | FragmentsLost => "firewall",
            MulticastBlocked => "multicast",
            RosMissingHere | RosMissingRobot => "ros",
            DomainInvalid | DomainMismatch | SharedDomain | LocalhostOnly | DiscoveryRange
            | SharedMemoryOnly | SecurityEnabled | DiscoveryServer | StaleShellEnv
            | NodesDisagree | UnreadableNodes => "environment",
            DdsConfigUnreadable | InterfaceMissing | InterfaceDown | InterfaceWrong
            | MulticastDisabled | StalePeers | ReceiveBuffer => "dds",
            RmwNotInstalled | RmwMismatch | DistroMismatch => "middleware",
            ProbeFailed | NoDelivery | OneWayDelivery | LargeMessagesLost => "delivery",
            GraphHidden | GraphBroken | StaleDaemon => "discovery",
            TypeNameMismatch | TypeDefinitionMismatch | MissingMessageType => "types",
            QosIncompatible | TopicNotPublished | TopicSilent => "qos",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cause {
    pub code: Code,
    pub side: Side,
    /// It prevents a connection (otherwise: worth knowing).
    pub blocking: bool,
    pub summary: String,
    pub evidence: Vec<String>,
    /// What a person can do about it, when LabLink does not.
    pub hint: Option<String>,
    /// Which case of `code` it is, where that says more (a name such as `unreachable-locators`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finding: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Verdict {
    Pass,
    Warn,
    Fail,
    NotTested,
}

impl Verdict {
    pub fn label(self) -> &'static str {
        match self {
            Verdict::Pass => "PASS",
            Verdict::Warn => "WARN",
            Verdict::Fail => "FAIL",
            Verdict::NotTested => "NOT TESTED",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    pub id: String,
    pub title: String,
    pub verdict: Verdict,
    pub summary: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PathKind {
    /// Both have an address in one subnet.
    Lan,
    Tailscale,
    /// Through at least one router.
    Routed,
}

/// How this computer and the robot reach each other.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetPath {
    pub kind: PathKind,
    pub here_interface: String,
    pub here_address: Ipv4Addr,
    pub robot_interface: String,
    pub robot_address: Ipv4Addr,
    pub wireless: bool,
}

/// Everything known about one connection before anything is changed.
#[derive(Debug, Clone, Serialize)]
pub struct Facts {
    pub device: String,
    pub here: Inspection,
    pub robot: Inspection,
    /// Where LabLink reaches the robot, and whether that is through a
    /// gateway device.
    pub robot_ip: Option<Ipv4Addr>,
    pub via_gateway: bool,
    pub path: Option<NetPath>,
    pub net: Option<NetResult>,
    pub net_error: Option<String>,
    /// macOS keeps this program, and the ROS it starts, off the local network.
    pub local_network_denied: bool,
}

impl Facts {
    pub fn robot_distro(&self) -> Option<&str> {
        self.robot
            .distro
            .as_deref()
            .filter(|d| self.robot.distros.iter().any(|x| x.name == *d))
    }

    /// The environment the robot's nodes use.
    pub fn robot_env(&self) -> Option<QueryEnv> {
        let d = self.robot_distro()?;
        let at = self.robot.installation();
        Some(QueryEnv {
            root: at.and_then(|i| i.prefix.clone()),
            setup: at.and_then(|i| i.setup.clone()),
            container: self.robot.container.clone(),
            ..QueryEnv::from_env(d, &self.robot.effective)
        })
    }

    /// The workspaces of the robot's nodes, overlays first. Only processes of
    /// the login user can be read, so this never names another user's.
    pub fn robot_prefixes(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for p in std::iter::once(self.robot.effective.prefixes())
            .chain(self.robot.processes.iter().map(|p| p.env.prefixes()))
            .flatten()
        {
            if !p.starts_with("/opt/ros/") && !out.contains(&p) && out.len() < 400 {
                out.push(p);
            }
        }
        out
    }

    /// Discovery ports of running robot nodes outside the well-known ones
    /// (Cyclone DDS without a participant index picks random ports).
    pub fn robot_ports(&self) -> Vec<u16> {
        if !self.robot.effective_rmw().contains("cyclone") {
            return vec![];
        }
        let (lo, hi) = port_range(self.robot.effective_domain());
        let mut v: Vec<u16> = self
            .robot
            .processes
            .iter()
            .filter(|p| p.udp.iter().any(|(_, port)| u32::from(*port) == lo))
            .flat_map(|p| p.udp.iter())
            // The receive socket listens on every address; the ones bound
            // to an address only send.
            .filter(|(a, port)| a.is_unspecified() && !(lo..=hi).contains(&u32::from(*port)))
            .map(|(_, port)| *port)
            .collect();
        v.sort_unstable();
        v.dedup();
        v.truncate(48);
        v
    }

    /// The robot has running ROS nodes.
    pub fn robot_nodes_running(&self) -> bool {
        self.robot.effective_source == EnvSource::RunningNodes
    }
}

/// Paths worth testing, most promising first: a shared network that holds
/// the address LabLink uses, other shared networks, then that address
/// itself however it is routed.
pub fn paths(here: &Inspection, robot: &Inspection, robot_ip: Option<Ipv4Addr>) -> Vec<NetPath> {
    let usable = |i: &Inspection, name: &str| {
        i.link(name)
            .is_none_or(|l| l.up && !l.virtual_bridge() && !l.tailscale())
    };
    let wifi = |i: &Inspection, n: &str| i.link(n).is_some_and(|l| l.wireless);
    let mut v: Vec<NetPath> = Vec::new();
    for x in &here.addresses {
        for y in &robot.addresses {
            if x.net.addr().is_loopback()
                || y.net.addr().is_loopback()
                || x.net.trunc() != y.net.trunc()
                || x.net.prefix_len() >= 31
                || x.net.addr() == y.net.addr()
                || !usable(robot, &y.interface)
            {
                continue;
            }
            // A bridge here is a real path when LabLink itself uses it.
            if !usable(here, &x.interface) && robot_ip != Some(y.net.addr()) {
                continue;
            }
            v.push(NetPath {
                kind: PathKind::Lan,
                here_interface: x.interface.clone(),
                here_address: x.net.addr(),
                robot_interface: y.interface.clone(),
                robot_address: y.net.addr(),
                wireless: wifi(here, &x.interface) || wifi(robot, &y.interface),
            });
        }
    }
    v.sort_by_key(|p| robot_ip != Some(p.robot_address));
    if let (Some(ip), Some((dev, src))) = (robot_ip, &here.peer_route) {
        let on = robot.addresses.iter().find(|a| a.net.addr() == ip);
        if let Some(on) = on.filter(|_| !v.iter().any(|p| p.robot_address == ip)) {
            let ts = here.link(dev).is_some_and(|l| l.tailscale())
                || robot.link(&on.interface).is_some_and(|l| l.tailscale());
            v.push(NetPath {
                kind: if ts {
                    PathKind::Tailscale
                } else {
                    PathKind::Routed
                },
                here_interface: dev.clone(),
                here_address: *src,
                robot_interface: on.interface.clone(),
                robot_address: ip,
                wireless: false,
            });
        }
    }
    v.truncate(3);
    v
}

/// The discovery-relevant configuration of one side.
struct Conf<'a> {
    side: Side,
    who: String,
    ins: &'a Inspection,
    distro: Option<String>,
    domain: Result<u32, String>,
    rmw: String,
    rmw_installed: bool,
    localhost: bool,
    range: Option<String>,
    server: Option<String>,
    shm_only: bool,
    security: bool,
    interfaces: Vec<(IfaceSel, String)>,
    multicast_off: bool,
    peers: Vec<String>,
    unreadable: Vec<String>,
    managed: bool,
}

fn conf<'a>(side: Side, who: &str, ins: &'a Inspection) -> Conf<'a> {
    let e = &ins.effective;
    let rmw = ins.effective_rmw();
    let vendor = if rmw.contains("cyclone") {
        Vendor::Cyclone
    } else {
        Vendor::FastDds
    };
    let mut c = Conf {
        side,
        who: who.to_string(),
        ins,
        distro: ins.distro.clone(),
        domain: e.domain().map(|d| d.unwrap_or(0)),
        rmw_installed: ins
            .distro
            .as_ref()
            .and_then(|d| ins.distros.iter().find(|x| &x.name == d))
            .is_none_or(|d| d.rmws.is_empty() || d.rmws.contains(&rmw)),
        rmw,
        localhost: e.localhost_only(),
        range: e.discovery_range().map(str::to_string),
        server: e.get("ROS_DISCOVERY_SERVER").map(str::to_string),
        shm_only: e
            .get("FASTDDS_BUILTIN_TRANSPORTS")
            .is_some_and(|t| t.eq_ignore_ascii_case("SHM"))
            && vendor == Vendor::FastDds,
        security: e.security(),
        interfaces: vec![],
        multicast_off: false,
        peers: e.static_peers(),
        unreadable: vec![],
        managed: false,
    };
    // Only the configuration of the middleware in use counts.
    for d in ins.dds.iter().filter(|d| d.vendor == vendor) {
        if let Some(p) = &d.problem {
            c.unreadable.push(format!("{} ({p})", d.source));
            continue;
        }
        c.multicast_off |= d.multicast_disabled();
        c.peers.extend(d.peers.iter().cloned());
        c.interfaces
            .extend(d.interfaces.iter().map(|i| (i.clone(), d.source.clone())));
    }
    c
}

fn managed_conf<'a>(ins: &'a Inspection, f_robot: &Inspection, s: &EnvSpec) -> Conf<'a> {
    Conf {
        side: Side::Here,
        who: "this computer".into(),
        ins,
        distro: Some(s.distro.clone()),
        domain: Ok(s.domain),
        rmw: s.rmw.clone(),
        rmw_installed: true,
        localhost: false,
        range: None,
        // The same servers, whatever each side calls them.
        server: s
            .discovery_server
            .as_ref()
            .and_then(|_| f_robot.effective.get("ROS_DISCOVERY_SERVER"))
            .map(str::to_string),
        shm_only: false,
        security: false,
        interfaces: if s.relay {
            vec![]
        } else {
            vec![(
                IfaceSel {
                    name: Some(s.interface.clone()),
                    ..Default::default()
                },
                "LabLink's managed environment".into(),
            )]
        },
        multicast_off: !s.multicast,
        peers: if s.multicast {
            vec![]
        } else {
            vec![s.robot_address.to_string()]
        },
        unreadable: vec![],
        managed: true,
    }
}

struct Causes(Vec<Cause>);

impl Causes {
    fn add(&mut self, code: Code, side: Side, blocking: bool, summary: String) -> &mut Cause {
        self.0.push(Cause {
            code,
            side,
            blocking,
            summary,
            evidence: vec![],
            hint: None,
            finding: None,
        });
        self.0.last_mut().unwrap()
    }
}

/// The causes found without any ROS traffic. `managed`: judge LabLink's
/// environment for this computer instead of the user's own.
pub fn static_causes(f: &Facts, managed: Option<&EnvSpec>) -> Vec<Cause> {
    let mut out = Causes(vec![]);
    network(f, managed, &mut out);
    let robot = conf(Side::Robot, &f.device, &f.robot);
    let here = match managed {
        Some(s) => managed_conf(&f.here, &f.robot, s),
        None => conf(Side::Here, "this computer", &f.here),
    };
    if f.robot_distro().is_none() {
        out.add(
            Code::RosMissingRobot,
            Side::Robot,
            true,
            match &f.robot.distro {
                _ if f.robot.containers.len() > 1 => format!(
                    "{}: ROS 2 runs in several containers there ({}); choose one with `lablink ros connect {} --container NAME`",
                    f.device,
                    f.robot.containers.iter().map(|c| c.container.name.as_str()).collect::<Vec<_>>().join(", "),
                    f.device
                ),
                _ if f.robot.contained => format!("{}: ROS 2 runs there in a container, and the account {} may not use the container engine", f.device, f.robot.host.user),
                Some(d) => format!("{}: its nodes use ROS 2 {d}, but LabLink found no installation of it that it can use", f.device),
                None => format!("{}: no ROS 2 found, neither installed nor in a running container", f.device),
            },
        );
        if f.robot.contained {
            out.0.last_mut().unwrap().hint = Some(format!("On {}, an administrator can allow it with `sudo usermod -aG docker {}` (this gives the account the rights of root there); then connect again. Or add the device with an account that may use docker.", f.device, f.robot.host.user));
        }
    } else if !f.robot.host.python3 || !f.robot.host.bash {
        out.add(
            Code::RosMissingRobot,
            Side::Robot,
            true,
            format!(
                "{}: python3 and bash are needed to test ROS there",
                f.device
            ),
        );
    }
    let here_ros = managed.is_some() || f.here.distros.iter().any(|d| d.ros2_cli);
    if !here_ros {
        out.add(
            Code::RosMissingHere,
            Side::Here,
            true,
            "no ROS 2 installation on this computer".into(),
        );
    }
    side_causes(f, &robot, &mut out);
    if here_ros {
        side_causes(f, &here, &mut out);
        pair_causes(f, &here, &robot, &mut out);
    }
    if managed.is_some_and(|m| m.relay) {
        // The relay joins the robot's nodes where they are.
        out.0.retain(|c| {
            !crate::plan::relay_helps(c)
                && !matches!(
                    c.code,
                    Code::RmwMismatch | Code::DiscoveryServer | Code::DomainMismatch
                )
        });
    }
    for c in &mut out.0 {
        c.summary = redact_secrets(&c.summary);
        c.evidence.iter_mut().for_each(|e| *e = redact_secrets(e));
    }
    out.0
}

fn network(f: &Facts, managed: Option<&EnvSpec>, out: &mut Causes) {
    if managed.is_some_and(|m| m.relay) {
        // DDS does not cross the network at all.
        return;
    }
    if f.via_gateway {
        out.add(
            Code::BehindGateway,
            Side::Between,
            true,
            format!(
                "{} is only reachable through a gateway device; DDS does not cross it",
                f.device
            ),
        )
        .hint = Some("Connect to the gateway device, or join the robot's own network.".into());
        if let Some(c) = &f.robot.container {
            let last = out.0.last_mut().unwrap();
            last.summary = format!(
                "the container {} on {} has a network of its own; DDS does not cross it",
                c.name, f.device
            );
            last.hint = Some("The relay reaches it as it is. For direct DDS, start the container with `--network host`.".into());
        }
        return;
    }
    let Some(p) = &f.path else {
        out.add(
            Code::NoRoute,
            Side::Between,
            true,
            format!("no direct network path to {}: it does not hold the address LabLink reaches it at (NAT, a port forwarder or a tailnet in userspace mode), and no subnet is shared; SSH works, ROS cannot", f.device),
        )
        .hint = Some(
            "For native DDS, put both machines on a shared routed subnet or a kernel-mode Tailscale/VPN interface (userspace-mode tailnets cannot carry UDP/DDS); or use --allow relay as a fallback."
                .into(),
        );
        return;
    };
    let label = format!(
        "{} {} -> {} {}",
        p.here_interface, p.here_address, p.robot_interface, p.robot_address
    );
    match p.kind {
        PathKind::Tailscale => {
            out.add(
                Code::TailscalePath,
                Side::Between,
                false,
                "the path is Tailscale: it carries no multicast, so discovery must be unicast"
                    .into(),
            )
            .evidence = vec![label.clone()];
        }
        PathKind::Routed => {
            out.add(
                Code::RoutedPath,
                Side::Between,
                false,
                "the machines are on different subnets: multicast discovery does not cross routers"
                    .into(),
            )
            .evidence = vec![label.clone()];
        }
        // The probes below are small programs macOS may let through, unlike ROS.
        PathKind::Lan if f.local_network_denied => {
            out.add(
                Code::FirewallHere,
                Side::Here,
                true,
                "macOS does not let LabLink use the local network, so ROS here cannot reach the robot directly".into(),
            )
            .hint = Some("Allow LabLink in System Settings, Privacy & Security, Local Network, then connect again.".into());
            return;
        }
        PathKind::Lan => {}
    }
    let Some(n) = &f.net else {
        out.add(
            Code::NetworkUntested,
            Side::Between,
            false,
            format!(
                "the network could not be tested: {}",
                f.net_error.as_deref().unwrap_or("no result")
            ),
        );
        return;
    };
    let ev = vec![
        label,
        format!(
            "received here from the robot: unicast {}, multicast {}, large {}",
            n.here.unicast_rx, n.here.multicast_rx, n.here.large_rx
        ),
        format!(
            "received by the robot from here: unicast {}, multicast {}, large {}",
            n.robot.unicast_rx, n.robot.multicast_rx, n.robot.large_rx
        ),
        format!("ping: {}", if n.ping() { "answered" } else { "no answer" }),
    ];
    let (lo, hi) = port_range(f.robot.effective_domain());
    if let Some(e) = n.here.error.as_ref().or(n.robot.error.as_ref()) {
        let c = out.add(
            Code::NetworkUntested,
            Side::Between,
            false,
            format!("the network could not be tested: {e}"),
        );
        c.evidence = ev;
        return;
    }
    if !n.unicast() {
        if n.here.unicast_rx == 0 && n.robot.unicast_rx == 0 && !n.ping() {
            if p.kind == PathKind::Lan {
                let c = out.add(
                    Code::ClientIsolation,
                    Side::Between,
                    true,
                    format!("nothing passes directly between this computer and {} although they share a network{}", f.device, if p.wireless { " (Wi-Fi client isolation?)" } else { "" }),
                );
                c.hint = Some("Turn off client (AP) isolation on the access point, use a cable or another network, or connect both through Tailscale. No setting on either machine can fix this.".into());
                c.evidence = ev;
            } else {
                let c = out.add(
                    Code::NoRoute,
                    Side::Between,
                    true,
                    format!("no packet reaches {} directly", f.device),
                );
                c.evidence = ev;
            }
            return;
        }
        for (rx, side, who, from) in [
            (
                n.here.unicast_rx,
                Side::Here,
                "this computer",
                p.robot_address,
            ),
            (
                n.robot.unicast_rx,
                Side::Robot,
                f.device.as_str(),
                p.here_address,
            ),
        ] {
            if rx > 0 {
                continue;
            }
            let ins = if side == Side::Here {
                &f.here
            } else {
                &f.robot
            };
            let active = ins.firewall.active();
            let c = out.add(
                if side == Side::Here {
                    Code::FirewallHere
                } else {
                    Code::FirewallRobot
                },
                side,
                true,
                format!(
                    "UDP in the DDS port range does not reach {who} ({})",
                    if active.is_empty() {
                        "a firewall, on it or in the network".to_string()
                    } else {
                        format!("{} is active there", active.join(", "))
                    }
                ),
            );
            c.hint = Some(if ins.firewall.macos {
                format!("{ON_A_MAC} if the firewall is on (System Settings, Network, Firewall), let the ROS programs receive connections. A router between two networks blocks UDP {lo}-{hi} from {from} as well.")
            } else {
                format!("On {who}: allow UDP {lo}-{hi} from {from}, e.g. `sudo ufw allow proto udp from {from} to any port {lo}:{hi}`.")
            });
            c.evidence = ev.clone();
            c.finding = Some("asymmetric-path".into());
        }
        if n.here.unicast_rx == 0 && n.robot.unicast_rx == 0 {
            // Neither way: nothing asymmetric about it.
            for c in out.0.iter_mut() {
                c.finding = None;
            }
        }
        return;
    }
    if !n.multicast() && p.kind == PathKind::Lan {
        // Fatal only for an environment that depends on multicast.
        let needs = managed.is_none_or(|m| m.multicast) && !lists_peer(f, managed);
        let c = out.add(
            Code::MulticastBlocked,
            Side::Between,
            needs,
            format!(
                "multicast does not pass between the machines{}, so default ROS discovery finds nothing",
                if p.wireless { " (common on Wi-Fi)" } else { "" }
            ),
        );
        c.evidence = ev.clone();
        c.finding = match (n.here.multicast_rx > 0, n.robot.multicast_rx > 0) {
            (true, false) => Some("multicast-only-to-here".into()),
            (false, true) => Some("multicast-only-to-robot".into()),
            _ => None,
        };
        c.hint = Some("Use unicast discovery, or allow multicast (239.255.0.1) on the access point and in the firewalls.".into());
    }
    if !n.large() {
        let c = out.add(
            Code::FragmentsLost,
            Side::Between,
            false,
            "datagrams larger than one packet are lost on this path: large messages (images, point clouds) will not arrive".into(),
        );
        c.evidence = ev;
        c.hint =
            Some("Check the MTU on both ends and any firewall that drops IP fragments.".into());
    }
}

/// A path that loses packets: test messages are sent again until they pass,
/// but a stream of large messages falls behind for good. A little is
/// left unsaid.
pub fn lossy(f: &Facts) -> Option<Cause> {
    let n = f.net.as_ref().filter(|n| n.large())?;
    let p = n.large_loss();
    (p >= 15).then(|| Cause {
        code: Code::FragmentsLost,
        side: Side::Between,
        blocking: false,
        summary: format!("this path loses packets: {p} % of the test datagrams of 16 kB did not arrive, so large messages (images, point clouds) will be late or missing"),
        evidence: vec![],
        hint: Some("A stronger Wi-Fi signal, another channel or a cable helps. Otherwise use the relay (--via relay): on a direct connection, one computer on a weak link slows the robot's publishers down for everybody.".into()),
        finding: None,
    })
}

/// The user's own environment already names the robot as a peer.
fn lists_peer(f: &Facts, managed: Option<&EnvSpec>) -> bool {
    managed.is_none()
        && conf(Side::Here, "", &f.here)
            .peers
            .iter()
            .any(|p| same_host(p, &f.robot))
}

fn same_host(peer: &str, other: &Inspection) -> bool {
    let host = peer.split(':').next().unwrap_or(peer);
    let h = &other.host.hostname;
    other
        .addresses
        .iter()
        .any(|a| a.net.addr().to_string() == host)
        || (!h.is_empty()
            && (host.eq_ignore_ascii_case(h) || host.eq_ignore_ascii_case(&format!("{h}.local"))))
}

fn side_causes(f: &Facts, c: &Conf, out: &mut Causes) {
    let who = &c.who;
    let side = c.side;
    let from = if c.managed {
        "LabLink's managed environment".to_string()
    } else {
        c.ins.effective_source.label().to_string()
    };
    if c.security {
        out.add(
            Code::SecurityEnabled,
            side,
            true,
            format!("{who}: ROS 2 security (SROS 2) is on; only participants with its keys may join"),
        )
        .hint = Some("Create keys for this computer in the robot's keystore; LabLink does not handle DDS Security keys.".into());
    }
    if let Err(raw) = &c.domain {
        out.add(
            Code::DomainInvalid,
            side,
            true,
            format!("{who}: ROS_DOMAIN_ID '{raw}' is not a number from 0 to 232"),
        )
        .evidence = vec![from.clone()];
    }
    if c.localhost {
        out.add(
            Code::LocalhostOnly,
            side,
            true,
            format!("{who}: ROS_LOCALHOST_ONLY=1 keeps all ROS traffic on that machine"),
        )
        .evidence = vec![from.clone()];
    }
    if let Some(r) = &c.range {
        // Humble does not know the variable.
        if c.distro.as_deref() != Some("humble") && (r == "LOCALHOST" || r == "OFF") {
            out.add(
                Code::DiscoveryRange,
                side,
                true,
                format!("{who}: ROS_AUTOMATIC_DISCOVERY_RANGE={r} keeps discovery on that machine"),
            )
            .evidence = vec![from.clone()];
        }
    }
    if c.shm_only {
        out.add(
            Code::SharedMemoryOnly,
            side,
            true,
            format!("{who}: FASTDDS_BUILTIN_TRANSPORTS=SHM turns the network off"),
        );
    }
    if !c.rmw_installed {
        out.add(
            Code::RmwNotInstalled,
            side,
            true,
            format!(
                "{who}: {} is selected but not installed for ROS 2 {}",
                c.rmw,
                c.distro.as_deref().unwrap_or("?")
            ),
        )
        .hint = c
            .distro
            .as_ref()
            .map(|d| format!("sudo apt install ros-{d}-{}", c.rmw.replace('_', "-")));
    }
    for u in &c.unreadable {
        // Cyclone refuses to start with a missing file; Fast DDS ignores it.
        out.add(
            Code::DdsConfigUnreadable,
            side,
            c.rmw.contains("cyclone"),
            format!("{who}: DDS configuration {u}"),
        );
    }
    interfaces(f, c, out);
    if c.managed {
        return;
    }
    if !c.ins.processes_agree {
        out.add(
            Code::NodesDisagree,
            side,
            false,
            format!("{who}: its running ROS processes do not all use the same discovery settings; LabLink follows the most common ones"),
        );
    }
    let domains = c.ins.domains_in_use();
    if side == Side::Robot && domains.len() > 1 {
        let used = c.ins.effective_domain();
        let l: Vec<String> = domains.iter().map(u32::to_string).collect();
        out.add(
            Code::NodesDisagree,
            side,
            false,
            format!(
                "{who}: ROS runs in the domains {} there; this connection is with domain {used}",
                l.join(", ")
            ),
        )
        .hint = Some(format!(
            "Choose another one with `lablink ros connect {who} --domain N`."
        ));
    }
    let others: Vec<&str> = c
        .ins
        .containers
        .iter()
        .filter(|x| x.nodes > 0 && Some(&x.container) != c.ins.container.as_ref())
        .map(|x| x.container.name.as_str())
        .collect();
    if side == Side::Robot && !others.is_empty() {
        out.add(
            Code::NodesDisagree,
            side,
            false,
            format!("{who}: ROS nodes also run in the container(s) {} there, which this connection does not include", others.join(", ")),
        )
        .hint = Some(format!("Choose one with `lablink ros connect {who} --container NAME`."));
    }
    if c.ins.unreadable_processes > 0 {
        out.add(
            Code::UnreadableNodes,
            side,
            false,
            format!(
                "{who}: {} ROS process(es) of another user; their settings cannot be read",
                c.ins.unreadable_processes
            ),
        );
    }
    if c.ins.effective_source == EnvSource::RunningNodes
        && (!c.ins.shell.lines.is_empty() || !c.ins.shell.sourced.is_empty())
    {
        let sh = c.ins.shell.env();
        let shell = (
            sh.domain().ok().flatten().unwrap_or(0),
            sh.rmw().unwrap_or(default_rmw(None)).to_string(),
        );
        if Ok(shell.0) != c.domain || shell.1 != c.rmw {
            out.add(
                Code::StaleShellEnv,
                side,
                false,
                format!(
                    "{who}: running nodes use domain {} / {}, but a new terminal gets domain {} / {}",
                    c.domain.clone().unwrap_or(0),
                    c.rmw,
                    shell.0,
                    shell.1
                ),
            )
            .hint = Some("Nodes started from a new terminal will not find the running ones.".into());
        }
    }
    for d in &c.ins.daemons {
        let dd = d.domain.unwrap_or(0);
        if Ok(dd) == c.domain && d.rmw.as_ref().is_some_and(|r| *r != c.rmw) {
            out.add(
                Code::StaleDaemon,
                side,
                false,
                format!("{who}: a ros2 daemon (pid {}) runs with {}, not {}; `ros2 node list` shows its outdated view", d.pid, d.rmw.as_deref().unwrap_or("?"), c.rmw),
            )
            .hint = Some("Run `ros2 daemon stop` there; it only affects the ros2 command line.".into());
        }
    }
}

fn interfaces(f: &Facts, c: &Conf, out: &mut Causes) {
    let who = &c.who;
    let wanted = f.path.as_ref().map(|p| match c.side {
        Side::Robot => (p.robot_interface.as_str(), p.robot_address),
        _ => (p.here_interface.as_str(), p.here_address),
    });
    let mut problems: Vec<(Code, String)> = Vec::new();
    let mut good = false;
    for (sel, source) in &c.interfaces {
        if sel.auto {
            good = true;
            continue;
        }
        if let Some(n) = &sel.name {
            match c.ins.link(n) {
                None => problems.push((
                    Code::InterfaceMissing,
                    format!(
                        "{who}: {source} binds DDS to '{n}', which does not exist (it has {})",
                        c.ins
                            .links
                            .iter()
                            .map(|l| l.name.as_str())
                            .filter(|l| *l != "lo")
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                )),
                Some(l) if !l.up => problems.push((
                    Code::InterfaceDown,
                    format!("{who}: {source} binds DDS to '{n}', which is down"),
                )),
                Some(_) => match wanted {
                    Some((w, _)) if w != n => problems.push((
                        Code::InterfaceWrong,
                        format!("{who}: {source} binds DDS to '{n}', but the path to the other machine is '{w}'"),
                    )),
                    _ => good = true,
                },
            }
        } else if let Some(a) = &sel.address {
            let held = c
                .ins
                .addresses
                .iter()
                .any(|x| x.net.addr().to_string() == *a);
            match wanted {
                _ if a == "127.0.0.1" => {}
                _ if !held => problems.push((
                    Code::InterfaceMissing,
                    format!("{who}: {source} binds DDS to address {a}, which it does not have"),
                )),
                Some((_, w)) if w.to_string() != *a => problems.push((
                    Code::InterfaceWrong,
                    format!("{who}: {source} binds DDS to {a}, but the path to the other machine uses {w}"),
                )),
                _ => good = true,
            }
        }
    }
    // One good interface is enough for Fast DDS; Cyclone refuses to start
    // when any named one is missing.
    let cyclone = c.rmw.contains("cyclone");
    let any = !problems.is_empty();
    for (code, msg) in problems {
        let blocking = !good || (cyclone && code == Code::InterfaceMissing);
        out.add(code, c.side, blocking, msg);
    }
    // What running Cyclone nodes really use, whatever the configuration
    // says: their sending socket is bound to the interface they chose.
    if let (Some((w, addr)), true, false) = (wanted, cyclone && !c.managed, any) {
        let used: Vec<Ipv4Addr> = c
            .ins
            .processes
            .iter()
            .filter(|p| p.is_node())
            .flat_map(|p| p.udp.iter().map(|(a, _)| *a))
            .filter(|a| !a.is_unspecified() && !a.is_loopback() && !a.is_multicast())
            .collect();
        if !used.is_empty() && !used.contains(&addr) {
            let u = used[0];
            let name = c
                .ins
                .addresses
                .iter()
                .find(|a| a.net.addr() == u)
                .map_or("?", |a| a.interface.as_str());
            out.add(
                Code::InterfaceWrong,
                c.side,
                true,
                format!("{who}: its running Cyclone DDS nodes chose '{name}' ({u}), but the path to the other machine is '{w}' ({addr})"),
            )
            .evidence = vec!["UDP sockets of the running nodes (/proc/net/udp)".into()];
        }
    }
}

fn pair_causes(f: &Facts, h: &Conf, r: &Conf, out: &mut Causes) {
    if let (Ok(a), Ok(b)) = (&h.domain, &r.domain) {
        if a != b {
            out.add(
                Code::DomainMismatch,
                Side::Between,
                true,
                format!("this computer uses ROS domain {a}, {} uses domain {b}: they never discover each other", f.device),
            )
            .evidence = vec![format!("{} ({})", f.device, r.ins.effective_source.label())];
        }
    }
    if let (Some(a), Some(b)) = (&h.distro, &r.distro) {
        if a != b {
            out.add(
                Code::DistroMismatch,
                Side::Between,
                false,
                format!(
                    "this computer runs ROS 2 {a}, {} runs {b}; ROS 2 does not support mixing them",
                    f.device
                ),
            )
            .hint = Some(if crate::plan::crashes_robot(a, &h.rmw, Some(b)) {
                format!("Do not start ROS programs from this computer's own {a} in the robot's domain: with Fast DDS they can crash Cyclone DDS nodes on the robot. LabLink does not do it either, whatever you allow. Use an isolated environment of the robot's distribution, or install ros-{a}-rmw-cyclonedds-cpp here.")
            } else {
                "Simple messages may still pass, but with Humble on one side nodes are invisible to each other and `ros2 node list` can fail on the robot, and some DDS combinations deliver nothing. An isolated environment of the robot's distribution avoids all of it.".into()
            });
        }
    }
    if h.rmw != r.rmw {
        out.add(
            Code::RmwMismatch,
            Side::Between,
            false,
            format!(
                "this computer uses {}, {} uses {}; mixing DDS vendors is not supported by ROS 2",
                h.rmw, f.device, r.rmw
            ),
        );
    }
    if h.server != r.server && !same_servers(f, h, r) {
        let joinable = r.server.is_some() && crate::plan::joinable_servers(f).is_some();
        let c = out.add(
            Code::DiscoveryServer,
            Side::Between,
            true,
            match (&h.server, &r.server) {
                (Some(s), None) => format!(
                    "this computer uses the discovery server {s}, {} does not",
                    f.device
                ),
                (None, Some(s)) => format!(
                    "{} uses the discovery server {s}, this computer does not",
                    f.device
                ),
                _ => "the machines use different discovery servers".into(),
            },
        );
        c.hint = Some(
            if joinable {
                "With `--mode dds` LabLink joins the robot's discovery servers. Or set ROS_DISCOVERY_SERVER here to where they are reached from this computer."
            } else {
                "Set the same ROS_DISCOVERY_SERVER on both; LabLink cannot join these by itself."
            }
            .into(),
        );
        c.finding = joinable.then(|| "joinable-discovery-server".into());
    }
    if h.managed {
        return;
    }
    let listed = h.peers.iter().any(|p| same_host(p, &f.robot));
    if h.multicast_off && !listed {
        let (code, what) = if h.peers.is_empty() {
            (Code::MulticastDisabled, "lists no peers".to_string())
        } else {
            (
                Code::StalePeers,
                format!("lists peers {} but not {}", h.peers.join(", "), f.device),
            )
        };
        out.add(
            code,
            Side::Here,
            true,
            format!("this computer: the DDS configuration disables multicast and {what}"),
        );
    } else if !h.peers.is_empty() && !listed {
        out.add(
            Code::StalePeers,
            Side::Here,
            false,
            format!(
                "this computer: its peer list ({}) does not include {}; an address that changed?",
                h.peers.join(", "),
                f.device
            ),
        );
    }
}

/// Both sides name the same discovery servers: a robot often calls its own
/// 127.0.0.1, which is right there and wrong here.
fn same_servers(f: &Facts, h: &Conf, r: &Conf) -> bool {
    let Some(p) = &f.path else { return false };
    let seen = |list: &Option<String>, own: Ipv4Addr| {
        let v = crate::spec::servers(list.as_deref()?)?;
        Some(
            v.into_iter()
                .map(|(id, ip, port)| (id, if ip.is_loopback() { own } else { ip }, port))
                .collect::<Vec<_>>(),
        )
    };
    let here = seen(&h.server, p.here_address);
    here.is_some() && here == seen(&r.server, p.robot_address)
}

const OVERLAY_HINT: &str = "Build the robot's message packages for the same distribution and pass their setup.bash with --overlay.";

/// Other connections whose topics mix with this one's: in the same ROS domain
/// on this computer, or robots that share one where they are. `robot`: the
/// domain of this robot's own nodes.
pub fn shared_domain(device: &str, spec: &EnvSpec, robot: u32, claims: &Claims) -> Vec<Cause> {
    let others = || claims.iter().filter(|(d, _)| *d != device);
    let names = |v: Vec<&String>| v.iter().map(|d| d.as_str()).collect::<Vec<_>>().join(", ");
    let cause = |blocking, summary| {
        Cause {
        code: Code::SharedDomain,
        side: Side::Between,
        blocking,
        summary,
        evidence: vec![],
        hint: Some("Give each robot its own ROS_DOMAIN_ID. ROS has no other separation between machines on one network.".into()),
        finding: None,
    }
    };
    let mut out = vec![];
    let here: Vec<&String> = others()
        .filter(|(_, c)| c.here.contains(&spec.domain))
        .map(|(d, _)| d)
        .collect();
    let there: Vec<&String> = others()
        .filter(|(_, c)| !c.here.contains(&spec.domain) && c.robot == robot)
        .map(|(d, _)| d)
        .collect();
    if !here.is_empty() {
        // A relay can have another domain, so it does not go on like this.
        out.push(cause(
            spec.relay,
            format!(
                "{device} and {} are all in ROS domain {} here: what you publish for one, commands included, reaches the others",
                names(here),
                spec.domain
            ),
        ));
    }
    if !there.is_empty() {
        out.push(cause(
            false,
            format!(
                "{device} and {} all use ROS domain {robot} themselves: where they reach each other over a network, what you send to one, commands included, reaches the others",
                names(there)
            ),
        ));
    }
    out
}

/// Message types that an end of the relay could not load: their topics are
/// not carried, although test messages pass.
pub fn relay_types(device: &str, s: &crate::relay::Status) -> Vec<Cause> {
    let cause = |side, t: &str, summary: String, hint: &str| Cause {
        code: Code::MissingMessageType,
        side,
        blocking: false,
        summary,
        evidence: vec![t.to_string()],
        hint: Some(hint.into()),
        finding: None,
    };
    let ok = |t: &&String| t.len() < 200 && !t.chars().any(char::is_control);
    let mut out: Vec<Cause> = s
        .missing_types
        .iter()
        .filter(ok)
        .map(|t| {
            cause(
                Side::Here,
                t,
                format!("message type {t}, used on {device}, is not installed here"),
                OVERLAY_HINT,
            )
        })
        .collect();
    out.extend(s.missing_on_robot.iter().filter(ok).map(|t| {
        cause(
            Side::Robot,
            t,
            format!("the relay's end on {device} cannot load message type {t}, so its topics are not carried"),
            "It uses the workspaces of the robot's nodes as they ran when it was connected; connect again when nodes of another workspace were started.",
        )
    }));
    out.extend(s.different_types.iter().filter(ok).map(|t| Cause {
        code: Code::TypeDefinitionMismatch,
        ..cause(
            Side::Between,
            t,
            format!("{t} is defined differently on the two machines, so its topics are not carried"),
            "Its messages would be misread. Use the same version of its package on both machines, or the robot's distribution here (LabLink can run it in a container).",
        )
    }));
    out
}

/// Causes seen in (or explaining the lack of) a delivery probe.
/// `same_distro`: both ends ran the same distribution, so the robot's nodes
/// must be visible; between distributions they never are.
/// The finding: nodes the source sees do not run on it.
pub const ELSEWHERE: &str = "nodes-elsewhere";

/// A workstation that a robot is connected to: it runs no nodes itself, and
/// still there are nodes in its domain.
fn nodes_elsewhere(f: &Facts, d: &Delivery) -> bool {
    f.robot.domains_in_use().is_empty()
        && f.robot.unreadable_processes == 0
        && !d.robot.real_nodes().is_empty()
}

pub fn delivery_causes(
    f: &Facts,
    same_distro: bool,
    d: &Result<Delivery, ProbeError>,
    defs: Option<(&MsgDefs, &MsgDefs)>,
) -> Vec<Cause> {
    let mut out = Causes(vec![]);
    let dev = &f.device;
    let d = match d {
        Ok(d) => d,
        Err(e) => {
            out.add(
                Code::ProbeFailed,
                Side::Between,
                true,
                format!("the message test could not run: {e}"),
            );
            return out.0;
        }
    };
    let ends = [
        (&d.here, Side::Here, "this computer"),
        (&d.robot, Side::Robot, dev.as_str()),
    ];
    for (s, side, who) in ends {
        if let Some(e) = &s.error {
            out.add(
                Code::ProbeFailed,
                side,
                true,
                format!("a ROS node cannot start on {who} (at {}): {e}", s.stage),
            );
        }
    }
    if !out.0.is_empty() {
        return out.0;
    }
    if !d.both_ways() {
        // A machine whose own publisher does not reach its own subscriber
        // has a problem that no network explains.
        for (s, side, who) in ends {
            if s.self_rx == Some(0) && s.small_rx == 0 {
                // Without multicast, programs find on their own machine only
                // what their peer list names, and with a discovery server only
                // through that server: no fault of this machine by itself.
                let server = f.robot.effective.get("ROS_DISCOVERY_SERVER").is_some()
                    || f.here.effective.get("ROS_DISCOVERY_SERVER").is_some();
                let ins = if side == Side::Here {
                    &f.here
                } else {
                    &f.robot
                };
                let c = out.add(
                    Code::ProbeFailed,
                    side,
                    !conf(side, who, ins).multicast_off && !server,
                    format!(
                        "two ROS programs on {who} do not reach each other on that machine alone"
                    ),
                );
                c.finding = Some("local-ros-failure".into());
                c.hint = Some(format!(
                    "Test it on {who} alone, without LabLink: `ros2 run demo_nodes_cpp talker` and `listener` in two terminals. Its DDS configuration or interfaces are at fault, not the other machine."
                ));
            }
        }
    }
    // Who found the other but got nothing has a path that loses messages;
    // who did not find it has a discovery problem.
    let found = |s: &crate::probe::DeliverySide, who: &str| match s.matched_ms {
        Some(ms) => format!("{who} found the other end after {:.1} s", ms as f64 / 1e3),
        None => format!("{who} did not find the other end"),
    };
    let mut evidence = vec![found(&d.here, "this computer"), found(&d.robot, dev)];
    evidence.extend(heard(f, d));
    let finding = Some(
        match (d.here.matched_ms.is_some(), d.robot.matched_ms.is_some()) {
            (true, true) => "discovered-but-no-data",
            (false, false) => "not-discovered",
            _ => "discovered-one-way",
        }
        .to_string(),
    );
    match (d.to_here(), d.to_robot()) {
        (false, false) => {
            out.add(
                Code::NoDelivery,
                Side::Between,
                true,
                format!(
                    "no test message passed between this computer and {dev} in either direction"
                ),
            );
            let c = out.0.last_mut().unwrap();
            c.evidence = evidence;
            c.finding = finding;
            return out.0;
        }
        (true, false) => {
            out.add(
                Code::OneWayDelivery,
                Side::Between,
                true,
                format!("test messages arrive here, but none reach {dev}"),
            );
            let c = out.0.last_mut().unwrap();
            c.evidence = evidence;
            c.finding = finding;
        }
        (false, true) => {
            out.add(
                Code::OneWayDelivery,
                Side::Between,
                true,
                format!("test messages reach {dev}, but none arrive here"),
            );
            let c = out.0.last_mut().unwrap();
            c.evidence = evidence;
            c.finding = finding;
        }
        (true, true) if !d.large() => {
            out.add(
                Code::LargeMessagesLost,
                Side::Between,
                false,
                "small messages arrive, 60 kB ones do not: images and point clouds will be missing"
                    .into(),
            );
        }
        (true, true) => {}
    }
    if d.graph_visible() == Some(false) && same_distro && nodes_elsewhere(f, d) {
        let c = out.add(
            Code::GraphHidden,
            Side::Between,
            true,
            format!("{dev} gets its ROS data from another computer, which does not reach this one"),
        );
        c.finding = Some(ELSEWHERE.into());
        c.hint = Some(format!("DDS goes from node to node, and those nodes are on a network only {dev} is on. The relay passes on what {dev} receives: `--allow relay`."));
        c.evidence = d
            .robot
            .real_nodes()
            .iter()
            .take(6)
            .map(|n| n.to_string())
            .collect();
    } else if d.graph_visible() == Some(false) {
        let c = out.add(
            Code::GraphHidden,
            Side::Between,
            same_distro,
            if same_distro {
                format!("test messages pass, but {dev}'s own running nodes cannot be reached")
            } else {
                format!("messages pass, but {dev}'s nodes are not visible here")
            },
        );
        c.hint = same_distro.then(|| format!("{dev}'s nodes were probably started before its address or network changed, or with settings LabLink cannot see: restart them when it is safe (LabLink never does)."));
        c.evidence = d
            .robot
            .real_nodes()
            .iter()
            .take(6)
            .map(|n| n.to_string())
            .collect();
    }
    if let (true, crate::probe::Live::Lost(t)) = (d.both_ways(), d.live()) {
        let c = out.add(
            Code::TopicSilent,
            Side::Between,
            true,
            format!("test messages pass, but {t}, which {dev} publishes, does not arrive here"),
        );
        c.hint = Some("Its publisher may be bound to another network than the one between the two computers, or was started before the network changed.".into());
        c.finding = Some("robot-data-missing".into());
    }
    for (s, side, who) in ends {
        if let Some(e) = &s.graph_error {
            out.add(
                Code::GraphBroken,
                side,
                false,
                format!("the ROS graph cannot be read on {who}: {e}"),
            );
        }
    }
    for w in &d.here.watched {
        let t = &w.topic;
        match w.error.as_deref() {
            Some("no-publisher") => {
                out.add(
                    Code::TopicNotPublished,
                    Side::Robot,
                    false,
                    format!("{t}: no publisher is visible"),
                );
            }
            Some("missing-type") => {
                out.add(
                    Code::MissingMessageType,
                    Side::Here,
                    false,
                    format!(
                        "{t}: its message type {} is not installed here",
                        w.type_name.as_deref().unwrap_or("?")
                    ),
                )
                .hint = Some(OVERLAY_HINT.into());
            }
            Some(e) => {
                out.add(
                    Code::TopicSilent,
                    Side::Between,
                    false,
                    format!("{t}: {e}: {}", w.detail.as_deref().unwrap_or("")),
                );
            }
            None if w.received == 0 => {
                out.add(
                    Code::TopicSilent,
                    Side::Between,
                    false,
                    format!(
                        "{t}: {} publisher(s), but no message arrived in 6 s",
                        w.publishers
                    ),
                );
            }
            None => {}
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    for t in d.here.topics.iter().chain(&d.robot.topics) {
        for (code, msg) in topic_problems(t) {
            if seen.len() < 20 && seen.insert(msg.clone()) {
                let c = out.add(code, Side::Between, false, msg);
                if code == Code::QosIncompatible {
                    c.hint = Some("Subscribe with the QoS the publisher offers (for sensor data: best effort, volatile). QoS is part of each node's code or parameters, so LabLink cannot change it.".into());
                }
            }
        }
    }
    if let Some((a, b)) = defs {
        for (t, ours) in a {
            match (ours, b.get(t).cloned().flatten()) {
                (Some(x), Some(y)) if *x != y => {
                    out.add(
                        Code::TypeDefinitionMismatch,
                        Side::Between,
                        false,
                        format!("{t} is defined differently on the two machines: its messages will be dropped or misread"),
                    );
                }
                (None, Some(_)) => {
                    out.add(
                        Code::MissingMessageType,
                        Side::Here,
                        false,
                        format!("message type {t}, used on {dev}, is not installed here"),
                    )
                    .hint = Some(OVERLAY_HINT.into());
                }
                _ => {}
            }
        }
    }
    out.0
}

/// Whose discovery announcements arrived where, by multicast.
fn heard(f: &Facts, d: &Delivery) -> Vec<String> {
    let from = |s: &crate::probe::DeliverySide, of: &Inspection| {
        s.announced.iter().filter(|a| holds(of, &a.from)).count()
    };
    if d.here.announced.is_empty() && d.robot.announced.is_empty() {
        return vec![];
    }
    vec![format!(
        "DDS announcements by multicast: this computer heard {} participant(s) of {}, {} heard {} of this computer",
        from(&d.here, &f.robot),
        f.device,
        f.device,
        from(&d.robot, &f.here)
    )]
}

fn holds(i: &Inspection, ip: &str) -> bool {
    i.addresses.iter().any(|a| a.net.addr().to_string() == ip)
}

/// Participants that ask to be reached where the other machine cannot: DDS
/// then finds a node and never delivers to it. `path` decides what is
/// reachable, so nothing is said without one.
pub fn locators(f: &Facts, d: &Delivery) -> Vec<Cause> {
    let Some(p) = &f.path else { return vec![] };
    let mut out: Vec<Cause> = vec![];
    let sides = [
        (Side::Robot, f.device.as_str(), &f.robot, p.robot_address),
        (Side::Here, "this computer", &f.here, p.here_address),
    ];
    for (side, who, ins, right) in sides {
        let right = right.to_string();
        // What an end hears from an address of its own comes from itself:
        // both machines have a 127.0.0.1, and often the same docker0.
        let (own, other, they) = if side == Side::Robot {
            (&d.robot, &d.here, &f.here)
        } else {
            (&d.here, &d.robot, &f.robot)
        };
        let theirs: Vec<_> = own
            .announced
            .iter()
            .filter(|a| holds(ins, &a.from))
            .chain(
                other
                    .announced
                    .iter()
                    .filter(|a| holds(ins, &a.from) && !holds(they, &a.from)),
            )
            .collect();
        // A program that can be reached shows that the machine can.
        let blocking = !theirs.iter().any(|a| a.addresses.contains(&right));
        for a in theirs {
            if a.addresses.is_empty() || a.addresses.contains(&right) {
                continue;
            }
            let gone: Vec<&String> = a.addresses.iter().filter(|x| !holds(ins, x)).collect();
            let list = a.addresses.join(", ");
            let (code, finding, summary, hint) = if gone.len() == a.addresses.len() {
                (Code::InterfaceMissing, "stale-locators",
                 format!("{who}: a running DDS program ({}) asks to be reached at {list}, which that machine no longer has", a.vendor),
                 "It was started before the address changed. Restart it when that is safe; LabLink never does.")
            } else {
                (Code::InterfaceWrong, "unreachable-locators",
                 format!("{who}: a running DDS program ({}) asks to be reached at {list}, but the other machine reaches it at {right}", a.vendor),
                 "Its DDS configuration selects another network interface. Name the right one there and restart the program when that is safe.")
            };
            if out.iter().any(|c| c.summary == summary) || out.len() >= 6 {
                continue;
            }
            out.push(Cause {
                code,
                side,
                blocking,
                summary,
                evidence: vec![format!("its own discovery announcement, from {}", a.from)],
                hint: Some(hint.into()),
                finding: Some(finding.into()),
            });
        }
    }
    out
}

/// Several networks to choose from and no choice made: DDS picks one, not
/// necessarily the one the other machine is on.
pub fn competing_interfaces(f: &Facts) -> Vec<Cause> {
    let mut out = vec![];
    for (side, who, ins) in [
        (Side::Here, "this computer", &f.here),
        (Side::Robot, f.device.as_str(), &f.robot),
    ] {
        let c = conf(side, who, ins);
        let mut on: Vec<String> = ins
            .addresses
            .iter()
            .filter(|a| {
                !a.net.addr().is_loopback()
                    && ins
                        .link(&a.interface)
                        .is_none_or(|l| l.up && !l.virtual_bridge())
            })
            .map(|a| format!("{} {}", a.interface, a.net.addr()))
            .collect();
        on.dedup();
        // Fast DDS announces all of them; Cyclone DDS uses one.
        if on.len() < 2 || !c.interfaces.is_empty() || !c.rmw.contains("cyclone") {
            continue;
        }
        out.push(Cause {
            code: Code::InterfaceWrong,
            side,
            blocking: false,
            summary: format!(
                "{who}: {} networks are up and Cyclone DDS is not told which one to use",
                on.len()
            ),
            evidence: on,
            hint: Some(
                "Name the interface in CYCLONEDDS_URI; it is read when a program starts.".into(),
            ),
            finding: Some("competing-interfaces".into()),
        });
    }
    out
}

/// What Cyclone DDS asks for when nothing is configured, in bytes.
const CYCLONE_BUFFER: u64 = 1 << 20;

/// Cyclone DDS is granted a smaller receive buffer than it asks for: large
/// messages overflow it. LabLink says so and never changes a kernel setting.
/// Fast DDS lost nothing at the same size when it was measured.
pub fn receive_buffers(f: &Facts) -> Vec<Cause> {
    let cyclone = |i: &Inspection| i.effective_rmw().contains("cyclone");
    let mut out = vec![];
    for (side, who, ins) in [
        (Side::Here, "this computer", &f.here),
        (Side::Robot, f.device.as_str(), &f.robot),
    ] {
        // Towards a robot on Cyclone DDS, this computer uses it as well.
        if !cyclone(ins) && !(side == Side::Here && cyclone(&f.robot)) {
            continue;
        }
        // Of several sizes for this domain the smallest: which one counts
        // depends on their order, and this must not raise a false alarm.
        let sizes: Vec<_> = ins
            .dds
            .iter()
            .filter(|d| d.vendor == Vendor::Cyclone && d.problem.is_none())
            .flat_map(|d| &d.buffers)
            .filter(|b| b.applies(ins.effective_domain()))
            .collect();
        let least = sizes.iter().filter_map(|b| b.min).min();
        let most = sizes.iter().filter_map(|b| b.max).min();
        // A smaller size than the default is a choice, too.
        let want = least.max(most).unwrap_or(CYCLONE_BUFFER);
        let Some(have) = ins.udp_buffer else {
            out.push(Cause {
                code: Code::ReceiveBuffer,
                side,
                blocking: false,
                summary: format!(
                    "{who}: not known whether the receive buffer for Cyclone DDS is large enough"
                ),
                evidence: vec!["net.core.rmem_max could not be read".into()],
                hint: Some(format!(
                    "`sysctl net.core.rmem_max` on {who} should say {want} or more."
                )),
                finding: Some("receive-buffer-unknown".into()),
            });
            continue;
        };
        // Linux reports, and Cyclone DDS compares, twice what was granted.
        let granted = have.saturating_mul(2);
        if granted >= want {
            continue;
        }
        let refuses = least.is_some_and(|l| l > granted);
        let kib = |n: u64| format!("{} KiB", n / 1024);
        let mut evidence = vec![format!(
            "net.core.rmem_max = {have} ({}); Cyclone DDS asks for {want} ({})",
            kib(have),
            kib(want)
        )];
        if let Some(n) = ins.udp_overflows {
            evidence.push(format!(
                "UDP packets lost to a full buffer since the start, all programs: {n}"
            ));
        }
        out.push(Cause {
            code: Code::ReceiveBuffer,
            side,
            blocking: refuses,
            summary: if refuses {
                format!("{who}: Cyclone DDS programs do not start: their configuration demands a receive buffer of {}, the system allows {}", kib(least.unwrap_or(want)), kib(have))
            } else {
                format!("{who}: the receive buffer for Cyclone DDS is too small for large messages (images, point clouds of more than about 250 kB): they can be late or lost, small ones are not affected")
            },
            evidence,
            hint: Some(format!("The administrator of {who} can allow it: `sudo sysctl -w net.core.rmem_max={want}`, and to keep it after a restart: `echo net.core.rmem_max={want} | sudo tee /etc/sysctl.d/60-dds-receive-buffer.conf`. Programs started afterwards use it; restart running ones only when that is safe, and connect a relay again. LabLink does not change kernel settings.")),
            finding: Some("receive-buffer".into()),
        });
    }
    out
}

/// This computer or the robot is elsewhere than when `old` was made.
pub fn moved(
    f: &Facts,
    interface: &str,
    address: Ipv4Addr,
    robot: Option<Ipv4Addr>,
) -> Option<Cause> {
    let p = f.path.as_ref()?;
    let mut what = vec![];
    if p.here_address != address {
        what.push(format!(
            "this computer was {interface} {address}, now {} {}",
            p.here_interface, p.here_address
        ));
    }
    if let Some(r) = robot.filter(|r| *r != p.robot_address) {
        what.push(format!("{} was {r}, now {}", f.device, p.robot_address));
    }
    (!what.is_empty()).then(|| Cause {
        code: Code::StalePeers,
        side: Side::Between,
        blocking: false,
        summary: "the network changed since this connection was made".into(),
        evidence: what,
        hint: Some("`lablink ros connect` adapts the environment; programs that already run keep the old one until they are restarted.".into()),
        finding: Some("address-changed".into()),
    })
}

/// What corrects a cause, and what that takes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Remedy {
    pub what: String,
    /// LabLink can do it, with this permission; `None` with `automatic`: with
    /// none.
    pub permission: Option<Permission>,
    /// LabLink can do it.
    pub automatic: bool,
    /// Programs on this side must be started again before it helps them.
    pub restart: Option<Side>,
}

/// How the advice about a Mac's own firewall begins: there LabLink adds no rule.
const ON_A_MAC: &str = "On this Mac:";

pub fn remedy(c: &Cause) -> Option<Remedy> {
    use Code::*;
    let by_lablink = |permission, what: &str, restart| {
        Some(Remedy {
            what: what.into(),
            permission,
            automatic: true,
            restart,
        })
    };
    let own = "a managed environment (`lablink ros connect`); your own settings stay as they are";
    let person = |restart| {
        c.hint.clone().map(|what| Remedy {
            what,
            permission: None,
            automatic: false,
            restart,
        })
    };
    match (c.code, c.side) {
        (FirewallHere, _) if !c.hint.as_deref().is_some_and(|h| h.starts_with(ON_A_MAC)) => by_lablink(
            Some(Permission::Firewall),
            "one firewall rule on this computer, for the robot's address and the DDS ports of its domain",
            None,
        ),
        (_, Side::Robot) if c.finding.as_deref() == Some("stale-locators") => {
            person(Some(Side::Robot))
        }
        (_, side) if c.finding.as_deref() == Some("receive-buffer") => person(Some(side)),
        (LocalhostOnly | DiscoveryRange | SharedMemoryOnly | DdsConfigUnreadable
            | InterfaceMissing | InterfaceDown | InterfaceWrong, Side::Robot) if c.blocking => by_lablink(
            Some(Permission::RobotEnv),
            "an environment file in LabLink's directory on the robot, for its nodes to be started with",
            Some(Side::Robot),
        ),
        (DomainMismatch | MulticastBlocked | MulticastDisabled | StalePeers | RmwMismatch
            | StaleShellEnv, Side::Here | Side::Between)
        | (LocalhostOnly | DiscoveryRange | SharedMemoryOnly | DdsConfigUnreadable
            | InterfaceMissing | InterfaceDown | InterfaceWrong | RmwNotInstalled
            | DomainInvalid, Side::Here) => by_lablink(None, own, Some(Side::Here)),
        (DistroMismatch | RosMissingHere, _) => by_lablink(
            Some(Permission::Download),
            if crate::managed::supported() {
                "ROS 2 of the robot's distribution, installed by LabLink in a folder of its own"
            } else {
                "an isolated container of the robot's distribution; its image is downloaded once"
            },
            Some(Side::Here),
        ),
        (DiscoveryServer, _) if c.finding.is_some() => by_lablink(
            None,
            "a managed environment that joins the robot's discovery servers (`--mode dds`)",
            Some(Side::Here),
        ),
        (GraphHidden | StaleDaemon, _) => person(Some(Side::Robot)),
        _ => person(None),
    }
}

fn topic_problems(t: &Topic) -> Vec<(Code, String)> {
    let mut out = Vec::new();
    for p in &t.pubs {
        for s in &t.subs {
            let pair = format!("{}: publisher {} and subscriber {}", t.name, p.node, s.node);
            if p.type_name != s.type_name {
                out.push((
                    Code::TypeNameMismatch,
                    format!(
                        "{pair} use different types ({} and {})",
                        p.type_name, s.type_name
                    ),
                ));
            }
            if p.reliability == "BEST_EFFORT" && s.reliability == "RELIABLE" {
                out.push((
                    Code::QosIncompatible,
                    format!("{pair} do not match: offered BEST_EFFORT, requested RELIABLE"),
                ));
            }
            if p.durability == "VOLATILE" && s.durability == "TRANSIENT_LOCAL" {
                out.push((
                    Code::QosIncompatible,
                    format!("{pair} do not match: offered VOLATILE, requested TRANSIENT_LOCAL"),
                ));
            }
        }
    }
    out
}

/// The check list a person reads: one line per check, worst cause first.
/// `delivery`: the delivery probe, when one ran.
pub fn checks(
    f: &Facts,
    managed: Option<&EnvSpec>,
    causes: &[Cause],
    delivery: Option<&Delivery>,
) -> Vec<Check> {
    CHECKS
        .iter()
        .map(|(id, title)| {
            let mine: Vec<&Cause> = causes.iter().filter(|c| c.code.check() == *id).collect();
            let lead = mine.iter().find(|c| c.blocking).or(mine.first());
            let (verdict, summary) = match lead {
                Some(c) if c.code == Code::NetworkUntested => {
                    (Verdict::NotTested, c.summary.clone())
                }
                Some(c) if c.blocking => (Verdict::Fail, c.summary.clone()),
                Some(c) => (Verdict::Warn, c.summary.clone()),
                None => pass(id, f, managed, delivery),
            };
            Check {
                id: id.to_string(),
                title: title.to_string(),
                verdict,
                summary,
            }
        })
        .collect()
}

fn pass(
    id: &str,
    f: &Facts,
    managed: Option<&EnvSpec>,
    delivery: Option<&Delivery>,
) -> (Verdict, String) {
    use Verdict::*;
    let net = f.net.as_ref().filter(|n| n.unicast());
    let works = delivery.filter(|d| d.both_ways());
    let rd = f.robot.distro.as_deref().unwrap_or("?");
    let not = |why: &str| (NotTested, why.to_string());
    if f.robot_distro().is_none() && ["environment", "dds", "middleware"].contains(&id) {
        return not("the robot's ROS is not known");
    }
    if managed.is_some_and(|m| m.relay) {
        match id {
            "routing" => {
                return (
                    Pass,
                    "messages are relayed through the pinned SSH session".into(),
                )
            }
            "isolation" | "firewall" | "multicast" => return not("not used by the relay"),
            "discovery" if works.is_some() => {
                let n = works.map_or(0, |d| {
                    d.here.topics.iter().filter(|t| !t.pubs.is_empty()).count()
                });
                return (
                    Pass,
                    format!(
                        "{}'s topics are offered here ({n}); node names are not carried",
                        f.device
                    ),
                );
            }
            _ => {}
        }
    }
    match id {
        "routing" => match &f.path {
            Some(p) => (
                Pass,
                format!(
                    "{} {} to {} {}",
                    p.here_interface, p.here_address, p.robot_interface, p.robot_address
                ),
            ),
            None => not("no path"),
        },
        "isolation" if net.is_some() => (Pass, "the machines reach each other directly".into()),
        "firewall" if net.is_some() => (
            Pass,
            "UDP in the DDS port range passes both ways, large datagrams too".into(),
        ),
        "multicast" if net.is_some_and(|n| n.multicast()) => {
            (Pass, "multicast passes both ways".into())
        }
        "isolation" | "firewall" | "multicast" => not("not tested on this path"),
        "ros" => (
            Pass,
            format!(
                "{}: ROS 2 {rd}; here: {}",
                f.device,
                match managed {
                    Some(s) if s.runtime.is_here() => format!("ROS 2 {}", s.distro),
                    Some(s) => format!("ROS 2 {} in an isolated container", s.distro),
                    None => f
                        .here
                        .distros
                        .iter()
                        .map(|d| format!("ROS 2 {}", d.name))
                        .collect::<Vec<_>>()
                        .join(", "),
                }
            ),
        ),
        "environment" => (
            Pass,
            format!("ROS domain {} on both", f.robot.effective_domain()),
        ),
        "dds" => (Pass, "no configuration in the way".into()),
        "middleware" => (Pass, format!("ROS 2 {rd}, {}", f.robot.effective_rmw())),
        "delivery" => match works {
            Some(d) => (
                Pass,
                format!(
                    "messages up to 60 kB arrive in both directions (first after {} ms)",
                    d.here.first_rx_ms.unwrap_or(0)
                ),
            ),
            None => not("no message test ran"),
        },
        "discovery" => match works.map(|d| (d.graph_visible(), d.here.real_nodes().len())) {
            Some((Some(true), n)) => (
                Pass,
                format!("{}'s nodes are visible here ({n} node(s))", f.device),
            ),
            Some(_) => (
                Pass,
                format!(
                    "{} runs no nodes; LabLink's test node was visible",
                    f.device
                ),
            ),
            None => not("no message test ran"),
        },
        "types" if works.is_some() => (Pass, "the types in use match".into()),
        "qos" if works.is_some() => (Pass, "no incompatible endpoints".into()),
        _ => not("needs a working connection"),
    }
}

#[cfg(test)]
pub(crate) mod tests;
