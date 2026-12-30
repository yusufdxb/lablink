//! The ROS 2 fingerprint of one machine: distributions, environments,
//! overlays, DDS configuration, running nodes and network, read from files
//! and `/proc` without starting any ROS process.

use crate::dds::{self, DdsConfig, UriPart, Vendor};
use crate::env::{self, EnvSource, RosEnv, RosProcess, ShellEnv};
use crate::script;
use crate::{Remote, RemoteError};
use ipnet::Ipv4Net;
use serde::Serialize;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::Duration;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Host {
    pub home: String,
    pub user: String,
    pub hostname: String,
    pub arch: String,
    pub os: String,
    pub bash: bool,
    pub python3: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Distro {
    pub name: String,
    pub ros2_cli: bool,
    /// Where it is, when not under `/opt/ros` ([`crate::managed`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    /// The setup file of one that was built from source.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub setup: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub managed: bool,
    pub rmws: Vec<String>,
    /// Versions of the packages a connection depends on.
    pub packages: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Link {
    pub name: String,
    pub up: bool,
    pub multicast: bool,
    pub wireless: bool,
    pub mtu: Option<u32>,
}

impl Link {
    pub fn tailscale(&self) -> bool {
        self.name.starts_with("tailscale")
    }
    /// Bridges and pairs of container engines and VMs: every machine can
    /// have the same private subnet on them, so they never connect two.
    pub fn virtual_bridge(&self) -> bool {
        ["docker", "br-", "veth", "virbr", "podman", "cni", "lxc"]
            .iter()
            .any(|p| self.name.starts_with(p))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Addr {
    pub interface: String,
    pub net: Ipv4Net,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Route {
    /// `default` or a CIDR.
    pub dest: String,
    pub device: Option<String>,
    pub via: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Firewall {
    /// Service name -> `systemctl is-active` (active, inactive, ...; empty: unknown).
    pub services: BTreeMap<String, String>,
    /// `/etc/ufw/ufw.conf` ENABLED=.
    pub ufw_enabled: Option<bool>,
    /// macOS: none of these exist, so LabLink cannot add a rule.
    pub macos: bool,
}

impl Firewall {
    pub fn active(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .services
            .iter()
            .filter(|(_, s)| s.as_str() == "active")
            .map(|(n, _)| n.clone())
            .collect();
        if self.ufw_enabled == Some(true) && !v.iter().any(|n| n == "ufw") {
            v.push("ufw".into());
        }
        v
    }

    pub fn known(&self) -> bool {
        self.services.values().any(|s| !s.is_empty()) || self.ufw_enabled.is_some()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Daemon {
    pub pid: u32,
    pub rmw: Option<String>,
    pub domain: Option<u32>,
}

/// A running container with ROS in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Contained {
    #[serde(flatten)]
    pub container: script::Container,
    pub distros: Vec<String>,
    /// Programs started as ROS nodes.
    pub nodes: u32,
    /// Programs in a ROS environment, whatever they are.
    pub programs: u32,
}

/// Output of [`script::CONTAINERS`]: the containers, and whether nodes run in
/// one that cannot be entered.
///
/// The third: something runs in containers that could not be looked into, or the
/// answer is not complete, so that other ROS systems may be there.
pub fn parse_containers(out: &str) -> (Vec<Contained>, bool, bool) {
    let (mut v, mut engine, mut contained) = (vec![], None, false);
    let mut unseen = !out.lines().any(|l| l == script::END);
    for l in out.lines() {
        if let Some(e) = l.strip_prefix("engine=") {
            engine = Some(e.trim().to_string());
        } else if l == "contained=yes" {
            contained = true;
        } else if l.starts_with("unseen=") {
            unseen = true;
        } else if let (Some(c), Some(e)) = (l.strip_prefix("c="), &engine) {
            let f: Vec<&str> = c.split('|').collect();
            let [name, network, distros, nodes, env] = f[..] else {
                unseen = true;
                continue;
            };
            let container = script::Container {
                engine: e.clone(),
                name: name.to_string(),
                host_network: network == "host",
            };
            // These two words mean something else where a name is given.
            if !container.valid() || [crate::store::HOST, "auto"].contains(&name) {
                unseen = true;
            } else {
                v.push(Contained {
                    container,
                    distros: distros
                        .split(',')
                        .filter(|d| env::valid_distro(d))
                        .map(str::to_string)
                        .collect(),
                    nodes: nodes.trim().parse().unwrap_or(0),
                    programs: env.trim().parse().unwrap_or(0),
                });
            }
        }
    }
    // Entered or not, one that can be is the better answer.
    let shut = contained && v.is_empty();
    (v, shut, unseen)
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Inspection {
    pub device: String,
    pub host: Host,
    pub distros: Vec<Distro>,
    /// The distribution the nodes use (or would use).
    pub distro: Option<String>,
    pub shell: ShellEnv,
    pub session_env: RosEnv,
    pub processes: Vec<RosProcess>,
    pub processes_truncated: bool,
    /// ROS-looking processes whose environment this user cannot read
    /// (another user's or root's).
    pub unreadable_processes: u32,
    /// All running ROS processes agree on the discovery variables.
    pub processes_agree: bool,
    pub effective: RosEnv,
    pub effective_source: EnvSource,
    pub links: Vec<Link>,
    pub addresses: Vec<Addr>,
    pub routes: Vec<Route>,
    /// The interface multicast to 239.255.0.1 (the DDS discovery group)
    /// leaves through.
    pub multicast_route: Option<String>,
    /// `ip` (iproute2) is installed; without it addresses and routes are unknown.
    pub ip_tool: bool,
    pub firewall: Firewall,
    /// The largest receive buffer a program is granted, in bytes
    /// (`net.core.rmem_max`); `None`: it could not be read.
    pub udp_buffer: Option<u64>,
    /// UDP packets lost to a full buffer since the start, by all programs.
    pub udp_overflows: Option<u64>,
    pub daemons: Vec<Daemon>,
    pub dds: Vec<DdsConfig>,
    /// How the kernel would reach the peer: interface and source address.
    pub peer_route: Option<(String, Ipv4Addr)>,
    /// Domains with a DDS program on this machine, whoever runs it, and how
    /// many sockets listen for discovery there. From its UDP ports.
    pub domains: BTreeMap<u32, u32>,
    /// The container all this describes, when it is not the machine itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container: Option<script::Container>,
    /// ROS runs in a container that this account has no access to.
    pub contained: bool,
    /// ROS runs on the computer itself, too, apart from this container.
    pub beside: bool,
    /// Something runs in containers there that LabLink cannot look into.
    pub unseen: bool,
    /// Containers with ROS, when the account may use the engine.
    pub containers: Vec<Contained>,
    pub notes: Vec<String>,
    pub duration_ms: u64,
}

impl Inspection {
    /// The installation its programs use: of two with one name, the one they
    /// have in their environment.
    pub fn installation(&self) -> Option<&Distro> {
        let name = self.distro.as_deref()?;
        let used = self.effective.prefixes();
        let of = |d: &&Distro| {
            let at = d.prefix.clone().or_else(|| {
                d.setup
                    .as_ref()?
                    .strip_suffix("/setup.bash")
                    .map(Into::into)
            });
            at.is_some_and(|a| {
                used.iter()
                    .any(|u| *u == a || u.starts_with(&format!("{a}/")))
            })
        };
        let named = || self.distros.iter().filter(|d| d.name == name);
        named().find(of).or_else(|| named().next())
    }

    /// Programs in this network use ROS, by their ports.
    pub fn own_domains(&self) -> bool {
        !beside_helpers(&self.domains, &self.daemons).is_empty()
    }

    /// The domains of the nodes whose settings can be read.
    pub fn read_domains(&self) -> Vec<u32> {
        self.processes
            .iter()
            .filter(|p| p.is_node() && !self.daemons.iter().any(|d| d.pid == p.pid))
            .filter_map(|p| p.env.domain().ok())
            .map(|d| d.unwrap_or(0))
            .collect()
    }

    /// A domain in use that no readable node and no left-over helper explains:
    /// that of a program whose settings cannot be read.
    pub fn others_seen(&self) -> bool {
        let read = self.read_domains();
        beside_helpers(&self.domains, &self.daemons)
            .keys()
            .any(|d| !read.contains(d))
    }

    /// Every domain ROS uses there, as far as it can be seen.
    pub fn domains_in_use(&self) -> Vec<u32> {
        let mut v = self.read_domains();
        // `ros2` leaves a helper in whatever domain it was last used in.
        v.extend(beside_helpers(&self.domains, &self.daemons).keys());
        v.sort_unstable();
        v.dedup();
        v
    }

    pub fn effective_domain(&self) -> u32 {
        self.effective.domain().ok().flatten().unwrap_or(0)
    }

    pub fn effective_rmw(&self) -> String {
        self.effective
            .rmw()
            .map(str::to_string)
            .unwrap_or_else(|| env::default_rmw(self.distro.as_deref()).to_string())
    }

    pub fn addresses_on(&self, iface: &str) -> Vec<Ipv4Net> {
        self.addresses
            .iter()
            .filter(|a| a.interface == iface)
            .map(|a| a.net)
            .collect()
    }

    pub fn link(&self, name: &str) -> Option<&Link> {
        self.links.iter().find(|l| l.name == name)
    }

    /// The interface whose subnet holds `ip`.
    pub fn interface_for(&self, ip: Ipv4Addr) -> Option<&str> {
        self.addresses
            .iter()
            .find(|a| a.net.contains(&ip) && !a.net.addr().is_loopback())
            .map(|a| a.interface.as_str())
    }
}

/// Everything the diagnosis needs to know about one machine. `peer`: the
/// address whose route matters.
pub fn inspect(
    remote: &dyn Remote,
    device: &str,
    peer: Option<Ipv4Addr>,
    timeout: Duration,
) -> Result<Inspection, RemoteError> {
    inspect_as(remote, device, peer, timeout, As::Found)
}

/// Whose environment an inspection of this computer describes.
#[derive(Debug, Clone, PartialEq)]
pub enum As {
    /// What most running nodes use, else what a new terminal gets.
    Found,
    /// What the command that asks runs in, if ROS is set up there.
    Session,
    /// A known one.
    Env(RosEnv),
}

/// The same for a source of data, whose domain the user may have chosen.
pub fn inspect_source(
    remote: &dyn Remote,
    device: &str,
    peer: Option<Ipv4Addr>,
    timeout: Duration,
    domain: Option<u32>,
) -> Result<Inspection, RemoteError> {
    let mut ins = facts(remote, device, peer, timeout, As::Found, domain)?;
    read_dds_files(remote, &mut ins, timeout)?;
    Ok(ins)
}

pub fn inspect_as(
    remote: &dyn Remote,
    device: &str,
    peer: Option<Ipv4Addr>,
    timeout: Duration,
    whose: As,
) -> Result<Inspection, RemoteError> {
    let mut ins = facts(remote, device, peer, timeout, whose, None)?;
    read_dds_files(remote, &mut ins, timeout)?;
    Ok(ins)
}

/// The fixed, read-only inspection: files, `/proc`, `ip`. No ROS process.
fn facts(
    remote: &dyn Remote,
    device: &str,
    peer: Option<Ipv4Addr>,
    timeout: Duration,
    whose: As,
    wanted: Option<u32>,
) -> Result<Inspection, RemoteError> {
    let started = std::time::Instant::now();
    let out = match remote.inspect(peer) {
        Some(o) => o,
        None => remote.run(device, &script::inspect_script(peer), timeout)?,
    };
    let sec = script::sections(&out).ok_or_else(|| {
        RemoteError::Failed("the inspection did not complete (no end marker)".into())
    })?;
    let get = |k: &str| sec.get(k).cloned().unwrap_or_default();
    let mut notes = Vec::new();

    let host = parse_host(&get("host"));
    let distros = parse_distros(&get("distros"));
    let shell = env::parse_shell_files(&get("shell_files"), &host.home);
    let session_env = RosEnv::from_lines(get("session_env").iter().map(String::as_str));
    let (processes, processes_truncated) = env::parse_processes(&get("processes"));
    let unreadable_processes = get("unreadable")
        .iter()
        .find_map(|l| l.strip_prefix("count=")?.trim().parse().ok())
        .unwrap_or(0);
    let daemons = parse_daemons(&get("daemon"));
    let nodes: Vec<RosProcess> = processes
        .iter()
        .filter(|p| p.is_node() && !daemons.iter().any(|d| d.pid == p.pid))
        .cloned()
        .collect();
    // Whoever asks for the user's own setup must not get LabLink's back.
    let own = whose == As::Session;
    let ours = |e: &RosEnv| own && e.made_by_lablink();
    let nodes: Vec<RosProcess> = nodes.into_iter().filter(|p| !ours(&p.env)).collect();
    let session = Some(&session_env).filter(|e| !ours(e));
    let whose = match whose {
        As::Env(e) => Some(e),
        // Official ROS images set ROS_DISTRO without setting ROS up: only
        // the prefix shows that somebody sourced it.
        As::Session => session
            .cloned()
            .filter(|e| e.distro().is_some() && e.get("AMENT_PREFIX_PATH").is_some()),
        As::Found => None,
    };
    let nodes: Vec<RosProcess> = match wanted {
        Some(d) => {
            let of = |p: &RosProcess| p.env.domain().is_ok_and(|x| x.unwrap_or(0) == d);
            nodes.into_iter().filter(of).collect()
        }
        None => nodes,
    };
    let found = match whose {
        Some(e) => Some((e, EnvSource::Session, true)),
        None => env::consensus(&nodes).map(|(e, agree)| (e, EnvSource::RunningNodes, agree)),
    };
    let domains = parse_ports(&get("ports"));
    let (mut effective, mut effective_source, processes_agree) = match found {
        Some(x) => x,
        None if !shell.lines.is_empty() || !shell.sourced.is_empty() => {
            (shell.env(), EnvSource::ShellFiles, true)
        }
        None if session.is_some_and(|e| !e.vars.is_empty()) => {
            (session_env.clone(), EnvSource::Session, true)
        }
        None => (RosEnv::default(), EnvSource::Defaults, true),
    };
    let own_domain = effective.domain().ok().flatten().unwrap_or(0);
    if let Some(d) = wanted.filter(|_| effective_source != EnvSource::RunningNodes) {
        effective.vars.insert("ROS_DOMAIN_ID".into(), d.to_string());
        effective_source = EnvSource::Chosen;
    } else if !own
        && !matches!(effective_source, EnvSource::RunningNodes)
        && wanted.is_none()
        && !beside_helpers(&domains, &daemons).is_empty()
        && !beside_helpers(&domains, &daemons).contains_key(&own_domain)
    {
        // Programs that this account cannot look into, a system service or a
        // container, run in a domain its files do not name. Their ports do.
        let others = beside_helpers(&domains, &daemons);
        let busiest = others
            .iter()
            .max_by_key(|(d, n)| (**n, std::cmp::Reverse(**d)));
        if let Some((d, _)) = busiest {
            effective.vars.insert("ROS_DOMAIN_ID".into(), d.to_string());
            effective_source = EnvSource::Ports;
        }
    }
    if effective_source == EnvSource::ShellFiles && shell.approximate() {
        notes.push("Some shell settings are conditional or computed; LabLink reads startup files without running them, so their values are approximate.".into());
    }
    if get("interfaces").iter().any(|l| l == "ip=missing") {
        notes.push("The ip command (iproute2) is not installed: addresses and routes are unknown, so subnet and routing checks are unavailable.".into());
    }
    if unreadable_processes > 0 {
        notes.push(format!(
            "{unreadable_processes} ROS process(es) run as another user; their environment cannot be read without their privileges."
        ));
    }
    let installed: Vec<&str> = distros.iter().map(|d| d.name.as_str()).collect();
    let distro = effective
        .distro()
        .map(str::to_string)
        .or_else(|| shell.sourced.last().cloned())
        .or_else(|| match installed.as_slice() {
            [one] => Some(one.to_string()),
            _ => ["jazzy", "humble"]
                .iter()
                .find(|d| installed.contains(d))
                .map(|d| d.to_string())
                .or_else(|| installed.first().map(|d| d.to_string())),
        })
        .filter(|d| env::valid_distro(d));
    if let Some(d) = &distro {
        if !env::SUPPORTED_DISTROS.contains(&d.as_str()) {
            notes.push(format!("ROS 2 {d} is not one LabLink knows the defaults of (Humble, Jazzy); results may be incomplete."));
        }
        if !installed.contains(&d.as_str()) {
            notes.push(format!("The nodes use ROS 2 {d}, but /opt/ros/{d} is not installed (a container or a source build?)."));
        }
    }

    let udp = kv(&get("udp_buffer"));
    let number = |k: &str| udp.get(k).and_then(|v| v.parse::<u64>().ok());
    let mut ins = Inspection {
        device: device.to_string(),
        host,
        distros,
        distro,
        shell,
        session_env,
        processes,
        processes_truncated,
        unreadable_processes,
        processes_agree,
        effective,
        effective_source,
        ip_tool: !get("interfaces").iter().any(|l| l == "ip=missing"),
        links: parse_links(&get("interfaces"), &get("wireless")),
        addresses: parse_addrs(&get("addresses")),
        routes: parse_routes(&get("routes")),
        multicast_route: parse_route_get(&get("mcast_route")),
        firewall: parse_firewall(&get("firewall")),
        udp_buffer: number("max"),
        udp_overflows: number("overflows"),
        daemons,
        dds: Vec::new(),
        peer_route: parse_route_src(&get("peer_route")),
        domains,
        container: None,
        contained: false,
        beside: false,
        unseen: false,
        containers: vec![],
        notes,
        duration_ms: 0,
    };
    ins.duration_ms = started.elapsed().as_millis() as u64;
    Ok(ins)
}

/// The DDS config files the environment names.
fn read_dds_files(
    remote: &dyn Remote,
    ins: &mut Inspection,
    timeout: Duration,
) -> Result<(), RemoteError> {
    let started = std::time::Instant::now();
    let device = ins.device.clone();
    let mut files = Vec::new();
    let mut inline = Vec::new();
    if let Some(u) = ins.effective.get("CYCLONEDDS_URI") {
        for part in dds::cyclone_uri_parts(u) {
            match part {
                UriPart::Inline(x) => inline.push(x),
                UriPart::File(f) if env::valid_path(&f) => files.push((Vendor::Cyclone, f)),
                UriPart::File(f) => ins.dds.push(DdsConfig::missing(
                    Vendor::Cyclone,
                    &f,
                    "not read: not a plain absolute path",
                )),
            }
        }
    }
    for k in [
        "FASTDDS_DEFAULT_PROFILES_FILE",
        "FASTRTPS_DEFAULT_PROFILES_FILE",
    ] {
        if let Some(f) = ins.effective.get(k) {
            if env::valid_path(f) && !files.iter().any(|(_, x)| x == f) {
                files.push((Vendor::FastDds, f.to_string()));
            }
        }
    }
    for x in inline {
        ins.dds
            .push(dds::parse_cyclone(&x, "inline (CYCLONEDDS_URI)"));
    }
    if !files.is_empty() {
        let names: Vec<String> = files.iter().map(|(_, f)| f.clone()).collect();
        let s = script::read_files_script(&names).map_err(RemoteError::Failed)?;
        let out = remote.run(&device, &s, timeout)?;
        let sec = script::sections(&out).ok_or_else(|| {
            RemoteError::Failed("reading the DDS configuration did not complete".into())
        })?;
        for (i, (vendor, f)) in files.iter().enumerate() {
            let lines = sec.get(&format!("file{i}")).cloned().unwrap_or_default();
            let cfg = match lines.first().map(String::as_str) {
                Some("present") => {
                    let xml = lines[1..].join("\n");
                    match vendor {
                        Vendor::Cyclone => dds::parse_cyclone(&xml, f),
                        Vendor::FastDds => dds::parse_fastdds(&xml, f),
                    }
                }
                _ => DdsConfig::missing(*vendor, f, "the file does not exist or is not readable"),
            };
            ins.dds.push(cfg);
        }
    }
    ins.duration_ms += started.elapsed().as_millis() as u64;
    Ok(())
}

/// Domains in which somebody listens who is not `ros2`'s own helper, which
/// stays behind after a command. Every program has one socket on its domain's
/// port, so more sockets than helpers are other programs.
fn beside_helpers(domains: &BTreeMap<u32, u32>, daemons: &[Daemon]) -> BTreeMap<u32, u32> {
    domains
        .iter()
        .filter_map(|(d, n)| {
            let helpers = daemons.iter().filter(|x| x.domain.unwrap_or(0) == *d);
            let rest = n.saturating_sub(helpers.count() as u32);
            (rest > 0).then_some((*d, rest))
        })
        .collect()
}

/// `<port> <sockets>` lines to domains. A participant listens on its domain's
/// port 7400 + 250 * domain. From 32768 on the system gives such ports to any
/// program that asks for one, so there one alone means nothing: several
/// sockets have it (participants share it), or the ports beside it are used.
pub fn parse_ports(lines: &[String]) -> BTreeMap<u32, u32> {
    let ports: BTreeMap<u32, u32> = lines
        .iter()
        .filter_map(|l| {
            let (p, n) = l.trim().split_once(' ')?;
            Some((p.parse().ok()?, n.parse().ok()?))
        })
        .collect();
    let used = |p: u32| ports.contains_key(&p);
    ports
        .iter()
        .filter(|(p, _)| **p >= 7400 && (**p - 7400) % 250 == 0)
        .filter(|(p, n)| {
            let first = **p + 10;
            **p < 32_768
                || **n > 1
                || (0..60).any(|i| used(first + 2 * i) && used(first + 2 * i + 1))
        })
        .map(|(p, n)| ((p - 7400) / 250, *n))
        .filter(|(d, _)| *d <= 232)
        .collect()
}

fn kv(lines: &[String]) -> BTreeMap<String, String> {
    lines
        .iter()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().trim_matches('"').to_string()))
        .collect()
}

pub fn parse_host(lines: &[String]) -> Host {
    let m = kv(lines);
    let g = |k: &str| m.get(k).cloned().unwrap_or_default();
    Host {
        home: g("home"),
        user: g("user"),
        hostname: g("hostname"),
        arch: g("arch"),
        os: format!("{} {}", g("ID"), g("VERSION_ID"))
            .trim()
            .to_string(),
        bash: g("bash") == "yes",
        python3: g("python3") == "yes",
    }
}

pub fn parse_distros(lines: &[String]) -> Vec<Distro> {
    let mut out: Vec<Distro> = Vec::new();
    for l in lines {
        if let Some(rest) = l.strip_prefix("distro=") {
            let (name, ros2) = rest.split_once(" ros2=").unwrap_or((rest, "no"));
            if env::valid_distro(name) {
                out.push(Distro {
                    name: name.to_string(),
                    ros2_cli: ros2.trim() == "yes",
                    prefix: None,
                    setup: None,
                    managed: false,
                    rmws: vec![],
                    packages: BTreeMap::new(),
                });
            }
        } else if let Some(p) = l.trim().strip_prefix("prefix=") {
            if let Some(d) = out.last_mut().filter(|_| crate::managed::valid_prefix(p)) {
                d.prefix = Some(p.to_string());
            }
        } else if let Some(p) = l.trim().strip_prefix("setup=") {
            if let Some(d) = out.last_mut().filter(|_| env::valid_path(p)) {
                d.setup = Some(p.to_string());
            }
        } else if l.trim() == "managed=yes" {
            if let Some(d) = out.last_mut() {
                d.managed = true;
            }
        } else if let Some(p) = l.trim().strip_prefix("pkg=") {
            if let (Some(d), Some((n, v))) = (out.last_mut(), p.split_once(' ')) {
                d.packages.insert(n.to_string(), v.trim().to_string());
            }
        } else if let Some(r) = l.trim().strip_prefix("rmw=") {
            if let Some(d) = out.last_mut() {
                // librmw_fastrtps_cpp -> rmw_fastrtps_cpp; skip the shared helpers.
                if env::valid_rmw(r) && !r.contains("_shared_") && !r.contains("__") {
                    d.rmws.push(r.to_string());
                }
            }
        }
    }
    out
}

/// `ip -o link show`.
pub fn parse_links(lines: &[String], wireless: &[String]) -> Vec<Link> {
    lines
        .iter()
        .filter_map(|l| {
            let mut it = l.splitn(3, ": ");
            it.next()?;
            let name = it.next()?.split('@').next()?.to_string();
            let rest = it.next()?;
            let flags = rest.split_once('<')?.1.split_once('>')?.0;
            let flags: Vec<&str> = flags.split(',').collect();
            let mtu = rest
                .split_once(" mtu ")
                .and_then(|(_, r)| r.split_whitespace().next()?.parse().ok());
            Some(Link {
                wireless: wireless.iter().any(|w| w.trim() == name),
                mtu,
                name,
                up: flags.contains(&"UP")
                    && (flags.contains(&"LOWER_UP") || flags.contains(&"LOOPBACK")),
                multicast: flags.contains(&"MULTICAST"),
            })
        })
        .collect()
}

/// `ip -o -4 addr show`.
pub fn parse_addrs(lines: &[String]) -> Vec<Addr> {
    lines
        .iter()
        .filter_map(|l| {
            let t: Vec<&str> = l.split_whitespace().collect();
            let i = t.iter().position(|w| *w == "inet")?;
            Some(Addr {
                interface: t
                    .get(1)?
                    .trim_end_matches(':')
                    .split('@')
                    .next()?
                    .to_string(),
                net: t.get(i + 1)?.parse().ok()?,
            })
        })
        .collect()
}

pub fn parse_routes(lines: &[String]) -> Vec<Route> {
    lines
        .iter()
        .filter_map(|l| {
            let t: Vec<&str> = l.split_whitespace().collect();
            let dest = t.first()?.to_string();
            if dest.contains("RTNETLINK") || dest == "Error:" {
                return None;
            }
            let after = |k: &str| {
                t.iter()
                    .position(|w| *w == k)
                    .and_then(|i| t.get(i + 1))
                    .map(|s| s.to_string())
            };
            Some(Route {
                dest,
                device: after("dev"),
                via: after("via"),
            })
        })
        .collect()
}

pub fn parse_route_get(lines: &[String]) -> Option<String> {
    let l = lines.first()?;
    let t: Vec<&str> = l.split_whitespace().collect();
    let i = t.iter().position(|w| *w == "dev")?;
    t.get(i + 1).map(|s| s.to_string())
}

/// Interface and source address of `ip route get` output.
pub fn parse_route_src(lines: &[String]) -> Option<(String, Ipv4Addr)> {
    let t: Vec<&str> = lines.first()?.split_whitespace().collect();
    let after = |k: &str| t.iter().position(|w| *w == k).and_then(|i| t.get(i + 1));
    Some((after("dev")?.to_string(), after("src")?.parse().ok()?))
}

pub fn parse_firewall(lines: &[String]) -> Firewall {
    let mut f = Firewall::default();
    for (k, v) in kv(lines) {
        match k.as_str() {
            "macos" => f.macos = true,
            "ENABLED" => f.ufw_enabled = Some(v.eq_ignore_ascii_case("yes")),
            "ufw" | "firewalld" | "nftables" => {
                f.services.insert(k, v);
            }
            _ => {}
        }
    }
    f
}

pub fn parse_daemons(lines: &[String]) -> Vec<Daemon> {
    lines
        .iter()
        .filter_map(|l| {
            let rest = l.strip_prefix("pid=")?;
            let t: Vec<&str> = rest.split_whitespace().collect();
            let after = |k: &str| {
                t.iter()
                    .position(|w| *w == k)
                    .and_then(|i| t.get(i + 1))
                    .map(|s| s.to_string())
            };
            Some(Daemon {
                pid: t.first()?.parse().ok()?,
                rmw: after("--rmw-implementation").filter(|r| env::valid_rmw(r)),
                domain: after("--ros-domain-id").and_then(|d| d.parse().ok()),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &str) -> Vec<String> {
        v.lines().map(str::to_string).collect()
    }

    #[test]
    fn links_addrs_routes() {
        let l = parse_links(&s("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT\n2: eth0@if7: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n3: wlan0: <NO-CARRIER,BROADCAST,MULTICAST,UP> mtu 1500 state DOWN"), &s("wlan0"));
        assert_eq!(l.len(), 3);
        assert!(l[2].wireless && !l[1].wireless);
        assert_eq!(l[1].mtu, Some(1500));
        assert_eq!(
            parse_route_src(&s("10.0.0.2 dev eth0 src 10.0.0.1 uid 0")),
            Some(("eth0".into(), "10.0.0.1".parse().unwrap()))
        );
        assert_eq!(l[1].name, "eth0");
        assert!(l[1].up && l[1].multicast);
        assert!(!l[2].up, "no carrier");
        let a = parse_addrs(&s("1: lo    inet 127.0.0.1/8 scope host lo\n2: eth0    inet 172.18.0.2/16 brd 172.18.255.255 scope global eth0"));
        assert_eq!(a[1].interface, "eth0");
        assert_eq!(a[1].net.to_string(), "172.18.0.2/16");
        let r = parse_routes(&s("default via 172.18.0.1 dev eth0\n172.18.0.0/16 dev eth0 proto kernel scope link src 172.18.0.2"));
        assert_eq!(r[0].dest, "default");
        assert_eq!(r[0].via.as_deref(), Some("172.18.0.1"));
        assert_eq!(
            parse_route_get(&s(
                "multicast 239.255.0.1 dev eth0 table local src 172.18.0.2"
            ))
            .as_deref(),
            Some("eth0")
        );
        assert_eq!(
            parse_route_get(&s("RTNETLINK answers: Network is unreachable")),
            None
        );
    }

    #[test]
    fn host_distros_firewall_daemon() {
        let h = parse_host(&s("home=/home/u\nuser=u\nhostname=orin\narch=aarch64\nID=ubuntu\nVERSION_ID=\"22.04\"\nbash=yes"));
        assert_eq!(h.os, "ubuntu 22.04");
        assert!(h.bash);
        let d = parse_distros(&s("distro=humble ros2=yes\n  rmw=rmw_fastrtps_cpp\n  rmw=rmw_fastrtps_shared_cpp\n  rmw=rmw_cyclonedds_cpp\ndistro=bad name ros2=yes"));
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].rmws, ["rmw_fastrtps_cpp", "rmw_cyclonedds_cpp"]);
        let f = parse_firewall(&s("ufw=inactive\nfirewalld=\nnftables=active\nENABLED=no"));
        assert_eq!(f.active(), ["nftables"]);
        assert!(f.known());
        let f = parse_firewall(&s("ufw=\nfirewalld=\nnftables="));
        assert!(!f.known());
        let dm = parse_daemons(&s(
            "pid=55 --rmw-implementation rmw_cyclonedds_cpp --ros-domain-id 7 ",
        ));
        assert_eq!(dm[0].domain, Some(7));
        assert_eq!(dm[0].rmw.as_deref(), Some("rmw_cyclonedds_cpp"));
    }

    #[test]
    fn domains_from_ports() {
        let d = |t: &str| parse_ports(&s(t)).into_keys().collect::<Vec<_>>();
        assert_eq!(d("7400 2\n7410 1\n7411 1"), [0]);
        assert_eq!(d("8900 1\n5353 4"), [6]);
        // A port the system may have given to anybody.
        assert!(d("33400 1").is_empty());
        assert_eq!(d("33400 1\n33412 1\n33413 1"), [104]);
        assert_eq!(d("33400 3"), [104]);
        assert!(d("nonsense\n7401 1\n65650 9").is_empty());
        // `ros2`'s helper is nobody, a program beside it is somebody.
        let helper = parse_daemons(&s(
            "pid=5 --rmw-implementation rmw_fastrtps_cpp --ros-domain-id 5 ",
        ));
        let left = |n: u32| {
            beside_helpers(&BTreeMap::from([(5, n), (7, 1)]), &helper)
                .into_keys()
                .collect::<Vec<_>>()
        };
        assert_eq!((left(1), left(2)), (vec![7], vec![5, 7]));
    }

    #[test]
    fn containers_with_ros() {
        let (v, shut, unseen) = parse_containers("engine=docker\nc=nav|host|humble,|3|4\nc=cam|bridge|jazzy,|0|2\ncontained=yes\n@@ll:end@@\n");
        assert_eq!(v.len(), 2);
        assert!(v[0].container.host_network && !v[1].container.host_network);
        assert_eq!((v[0].nodes, v[1].programs), (3, 2));
        assert!(!shut && !unseen);
        let of = |t: &str| {
            let (v, shut, unseen) = parse_containers(t);
            (v.len(), shut, unseen)
        };
        assert_eq!(of("contained=yes\n@@ll:end@@\n"), (0, true, false));
        assert_eq!(of("engine=docker\n@@ll:end@@\n"), (0, false, false));
        // Whatever could not be seen in full is said.
        for t in ["engine=docker\n", "unseen=1\n@@ll:end@@\n"] {
            assert_eq!(of(t), (0, false, true));
        }
        for name in ["db;rm", "none", "auto"] {
            let t = format!("engine=docker\nc={name}|host|humble,|1|1\n@@ll:end@@\n");
            assert_eq!(of(&t), (0, false, true), "{name}");
        }
        let c = script::Container {
            engine: "docker".into(),
            name: "nav".into(),
            host_network: true,
        };
        assert_eq!(c.wrap("a; b"), "exec docker exec -i nav sh -c 'a; b'");
        for bad in ["-v", "a b", "a;id", ""] {
            assert!(!script::Container::valid_name(bad), "{bad}");
        }
    }

    #[test]
    fn a_source_build_has_a_setup_file() {
        let d = parse_distros(&s("distro=humble ros2=yes\n  setup=/home/u/ros2_humble/install/setup.bash\ndistro=jazzy ros2=yes\n  prefix=/home/u/miniforge3/envs/ros"));
        assert_eq!(
            d[0].setup.as_deref(),
            Some("/home/u/ros2_humble/install/setup.bash")
        );
        assert_eq!(d[1].prefix.as_deref(), Some("/home/u/miniforge3/envs/ros"));
        let bad = parse_distros(&s("distro=humble ros2=yes\n  setup=/a/$(id)/setup.bash"));
        assert_eq!(bad[0].setup, None);
    }

    /// [localhost] A process that looks like a node counts, LabLink's own
    /// does not. Reads /proc; starts two `sleep`s, no ROS.
    #[test]
    #[cfg(target_os = "linux")]
    fn lablinks_own_nodes_are_not_the_machines() {
        use std::os::unix::process::CommandExt;
        let start = |name: &str| {
            std::process::Command::new("sh")
                .args(["-c", "sleep 30; :", name, "--ros-args"])
                .env("ROS_DISTRO", "humble")
                .env("ROS_DOMAIN_ID", "199")
                .process_group(0)
                .spawn()
                .unwrap()
        };
        let (mut a, mut b) = (start("node"), start("_lablink_relay_x"));
        let pids = (a.id(), b.id());
        // Its text starts nodes; it is none itself.
        let mut c = std::process::Command::new("sh")
            .args(["-c", "sleep 30; : ros2 run a b --ros-args"])
            .env("ROS_DISTRO", "humble")
            .process_group(0)
            .spawn()
            .unwrap();
        let shell = c.id();
        let out = crate::LocalHost.run("", &script::inspect_script(None), Duration::from_secs(20));
        for c in [&mut a, &mut b, &mut c] {
            // SAFETY: the process group of a child that is not reaped yet.
            unsafe { libc::kill(-(c.id() as i32), libc::SIGKILL) };
            let _ = c.wait();
        }
        let sec = script::sections(&out.unwrap()).unwrap();
        let (p, _) = env::parse_processes(&sec["processes"]);
        // Listed up to 40 processes; a busy machine may have more.
        if p.len() < 40 {
            assert!(p.iter().any(|p| p.pid == pids.0));
        }
        assert!(!p.iter().any(|p| p.pid == pids.1));
        assert!(!p.iter().any(|p| p.pid == shell && p.is_node()));
    }
}
