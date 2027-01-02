//! The environment LabLink manages for one connection: which ROS runs
//! (this computer's, or an isolated container of the robot's distribution)
//! and with which DDS settings. A spec is data; the files are rendered
//! from it, so a changed address only needs a new rendering.

use crate::script::{QueryEnv, UNSET};
use lablink_core::ssh::shell_quote;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::net::Ipv4Addr;
use std::path::Path;

/// DDS discovery port of participant `i` in `domain` (RTPS 2.2, 9.6.1.1).
pub fn discovery_port(domain: u32, i: u32) -> u32 {
    7400 + 250 * domain + 10 + 2 * i
}

/// The UDP ports DDS uses for `domain`.
pub fn port_range(domain: u32) -> (u32, u32) {
    let lo = 7400 + 250 * domain;
    (lo, (lo + 249).min(65535))
}

/// Robot participants looked for at the well-known ports.
const ROBOT_PARTICIPANTS: u32 = 32;
const LOCAL_PARTICIPANTS: u32 = 16;
/// The same in a relay's local domain, where they are the only ones.
const RELAY_PARTICIPANTS: u32 = 40;

/// The middleware of a relay's local domain, whatever the robot uses: the two
/// ends share no DDS. Fast DDS because it can be told to listen on the
/// loopback address alone (Cyclone DDS listens on all of them) and because it
/// passes large messages through shared memory: over UDP, half of the raw
/// camera images of a best-effort topic were lost inside one computer
/// (tests/ros-security).
pub const RELAY_RMW: &str = "rmw_fastrtps_cpp";

/// The relay publishes the robot's cameras and point clouds: about two
/// seconds of raw 640x480 images. Any other program here sends commands.
const RELAY_SEGMENT: u32 = 64 << 20;
const TOOL_SEGMENT: u32 = 4 << 20;
/// The relay's own DDS profile, beside the one for the user's programs.
pub const RELAY_PROFILE: &str = "relay.xml";

/// Directory of a relay's local keys, beside its environment file.
pub const KEYS: &str = "keys";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "kind")]
pub enum Runtime {
    /// `/opt/ros/<distro>` on this computer.
    Native,
    /// A container on the host network; the host's ROS is not touched.
    Container { engine: String, image: String },
    /// A directory of its own on this computer ([`crate::managed`]): one that
    /// LabLink installed, or one of the user's.
    Prefix { prefix: String, managed: bool },
}

impl Runtime {
    /// Programs run on this computer itself, not in a container.
    pub fn is_here(&self) -> bool {
        !matches!(self, Runtime::Container { .. })
    }

    /// See [`QueryEnv::root`].
    pub fn root(&self) -> Option<&str> {
        match self {
            Runtime::Prefix { prefix, .. } => Some(prefix),
            _ => None,
        }
    }

    pub fn describe(&self) -> String {
        match self {
            Runtime::Native => "installed here".into(),
            Runtime::Container { image, .. } => format!("isolated container {image}"),
            Runtime::Prefix { managed: true, .. } => "installed by LabLink".into(),
            Runtime::Prefix { prefix, .. } => format!("your environment {prefix}"),
        }
    }

    /// The middleware of a relay's local domain here. RoboStack builds Fast
    /// DDS for Humble and Jazzy without security: with the relay's keys it
    /// refuses to start. Its Cyclone DDS has it.
    pub fn relay_rmw(&self) -> &'static str {
        match self {
            Runtime::Prefix { .. } => "rmw_cyclonedds_cpp",
            _ => RELAY_RMW,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvSpec {
    pub distro: String,
    pub runtime: Runtime,
    pub domain: u32,
    pub rmw: String,
    /// This computer's interface and address on the path to the robot.
    pub interface: String,
    pub address: Ipv4Addr,
    pub robot_address: Ipv4Addr,
    /// Discover by multicast; otherwise by unicast to the robot.
    pub multicast: bool,
    /// Discovery ports read from the robot's running nodes, for the ones
    /// that do not listen on well-known ports (Cyclone DDS on Humble).
    #[serde(default)]
    pub robot_ports: Vec<u16>,
    #[serde(default)]
    pub overlays: Vec<String>,
    /// Messages come through LabLink's relay ([`crate::relay`]); ROS itself
    /// stays on this computer.
    #[serde(default)]
    pub relay: bool,
    /// Fast DDS discovery servers of the robot (`ip:port;...`, by id): this
    /// computer joins them instead of announcing itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovery_server: Option<String>,
    /// ROS built from source on this computer: its `setup.bash`. With
    /// [`Runtime::Native`], instead of `/opt/ros/<distro>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup: Option<String>,
}

/// `ROS_DISCOVERY_SERVER`: server `i` is the i-th entry, an empty one is
/// skipped. `None` when an entry is not an IPv4 address with an optional port:
/// it could not be told where it is.
pub fn servers(list: &str) -> Option<Vec<(u8, Ipv4Addr, u16)>> {
    let mut v = vec![];
    for (i, s) in list.split(';').enumerate() {
        let s = s.trim();
        if s.is_empty() {
            continue;
        }
        let (ip, port) = s.split_once(':').unwrap_or((s, "11811"));
        v.push((u8::try_from(i).ok()?, ip.parse().ok()?, port.parse().ok()?));
    }
    (!v.is_empty()).then_some(v)
}

/// Shows `from` to a container as `to`. Not with `-v`: docker creates what is
/// missing, as root, and a connection that is removed while its container
/// starts would leave a directory behind that its user cannot use or remove.
pub fn read_only(from: &str, to: &str) -> [String; 2] {
    if from.contains([',', '"']) {
        return ["-v".into(), format!("{from}:{to}:ro")];
    }
    [
        "--mount".into(),
        format!("type=bind,source={from},target={to},readonly"),
    ]
}

impl EnvSpec {
    pub fn cyclone(&self) -> bool {
        self.rmw == "rmw_cyclonedds_cpp"
    }

    pub fn describe(&self) -> String {
        if self.relay {
            return format!(
                "ROS 2 {} ({}), {}, domain {}, relayed through the SSH session",
                self.distro,
                self.runtime.describe(),
                self.rmw,
                self.domain
            );
        }
        format!(
            "ROS 2 {} ({}), {}, domain {}, {} discovery on {}",
            self.distro,
            self.runtime.describe(),
            self.rmw,
            self.domain,
            if self.discovery_server.is_some() {
                "the robot's discovery server,"
            } else if self.multicast {
                "multicast"
            } else if self.robot_ports.is_empty() {
                "unicast"
            } else {
                "unicast (ports read from the robot's nodes)"
            },
            self.interface
        )
    }

    pub fn cyclone_xml(&self) -> String {
        // A participant index keeps every port inside the domain's range,
        // which is what a firewall rule and unicast discovery rely on.
        let mut s = format!(
            "<CycloneDDS><Domain id=\"any\"><General><Interfaces><NetworkInterface name=\"{}\"/></Interfaces>",
            self.interface
        );
        // Multicast only to find each other. As a way for data, one slow
        // reader holds up all the others, and Wi-Fi sends it at its lowest
        // rate; Fast DDS uses unicast for data by default.
        let _ = write!(
            s,
            "<AllowMulticast>{}</AllowMulticast>",
            if self.multicast { "spdp" } else { "false" }
        );
        s.push_str("</General><Discovery><ParticipantIndex>auto</ParticipantIndex><MaxAutoParticipantIndex>60</MaxAutoParticipantIndex>");
        if !self.multicast {
            // Our own address too: without multicast, programs on this
            // computer would not find each other either.
            let _ = write!(
                s,
                "<Peers><Peer address=\"{}\"/><Peer address=\"{}\"/>",
                self.robot_address, self.address
            );
            for p in &self.robot_ports {
                let _ = write!(s, "<Peer address=\"{}:{p}\"/>", self.robot_address);
            }
            s.push_str("</Peers>");
        }
        s.push_str("</Discovery></Domain></CycloneDDS>");
        s
    }

    /// Fast DDS needs a profile only for unicast discovery. Every port is
    /// listed: a bare address reaches just the first four participants.
    pub fn fastdds_xml(&self) -> Option<String> {
        if let Some(l) = self
            .discovery_server
            .as_deref()
            .filter(|_| !self.relay && !self.cyclone())
        {
            // A super client also learns what it does not subscribe to, which
            // `ros2 topic list` and `ros2 node list` need.
            let mut s = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<profiles xmlns=\"http://www.eprosima.com/XMLSchemas/fastRTPS_Profiles\"><participant profile_name=\"lablink\" is_default_profile=\"true\"><rtps><builtin><discovery_config><discoveryProtocol>SUPER_CLIENT</discoveryProtocol><discoveryServersList>");
            for (id, ip, port) in servers(l).unwrap_or_default() {
                let _ = write!(s, "<RemoteServer prefix=\"44.53.{id:02x}.5f.45.50.52.4f.53.49.4d.41\"><metatrafficUnicastLocatorList><locator><udpv4><address>{ip}</address><port>{port}</port></udpv4></locator></metatrafficUnicastLocatorList></RemoteServer>");
            }
            s.push_str("</discoveryServersList></discovery_config></builtin></rtps></participant></profiles>\n");
            return Some(s);
        }
        if self.relay {
            return (!self.cyclone()).then(|| self.local_fastdds(TOOL_SEGMENT));
        }
        if self.cyclone() {
            return None;
        }
        // macOS sends no datagram larger than the socket's send buffer, which
        // is 9 kB unless a program asks for more. Fast DDS sends up to 64 kB.
        let buffers = if matches!(self.runtime, Runtime::Prefix { .. }) {
            "<sendSocketBufferSize>1048576</sendSocketBufferSize><listenSocketBufferSize>4194304</listenSocketBufferSize>"
        } else {
            ""
        };
        if self.multicast {
            return (!buffers.is_empty()).then(|| format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<profiles xmlns=\"http://www.eprosima.com/XMLSchemas/fastRTPS_Profiles\"><participant profile_name=\"lablink\" is_default_profile=\"true\"><rtps>{buffers}</rtps></participant></profiles>\n"));
        }
        let mut s = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<profiles xmlns=\"http://www.eprosima.com/XMLSchemas/fastRTPS_Profiles\"><participant profile_name=\"lablink\" is_default_profile=\"true\"><rtps>{buffers}<builtin><initialPeersList>");
        let mut add = |ip: Ipv4Addr, port: u32| {
            if port <= 65535 {
                let _ = write!(
                    s,
                    "<locator><udpv4><port>{port}</port><address>{ip}</address></udpv4></locator>"
                );
            }
        };
        add(Ipv4Addr::new(239, 255, 0, 1), 7400 + 250 * self.domain);
        for i in 0..ROBOT_PARTICIPANTS {
            add(self.robot_address, discovery_port(self.domain, i));
        }
        for i in 0..LOCAL_PARTICIPANTS {
            add(Ipv4Addr::LOCALHOST, discovery_port(self.domain, i));
        }
        for p in &self.robot_ports {
            add(self.robot_address, u32::from(*p));
        }
        s.push_str("</initialPeersList></builtin></rtps></participant></profiles>\n");
        Some(s)
    }

    /// Fast DDS for programs on this computer only: shared memory, and UDP
    /// that listens on the loopback address alone.
    /// `segment`: the memory each program takes for what it publishes, whether
    /// it does or not.
    fn local_fastdds(&self, segment: u32) -> String {
        let mut s = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<profiles xmlns=\"http://www.eprosima.com/XMLSchemas/fastRTPS_Profiles\"><transport_descriptors><transport_descriptor><transport_id>shm</transport_id><type>SHM</type><segment_size>{segment}</segment_size></transport_descriptor><transport_descriptor><transport_id>lo</transport_id><type>UDPv4</type><interfaceWhiteList><address>127.0.0.1</address></interfaceWhiteList><maxInitialPeersRange>60</maxInitialPeersRange></transport_descriptor></transport_descriptors><participant profile_name=\"lablink\" is_default_profile=\"true\"><rtps><userTransports><transport_id>shm</transport_id><transport_id>lo</transport_id></userTransports><useBuiltinTransports>false</useBuiltinTransports><builtin><discovery_config><leaseDuration><sec>20</sec></leaseDuration><leaseAnnouncement><sec>0</sec><nanosec>500000000</nanosec></leaseAnnouncement></discovery_config><metatrafficUnicastLocatorList><locator><udpv4><address>127.0.0.1</address></udpv4></locator></metatrafficUnicastLocatorList><initialPeersList>");
        for i in 0..RELAY_PARTICIPANTS {
            let port = discovery_port(self.domain, i);
            let _ = write!(
                s,
                "<locator><udpv4><port>{port}</port><address>127.0.0.1</address></udpv4></locator>"
            );
        }
        s.push_str("</initialPeersList></builtin></rtps></participant></profiles>\n");
        s
    }

    /// Cyclone DDS for programs on this computer only. It sends on the
    /// loopback interface alone and looks for others nowhere else. Its
    /// receiving sockets are bound to every address all the same; what keeps
    /// strangers out are the keys.
    fn relay_cyclone_xml(&self) -> String {
        let lo = &self.interface;
        format!("<CycloneDDS><Domain id=\"any\"><General><Interfaces><NetworkInterface name=\"{lo}\"/></Interfaces><AllowMulticast>false</AllowMulticast><MaxMessageSize>65500B</MaxMessageSize></General><Internal><SocketReceiveBufferSize min=\"default\" max=\"4MB\"/></Internal><Discovery><ParticipantIndex>auto</ParticipantIndex><MaxAutoParticipantIndex>{RELAY_PARTICIPANTS}</MaxAutoParticipantIndex><Peers><Peer address=\"127.0.0.1\"/></Peers></Discovery></Domain></CycloneDDS>")
    }

    /// The ROS environment this spec stands for, with its files in `dir`.
    pub fn query_env(&self, dir: &Path) -> QueryEnv {
        if self.relay {
            // Only this user's programs on this computer: whatever they
            // publish on a permitted topic reaches the robot. ROS's own
            // "localhost" settings do not mean that: from Jazzy on they only
            // choose whom to look for. The profile binds DDS to this
            // computer, and the keys decide who takes part.
            let humble = self.distro == "humble";
            return QueryEnv {
                domain: Some(self.domain),
                root: self.runtime.root().map(str::to_string),
                setup: self.setup.clone(),
                rmw: Some(self.rmw.clone()),
                // The profile says it all; ROS shall not add to it.
                range: (!humble).then(|| "SYSTEM_DEFAULT".into()),
                cyclone_uri: self.cyclone().then(|| self.relay_cyclone_xml()),
                fastdds_profile: self
                    .fastdds_xml()
                    .map(|_| dir.join("fastdds.xml").display().to_string()),
                security: Some(dir.join(KEYS).display().to_string()),
                overlays: self.overlays.clone(),
                ..QueryEnv::new(&self.distro)
            };
        }
        QueryEnv {
            root: self.runtime.root().map(str::to_string),
            setup: self.setup.clone(),
            domain: Some(self.domain),
            rmw: Some(self.rmw.clone()),
            cyclone_uri: self.cyclone().then(|| self.cyclone_xml()),
            fastdds_profile: self
                .fastdds_xml()
                .map(|_| dir.join("fastdds.xml").display().to_string()),
            overlays: self.overlays.clone(),
            ..QueryEnv::new(&self.distro)
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if !lablink_core::config::valid_interface(&self.interface) {
            return Err(format!("invalid interface '{}'", self.interface));
        }
        if let Runtime::Container { engine, image } = &self.runtime {
            if !["docker", "podman"].contains(&engine.as_str()) || !valid_image(image) {
                return Err(format!("invalid container image '{image}'"));
            }
        }
        if let Runtime::Prefix { prefix, .. } = &self.runtime {
            if !crate::managed::valid_prefix(prefix) {
                return Err(format!("invalid ROS installation '{prefix}'"));
            }
        }
        if self.relay && self.rmw != self.runtime.relay_rmw() {
            return Err(format!(
                "a relay's local end uses {}",
                self.runtime.relay_rmw()
            ));
        }
        self.query_env(Path::new("/x")).validate()
    }

    /// `(file name, content)` of everything the environment needs.
    pub fn files(&self, dir: &Path) -> Vec<(&'static str, String)> {
        let q = self.query_env(dir);
        let mut sh = format!(
            "# Managed by LabLink for one ROS connection; rewritten on every repair.\n# {}\n{UNSET}\n{}\n",
            self.describe(),
            crate::script::source_ros(&self.distro, self.runtime.root(), self.setup.as_deref())
        );
        if self.runtime.root().is_some() {
            sh.push_str("unset DYLD_LIBRARY_PATH\n");
            sh.push_str("export BASH_SILENCE_DEPRECATION_WARNING=1\n");
            // The terminal LabLink opens; a shell of the user's keeps its prompt.
            let _ = writeln!(
                sh,
                "case \"$-${{BASH_VERSION:-}}\" in *i*3.2*) PS1='(ros {}) \\w \\$ ' ;; esac",
                self.distro
            );
            // Its first line starts /bin/sh, for which macOS removes
            // DYLD_LIBRARY_PATH: `ros2` would not find a workspace's messages.
            sh.push_str("ros2() { python3 \"$CONDA_PREFIX/bin/ros2\" \"$@\"; }\n");
        }
        for o in &self.overlays {
            let _ = writeln!(
                sh,
                "{}",
                crate::script::source_overlay(o, self.runtime.root())
            );
        }
        for e in q.exports() {
            sh.push_str(&e);
            sh.push('\n');
        }
        let _ = writeln!(sh, "export {}=1", crate::env::MADE_BY_LABLINK);
        let mut v = vec![("env.sh", sh)];
        if let Some(x) = self.fastdds_xml() {
            v.push(("fastdds.xml", x));
        }
        if self.relay && !self.cyclone() {
            v.push((RELAY_PROFILE, self.local_fastdds(RELAY_SEGMENT)));
        }
        v
    }

    /// The program and arguments that run `argv` (or an interactive shell)
    /// inside this environment. `name` names the container.
    pub fn command(&self, dir: &Path, argv: &[String], tty: bool, name: &str) -> Vec<String> {
        let env = dir.join("env.sh").display().to_string();
        let mut inner: Vec<String> = vec!["bash".into()];
        if argv.is_empty() {
            inner.extend(["--noprofile".into(), "--rcfile".into(), env, "-i".into()]);
        } else {
            inner.extend(["--norc".into(), "--noprofile".into(), "-c".into()]);
            // `exec` knows no shell function.
            let ros2 = match self.runtime.root() {
                Some(_) => "if [ \"$1\" = ros2 ]; then shift; set -- python3 \"$CONDA_PREFIX/bin/ros2\" \"$@\"; fi; ",
                None => "",
            };
            inner.push(if ros2.is_empty() {
                format!(". {} && exec \"$@\"", shell_quote(&env))
            } else {
                format!(". {} && {{ {ros2}exec \"$@\"; }}", shell_quote(&env))
            });
            inner.push("lablink".into());
            inner.extend(argv.iter().cloned());
        }
        match &self.runtime {
            Runtime::Native | Runtime::Prefix { .. } => inner,
            Runtime::Container { engine, image } => {
                let mut v = self.container_args(engine, dir, name, tty);
                v.push(image.clone());
                v.extend(inner);
                v
            }
        }
    }

    fn container_args(&self, engine: &str, dir: &Path, name: &str, tty: bool) -> Vec<String> {
        // SAFETY: getuid and getgid have no preconditions and cannot fail.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        let mut v: Vec<String> = [
            engine,
            "run",
            "--rm",
            "--init",
            "--pull",
            "never",
            // Keys and the robot's messages pass through its output.
            "--log-driver",
            "none",
            "--network",
            "host",
            "--ipc",
            "host",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--label",
            "lablink.ros=1",
            "--name",
            name,
            "-e",
            "HOME=/tmp",
            "--workdir",
            "/tmp",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        if engine == "podman" {
            v.push("--userns=keep-id".into());
        }
        v.push("--user".into());
        v.push(format!("{uid}:{gid}"));
        v.push(if tty { "-it".into() } else { "-i".into() });
        let mut mounts = vec![dir.display().to_string()];
        mounts.extend(
            self.overlays
                .iter()
                .filter_map(|o| Path::new(o).parent().map(|p| p.display().to_string())),
        );
        for m in mounts {
            v.extend(read_only(&m, &m));
        }
        // The image's entry point would source its own setup first.
        v.push("--entrypoint".into());
        v.push(String::new());
        v
    }

    /// `argv` in a throwaway container of this environment.
    pub fn container_command(&self, dir: &Path, name: &str, argv: Vec<String>) -> Vec<String> {
        match &self.runtime {
            Runtime::Native | Runtime::Prefix { .. } => argv,
            Runtime::Container { engine, image } => {
                let mut v = self.container_args(engine, dir, name, false);
                v.push(image.clone());
                v.extend(argv);
                v
            }
        }
    }

    /// `script` (sh) as run by LabLink inside this environment's machine:
    /// unchanged when native, inside a throwaway container otherwise.
    pub fn wrap(&self, dir: &Path, script: &str, name: &str) -> String {
        match &self.runtime {
            Runtime::Native | Runtime::Prefix { .. } => script.to_string(),
            Runtime::Container { engine, image } => {
                let mut v = self.container_args(engine, dir, name, false);
                v.push(image.clone());
                v.extend(["sh".into(), "-c".into(), script.to_string()]);
                let line: Vec<String> = v.iter().map(|a| shell_quote(a)).collect();
                format!("{} </dev/null 2>&1", line.join(" "))
            }
        }
    }
}

/// A container image reference LabLink passes to the engine.
pub fn valid_image(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 200
        && !s.starts_with('-')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "./:_-@".contains(c))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn spec() -> EnvSpec {
        EnvSpec {
            distro: "humble".into(),
            runtime: Runtime::Native,
            domain: 7,
            rmw: "rmw_cyclonedds_cpp".into(),
            interface: "wlan0".into(),
            address: Ipv4Addr::new(10, 9, 0, 2),
            robot_address: Ipv4Addr::new(10, 9, 0, 11),
            multicast: false,
            robot_ports: vec![56236],
            overlays: vec![],
            relay: false,
            discovery_server: None,
            setup: None,
        }
    }

    #[test]
    fn cyclone_unicast_lists_robot_self_and_observed_ports() {
        let x = spec().cyclone_xml();
        let c = crate::dds::parse_cyclone(&x, "t");
        assert_eq!(c.peers, ["10.9.0.11", "10.9.0.2", "10.9.0.11:56236"]);
        assert_eq!(c.interfaces[0].name.as_deref(), Some("wlan0"));
        assert!(c.multicast_disabled() && c.problem.is_none());
        let mut m = spec();
        m.multicast = true;
        let x = m.cyclone_xml();
        assert!(!x.contains("Peer ") && x.contains("<AllowMulticast>spdp<"));
        assert!(x.contains("<ParticipantIndex>auto"));
    }

    #[test]
    fn fastdds_profile_only_for_unicast() {
        let mut s = spec();
        assert!(s.fastdds_xml().is_none(), "cyclone");
        s.rmw = "rmw_fastrtps_cpp".into();
        s.robot_ports.clear();
        let x = s.fastdds_xml().unwrap();
        // Domain 7, participants 0 and 31.
        assert!(x.contains("<port>9160</port><address>10.9.0.11<"));
        assert!(x.contains("<port>9222</port><address>10.9.0.11<"));
        assert!(x.contains("<address>127.0.0.1<"));
        s.domain = 232;
        assert!(!s.fastdds_xml().unwrap().contains("<port>65536<"));
        s.multicast = true;
        assert!(s.fastdds_xml().is_none());
        assert!(s.query_env(Path::new("/d")).fastdds_profile.is_none());
    }

    #[test]
    fn containers_drop_privileges_and_never_pull() {
        let mut s = spec();
        s.runtime = Runtime::Container {
            engine: "docker".into(),
            image: "ros:humble-ros-base".into(),
        };
        s.overlays = vec!["/w/install/setup.bash".into()];
        s.validate().unwrap();
        let c = s.command(
            Path::new("/st"),
            &["ros2".into(), "topic list".into()],
            false,
            "n",
        );
        let j = c.join(" ");
        assert!(j.contains("--pull never") && j.contains("--cap-drop ALL"));
        assert!(
            j.contains("--mount type=bind,source=/st,target=/st,readonly")
                && j.contains("--mount type=bind,source=/w/install,target=/w/install,readonly"),
            "{j}"
        );
        // What `--mount` cannot name goes the old way.
        assert_eq!(read_only("/a,b", "/a,b"), ["-v", "/a,b:/a,b:ro"]);
        assert!(!j.contains("--privileged"));
        assert_eq!(c.last().unwrap(), "topic list", "arguments stay whole");
        s.runtime = Runtime::Container {
            engine: "docker".into(),
            image: "--privileged".into(),
        };
        assert!(s.validate().is_err());
        s.runtime = Runtime::Native;
        s.interface = "eth0\"/><x".into();
        assert!(s.validate().is_err());
    }

    #[test]
    fn discovery_servers_keep_their_ids() {
        let v = servers(";10.0.0.1:11888; 10.0.0.2").unwrap();
        assert_eq!(v[0], (1, "10.0.0.1".parse().unwrap(), 11888));
        assert_eq!(v[1], (2, "10.0.0.2".parse().unwrap(), 11811));
        assert!(servers("robot.local:11811").is_none() && servers("").is_none());
        let mut s = spec();
        s.rmw = "rmw_fastrtps_cpp".into();
        s.discovery_server = Some(";10.0.0.1:11888".into());
        let x = s.fastdds_xml().unwrap();
        assert!(
            x.contains("44.53.01.5f") && x.contains("<port>11888<") && x.contains("SUPER_CLIENT")
        );
        assert!(s.query_env(Path::new("/d")).fastdds_profile.is_some());
    }

    #[test]
    fn env_file_is_explicit() {
        let f = spec().files(Path::new("/st"));
        assert_eq!(f.len(), 1);
        assert!(f[0].1.contains("\nunset ROS_DISTRO"));
        assert!(f[0].1.contains("export ROS_DOMAIN_ID=7\n"));
    }

    #[test]
    fn a_relays_domain_is_for_this_user_on_this_computer() {
        for distro in ["humble", "jazzy", "lyrical"] {
            let mut s = spec();
            (s.relay, s.distro) = (true, distro.into());
            assert!(s.validate().is_err(), "Cyclone DDS listens everywhere");
            s.rmw = RELAY_RMW.into();
            s.validate().unwrap();
            let files = s.files(Path::new("/st"));
            for want in [
                "export RMW_IMPLEMENTATION=rmw_fastrtps_cpp\n",
                "export FASTRTPS_DEFAULT_PROFILES_FILE=/st/fastdds.xml\n",
                "export ROS_SECURITY_KEYSTORE=/st/keys\n",
                "export ROS_SECURITY_ENABLE=true\n",
                "export ROS_SECURITY_STRATEGY=Enforce\n",
                "export ROS_SECURITY_ENCLAVE_OVERRIDE=/lablink\n",
            ] {
                assert!(files[0].1.contains(want), "{distro}: {want}");
            }
            let (name, xml) = &files[1];
            assert_eq!(*name, "fastdds.xml");
            assert!(xml.contains("<segment_size>4194304<"), "for every tool");
            assert_eq!(files[2].0, "relay.xml");
            assert!(files[2].1.contains("<segment_size>67108864<"));
            assert!(xml.contains("<interfaceWhiteList><address>127.0.0.1<"));
            assert!(xml.contains("<useBuiltinTransports>false<"));
            // Never an address of the path to a robot, nor multicast.
            assert!(!xml.contains("10.9.0") && !xml.contains("239."));
        }
        assert!(UNSET.contains("ROS_SECURITY_KEYSTORE") && UNSET.contains("ROS_SECURITY_STRATEGY"));
        // DDS that LabLink only configures stays as open as DDS is.
        assert!(spec().query_env(Path::new("/st")).security.is_none());
    }
}
