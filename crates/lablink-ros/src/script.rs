//! The inspection script and the ROS environments LabLink runs commands in.
//! [`INSPECT`] reads files and `/proc` only: it starts no ROS process and
//! joins no DDS domain. Every parameter of every script is validated, then
//! shell-quoted.

use crate::env::{valid_distro, valid_path, valid_range, valid_rmw, RosEnv};
use lablink_core::ssh::shell_quote;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::Ipv4Addr;

pub const END: &str = "@@ll:end@@";

/// Skips this script's own process group (its shell and pipelines), and
/// LabLink's own ROS nodes: a relay or a probe says nothing about how the
/// machine is set up.
const OWN_SESSION: &str = r#"own_pg=$(sed 's/.*) //' /proc/$$/stat 2>/dev/null | cut -d' ' -f3)
not_ours() { [ "$(sed 's/.*) //' "$1/stat" 2>/dev/null | cut -d' ' -f3)" != "$own_pg" ]; }
lablinks() { tr '\0' ' ' < "$1/cmdline" 2>/dev/null | grep -qF _lablink_; }
"#;

/// ROS outside `/opt/ros`: built from source, or a conda, pixi or RoboStack
/// environment. Found by what running programs use, what the shell files
/// source, and the places the installation guides name. Only a directory with
/// `ros_environment` is ROS itself; a workspace on top of one has none.
const ELSEWHERE: &str = r#"known=" "
elsewhere() {
  d=${1%/setup.bash}
  case "$d/" in /opt/ros/*|//*) return;; esac
  case "$known" in *" $d "*) return;; esac
  [ -f "$d/setup.bash" ] || return
  h=; for c in "$d" "$d/ros_environment"; do [ -d "$c/share/ros_environment" ] && h=$c; done
  [ -n "$h" ] || return
  known="$known$d "
  n=$(cat "$h"/share/ros_environment/environment/*ros_distro.sh 2>/dev/null | sed -n 's/.*ROS_DISTRO=["'\'']\{0,1\}\([a-z][a-z]*\).*/\1/p' | head -n 1)
  [ -n "$n" ] || return
  r=no; for x in "$d/bin/ros2" "$d/ros2cli/bin/ros2"; do [ -x "$x" ] && r=yes; done
  echo "distro=$n ros2=$r"
  if [ -d "$d/conda-meta" ]; then echo "  prefix=$d"; else echo "  setup=$d/setup.bash"; fi
  for l in "$d"/lib/librmw_*_cpp.so "$d"/rmw_*/lib/librmw_*_cpp.so; do [ -e "$l" ] && echo "  rmw=$(basename "$l" .so | sed 's/^lib//')"; done
}
for p in /proc/[0-9]*; do
  [ -O "$p/environ" ] && tr '\0' '\n' < "$p/environ" 2>/dev/null | sed -n 's/^AMENT_PREFIX_PATH=//p'
done | sort -u | tr ':' '\n' | grep -v '^/opt/ros/' | sort -u | head -n 400 | {
  while IFS= read -r a; do [ -n "$a" ] || continue; elsewhere "$a"; elsewhere "${a%/*}"; done
  for f in "$HOME/.profile" "$HOME/.bash_profile" "$HOME/.bashrc" "$HOME/.zshrc"; do
    [ -r "$f" ] && sed -n 's/^[[:space:]]*\(source\|\.\)[[:space:]]\{1,\}["'\'']\{0,1\}\([^"'\'' ]*setup\.\)\(ba\|z\)\{0,1\}sh.*/\2bash/p' "$f"
  done | head -n 20 | {
    while IFS= read -r a; do case "$a" in "~/"*) a=$HOME/${a#"~/"};; '$HOME/'*) a=$HOME/${a#'$HOME/'};; '${HOME}/'*) a=$HOME/${a#'${HOME}/'};; esac; elsewhere "$a"; done
    for a in "$HOME"/ros2_*/install "$HOME"/miniforge3/envs/* "$HOME"/mambaforge/envs/* "$HOME"/miniconda3/envs/* "$HOME"/micromamba/envs/*; do elsewhere "$a"; done
  }
}
"#;

pub const INSPECT: &str = r#"LC_ALL=C; export LC_ALL
echo @@ll:host@@
echo "home=$HOME"
echo "user=$(id -un 2>/dev/null)"
echo "hostname=$(hostname 2>/dev/null)"
echo "arch=$(uname -m 2>/dev/null)"
[ -r /etc/os-release ] && grep -E '^(ID|VERSION_ID)=' /etc/os-release
if command -v bash >/dev/null 2>&1; then echo bash=yes; else echo bash=no; fi
if command -v python3 >/dev/null 2>&1; then echo python3=yes; else echo python3=no; fi
echo @@ll:distros@@
for d in /opt/ros/*/; do
  [ -f "${d}setup.bash" ] || continue
  r=no; [ -x "${d}bin/ros2" ] && r=yes
  echo "distro=$(basename "$d") ros2=$r"
  for l in "${d}"lib/librmw_*_cpp.so; do [ -e "$l" ] && echo "  rmw=$(basename "$l" .so | sed 's/^lib//')"; done
  for k in rclpy std_msgs sensor_msgs geometry_msgs rosidl_runtime_py rmw_fastrtps_cpp rmw_cyclonedds_cpp rmw_dds_common fastrtps cyclonedds; do
    [ -r "${d}share/$k/package.xml" ] && echo "  pkg=$k $(sed -n 's:.*<version[^>]*>\([0-9.]*\)</version>.*:\1:p' "${d}share/$k/package.xml" | head -n 1)"
  done
done
@ELSEWHERE@echo @@ll:session_env@@
env | grep -E '^(ROS_DISTRO|ROS_DOMAIN_ID|ROS_LOCALHOST_ONLY|ROS_AUTOMATIC_DISCOVERY_RANGE|ROS_STATIC_PEERS|RMW_IMPLEMENTATION|CYCLONEDDS_URI|FASTRTPS_DEFAULT_PROFILES_FILE|FASTDDS_DEFAULT_PROFILES_FILE|ROS_DISCOVERY_SERVER|FASTDDS_BUILTIN_TRANSPORTS|ROS_SECURITY_ENABLE|AMENT_PREFIX_PATH|COLCON_PREFIX_PATH|LABLINK_ROS_ENV|ROS_SUPER_CLIENT)=' | cut -c1-4000 | head -n 20
echo @@ll:shell_files@@
for f in /etc/environment /etc/profile.d/*.sh "$HOME/.profile" "$HOME/.bash_profile" "$HOME/.bash_login" "$HOME/.bashrc"; do
  [ -r "$f" ] || continue
  echo "file=$f"
  grep -nE '^[[:space:]]*(export[[:space:]]+)?(ROS_DISTRO|ROS_DOMAIN_ID|ROS_LOCALHOST_ONLY|ROS_AUTOMATIC_DISCOVERY_RANGE|ROS_STATIC_PEERS|RMW_IMPLEMENTATION|CYCLONEDDS_URI|FASTRTPS_DEFAULT_PROFILES_FILE|FASTDDS_DEFAULT_PROFILES_FILE|ROS_DISCOVERY_SERVER|FASTDDS_BUILTIN_TRANSPORTS|ROS_SECURITY_ENABLE|AMENT_PREFIX_PATH|COLCON_PREFIX_PATH|LABLINK_ROS_ENV|ROS_SUPER_CLIENT)=|^[[:space:]]*(source|\.)[[:space:]]+[^#]*setup\.(bash|sh)' "$f" 2>/dev/null | cut -c1-4000 | head -n 40
done
echo @@ll:processes@@
@OWN_SESSION@n=0
for p in /proc/[0-9]*; do
  [ -r "$p/environ" ] || continue
  not_ours "$p" || continue
  lablinks "$p" && continue
  tr '\0' '\n' < "$p/environ" 2>/dev/null | grep -qE '^(ROS_DISTRO|AMENT_PREFIX_PATH)=' || continue
  n=$((n+1))
  if [ $n -gt 40 ]; then echo truncated; break; fi
  echo "pid=${p#/proc/} comm=$(cat "$p/comm" 2>/dev/null)"
  echo "  node=$(tr '\0' '\n' < "$p/cmdline" 2>/dev/null | sed -n 's/^__node:=//p' | head -n 1 | cut -c1-120)"
  if tr '\0' '\n' < "$p/cmdline" 2>/dev/null | grep -qxF -e --ros-args; then echo "  rosargs=yes"
  else case "$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null)" in *ros2-daemon*) echo "  helper=yes";; esac; fi
  ino=$(ls -l "$p/fd" 2>/dev/null | sed -n 's/.*socket:\[\([0-9]*\)\]$/\1/p' | tr '\n' ' ')
  [ -n "$ino" ] && echo "  udp=$(awk -v l="$ino" 'BEGIN{n=split(l,a," ");for(i=1;i<=n;i++)w[a[i]]=1} ($10 in w){print $2}' "$p/net/udp" 2>/dev/null | head -n 40 | tr '\n' ' ')"
  tr '\0' '\n' < "$p/environ" 2>/dev/null | grep -E '^(ROS_DISTRO|ROS_DOMAIN_ID|ROS_LOCALHOST_ONLY|ROS_AUTOMATIC_DISCOVERY_RANGE|ROS_STATIC_PEERS|RMW_IMPLEMENTATION|CYCLONEDDS_URI|FASTRTPS_DEFAULT_PROFILES_FILE|FASTDDS_DEFAULT_PROFILES_FILE|ROS_DISCOVERY_SERVER|FASTDDS_BUILTIN_TRANSPORTS|ROS_SECURITY_ENABLE|AMENT_PREFIX_PATH|COLCON_PREFIX_PATH|LABLINK_ROS_ENV|ROS_SUPER_CLIENT)=' | cut -c1-4000 | sed 's/^/  env /'
done
echo @@ll:unreadable@@
u=0
for p in /proc/[0-9]*; do
  [ -r "$p/environ" ] && continue
  case "$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null)" in *--ros-args*|*/opt/ros/*) u=$((u+1));; esac
done
echo "count=$u"
echo @@ll:ports@@
# UDP ports in the range of DDS, whoever holds them: they name the domains in
# use here, also those of programs that this account cannot read.
awk 'NR>1{split($2,a,":");h=toupper(a[2]);v=0;for(i=1;i<=length(h);i++)v=v*16+index("0123456789ABCDEF",substr(h,i,1))-1;if(v>=7400)print v}' /proc/net/udp 2>/dev/null | sort -n | uniq -c | head -n 1500 | awk '{print $2" "$1}'
echo @@ll:interfaces@@
if command -v ip >/dev/null 2>&1; then
  ip -o link show 2>&1 | head -n 40
else
  echo "ip=missing"
  n=0
  for i in /sys/class/net/*; do
    [ -r "$i/flags" ] || continue
    n=$((n+1)); f=$(($(cat "$i/flags"))); fl=""
    [ $((f & 8)) -ne 0 ] && fl="${fl}LOOPBACK,"
    [ $((f & 4096)) -ne 0 ] && fl="${fl}MULTICAST,"
    [ $((f & 1)) -ne 0 ] && fl="${fl}UP,"
    [ "$(cat "$i/operstate" 2>/dev/null)" = up ] && fl="${fl}LOWER_UP,"
    echo "$n: ${i##*/}: <${fl%,}> sysfs"
  done
fi
echo @@ll:wireless@@
for i in /sys/class/net/*/wireless; do [ -e "$i" ] && basename "$(dirname "$i")"; done
echo @@ll:addresses@@
command -v ip >/dev/null 2>&1 && ip -o -4 addr show 2>&1 | head -n 60
echo @@ll:routes@@
command -v ip >/dev/null 2>&1 && ip -4 route show 2>&1 | head -n 60
echo @@ll:mcast_route@@
command -v ip >/dev/null 2>&1 && ip -4 route get 239.255.0.1 2>&1 | head -n 2
echo @@ll:peer_route@@
@PEER_ROUTE@
echo @@ll:udp_buffer@@
# What a program may ask for. Not every container shows the setting; there a
# socket is asked, which answers with twice as much.
m=$(cat /proc/sys/net/core/rmem_max 2>/dev/null)
if [ -n "$m" ]; then echo "max=$m"; else
  echo "max=$(cd / && timeout -k 2 5 python3 -I -c 'import socket as s; k = s.socket(2, 2); k.setsockopt(1, 8, 1 << 26); print(k.getsockopt(1, 8) // 2)' 2>/dev/null)"
fi
echo "overflows=$(awk '/^Udp:/{if(!h){for(i=2;i<=NF;i++)if($i=="RcvbufErrors")h=i}else{print $h;exit}}' /proc/net/snmp 2>/dev/null)"
echo @@ll:firewall@@
for s in ufw firewalld nftables; do echo "$s=$(systemctl is-active "$s" 2>/dev/null)"; done
[ -r /etc/ufw/ufw.conf ] && grep -E '^ENABLED=' /etc/ufw/ufw.conf
echo @@ll:daemon@@
for p in /proc/[0-9]*; do
  not_ours "$p" || continue
  c=$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null)
  case "$c" in *_ros2_daemon*|*"--name ros2-daemon"*) [ "$(readlink "$p/ns/net" 2>/dev/null)" = "$(readlink /proc/$$/ns/net 2>/dev/null)" ] || continue; echo "pid=${p#/proc/} $(echo "$c" | grep -oE -- '--(rmw-implementation|ros-domain-id) [^ ]+' | tr '\n' ' ')";; esac
done
echo @@ll:end@@
"#;

/// The inspection script, ready to run. `peer`: also ask the kernel how it
/// would reach that address.
pub fn inspect_script(peer: Option<Ipv4Addr>) -> String {
    let route = match peer {
        Some(ip) => {
            format!("command -v ip >/dev/null 2>&1 && ip -4 route get {ip} 2>&1 | head -n 2")
        }
        None => ":".into(),
    };
    INSPECT
        .replace("@OWN_SESSION@", OWN_SESSION)
        .replace("@ELSEWHERE@", ELSEWHERE)
        .replace("@PEER_ROUTE@", &route)
}

/// Split output into named sections. `None` without the end marker (the
/// session did not complete).
pub fn sections(stdout: &str) -> Option<BTreeMap<String, Vec<String>>> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut cur: Option<String> = None;
    for line in stdout.lines() {
        let line = line.trim_end_matches('\r');
        if line == END {
            return Some(map);
        }
        if let Some(name) = line
            .strip_prefix("@@ll:")
            .and_then(|r| r.strip_suffix("@@"))
        {
            map.entry(name.to_string()).or_default();
            cur = Some(name.to_string());
            continue;
        }
        // Remote output: bounded here too, whatever the script promised.
        if let Some(v) = cur.as_ref().and_then(|c| map.get_mut(c)) {
            if v.len() < 4000 {
                v.push(line.chars().take(65_536).collect());
            }
        }
    }
    None
}

/// A complete, explicit ROS environment for one command: what a robot's
/// nodes use, or what LabLink manages on this computer. Nothing is
/// inherited: every discovery variable is unset first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryEnv {
    pub distro: String,
    /// The prefix it is installed in, when not `/opt/ros/<distro>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<String>,
    /// The `setup.bash` of a ROS that was built from source, when it is not
    /// in `/opt/ros/<distro>` either.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup: Option<String>,
    /// The container on that machine these programs run in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<Container>,
    pub domain: Option<u32>,
    pub rmw: Option<String>,
    pub localhost_only: bool,
    pub range: Option<String>,
    pub static_peers: Option<String>,
    pub discovery_server: Option<String>,
    pub transports: Option<String>,
    pub cyclone_uri: Option<String>,
    pub fastdds_profile: Option<String>,
    /// Extra `setup.bash` files, sourced after the distribution's.
    pub overlays: Vec<String>,
    /// Install prefixes in front of all that, as found in the environment
    /// of running nodes: a prefix need not have a file to source.
    #[serde(default)]
    pub prefixes: Vec<String>,
    /// `ROS_SUPER_CLIENT`: see what is not subscribed to, through a
    /// discovery server.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub super_client: bool,
    /// Keystore of ROS security (SROS 2): only programs that can read it
    /// take part. Only LabLink's own local domain has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<String>,
}

/// A running container on the machine whose ROS is wanted. What LabLink runs
/// there runs in it, through the account's own access to the engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Container {
    pub engine: String,
    pub name: String,
    /// It shares the machine's network, so DDS can reach it from outside.
    pub host_network: bool,
}

impl Container {
    pub fn valid_name(n: &str) -> bool {
        n.len() <= 128
            && n.starts_with(|c: char| c.is_ascii_alphanumeric())
            && n.chars()
                .all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
    }

    pub fn valid(&self) -> bool {
        ["docker", "podman"].contains(&self.engine.as_str()) && Self::valid_name(&self.name)
    }

    /// `script` (sh), run inside. Its input and output are the session's: a
    /// program that reads its input ends with the session, although the engine
    /// does not end it.
    pub fn wrap(&self, script: &str) -> String {
        format!(
            "exec {} exec -i {} sh -c {}",
            self.engine,
            self.name,
            shell_quote(script)
        )
    }
}

/// The containers of a machine that have ROS:
/// `c=<name>|<network>|<distros>|<nodes>|<programs in a ROS environment>`.
/// `unseen=`: a container that runs there and could not be looked into. Looks,
/// and starts nothing that stays.
pub const CONTAINERS: &str = r#"LC_ALL=C; export LC_ALL
look='d=; for x in /opt/ros/*/setup.bash; do [ -f "$x" ] || continue; x=${x%/setup.bash}; d="$d${x##*/},"; done; n=0; m=0; for p in /proc/[0-9]*; do [ "$p" = "/proc/$$" ] && continue; tr "\0" "\n" < "$p/cmdline" 2>/dev/null | grep -qxF -e --ros-args && n=$((n+1)); tr "\0" "\n" < "$p/environ" 2>/dev/null | grep -q "^AMENT_PREFIX_PATH=." && m=$((m+1)); done; echo "look|$d|$n|$m"'
seen=" "
for e in docker podman; do
  command -v $e >/dev/null 2>&1 || continue
  l=$(timeout 10 $e ps --no-trunc --format '{{.ID}} {{.Names}}' 2>&1) || continue
  echo "engine=$e"
  i=0
  while read -r id n; do
    n=${n%%,*}; [ -n "$n" ] || continue
    i=$((i+1)); if [ $i -gt 30 ]; then echo "unseen=more"; break; fi
    r=$(timeout 10 $e exec "$n" sh -c "$look" </dev/null 2>/dev/null | grep '^look|' | head -n 1)
    seen="$seen$(echo "$id" | cut -c1-12) "
    case "$r" in
      "look||0|0") ;;
      look*) echo "c=$n|$($e inspect -f '{{.HostConfig.NetworkMode}}' "$n" 2>/dev/null)${r#look}";;
      *) echo "unseen=$n";;
    esac
  done <<EOF
$l
EOF
done
# Seen from outside, also without access to the engine.
for p in /proc/[0-9]*; do
  tr '\0' '\n' < "$p/cmdline" 2>/dev/null | grep -qxF -e --ros-args && grep -qE '(docker|libpod|containerd)' "$p/cgroup" 2>/dev/null && { echo contained=yes; break; }
done
for i in $(cat /proc/[0-9]*/cgroup 2>/dev/null | grep -oE '(docker|libpod|containerd|crio)[-/:][0-9a-f]{12}' | sed 's/.*[-/:]//' | sort -u | head -n 60); do
  case "$seen" in *" $i "*) ;; *) echo "unseen=$i";; esac
done
echo @@ll:end@@
"#;

/// The one enclave of a connection's keystore ([`QueryEnv::security`]).
pub const ENCLAVE: &str = "lablink";

/// Values that are lists of addresses, names or plain options.
fn valid_list(v: &str) -> bool {
    v.len() <= 1000
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || ".:;,[]_-?=&".contains(c))
}

impl QueryEnv {
    pub fn new(distro: &str) -> QueryEnv {
        QueryEnv {
            distro: distro.to_string(),
            root: None,
            setup: None,
            container: None,
            domain: None,
            rmw: None,
            localhost_only: false,
            range: None,
            static_peers: None,
            discovery_server: None,
            transports: None,
            cyclone_uri: None,
            fastdds_profile: None,
            overlays: vec![],
            prefixes: vec![],
            super_client: false,
            security: None,
        }
    }

    /// Settings of `e` that [`QueryEnv::from_env`] leaves out: a test without
    /// them would not be one of this environment.
    pub fn left_out(&self, e: &RosEnv) -> Vec<&'static str> {
        let mut v = vec![];
        for (k, kept) in [
            ("RMW_IMPLEMENTATION", self.rmw.is_some()),
            ("ROS_AUTOMATIC_DISCOVERY_RANGE", self.range.is_some()),
            ("ROS_STATIC_PEERS", self.static_peers.is_some()),
            ("ROS_DISCOVERY_SERVER", self.discovery_server.is_some()),
            ("FASTDDS_BUILTIN_TRANSPORTS", self.transports.is_some()),
            ("CYCLONEDDS_URI", self.cyclone_uri.is_some()),
            ("ROS_SECURITY_ENABLE", !e.security()),
        ] {
            if e.get(k).is_some() && !kept {
                v.push(k);
            }
        }
        // Two names for one file: the one that is read must be the one kept.
        for k in [
            "FASTDDS_DEFAULT_PROFILES_FILE",
            "FASTRTPS_DEFAULT_PROFILES_FILE",
        ] {
            if e.get(k)
                .is_some_and(|f| self.fastdds_profile.as_deref() != Some(f))
            {
                v.push(k);
            }
        }
        v
    }

    /// From an environment, keeping only values that pass validation.
    pub fn from_env(distro: &str, e: &RosEnv) -> QueryEnv {
        let keep = |k: &str, ok: fn(&str) -> bool| e.get(k).filter(|v| ok(v)).map(str::to_string);
        QueryEnv {
            domain: e.domain().ok().flatten(),
            rmw: keep("RMW_IMPLEMENTATION", valid_rmw),
            localhost_only: e.localhost_only(),
            range: keep("ROS_AUTOMATIC_DISCOVERY_RANGE", valid_range),
            static_peers: keep("ROS_STATIC_PEERS", valid_list),
            discovery_server: keep("ROS_DISCOVERY_SERVER", valid_list),
            transports: keep("FASTDDS_BUILTIN_TRANSPORTS", valid_list),
            cyclone_uri: keep("CYCLONEDDS_URI", valid_cyclone_uri),
            fastdds_profile: keep("FASTDDS_DEFAULT_PROFILES_FILE", valid_path)
                .or_else(|| keep("FASTRTPS_DEFAULT_PROFILES_FILE", valid_path)),
            ..QueryEnv::new(distro)
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        let bad = |ok: bool, what: &str| {
            if ok {
                Ok(())
            } else {
                Err(format!("invalid {what}"))
            }
        };
        let all = |v: &Option<String>, f: fn(&str) -> bool| v.as_deref().is_none_or(f);
        bad(valid_distro(&self.distro), "distribution")?;
        bad(
            all(&self.root, crate::managed::valid_prefix),
            "ROS installation",
        )?;
        bad(all(&self.setup, valid_path), "ROS setup file")?;
        bad(
            self.container.as_ref().is_none_or(Container::valid),
            "container",
        )?;
        bad(self.domain.is_none_or(|d| d <= 232), "domain")?;
        bad(all(&self.rmw, valid_rmw), "RMW")?;
        bad(all(&self.range, valid_range), "discovery range")?;
        bad(all(&self.static_peers, valid_list), "static peers")?;
        bad(all(&self.discovery_server, valid_list), "discovery server")?;
        bad(all(&self.transports, valid_list), "transports")?;
        bad(all(&self.cyclone_uri, valid_cyclone_uri), "CYCLONEDDS_URI")?;
        bad(all(&self.fastdds_profile, valid_path), "config path")?;
        bad(all(&self.security, valid_path), "keystore path")?;
        bad(self.overlays.iter().all(|o| valid_path(o)), "overlay path")?;
        bad(
            self.prefixes.iter().all(|o| valid_path(o)),
            "install prefix",
        )
    }

    /// The `export` lines (one per variable, values shell-quoted).
    pub fn exports(&self) -> Vec<String> {
        self.vars()
            .iter()
            .map(|(k, x)| format!("export {k}={}", shell_quote(x)))
            .collect()
    }

    /// The same environment as an inspection would find it.
    pub fn as_found(&self) -> RosEnv {
        let mut e = RosEnv::default();
        let vars = self.vars().into_iter();
        e.vars = vars.map(|(k, v)| (k.to_string(), v)).collect();
        e.vars.insert("ROS_DISTRO".into(), self.distro.clone());
        if !self.prefixes.is_empty() {
            let p = self.prefixes.join(":");
            e.vars.insert("AMENT_PREFIX_PATH".into(), p);
        }
        e
    }

    /// What it sets, beyond the distribution and its workspaces.
    pub fn vars(&self) -> Vec<(&'static str, String)> {
        let mut v = Vec::new();
        let mut put = |k: &'static str, x: Option<String>| v.extend(x.map(|x| (k, x)));
        put("ROS_DOMAIN_ID", self.domain.map(|d| d.to_string()));
        put("RMW_IMPLEMENTATION", self.rmw.clone());
        put(
            "ROS_LOCALHOST_ONLY",
            self.localhost_only.then(|| "1".into()),
        );
        put("ROS_AUTOMATIC_DISCOVERY_RANGE", self.range.clone());
        put("ROS_STATIC_PEERS", self.static_peers.clone());
        put("ROS_DISCOVERY_SERVER", self.discovery_server.clone());
        put("ROS_SUPER_CLIENT", self.super_client.then(|| "TRUE".into()));
        put("FASTDDS_BUILTIN_TRANSPORTS", self.transports.clone());
        put("CYCLONEDDS_URI", self.cyclone_uri.clone());
        // Humble reads the FASTRTPS name only; newer releases accept both.
        put(
            "FASTRTPS_DEFAULT_PROFILES_FILE",
            self.fastdds_profile.clone(),
        );
        if self.security.is_some() {
            put("ROS_SECURITY_KEYSTORE", self.security.clone());
            put("ROS_SECURITY_ENABLE", Some("true".into()));
            // Without its keys a program must not start, rather than start open.
            put("ROS_SECURITY_STRATEGY", Some("Enforce".into()));
            put("ROS_SECURITY_ENCLAVE_OVERRIDE", Some(format!("/{ENCLAVE}")));
        }
        v
    }

    /// The same for LabLink's own ROS tools, which run on the system's Python
    /// and its packages whatever the user has installed for themselves. Not
    /// for the user's programs: those may need exactly these packages.
    pub fn tool_prelude(&self) -> String {
        format!("{PYTHON_ISOLATE}; {}", self.prelude())
    }

    /// `bash` commands that set exactly this environment.
    pub fn prelude(&self) -> String {
        let mut s = format!(
            "{UNSET}; {} >/dev/null 2>&1; ",
            source_ros(&self.distro, self.root.as_deref(), self.setup.as_deref())
        );
        for o in &self.overlays {
            let _ = write!(
                s,
                "{} >/dev/null 2>&1; ",
                source_overlay(o, self.root.as_deref())
            );
        }
        if !self.prefixes.is_empty() {
            // The last one written ends up first.
            s.push_str("for p in");
            for p in self.prefixes.iter().rev() {
                let _ = write!(s, " {}", shell_quote(p));
            }
            s.push_str("; do AMENT_PREFIX_PATH=\"$p:$AMENT_PREFIX_PATH\"; for d in \"$p\"/lib/*-linux-gnu \"$p/lib\"; do [ -d \"$d\" ] && LD_LIBRARY_PATH=\"$d:$LD_LIBRARY_PATH\"; done; for d in \"$p\"/lib/python3*/site-packages \"$p\"/local/lib/python3*/dist-packages; do [ -d \"$d\" ] && PYTHONPATH=\"$d:$PYTHONPATH\"; done; done; export AMENT_PREFIX_PATH LD_LIBRARY_PATH PYTHONPATH; ");
        }
        for e in self.exports() {
            s.push_str(&e);
            s.push_str("; ");
        }
        s
    }
}

/// ROS from packages is made for the system's Python. A package in the user's
/// home hides the system's (a newer `cryptography` breaks Humble's
/// `ros2 security`), and an active virtual or conda environment puts another
/// Python first. Nothing of the user's is changed, only what LabLink starts.
pub const PYTHON_ISOLATE: &str = "unset PYTHONHOME PYTHONSTARTUP PYTHONUSERBASE VIRTUAL_ENV CONDA_PREFIX; export PYTHONNOUSERSITE=1 PATH=/usr/bin:/bin:$PATH";

/// `sh` that sets ROS up, from where it is installed. A prefix is one
/// directory with its own Python and tools, all of which find each other, so
/// these variables are all there is to set. ROS's setup files are not used:
/// they break where the path has a space ("Application Support").
/// `setup`: of a ROS built from source.
pub fn source_ros(distro: &str, root: Option<&str>, setup: Option<&str>) -> String {
    match root {
        None if setup.is_some() => format!(". {}", shell_quote(setup.unwrap_or_default())),
        None => format!(". /opt/ros/{distro}/setup.bash"),
        Some(r) => format!(
            "export CONDA_PREFIX={0} AMENT_PREFIX_PATH={0} CMAKE_PREFIX_PATH={0} ROS_DISTRO={distro} ROS_VERSION=2 ROS_PYTHON_VERSION=3 PATH={0}/bin:\"$PATH\"",
            shell_quote(r)
        ),
    }
}

/// `sh` that adds the workspace whose `setup.bash` is `setup`. On top of a
/// prefix its packages are added by LabLink: Colcon's setup files start a
/// Python by a path they do not quote, and that path may have a space.
pub fn source_overlay(setup: &str, root: Option<&str>) -> String {
    let ws = match (root, setup.rsplit_once('/')) {
        (Some(_), Some((ws, _))) => shell_quote(ws),
        _ => return format!(". {}", shell_quote(setup)),
    };
    // All packages in one directory, or one directory for each.
    format!(
        "_ll_overlay() {{ [ -z \"${{ZSH_VERSION:-}}\" ] || setopt localoptions nullglob; \
         for p in {ws} {ws}/*; do [ -d \"$p/share/ament_index\" ] || continue; \
         AMENT_PREFIX_PATH=\"$p:$AMENT_PREFIX_PATH\"; DYLD_LIBRARY_PATH=\"$p/lib${{DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}}\"; \
         for d in \"$p\"/lib/python3*/site-packages; do [ ! -d \"$d\" ] || PYTHONPATH=\"$d${{PYTHONPATH:+:$PYTHONPATH}}\"; done; done; \
         export AMENT_PREFIX_PATH DYLD_LIBRARY_PATH PYTHONPATH; }}; _ll_overlay; unset -f _ll_overlay"
    )
}

/// Clears everything that decides ROS discovery, so a managed environment
/// is never mixed with a stale one.
pub const UNSET: &str = "unset ROS_DISTRO ROS_VERSION ROS_PYTHON_VERSION AMENT_PREFIX_PATH COLCON_PREFIX_PATH CMAKE_PREFIX_PATH PYTHONPATH LD_LIBRARY_PATH ROS_DOMAIN_ID RMW_IMPLEMENTATION ROS_LOCALHOST_ONLY ROS_AUTOMATIC_DISCOVERY_RANGE ROS_STATIC_PEERS ROS_DISCOVERY_SERVER ROS_SUPER_CLIENT FASTDDS_BUILTIN_TRANSPORTS CYCLONEDDS_URI FASTRTPS_DEFAULT_PROFILES_FILE FASTDDS_DEFAULT_PROFILES_FILE ROS_SECURITY_KEYSTORE ROS_SECURITY_ENABLE ROS_SECURITY_STRATEGY ROS_SECURITY_ENCLAVE_OVERRIDE LABLINK_ROS_ENV";

/// `CYCLONEDDS_URI` values passed back to the machine they came from: file
/// paths (`file://` or plain) that pass [`valid_path`], and inline XML
/// without control characters. Always shell-quoted.
pub fn valid_cyclone_uri(u: &str) -> bool {
    use crate::dds::UriPart;
    let parts = crate::dds::cyclone_uri_parts(u);
    u.len() <= 8000
        && !parts.is_empty()
        && parts.iter().all(|p| match p {
            UriPart::Inline(x) => !x.chars().any(|c| c.is_control() && !c.is_whitespace()),
            UriPart::File(f) => valid_path(f),
        })
}

/// A ROS topic name LabLink may pass to `ros2 topic info`.
pub fn valid_topic(t: &str) -> bool {
    t.starts_with('/')
        && t.len() <= 256
        && !t.contains("//")
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '/')
}

/// Reads the DDS config files the inspection found (validated absolute
/// paths, at most six, 64 KiB each).
pub fn read_files_script(files: &[String]) -> Result<String, String> {
    let mut s = String::from("LC_ALL=C; export LC_ALL\n");
    for (i, f) in files.iter().enumerate().take(6) {
        if !valid_path(f) {
            return Err(format!("refusing to read '{f}'"));
        }
        let q = shell_quote(f);
        let _ = writeln!(
            s,
            "echo @@ll:file{i}@@\nif [ -f {q} ] && [ -r {q} ]; then echo present; head -c 65536 {q}; echo; else echo missing; fi"
        );
    }
    s.push_str("echo ");
    s.push_str(END);
    s.push('\n');
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspect_is_read_only() {
        let s = inspect_script(Some(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(!s.contains("@OWN_SESSION@") && !s.contains("@PEER_ROUTE@"));
        assert!(s.contains("route get 10.0.0.1"));
        assert!(s.contains("lablinks \"$p\" && continue"));
        for bad in [
            "ros2 ",
            "rm ",
            "kill",
            "sudo",
            "systemctl restart",
            "systemctl stop",
            " > /",
            ">>",
            "tee ",
            "ros2 daemon",
            "ros2 topic pub",
            "ros2 service call",
            "ros2 param set",
            "iptables",
            "ufw allow",
            "ufw enable",
            "ufw disable",
            "nft ",
        ] {
            assert!(!s.contains(bad), "phase 1 contains '{bad}'");
        }
        assert!(s.ends_with("echo @@ll:end@@\n"));
    }

    #[test]
    fn sections_need_the_end_marker() {
        assert!(sections("@@ll:host@@\nhome=/h\n").is_none());
        let m =
            sections("junk\n@@ll:host@@\nhome=/h\n@@ll:distros@@\n@@ll:end@@\nafter\n").unwrap();
        assert_eq!(m["host"], ["home=/h"]);
        assert!(m["distros"].is_empty());
    }

    fn env() -> QueryEnv {
        QueryEnv {
            domain: Some(42),
            rmw: Some("rmw_cyclonedds_cpp".into()),
            cyclone_uri: Some("file:///home/u/cyclone.xml".into()),
            ..QueryEnv::new("humble")
        }
    }

    #[test]
    fn prelude_is_exact_and_starts_clean() {
        let p = env().prelude();
        assert!(p.starts_with("unset ROS_DISTRO"));
        assert!(p.contains(". /opt/ros/humble/setup.bash"));
        assert!(p.contains("export ROS_DOMAIN_ID=42; "));
        assert!(p.contains("export CYCLONEDDS_URI=file:///home/u/cyclone.xml; "));
        assert!(!p.contains("export ROS_LOCALHOST_ONLY"));
    }

    /// F8: what the user has installed for themselves reaches their programs
    /// (`prelude`) and not LabLink's tools (`tool_prelude`).
    #[test]
    fn tools_run_on_the_systems_python_and_programs_on_the_users() {
        let d = tempfile::tempdir().unwrap();
        let venv = d.path().join("venv/bin");
        std::fs::create_dir_all(&venv).unwrap();
        let py = venv.join("python3");

        lablink_core::program::write_executable(&py, "#!/bin/sh\necho users\n", 0o755).unwrap();
        let ask = |prelude: String| {
            let o = std::process::Command::new("bash")
                .args(["--norc", "--noprofile", "-c"])
                .arg(format!("{prelude}command -v python3; echo \"$PYTHONNOUSERSITE|$PYTHONUSERBASE|$VIRTUAL_ENV\""))
                .env("PATH", format!("{}:/usr/bin:/bin", venv.display()))
                .env("VIRTUAL_ENV", d.path().join("venv"))
                .env("PYTHONUSERBASE", "/u")
                .env_remove("PYTHONNOUSERSITE")
                .output()
                .unwrap();
            String::from_utf8_lossy(&o.stdout).into_owned()
        };
        assert_eq!(ask(env().tool_prelude()), "/usr/bin/python3\n1||\n");
        let v = d.path().join("venv").display().to_string();
        assert_eq!(ask(env().prelude()), format!("{v}/bin/python3\n|/u|{v}\n"));
    }

    #[test]
    fn prefixes_go_in_front_in_their_order() {
        let d = tempfile::tempdir().unwrap();
        let p = |n: &str| d.path().join(n).display().to_string();
        for n in ["a", "b"] {
            std::fs::create_dir_all(d.path().join(n).join("lib/python3.10/site-packages")).unwrap();
        }
        let mut e = env();
        e.prefixes = vec![p("a"), p("b"), p("none")];
        e.validate().unwrap();
        let s = format!(
            "{}echo \"$AMENT_PREFIX_PATH|$LD_LIBRARY_PATH|$PYTHONPATH\"",
            e.prelude()
        );
        let o = std::process::Command::new("bash")
            .args(["--norc", "--noprofile", "-c", &s])
            .output()
            .unwrap();
        let o = String::from_utf8_lossy(&o.stdout);
        let v: Vec<&str> = o.trim().split('|').collect();
        assert!(
            v[0].starts_with(&format!("{}:{}:{}:", p("a"), p("b"), p("none"))),
            "{o}"
        );
        assert!(
            v[1].starts_with(&format!("{0}/lib:{1}/lib:", p("a"), p("b"))),
            "{o}"
        );
        assert!(
            v[2].starts_with(&format!(
                "{0}/lib/python3.10/site-packages:{1}/lib/",
                p("a"),
                p("b")
            )),
            "{o}"
        );
        e.prefixes = vec!["/a$(id)".into()];
        assert!(e.validate().is_err());
    }

    #[test]
    fn invalid_parameters_are_refused() {
        let with = |f: fn(&mut QueryEnv)| {
            let mut e = env();
            f(&mut e);
            e.validate()
        };
        assert!(env().validate().is_ok());
        assert!(with(|e| e.distro = "humble; reboot".into()).is_err());
        assert!(with(|e| e.rmw = Some("rmw_x$(id)".into())).is_err());
        assert!(with(|e| e.static_peers = Some("10.0.0.1; reboot #".into())).is_err());
        assert!(with(|e| e.static_peers = Some("10.0.0.1 $(id)".into())).is_err());
        assert!(with(|e| e.overlays = vec!["/w/../x/setup.bash".into()]).is_err());
        assert!(with(|e| e.domain = Some(233)).is_err());
        assert!(read_files_script(&["/etc/../etc/shadow".into()]).is_err());
        assert!(read_files_script(&["/home/u/c.xml".into()])
            .unwrap()
            .contains("head -c 65536 /home/u/c.xml"));
    }

    #[test]
    fn query_env_drops_invalid_values() {
        let e = RosEnv::from_lines([
            "ROS_DOMAIN_ID=999",
            "RMW_IMPLEMENTATION=evil;cmd",
            "CYCLONEDDS_URI=<CycloneDDS/>",
            "ROS_AUTOMATIC_DISCOVERY_RANGE=SUBNET",
            "ROS_DISCOVERY_SERVER=$(id)",
        ]);
        let q = QueryEnv::from_env("jazzy", &e);
        assert_eq!((q.domain, q.rmw, q.discovery_server), (None, None, None));
        assert_eq!(q.cyclone_uri.as_deref(), Some("<CycloneDDS/>"));
        assert_eq!(q.range.as_deref(), Some("SUBNET"));
        assert!(!valid_cyclone_uri("file:///x/../y"));
        assert!(!valid_cyclone_uri("<a>\u{7}</a>"));
        assert!(valid_topic("/robot/cmd_vel") && !valid_topic("cmd_vel") && !valid_topic("/a b"));
    }
}

#[cfg(test)]
mod prefix_tests {
    use super::*;

    /// Both of Colcon's layouts, a space in the path, and the shells people
    /// source the file from.
    #[test]
    fn a_workspace_on_top_of_a_prefix() {
        let t = tempfile::tempdir().unwrap();
        let t = t.path().canonicalize().unwrap();
        let root = t.join("Application Support/env");
        for p in [
            "ws one/share/ament_index",
            "ws one/lib/python3.12/site-packages",
            "two/pkg_a/share/ament_index",
            "two/log",
        ] {
            std::fs::create_dir_all(t.join(p)).unwrap();
        }
        let at = |s: &str| t.join(s).display().to_string();
        let q = |ws: &str| {
            let root = root.display().to_string();
            format!(
                "{}; {}",
                source_ros("humble", Some(&root), None),
                source_overlay(&at(ws), Some(&root))
            )
        };
        for sh in ["/bin/bash", "/bin/zsh"] {
            if !std::path::Path::new(sh).exists() {
                continue;
            }
            let run = |s: String| {
                let o = std::process::Command::new(sh)
                    .args([
                        "-c",
                        &format!("{s}; echo \"$AMENT_PREFIX_PATH|$PYTHONPATH\""),
                    ])
                    .env_remove("PYTHONPATH")
                    .output()
                    .unwrap();
                assert!(
                    o.stderr.is_empty(),
                    "{sh}: {}",
                    String::from_utf8_lossy(&o.stderr)
                );
                String::from_utf8(o.stdout).unwrap().trim().to_string()
            };
            assert_eq!(
                run(q("ws one/setup.bash")),
                format!(
                    "{0}:{1}|{0}/lib/python3.12/site-packages",
                    at("ws one"),
                    root.display()
                )
            );
            assert_eq!(
                run(q("two/setup.bash")),
                format!("{}:{}|", at("two/pkg_a"), root.display())
            );
        }
        assert_eq!(
            source_overlay("/w s/setup.bash", None),
            ". '/w s/setup.bash'"
        );
    }
}
