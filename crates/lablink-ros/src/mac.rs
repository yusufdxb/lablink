//! This Mac, inspected without a script: macOS has neither `/proc` nor `ip`.
//! The answer has the form of [`crate::script::INSPECT`], so that one parser
//! reads both.

use crate::env::VARS;
use crate::managed::{distro_in, Home, Install};
use std::ffi::CStr;
use std::fmt::Write as _;
use std::net::{Ipv4Addr, UdpSocket};
use std::path::Path;

fn output(program: &str, args: &[&str]) -> String {
    lablink_core::program::command(program)
        .and_then(|mut c| c.args(args).stdin(std::process::Stdio::null()).output())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

/// Installations in directories of their own: chosen, managed, and the one
/// this program was started in.
fn installs() -> Vec<Install> {
    let mut v = Home::default().installs();
    let here = std::env::var("AMENT_PREFIX_PATH").unwrap_or_default();
    for p in here.split(':').filter(|p| crate::managed::valid_prefix(p)) {
        if let Some(distro) = distro_in(Path::new(p)) {
            let trusted = crate::managed::trusted_prefix(Path::new(p)).is_ok();
            if trusted && !v.iter().any(|i| i.distro == distro) {
                v.push(Install {
                    distro,
                    prefix: p.into(),
                    managed: false,
                });
            }
        }
    }
    v
}

pub fn distro_lines(list: &[Install]) -> String {
    let mut s = String::new();
    for i in list {
        let p = Path::new(&i.prefix);
        let _ = writeln!(s, "distro={} ros2=yes", i.distro);
        let _ = writeln!(s, "  prefix={}", i.prefix);
        if i.managed {
            s.push_str("  managed=yes\n");
        }
        for r in ["rmw_cyclonedds_cpp", "rmw_fastrtps_cpp"] {
            if p.join(format!("lib/lib{r}.dylib")).exists() {
                let _ = writeln!(s, "  rmw={r}");
            }
        }
        for k in [
            "rclpy",
            "std_msgs",
            "sensor_msgs",
            "geometry_msgs",
            "rosidl_runtime_py",
            "rmw_fastrtps_cpp",
            "rmw_cyclonedds_cpp",
            "rmw_dds_common",
            "fastrtps",
            "cyclonedds",
        ] {
            let Ok(x) = std::fs::read_to_string(p.join(format!("share/{k}/package.xml"))) else {
                continue;
            };
            let v = x
                .split("<version")
                .nth(1)
                .and_then(|r| r.split_once('>'))
                .and_then(|(_, r)| r.split_once('<'));
            if let Some((v, _)) = v {
                let _ = writeln!(s, "  pkg={k} {}", v.trim());
            }
        }
    }
    s
}

/// Lines of a shell startup file that set up ROS, as `grep -n` prints them.
pub fn shell_lines(text: &str) -> Vec<String> {
    let wanted = |l: &str| {
        let t = l.trim_start();
        let t = t.strip_prefix("export").map_or(t, str::trim_start);
        let assigns = t.split_once('=').is_some_and(|(k, _)| VARS.contains(&k));
        let sources = (t.starts_with("source ") || t.starts_with(". "))
            && ["setup.bash", "setup.zsh", "setup.sh"]
                .iter()
                .any(|f| t.contains(f));
        assigns || sources
    };
    text.lines()
        .enumerate()
        .filter(|(_, l)| wanted(l))
        .take(40)
        .map(|(n, l)| format!("{}:{}", n + 1, l.chars().take(4000).collect::<String>()))
        .collect()
}

struct Proc {
    pid: i32,
    args: Vec<String>,
    env: Vec<String>,
}

/// Arguments and environment of a process of this user (`KERN_PROCARGS2`).
fn read_proc(pid: i32) -> Option<Proc> {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let mut buf = vec![0u8; 1 << 20];
    let mut n = buf.len();
    // SAFETY: `buf` has `n` bytes, and the kernel writes at most that many.
    let r = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            buf.as_mut_ptr().cast(),
            &mut n,
            std::ptr::null_mut(),
            0,
        )
    };
    if r != 0 || n < 4 {
        return None;
    }
    parse_procargs(pid, &buf[..n])
}

/// The number of arguments, the program's path, zeros, then the arguments and
/// the environment, each ended by a zero.
fn parse_procargs(pid: i32, b: &[u8]) -> Option<Proc> {
    let argc = i32::from_ne_bytes(b.get(..4)?.try_into().ok()?) as usize;
    let rest = &b[4..];
    let path_end = rest.iter().position(|c| *c == 0)?;
    let start = path_end + rest[path_end..].iter().position(|c| *c != 0)?;
    let mut it = rest[start..]
        .split(|c| *c == 0)
        .map(|s| String::from_utf8_lossy(s).into_owned());
    let args = it.by_ref().take(argc).collect();
    let env = it.take_while(|s| !s.is_empty()).collect();
    Some(Proc { pid, args, env })
}

fn processes() -> Vec<Proc> {
    // SAFETY: no preconditions; `getpid` and `getuid` cannot fail.
    let me = unsafe { libc::getpid() };
    // SAFETY: as above.
    let uid = unsafe { libc::getuid() };
    output("ps", &["-x", "-U", &uid.to_string(), "-o", "pid="])
        .lines()
        .filter_map(|l| l.trim().parse().ok())
        .filter(|p| *p != me)
        .filter_map(read_proc)
        .collect()
}

/// `pid -> addresses`, in the form of `/proc/net/udp`.
fn parse_lsof(text: &str) -> std::collections::BTreeMap<i32, Vec<String>> {
    let mut m = std::collections::BTreeMap::new();
    let mut pid = 0;
    for l in text.lines() {
        if let Some(p) = l.strip_prefix('p') {
            pid = p.parse().unwrap_or(0);
        } else if let Some(a) = l.strip_prefix('n') {
            let a = a.split("->").next().unwrap_or(a);
            let Some((ip, port)) = a.rsplit_once(':') else {
                continue;
            };
            let ip = if ip == "*" {
                Some(Ipv4Addr::UNSPECIFIED)
            } else {
                ip.parse().ok()
            };
            if let (Some(ip), Ok(port)) = (ip, port.parse::<u16>()) {
                m.entry(pid)
                    .or_insert_with(Vec::new)
                    .push(format!("{:08X}:{port:04X}", u32::from(ip).swap_bytes()));
            }
        }
    }
    m
}

struct Address {
    name: String,
    flags: u32,
    address: Option<(Ipv4Addr, u32)>,
}

fn addresses() -> Vec<Address> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `head` receives a list that is freed below.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return vec![];
    }
    let mut v = vec![];
    let mut p = head;
    while !p.is_null() {
        // SAFETY: `p` is a node of the list, which is alive until freed.
        let a = unsafe { &*p };
        // SAFETY: the name is a C string of the node.
        let name = unsafe { CStr::from_ptr(a.ifa_name) }
            .to_string_lossy()
            .into_owned();
        let ip = |s: *mut libc::sockaddr| {
            // SAFETY: a socket address of the list, read as what its family says.
            (!s.is_null() && i32::from(unsafe { (*s).sa_family }) == libc::AF_INET)
                .then(|| u32::from_be(unsafe { (*s.cast::<libc::sockaddr_in>()).sin_addr.s_addr }))
        };
        let mask = if a.ifa_netmask.is_null() {
            0
        } else {
            // SAFETY: a netmask can have family 0; only its address is read.
            u32::from_be(unsafe { (*a.ifa_netmask.cast::<libc::sockaddr_in>()).sin_addr.s_addr })
        };
        let address = ip(a.ifa_addr).map(|x| (Ipv4Addr::from(x), mask.count_ones()));
        v.push(Address {
            name,
            flags: a.ifa_flags,
            address,
        });
        p = a.ifa_next;
    }
    // SAFETY: `head` came from getifaddrs and is not used after this.
    unsafe { libc::freeifaddrs(head) };
    v
}

/// How the kernel reaches `to`, as `ip route get` says it.
fn route(to: Ipv4Addr) -> Option<String> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect((to, 9)).ok()?;
    let std::net::IpAddr::V4(src) = s.local_addr().ok()?.ip() else {
        return None;
    };
    let dev = output("route", &["-n", "get", &to.to_string()])
        .lines()
        .find_map(|l| l.trim().strip_prefix("interface: ").map(str::to_string))?;
    Some(format!("{to} dev {dev} src {src}"))
}

fn sysctl_u64(name: &CStr) -> Option<u64> {
    let mut v = [0u8; 8];
    let mut n = v.len();
    // SAFETY: `v` has `n` bytes; the name is a C string.
    let r = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            v.as_mut_ptr().cast(),
            &mut n,
            std::ptr::null_mut(),
            0,
        )
    };
    (r == 0).then(|| u64::from_ne_bytes(v))
}

pub fn inspect(peer: Option<Ipv4Addr>) -> String {
    let mut s = String::new();
    let home = lablink_core::paths::home();
    let one = |p: &str, a: &[&str]| output(p, a).trim().to_string();
    let _ = write!(
        s,
        "@@ll:host@@\nhome={}\nuser={}\nhostname={}\narch={}\nID=macos\nVERSION_ID={}\nbash=yes\npython3=yes\n",
        home.display(),
        one("id", &["-un"]),
        one("hostname", &[]),
        std::env::consts::ARCH,
        one("sw_vers", &["-productVersion"]),
    );
    let _ = write!(s, "@@ll:distros@@\n{}", distro_lines(&installs()));
    s.push_str("@@ll:session_env@@\n");
    for k in VARS {
        if let Ok(v) = std::env::var(k) {
            if !v.contains('\n') {
                let _ = writeln!(s, "{k}={v}");
            }
        }
    }
    s.push_str("@@ll:shell_files@@\n");
    for f in [
        ".zshenv",
        ".zprofile",
        ".zshrc",
        ".profile",
        ".bash_profile",
        ".bashrc",
    ] {
        let f = home.join(f);
        if let Ok(t) = std::fs::read_to_string(&f) {
            let _ = writeln!(s, "file={}", f.display());
            for l in shell_lines(&t) {
                let _ = writeln!(s, "{l}");
            }
        }
    }
    let list = processes();
    let ours = |p: &Proc| p.args.iter().any(|a| a.contains("_lablink_"));
    let ros: Vec<&Proc> = list
        .iter()
        .filter(|p| {
            !ours(p)
                && p.env
                    .iter()
                    .any(|e| e.starts_with("ROS_DISTRO=") || e.starts_with("AMENT_PREFIX_PATH="))
        })
        .collect();
    let pids: Vec<String> = ros.iter().take(40).map(|p| p.pid.to_string()).collect();
    let udp = if pids.is_empty() {
        Default::default()
    } else {
        parse_lsof(&output(
            "lsof",
            &["-nP", "-iUDP", "-a", "-p", &pids.join(","), "-F", "pn"],
        ))
    };
    s.push_str("@@ll:processes@@\n");
    for (i, p) in ros.iter().enumerate() {
        if i == 40 {
            s.push_str("truncated\n");
            break;
        }
        let comm = p
            .args
            .first()
            .and_then(|a| a.rsplit('/').next())
            .unwrap_or("");
        let node = p
            .args
            .iter()
            .find_map(|a| a.strip_prefix("__node:="))
            .unwrap_or("");
        let _ = writeln!(
            s,
            "pid={} comm={}\n  node={}",
            p.pid,
            clean(comm),
            clean(node)
        );
        if p.args.iter().any(|a| a == "--ros-args") {
            s.push_str("  rosargs=yes\n");
        } else if p.args.iter().any(|a| a.contains("ros2-daemon")) {
            s.push_str("  helper=yes\n");
        }
        if let Some(u) = udp.get(&p.pid) {
            let _ = writeln!(s, "  udp={}", u.join(" "));
        }
        for e in &p.env {
            if e.split_once('=').is_some_and(|(k, _)| VARS.contains(&k)) && !e.contains('\n') {
                let _ = writeln!(s, "  env {e}");
            }
        }
    }
    s.push_str("@@ll:unreadable@@\ncount=0\n@@ll:interfaces@@\n");
    let addrs = addresses();
    let mut seen: Vec<&str> = vec![];
    for a in &addrs {
        if seen.contains(&a.name.as_str()) {
            continue;
        }
        seen.push(&a.name);
        let has = addrs
            .iter()
            .any(|x| x.name == a.name && x.address.is_some());
        let mut f = vec![];
        for (bit, n) in [
            (libc::IFF_LOOPBACK, "LOOPBACK"),
            (libc::IFF_MULTICAST, "MULTICAST"),
            (libc::IFF_UP, "UP"),
        ] {
            if a.flags & bit as u32 != 0 {
                f.push(n);
            }
        }
        // macOS has a dozen interfaces that are up and lead nowhere.
        if has && a.flags & libc::IFF_RUNNING as u32 != 0 {
            f.push("LOWER_UP");
        }
        let _ = writeln!(s, "{}: {}: <{}>", seen.len(), a.name, f.join(","));
    }
    s.push_str("@@ll:wireless@@\n");
    let ports = output("networksetup", &["-listallhardwareports"]);
    let mut wifi = false;
    for l in ports.lines() {
        if let Some(p) = l.strip_prefix("Hardware Port: ") {
            wifi = p == "Wi-Fi";
        } else if let Some(d) = l.strip_prefix("Device: ").filter(|_| wifi) {
            let _ = writeln!(s, "{d}");
        }
    }
    s.push_str("@@ll:addresses@@\n");
    let mut nets = String::new();
    for (i, a) in addrs.iter().enumerate() {
        if let Some((ip, bits)) = a.address {
            let _ = writeln!(
                s,
                "{}: {}    inet {ip}/{bits} scope global {}",
                i + 1,
                a.name,
                a.name
            );
            let net = u32::from(ip) & u32::MAX.checked_shl(32 - bits).unwrap_or(0);
            let _ = writeln!(
                nets,
                "{}/{bits} dev {} scope link src {ip}",
                Ipv4Addr::from(net),
                a.name
            );
        }
    }
    s.push_str("@@ll:routes@@\n");
    let d = output("route", &["-n", "get", "default"]);
    let field = |k: &str| {
        d.lines()
            .find_map(|l| l.trim().strip_prefix(k))
            .map(str::trim)
    };
    if let (Some(g), Some(i)) = (field("gateway:"), field("interface:")) {
        let _ = writeln!(s, "default via {g} dev {i}");
    }
    s.push_str(&nets);
    let _ = writeln!(
        s,
        "@@ll:mcast_route@@\n{}",
        route(Ipv4Addr::new(239, 255, 0, 1)).unwrap_or_default()
    );
    let _ = writeln!(
        s,
        "@@ll:peer_route@@\n{}",
        peer.and_then(route).unwrap_or_default()
    );
    // The kernel keeps a ninth of it for itself.
    let max = sysctl_u64(c"kern.ipc.maxsockbuf").map_or(String::new(), |m| (m / 9 * 8).to_string());
    let _ = writeln!(
        s,
        "@@ll:udp_buffer@@\nmax={max}\n@@ll:firewall@@\nmacos=1\n@@ll:daemon@@"
    );
    for p in list.iter().filter(|p| {
        p.args
            .iter()
            .any(|a| a == "ros2-daemon" || a.contains("_ros2_daemon"))
    }) {
        let after = |k: &str| {
            p.args
                .iter()
                .position(|a| a == k)
                .and_then(|i| p.args.get(i + 1))
                .map(|v| format!(" {k} {}", clean(v)))
                .unwrap_or_default()
        };
        let _ = writeln!(
            s,
            "pid={}{}{}",
            p.pid,
            after("--rmw-implementation"),
            after("--ros-domain-id")
        );
    }
    s.push_str(crate::script::END);
    s.push('\n');
    s
}

fn clean(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_graphic())
        .take(120)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_process_is_read_whole() {
        let mut b = 2i32.to_ne_bytes().to_vec();
        b.extend(b"/usr/bin/x\0\0\0\0x\0--ros-args\0ROS_DISTRO=humble\0A=\0\0junk\0");
        let p = parse_procargs(7, &b).unwrap();
        assert_eq!(p.args, ["x", "--ros-args"]);
        assert_eq!(p.env, ["ROS_DISTRO=humble", "A="]);
        assert!(parse_procargs(7, b"\x01").is_none());
        // This very process, through the kernel.
        let me = read_proc(std::process::id() as i32).unwrap();
        assert_eq!(me.args.len(), std::env::args().count());
    }

    #[test]
    fn sockets_and_shell_files() {
        let m = parse_lsof("p12\nf5\nn*:7400\nf6\nn192.168.50.20:7410\nn[::1]:5\n");
        assert_eq!(m[&12], ["00000000:1CE8", "1432A8C0:1CF2"]);
        let l = shell_lines("# x\nexport ROS_DOMAIN_ID=4\n  export PATH=/x\nsource ~/ws/install/setup.zsh\nROS_DISTROX=1\n");
        assert_eq!(
            l,
            [
                "2:export ROS_DOMAIN_ID=4",
                "4:source ~/ws/install/setup.zsh"
            ]
        );
    }

    #[test]
    fn this_mac_has_a_network_view_the_parser_understands() {
        let t = inspect(Some(Ipv4Addr::LOCALHOST));
        let sec = crate::script::sections(&t).expect("complete");
        let links = crate::inspect::parse_links(&sec["interfaces"], &sec["wireless"]);
        assert!(links.iter().any(|l| l.name == "lo0" && l.up));
        let a = crate::inspect::parse_addrs(&sec["addresses"]);
        assert!(a
            .iter()
            .any(|x| x.interface == "lo0" && x.net.to_string() == "127.0.0.1/8"));
        assert_eq!(
            crate::inspect::parse_route_src(&sec["peer_route"])
                .unwrap()
                .0,
            "lo0"
        );
        assert!(
            !t.contains("HOME=") || !t.contains("PATH=/"),
            "only ROS variables"
        );
    }
}
