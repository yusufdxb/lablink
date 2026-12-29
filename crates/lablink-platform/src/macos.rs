//! macOS: the routing socket's messages, the routing table and the ARP/NDP
//! table, read through `sysctl(3)` (no privileges, no subprocess).
//!
//! The parser is plain bytes in, values out. It never trusts a length it was
//! given further than the buffer reaches. The layouts are `<net/route.h>`
//! and `<net/if.h>`, which are stable on 64-bit macOS.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const RTM_ADD: u8 = 0x1;
pub const RTM_DELETE: u8 = 0x2;
pub const RTM_CHANGE: u8 = 0x3;
pub const RTM_NEWADDR: u8 = 0xc;
pub const RTM_DELADDR: u8 = 0xd;
pub const RTM_IFINFO: u8 = 0xe;

pub const RTF_UP: u32 = 0x1;
pub const RTF_GATEWAY: u32 = 0x2;
pub const RTF_LLINFO: u32 = 0x400;
pub const RTF_STATIC: u32 = 0x800;
pub const RTF_LOCAL: u32 = 0x20_0000;
pub const RTF_BROADCAST: u32 = 0x40_0000;
pub const RTF_MULTICAST: u32 = 0x80_0000;
/// A route used only by sockets bound to its interface.
pub const RTF_IFSCOPE: u32 = 0x100_0000;

const AF_INET: u8 = 2;
const AF_LINK: u8 = 18;
const AF_INET6: u8 = 30;

/// One address of a routing message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Addr {
    Ip(IpAddr),
    /// A link-level address; `None` while it is not known.
    Link(Option<String>),
}

/// One message of the routing socket or a routing `sysctl`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub kind: u8,
    pub flags: u32,
    pub ifindex: u32,
    pub dst: Option<Addr>,
    pub gateway: Option<Addr>,
    /// Prefix length, when the message has a netmask for `dst` or `local`.
    pub prefix: Option<u8>,
    /// The interface address of an `RTM_NEWADDR`/`RTM_DELADDR`.
    pub local: Option<IpAddr>,
}

impl Message {
    /// This is an IPv4 or IPv6 default route.
    pub fn is_default_route(&self) -> bool {
        matches!(&self.dst, Some(Addr::Ip(ip)) if ip.is_unspecified())
            && self.prefix.unwrap_or(0) == 0
            && self.flags & RTF_LLINFO == 0
    }

    /// The neighbor this ARP/NDP message is about, with its link-level
    /// address if it is known. Not this computer's own addresses, nor
    /// broadcast and multicast entries.
    pub fn neighbor(&self) -> Option<(IpAddr, Option<String>)> {
        const NOT_A_HOST: u32 = RTF_LOCAL | RTF_BROADCAST | RTF_MULTICAST;
        if self.flags & RTF_LLINFO == 0 || self.flags & NOT_A_HOST != 0 {
            return None;
        }
        let Some(Addr::Ip(ip)) = self.dst else {
            return None;
        };
        if ip.is_multicast() {
            return None;
        }
        match &self.gateway {
            Some(Addr::Link(mac)) => Some((ip, mac.clone())),
            _ => None,
        }
    }
}

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o + 2).map(|s| u16::from_ne_bytes([s[0], s[1]]))
}

fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4)
        .map(|s| u32::from_ne_bytes([s[0], s[1], s[2], s[3]]))
}

/// Link-local IPv6 addresses carry their interface index in the second
/// 16-bit group inside the kernel (`fe80:e::1`); it is not on the wire.
pub fn without_scope(ip: Ipv6Addr) -> Ipv6Addr {
    let mut s = ip.segments();
    if s[0] & 0xffc0 == 0xfe80 {
        s[1] = 0;
    }
    Ipv6Addr::from(s)
}

/// A six-byte link-level address of a single host.
pub fn mac_text(b: &[u8]) -> Option<String> {
    if b.len() != 6 || b.iter().all(|x| *x == 0) || b[0] & 1 != 0 {
        return None;
    }
    let v: Vec<String> = b.iter().map(|x| format!("{x:02x}")).collect();
    Some(v.join(":"))
}

fn address(sa: &[u8]) -> Option<Addr> {
    match *sa.get(1)? {
        AF_INET => {
            let b = sa.get(4..8)?;
            Some(Addr::Ip(Ipv4Addr::new(b[0], b[1], b[2], b[3]).into()))
        }
        AF_INET6 => {
            let b: [u8; 16] = sa.get(8..24)?.try_into().ok()?;
            Some(Addr::Ip(without_scope(Ipv6Addr::from(b)).into()))
        }
        AF_LINK => {
            let (nlen, alen) = (usize::from(*sa.get(5)?), usize::from(*sa.get(6)?));
            let at = 8 + nlen;
            Some(Addr::Link(sa.get(at..at + alen).and_then(mac_text)))
        }
        _ => None,
    }
}

/// The prefix length of a netmask. The kernel cuts trailing zero bytes off
/// (down to an empty address for a default route) and may leave its family
/// unset, so the family is the destination's.
fn prefix_len(sa: &[u8], v6: bool) -> u8 {
    let (at, len) = if v6 { (8, 16) } else { (4, 4) };
    sa.get(at..)
        .unwrap_or_default()
        .iter()
        .take(len)
        .map(|b| b.leading_ones() as u8)
        .sum()
}

/// Parse a buffer of routing messages.
pub fn parse(mut b: &[u8]) -> Vec<Message> {
    const RTA_DST: u32 = 0;
    const RTA_GATEWAY: u32 = 1;
    const RTA_NETMASK: u32 = 2;
    const RTA_IFA: u32 = 5;
    let mut out = Vec::new();
    while let (Some(len), Some(&kind)) = (u16_at(b, 0), b.get(3)) {
        let len = usize::from(len);
        if len < 4 || len > b.len() {
            break;
        }
        let m = &b[..len];
        b = &b[len..];
        // rt_msghdr, or if_msghdr / ifa_msghdr, which begin differently.
        let (index_at, flags_at, addrs_at, header) = match kind {
            RTM_IFINFO => (12, 8, 4, 112),
            RTM_NEWADDR | RTM_DELADDR => (12, 8, 4, 20),
            _ => (4, 8, 12, 92),
        };
        let (Some(index), Some(flags), Some(addrs)) = (
            u16_at(m, index_at),
            u32_at(m, flags_at),
            u32_at(m, addrs_at),
        ) else {
            continue;
        };
        let mut msg = Message {
            kind,
            flags,
            ifindex: u32::from(index),
            dst: None,
            gateway: None,
            prefix: None,
            local: None,
        };
        let mut mask: Option<&[u8]> = None;
        let mut rest = m.get(header..).unwrap_or_default();
        for bit in (0..8).filter(|bit| addrs & (1 << bit) != 0) {
            let Some(&sa_len) = rest.first() else { break };
            let sa_len = usize::from(sa_len);
            let sa = rest.get(..sa_len).unwrap_or(rest);
            match bit {
                RTA_DST => msg.dst = address(sa),
                RTA_GATEWAY => msg.gateway = address(sa),
                RTA_NETMASK => mask = Some(sa),
                RTA_IFA => {
                    if let Some(Addr::Ip(ip)) = address(sa) {
                        msg.local = Some(ip);
                    }
                }
                _ => {}
            }
            // Each address takes a multiple of four bytes, at least four.
            let step = sa_len.max(1).div_ceil(4) * 4;
            rest = rest.get(step..).unwrap_or_default();
        }
        let v6 = match (&msg.dst, &msg.local) {
            (Some(Addr::Ip(ip)), _) | (_, Some(ip)) => ip.is_ipv6(),
            _ => false,
        };
        msg.prefix = mask.map(|sa| prefix_len(sa, v6));
        out.push(msg);
    }
    out
}

#[cfg(target_os = "macos")]
fn table(family: libc::c_int, flags: u32) -> std::io::Result<Vec<Message>> {
    let mut mib = [
        libc::CTL_NET,
        libc::PF_ROUTE,
        0,
        family,
        libc::NET_RT_FLAGS,
        flags as libc::c_int,
    ];
    // The table can grow between the two calls: try again with more room.
    for _ in 0..5 {
        let mut len = 0usize;
        // SAFETY: valid mib and length pointers; a null buffer asks for the
        // size only.
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as u32,
                std::ptr::null_mut(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if len == 0 {
            return Ok(Vec::new());
        }
        let mut buf = vec![0u8; len + len / 4 + 1024];
        let mut len = buf.len();
        // SAFETY: `buf` is valid for `len` bytes.
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as u32,
                buf.as_mut_ptr().cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc == 0 {
            return Ok(parse(&buf[..len.min(buf.len())]));
        }
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::ENOMEM) {
            return Err(e);
        }
    }
    Err(std::io::Error::from_raw_os_error(libc::ENOMEM))
}

/// The ARP and NDP tables. Current macOS leaves these entries out of what most
/// programs read from the kernel, without an error; Apple's own `arp` and
/// `ndp` see them, so they are asked when there are none.
#[cfg(target_os = "macos")]
pub fn neighbors() -> std::io::Result<Vec<Message>> {
    let mut v = table(libc::AF_INET, RTF_LLINFO)?;
    v.extend(table(libc::AF_INET6, RTF_LLINFO)?);
    v.retain(|m| m.neighbor().is_some());
    if v.is_empty() {
        let ask = |program: &str| {
            std::process::Command::new(program)
                .arg("-an")
                .env_clear()
                .stdin(std::process::Stdio::null())
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
                .unwrap_or_default()
        };
        v = parse_arp(&ask("/usr/sbin/arp"));
        v.extend(parse_ndp(&ask("/usr/sbin/ndp")));
        v.retain(|m| m.ifindex != 0);
    }
    Ok(v)
}

#[cfg(target_os = "macos")]
fn interface_index(name: &str) -> u32 {
    std::ffi::CString::new(name).map_or(0, |n| {
        // SAFETY: `n` is a C string that outlives the call.
        unsafe { libc::if_nametoindex(n.as_ptr()) }
    })
}

#[cfg(not(target_os = "macos"))]
fn interface_index(_: &str) -> u32 {
    1
}

/// `a:4:c0:0:1:ff`, as both tools print it: no leading zeros.
fn mac_of_words(s: &str) -> Option<String> {
    let b: Vec<u8> = s
        .split(':')
        .map(|x| u8::from_str_radix(x, 16).ok())
        .collect::<Option<_>>()?;
    (b.len() == 6).then(|| mac_text(&b)).flatten()
}

fn entry(ip: IpAddr, mac: &str, interface: &str) -> Message {
    Message {
        kind: 0,
        flags: RTF_UP | RTF_LLINFO,
        ifindex: interface_index(interface),
        dst: Some(Addr::Ip(ip)),
        gateway: Some(Addr::Link(mac_of_words(mac))),
        prefix: None,
        local: None,
    }
}

/// `? (192.168.50.1) at 2:99:a8:c6:c:12 on en0 ifscope [ethernet]`. Permanent
/// entries are this computer's own addresses.
fn parse_arp(text: &str) -> Vec<Message> {
    text.lines()
        .filter(|l| !l.contains(" permanent "))
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            let ip: IpAddr = w.get(1)?.trim_matches(['(', ')']).parse().ok()?;
            let after = |k: &str| w.iter().position(|x| *x == k).and_then(|i| w.get(i + 1));
            Some(entry(ip, after("at")?, after("on")?))
        })
        .filter(|m| m.neighbor().is_some())
        .collect()
}

/// `fe80::1%en0  2:99:a8:c6:c:12  en0  23h  S  R`, below a heading.
fn parse_ndp(text: &str) -> Vec<Message> {
    text.lines()
        .filter(|l| !l.contains(" permanent "))
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            let ip: Ipv6Addr = w.next()?.split('%').next()?.parse().ok()?;
            Some(entry(IpAddr::V6(ip), w.next()?, w.next()?))
        })
        .filter(|m| m.neighbor().is_some())
        .collect()
}

/// macOS keeps this program off the local network: the person has not (yet)
/// allowed it. Every connection to a neighbor then fails at once with "no
/// route to host", as if the device were off. Asked with one empty datagram to
/// "all hosts here", which goes no further than this network.
#[cfg(target_os = "macos")]
pub fn local_network_denied() -> bool {
    use std::net::{Ipv4Addr, UdpSocket};
    if default_routes().map_or(true, |r| r.is_empty()) {
        return false;
    }
    UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).is_ok_and(|s| {
        let _ = s.set_multicast_ttl_v4(1);
        let sent = s.send_to(&[], (Ipv4Addr::new(224, 0, 0, 1), 9));
        sent.is_err_and(|e| e.raw_os_error() == Some(libc::EHOSTUNREACH))
    })
}

/// The name of an interface.
#[cfg(target_os = "macos")]
pub fn interface_name(index: u32) -> Option<String> {
    let mut buf = [0 as libc::c_char; libc::IF_NAMESIZE];
    // SAFETY: `buf` has the IF_NAMESIZE bytes the call may write.
    let p = unsafe { libc::if_indextoname(index, buf.as_mut_ptr()) };
    if p.is_null() {
        return None;
    }
    // SAFETY: on success `buf` holds a NUL-terminated name.
    let name = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) };
    Some(name.to_string_lossy().into_owned())
}

/// IPv4 default routes through a gateway. The one ordinary connections use
/// comes first; the others serve only sockets bound to their interface.
#[cfg(target_os = "macos")]
pub fn default_routes() -> std::io::Result<Vec<super::DefaultRoute>> {
    let mut v: Vec<super::DefaultRoute> = table(libc::AF_INET, RTF_GATEWAY)?
        .into_iter()
        .filter(|m| m.is_default_route() && m.flags & RTF_UP != 0)
        .filter_map(|m| {
            let Some(Addr::Ip(IpAddr::V4(gateway))) = m.gateway else {
                return None;
            };
            Some(super::DefaultRoute {
                interface: interface_name(m.ifindex)?,
                gateway,
                metric: u32::from(m.flags & RTF_IFSCOPE != 0),
            })
        })
        .collect();
    v.sort_by_key(|r| r.metric);
    v.dedup_by(|b, a| (&a.interface, a.gateway) == (&b.interface, b.gateway));
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa4(ip: [u8; 4]) -> Vec<u8> {
        let mut v = vec![16, AF_INET, 0, 0];
        v.extend(ip);
        v.resize(16, 0);
        v
    }

    fn link(name: &str, mac: &[u8]) -> Vec<u8> {
        let mut v = vec![20, AF_LINK, 14, 0, 6, name.len() as u8, mac.len() as u8, 0];
        v.extend(name.as_bytes());
        v.extend(mac);
        v.resize(20, 0);
        v
    }

    fn msg(kind: u8, flags: u32, addrs: u32, sas: &[Vec<u8>]) -> Vec<u8> {
        let mut v = match kind {
            RTM_IFINFO => vec![0; 112],
            RTM_NEWADDR | RTM_DELADDR => vec![0; 20],
            _ => vec![0; 92],
        };
        let (index_at, addrs_at) = if v.len() == 92 { (4, 12) } else { (12, 4) };
        v[index_at..index_at + 2].copy_from_slice(&14u16.to_ne_bytes());
        v[8..12].copy_from_slice(&flags.to_ne_bytes());
        v[addrs_at..addrs_at + 4].copy_from_slice(&addrs.to_ne_bytes());
        for sa in sas {
            v.extend(sa);
        }
        v[2] = 5;
        v[3] = kind;
        let len = v.len() as u16;
        v[..2].copy_from_slice(&len.to_ne_bytes());
        v
    }

    #[test]
    fn parses_routes_neighbors_and_addresses() {
        let mac = [0x02, 0x99, 0xa8, 0xc6, 0x0c, 0x12];
        let mut b = msg(
            RTM_ADD,
            RTF_UP | RTF_GATEWAY | RTF_STATIC,
            0b111,
            // A default route's netmask is an empty address (four bytes).
            &[sa4([0; 4]), sa4([192, 168, 50, 1]), vec![0; 4]],
        );
        b.extend(msg(
            RTM_CHANGE,
            RTF_UP | RTF_LLINFO,
            0b11,
            &[sa4([192, 168, 50, 1]), link("", &mac)],
        ));
        b.extend(msg(
            RTM_ADD,
            RTF_UP | RTF_LLINFO,
            0b11,
            &[sa4([192, 168, 50, 9]), link("en0", &[])],
        ));
        // Netmask cut after its last non-zero byte, then name and address.
        b.extend(msg(
            RTM_NEWADDR,
            0,
            0b11_0100,
            &[
                vec![7, 255, 255, 255, 255, 255, 252, 0],
                link("en0", &mac),
                sa4([192, 168, 50, 20]),
            ],
        ));
        let v = parse(&b);
        assert_eq!(v.len(), 4);
        assert!(v[0].is_default_route() && v[0].neighbor().is_none());
        assert_eq!(
            v[0].gateway,
            Some(Addr::Ip("192.168.50.1".parse().unwrap()))
        );
        assert_eq!(
            v[1].neighbor(),
            Some((
                "192.168.50.1".parse().unwrap(),
                Some("02:99:a8:c6:0c:12".into())
            ))
        );
        assert_eq!(
            v[2].neighbor(),
            Some(("192.168.50.9".parse().unwrap(), None)),
            "not answered yet"
        );
        assert_eq!(v[3].local, Some("192.168.50.20".parse().unwrap()));
        assert_eq!((v[3].prefix, v[3].ifindex), (Some(22), 14));
    }

    #[test]
    fn own_and_multicast_entries_are_not_neighbors() {
        let mac = [0x02, 0x99, 0xa8, 0xc6, 0x0c, 0x12];
        for flag in [RTF_LOCAL, RTF_BROADCAST, RTF_MULTICAST] {
            let b = msg(
                RTM_ADD,
                RTF_LLINFO | flag,
                0b11,
                &[sa4([192, 168, 50, 20]), link("", &mac)],
            );
            assert_eq!(parse(&b)[0].neighbor(), None);
        }
        assert_eq!(mac_text(&[1, 0, 0x5e, 0, 0, 0xfb]), None);
        assert_eq!(
            without_scope("fe80:e::1".parse().unwrap()),
            "fe80::1".parse::<Ipv6Addr>().unwrap()
        );
    }

    /// Arbitrary and truncated input never panics or loops.
    #[test]
    fn fuzz_parse() {
        let mut x: u64 = 0x2545_f491_4f6c_dd1d;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for round in 0..50_000 {
            let n = (next() % 300) as usize;
            let mut b: Vec<u8> = (0..n).map(|_| next() as u8).collect();
            if round % 2 == 0 && n >= 4 {
                b[..2].copy_from_slice(&(n as u16).to_ne_bytes());
                b[3] = [RTM_ADD, RTM_NEWADDR, RTM_IFINFO][round % 3];
            }
            assert!(parse(&b).len() <= n / 4);
        }
    }

    #[test]
    fn what_arp_and_ndp_print() {
        let v = parse_arp(
            "? (192.168.50.1) at 2:99:a8:c6:c:12 on en0 ifscope [ethernet]\n\
             ? (192.168.50.20) at 2:47:0:c4:a4:11 on en0 ifscope permanent [ethernet]\n\
             ? (192.168.50.9) at (incomplete) on en0 ifscope [ethernet]\n\
             ? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope [ethernet]\nnonsense\n",
        );
        let n: Vec<_> = v.iter().filter_map(Message::neighbor).collect();
        assert_eq!(
            n,
            [
                (
                    "192.168.50.1".parse().unwrap(),
                    Some("02:99:a8:c6:0c:12".into())
                ),
                ("192.168.50.9".parse().unwrap(), None)
            ]
        );
        let v = parse_ndp(
            "Neighbor  Linklayer Address  Netif Expire    St Flgs Prbs\n\
             fe80::1%en0  02:e2:91:61:d0:d2  en0 16h17m5s  S  R\n\
             fe80::2%lo0  (incomplete)  lo0 permanent R\n",
        );
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].neighbor().unwrap().1.unwrap(), "02:e2:91:61:d0:d2");
    }

    /// [this Mac] The kernel's own tables parse.
    #[cfg(target_os = "macos")]
    #[test]
    fn reads_the_live_tables() {
        for m in neighbors().unwrap() {
            assert!(interface_name(m.ifindex).is_some(), "{m:?}");
        }
        for r in default_routes().unwrap() {
            assert!(!r.gateway.is_unspecified(), "{r:?}");
        }
    }
}
