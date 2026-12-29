//! macOS implementation of the [`crate::netlink`] interface: interfaces from
//! `getifaddrs(3)`, neighbors and default routes from the routing table, and
//! change events from a routing socket (`PF_ROUTE`). No privileges needed.

use crate::netlink::{Interface, NeighState, Neighbor, NetEvent, Snapshot};
use ipnet::IpNet;
use lablink_platform::macos::{self as route, Message};
use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/// AirDrop's and low-latency Wi-Fi's own interfaces: their addresses change
/// all the time and are never a network LabLink could use.
fn ignored(name: &str) -> bool {
    name.starts_with("awdl") || name.starts_with("llw")
}

/// SAFETY: `sa` must be null or point to a valid sockaddr of its family.
unsafe fn ip_of(sa: *const libc::sockaddr) -> Option<IpAddr> {
    if sa.is_null() {
        return None;
    }
    match i32::from((*sa).sa_family) {
        libc::AF_INET => {
            let a = std::ptr::read_unaligned(sa.cast::<libc::sockaddr_in>());
            Some(Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)).into())
        }
        libc::AF_INET6 => {
            let a = std::ptr::read_unaligned(sa.cast::<libc::sockaddr_in6>());
            Some(route::without_scope(Ipv6Addr::from(a.sin6_addr.s6_addr)).into())
        }
        _ => None,
    }
}

/// SAFETY: `sa` must point to a valid `AF_LINK` sockaddr.
unsafe fn mac_of(sa: *const libc::sockaddr) -> Option<String> {
    let bytes = std::slice::from_raw_parts(sa.cast::<u8>(), usize::from((*sa).sa_len));
    let (nlen, alen) = (usize::from(*bytes.get(5)?), usize::from(*bytes.get(6)?));
    route::mac_text(bytes.get(8 + nlen..8 + nlen + alen)?)
}

fn interfaces() -> io::Result<Vec<Interface>> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: valid out pointer; the list is freed below.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut out: BTreeMap<u32, Interface> = BTreeMap::new();
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: `cur` is a node of the live list.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        // SAFETY: ifa_name is a NUL-terminated string of the live list.
        let (name, index) = unsafe {
            (
                std::ffi::CStr::from_ptr(ifa.ifa_name).to_string_lossy(),
                libc::if_nametoindex(ifa.ifa_name),
            )
        };
        if index == 0 || ignored(&name) || ifa.ifa_addr.is_null() {
            continue;
        }
        let flags = ifa.ifa_flags as i32;
        let up = libc::IFF_UP | libc::IFF_RUNNING;
        let i = out.entry(index).or_insert_with(|| Interface {
            index,
            name: name.into_owned(),
            up: flags & up == up,
            loopback: flags & libc::IFF_LOOPBACK != 0,
            ..Default::default()
        });
        // SAFETY: ifa_addr is not null; both addresses are valid sockaddrs.
        unsafe {
            if i32::from((*ifa.ifa_addr).sa_family) == libc::AF_LINK {
                i.mac = mac_of(ifa.ifa_addr);
            } else if let (Some(ip), Some(mask)) = (ip_of(ifa.ifa_addr), ip_of(ifa.ifa_netmask)) {
                i.addrs.extend(IpNet::with_netmask(ip, mask));
            }
        }
    }
    // SAFETY: `head` came from getifaddrs and is freed once.
    unsafe { libc::freeifaddrs(head) };
    Ok(out.into_values().collect())
}

/// macOS keeps an address it resolved for some minutes, whether or not the
/// host still answers: what Linux calls STALE.
fn neighbor(m: &Message) -> Option<Neighbor> {
    let (ip, mac) = m.neighbor()?;
    Some(Neighbor {
        ip,
        state: match &mac {
            None => NeighState::Incomplete,
            Some(_) if m.flags & route::RTF_STATIC != 0 => NeighState::Permanent,
            Some(_) => NeighState::Stale,
        },
        mac,
        ifindex: m.ifindex,
    })
}

/// Interfaces, neighbors and default gateways (blocking; call from a worker
/// thread).
pub fn snapshot() -> io::Result<Snapshot> {
    Ok(Snapshot {
        interfaces: interfaces()?,
        neighbors: route::neighbors()?.iter().filter_map(neighbor).collect(),
        gateways: lablink_platform::default_routes()
            .into_iter()
            .map(|r| (r.interface, IpAddr::V4(r.gateway)))
            .collect(),
        ssids: lablink_platform::ssids(),
    })
}

fn event(m: &Message) -> Option<NetEvent> {
    match m.kind {
        route::RTM_IFINFO => Some(NetEvent::Link {
            ifindex: m.ifindex,
            name: route::interface_name(m.ifindex),
            up: m.flags as i32 & libc::IFF_UP != 0,
            deleted: false,
        })
        .filter(|e| !matches!(e, NetEvent::Link { name: Some(n), .. } if ignored(n))),
        route::RTM_NEWADDR | route::RTM_DELADDR => {
            if route::interface_name(m.ifindex).is_some_and(|n| ignored(&n)) {
                return None;
            }
            Some(NetEvent::Address {
                ifindex: m.ifindex,
                addr: IpNet::new(m.local?, m.prefix?).ok()?,
                deleted: m.kind == route::RTM_DELADDR,
            })
        }
        route::RTM_ADD | route::RTM_DELETE | route::RTM_CHANGE => {
            if m.is_default_route() {
                return Some(NetEvent::DefaultRoute);
            }
            let deleted = m.kind == route::RTM_DELETE;
            // A new entry has no address until the host answers.
            neighbor(m)
                .filter(|n| deleted || n.mac.is_some())
                .map(|neighbor| NetEvent::Neighbor { neighbor, deleted })
        }
        _ => None,
    }
}

/// Event-driven monitor on a routing socket registered with the Tokio
/// reactor; idle cost is zero (no timers, no polling).
pub struct Monitor {
    fd: tokio::io::unix::AsyncFd<OwnedFd>,
    buf: Vec<u8>,
}

impl Monitor {
    /// Subscribe to interface, address, neighbor and route changes.
    pub fn new() -> io::Result<Self> {
        // SAFETY: plain socket(2) call; the returned fd is owned below.
        let fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, libc::AF_UNSPEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd is a freshly created descriptor we exclusively own.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: fcntl on a valid descriptor with integer arguments.
        let rc = unsafe {
            libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC)
                | libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK)
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        // Lost messages are not reported on macOS: make them unlikely.
        let size: libc::c_int = 256 * 1024;
        // SAFETY: valid int pointer and size.
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&size as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as u32,
            )
        };
        Ok(Self {
            // SAFETY: AsyncFd owns this OwnedFd. No code replaces or closes
            // its descriptor independently while the registration is alive.
            fd: unsafe { tokio::io::unix::AsyncFd::register(fd) }?,
            buf: vec![0u8; 16 * 1024],
        })
    }

    /// Wait for the next batch of events (never empty: the routing socket
    /// also reports every route a new connection creates).
    pub async fn next(&mut self) -> io::Result<Vec<NetEvent>> {
        loop {
            let mut guard = self.fd.readable().await?;
            let raw = self.fd.get_ref().as_raw_fd();
            let mut out = Vec::new();
            // One message per read.
            for _ in 0..64 {
                let read = guard.try_io(|_| {
                    // SAFETY: `buf` is valid for writes of its length.
                    let n =
                        unsafe { libc::recv(raw, self.buf.as_mut_ptr().cast(), self.buf.len(), 0) };
                    usize::try_from(n).map_err(|_| io::Error::last_os_error())
                });
                match read {
                    Ok(Ok(n)) => out.extend(route::parse(&self.buf[..n]).iter().filter_map(event)),
                    Ok(Err(e)) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                        out.push(NetEvent::Overrun)
                    }
                    Ok(Err(e)) => return Err(e),
                    Err(_would_block) => break,
                }
            }
            if !out.is_empty() {
                return Ok(out);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [this Mac]
    #[test]
    fn snapshot_has_loopback_and_consistent_neighbors() {
        let s = snapshot().unwrap();
        let lo = s.interfaces.iter().find(|i| i.loopback).expect("loopback");
        assert!(lo.up && lo.addrs.contains(&"127.0.0.1/8".parse().unwrap()));
        for n in &s.neighbors {
            assert_eq!(n.state.has_valid_lladdr(), n.mac.is_some(), "{n:?}");
        }
        for (i, _) in &s.gateways {
            assert!(s.interfaces.iter().any(|x| &x.name == i && x.up), "{i}");
        }
    }

    #[test]
    fn only_changes_that_matter_become_events() {
        let m = |kind, flags, dst: &str| Message {
            kind,
            flags,
            ifindex: 1,
            dst: Some(route::Addr::Ip(dst.parse().unwrap())),
            gateway: Some(route::Addr::Link(None)),
            prefix: None,
            local: None,
        };
        // The host route of a new connection.
        assert_eq!(event(&m(route::RTM_ADD, route::RTF_UP, "10.0.0.1")), None);
        // An unanswered ARP request, and the entry's removal.
        let arp = m(route::RTM_ADD, route::RTF_LLINFO, "10.0.0.1");
        assert_eq!(event(&arp), None);
        let gone = Message {
            kind: route::RTM_DELETE,
            ..arp
        };
        assert!(matches!(
            event(&gone),
            Some(NetEvent::Neighbor { deleted: true, .. })
        ));
        assert_eq!(
            event(&m(route::RTM_DELETE, route::RTF_UP, "0.0.0.0")),
            Some(NetEvent::DefaultRoute)
        );
        assert!(ignored("awdl0") && ignored("llw0") && !ignored("en0"));
    }

    #[tokio::test]
    async fn the_monitor_opens_without_privileges() {
        let mut m = Monitor::new().unwrap();
        let quiet = tokio::time::timeout(std::time::Duration::from_millis(50), m.next()).await;
        if let Ok(r) = quiet {
            assert!(!r.unwrap().is_empty());
        }
    }
}
