//! Tailnets: Tailscale networks LabLink reads peers from and connects
//! through, each served by its own `tailscaled`.
//!
//! Two tailnets may hand out the same `100.x` address, and a second
//! `tailscaled` running in userspace mode installs no routes, so a peer's
//! address alone does not say how to reach it. Inside the daemon every
//! tailnet peer therefore has a *scoped* address: a unique-local IPv6 address
//! that encodes the tailnet and the peer's real IPv4 address. Scoped
//! addresses never appear on the wire and never leave the daemon:
//! [`reveal`] puts the real address back into everything sent to clients.

use crate::config::{normalize_dns, TailscaleRemote};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const PREFIX: [u16; 3] = [0xfd4c, 0x6162, 0x4c6b];
const PREFIX_TEXT: &str = "fd4c:6162:4c6b:";

/// 32-bit FNV-1a of the tailnet id: stable when the config is reordered.
/// Validation refuses two ids with the same value.
pub fn scope(id: &str) -> u32 {
    id.bytes().fold(0x811c_9dc5, |h, b| {
        (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
    })
}

/// The daemon-internal address of `ip` in tailnet `id`.
pub fn scoped(id: &str, ip: Ipv4Addr) -> IpAddr {
    let (s, v) = (scope(id), u32::from(ip));
    IpAddr::V6(Ipv6Addr::new(
        PREFIX[0],
        PREFIX[1],
        PREFIX[2],
        (s >> 16) as u16,
        s as u16,
        0,
        (v >> 16) as u16,
        v as u16,
    ))
}

/// The tailnet scope and real address of a scoped address.
pub fn unscoped(ip: IpAddr) -> Option<(u32, Ipv4Addr)> {
    let IpAddr::V6(v6) = ip else { return None };
    let s = v6.segments();
    (s[..3] == PREFIX && s[5] == 0).then(|| {
        (
            u32::from(s[3]) << 16 | u32::from(s[4]),
            Ipv4Addr::from(u32::from(s[6]) << 16 | u32::from(s[7])),
        )
    })
}

/// Replace every scoped address in `text` by the peer's real address.
pub fn reveal(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(PREFIX_TEXT) {
        out.push_str(&rest[..at]);
        let tail = &rest[at..];
        let mut end = tail
            .find(|c: char| !(c.is_ascii_hexdigit() || c == ':'))
            .unwrap_or(tail.len());
        // A message may put a ':' right after the address.
        let real = loop {
            match tail[..end].parse().ok().and_then(unscoped) {
                Some((_, v4)) => break Some(v4),
                None if tail[..end].ends_with(':') => end -= 1,
                None => break None,
            }
        };
        match real {
            Some(v4) => out.push_str(&v4.to_string()),
            None => {
                end = PREFIX_TEXT.len();
                out.push_str(&tail[..end]);
            }
        }
        rest = &tail[end..];
    }
    out.push_str(rest);
    out
}

/// One machine of a tailnet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    /// First label of the MagicDNS name: unique within the tailnet, also
    /// when several machines report the same hostname (`pc`, `pc-1`).
    pub name: String,
    pub hostname: String,
    pub os: String,
    pub ip: Ipv4Addr,
    /// Connected to the coordination server now.
    pub online: bool,
    /// Unix milliseconds; `None` while online or never seen.
    pub last_seen_ms: Option<u64>,
    pub expired: bool,
}

impl Peer {
    /// Phones and TVs run no SSH server: they are listed, never probed.
    pub fn may_have_ssh(&self) -> bool {
        !["ios", "android", "tvos"].contains(&self.os.to_ascii_lowercase().as_str())
    }
}

/// What one `tailscaled` reported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    /// `Running`, `NeedsLogin`, `Stopped`, ...
    pub backend: String,
    /// This computer's name and address in the tailnet.
    pub self_name: Option<String>,
    pub self_ip: Option<Ipv4Addr>,
    /// This computer has a connection to the coordination server.
    pub self_online: bool,
    pub peers: Vec<Peer>,
    /// The tailnet's MagicDNS suffix (`tail1234.ts.net`).
    pub suffix: Option<String>,
    /// Every other machine with its identity, for [`Snapshot::locate`]. Not
    /// reduced to usable, distinct names as `peers` is.
    pub nodes: Vec<Node>,
}

/// How `tailscaled` identifies a machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    /// Stable node ID.
    pub id: String,
    /// Full MagicDNS name, lower case, without a trailing dot.
    pub dns_name: String,
    pub ips: Vec<IpAddr>,
    pub expired: bool,
}

impl Snapshot {
    /// The address of a configured device in this tailnet, or why it must
    /// not be used. `tailscaled` got this list from the coordination server
    /// over an authenticated connection and only lets the named node answer
    /// at its address; the pinned host key is still verified on top.
    pub fn locate(&self, want: &TailscaleRemote) -> Result<Ipv4Addr, String> {
        let suffix = normalize_dns(&want.tailnet);
        match &self.suffix {
            Some(s) if *s == suffix => {}
            Some(s) => {
                return Err(format!(
                    "this computer is in tailnet {}, not {suffix}",
                    crate::printable(s)
                ))
            }
            None => return Err("tailscaled does not say which tailnet it is in".into()),
        }
        let name = normalize_dns(&want.address);
        let ip: Option<IpAddr> = want.address.parse().ok();
        let owners: Vec<&Node> = self
            .nodes
            .iter()
            .filter(|n| match ip {
                Some(ip) => n.ips.contains(&ip),
                None => n.dns_name == name,
            })
            .collect();
        let node = match owners.as_slice() {
            [one] => one,
            [] => return Err(format!("{name} is not a machine of tailnet {suffix}")),
            _ => return Err(format!("{name} belongs to several machines of {suffix}")),
        };
        if want.node_id.as_ref().is_some_and(|id| *id != node.id) {
            return Err(format!(
                "{name} belongs to another machine (node {}) than the configured node_id",
                crate::printable(&node.id)
            ));
        }
        if node.expired {
            return Err(format!("the Tailscale key of {name} has expired"));
        }
        node.ips
            .iter()
            .find_map(|ip| match ip {
                IpAddr::V4(v4) => Some(*v4),
                IpAddr::V6(_) => None,
            })
            .ok_or_else(|| format!("{name} has no IPv4 address"))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawStatus {
    backend_state: String,
    #[serde(rename = "Self", default)]
    me: Option<RawPeer>,
    #[serde(default)]
    peer: Option<BTreeMap<String, RawPeer>>,
    #[serde(rename = "MagicDNSSuffix", default)]
    suffix: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawPeer {
    #[serde(rename = "ID", default)]
    id: String,
    #[serde(default)]
    host_name: String,
    #[serde(rename = "DNSName", default)]
    dns_name: String,
    #[serde(rename = "OS", default)]
    os: String,
    #[serde(rename = "TailscaleIPs", default)]
    ips: Option<Vec<String>>,
    #[serde(default)]
    online: bool,
    #[serde(default)]
    last_seen: Option<String>,
    #[serde(default)]
    expired: bool,
}

impl RawPeer {
    fn ip(&self) -> Option<Ipv4Addr> {
        self.ips.iter().flatten().find_map(|s| s.parse().ok())
    }

    fn name(&self) -> Option<String> {
        let label = self.dns_name.split('.').next().unwrap_or_default();
        let raw = if label.is_empty() {
            &self.host_name
        } else {
            label
        };
        let name: String = raw
            .to_ascii_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .take(63)
            .collect();
        let name = name.trim_matches('-').to_string();
        crate::config::valid_name(&name).then_some(name)
    }
}

/// Parse `tailscale status --json`. Peers without an IPv4 address or a
/// usable name are left out; everything here is untrusted text.
pub fn parse_status(json: &str) -> Result<Snapshot, String> {
    let raw: RawStatus =
        serde_json::from_str(json).map_err(|e| format!("unexpected `tailscale status`: {e}"))?;
    let nodes = raw
        .peer
        .iter()
        .flat_map(BTreeMap::values)
        .map(|p| Node {
            id: p.id.clone(),
            dns_name: normalize_dns(&p.dns_name),
            ips: p.ips.iter().flatten().flat_map(|s| s.parse()).collect(),
            expired: p.expired,
        })
        .collect();
    let mut peers: Vec<Peer> = raw
        .peer
        .unwrap_or_default()
        .into_values()
        .filter_map(|p| {
            Some(Peer {
                name: p.name()?,
                ip: p.ip()?,
                last_seen_ms: p
                    .last_seen
                    .as_deref()
                    .filter(|_| !p.online)
                    .and_then(crate::time::parse_rfc3339_ms),
                hostname: crate::printable(&p.host_name),
                os: crate::printable(&p.os),
                online: p.online,
                expired: p.expired,
            })
        })
        .collect();
    peers.sort_by(|a, b| (&a.name, a.ip).cmp(&(&b.name, b.ip)));
    peers.dedup_by(|a, b| a.name == b.name);
    Ok(Snapshot {
        backend: raw.backend_state,
        self_name: raw.me.as_ref().and_then(RawPeer::name),
        self_ip: raw.me.as_ref().and_then(RawPeer::ip),
        self_online: raw.me.as_ref().is_some_and(|m| m.online),
        peers,
        suffix: raw
            .suffix
            .map(|s| normalize_dns(&s))
            .filter(|s| !s.is_empty()),
        nodes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlapping_addresses_stay_distinct_and_are_revealed() {
        let ip: Ipv4Addr = "100.100.1.1".parse().unwrap();
        let (a, b) = (scoped("personal", ip), scoped("lab2", ip));
        assert_ne!(a, b);
        assert_eq!(unscoped(a), Some((scope("personal"), ip)));
        assert_eq!(unscoped("100.100.1.1".parse().unwrap()), None);
        assert_eq!(unscoped("fd7a:115c:a1e0::1".parse().unwrap()), None);
        assert_eq!(
            reveal(&format!("at {a}: no, [{b}] \"{a}\"")),
            "at 100.100.1.1: no, [100.100.1.1] \"100.100.1.1\""
        );
        for s in ["", "plain", "fd4c:6162:4c6b:", "x fd4c:6162:4c6b:zz é"] {
            assert_eq!(reveal(s), s);
        }
        // An address whose halves are zero still round-trips.
        let z = scoped("x", "100.64.0.0".parse().unwrap());
        assert_eq!(reveal(&z.to_string()), "100.64.0.0");
    }

    /// The gate for `remote.tailscale`: every disagreement refuses.
    #[test]
    fn a_configured_device_is_located_only_when_tailnet_address_and_node_agree() {
        let s = parse_status(
            r#"{"BackendState":"Running","MagicDNSSuffix":"Tail1.ts.net","Peer":{
             "a":{"ID":"nBOX","HostName":"box","DNSName":"box.tail1.ts.net.","TailscaleIPs":["100.64.0.7","fd7a:115c:a1e0::7"],"Online":true},
             "b":{"ID":"nOLD","HostName":"old","DNSName":"old.tail1.ts.net.","TailscaleIPs":["100.64.0.8"],"Expired":true},
             "c":{"ID":"nSHARED","HostName":"box","DNSName":"box.other.ts.net.","TailscaleIPs":["100.64.0.9"]}}}"#,
        )
        .unwrap();
        let at = |address: &str, tailnet: &str, node: Option<&str>| {
            s.locate(&TailscaleRemote {
                address: address.into(),
                tailnet: tailnet.into(),
                node_id: node.map(str::to_string),
            })
        };
        let box_ip = Ok("100.64.0.7".parse().unwrap());
        for a in ["100.64.0.7", "fd7a:115c:a1e0::7", "Box.tail1.ts.net."] {
            assert_eq!(at(a, "tail1.ts.net", Some("nBOX")), box_ip, "{a}");
            assert_eq!(at(a, "tail1.ts.net", None), box_ip, "{a}");
        }
        for (address, tailnet, node, why) in [
            ("100.64.0.7", "tail2.ts.net", "nBOX", "not tail2.ts.net"),
            ("100.64.0.7", "tail1.ts.net", "nEVIL", "another machine"),
            ("100.64.0.6", "tail1.ts.net", "nBOX", "not a machine"),
            ("old.tail1.ts.net", "tail1.ts.net", "nOLD", "expired"),
        ] {
            let e = at(address, tailnet, Some(node)).unwrap_err();
            assert!(e.contains(why), "{e}");
        }
        let mut unknown = s.clone();
        unknown.suffix = None;
        let want = TailscaleRemote {
            address: "100.64.0.7".into(),
            tailnet: "tail1.ts.net".into(),
            node_id: None,
        };
        assert!(unknown.locate(&want).is_err());
        // Two machines that claim one address: neither is used.
        let mut twice = s.clone();
        twice.nodes[2].ips = twice.nodes[0].ips.clone();
        assert!(twice.locate(&want).unwrap_err().contains("several"));
    }

    #[test]
    fn parses_status_and_survives_odd_peers() {
        let s = parse_status(
            r#"{"BackendState":"Running","Self":{"HostName":"me","DNSName":"me.t.ts.net.","TailscaleIPs":["100.64.0.9"],"Online":true},
            "Peer":{
             "a":{"HostName":"PC","DNSName":"pc.t.ts.net.","OS":"linux","TailscaleIPs":["100.64.0.1","fd7a::1"],"Online":true,"LastSeen":"0001-01-01T00:00:00Z"},
             "b":{"HostName":"PC","DNSName":"pc-1.t.ts.net.","OS":"linux","TailscaleIPs":["100.64.0.2"],"Online":false,"LastSeen":"1970-01-02T00:00:00Z"},
             "c":{"HostName":"My Phone","DNSName":"","OS":"iOS","TailscaleIPs":["100.64.0.3"]},
             "d":{"HostName":"no-ip","TailscaleIPs":null}}}"#,
        )
        .unwrap();
        assert_eq!(s.self_name.as_deref(), Some("me"));
        let names: Vec<&str> = s.peers.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["my-phone", "pc", "pc-1"]);
        assert!(!s.peers[0].may_have_ssh() && s.peers[1].may_have_ssh());
        assert_eq!(s.peers[1].last_seen_ms, None);
        assert_eq!(s.peers[2].last_seen_ms, Some(86_400_000));
        let out =
            parse_status(r#"{"BackendState":"NeedsLogin","Self":{"Online":false},"Peer":null}"#);
        assert_eq!(out.unwrap().backend, "NeedsLogin");
        assert!(parse_status("nope").is_err());
    }
}
