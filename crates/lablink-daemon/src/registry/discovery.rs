//! Unmatched hosts, scan rate-limiting, and address hygiene.

use super::*;

impl Registry {
    pub(super) fn upsert_discovered(
        &mut self,
        obs: &Observation,
        source: &str,
        note: Option<String>,
        now: u64,
    ) {
        let Some(ip) = obs.ip else { return };
        let is_new = !self.discovered.contains_key(&ip);
        if is_new && self.discovered.len() >= MAX_DISCOVERED {
            if let Some(oldest) = self
                .discovered
                .values()
                .min_by_key(|r| r.last_seen_ms)
                .map(|r| r.ip)
            {
                self.discovered.remove(&oldest);
                self.removed_discovered.insert(oldest);
            }
        }
        let r = self
            .discovered
            .entry(ip)
            .or_insert_with(|| DiscoveredRecord {
                ip,
                mac: None,
                hostname: None,
                sources: BTreeSet::new(),
                ssh_port: PortState::Unknown,
                keys: vec![],
                note: None,
                first_seen_ms: now,
                last_seen_ms: now,
                last_tcp_ms: 0,
                last_keyscan_ms: 0,
            });
        let before = r.clone();
        r.last_seen_ms = now;
        r.sources.insert(source.to_string());
        if obs.mac.is_some() {
            // Another machine may answer here now (as for tracked devices,
            // see `mac_changed`): scan it again instead of trusting the
            // previous host's keys until the recheck interval runs out.
            if before.mac.is_some() && before.mac != obs.mac {
                r.last_tcp_ms = 0;
                r.last_keyscan_ms = 0;
            }
            r.mac = obs.mac.clone();
        }
        if let Some(n) = obs.names.first() {
            let n = n.trim_end_matches('.');
            if lablink_core::config::valid_hostname(n) {
                r.hostname = Some(n.to_string());
            }
        }
        if !obs.host_keys.is_empty() {
            r.keys = obs.host_keys.clone();
        }
        if note.is_some() {
            r.note = note;
        }
        // Heartbeat-only refreshes are not worth a disk write.
        let mut cmp = before.clone();
        cmp.last_seen_ms = r.last_seen_ms;
        if is_new || cmp != *r {
            self.dirty_discovered.insert(ip);
            self.removed_discovered.remove(&ip);
        }
        if is_new {
            tracing::debug!(%ip, source, "new unmatched host");
        }
    }

    /// Record an active-scan port result for an unmatched host.
    pub fn record_scan(&mut self, ip: IpAddr, port: PortState, now: u64) {
        if let Some(r) = self.discovered.get_mut(&ip) {
            r.last_tcp_ms = now;
            if r.ssh_port != port {
                r.ssh_port = port;
                self.dirty_discovered.insert(ip);
            }
        }
    }

    pub fn record_keyscan_attempt(&mut self, ip: IpAddr, now: u64) {
        if let Some(r) = self.discovered.get_mut(&ip) {
            r.last_keyscan_ms = now;
        }
    }

    /// IPs are reused between sites. A scan result from the previous place
    /// must not suppress probes for the next ten minutes at the new place.
    pub(super) fn invalidate_scan_memos(&mut self) {
        for (ip, r) in &mut self.discovered {
            r.last_tcp_ms = 0;
            r.last_keyscan_ms = 0;
            self.dirty_discovered.insert(*ip);
        }
    }

    /// Whether `ip` (an unmatched host) is due a TCP/22 check during a scan.
    pub fn scan_tcp_due(&self, ip: IpAddr, now: u64, recheck_ms: u64) -> bool {
        // The device's monitor owns its address, but only while it runs: an
        // AWAY site's last address may now be another site's machine.
        if self
            .devices
            .values()
            .any(|d| d.rec.current_ip == Some(ip) && self.engaged(&d.id))
        {
            return false;
        }
        self.discovered
            .get(&ip)
            .is_none_or(|r| r.last_tcp_ms == 0 || now.saturating_sub(r.last_tcp_ms) >= recheck_ms)
    }

    /// Whether an unmatched host with SSH open should have its keys scanned.
    pub fn scan_keys_due(&self, ip: IpAddr, now: u64, recheck_ms: u64) -> bool {
        self.discovered.get(&ip).is_some_and(|r| {
            r.ssh_port == PortState::Open
                && (r.last_keyscan_ms == 0 || now.saturating_sub(r.last_keyscan_ms) >= recheck_ms)
        })
    }

    /// Unmatched hosts inside `net` with the given port state.
    pub fn discovered_in(&self, net: &ipnet::IpNet) -> Vec<IpAddr> {
        self.discovered
            .keys()
            .filter(|ip| net.contains(*ip))
            .copied()
            .collect()
    }
}

/// RFC 1918 / link-local / CGNAT IPv4, or unique-local / link-local IPv6.
pub(super) fn private_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_link_local()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            (v6.segments()[0] & 0xfe00) == 0xfc00 || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// An address inside a tailnet: a scoped one, or one of the ranges Tailscale
/// assigns from (100.64.0.0/10 and fd7a:115c:a1e0::/48).
pub(super) fn tailscale_address(ip: IpAddr) -> bool {
    lablink_core::tailnet::unscoped(ip).is_some()
        || match ip {
            IpAddr::V4(v4) => u32::from(v4) >> 22 == 0x6440_0000 >> 22,
            IpAddr::V6(v6) => v6.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
        }
}

/// Forget what is only true while a device is being checked.
pub(super) fn park(d: &mut Device) {
    d.net.reset();
    d.port.reset();
    d.auth = AuthState::Unknown;
    d.latency_ms = None;
    if d.identity != IdentityState::Mismatch {
        d.identity = IdentityState::Unknown;
    }
    d.identity_ip = None;
    d.auth_ip = None;
    d.port_opened = false;
    d.auth_recheck = true;
    for s in &mut d.services {
        s.state = ServiceState::Unknown;
    }
}

pub fn usable_address(ip: IpAddr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => !v4.is_broadcast(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) != 0xfe80,
    }
}

pub(super) fn touch_address(
    rec: &mut DeviceRecord,
    ip: IpAddr,
    source: &str,
    mac: Option<String>,
    network_name: Option<String>,
    interface: Option<String>,
    now: u64,
) {
    let adopted = source == "adopt";
    if let Some(a) = rec.addresses.iter_mut().find(|a| a.ip == ip) {
        a.last_seen_ms = now;
        if adopted {
            a.last_adopted_ms = now;
        }
        if mac.is_some() {
            a.mac = mac;
        }
        if interface.is_some() {
            a.interface = interface;
        }
        a.network_name = network_name;
        return;
    }
    rec.addresses.push(AddressRecord {
        ip,
        network_name,
        interface,
        mac,
        source: source.to_string(),
        first_seen_ms: now,
        last_seen_ms: now,
        last_adopted_ms: if adopted { now } else { 0 },
    });
    if rec.addresses.len() > MAX_ADDRESSES {
        let cur = rec.current_ip;
        if let Some(pos) = rec
            .addresses
            .iter()
            .enumerate()
            .filter(|(_, a)| Some(a.ip) != cur)
            .min_by_key(|(_, a)| a.last_seen_ms)
            .map(|(i, _)| i)
        {
            rec.addresses.remove(pos);
        }
    }
}
