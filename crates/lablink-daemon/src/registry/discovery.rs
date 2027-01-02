//! Passive discovery sightings, address hygiene, and scan rate-limiting.

use super::*;

impl Registry {
    // ----------------------------------------------------- passive sightings --

    /// Classify and apply one sighting. `allow_switch` names a device whose
    /// current address is known to be failing right now (monitor failover), so
    /// a matching sighting may move it even before hysteresis marks it offline.
    pub fn observe(
        &mut self,
        obs: &Observation,
        source: &str,
        allow_switch: Option<&str>,
        now: u64,
    ) -> Vec<String> {
        let mut wake = Vec::new();
        let Some(ip) = obs.ip else { return wake };
        if !usable_address(ip) || self.is_local_address(ip) {
            return wake; // link-local v6 needs a scope id; our own addresses are not peers
        }
        // An mDNS/DNS answer (anyone on the network can send one) must not
        // point LabLink's probes at the Internet: a public address is
        // followed only when it is inside a configured network or attached.
        if matches!(source, "mdns" | "dns")
            && !private_address(ip)
            && self.allowlist.network_for(ip).is_none()
            && !self.is_attached_ip(ip)
        {
            tracing::debug!(%ip, source, "ignoring a name answer pointing outside the lab networks");
            return wake;
        }
        // Same address, different link-layer address: possibly a different
        // machine now answers there. Re-verify the host key before trusting it.
        if let Some(mac) = &obs.mac {
            let changed: Vec<String> = self
                .devices
                .values()
                .filter(|d| {
                    // A re-check that is due anyway does not cover this: until
                    // it succeeds a verified device would stay verified, and
                    // it trusts the address it had.
                    d.rec.current_ip == Some(ip)
                        && (!d.identity_recheck || d.identity == IdentityState::Verified)
                        && self.site_engaged(&d.site)
                })
                .filter(|d| {
                    let known: BTreeSet<String> = d
                        .cfg
                        .normalized_macs()
                        .into_iter()
                        .chain(d.rec.learned_macs.iter().cloned())
                        .collect();
                    !known.is_empty() && !known.contains(mac)
                })
                .map(|d| d.id.clone())
                .collect();
            for n in changed {
                let d = self.devices.get_mut(&n).unwrap();
                d.identity_recheck = true;
                // Another machine may hold the address now: the device is
                // not shown as verified until the host proves the pin again.
                if d.identity == IdentityState::Verified {
                    d.identity = IdentityState::Unknown;
                    d.identity_ip = None;
                }
                self.event(
                    Some(&n),
                    "mac_changed",
                    format!(
                        "{ip} now answers with link-layer address {mac}; re-verifying identity"
                    ),
                );
                wake.push(n);
            }
        }
        self.note_key_sightings(obs, now);
        let mut known = self.known_identities(ip);
        if let Some(n) = allow_switch.filter(|n| {
            self.devices
                .get(*n)
                .is_some_and(|d| d.remote_ip() == Some(ip))
        }) {
            known.retain(|k| k.name == n);
        }
        let outcome = classify(obs, &known);
        match outcome {
            MatchOutcome::Matched {
                device,
                signal,
                verified,
            } => {
                self.attach(
                    &device,
                    ip,
                    obs,
                    source,
                    signal,
                    verified,
                    allow_switch == Some(device.as_str()),
                    now,
                    &mut wake,
                );
                if self.discovered.remove(&ip).is_some() {
                    self.removed_discovered.insert(ip);
                }
            }
            MatchOutcome::Provisional { device } => {
                let d = &self.devices[&device];
                let is_current = d.rec.current_ip == Some(ip);
                // Same host as before unless the link-layer address changed.
                let recorded_mac = d
                    .rec
                    .addresses
                    .iter()
                    .find(|a| a.ip == ip)
                    .and_then(|a| a.mac.clone());
                let mac_changed = matches!((&recorded_mac, &obs.mac), (Some(a), Some(b)) if a != b);
                // Released because another host key answered there: that host
                // stays a discovery result until the device proves otherwise.
                let lost = d
                    .released
                    .get(&ip)
                    .is_some_and(|&t| now.saturating_sub(t) < RELEASED_RECHECK_MS);
                if is_current || allow_switch == Some(device.as_str()) {
                    self.attach(
                        &device,
                        ip,
                        obs,
                        source,
                        Signal::HistoricalIp,
                        false,
                        allow_switch == Some(device.as_str()),
                        now,
                        &mut wake,
                    );
                } else if !mac_changed && !lost {
                    let site = self.devices[&device].site.clone();
                    let network_name = self.network_name_for(Some(&site), ip);
                    let iface = self.ifname(ip);
                    let d = self.devices.get_mut(&device).unwrap();
                    touch_address(
                        &mut d.rec,
                        ip,
                        source,
                        obs.mac.clone(),
                        network_name,
                        iface,
                        now,
                    );
                    if self.discovered.remove(&ip).is_some() {
                        self.removed_discovered.insert(ip);
                    }
                } else {
                    self.upsert_discovered(
                        obs,
                        source,
                        Some(if mac_changed {
                            format!("previously used by {device} (link-layer address changed)")
                        } else {
                            format!("previously used by {device} (different host key)")
                        }),
                        now,
                    );
                }
            }
            MatchOutcome::Mismatch { device, signal } => {
                let pins: Vec<String> = self.devices[&device]
                    .pinned_fingerprints()
                    .into_iter()
                    .collect();
                let presented: Vec<&str> = obs
                    .host_keys
                    .iter()
                    .map(|k| k.fingerprint.as_str())
                    .collect();
                let detail = format!(
                    "SECURITY: host at {ip} matches '{device}' by {} but presented host key [{}], pinned [{}]",
                    signal.as_str(),
                    presented.join(", "),
                    pins.join(", ")
                );
                self.set_identity(&device, IdentityState::Mismatch, Some(signal), ip, detail);
                self.upsert_discovered(
                    obs,
                    source,
                    Some(format!("host key mismatch for {device}")),
                    now,
                );
            }
            MatchOutcome::IpReused { previous_owner } => {
                if self.devices[&previous_owner].rec.current_ip == Some(ip) {
                    self.release_ip(
                        &previous_owner,
                        format!("{ip} was reassigned to a host with a different key"),
                    );
                    wake.push(previous_owner.clone());
                }
                self.upsert_discovered(
                    obs,
                    source,
                    Some(format!("previously used by {previous_owner}")),
                    now,
                );
            }
            MatchOutcome::Ambiguous { candidates, reason } => {
                let note = (ip, reason.clone());
                if !self.noted_ambiguity.contains(&note)
                    && self.noted_ambiguity.len() >= MAX_AMBIGUITY_NOTES
                {
                    self.noted_ambiguity.clear();
                }
                if self.noted_ambiguity.insert(note) {
                    self.event(
                        None,
                        "ambiguous",
                        format!(
                            "{ip}: cannot attribute to one device ({}): {reason}",
                            candidates.join(", ")
                        ),
                    );
                }
                self.upsert_discovered(obs, source, Some(format!("ambiguous: {reason}")), now);
            }
            MatchOutcome::Unknown => {
                if self.allowlist.contains(ip)
                    || self.cfg.daemon.passive_unlisted
                    || matches!(source, "scan" | "keyscan")
                {
                    self.upsert_discovered(obs, source, None, now);
                }
            }
        }
        wake
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn attach(
        &mut self,
        name: &str,
        ip: IpAddr,
        obs: &Observation,
        source: &str,
        signal: Signal,
        verified: bool,
        allow_switch: bool,
        now: u64,
        wake: &mut Vec<String>,
    ) {
        let site = self.devices.get(name).map(|d| d.site.clone());
        let network_name = self.network_name_for(site.as_deref(), ip);
        let iface = self.ifname(ip);
        if verified {
            self.fill_pin_blobs(name, &obs.host_keys, now);
        }
        let d = self.devices.get_mut(name).unwrap();
        let is_current = d.rec.current_ip == Some(ip);
        let new_address = !d.rec.addresses.iter().any(|a| a.ip == ip);
        touch_address(
            &mut d.rec,
            ip,
            source,
            obs.mac.clone(),
            network_name,
            iface,
            now,
        );
        if verified && source == "mdns" {
            for n in &obs.names {
                d.rec.mdns_names.insert(normalize_hostname(n));
            }
        }
        if is_current {
            // A sighting with the pinned key re-checks the identity (with a
            // possession proof); it never sets Verified by itself.
            if verified && !(d.identity == IdentityState::Verified && d.identity_ip == Some(ip)) {
                d.identity_recheck = true;
                wake.push(name.to_string());
            }
            return;
        }
        // Keep a healthy current address (multi-homed devices). Move when the
        // caller saw it fail, or when a strong sighting arrives while the
        // current address has started failing. A pinned device verified at
        // its current address is never moved by an unverified name or MAC
        // sighting (both are forgeable) on a single missed probe, and a
        // key-verified sighting always replaces an address whose identity is
        // not verified (e.g. a stranger answering ping at an old address).
        let strong = verified || matches!(signal, Signal::Mac | Signal::Hostname);
        let current_failing = d.net.consecutive_failures > 0;
        let current_verified =
            d.identity == IdentityState::Verified && d.identity_ip == d.rec.current_ip;
        let pinned_and_verified = current_verified && !d.pinned_fingerprints().is_empty();
        let strong_move = strong && current_failing && (verified || !pinned_and_verified);
        let displaces_unverified = verified && !current_verified;
        if d.healthy() && !allow_switch && !strong_move && !displaces_unverified {
            if new_address {
                let cur = d.rec.current_ip.map(|c| c.to_string()).unwrap_or_default();
                self.event(Some(name), "address_seen", format!("also seen at {ip} via {source} (matched by {}); keeping {cur} while it is healthy", signal.as_str()));
                self.mark(name);
            }
            return;
        }
        let old = d.rec.current_ip.replace(ip);
        d.reset_runtime_for_new_ip();
        if signal == Signal::Hostname {
            d.attributed_names = obs.names.clone();
        }
        let msg = match old {
            Some(o) => format!(
                "IP changed {o} -> {ip} (matched by {} via {source})",
                signal.as_str()
            ),
            None => format!(
                "located at {ip} (matched by {} via {source})",
                signal.as_str()
            ),
        };
        self.event(
            Some(name),
            if old.is_some() {
                "ip_changed"
            } else {
                "located"
            },
            msg,
        );
        self.mark(name);
        self.urgent = true;
        wake.push(name.to_string());
        // Nobody else at this site may keep claiming this address.
        let d_site = self.devices[name].site.clone();
        let others: Vec<String> = self
            .devices
            .values()
            .filter(|o| o.id != name && o.rec.current_ip == Some(ip) && o.site == d_site)
            .map(|o| o.id.clone())
            .collect();
        for o in others {
            self.release_ip(&o, format!("{ip} now belongs to '{name}'"));
            wake.push(o);
        }
    }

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
