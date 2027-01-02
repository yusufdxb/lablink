//! Matching sightings to devices and the identity state that follows.

use super::*;

impl Registry {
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
    fn attach(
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

    /// Identities to match sightings against: devices of engaged sites only,
    /// so an address reused at another site is never attributed to an AWAY
    /// site's device. A tailnet's machines are matched only at that
    /// tailnet's addresses, so the same machine (same host key) on two
    /// networks is two devices, never an ambiguity.
    pub(super) fn known_identities(&self, ip: IpAddr) -> Vec<KnownIdentity> {
        let scope = lablink_core::tailnet::unscoped(ip).map(|(s, _)| s);
        self.devices
            .values()
            .filter(|d| {
                self.site_engaged(&d.site)
                    || d.remote_ip() == Some(ip)
                    || self.remote_address(d) == Some(ip)
            })
            .filter(|d| match scope {
                Some(s) => lablink_core::tailnet::scope(&d.site) == s || d.remote_ip() == Some(ip),
                None => !self.is_tailnet(&d.site),
            })
            .map(Device::known_identity)
            .collect()
    }

    // ------------------------------------------------------------ identity --

    pub(super) fn set_identity(
        &mut self,
        name: &str,
        new: IdentityState,
        signal: Option<Signal>,
        ip: IpAddr,
        detail: String,
    ) {
        let Some(d) = self.devices.get_mut(name) else {
            return;
        };
        let old = d.identity;
        d.identity = new;
        d.identity_signal = signal;
        d.identity_ip = Some(ip);
        let finding = (new == IdentityState::Mismatch).then(|| detail.clone());
        if new == IdentityState::Mismatch {
            d.last_error = Some(detail.clone());
            d.auth = AuthState::Unavailable;
        }
        if d.rec.mismatch != finding {
            d.rec.mismatch = finding;
            self.mark(name);
        }
        if old != new {
            self.sites_stale = true;
            let kind = match new {
                IdentityState::Verified => "identity_verified",
                IdentityState::Unverified => "identity_unverified",
                IdentityState::Mismatch => "identity_mismatch",
                IdentityState::Unknown => "identity_unknown",
            };
            if new == IdentityState::Mismatch {
                tracing::warn!(device = name, %ip, "{detail}");
            }
            self.event(Some(name), kind, detail);
            self.mark(name);
            self.urgent = true;
        }
    }

    pub(super) fn learn_mac(&mut self, name: &str, mac: &str) {
        let configured = self
            .devices
            .get(name)
            .is_some_and(|d| d.cfg.normalized_macs().iter().any(|m| m == mac));
        if configured {
            return;
        }
        // A MAC belongs to one device: move it if a USB NIC changed hosts.
        let others: Vec<String> = self
            .devices
            .values()
            .filter(|d| d.id != name && d.rec.learned_macs.contains(mac))
            .map(|d| d.id.clone())
            .collect();
        for o in others {
            self.devices
                .get_mut(&o)
                .unwrap()
                .rec
                .learned_macs
                .remove(mac);
            self.mark(&o);
        }
        let d = self.devices.get_mut(name).unwrap();
        if d.rec.learned_macs.insert(mac.to_string()) {
            self.event(Some(name), "mac_learned", format!("learned MAC {mac}"));
            self.mark(name);
        }
    }

    /// Clear `name`'s current address because another host now has it.
    pub(super) fn release_ip(&mut self, name: &str, why: String) -> bool {
        let Some(d) = self.devices.get_mut(name) else {
            return false;
        };
        let Some(ip) = d.rec.current_ip else {
            return false;
        };
        d.released.insert(ip, lablink_core::time::now_ms());
        d.rec.current_ip = None;
        d.net.reset();
        // A MISMATCH stays visible until a pinned key is verified again or the
        // user runs `lablink trust --replace`; losing the address must not
        // clear it (reset_runtime_for_new_ip keeps it too).
        d.reset_runtime_for_new_ip();
        self.event(Some(name), "ip_released", why);
        self.mark(name);
        self.urgent = true;
        true
    }
}
