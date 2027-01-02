//! SSH host-key verification, key proofs, and authentication outcome tracking.

use super::*;

impl Registry {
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

    pub(super) fn fill_pin_blobs(&mut self, name: &str, keys: &[HostKey], now: u64) {
        let Some(d) = self.devices.get_mut(name) else {
            return;
        };
        let mut changed = false;
        for k in keys {
            if let Some(p) = d
                .rec
                .pinned
                .iter_mut()
                .find(|p| p.fingerprint == k.fingerprint)
            {
                if p.public_key.is_none() && k.public_key.is_some() {
                    p.public_key = k.public_key.clone();
                    changed = true;
                }
            } else if d.cfg.host_key_fingerprints.contains(&k.fingerprint) {
                d.rec.pinned.push(PinnedKey {
                    key_type: k.key_type.clone(),
                    fingerprint: k.fingerprint.clone(),
                    public_key: k.public_key.clone(),
                    source: "config".into(),
                    pinned_at_ms: now,
                });
                changed = true;
            }
        }
        if changed {
            self.known_hosts_dirty = true;
            self.mark(name);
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

    /// Apply a host-key scan of `name`'s current address.
    /// Returns devices whose monitors should run now.
    pub fn apply_keys(
        &mut self,
        name: &str,
        ip: IpAddr,
        scanned: Result<Vec<HostKey>, String>,
        user_known: &UserKnown,
        now: u64,
    ) -> Vec<String> {
        let mut wake = Vec::new();
        let Some(d) = self.devices.get_mut(name) else {
            return wake;
        };
        d.last_identity_check_ms = now;
        d.port_opened = false;
        d.identity_recheck = false;
        if d.rec.current_ip != Some(ip) {
            return wake;
        }
        let proven_here = d.identity == IdentityState::Verified
            && d.identity_ip == Some(ip)
            && d.key_proof_due.is_none();
        let keys = match scanned {
            Ok(k) => k,
            Err(e) => {
                d.last_error = Some(format!("host key scan failed: {e}"));
                tracing::debug!(device = name, %ip, error = %e, "host key scan failed");
                return wake;
            }
        };
        d.observed_keys = keys.clone();
        let names = d.attributed_names.clone();
        let obs = Observation {
            ip: Some(ip),
            mac: self.neighbor_mac(ip),
            names,
            host_keys: keys.clone(),
        };
        if self.is_tailnet(&self.devices[name].site) {
            self.pin_from_same_machine(name, &keys, now);
        }
        let own = &self.devices[name];
        let known = if own.on_tailnet() || self.reached_remotely(own) {
            // Its tailnet, or the gateway in it, named this machine. Other
            // sites' devices may share the key or the address.
            vec![own.known_identity()]
        } else {
            self.known_identities(ip)
        };
        let outcome = classify(&obs, &known);
        tracing::debug!(device = name, %ip, ?outcome, "identity classification");
        let fps = || {
            keys.iter()
                .map(|k| k.fingerprint.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        match outcome {
            MatchOutcome::Matched {
                device,
                verified: true,
                ..
            } if device == name => {
                self.fill_pin_blobs(name, &keys, now);
                if !proven_here {
                    // Matching a pin is not enough at a new address: the
                    // monitor asks the host to prove it holds the key.
                    self.devices.get_mut(name).unwrap().key_proof_due = Some(ip);
                    return wake;
                }
                if let Some(mac) = obs.mac.as_deref() {
                    self.learn_mac(name, mac);
                }
                let fp = keys.iter().find(|k| {
                    self.devices[name]
                        .pinned_fingerprints()
                        .contains(&k.fingerprint)
                });
                let detail = format!(
                    "SSH fingerprint verified at {ip} ({})",
                    fp.map(|k| k.fingerprint.as_str()).unwrap_or("?")
                );
                self.set_identity(
                    name,
                    IdentityState::Verified,
                    Some(Signal::Fingerprint),
                    ip,
                    detail,
                );
            }
            MatchOutcome::Matched {
                device: other,
                verified: true,
                ..
            } => {
                // The host at this address is a different known device.
                self.release_ip(
                    name,
                    format!("{ip} now answers with the host key of '{other}'"),
                );
                wake.extend(self.observe(&obs, "keyscan", Some(&other), now));
                wake.push(name.to_string());
            }
            MatchOutcome::Mismatch { device, signal } if device == name => {
                let pins: Vec<String> = self.devices[name]
                    .pinned_fingerprints()
                    .into_iter()
                    .collect();
                let detail = format!(
                    "SECURITY: SSH host key mismatch at {ip} (matched by {}): presented [{}], pinned [{}]. Not accepted automatically; verify the machine, then run `lablink trust {name} --replace`",
                    signal.as_str(),
                    fps(),
                    pins.join(", ")
                );
                self.set_identity(name, IdentityState::Mismatch, Some(signal), ip, detail);
                if keys.len() < 3 {
                    // Maybe a cut-short scan, against a pin without a key
                    // type: still a mismatch, but looked at again soon.
                    let id_interval = self.cfg.daemon.identity_check_interval_s * 1000;
                    let soon = id_interval.min(PARTIAL_KEYSCAN_RECHECK_MS);
                    self.devices.get_mut(name).unwrap().last_identity_check_ms =
                        now.saturating_sub(id_interval).saturating_add(soon);
                }
            }
            MatchOutcome::IpReused { previous_owner } if previous_owner == name => {
                self.release_ip(
                    name,
                    format!(
                        "{ip} was reassigned: it now answers with an unknown host key [{}]",
                        fps()
                    ),
                );
                self.upsert_discovered(
                    &obs,
                    "keyscan",
                    Some(format!("previously used by {name}")),
                    now,
                );
                wake.push(name.to_string());
            }
            MatchOutcome::Matched {
                device,
                verified: false,
                signal,
            } if device == name => {
                self.trust_from_user_known_hosts(name, ip, &keys, user_known, Some(signal), now);
            }
            MatchOutcome::Provisional { device } if device == name => {
                self.trust_from_user_known_hosts(
                    name,
                    ip,
                    &keys,
                    user_known,
                    Some(Signal::HistoricalIp),
                    now,
                );
            }
            other => {
                let detail = format!("identity at {ip} is ambiguous: {other:?}");
                self.devices.get_mut(name).unwrap().last_error = Some(detail.clone());
                self.set_identity(name, IdentityState::Unverified, None, ip, detail);
            }
        }
        wake
    }

    pub(super) fn trust_from_user_known_hosts(
        &mut self,
        name: &str,
        ip: IpAddr,
        keys: &[HostKey],
        user_known: &UserKnown,
        signal: Option<Signal>,
        now: u64,
    ) {
        // A pinned device is verified by its pins only. Here the host showed
        // no key of a pinned type: not a mismatch, not a match. Look again
        // soon instead of waiting for the next regular check.
        let pins = self.devices[name].pinned_fingerprints();
        if !pins.is_empty() {
            let types = |it: &mut dyn Iterator<Item = &String>| {
                let v: BTreeSet<&String> = it.collect();
                v.into_iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let offered = types(&mut keys.iter().map(|k| &k.key_type));
            let d = &self.devices[name];
            let pinned = types(&mut d.rec.pinned.iter().map(|p| &p.key_type));
            let detail = if keys.is_empty() {
                format!("{ip} offered no host key; pinned key not proven")
            } else {
                format!("{ip} offered only host key types that are not pinned ({offered}; pinned: {pinned}); not accepted, checking again")
            };
            let id_interval = self.cfg.daemon.identity_check_interval_s * 1000;
            let soon = id_interval.min(PARTIAL_KEYSCAN_RECHECK_MS);
            self.devices.get_mut(name).unwrap().last_identity_check_ms =
                now.saturating_sub(id_interval).saturating_add(soon);
            self.set_identity(name, IdentityState::Unverified, signal, ip, detail);
            return;
        }
        // Entries keyed by the device's configured names always count. Entries
        // keyed by the bare IP count only when the user tied this address to
        // the device: a configured static IP, or adopting the device at this
        // address (recently). MAC and mDNS/DNS answers do not count: anyone on
        // the network can forge them and point the device at a host whose key
        // the user once accepted for an unrelated reason.
        // With several sites, the same private address (and the same bare
        // name) can be a different machine at each: an entry the user
        // accepted at another site would be imported here. Only an address
        // in a network of this device's site alone can vouch for it.
        let shared = if self.is_tailnet(&self.devices[name].site) {
            None // its scoped address names one machine of one network
        } else {
            self.address_shared_with(&self.devices[name].site, ip)
        };
        if let Some(other) = shared {
            let detail = format!(
                "host key at {ip} is not pinned; ~/.ssh/known_hosts is not consulted because {ip} may be a machine of site '{other}' too; verify it, then run `lablink trust {name} --fingerprint SHA256:...`"
            );
            self.set_identity(name, IdentityState::Unverified, signal, ip, detail);
            return;
        }
        let d = &self.devices[name];
        let recently_adopted = d
            .rec
            .addresses
            .iter()
            .find(|a| a.ip == ip)
            .is_some_and(|a| {
                a.last_adopted_ms > 0
                    && now.saturating_sub(a.last_adopted_ms) <= NAME_EVIDENCE_TTL_MS
            });
        let ip_evidence = d.cfg.expected_ip_addrs().contains(&ip) || recently_adopted;
        let trusted: Vec<&HostKey> = keys
            .iter()
            .filter(|k| {
                user_known
                    .by_name
                    .iter()
                    .any(|u| u.fingerprint == k.fingerprint)
                    || (ip_evidence
                        && user_known
                            .by_ip
                            .iter()
                            .any(|u| u.fingerprint == k.fingerprint))
            })
            .collect();
        if trusted.is_empty() {
            let detail = format!(
                "host key at {ip} is not pinned and not in ~/.ssh/known_hosts ({}); verify it, then run `lablink trust {name} --fingerprint SHA256:...`",
                keys.first().map(|k| k.fingerprint.as_str()).unwrap_or("?")
            );
            self.set_identity(name, IdentityState::Unverified, signal, ip, detail);
            return;
        }
        let d = self.devices.get_mut(name).unwrap();
        for k in &trusted {
            if !d.rec.pinned.iter().any(|p| p.fingerprint == k.fingerprint) {
                d.rec.pinned.push(PinnedKey {
                    key_type: k.key_type.clone(),
                    fingerprint: k.fingerprint.clone(),
                    public_key: k.public_key.clone(),
                    source: "user_known_hosts".into(),
                    pinned_at_ms: now,
                });
            }
        }
        self.known_hosts_dirty = true;
        let fp = trusted[0].fingerprint.clone();
        self.event(
            Some(name),
            "key_pinned",
            format!("pinned host key {fp} (already trusted in ~/.ssh/known_hosts)"),
        );
        self.devices.get_mut(name).unwrap().key_proof_due = Some(ip);
        self.mark(name);
        self.urgent = true;
    }

    /// Another site (by id) where `ip` could also be a machine: any other
    /// site when `ip` is not in one of `site`'s networks, else one whose
    /// networks contain `ip` too. `None` with a single site.
    pub(super) fn address_shared_with(&self, site: &str, ip: IpAddr) -> Option<String> {
        let contains = |s: &lablink_core::config::SiteConfig| {
            s.networks
                .iter()
                .any(|n| lablink_core::net::parse_cidr(&n.cidr).is_ok_and(|c| c.contains(&ip)))
        };
        let own = self
            .cfg
            .sites
            .iter()
            .find(|s| s.id.eq_ignore_ascii_case(site))
            .is_some_and(contains);
        self.cfg
            .sites
            .iter()
            .filter(|s| !s.id.eq_ignore_ascii_case(site))
            .find(|s| !own || contains(s))
            .map(|s| s.id.clone())
    }

    /// The target for a pending host-key possession proof (same addressing
    /// and pinned options as `lablink ssh`, through a gateway if any).
    pub fn key_proof_target(&self, name: &str) -> Option<(IpAddr, Target)> {
        let d = self.devices.get(name)?;
        let ip = d.key_proof_due.filter(|ip| d.rec.current_ip == Some(*ip))?;
        // A device in MISMATCH is asked too: the proof offers no
        // credentials, and it is how the genuine machine clears the stop
        // when it returns with the pinned key.
        let mut r = self
            .resolve_inner(name, d.username(), true, true, false)
            .ok()?;
        r.identity = IdentityState::Unknown;
        let t = Target::from_resolve(&r).ok()?;
        t.host_key_alias.is_some().then_some((ip, t))
    }

    /// A proof was due but cannot run now (for example the gateway is
    /// down): wait for the next identity interval instead of scanning
    /// the host's keys again at every check.
    pub fn key_proof_unavailable(&mut self, name: &str, now: u64) {
        if let Some(d) = self.devices.get_mut(name) {
            if d.key_proof_due.take().is_some() {
                d.last_identity_check_ms = now;
            }
        }
    }

    /// Apply a host-key possession proof (see [`Device::key_proof_due`]).
    pub fn apply_key_proof(&mut self, name: &str, ip: IpAddr, proof: &KeyProof, now: u64) {
        let mac = self.neighbor_mac(ip);
        let Some(d) = self.devices.get_mut(name) else {
            return;
        };
        if d.key_proof_due != Some(ip) || d.rec.current_ip != Some(ip) {
            return;
        }
        d.key_proof_due = None;
        d.last_identity_check_ms = now;
        let pins = d
            .pinned_fingerprints()
            .into_iter()
            .collect::<Vec<_>>()
            .join(", ");
        match proof {
            KeyProof::Proven => {
                d.proven_ms = now;
                self.sites_stale = true;
                if let Some(mac) = mac.as_deref() {
                    self.learn_mac(name, mac);
                }
                self.set_identity(
                    name,
                    IdentityState::Verified,
                    Some(Signal::Fingerprint),
                    ip,
                    format!("SSH fingerprint verified at {ip} ({pins}); the host proved it holds the key"),
                );
            }
            KeyProof::Refused(why) => {
                let detail = format!(
                    "SECURITY: {ip} showed the pinned host key of '{name}' to a scan, but in the possession proof {why}: another machine may be replaying the key. Not accepted; check the device, then `lablink status {name}`"
                );
                self.set_identity(
                    name,
                    IdentityState::Mismatch,
                    Some(Signal::Fingerprint),
                    ip,
                    detail,
                );
            }
            KeyProof::Inconclusive(why) => {
                let detail = format!(
                    "host key at {ip} matches the pin, but the host has not proved it holds the key yet ({why}); trying again shortly"
                );
                // Often a passing local or network failure: a verified device
                // (maybe a gateway) must not stay unusable for a whole
                // identity interval because of one.
                let id_interval = self.cfg.daemon.identity_check_interval_s * 1000;
                let soon = id_interval.min(PARTIAL_KEYSCAN_RECHECK_MS);
                let d = self.devices.get_mut(name).unwrap();
                d.last_identity_check_ms = now.saturating_sub(id_interval).saturating_add(soon);
                d.last_error = Some(detail.clone());
                self.set_identity(
                    name,
                    IdentityState::Unverified,
                    Some(Signal::Fingerprint),
                    ip,
                    detail,
                );
            }
        }
    }

    /// Apply a login check result.
    pub fn apply_auth(
        &mut self,
        name: &str,
        ip: IpAddr,
        username: Option<&str>,
        outcome: &AuthOutcome,
        now: u64,
    ) {
        let Some(d) = self.devices.get_mut(name) else {
            return;
        };
        d.last_auth_check_ms = now;
        d.auth_ip = Some(ip);
        d.port_opened = false;
        d.auth_recheck = false;
        let old = d.auth;
        let who = username.unwrap_or("(ssh config default)");
        let (new, msg) = match outcome {
            AuthOutcome::Ok { hostname } => {
                if let Some(u) = username {
                    d.rec.active_username = Some(u.to_string());
                }
                if let Some(h) = hostname {
                    let n = normalize_hostname(h);
                    if lablink_core::config::valid_hostname(&n) && d.rec.learned_hostnames.insert(n)
                    {
                        self.dirty_devices.insert(name.to_string());
                    }
                }
                (AuthState::Ok, format!("SSH authenticated as {who}"))
            }
            AuthOutcome::Rejected { detail, .. } => (
                AuthState::Failed,
                format!("SSH login as {who} failed: {detail}"),
            ),
            AuthOutcome::Error(e) => (
                AuthState::Unavailable,
                format!("SSH login check failed: {e}"),
            ),
            AuthOutcome::HostKeyChanged => (
                AuthState::Unavailable,
                "SSH login refused: the server presented a host key that does not match the pin; re-verifying its identity now".to_string(),
            ),
        };
        let d = self.devices.get_mut(name).unwrap();
        if matches!(outcome, AuthOutcome::HostKeyChanged) {
            // Do not wait for the periodic identity check: the next round
            // scans the host key and reports a MISMATCH if it changed.
            d.identity_recheck = true;
        }
        d.auth = new;
        if new != AuthState::Ok {
            d.last_error = Some(msg.clone());
        } else if d.identity != IdentityState::Mismatch {
            // A working login supersedes any earlier login failure text.
            d.last_error = None;
        }
        if old != new {
            let kind = if new == AuthState::Ok {
                "auth_ok"
            } else {
                "auth_failed"
            };
            self.event(Some(name), kind, msg);
            self.mark(name);
        }
    }
}

/// The HostKeyAlias LabLink uses for a pinned device.
pub fn host_key_alias(site: &str, name: &str) -> String {
    format!("{ALIAS_PREFIX}{site}.{name}")
}

pub(super) fn key_views(keys: &[HostKey]) -> Vec<KeyView> {
    keys.iter()
        .map(|k| KeyView {
            key_type: k.key_type.clone(),
            fingerprint: k.fingerprint.clone(),
            source: None,
        })
        .collect()
}
