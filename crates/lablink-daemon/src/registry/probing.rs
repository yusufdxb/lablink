//! Probe scheduling, hysteresis transitions, follow-up actions, and service checks.

use super::*;

impl Registry {
    // ------------------------------------------------------------ planning --

    pub fn plan(&self, name: &str, now: u64) -> Option<CheckPlan> {
        let d = self.devices.get(name)?;
        if !d.monitoring() || !self.device_engaged(d) {
            return None;
        }
        let mut candidates: Vec<IpAddr> = Vec::new();
        let mut push = |ip: IpAddr| {
            if !candidates.contains(&ip) {
                candidates.push(ip);
            }
        };
        if let Some(ip) = d.rec.current_ip {
            push(ip);
        }
        let lost_recently = |ip: &IpAddr| {
            d.released
                .get(ip)
                .is_some_and(|&t| now.saturating_sub(t) < RELEASED_RECHECK_MS)
        };
        for ip in d.cfg.expected_ip_addrs() {
            if !lost_recently(&ip) {
                push(ip);
            }
        }
        let mut recent: Vec<&AddressRecord> = d.rec.addresses.iter().collect();
        recent.sort_by_key(|a| std::cmp::Reverse(a.last_seen_ms));
        for a in recent.into_iter().take(4) {
            if !lost_recently(&a.ip) {
                push(a.ip);
            }
        }
        let resolve_due =
            now.saturating_sub(d.last_resolve_ms) >= self.cfg.daemon.resolve_interval_s * 1000;
        let hostnames_to_resolve =
            if (!d.healthy() && resolve_due) || (candidates.is_empty() && d.last_resolve_ms == 0) {
                d.cfg.hostnames.clone()
            } else {
                Vec::new()
            };
        let port_check_due = d.cfg.ssh
            && (d.port.state == PortState::Unknown
                || d.net.state != NetworkState::Online
                || now.saturating_sub(d.last_port_check_ms)
                    >= self.cfg.daemon.port_check_interval_s * 1000);
        let icmp_usable = self.cfg.daemon.icmp && d.icmp_misses_while_up < 3;
        // The tailnet is for when nothing answers on a local network.
        if d.remote.is_some() {
            let here = self.site_engaged(&d.site);
            candidates.retain(|ip| d.may_use(*ip) && (here || tailscale_address(*ip)));
            if let Some(ip) = d.remote_ip().filter(|ip| !candidates.contains(ip)) {
                candidates.truncate(MAX_LOCAL_CANDIDATES);
                candidates.push(ip);
            }
        }
        // Behind a gateway and not directly attached: only the expected
        // addresses, checked from the gateway, never probed from here.
        let via = self.route_via(d);
        let (candidates, hostnames_to_resolve) = if via.is_some() {
            (d.cfg.expected_ip_addrs(), Vec::new())
        } else if let Some(ip) = self.remote_address(d) {
            (vec![ip], Vec::new())
        } else {
            (candidates, hostnames_to_resolve)
        };
        Some(CheckPlan {
            name: name.to_string(),
            via,
            candidates,
            hostnames_to_resolve,
            ssh: d.cfg.ssh,
            port: d.cfg.ssh_port,
            port_check_due,
            icmp_usable,
        })
    }

    pub fn note_resolved(&mut self, name: &str, now: u64) {
        if let Some(d) = self.devices.get_mut(name) {
            d.last_resolve_ms = now;
        }
    }

    /// Seconds until this device's next scheduled check.
    pub fn next_interval_s(&self, name: &str) -> u64 {
        let mut base = self.cfg.daemon.check_interval_s;
        match self.devices.get(name) {
            Some(d) if self.route_via(d).is_some() => {
                base = base.max(self.cfg.daemon.via_check_interval_s);
                lablink_core::health::next_interval_s(
                    d.net.state,
                    d.net.consecutive_failures,
                    base,
                    self.cfg.daemon.offline_backoff_max_s.max(base),
                )
            }
            // Slow only while healthy: an outage is confirmed at the normal pace.
            Some(d)
                if (self.is_tailnet(&d.site) || d.on_tailnet() || self.remote.contains(&d.id))
                    && base >= 5
                    && d.net.consecutive_failures == 0 =>
            {
                base = base.max(TAILNET_CHECK_INTERVAL_S);
                lablink_core::health::next_interval_s(
                    d.net.state,
                    d.net.consecutive_failures,
                    base,
                    self.cfg.daemon.offline_backoff_max_s.max(base),
                )
            }
            Some(d) => lablink_core::health::next_interval_s(
                d.net.state,
                d.net.consecutive_failures,
                base,
                self.cfg.daemon.offline_backoff_max_s,
            ),
            None => base,
        }
    }

    // -------------------------------------------------------- probe result --

    /// Apply a liveness/port probe result for `name`.
    pub fn apply_probe(&mut self, name: &str, r: &ProbeReport, now: u64) {
        let th = self.th;
        let site = self.devices.get(name).map(|d| d.site.clone());
        let network_name = self.network_name_for(site.as_deref(), r.ip);
        let iface = self.ifname(r.ip);
        let mac = self.neighbor_mac(r.ip);
        let Some(d) = self.devices.get_mut(name) else {
            return;
        };
        let mut events: Vec<(&str, String)> = Vec::new();
        d.last_check_ms = now;
        let how = match (&d.cfg.via, r.method) {
            (Some(gw), "via-gateway") => format!("through {gw}"),
            _ => r.method.to_string(),
        };

        if d.rec.current_ip.is_none() {
            if !r.up {
                // Never located: just count failures (no events).
                d.net.observe(false, &th);
                return;
            }
            d.rec.current_ip = Some(r.ip);
            events.push(("located", format!("located at {} ({how})", r.ip)));
            self.urgent = true;
        } else if d.rec.current_ip != Some(r.ip) {
            return; // stale result for an address we already moved away from
        }

        match r.icmp_answered {
            Some(true) => {
                d.icmp_answered = true;
                d.icmp_misses_while_up = 0;
            }
            Some(false) if r.up && !d.icmp_answered => {
                d.icmp_misses_while_up = d.icmp_misses_while_up.saturating_add(1)
            }
            _ => {}
        }

        let prev_net = d.net.state;
        if let Some(t) = d.net.observe(r.up, &th) {
            let msg = match (t.from, t.to) {
                (NetworkState::Unknown, NetworkState::Online) => format!(
                    "online at {} ({how}, {} ms)",
                    r.ip,
                    r.rtt.map(ms).unwrap_or(0)
                ),
                (NetworkState::Offline, NetworkState::Online) => {
                    format!("recovered at {} after confirmed checks", r.ip)
                }
                (NetworkState::Degraded, NetworkState::Online) => {
                    format!("reachability recovered at {}", r.ip)
                }
                (_, NetworkState::Degraded) => format!(
                    "reachability degraded: {} consecutive failed checks ({})",
                    d.net.consecutive_failures,
                    r.detail.clone().unwrap_or_else(|| "no answer".into())
                ),
                (_, NetworkState::Offline) => format!(
                    "offline: {} consecutive failed checks at {} ({})",
                    d.net.consecutive_failures,
                    r.ip,
                    r.detail.clone().unwrap_or_else(|| "no answer".into())
                ),
                (a, b) => format!("network {a:?} -> {b:?}"),
            };
            let kind = match t.to {
                NetworkState::Online => "network_online",
                NetworkState::Degraded => "network_degraded",
                NetworkState::Offline => "network_offline",
                NetworkState::Unknown => "network_unknown",
            };
            events.push((kind, msg));
        }
        if r.up {
            if d.identity != IdentityState::Mismatch && d.auth != AuthState::Failed {
                d.last_error = None; // recovered: do not show a stale error
            }
            d.rec.first_seen_ms.get_or_insert(now);
            d.rec.last_seen_ms = Some(now);
            d.latency_ms = r.rtt.map(ms);
            touch_address(&mut d.rec, r.ip, "probe", mac, network_name, iface, now);
            if now.saturating_sub(d.persisted_last_seen_ms) >= LAST_SEEN_PERSIST_MS {
                d.persisted_last_seen_ms = now;
                self.dirty_devices.insert(name.to_string());
            }
        } else {
            d.last_error = r.detail.clone();
        }
        if let Some(p) = r.port {
            d.last_port_check_ms = now;
            if let Some(t) = d.port.observe(p, &th) {
                let port = d.cfg.ssh_port;
                let msg = match t.to {
                    PortState::Open => format!("TCP/{port} became reachable"),
                    PortState::Closed => format!("TCP/{port} closed (connection refused)"),
                    PortState::Filtered => format!("TCP/{port} not answering"),
                    s => format!("TCP/{port} {s:?}"),
                };
                if t.to == PortState::Open {
                    d.port_opened = true;
                    d.auth_recheck = true;
                }
                // Port noise while the host itself is down adds nothing.
                if r.up || t.to == PortState::Open {
                    events.push(("ssh_port", msg));
                }
            }
        }
        if d.net.state == NetworkState::Offline && prev_net != NetworkState::Offline {
            d.auth = AuthState::Unknown;
            // An offline host is not "accepting SSH connections": forget the
            // last port result (an offline host is often not port-probed at
            // all), so it is checked again when the host comes back.
            d.port.reset();
        }
        let changed = !events.is_empty();
        for (k, m) in events {
            self.event(Some(name), k, m);
        }
        if changed {
            self.mark(name);
            self.sites_stale = true;
        }
    }

    /// SSH work due now: host-key verification and/or a login check.
    pub fn follow_up(&mut self, name: &str, now: u64) -> FollowUp {
        let mut f = FollowUp::default();
        let id_interval = self.cfg.daemon.identity_check_interval_s * 1000;
        let auth_interval = self.cfg.daemon.auth_check_interval_s * 1000;
        let Some(d) = self.devices.get(name) else {
            return f;
        };
        let Some(ip) = d.rec.current_ip else { return f };
        if !d.cfg.ssh || d.port.state != PortState::Open || !d.healthy() {
            return f;
        }
        let id_due = d.identity == IdentityState::Unknown
            || d.key_proof_due.is_some()
            || d.identity_recheck
            || d.identity_ip != Some(ip)
            || d.port_opened
            || now.saturating_sub(d.last_identity_check_ms) >= id_interval;
        if id_due {
            f.keyscan = Some((ip, d.cfg.ssh_port));
            return f; // auth runs after identity is (re)established
        }
        let auth_due = d.cfg.auth_check
            && d.identity == IdentityState::Verified
            && (matches!(d.auth, AuthState::Unknown | AuthState::Unavailable)
                || d.auth_ip != Some(ip)
                || d.auth_recheck
                || (auth_interval > 0
                    && now.saturating_sub(d.last_auth_check_ms) >= auth_interval));
        if auth_due {
            let users = d.auth_usernames();
            for u in users {
                if let Ok(t) = self.target_for(name, u) {
                    f.auth.push(t);
                }
            }
        }
        f
    }
}

impl Registry {
    /// Service checks due now. Only for devices whose host key is verified and
    /// whose SSH login works: a service check never authenticates to a host
    /// LabLink has not identified.
    pub fn services_due(
        &self,
        name: &str,
        now: u64,
    ) -> Vec<(usize, std::sync::Arc<dyn crate::services::ServiceCheck>)> {
        let Some(d) = self.devices.get(name) else {
            return Vec::new();
        };
        if d.services.is_empty()
            || !d.healthy()
            || d.identity != IdentityState::Verified
            || d.auth != AuthState::Ok
        {
            return Vec::new();
        }
        d.services
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                s.last_run_ms == 0 || now.saturating_sub(s.last_run_ms) >= ms(s.check.interval())
            })
            .map(|(i, s)| (i, s.check.clone()))
            .collect()
    }

    /// Record a service-check result; transitions become history events.
    pub fn apply_service(
        &mut self,
        name: &str,
        idx: usize,
        r: &crate::services::ServiceResult,
        now: u64,
    ) {
        let Some(d) = self.devices.get_mut(name) else {
            return;
        };
        let Some(s) = d.services.get_mut(idx) else {
            return;
        };
        let old = s.state;
        s.state = r.state;
        s.detail = r.detail.clone();
        s.last_run_ms = now;
        if old != r.state {
            let svc = s.check.name().to_string();
            let detail = r
                .detail
                .clone()
                .map(|x| format!(" ({x})"))
                .unwrap_or_default();
            self.event(
                Some(name),
                "service",
                format!("service {svc}: {old:?} -> {:?}{detail}", r.state).to_lowercase(),
            );
        }
    }
}
