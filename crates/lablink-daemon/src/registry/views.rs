//! Read-only status, inspection, discovered-host, and history projections.

use super::*;

impl Registry {
    // -------------------------------------------------------------- views --

    pub fn status(&self, name: &str, now: u64) -> Option<DeviceStatus> {
        let d = self.devices.get(name)?;
        let ip = d.rec.current_ip;
        let ssh_port = if d.cfg.ssh {
            d.port.state
        } else {
            PortState::Disabled
        };
        let ssh_auth = if !d.cfg.ssh || !d.cfg.auth_check {
            AuthState::Disabled
        } else {
            d.auth
        };
        let site_state = self.site_state(&d.site);
        let entry = self.tailnet_entry(d);
        let remote = self.reached_remotely(d) || self.remote_address(d).is_some();
        // Checked like a device of a site you are at.
        let effective = if remote {
            SiteState::Active
        } else {
            site_state
        };
        let input = ColorInput {
            monitoring: d.monitoring(),
            site: effective,
            discovery: d.discovery(),
            network: d.net.state,
            ssh_enabled: d.cfg.ssh,
            auth_check_enabled: d.cfg.ssh && d.cfg.auth_check,
            port: ssh_port,
            auth: ssh_auth,
            identity: d.identity,
        };
        let (color, mut reasons) = compute_color(&input);
        if effective == SiteState::Away && d.identity != IdentityState::Mismatch {
            reasons = vec![format!(
                "site '{}' is away: not checked while you are at {}",
                self.site_name(&d.site),
                match self.active_site_names().as_slice() {
                    [] => "no known site".to_string(),
                    names => names.join(", "),
                }
            )];
        }
        if color != Color::Green
            && d.net.state != NetworkState::Unknown
            && effective != SiteState::Away
        {
            if let Some(e) = &d.last_error {
                if !reasons.iter().any(|r| r == e) && color != Color::Gray {
                    reasons.push(e.clone());
                }
            }
        }
        if self.route_via(d).is_some() && d.net.state == NetworkState::Unknown {
            if let Some(e) = &d.last_error {
                reasons.push(e.clone());
            }
        }
        if let Some(v) = self.tailnets.get(&d.site) {
            if v.state != TailnetState::Connected && d.identity != IdentityState::Mismatch {
                reasons = vec![format!(
                    "{} is not connected on this computer{}",
                    self.site_name(&d.site),
                    v.error
                        .as_ref()
                        .map(|e| format!(": {e}"))
                        .unwrap_or_default()
                )];
            }
        }
        // Lost its address to another host: say so, not "not checked yet".
        if d.rec.current_ip.is_none()
            && matches!(d.net.state, NetworkState::Unknown | NetworkState::Offline)
            && d.discovery() == DiscoveryState::Searching
            && effective != SiteState::Away
            && d.identity != IdentityState::Mismatch
        {
            if let Some((lost, _)) = d.released.iter().max_by_key(|(_, &t)| t) {
                reasons = vec![format!(
                    "searching: its last address {lost} now answers as a different host"
                )];
            }
        }
        if let (Some(Err(e)), None) = (&d.remote, d.rec.current_ip) {
            if color != Color::Green && d.identity != IdentityState::Mismatch {
                reasons.push(format!("no path over Tailscale: {e}"));
            }
        }
        let latency_ms = if d.healthy() { d.latency_ms } else { None };
        // What was true before the tailnet went down is not shown as current.
        let cut_off = self.cut_off(d) && d.identity != IdentityState::Mismatch;
        let (color, network, ssh_port, ssh_auth, identity, latency_ms) = if cut_off {
            let port = match ssh_port {
                PortState::Disabled => PortState::Disabled,
                _ => PortState::Unknown,
            };
            (
                Color::Gray,
                NetworkState::Unknown,
                port,
                AuthState::Unknown,
                IdentityState::Unknown,
                None,
            )
        } else {
            (
                color,
                d.net.state,
                ssh_port,
                ssh_auth,
                d.identity,
                latency_ms,
            )
        };
        Some(DeviceStatus {
            name: d.cfg.name.clone(),
            id: d.id.clone(),
            site: d.site.clone(),
            site_name: self.site_name(&d.site),
            site_state,
            label: d.label(),
            color,
            ip: ip.map(|i| i.to_string()),
            discovery: d.discovery(),
            network,
            ssh_port,
            ssh_auth,
            identity,
            latency_ms,
            last_seen_ms: d.rec.last_seen_ms.map(|t| now.saturating_sub(t)),
            username: d.username(),
            interface: ip.and_then(|i| self.ifname(i)).or_else(|| {
                ip.and_then(|i| {
                    d.rec
                        .addresses
                        .iter()
                        .find(|a| a.ip == i)
                        .and_then(|a| a.interface.clone())
                })
            }),
            network_name: match &entry {
                Some((t, a, _)) if ip == Some(*a) => Some(t.id.clone()),
                _ => ip.and_then(|i| self.network_name_for(Some(&d.site), i)),
            },
            tailnet: match (self.tailnets.get(&d.site), entry) {
                (Some(v), _) => Some(TailnetRoute {
                    name: self.site_name(&d.site),
                    online: v.state == TailnetState::Connected
                        && v.last.as_ref().is_some_and(|l| {
                            l.peers
                                .iter()
                                .any(|p| p.name == d.cfg.name && p.online && !p.expired)
                        }),
                }),
                // At its site it is a device of the site, whatever its
                // tailnet does.
                (None, Some((t, _, _))) if site_state == SiteState::Away => Some(TailnetRoute {
                    name: t.name.clone(),
                    online: remote,
                }),
                _ if self.reached_remotely(d) => Some(TailnetRoute {
                    name: "Tailscale".into(),
                    online: true,
                }),
                _ => None,
            },
            via: self
                .route_via(d)
                .map(|_| d.cfg.via.clone().unwrap_or_default()),
            monitoring: d.monitoring(),
            reasons,
            services: d
                .services
                .iter()
                .map(|s| ServiceStatus {
                    name: s.check.name().to_string(),
                    state: s.state,
                    detail: s.detail.clone(),
                    checked_ms_ago: (s.last_run_ms > 0).then(|| now.saturating_sub(s.last_run_ms)),
                })
                .collect(),
            profile: d.profile(),
            capabilities: lablink_core::profile::capabilities(
                d.cfg.ssh,
                d.profile(),
                &d.cfg.capabilities,
                self.devices
                    .values()
                    .any(|o| o.site == d.site && o.cfg.via.as_deref() == Some(d.cfg.name.as_str())),
            ),
        })
    }

    pub fn status_all(&self, now: u64) -> Vec<DeviceStatus> {
        self.devices
            .values()
            .filter(|d| !self.is_tailnet(&d.site))
            .filter_map(|d| self.status(&d.id, now))
            .collect()
    }

    /// Device ids in a scope: one site, every site, or (default) the sites
    /// that are not AWAY. A tailnet's machines are listed only when that
    /// tailnet is named: what scripts and `doctor` see without naming one
    /// does not change when a machine is enrolled somewhere.
    pub fn ids_in_scope(&self, site: Option<&str>, all: bool) -> Result<Vec<String>, ApiError> {
        if let Some(s) = site {
            let named = self
                .cfg
                .site(s)
                .map(|x| x.id.clone())
                .or_else(|| self.cfg.tailnet(s).map(|t| t.id.clone()));
            let id = named.ok_or_else(|| {
                ApiError::new(
                    ErrorCode::DeviceNotFound,
                    format!("unknown site '{s}' (see `lablink sites`)"),
                )
            })?;
            return Ok(self
                .devices
                .values()
                .filter(|d| d.site == id)
                .map(|d| d.id.clone())
                .collect());
        }
        Ok(self
            .devices
            .values()
            .filter(|d| !self.is_tailnet(&d.site))
            .filter(|d| all || self.site_engaged(&d.site) || self.reached_remotely(d))
            .map(|d| d.id.clone())
            .collect())
    }

    /// Display names of the ACTIVE sites.
    pub fn active_site_names(&self) -> Vec<String> {
        self.cfg
            .sites
            .iter()
            .filter(|s| self.site_state(&s.id) == SiteState::Active)
            .map(|s| s.name.clone())
            .collect()
    }

    pub fn inspect(&self, name: &str, now: u64) -> Result<DeviceDetail, ApiError> {
        let name = self.require(name)?;
        let d = &self.devices[&name];
        let status = self.status(&name, now).expect("exists");
        let key_view = |p: &PinnedKey| KeyView {
            key_type: p.key_type.clone(),
            fingerprint: p.fingerprint.clone(),
            source: Some(p.source.clone()),
        };
        let mut pinned: Vec<KeyView> = d.rec.pinned.iter().map(key_view).collect();
        for f in &d.cfg.host_key_fingerprints {
            if !pinned.iter().any(|k| &k.fingerprint == f) {
                pinned.push(KeyView {
                    key_type: "unknown".into(),
                    fingerprint: f.clone(),
                    source: Some("config".into()),
                });
            }
        }
        let mut addresses: Vec<AddressView> = d
            .rec
            .addresses
            .iter()
            .map(|a| AddressView {
                ip: a.ip.to_string(),
                current: Some(a.ip) == d.rec.current_ip,
                network_name: a.network_name.clone(),
                interface: a.interface.clone(),
                mac: a.mac.clone(),
                source: a.source.clone(),
                first_seen_ms_ago: now.saturating_sub(a.first_seen_ms),
                last_seen_ms_ago: now.saturating_sub(a.last_seen_ms),
            })
            .collect();
        addresses.sort_by_key(|a| (!a.current, a.last_seen_ms_ago));
        let mine: Vec<&HistoryEvent> = self
            .ring
            .iter()
            .filter(|e| e.device.as_deref() == Some(name.as_str()))
            .collect();
        let recent_events: Vec<HistoryEvent> = mine[mine.len().saturating_sub(20)..]
            .iter()
            .map(|e| (*e).clone())
            .collect();
        Ok(DeviceDetail {
            schema_version: SCHEMA_VERSION,
            status,
            configured: d.configured,
            aliases: d.cfg.aliases.clone(),
            usernames: d.cfg.usernames.clone(),
            active_username: d.rec.active_username.clone(),
            ssh_host: d.ssh_host(self.cfg.sites.len() > 1),
            ssh_port: d.cfg.ssh_port,
            hostnames: d.cfg.hostnames.clone(),
            learned_hostnames: d.rec.learned_hostnames.iter().cloned().collect(),
            mdns_names: d.rec.mdns_names.iter().cloned().collect(),
            macs: d
                .cfg
                .normalized_macs()
                .into_iter()
                .chain(d.rec.learned_macs.iter().cloned())
                .collect(),
            pinned_keys: pinned,
            observed_keys: d
                .observed_keys
                .iter()
                .map(|k| KeyView {
                    key_type: k.key_type.clone(),
                    fingerprint: k.fingerprint.clone(),
                    source: None,
                })
                .collect(),
            expected_ips: d.cfg.expected_ips.clone(),
            addresses,
            identity_signal: d.identity_signal.map(|s| s.as_str().to_string()),
            consecutive_failures: d.net.consecutive_failures,
            last_error: d.last_error.clone(),
            notes: d
                .rec
                .overrides
                .notes
                .clone()
                .or_else(|| d.cfg.notes.clone()),
            recent_events,
            overrides: OverridesView {
                label: d.rec.overrides.label.clone(),
                username: d.rec.overrides.username.clone(),
                monitoring: d.rec.overrides.monitoring,
                profile: d.rec.overrides.profile,
                ssh: d.rec.overrides.ssh,
            },
        })
    }

    pub fn discovered_view(&self, now: u64) -> Vec<DiscoveredHost> {
        let mut v: Vec<DiscoveredHost> = self
            .discovered
            .values()
            .map(|r| DiscoveredHost {
                ip: r.ip.to_string(),
                site: self
                    .allowlist
                    .network_for_sites(r.ip, &self.engaged_sites())
                    .map(|n| n.site.clone()),
                mac: r.mac.clone(),
                hostname: r.hostname.clone(),
                network_name: self.network_name_for(None, r.ip),
                interface: self.ifname(r.ip),
                sources: r.sources.iter().cloned().collect(),
                ssh_port: r.ssh_port,
                fingerprints: r.keys.iter().map(|k| k.fingerprint.clone()).collect(),
                matched_device: None,
                note: r.note.clone(),
                first_seen_ms_ago: now.saturating_sub(r.first_seen_ms),
                last_seen_ms_ago: now.saturating_sub(r.last_seen_ms),
            })
            .collect();
        v.sort_by_key(|h| h.ip.parse::<IpAddr>().ok());
        v
    }

    /// History from the in-memory ring. `None` when the ring may not hold
    /// enough events and the caller should query the store.
    pub fn history(&self, device: Option<&str>, limit: usize) -> Option<Vec<HistoryEvent>> {
        let matching: Vec<&HistoryEvent> = self
            .ring
            .iter()
            .filter(|e| device.is_none() || e.device.as_deref() == device)
            .collect();
        if matching.len() < limit && self.ring.len() >= EVENT_RING {
            return None;
        }
        Some(
            matching
                .into_iter()
                .rev()
                .take(limit)
                .rev()
                .cloned()
                .collect(),
        )
    }
}
