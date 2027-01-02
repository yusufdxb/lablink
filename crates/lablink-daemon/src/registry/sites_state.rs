//! Multi-site detection, engagement state, and mode switching.

use super::*;

impl Registry {
    /// LabLink works with the devices of this site now (ACTIVE, or not yet
    /// confirmed); AWAY sites are left alone.
    pub fn site_engaged(&self, site: &str) -> bool {
        self.site_state(site) != SiteState::Away
    }

    pub fn site_state(&self, site: &str) -> SiteState {
        if let Some(v) = self.tailnets.get(site) {
            // While the tailnet itself is down, its unreachable machines are
            // not failures of those machines.
            return match v.state {
                TailnetState::Connected => SiteState::Active,
                _ => SiteState::Unknown,
            };
        }
        self.decisions
            .get(site)
            .map(|d| d.state)
            .unwrap_or(SiteState::Unknown)
    }

    /// Ids of the sites that are not AWAY.
    pub fn engaged_sites(&self) -> Vec<String> {
        self.cfg
            .sites
            .iter()
            .filter(|s| self.site_engaged(&s.id))
            .map(|s| s.id.clone())
            .collect()
    }

    /// Restore the site mode and learned gateway signatures from the cache.
    pub fn restore_sites(&mut self, mode: Option<&str>, learned: Option<&str>) {
        if let Some(m) = mode.and_then(|m| serde_json::from_str::<SiteMode>(m).ok()) {
            match &m {
                SiteMode::Manual(s) if self.cfg.site(s).is_none() => {
                    self.event(
                        None,
                        "site_mode",
                        format!("site '{s}' chosen earlier no longer exists; back to automatic site detection"),
                    );
                    self.sites_dirty = true;
                }
                _ => self.mode = m,
            }
        }
        if let Some(l) = learned
            .and_then(|l| serde_json::from_str::<BTreeMap<String, Vec<(String, String)>>>(l).ok())
        {
            self.learned_gateways = l
                .into_iter()
                .filter(|(site, _)| self.cfg.site(site).is_some())
                .collect();
        }
        self.sites_stale = true;
    }

    /// Local, non-secret signals from the latest snapshot.
    fn local_signals(&self) -> sites::LocalSignals {
        let Some(snap) = self.snapshot.as_ref() else {
            return Default::default();
        };
        sites::LocalSignals {
            attached: snap
                .interfaces
                .iter()
                .filter(|i| i.up && !i.loopback)
                .flat_map(|i| {
                    i.addrs.iter().map(|a| sites::Attached {
                        interface: i.name.clone(),
                        net: a.trunc(),
                    })
                })
                .collect(),
            gateways: snap
                .gateways
                .iter()
                .map(|(iface, ip)| sites::Gateway {
                    interface: iface.clone(),
                    ip: *ip,
                    mac: self
                        .neighbors
                        .get(ip)
                        .map(|(m, _)| m.clone())
                        .or_else(|| snap.neighbor_mac(*ip).and_then(normalize_mac)),
                })
                .collect(),
            ssids: snap.ssids.clone(),
            neighbor_macs: self.neighbors.values().map(|(m, _)| m.clone()).collect(),
        }
    }

    fn knowledge(&self, site: &str) -> sites::SiteKnowledge {
        sites::SiteKnowledge {
            learned_gateway_macs: self.learned_gateways.get(site).cloned().unwrap_or_default(),
            device_macs: self
                .devices
                .values()
                .filter(|d| d.site == site)
                .flat_map(|d| {
                    d.cfg
                        .normalized_macs()
                        .into_iter()
                        .chain(d.rec.learned_macs.iter().cloned())
                        .map(|m| (d.id.clone(), m))
                        .collect::<Vec<_>>()
                })
                .collect(),
        }
    }

    /// Devices that proved their identity with a pinned host key on a
    /// directly attached network: verified now, or seen recently while their
    /// site was not engaged.
    fn key_evidence(&self, now: u64) -> Vec<KeySighting> {
        let mut v: Vec<KeySighting> = self
            .devices
            .values()
            .filter(|d| {
                d.identity == IdentityState::Verified
                    && d.proven_ms >= self.gateways_since_ms
                    && d.healthy()
                    && self.route_via(d).is_none()
                    && d.rec.current_ip.is_some_and(|ip| self.is_attached_ip(ip))
            })
            .map(|d| KeySighting {
                site: d.site.clone(),
                device: d.id.clone(),
                ip: d.rec.current_ip.expect("filtered"),
            })
            .collect();
        for (id, (ip, ts)) in &self.key_sightings {
            if now.saturating_sub(*ts) <= KEY_SIGHTING_TTL_MS
                && *ts >= self.gateways_since_ms
                && self.is_attached_ip(*ip)
            {
                if let Some(d) = self.devices.get(id) {
                    v.push(KeySighting {
                        site: d.site.clone(),
                        device: id.clone(),
                        ip: *ip,
                    });
                }
            }
        }
        v
    }

    /// Remember pinned host keys presented by devices of sites that are not
    /// engaged (they are evidence for that site; nothing is attached).
    pub(super) fn note_key_sightings(&mut self, obs: &Observation, now: u64) {
        let Some(ip) = obs.ip else { return };
        // A key seen through a tailnet says nothing about where we are.
        if obs.host_keys.is_empty() || tailscale_address(ip) {
            return;
        }
        let hits: Vec<String> = self
            .devices
            .values()
            .filter(|d| !self.site_engaged(&d.site))
            .filter(|d| {
                let pins = d.pinned_fingerprints();
                obs.host_keys.iter().any(|k| pins.contains(&k.fingerprint))
            })
            .map(|d| d.id.clone())
            .collect();
        for id in hits {
            self.key_sightings.insert(id, (ip, now));
            self.sites_stale = true;
        }
    }

    /// Re-evaluate which site the user is at, if anything changed since the
    /// last evaluation. Returns devices whose monitors should run now.
    pub fn refresh_sites_if_stale(&mut self, now: u64) -> Vec<String> {
        if !self.sites_stale {
            return Vec::new();
        }
        self.refresh_sites(now)
    }

    /// Re-evaluate which site the user is at. Never changes trust: pins,
    /// identities and adoption are untouched; only probing and reporting
    /// follow the decision.
    pub fn refresh_sites(&mut self, now: u64) -> Vec<String> {
        self.sites_stale = false;
        self.key_sightings
            .retain(|_, (_, ts)| now.saturating_sub(*ts) <= KEY_SIGHTING_TTL_MS);
        let signals = self.local_signals();
        self.note_gateways(&signals, now);
        let keys = self.key_evidence(now);
        let assessments: Vec<sites::Assessment> = self
            .cfg
            .sites
            .iter()
            .map(|s| sites::assess(s, &self.knowledge(&s.id), &signals, &keys))
            .collect();
        let decisions = sites::decide(&self.cfg.sites, &assessments, &self.mode);
        let old_scan_sites: BTreeSet<&str> = self
            .decisions
            .values()
            .filter(|d| d.scan_permission().is_ok())
            .map(|d| d.site.as_str())
            .collect();
        let new_scan_sites: BTreeSet<&str> = decisions
            .iter()
            .filter(|d| d.scan_permission().is_ok())
            .map(|d| d.site.as_str())
            .collect();
        if old_scan_sites != new_scan_sites {
            self.invalidate_scan_memos();
        }
        let mut wake = Vec::new();
        let mut arrived = BTreeSet::new();
        for d in &decisions {
            let old = self.decisions.get(&d.site).map(|o| (o.state, o.confidence));
            if old.map(|o| o.0) != Some(d.state) {
                let name = self.site_name(&d.site);
                let how = match d.selected_by {
                    sites::SelectedBy::Manual => "chosen by hand".to_string(),
                    sites::SelectedBy::OnlySite => "the only site".to_string(),
                    sites::SelectedBy::Auto => format!("{} confidence", d.confidence.as_str()),
                };
                let (kind, msg) = match d.state {
                    SiteState::Active => {
                        ("site_active", format!("site '{name}' is ACTIVE ({how})"))
                    }
                    SiteState::Away => (
                        "site_away",
                        format!("site '{name}' is AWAY: its devices are not checked"),
                    ),
                    SiteState::Unknown => (
                        "site_unknown",
                        format!(
                            "site '{name}' is not confirmed: another site matches equally well"
                        ),
                    ),
                };
                if old.is_some() || d.state != SiteState::Away {
                    self.event(None, kind, msg);
                }
                if d.state == SiteState::Away {
                    self.park_site(&d.site);
                } else {
                    if old.map(|o| o.0) == Some(SiteState::Away) {
                        arrived.insert(d.site.clone());
                    }
                    wake.extend(
                        self.devices
                            .values()
                            .filter(|x| x.site == d.site && x.monitoring())
                            .map(|x| x.id.clone()),
                    );
                }
            } else if old.map(|o| o.1) != Some(d.confidence) {
                tracing::debug!(site = %d.site, confidence = d.confidence.as_str(), "site confidence changed");
            }
        }
        for d in &decisions {
            if d.state == SiteState::Active && d.confidence == sites::Confidence::High {
                self.learn_gateways(&d.site, &signals, &keys);
            }
        }
        self.decisions = decisions.into_iter().map(|d| (d.site.clone(), d)).collect();
        self.assessments = assessments
            .into_iter()
            .map(|a| (a.site.clone(), a))
            .collect();
        for id in self.device_names() {
            let d = self.devices.get_mut(&id).expect("exists");
            if d.remote.is_none() {
                continue;
            }
            if arrived.contains(&d.site) && d.on_tailnet() {
                d.unlocate(); // look for it on the local network first
            }
            self.leave_away_address(&id);
        }
        wake.extend(self.follow_remote());
        wake
    }

    /// A default gateway appeared, changed or went away: the user may be at
    /// another place now. Host keys proven before this no longer place the
    /// user anywhere, and every verified device proves its key again.
    pub(super) fn note_gateways(&mut self, signals: &sites::LocalSignals, now: u64) {
        let mut seen: Vec<(String, IpAddr, Option<String>)> = signals
            .gateways
            .iter()
            .map(|g| (g.interface.clone(), g.ip, g.mac.clone()))
            .collect();
        seen.sort();
        if self.gateways_seen.as_ref() == Some(&seen) {
            return;
        }
        self.gateways_seen = Some(seen);
        self.gateways_since_ms = now;
        self.invalidate_scan_memos();
        for d in self.devices.values_mut() {
            if d.identity == IdentityState::Verified {
                d.key_proof_due = d.rec.current_ip;
                d.last_identity_check_ms = 0;
            }
        }
    }

    /// Record the gateway MACs of a site confirmed by host keys proven
    /// since these gateways appeared, so the next visit is recognized before
    /// any device answers. A MAC that contradicts one already recorded for
    /// the network (another place that reuses the subnet, or a replaced
    /// router) needs two of the site's devices to have proven their keys.
    fn learn_gateways(&mut self, site: &str, signals: &sites::LocalSignals, keys: &[KeySighting]) {
        let Some(cfg) = self.cfg.site(site) else {
            return;
        };
        let provers = keys
            .iter()
            .filter(|k| k.site == site)
            .map(|k| k.device.as_str())
            .collect::<BTreeSet<_>>()
            .len();
        if provers == 0 {
            return;
        }
        let mut learned = self.learned_gateways.get(site).cloned().unwrap_or_default();
        let mut changed = false;
        for g in &signals.gateways {
            let Some(mac) = &g.mac else { continue };
            for n in &cfg.networks {
                let inside = lablink_core::net::parse_cidr(&n.cidr)
                    .ok()
                    .is_some_and(|net| net.contains(&g.ip));
                if !inside || learned.iter().any(|(x, m)| x == &n.name && m == mac) {
                    continue;
                }
                let recorded = n.gateway_mac.as_deref().and_then(normalize_mac).is_some()
                    || learned.iter().any(|(x, _)| x == &n.name);
                if recorded && provers < 2 {
                    continue;
                }
                learned.push((n.name.clone(), mac.clone()));
                let count = learned.iter().filter(|(x, _)| x == &n.name).count();
                if count > MAX_LEARNED_GATEWAYS {
                    if let Some(pos) = learned.iter().position(|(x, _)| x == &n.name) {
                        learned.remove(pos);
                    }
                }
                changed = true;
                tracing::info!(site, network = %n.name, "learned the gateway signature of this network");
            }
        }
        if changed {
            self.learned_gateways.insert(site.to_string(), learned);
            self.sites_dirty = true;
        }
    }

    /// Stop treating a site's devices as being checked: forget live probe
    /// state (so nothing stale turns RED later) but keep identity pins,
    /// addresses and any security finding.
    fn park_site(&mut self, site: &str) {
        for d in self.devices.values_mut().filter(|d| d.site == site) {
            d.park();
        }
        // Reached through a tailnet or not is decided anew.
        self.remote.retain(|id| split_ref(id).0 != Some(site));
    }

    /// Choose the active site by hand, or return to automatic detection.
    /// Returns devices to wake.
    pub fn set_mode(&mut self, site: Option<&str>, now: u64) -> Result<Vec<String>, ApiError> {
        let mode = match site {
            None => SiteMode::Auto,
            Some(s) => {
                SiteMode::Manual(self.cfg.site(s).map(|x| x.id.clone()).ok_or_else(|| {
                    ApiError::new(
                        ErrorCode::DeviceNotFound,
                        format!("unknown site '{s}' (see `lablink sites`)"),
                    )
                })?)
            }
        };
        if mode != self.mode {
            let msg = match &mode {
                SiteMode::Auto => "site mode: automatic detection".to_string(),
                SiteMode::Manual(s) => format!("site mode: '{}' chosen by hand", self.site_name(s)),
            };
            self.event(None, "site_mode", msg);
            self.mode = mode;
            self.sites_dirty = true;
            self.urgent = true;
        }
        Ok(self.refresh_sites(now))
    }

    /// The current decision for a site.
    pub fn decision(&self, site: &str) -> Option<&Decision> {
        self.decisions.get(site)
    }

    /// Summaries of every site.
    pub fn site_statuses(&self, now: u64) -> Vec<sites::SiteStatus> {
        let attached = self.local_prefixes();
        self.cfg
            .sites
            .iter()
            .map(|s| {
                let d = self.decisions.get(&s.id);
                let mut counts = sites::DeviceCounts::default();
                for dev in self.devices.values().filter(|x| x.site == s.id) {
                    counts.total += 1;
                    match self.status(&dev.id, now).map(|x| x.color) {
                        Some(Color::Green) => counts.green += 1,
                        Some(Color::Yellow) => counts.yellow += 1,
                        Some(Color::Red) => counts.red += 1,
                        _ => counts.gray += 1,
                    }
                }
                sites::SiteStatus {
                    id: s.id.clone(),
                    name: s.name.clone(),
                    state: d.map(|x| x.state).unwrap_or_default(),
                    confidence: d.map(|x| x.confidence).unwrap_or_default(),
                    selected_by: d.map(|x| x.selected_by).unwrap_or_default(),
                    contested: d.is_some_and(|x| x.contested),
                    auto_detect: s.auto_detect,
                    scan: d.and_then(|x| x.scan_permission().err()),
                    evidence: self
                        .assessments
                        .get(&s.id)
                        .map(|a| a.evidence.clone())
                        .unwrap_or_default(),
                    networks: s
                        .networks
                        .iter()
                        .map(|n| sites::SiteNetworkView {
                            name: n.name.clone(),
                            cidr: n.cidr.clone(),
                            active_scan: n.active_scan,
                            attached: lablink_core::net::parse_cidr(&n.cidr).ok().is_some_and(
                                |net| {
                                    attached.iter().any(|a| {
                                        a.trunc().contains(&net.network())
                                            || net.contains(&a.addr())
                                    })
                                },
                            ),
                        })
                        .collect(),
                    devices: counts,
                }
            })
            .collect()
    }

    /// `lablink sites` payload.
    pub fn sites_report(&self, now: u64) -> sites::SitesReport {
        let sig = self.local_signals();
        sites::SitesReport {
            schema_version: SCHEMA_VERSION,
            mode: self.mode.clone(),
            sites: self.site_statuses(now),
            signals: sites::SignalsView {
                attached: sig
                    .attached
                    .iter()
                    .map(|a| format!("{} on {}", a.net, a.interface))
                    .collect(),
                gateways: sig
                    .gateways
                    .iter()
                    .map(|g| match &g.mac {
                        Some(m) => format!("{} on {} (MAC {m})", g.ip, g.interface),
                        None => format!("{} on {}", g.ip, g.interface),
                    })
                    .collect(),
                ssids: sig
                    .ssids
                    .iter()
                    .map(|(i, s)| format!("\"{s}\" on {i}"))
                    .collect(),
            },
        }
    }
}
