//! Registry state restoration and dirty-batch persistence coordination.

use super::*;

impl Registry {
    // ------------------------------------------------------------ restore --

    /// Restore persisted records. Returns warnings for skipped records.
    pub fn restore(
        &mut self,
        devices: &[(String, String)],
        discovered: &[(String, String)],
        events: Vec<HistoryEvent>,
    ) -> Vec<String> {
        let mut warnings = Vec::new();
        let mut forgotten = Vec::new();
        for (key, json) in devices {
            let mut rec: DeviceRecord = match serde_json::from_str(json) {
                Ok(r) => r,
                Err(e) => {
                    warnings.push(format!(
                        "skipping unreadable cache record for device '{key}': {e}"
                    ));
                    continue;
                }
            };
            // Records from before sites are keyed by the bare name.
            let (site, name) = match split_ref(key) {
                (Some(s), n) => (Some(s.to_string()), n.to_string()),
                (None, n) => (rec.site.clone(), n.to_string()),
            };
            let configured: Vec<String> = match &site {
                Some(s) => self
                    .devices
                    .values()
                    .filter(|d| d.site.eq_ignore_ascii_case(s) && d.cfg.answers_to(&name))
                    .map(|d| d.id.clone())
                    .collect(),
                None => self
                    .devices
                    .values()
                    .filter(|d| d.configured && d.cfg.answers_to(&name))
                    .map(|d| d.id.clone())
                    .collect(),
            };
            let target = match configured.as_slice() {
                [one] => Some((one.clone(), true)),
                [] if rec.adopted && lablink_core::config::valid_name(&name) => {
                    match site.clone().or_else(|| self.legacy_site()) {
                        Some(s) if self.cfg.site(&s).is_some() || self.is_tailnet(&s) => {
                            let s = self.cfg.site(&s).map(|x| x.id.clone()).unwrap_or(s);
                            let id = device_id(&s, &name);
                            if self.devices.contains_key(&id) {
                                None
                            } else {
                                Some((id, false))
                            }
                        }
                        _ => {
                            forgotten.push(key.clone());
                            None
                        }
                    }
                }
                [] => {
                    forgotten.push(key.clone());
                    None
                }
                _ => {
                    warnings.push(format!(
                        "cache record '{key}' matches devices at several sites; it was not restored"
                    ));
                    None
                }
            };
            let Some((id, existing)) = target else {
                continue;
            };
            if key != &id {
                self.removed_devices.insert(key.clone());
                self.dirty_devices.insert(id.clone());
            }
            if existing {
                let d = self.devices.get_mut(&id).expect("exists");
                let adopted = d.rec.adopted;
                rec.name = d.cfg.name.clone();
                rec.site = Some(d.site.clone());
                rec.adopted = adopted;
                d.persisted_last_seen_ms = rec.last_seen_ms.unwrap_or(0);
                d.rec = rec;
                if d.on_tailnet() {
                    d.rec.current_ip = None;
                }
            } else {
                let (site, name) = split_ref(&id);
                let site = site.unwrap_or_default().to_string();
                let mut d = Device::new(DeviceConfig::named(name), &site, false);
                d.persisted_last_seen_ms = rec.last_seen_ms.unwrap_or(0);
                rec.name = name.to_string();
                rec.site = Some(site);
                d.rec = rec;
                d.apply_runtime_ssh();
                self.devices.insert(id, d);
            }
        }
        // A security stop survives the restart until the pinned key is
        // proven again or the user replaces the pin.
        for d in self.devices.values_mut() {
            if let Some(m) = d.rec.mismatch.clone() {
                d.identity = IdentityState::Mismatch;
                d.auth = AuthState::Unavailable;
                d.last_error = Some(m);
            }
        }
        // A config edit may have created two devices claiming one address.
        // Only within a site: two sites may use the same private address.
        let mut owners: HashMap<(String, IpAddr), String> = HashMap::new();
        let names: Vec<String> = self.devices.keys().cloned().collect();
        for n in names {
            let d = &self.devices[&n];
            if let Some(ip) = d.rec.current_ip {
                if owners.insert((d.site.clone(), ip), n.clone()).is_some() {
                    self.devices.get_mut(&n).unwrap().rec.current_ip = None;
                }
            }
        }
        for (ip, json) in discovered {
            match serde_json::from_str::<DiscoveredRecord>(json) {
                Ok(r) => {
                    self.discovered.insert(r.ip, r);
                }
                Err(e) => warnings.push(format!(
                    "skipping unreadable discovered-host record {ip}: {e}"
                )),
            }
        }
        // Events from before sites name devices by their bare name.
        let renames: BTreeMap<String, String> = self
            .devices
            .values()
            .filter(|d| {
                self.devices
                    .values()
                    .filter(|o| o.cfg.name == d.cfg.name)
                    .count()
                    == 1
            })
            .map(|d| (d.cfg.name.clone(), d.id.clone()))
            .collect();
        self.ring = events
            .into_iter()
            .rev()
            .take(EVENT_RING)
            .rev()
            .map(|mut e| {
                if let Some(n) = e.device.as_ref().and_then(|d| renames.get(d)) {
                    e.device = Some(n.clone());
                }
                e
            })
            .collect();
        // A device (or site) removed from the config is forgotten with its
        // pins and addresses: a device added later under the same name may
        // be another machine, and must not inherit the old one's trust.
        for key in forgotten {
            self.removed_devices.insert(key.clone());
            self.event(
                None,
                "device_forgotten",
                format!("'{key}' is no longer in the config: its pinned keys and addresses were forgotten"),
            );
        }
        self.known_hosts_dirty = true;
        warnings
    }

    // ---------------------------------------------------------- persistence --

    /// Take everything that needs writing. Leaves nothing dirty.
    pub fn take_batch(&mut self) -> Batch {
        let devices = std::mem::take(&mut self.dirty_devices)
            .into_iter()
            .filter_map(|n| {
                self.devices.get(&n).map(|d| {
                    let rec = d.persistent_record();
                    (n, serde_json::to_string(&*rec).unwrap_or_default())
                })
            })
            .collect();
        let discovered = std::mem::take(&mut self.dirty_discovered)
            .into_iter()
            // Scoped addresses mean nothing to a version without tailnets,
            // which can still read this configuration if it names none.
            .filter(|ip| {
                !self.cfg.tailnets.is_empty() || lablink_core::tailnet::unscoped(*ip).is_none()
            })
            .filter_map(|ip| {
                self.discovered
                    .get(&ip)
                    .map(|r| (ip.to_string(), serde_json::to_string(r).unwrap_or_default()))
            })
            .collect();
        let removed = std::mem::take(&mut self.removed_discovered)
            .into_iter()
            .map(|ip| ip.to_string())
            .collect();
        let removed_devices = std::mem::take(&mut self.removed_devices)
            .into_iter()
            .collect();
        let meta = if std::mem::take(&mut self.sites_dirty) {
            vec![
                (
                    "site_mode".to_string(),
                    serde_json::to_string(&self.mode).unwrap_or_default(),
                ),
                (
                    "learned_gateways".to_string(),
                    serde_json::to_string(&self.learned_gateways).unwrap_or_default(),
                ),
            ]
        } else {
            Vec::new()
        };
        self.urgent = false;
        Batch {
            devices,
            discovered,
            removed_discovered: removed,
            removed_devices,
            meta,
            events: std::mem::take(&mut self.pending),
        }
    }

    /// Mark every device dirty (final flush on shutdown keeps last_seen exact).
    pub fn mark_all(&mut self) {
        let names: Vec<String> = self.devices.keys().cloned().collect();
        self.dirty_devices.extend(names);
    }

    pub fn has_dirty(&self) -> bool {
        !self.dirty_devices.is_empty()
            || !self.dirty_discovered.is_empty()
            || !self.removed_discovered.is_empty()
            || !self.removed_devices.is_empty()
            || self.sites_dirty
            || !self.pending.is_empty()
    }
}
