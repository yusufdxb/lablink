//! Tailnet overlay: its machines, and devices of AWAY sites reached through it.

use super::*;

/// What LabLink knows about one tailnet.
#[derive(Debug, Clone, Default)]
pub(super) struct TailnetView {
    pub(super) state: TailnetState,
    pub(super) error: Option<String>,
    /// The last usable answer: kept while the tailnet is down.
    pub(super) last: Option<lablink_core::tailnet::Snapshot>,
    /// When each machine stopped being listed (a device is removed only
    /// after it was missing for `TAILNET_GONE_MS`).
    missing: BTreeMap<String, u64>,
}

/// How long a machine must be missing from a connected tailnet before its
/// automatically created device is removed.
const TAILNET_GONE_MS: u64 = 120_000;
/// Reachable tailnet devices are checked this often (each check starts a
/// `tailscale` process).
pub(super) const TAILNET_CHECK_INTERVAL_S: u64 = 20;

impl Registry {
    /// `site` is a tailnet, whose devices come and go with its machines.
    pub(super) fn is_tailnet(&self, site: &str) -> bool {
        self.cfg.tailnet(site).is_some()
    }

    /// The followed tailnet a scoped address belongs to.
    pub(super) fn tailnet_at(&self, ip: IpAddr) -> Option<&TailnetConfig> {
        let (scope, _) = lablink_core::tailnet::unscoped(ip)?;
        self.followed
            .iter()
            .find(|t| lablink_core::tailnet::scope(&t.id) == scope)
    }

    /// `d` can be reached from anywhere: at its own confirmed tailnet address
    /// or through a gateway that has one.
    pub(super) fn has_remote_path(&self, d: &Device) -> bool {
        d.remote_ip().is_some()
            || d.cfg.via.as_deref().is_some_and(|gw| {
                self.devices
                    .get(&device_id(&d.site, gw))
                    .is_some_and(|g| g.remote_ip().is_some())
            })
    }

    /// `d` is worked with although its site is AWAY. Only its tailnet path is
    /// used then: the addresses it has at its site may be other machines here.
    pub(super) fn reached_remotely(&self, d: &Device) -> bool {
        !self.site_engaged(&d.site) && self.has_remote_path(d)
    }

    /// `d` as a machine of the system's own tailnet, at the address the user
    /// gave it (or it was last used at): the tailnet, that address, and
    /// whether it is connected there now. A tailnet address names the same
    /// machine everywhere, unlike the private addresses of a site. Other
    /// tailnets have devices of their own.
    pub(super) fn tailnet_entry(&self, d: &Device) -> Option<(&TailnetConfig, IpAddr, bool)> {
        if self.is_tailnet(&d.site) || d.cfg.via.is_some() {
            return None;
        }
        // One with `remote` names its machine there: only that one is used.
        if d.cfg.remote.is_some() {
            return None;
        }
        let t = self.cfg.tailnets.iter().find(|t| t.socket.is_none())?;
        let v = self.tailnets.get(&t.id)?;
        let ours = d.cfg.expected_ip_addrs();
        let p = v.last.as_ref()?.peers.iter().find(|p| {
            let ip = IpAddr::V4(p.ip);
            ours.contains(&ip) || d.rec.current_ip == Some(ip)
        })?;
        let online = v.state == TailnetState::Connected && p.online && !p.expired;
        Some((t, IpAddr::V4(p.ip), online))
    }

    /// The only address at which `d` may be used while its site is AWAY.
    pub(super) fn remote_address(&self, d: &Device) -> Option<IpAddr> {
        if self.is_tailnet(&d.site) || self.site_state(&d.site) != SiteState::Away {
            return None;
        }
        let (t, ip, online) = self.tailnet_entry(d)?;
        // Userspace-mode `tailscaled` has no address on this computer: the
        // system would send this elsewhere.
        let me = self.tailnets.get(&t.id)?.last.as_ref()?.self_ip;
        let routed = self.snapshot.as_ref().is_none_or(|s| {
            me.is_some_and(|me| {
                let mine = s.interfaces.iter().flat_map(|i| &i.addrs);
                mine.into_iter().any(|a| a.addr() == IpAddr::V4(me))
            })
        });
        // One machine configured at two sites is used as one of them: the
        // one the user is at, else the first.
        let taken = || {
            self.devices.values().any(|o| {
                o.id != d.id
                    && !self.is_tailnet(&o.site)
                    && (self.site_engaged(&o.site) || o.id < d.id)
                    && (o.rec.current_ip == Some(ip) || o.cfg.expected_ip_addrs().contains(&ip))
            })
        };
        (online && routed && !taken()).then_some(ip)
    }

    /// Point the devices of AWAY sites that a tailnet reaches at their
    /// address there: a private address of the site may be anybody's here.
    /// Those it stopped reaching are parked. Returns the devices to check.
    pub(super) fn follow_remote(&mut self) -> Vec<String> {
        let now: BTreeMap<String, IpAddr> = self
            .devices
            .values()
            .filter_map(|d| Some((d.id.clone(), self.remote_address(d)?)))
            .collect();
        let before = std::mem::take(&mut self.remote);
        for id in before.iter().filter(|id| !now.contains_key(*id)) {
            // Back at its site it goes on as it is, else nothing checks it.
            if let Some(d) = self.devices.get(id) {
                if !self.site_engaged(&d.site) {
                    self.devices.get_mut(id).expect("exists").park();
                }
            }
        }
        let mut wake = Vec::new();
        // Back at the site: its own network again, if the device is known
        // there. When it does not answer, the tailnet address is tried next.
        for id in before.iter().filter(|id| !now.contains_key(*id)) {
            let Some(d) = self.devices.get(id) else {
                continue;
            };
            if !self.site_engaged(&d.site) {
                continue;
            }
            let mut known: Vec<&AddressRecord> = d.rec.addresses.iter().collect();
            known.sort_by_key(|a| std::cmp::Reverse(a.last_seen_ms));
            let here = known
                .into_iter()
                .map(|a| a.ip)
                .chain(d.cfg.expected_ip_addrs())
                .find(|ip| d.rec.current_ip != Some(*ip) && self.is_attached_ip(*ip));
            if let Some(ip) = here {
                let d = self.devices.get_mut(id).expect("exists");
                d.rec.current_ip = Some(ip);
                d.net.reset();
                d.reset_runtime_for_new_ip();
                self.mark(id);
                wake.push(id.clone());
            }
        }
        for (id, ip) in &now {
            let d = self.devices.get_mut(id).expect("exists");
            let old = d.rec.current_ip;
            if old != Some(*ip) {
                d.rec.current_ip = Some(*ip);
                d.net.reset();
                d.reset_runtime_for_new_ip();
                self.event(
                    Some(id),
                    "remote",
                    format!("its site is away: using its tailnet address {ip}"),
                );
                self.mark(id);
            }
            if old != Some(*ip) || !before.contains(id) {
                wake.push(id.clone());
            }
        }
        self.remote = now.into_keys().collect();
        wake
    }

    /// Take in what a tailnet's `tailscaled` reported: create a device for
    /// every machine that may run SSH, follow address changes, and drop
    /// devices whose machine left the tailnet. Returns the devices that need
    /// a monitor and the devices to check now.
    pub fn apply_tailnet(
        &mut self,
        id: &str,
        report: Result<lablink_core::tailnet::Snapshot, String>,
        now: u64,
    ) -> (Vec<String>, Vec<String>) {
        let (mut new, mut wake) = (Vec::new(), Vec::new());
        let Some(t) = self.followed.iter().find(|t| t.id == id).cloned() else {
            return (new, wake);
        };
        let mut v = self.tailnets.remove(&t.id).unwrap_or_default();
        let (state, error, snap) = match report {
            Ok(s) if s.backend == "Running" => (TailnetState::Connected, None, Some(s)),
            Ok(s) => (
                TailnetState::LoggedOut,
                Some(match s.backend.as_str() {
                    "NeedsLogin" => "login needed".to_string(),
                    "NeedsMachineAuth" => "waiting for admin approval".to_string(),
                    b => format!("tailscaled is in state {}", lablink_core::printable(b)),
                }),
                None,
            ),
            Err(e) => (TailnetState::Unavailable, Some(e), None),
        };
        if v.state != state {
            self.event(
                None,
                "tailnet",
                format!(
                    "tailnet {}: {}{}",
                    t.name,
                    state.as_str().to_lowercase(),
                    error
                        .as_ref()
                        .map(|e| format!(" ({e})"))
                        .unwrap_or_default()
                ),
            );
            // Check everything on it again as soon as it changes state.
            wake.extend(
                self.devices
                    .values()
                    .filter(|d| d.site == t.id)
                    .map(|d| d.id.clone()),
            );
        }
        v.state = state;
        v.error = error;
        let Some(snap) = snap else {
            self.tailnets.insert(t.id.clone(), v);
            wake.extend(self.refresh_remotes());
            wake.extend(self.follow_remote());
            return (new, wake);
        };
        // The configured devices first: their machines are not tracked twice.
        let was = v.last.replace(snap.clone());
        self.tailnets.insert(t.id.clone(), v.clone());
        wake.extend(self.refresh_remotes());
        v.last = was;
        if t.id == lablink_core::config::OWN_TAILNET_ID {
            return (new, wake); // only the user's own devices are used
        }
        let mut present = BTreeSet::new();
        for p in snap.peers.iter().filter(|p| p.may_have_ssh()) {
            if self.configured_at(&t, p.ip).is_some() {
                continue; // removed below if it was tracked before
            }
            let dev_id = device_id(&t.id, &p.name);
            present.insert(dev_id.clone());
            let ip = lablink_core::tailnet::scoped(&t.id, p.ip);
            if !self.devices.contains_key(&dev_id) {
                let mut d = Device::new(DeviceConfig::named(&p.name), &t.id, false);
                d.rec.adopted = true;
                d.rec.first_seen_ms = Some(now);
                self.devices.insert(dev_id.clone(), d);
                self.event(
                    Some(&dev_id),
                    "tailnet_joined",
                    format!("found in tailnet {} at {}", t.name, p.ip),
                );
                self.mark(&dev_id);
                self.urgent = true;
                new.push(dev_id.clone());
            }
            let was_online = v
                .last
                .as_ref()
                .and_then(|l| l.peers.iter().find(|o| o.name == p.name))
                .map(|o| o.online);
            let d = self.devices.get_mut(&dev_id).expect("just ensured");
            d.cfg.expected_ips = vec![ip.to_string()];
            if d.cfg.usernames.is_empty() {
                d.cfg.usernames = t.usernames.clone();
            }
            if d.rec.current_ip != Some(ip) {
                let old = d.rec.current_ip.replace(ip);
                d.rec.addresses.retain(|a| a.ip == ip);
                d.reset_runtime_for_new_ip();
                if let Some(o) = old {
                    self.event(
                        Some(&dev_id),
                        "ip_changed",
                        format!("IP changed {o} -> {ip}"),
                    );
                }
                self.mark(&dev_id);
                wake.push(dev_id.clone());
            } else if was_online.is_some_and(|w| w != p.online) {
                wake.push(dev_id.clone());
            }
            self.adopt_login_of_same_machine(&dev_id);
        }
        let gone: Vec<String> = self
            .devices
            .values()
            .filter(|d| d.site == t.id && !present.contains(&d.id))
            .map(|d| d.id.clone())
            .collect();
        v.missing.retain(|k, _| gone.contains(k));
        for g in gone {
            let since = *v.missing.entry(g.clone()).or_insert(now);
            if now.saturating_sub(since) < TAILNET_GONE_MS {
                continue;
            }
            v.missing.remove(&g);
            self.devices.remove(&g);
            self.dirty_devices.remove(&g);
            self.removed_devices.insert(g.clone());
            self.known_hosts_dirty = true;
            self.urgent = true;
            self.event(
                None,
                "tailnet_left",
                format!("'{g}' is no longer tracked: its machine left tailnet {} or is a configured device now", t.name),
            );
            wake.push(g); // its monitor sees it is gone and stops
        }
        v.last = Some(snap);
        self.tailnets.insert(t.id.clone(), v);
        wake.extend(self.follow_remote());
        new.sort();
        wake.retain(|w| !new.contains(w));
        (new, wake)
    }

    /// The configured device that already covers the machine at `ip` of the
    /// system tailnet. Addresses of other tailnets are never compared: the
    /// same address there is another machine.
    fn configured_at(
        &self,
        t: &lablink_core::config::TailnetConfig,
        ip: std::net::Ipv4Addr,
    ) -> Option<&Device> {
        let scoped = lablink_core::tailnet::scoped(&t.id, ip);
        let ip = IpAddr::V4(ip);
        self.devices.values().find(|d| {
            !self.is_tailnet(&d.site)
                && (d.remote_ip() == Some(scoped)
                    || t.socket.is_none()
                        && (d.rec.current_ip == Some(ip)
                            || d.cfg.expected_ip_addrs().contains(&ip)))
        })
    }

    /// Where the followed tailnets say a device with `remote.tailscale` is.
    fn locate_remote(
        &self,
        want: &lablink_core::config::TailscaleRemote,
    ) -> Result<IpAddr, String> {
        let mut why = None;
        for t in &self.followed {
            let Some(v) = self.tailnets.get(&t.id) else {
                continue;
            };
            let found = match (v.state, &v.last) {
                (TailnetState::Connected, Some(s)) => s.locate(want),
                _ => Err(v.error.clone().unwrap_or_else(|| "not connected".into())),
            };
            match found {
                Ok(ip) => return Ok(lablink_core::tailnet::scoped(&t.id, ip)),
                Err(e) => why = Some(e),
            }
        }
        Err(why.unwrap_or_else(|| "Tailscale has not been asked yet".into()))
    }

    /// Follow what the tailnets say about devices with `remote.tailscale`. A
    /// device whose tailnet, address or node is no longer confirmed loses the
    /// path at once. Returns the devices to check now.
    fn refresh_remotes(&mut self) -> Vec<String> {
        let mut wake = Vec::new();
        for id in self.device_names() {
            let d = &self.devices[&id];
            let Some(want) = d.cfg.remote.as_ref().and_then(|r| r.tailscale.clone()) else {
                continue;
            };
            let now = self.locate_remote(&want);
            if d.remote.as_ref() == Some(&now) {
                continue;
            }
            let (site, name) = (d.site.clone(), d.cfg.name.clone());
            let away = !self.site_engaged(&site);
            let d = self.devices.get_mut(&id).expect("exists");
            let before = d.remote.replace(now.clone());
            if d.on_tailnet() && d.rec.current_ip != d.remote_ip() {
                d.unlocate();
            }
            let behind: Vec<String> = self
                .devices
                .values()
                .filter(|o| o.site == site && o.cfg.via.as_deref() == Some(name.as_str()))
                .map(|o| o.id.clone())
                .collect();
            match (before, now) {
                (Some(Ok(_)), Err(e)) => {
                    self.event(
                        Some(&id),
                        "remote_unavailable",
                        format!("no path over Tailscale: {e}"),
                    );
                    if away {
                        // Not looked at any more: nothing stale stays shown.
                        for o in &behind {
                            self.devices.get_mut(o).expect("exists").park();
                        }
                    }
                }
                (_, Ok(ip)) => self.event(
                    Some(&id),
                    "remote_available",
                    format!("reachable over Tailscale at {ip}"),
                ),
                _ => {}
            }
            self.leave_away_address(&id);
            wake.extend(behind);
            wake.push(id);
        }
        wake
    }

    /// While its site is AWAY, a device with a confirmed tailnet address is
    /// not at the local address it had there.
    pub(super) fn leave_away_address(&mut self, id: &str) {
        let d = &self.devices[id];
        let elsewhere = d.rec.current_ip.is_some() && d.rec.current_ip != d.remote_ip();
        if d.remote_ip().is_some() && elsewhere && !self.site_engaged(&d.site) {
            self.devices.get_mut(id).expect("exists").unlocate();
        }
    }

    /// Log in to a tailnet machine the way its configured twin does: the
    /// same users, and the same `Host` block of `~/.ssh/config`.
    pub(super) fn adopt_login_of_same_machine(&mut self, name: &str) {
        let pins = self.devices[name].pinned_fingerprints();
        if pins.is_empty() {
            return;
        }
        let multi = self.cfg.sites.len() > 1;
        let login = self
            .devices
            .values()
            .filter(|o| !self.is_tailnet(&o.site))
            .find(|o| !pins.is_disjoint(&o.pinned_fingerprints()))
            .map(|o| (o.auth_usernames(), o.ssh_host(multi)));
        if let Some((users, host)) = login {
            let d = self.devices.get_mut(name).expect("exists");
            let users: Vec<String> = users.into_iter().flatten().collect();
            if !users.is_empty() {
                d.cfg.usernames = users;
            }
            d.cfg.ssh_host = Some(host);
        }
    }

    /// Every tailnet with all its machines, for `lablink status`.
    pub fn tailnet_statuses(&self, now: u64) -> Vec<TailnetStatus> {
        self.cfg
            .tailnets
            .iter()
            .map(|t| {
                let v = self.tailnets.get(&t.id).cloned().unwrap_or_default();
                let connected = v.state == TailnetState::Connected;
                let last = v.last.as_ref();
                let peers = last.map(|l| l.peers.as_slice()).unwrap_or_default();
                TailnetStatus {
                    id: t.id.clone(),
                    name: t.name.clone(),
                    state: v.state,
                    error: v.error.clone(),
                    self_name: last.and_then(|l| l.self_name.clone()),
                    self_ip: last.and_then(|l| l.self_ip).map(|i| i.to_string()),
                    peers: peers
                        .iter()
                        .map(|p| {
                            let d = self
                                .configured_at(t, p.ip)
                                .or_else(|| self.devices.get(&device_id(&t.id, &p.name)));
                            let status = d.and_then(|d| self.status(&d.id, now));
                            TailnetPeer {
                                name: p.name.clone(),
                                hostname: p.hostname.clone(),
                                os: p.os.clone(),
                                ip: p.ip.to_string(),
                                online: connected.then_some(p.online && !p.expired),
                                last_seen_ms: if connected && p.online {
                                    Some(0)
                                } else {
                                    let ours = d.and_then(|d| d.rec.last_seen_ms);
                                    p.last_seen_ms.max(ours).map(|s| now.saturating_sub(s))
                                },
                                device: d.map(|d| self.reference_to(d)),
                                status,
                            }
                        })
                        .collect(),
                }
            })
            .collect()
    }

    /// A name for `d` that keeps meaning it when other machines join:
    /// tailnet machines always with their tailnet.
    fn reference_to(&self, d: &Device) -> String {
        if self.is_tailnet(&d.site) {
            d.id.clone()
        } else {
            self.label_of(&d.id)
        }
    }
}
