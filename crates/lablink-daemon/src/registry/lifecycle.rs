//! Host-key trust pinning, device adoption, forgetting, and runtime overrides.

use super::*;

impl Registry {
    // --------------------------------------------------------------- trust --

    /// Pin the `confirm`ed keys, and only them, after a fresh scan returned
    /// every one of them.
    pub fn trust(
        &mut self,
        name: &str,
        ip: IpAddr,
        scanned: &[HostKey],
        confirm: &[String],
        replace: bool,
        now: u64,
    ) -> Result<TrustReport, ApiError> {
        let d = self
            .devices
            .get(name)
            .ok_or_else(|| ApiError::new(ErrorCode::DeviceNotFound, name.to_string()))?;
        if d.rec.current_ip != Some(ip) {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                format!("'{name}' moved during the trust operation; retry"),
            ));
        }
        let mut want: Vec<&str> = confirm.iter().map(String::as_str).collect();
        want.sort();
        want.dedup();
        let mut got: Vec<&str> = scanned.iter().map(|k| k.fingerprint.as_str()).collect();
        got.sort();
        if want.is_empty() || want.iter().any(|f| !got.contains(f)) {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                format!(
                    "the host now presents [{}], not the confirmed [{}]; nothing pinned",
                    got.join(", "),
                    want.join(", ")
                ),
            ));
        }
        // A key the user did not confirm is never pinned, even when it was
        // presented next to one they did.
        let chosen: Vec<HostKey> = scanned
            .iter()
            .filter(|k| want.contains(&k.fingerprint.as_str()))
            .cloned()
            .collect();
        let scanned = &chosen[..];
        let pinned_before = self.pinned_view(name);
        let has_pins = !d.pinned_fingerprints().is_empty();
        let all_known = scanned
            .iter()
            .all(|k| d.pinned_fingerprints().contains(&k.fingerprint));
        if has_pins && !all_known && !replace && d.identity == IdentityState::Mismatch {
            return Err(ApiError::new(
                ErrorCode::IdentityMismatch,
                format!("'{name}' already has different pinned keys; pass --replace after verifying the machine out of band"),
            ));
        }
        if has_pins && !all_known && !replace {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                format!(
                    "'{name}' already has pinned keys that differ; pass --replace to discard them"
                ),
            ));
        }
        if all_known && has_pins {
            let was_mismatch = d.identity == IdentityState::Mismatch;
            self.fill_pin_blobs(name, scanned, now);
            if was_mismatch {
                // The user confirmed keys that are already pinned: lift the
                // stop and let the host prove it holds them.
                let d = self.devices.get_mut(name).unwrap();
                d.identity = IdentityState::Unknown;
                d.rec.mismatch = None;
                d.key_proof_due = Some(ip);
                self.event(
                    Some(name),
                    "identity_unknown",
                    format!("identity mismatch cleared by explicit `lablink trust`: {ip} presents the pinned key(s) again; checking that it holds them"),
                );
                self.mark(name);
                self.urgent = true;
            }
            return Ok(TrustReport {
                schema_version: SCHEMA_VERSION,
                device: name.into(),
                ip: ip.to_string(),
                action: if was_mismatch {
                    "rechecking"
                } else {
                    "unchanged"
                }
                .into(),
                scanned: key_views(scanned),
                pinned_before: pinned_before.clone(),
                pinned_now: pinned_before,
            });
        }
        if d.cfg
            .host_key_fingerprints
            .iter()
            .any(|f| !scanned.iter().any(|k| &k.fingerprint == f))
            && replace
        {
            return Err(ApiError::new(
                ErrorCode::Refused,
                format!("'{name}' has fingerprints pinned in the config file; edit host_key_fingerprints there instead"),
            ));
        }
        let d = self.devices.get_mut(name).unwrap();
        if replace {
            d.rec.pinned.clear();
        }
        for k in scanned {
            if !d.rec.pinned.iter().any(|p| p.fingerprint == k.fingerprint) {
                d.rec.pinned.push(PinnedKey {
                    key_type: k.key_type.clone(),
                    fingerprint: k.fingerprint.clone(),
                    public_key: k.public_key.clone(),
                    source: "trust".into(),
                    pinned_at_ms: now,
                });
            }
        }
        d.observed_keys = scanned.to_vec();
        if d.identity == IdentityState::Mismatch {
            d.identity = IdentityState::Unknown;
        }
        d.rec.mismatch = None;
        self.known_hosts_dirty = true;
        let fps: Vec<&str> = scanned.iter().map(|k| k.fingerprint.as_str()).collect();
        self.event(
            Some(name),
            "key_pinned",
            format!(
                "pinned host key(s) {} at {ip} by explicit `lablink trust`{}",
                fps.join(", "),
                if replace {
                    " (replaced previous pins)"
                } else {
                    ""
                }
            ),
        );
        // Verified once the host proves it holds the key (next check).
        self.devices.get_mut(name).unwrap().key_proof_due = Some(ip);
        self.mark(name);
        self.urgent = true;
        Ok(TrustReport {
            schema_version: SCHEMA_VERSION,
            device: name.into(),
            ip: ip.to_string(),
            action: "pinned".into(),
            scanned: key_views(scanned),
            pinned_before,
            pinned_now: self.pinned_view(name),
        })
    }

    pub fn pinned_view(&self, name: &str) -> Vec<KeyView> {
        self.devices
            .get(name)
            .map(|d| {
                d.rec
                    .pinned
                    .iter()
                    .map(|p| KeyView {
                        key_type: p.key_type.clone(),
                        fingerprint: p.fingerprint.clone(),
                        source: Some(p.source.clone()),
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Current IP and port for a trust scan.
    pub fn trust_target(&self, name: &str) -> Result<(String, IpAddr, u16), ApiError> {
        let name = self.require(name)?;
        let d = &self.devices[&name];
        if !d.cfg.ssh {
            return Err(ApiError::new(
                ErrorCode::Refused,
                format!("'{name}' is configured without SSH"),
            ));
        }
        // Its last address may be anybody's machine where the user is now.
        if !self.device_engaged(d) {
            return Err(ApiError::new(
                ErrorCode::Unreachable,
                format!(
                    "'{name}' belongs to {}, which is AWAY: its identity can only be read there (`lablink site use {}` if you are there)",
                    self.site_name(&d.site),
                    d.site
                ),
            ));
        }
        let ip = d.rec.current_ip.ok_or_else(|| {
            ApiError::new(
                ErrorCode::Unreachable,
                format!("'{name}' has no known current address"),
            )
        })?;
        Ok((name, ip, d.cfg.ssh_port))
    }

    // ----------------------------------------------------------- overrides --

    /// Forget a device's pinned keys, addresses, learned MACs and runtime
    /// settings. An adopted device is removed; a configured device starts
    /// over unpinned. Returns the device id and whether it was removed.
    pub fn forget(&mut self, name: &str) -> Result<(String, bool), ApiError> {
        let id = self.require(name)?;
        let d = &self.devices[&id];
        let removed = !d.configured;
        if removed {
            self.devices.remove(&id);
            self.dirty_devices.remove(&id);
            self.removed_devices.insert(id.clone());
        } else {
            let mut fresh = Device::new(d.cfg.clone(), &d.site, true);
            fresh.epoch = d.epoch;
            self.devices.insert(id.clone(), fresh);
            self.mark(&id);
        }
        self.key_sightings.remove(&id);
        self.known_hosts_dirty = true;
        self.sites_stale = true;
        self.urgent = true;
        let what = if removed {
            "removed"
        } else {
            "reset to its config"
        };
        self.event(
            None,
            "device_forgotten",
            format!(
                "'{id}' forgotten by the user ({what}): its pinned keys and addresses were deleted"
            ),
        );
        Ok((id, removed))
    }

    pub fn set(&mut self, name: &str, c: &DeviceChanges) -> Result<DeviceStatus, ApiError> {
        let name = self.require(name)?;
        let configured = self.devices[&name].configured;
        let profile = validate_changes(c, configured, self.devices[&name].cfg.ssh)?;
        let msgs = self.apply_changes(&name, c, profile);
        if !msgs.is_empty() {
            self.event(Some(&name), "settings_changed", msgs.join(", "));
            self.mark(&name);
            self.urgent = true;
        }
        Ok(self.status(&name, lablink_core::time::now_ms()).unwrap())
    }

    /// Apply validated changes; returns one message per changed setting.
    pub(super) fn apply_changes(
        &mut self,
        name: &str,
        c: &DeviceChanges,
        profile: Option<Option<Profile>>,
    ) -> Vec<String> {
        let d = self.devices.get_mut(name).unwrap();
        let clear = |s: &String| if s.is_empty() { None } else { Some(s.clone()) };
        let mut msgs = Vec::new();
        if let Some(path) = &c.identity_file {
            d.rec.overrides.identity_file = clear(path);
            d.auth = AuthState::Unknown;
            msgs.push("SSH identity selected".into());
        }
        if let Some(l) = &c.label {
            d.rec.overrides.label = clear(l);
            msgs.push(format!("label = {l:?}"));
        }
        if let Some(u) = &c.username {
            d.rec.overrides.username = clear(u);
            d.auth = AuthState::Unknown;
            msgs.push(format!("username = {u:?}"));
        }
        if let Some(n) = &c.notes {
            d.rec.overrides.notes = clear(n);
            msgs.push("notes updated".into());
        }
        if let Some(m) = c.monitoring {
            d.rec.overrides.monitoring = Some(m);
            if !m {
                d.net.reset();
                d.port.reset();
            }
            msgs.push(format!("monitoring = {m}"));
        }
        if let Some(p) = profile {
            d.rec.overrides.profile = p;
            msgs.push(format!("profile = {}", p.map_or("none", |p| p.as_str())));
        }
        if let Some(s) = c.ssh {
            d.rec.overrides.ssh = Some(s);
            msgs.push(format!("ssh = {s}"));
        }
        d.apply_runtime_ssh();
        if c.recheck && d.cfg.ssh {
            // A failed session may be the first sign of a changed host key.
            // Recheck identity before attempting another login.
            d.identity_recheck = true;
            d.auth_recheck = true;
            if d.auth != AuthState::Ok {
                d.auth = AuthState::Unknown;
            }
        }
        msgs
    }

    /// Track a discovered host under a new name, with optional settings
    /// (label, username, profile, SSH on/off). Never pins a host key.
    pub fn adopt(
        &mut self,
        ip: IpAddr,
        name: &str,
        site: Option<&str>,
        changes: &DeviceChanges,
        now: u64,
    ) -> Result<DeviceStatus, ApiError> {
        if !lablink_core::config::valid_name(name) {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                format!("invalid device name '{name}'"),
            ));
        }
        let site = self.adoption_site(ip, site)?;
        if self
            .devices
            .values()
            .any(|d| d.site == site && d.cfg.answers_to(name))
        {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                format!(
                    "site '{}' already has a device named '{name}'",
                    self.site_name(&site)
                ),
            ));
        }
        let profile = validate_changes(changes, false, true)?;
        if !self.discovered.contains_key(&ip) {
            return Err(ApiError::new(
                ErrorCode::DeviceNotFound,
                format!("{ip} is not in the discovered-host list (run `lablink discover`)"),
            ));
        }
        let rec = self.discovered.remove(&ip).expect("checked above");
        self.removed_discovered.insert(ip);
        let mut d = Device::new(DeviceConfig::named(name), &site, false);
        d.rec.adopted = true;
        d.rec.current_ip = Some(ip);
        d.rec.first_seen_ms = Some(rec.first_seen_ms);
        d.rec.last_seen_ms = Some(rec.last_seen_ms);
        if let Some(m) = &rec.mac {
            d.rec.learned_macs.insert(m.clone());
        }
        if let Some(h) = rec
            .hostname
            .as_ref()
            .filter(|h| lablink_core::config::valid_hostname(h))
        {
            d.rec.learned_hostnames.insert(normalize_hostname(h));
        }
        touch_address(
            &mut d.rec,
            ip,
            "adopt",
            rec.mac.clone(),
            self.network_name_for(Some(&site), ip),
            self.ifname(ip),
            now,
        );
        d.observed_keys = rec.keys.clone();
        let id = d.id.clone();
        self.devices.insert(id.clone(), d);
        let settings = self.apply_changes(&id, changes, profile);
        let label = self.label_of(&id);
        let next = if self.devices[&id].cfg.ssh {
            format!("host key not pinned yet; run `lablink trust {label}`")
        } else {
            "network-only, no SSH".to_string()
        };
        let extra = if settings.is_empty() {
            String::new()
        } else {
            format!("; {}", settings.join(", "))
        };
        self.event(
            Some(&id),
            "adopted",
            format!(
                "adopted {ip} as '{name}' at site '{}' ({next}){extra}",
                self.site_name(&site)
            ),
        );
        self.mark(&id);
        self.urgent = true;
        Ok(self.status(&id, now).unwrap())
    }

    /// The site a newly adopted device joins: the one named, else the only
    /// engaged site whose networks contain the address, else the only
    /// active site, else the only site.
    pub(super) fn adoption_site(&self, ip: IpAddr, site: Option<&str>) -> Result<String, ApiError> {
        if let Some(s) = site {
            return self.cfg.site(s).map(|x| x.id.clone()).ok_or_else(|| {
                ApiError::new(
                    ErrorCode::BadRequest,
                    format!("unknown site '{s}' (see `lablink sites`)"),
                )
            });
        }
        if self.cfg.sites.is_empty() {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "no site is configured yet: run `lablink init` (or create a site in the GUI) first",
            ));
        }
        let containing = self.allowlist.sites_containing(ip);
        let engaged: Vec<&String> = containing.iter().filter(|s| self.site_engaged(s)).collect();
        if let [one] = engaged.as_slice() {
            return Ok((*one).clone());
        }
        if let [one] = containing.as_slice() {
            return Ok(one.clone());
        }
        let active: Vec<&lablink_core::config::SiteConfig> = self
            .cfg
            .sites
            .iter()
            .filter(|s| self.site_state(&s.id) == SiteState::Active)
            .collect();
        if let [one] = active.as_slice() {
            return Ok(one.id.clone());
        }
        if let [one] = self.cfg.sites.as_slice() {
            return Ok(one.id.clone());
        }
        Err(ApiError::new(
            ErrorCode::BadRequest,
            format!(
                "cannot tell which site {ip} belongs to; choose one with --site ({})",
                self.cfg
                    .sites
                    .iter()
                    .map(|s| s.id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ))
    }
}

/// Addresses LabLink can probe and hand to ssh without an interface scope:
/// excludes unspecified, loopback, multicast and IPv6 link-local addresses.
/// Check runtime changes before anything is modified. Returns the parsed
/// profile change (`Some(None)` clears the profile).
pub fn validate_changes(
    c: &DeviceChanges,
    configured: bool,
    configured_ssh: bool,
) -> Result<Option<Option<Profile>>, ApiError> {
    let bad = |m: String| Err(ApiError::new(ErrorCode::BadRequest, m));
    if let Some(path) = &c.identity_file {
        if !path.is_empty() && !lablink_core::config::valid_ssh_identity_path(path) {
            return bad(
                "SSH identity path must be absolute and contain only letters, digits, / . _ -"
                    .into(),
            );
        }
    }
    if let Some(u) = &c.username {
        if !u.is_empty() && !lablink_core::config::valid_username(u) {
            return bad(format!("invalid username '{u}'"));
        }
    }
    if let Some(l) = &c.label {
        if l.len() > 64 || l.chars().any(char::is_control) {
            return bad("label must be at most 64 printable characters".into());
        }
    }
    if let Some(n) = &c.notes {
        if !lablink_core::config::valid_notes(n) {
            return bad(
                "notes must be at most 2000 characters, without control characters other than newline and tab"
                    .into(),
            );
        }
    }
    let profile = match c.profile.as_deref() {
        None => None,
        Some("") => Some(None),
        Some(s) => match Profile::parse(s) {
            Some(p) => Some(Some(p)),
            None => {
                let names: Vec<&str> = Profile::ALL.iter().map(|p| p.as_str()).collect();
                return bad(format!(
                    "unknown profile '{s}' (expected one of: {})",
                    names.join(", ")
                ));
            }
        },
    };
    if configured {
        if c.ssh.is_some() {
            return bad("this device is defined in the config file; change `ssh:` there".into());
        }
        if let Some(Some(p)) = profile {
            if !p.uses_ssh() && configured_ssh {
                return bad(format!(
                    "profile {} needs `ssh: false`, and this device is defined in the config file with SSH; change it there",
                    p.as_str()
                ));
            }
        }
    }
    Ok(profile)
}
