//! Target resolution, known_hosts export, and gateway-routed connectivity.

use super::*;

impl Registry {
    // ------------------------------------------------------------- resolve --

    pub(super) fn ssh_cfg(&self) -> &SshConfig {
        &self.cfg.ssh
    }

    /// Build the OpenSSH target for `name`.
    pub fn target_for(&self, name: &str, username: Option<String>) -> Result<Target, ApiError> {
        let r = self.resolve_inner(name, username, true, false, false)?;
        Target::from_resolve(&r).map_err(|e| ApiError::new(ErrorCode::IdentityMismatch, e))
    }

    /// Resolve for `lablink ssh/exec`; `batch` as in `resolve_inner`.
    pub fn resolve(&self, name: &str, batch: bool) -> Result<ResolveResult, ApiError> {
        let id = self.require(name)?;
        let d = &self.devices[&id];
        let own = self.resolve_inner(&id, d.username(), batch, false, false);
        // `site/name` names one network: use that one or fail.
        if split_ref(name).0.is_some() || self.reachable(d) {
            return own;
        }
        let Some(other) = self.same_machine_elsewhere(d) else {
            return own;
        };
        let mut r = self.resolve_inner(&other.id, other.username(), batch, false, false)?;
        r.fallback_for = Some(self.label_of(&id));
        Ok(r)
    }

    /// `d` belongs to a tailnet this computer is not connected to now.
    pub(super) fn cut_off(&self, d: &Device) -> bool {
        self.tailnets
            .get(&d.site)
            .is_some_and(|v| v.state != TailnetState::Connected)
    }

    /// LabLink can reach `d` now, through its gateway if it needs one.
    pub(super) fn reachable(&self, d: &Device) -> bool {
        d.healthy()
            && !self.cut_off(d)
            && self
                .route_via(d)
                .is_none_or(|gw| self.gateway_target(&gw).is_ok())
    }

    /// The same physical machine on another network: a tailnet is involved
    /// and it proved a host key that is pinned for `d` too. Never used for a
    /// device whose own address presented a wrong key.
    pub(super) fn same_machine_elsewhere(&self, d: &Device) -> Option<&Device> {
        if d.identity == IdentityState::Mismatch {
            return None;
        }
        let pins = d.pinned_fingerprints();
        self.devices
            .values()
            .filter(|o| o.id != d.id)
            .filter(|o| self.is_tailnet(&o.site) || self.is_tailnet(&d.site))
            .filter(|o| o.identity == IdentityState::Verified && self.reachable(o))
            .filter(|o| {
                o.observed_keys
                    .iter()
                    .any(|k| pins.contains(&k.fingerprint))
            })
            .max_by_key(|o| o.auth == AuthState::Ok)
    }

    /// Files requires verified, unambiguous pins and a fresh gateway route.
    pub fn resolve_files(&self, reference: &str) -> Result<ResolveResult, ApiError> {
        let id = self.require(reference)?;
        let d = &self.devices[&id];
        self.resolve_inner(&id, d.username(), true, false, true)
    }

    /// `batch_jump`: a ProxyCommand through a gateway must not prompt
    /// (daemon checks, batch `exec`, doctor, the app); `lablink ssh` and
    /// `exec --interactive-auth` allow prompts on the user's terminal.
    /// `for_proof`: only for the credential-free possession proof, which
    /// may address a device in MISMATCH.
    pub(super) fn resolve_inner(
        &self,
        name: &str,
        username: Option<String>,
        batch_jump: bool,
        for_proof: bool,
        for_files: bool,
    ) -> Result<ResolveResult, ApiError> {
        let d = self.devices.get(name).ok_or_else(|| {
            ApiError::new(
                ErrorCode::DeviceNotFound,
                format!("unknown device '{name}'"),
            )
        })?;
        if for_files {
            if d.identity != IdentityState::Verified || d.usable_pins().is_empty() {
                return Err(ApiError::new(
                    ErrorCode::IdentityMismatch,
                    "Files requires a verified, pinned device identity",
                ));
            }
            let pins = d.pinned_fingerprints();
            if self
                .devices
                .values()
                .filter(|other| {
                    // One machine on two networks is not an ambiguity.
                    other.site == d.site
                        || !(self.is_tailnet(&other.site) || self.is_tailnet(&d.site))
                })
                .any(|other| other.id != d.id && !pins.is_disjoint(&other.pinned_fingerprints()))
            {
                return Err(ApiError::new(
                    ErrorCode::IdentityMismatch,
                    "Files refuses ambiguous identity: host keys are pinned to multiple devices",
                ));
            }
        }
        if !d.cfg.ssh {
            return Err(ApiError::new(
                ErrorCode::Refused,
                format!("'{name}' is configured without SSH (ssh: false)"),
            ));
        }
        if d.identity == IdentityState::Mismatch && !for_proof {
            return Err(ApiError::new(
                ErrorCode::IdentityMismatch,
                format!(
                    "refusing to connect to '{name}': {}",
                    d.last_error.clone().unwrap_or_else(|| {
                        "SSH host key does not match the pinned identity".into()
                    })
                ),
            ));
        }
        if self.cut_off(d) {
            let v = &self.tailnets[&d.site];
            return Err(ApiError::new(
                ErrorCode::Unreachable,
                format!(
                    "tailnet {} is not connected on this computer ({})",
                    self.site_name(&d.site),
                    v.error.as_deref().unwrap_or("unknown reason")
                ),
            ));
        }
        let ip = d.rec.current_ip.ok_or_else(|| {
            if let Some(Err(e)) = &d.remote {
                ApiError::new(
                    ErrorCode::Unreachable,
                    format!(
                        "'{}' was not found on a local network, and there is no path over Tailscale: {e}",
                        self.label_of(name)
                    ),
                )
            } else if self.site_state(&d.site) == SiteState::Away && !self.reached_remotely(d) {
                ApiError::new(
                    ErrorCode::Unreachable,
                    format!(
                        "'{}' belongs to {}, which is AWAY: LabLink does not look for it while you are elsewhere (switch with `lablink site use {}`)",
                        self.label_of(name),
                        self.site_name(&d.site),
                        d.site
                    ),
                )
            } else {
                ApiError::new(
                    ErrorCode::Unreachable,
                    format!(
                        "'{}' has no known current address ({:?}); try `lablink discover`",
                        self.label_of(name),
                        d.discovery()
                    ),
                )
            }
        })?;
        let proxy_command = match self.route_via(d) {
            Some(gw) => {
                let gw_label = self.label_of(&gw);
                let name = self.label_of(name);
                let g = self.devices.get(&gw).ok_or_else(|| {
                    ApiError::new(
                        ErrorCode::Unreachable,
                        format!("gateway '{gw_label}' is not a known device"),
                    )
                })?;
                // Never tunnel through a gateway whose identity LabLink has not
                // verified against a pin: the hop must run with LabLink's
                // HostKeyAlias + StrictHostKeyChecking=yes, not the user's
                // fallback policy.
                if g.identity != IdentityState::Verified || g.usable_pins().is_empty() {
                    return Err(ApiError::new(
                        ErrorCode::Refused,
                        format!(
                            "'{name}' is reached via '{gw_label}', whose host key is not verified against a pin (identity: {}); verify it with `lablink trust {gw_label}` first",
                            format!("{:?}", g.identity).to_lowercase()
                        ),
                    ));
                }
                let gr = self
                    .resolve_inner(&gw, g.username(), true, false, for_files)
                    .map_err(|e| {
                        ApiError::new(
                            e.code,
                            format!(
                                "'{name}' is reached via '{gw_label}', which cannot be used: {}",
                                e.message
                            ),
                        )
                    })?;
                let mut gt = Target::from_resolve(&gr)
                    .map_err(|e| ApiError::new(ErrorCode::IdentityMismatch, e))?;
                if for_files || (batch_jump && !self.cfg.ssh.reuse_control_master) {
                    gt.options.insert("ControlPath".into(), "none".into());
                }
                Some(if for_files {
                    lablink_ssh::proxy_command_through_files(&gt)
                } else {
                    lablink_ssh::proxy_command_through(&gt, batch_jump)
                })
            }
            None => match (self.tailnet_at(ip), lablink_core::tailnet::unscoped(ip)) {
                (Some(t), Some((_, v4))) => {
                    Some(crate::tailnet::proxy_command(t, v4, d.cfg.ssh_port))
                }
                _ => None,
            },
        };
        let has_pins = !d.pinned_fingerprints().is_empty();
        let usable = !d.usable_pins().is_empty();
        if has_pins && !usable {
            return Err(ApiError::new(
                ErrorCode::Unreachable,
                format!("'{name}' has pinned fingerprints that have not been checked against the host yet; wait for the daemon to verify it (`lablink status {name}`)"),
            ));
        }
        let (alias, kh) = if usable {
            (
                Some(host_key_alias(&d.site, &d.cfg.name)),
                Some(self.known_hosts_path.display().to_string()),
            )
        } else {
            (None, None)
        };
        // Only a master LabLink opened with this device's pins may carry a
        // session; never one the user's config named (ssh.options cannot
        // set ControlPath, so this is the only one on the command line).
        let mut ssh_options = self.ssh_cfg().options.clone();
        let control_path = match (&alias, &self.control_dir) {
            (Some(a), Some(dir)) if self.cfg.ssh.reuse_control_master && !for_files => {
                let pins: Vec<&str> = d
                    .usable_pins()
                    .iter()
                    .map(|p| p.fingerprint.as_str())
                    .collect();
                lablink_ssh::control_path(dir, a, &pins)
            }
            _ => None,
        };
        ssh_options.insert(
            "ControlPath".into(),
            control_path.unwrap_or_else(|| "none".into()),
        );
        if let Some(path) = &d.rec.overrides.identity_file {
            // The key chosen during onboarding wins over user config, and
            // onboarded connections never reuse a pre-existing master
            // socket or forward the agent.
            ssh_options.retain(|k, _| {
                ![
                    "IdentityFile",
                    "ControlPath",
                    "ControlMaster",
                    "ForwardAgent",
                ]
                .iter()
                .any(|forced| k.eq_ignore_ascii_case(forced))
            });
            ssh_options.insert("IdentityFile".into(), path.clone());
            ssh_options.insert("ControlPath".into(), "none".into());
            ssh_options.insert("ControlMaster".into(), "no".into());
            ssh_options.insert("ForwardAgent".into(), "no".into());
        } else if let Some(path) = &d.cfg.identity_file {
            ssh_options.retain(|k, _| {
                !["IdentityFile", "IdentitiesOnly"]
                    .iter()
                    .any(|own| k.eq_ignore_ascii_case(own))
            });
            // Quoted: ssh would split the value at a space.
            ssh_options.insert("IdentityFile".into(), format!("\"{path}\""));
            ssh_options.insert("IdentitiesOnly".into(), "yes".into());
        }
        Ok(ResolveResult {
            schema_version: SCHEMA_VERSION,
            name: d.cfg.name.clone(),
            id: d.id.clone(),
            site_name: self.site_name(&d.site),
            shared_name: self.label_of(&d.id) != d.cfg.name,
            site_away: !self.device_engaged(d),
            ip: ip.to_string(),
            port: d.cfg.ssh_port,
            ssh_host: d.ssh_host(self.cfg.sites.len() > 1),
            username,
            identity: d.identity,
            color: self
                .status(name, lablink_core::time::now_ms())
                .map(|s| s.color)
                .unwrap_or(Color::Gray),
            network: d.net.state,
            host_key_alias: alias,
            known_hosts_file: kh,
            ssh_binary: self.ssh_cfg().binary.clone(),
            connect_timeout_s: self.ssh_cfg().connect_timeout_s,
            ssh_options,
            proxy_command,
            network_path: self
                .cfg
                .tailnet(&d.site)
                .or_else(|| self.tailnet_at(ip))
                .map(|t| t.name.clone()),
            fallback_for: None,
        })
    }

    pub fn known_hosts_entries(&self) -> Vec<KnownHostsEntry> {
        let mut v = Vec::new();
        for d in self.devices.values() {
            for p in d.usable_pins() {
                v.push(KnownHostsEntry {
                    alias: host_key_alias(&d.site, &d.cfg.name),
                    key_type: p.key_type.clone(),
                    public_key: p.public_key.clone().unwrap_or_default(),
                });
            }
        }
        v
    }
}

impl Registry {
    /// The gateway to use for `d`, if it is configured with `via` and none of
    /// its expected addresses lies on a directly attached network.
    pub fn route_via(&self, d: &Device) -> Option<String> {
        let gw = device_id(&d.site, d.cfg.via.as_deref()?);
        let attached = self.snapshot.as_ref().is_some_and(|s| {
            d.cfg
                .expected_ip_addrs()
                .iter()
                .any(|ip| s.interface_for(*ip).is_some())
        });
        (!attached || self.reached_remotely(d)).then_some(gw)
    }

    /// A ready-to-use OpenSSH target for a gateway: it must be reachable,
    /// its host key verified and its login working. Commands are never sent
    /// through a gateway LabLink has not identified.
    pub fn gateway_target(&self, gw: &str) -> Result<Target, String> {
        let label = self.label_of(gw);
        let g = self
            .devices
            .get(gw)
            .ok_or_else(|| format!("gateway '{label}' is not a known device"))?;
        if !g.healthy() {
            return Err(format!("gateway '{label}' is not reachable"));
        }
        if g.identity != IdentityState::Verified {
            return Err(format!(
                "gateway '{label}' host key is not verified ({})",
                format!("{:?}", g.identity).to_lowercase()
            ));
        }
        if g.auth != AuthState::Ok {
            return Err(format!(
                "gateway '{label}' SSH login is not working ({})",
                format!("{:?}", g.auth).to_lowercase()
            ));
        }
        let r = self
            .resolve_inner(gw, g.username(), true, false, false)
            .map_err(|e| e.message)?;
        Target::from_resolve(&r)
    }

    /// The device cannot be observed because its gateway is unusable.
    pub fn via_unavailable(&mut self, name: &str, reason: String, now: u64) {
        let Some(d) = self.devices.get_mut(name) else {
            return;
        };
        d.last_check_ms = now;
        let changed = d.last_error.as_deref() != Some(reason.as_str())
            || d.net.state != NetworkState::Unknown;
        d.net.reset();
        d.port.reset();
        d.latency_ms = None;
        d.last_error = Some(reason.clone());
        if changed {
            self.event(
                Some(name),
                "via_unavailable",
                format!("cannot check: {reason}"),
            );
            self.mark(name);
        }
    }
}

impl Registry {
    /// The gateway has not been checked yet since startup: wait quietly
    /// instead of reporting it unusable.
    pub fn gateway_pending(&self, gw: &str) -> bool {
        // Not yet checked since startup, or reachable but its host key / login
        // has not been verified yet: wait instead of reporting it unusable.
        self.devices.get(gw).is_some_and(|g| {
            g.net.state == NetworkState::Unknown
                || (g.healthy() && g.identity == IdentityState::Unknown)
                || (g.healthy()
                    && g.identity == IdentityState::Verified
                    && g.auth == AuthState::Unknown)
        })
    }
}

impl Registry {
    /// `ip` lies on a directly attached, up interface.
    pub fn is_attached_ip(&self, ip: IpAddr) -> bool {
        self.snapshot
            .as_ref()
            .is_some_and(|s| s.interface_for(ip).is_some())
    }
}
