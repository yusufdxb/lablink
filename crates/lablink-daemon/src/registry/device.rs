//! Device state records, runtime handles, and probe plan/report types.

use super::*;

/// A pinned SSH host key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedKey {
    pub key_type: String,
    pub fingerprint: String,
    #[serde(default)]
    pub public_key: Option<String>,
    /// `config`, `user_known_hosts` or `trust`.
    pub source: String,
    pub pinned_at_ms: u64,
}

/// One address a device has been seen at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressRecord {
    pub ip: IpAddr,
    #[serde(default)]
    pub network_name: Option<String>,
    #[serde(default)]
    pub interface: Option<String>,
    #[serde(default)]
    pub mac: Option<String>,
    pub source: String,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    /// Last time the user adopted the device at this address (explicit
    /// intent, unlike mDNS/DNS answers, which anyone on the network can
    /// forge). The evidence expires.
    #[serde(default)]
    pub last_adopted_ms: u64,
}

/// Runtime overrides set via `lablink set` / the GUI.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Overrides {
    pub identity_file: Option<String>,
    pub label: Option<String>,
    pub username: Option<String>,
    pub monitoring: Option<bool>,
    pub notes: Option<String>,
    /// Profile chosen at adoption or with `lablink set --profile`.
    pub profile: Option<lablink_core::profile::Profile>,
    /// SSH on/off for adopted devices (configured devices use the config).
    pub ssh: Option<bool>,
}

/// The persisted part of a device.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DeviceRecord {
    pub name: String,
    /// Site id (absent in records written before sites existed).
    pub site: Option<String>,
    /// Defined at runtime with `lablink adopt` rather than in the config file.
    pub adopted: bool,
    pub overrides: Overrides,
    pub learned_macs: BTreeSet<String>,
    pub learned_hostnames: BTreeSet<String>,
    pub mdns_names: BTreeSet<String>,
    pub pinned: Vec<PinnedKey>,
    pub current_ip: Option<IpAddr>,
    pub addresses: Vec<AddressRecord>,
    pub first_seen_ms: Option<u64>,
    pub last_seen_ms: Option<u64>,
    pub active_username: Option<String>,
    /// The security finding while the identity is MISMATCH, kept across a
    /// restart so the stop does not fade into "unknown".
    pub mismatch: Option<String>,
}

/// A host seen on the network that is not a tracked device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredRecord {
    pub ip: IpAddr,
    #[serde(default)]
    pub mac: Option<String>,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub sources: BTreeSet<String>,
    #[serde(default)]
    pub ssh_port: PortState,
    #[serde(default)]
    pub keys: Vec<HostKey>,
    #[serde(default)]
    pub note: Option<String>,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    #[serde(default)]
    pub last_tcp_ms: u64,
    #[serde(default)]
    pub last_keyscan_ms: u64,
}

/// Runtime state of one service check.
#[derive(Clone)]
pub struct ServiceSlot {
    pub check: std::sync::Arc<dyn crate::services::ServiceCheck>,
    pub state: ServiceState,
    pub detail: Option<String>,
    pub last_run_ms: u64,
}

impl std::fmt::Debug for ServiceSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceSlot")
            .field("name", &self.check.name())
            .field("state", &self.state)
            .finish()
    }
}

/// Live state of one tracked device.
#[derive(Debug, Clone)]
pub struct Device {
    /// Canonical `site/name`, the registry key.
    pub id: String,
    /// Site id.
    pub site: String,
    pub cfg: DeviceConfig,
    pub services: Vec<ServiceSlot>,
    pub configured: bool,
    pub rec: DeviceRecord,
    pub net: NetTracker,
    pub port: PortTracker,
    pub auth: AuthState,
    pub identity: IdentityState,
    pub latency_ms: Option<u64>,
    pub observed_keys: Vec<HostKey>,
    pub identity_signal: Option<Signal>,
    pub identity_ip: Option<IpAddr>,
    pub auth_ip: Option<IpAddr>,
    pub last_error: Option<String>,
    pub last_check_ms: u64,
    pub last_port_check_ms: u64,
    pub last_identity_check_ms: u64,
    pub last_auth_check_ms: u64,
    pub last_resolve_ms: u64,
    /// Port transitioned to open since the last identity check.
    pub port_opened: bool,
    /// Port transitioned to open since the last login check. Separate from
    /// `port_opened` because the identity check consumes that flag first, and
    /// a previously failed login must also be re-checked when SSH comes back.
    pub auth_recheck: bool,
    /// Evidence that a different machine may now answer at the current
    /// address (link-layer address changed): re-verify the host key now.
    pub identity_recheck: bool,
    /// This device has answered ICMP at least once.
    pub icmp_answered: bool,
    /// ICMP failed while TCP showed the host up (ICMP filtered).
    pub icmp_misses_while_up: u32,
    /// Names (mDNS/DNS) that moved the device to its current address. The
    /// next host-key check carries them, so a key that contradicts the pin
    /// at an address claimed by name is a MISMATCH, not an address reuse.
    pub attributed_names: Vec<String>,
    /// The host at this address presented a pinned key; it becomes Verified
    /// only after proving it holds the key (`Mode::KeyProof`): anyone can
    /// replay a public key to ssh-keyscan.
    pub key_proof_due: Option<IpAddr>,
    /// When this device last proved it holds its pinned key (0: not since
    /// the daemon started). Only proofs after the current default gateways
    /// appeared count as evidence of where the user is.
    pub proven_ms: u64,
    /// `remote.tailscale`: this device's address inside its tailnet (scoped,
    /// see `lablink_core::tailnet`), present only while its `tailscaled`
    /// confirms the configured tailnet, address and node; else why not.
    /// `None` without `remote`.
    pub remote: Option<Result<IpAddr, String>>,
    /// Distinct for every device the registry starts tracking: a monitor
    /// stops when its device is forgotten, even if one is adopted again
    /// under the same name.
    pub epoch: u64,
    pub(super) persisted_last_seen_ms: u64,
    /// Addresses this device lost to another host (an unknown key or another
    /// device answered there), with the time. The check plan does not try
    /// them again from the device's own address history until
    /// `RELEASED_RECHECK_MS` has passed: otherwise every check re-located the
    /// device at the old address and released it again, a loop that flooded
    /// the history. Discovery still attributes the device there at once if it
    /// comes back and presents its pinned key.
    pub released: BTreeMap<IpAddr, u64>,
}

/// How long an address a device lost to another host is left out of its
/// check plan (see `Device::released`).
pub(super) const RELEASED_RECHECK_MS: u64 = 10 * 60 * 1000;

/// Local addresses tried before a device's tailnet address in one check.
pub(super) const MAX_LOCAL_CANDIDATES: usize = 4;

static NEXT_EPOCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

impl Device {
    pub(super) fn new(cfg: DeviceConfig, site: &str, configured: bool) -> Self {
        let rec = DeviceRecord {
            name: cfg.name.clone(),
            site: Some(site.to_string()),
            adopted: !configured,
            ..Default::default()
        };
        let services = crate::services::from_config(&cfg)
            .into_iter()
            .map(|check| ServiceSlot {
                check,
                state: ServiceState::Unknown,
                detail: None,
                last_run_ms: 0,
            })
            .collect();
        let remote = cfg
            .remote
            .is_some()
            .then(|| Err("Tailscale has not been asked yet".to_string()));
        Self {
            id: device_id(site, &cfg.name),
            remote,
            site: site.to_string(),
            services,
            cfg,
            configured,
            rec,
            net: NetTracker::default(),
            port: PortTracker::default(),
            auth: AuthState::Unknown,
            identity: IdentityState::Unknown,
            latency_ms: None,
            observed_keys: Vec::new(),
            identity_signal: None,
            identity_ip: None,
            auth_ip: None,
            last_error: None,
            last_check_ms: 0,
            last_port_check_ms: 0,
            last_identity_check_ms: 0,
            last_auth_check_ms: 0,
            last_resolve_ms: 0,
            port_opened: false,
            auth_recheck: false,
            identity_recheck: false,
            icmp_answered: false,
            icmp_misses_while_up: 0,
            attributed_names: Vec::new(),
            key_proof_due: None,
            proven_ms: 0,
            epoch: NEXT_EPOCH.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            persisted_last_seen_ms: 0,
            released: BTreeMap::new(),
        }
    }

    pub fn name(&self) -> &str {
        &self.cfg.name
    }

    /// The device's confirmed address in its tailnet.
    pub fn remote_ip(&self) -> Option<IpAddr> {
        self.remote.as_ref()?.as_ref().ok().copied()
    }

    /// Whether `ip` may be tried for this device. One with `remote` is
    /// reached over Tailscale only at its confirmed address, never by dialling
    /// a Tailscale address found elsewhere.
    pub(super) fn may_use(&self, ip: IpAddr) -> bool {
        self.remote.is_none() || self.remote_ip() == Some(ip) || !tailscale_address(ip)
    }

    /// Its current address is the one in its tailnet.
    pub(super) fn on_tailnet(&self) -> bool {
        self.remote.is_some() && self.rec.current_ip.is_some_and(tailscale_address)
    }

    /// What is written to the cache. The tailnet address of a configured
    /// device is asked for again at every start, and its internal form means
    /// nothing to an older LabLink reading the same cache.
    pub(super) fn persistent_record(&self) -> std::borrow::Cow<'_, DeviceRecord> {
        use std::borrow::Cow;
        if self.remote.is_none() {
            return Cow::Borrowed(&self.rec);
        }
        let mut rec = self.rec.clone();
        rec.current_ip = rec.current_ip.filter(|ip| !tailscale_address(*ip));
        rec.addresses.retain(|a| !tailscale_address(a.ip));
        Cow::Owned(rec)
    }

    /// Give up the current address without blaming anyone.
    pub(super) fn unlocate(&mut self) {
        self.rec.current_ip = None;
        self.net.reset();
        self.reset_runtime_for_new_ip();
    }

    pub fn monitoring(&self) -> bool {
        self.rec.overrides.monitoring.unwrap_or(self.cfg.monitor)
    }

    /// Effective profile: the runtime override, else the config.
    pub fn profile(&self) -> Option<lablink_core::profile::Profile> {
        self.rec.overrides.profile.or(self.cfg.profile)
    }

    /// Adopted devices have no config entry: their SSH switch lives in the
    /// overrides (a network-only profile always means no SSH).
    pub(super) fn apply_runtime_ssh(&mut self) {
        if self.configured {
            return;
        }
        let ssh =
            self.rec.overrides.ssh.unwrap_or(true) && self.profile().is_none_or(|p| p.uses_ssh());
        if ssh != self.cfg.ssh {
            self.cfg.ssh = ssh;
            self.cfg.auth_check = ssh;
            self.port.reset();
            self.auth = AuthState::Unknown;
            self.port_opened = ssh;
            self.auth_recheck = ssh;
        }
    }

    pub fn label(&self) -> Option<String> {
        self.rec
            .overrides
            .label
            .clone()
            .or_else(|| self.cfg.label.clone())
    }

    /// Username used for `ssh`/`exec`: explicit override, else the one that
    /// last authenticated, else the first configured, else none (ssh config decides).
    pub fn username(&self) -> Option<String> {
        self.rec
            .overrides
            .username
            .clone()
            .or_else(|| self.rec.active_username.clone())
            .or_else(|| self.cfg.usernames.first().cloned())
    }

    /// Usernames for the auth check, in order, deduplicated. An override is
    /// what `ssh`/`exec` will use, so it is the only one checked: another
    /// user that works would report a login that `exec` then cannot make.
    pub fn auth_usernames(&self) -> Vec<Option<String>> {
        if let Some(u) = &self.rec.overrides.username {
            return vec![Some(u.clone())];
        }
        let mut v: Vec<String> = Vec::new();
        for u in self
            .rec
            .overrides
            .username
            .iter()
            .chain(self.rec.active_username.iter())
            .chain(self.cfg.usernames.iter())
        {
            if !v.contains(u) {
                v.push(u.clone());
            }
        }
        if v.is_empty() {
            vec![None]
        } else {
            v.into_iter().map(Some).collect()
        }
    }

    pub fn ssh_host(&self, multi_site: bool) -> String {
        self.cfg.ssh_host.clone().unwrap_or_else(|| {
            if multi_site && !self.configured {
                format!("{}.{}", self.site, self.cfg.name)
            } else {
                self.cfg.name.clone()
            }
        })
    }

    pub fn pinned_fingerprints(&self) -> BTreeSet<String> {
        self.cfg
            .host_key_fingerprints
            .iter()
            .cloned()
            .chain(self.rec.pinned.iter().map(|p| p.fingerprint.clone()))
            .collect()
    }

    /// Pins with a public-key blob (usable in known_hosts).
    pub(super) fn usable_pins(&self) -> Vec<&PinnedKey> {
        self.rec
            .pinned
            .iter()
            .filter(|p| p.public_key.is_some())
            .collect()
    }

    pub(super) fn known_identity(&self) -> KnownIdentity {
        KnownIdentity {
            name: self.id.clone(),
            pinned: self.pinned_fingerprints(),
            pinned_types: self
                .rec
                .pinned
                .iter()
                .filter(|p| !p.key_type.is_empty())
                .map(|p| p.key_type.clone())
                .collect(),
            pin_types_known: self.pinned_fingerprints().iter().all(|f| {
                self.rec
                    .pinned
                    .iter()
                    .any(|p| &p.fingerprint == f && !p.key_type.is_empty())
            }),
            macs: self
                .cfg
                .normalized_macs()
                .into_iter()
                .chain(self.rec.learned_macs.iter().cloned())
                .collect(),
            names: self
                .cfg
                .hostnames
                .iter()
                .map(|h| normalize_hostname(h))
                .chain(self.rec.learned_hostnames.iter().cloned())
                .chain(self.rec.mdns_names.iter().cloned())
                .collect(),
            static_ips: self
                .cfg
                .expected_ip_addrs()
                .into_iter()
                .chain(self.remote_ip())
                .collect(),
            current_ip: self.rec.current_ip,
            previous_ips: self
                .rec
                .addresses
                .iter()
                .map(|a| a.ip)
                .filter(|ip| Some(*ip) != self.rec.current_ip)
                .collect(),
        }
    }

    pub fn discovery(&self) -> DiscoveryState {
        if self.rec.first_seen_ms.is_none() {
            DiscoveryState::NeverSeen
        } else if self.rec.current_ip.is_some()
            && matches!(
                self.net.state,
                NetworkState::Online | NetworkState::Degraded
            )
        {
            DiscoveryState::Located
        } else {
            DiscoveryState::Searching
        }
    }

    pub(super) fn healthy(&self) -> bool {
        self.rec.current_ip.is_some()
            && matches!(
                self.net.state,
                NetworkState::Online | NetworkState::Degraded
            )
    }

    /// Nothing checks it from now on: what was seen is not current any more.
    pub(super) fn park(&mut self) {
        self.net.reset();
        self.port.reset();
        self.auth = AuthState::Unknown;
        self.latency_ms = None;
        if self.identity != IdentityState::Mismatch {
            self.identity = IdentityState::Unknown;
        }
        self.identity_ip = None;
        self.auth_ip = None;
        self.port_opened = false;
        self.auth_recheck = true;
        for s in &mut self.services {
            s.state = ServiceState::Unknown;
        }
    }

    pub(super) fn reset_runtime_for_new_ip(&mut self) {
        self.port.reset();
        self.auth = AuthState::Unknown;
        if self.identity != IdentityState::Mismatch {
            self.identity = IdentityState::Unknown;
        }
        self.identity_ip = None;
        self.auth_ip = None;
        self.latency_ms = None;
        self.icmp_misses_while_up = 0;
        self.attributed_names.clear();
        self.key_proof_due = None;
    }
}

/// What a monitor should probe next for one device.
#[derive(Debug, Clone)]
pub struct CheckPlan {
    pub name: String,
    /// Gateway to check through (device not directly reachable from here).
    pub via: Option<String>,
    pub candidates: Vec<IpAddr>,
    pub hostnames_to_resolve: Vec<String>,
    pub ssh: bool,
    pub port: u16,
    pub port_check_due: bool,
    pub icmp_usable: bool,
}

/// Result of one liveness probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeReport {
    pub ip: IpAddr,
    pub up: bool,
    /// `None` when the port was not checked this round.
    pub port: Option<PortState>,
    pub rtt: Option<Duration>,
    pub method: &'static str,
    pub detail: Option<String>,
    /// ICMP answered (Some(true)), timed out (Some(false)), or was not tried.
    pub icmp_answered: Option<bool>,
}

/// Follow-up SSH work due after a probe.
#[derive(Debug, Clone, Default)]
pub struct FollowUp {
    pub keyscan: Option<(IpAddr, u16)>,
    pub auth: Vec<Target>,
}

/// Keys the user's own `~/.ssh/known_hosts` trusts, split by how the entry
/// was keyed: under one of the device's names, or under its bare IP.
#[derive(Debug, Clone, Default)]
pub struct UserKnown {
    pub by_name: Vec<HostKey>,
    pub by_ip: Vec<HostKey>,
}
