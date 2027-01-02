//! The device registry: the single owner of all device state.
//!
//! All mutation happens through methods on [`Registry`], under one mutex held
//! for short, non-blocking critical sections (no I/O inside). Network work is
//! done by the monitors and the discovery coordinator, which feed results in
//! here. The registry decides identity, applies hysteresis, records history
//! events (transitions only) and tracks what needs persisting.

use crate::probe::AuthOutcome;
use crate::store::Batch;
use lablink_core::config::{
    device_id, normalize_hostname, normalize_mac, split_ref, Config, DeviceConfig, SshConfig,
    TailnetConfig,
};
use lablink_core::health::{NetTracker, PortTracker, Thresholds};
use lablink_core::identity::{classify, HostKey, KnownIdentity, MatchOutcome, Observation, Signal};
use lablink_core::model::*;
use lablink_core::net::Allowlist;
use lablink_core::profile::Profile;
use lablink_core::protocol::{ApiError, Candidate, DeviceChanges, ErrorCode};
use lablink_core::site::{self as sites, Decision, KeySighting, SiteMode, SiteState};
use lablink_discovery::{Neighbor, Snapshot};
use lablink_ssh::KeyProof;
use lablink_ssh::{KnownHostsEntry, Target};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

/// In-memory history ring size (older events stay in SQLite).
pub const EVENT_RING: usize = 1000;
/// Maximum unmatched hosts remembered.
pub const MAX_DISCOVERED: usize = 512;
/// Maximum address records per device.
const MAX_ADDRESSES: usize = 16;
/// Cap on remembered "ambiguous" notes (they only rate-limit duplicate events).
const MAX_AMBIGUITY_NOTES: usize = 1024;
/// Heartbeat-only changes (`last_seen`) are persisted at most this often.
const LAST_SEEN_PERSIST_MS: u64 = 300_000;
/// How long "this address came from resolving a configured name" counts as
/// identity evidence for IP-keyed known_hosts entries.
const NAME_EVIDENCE_TTL_MS: u64 = 600_000;
/// Prefix of the HostKeyAlias used for pinned devices
/// (`lablink.<site>.<name>`; site ids contain no dots).
pub const ALIAS_PREFIX: &str = "lablink.";
/// A pinned host key seen while its device's site was not engaged counts as
/// site evidence for this long.
const KEY_SIGHTING_TTL_MS: u64 = 600_000;
/// Gateway MACs remembered per network for site detection.
const MAX_LEARNED_GATEWAYS: usize = 4;
/// A pinned host that showed only other key types is scanned again after
/// this long (or the regular interval, if shorter).
const PARTIAL_KEYSCAN_RECHECK_MS: u64 = 30_000;

mod device;
mod discovery;
mod identity;
mod lifecycle;
mod persistence;
mod probing;
mod resolve;
mod sites_state;
mod tailnet;
mod views;

#[cfg(test)]
mod security_tests;

pub use device::{
    AddressRecord, CheckPlan, Device, DeviceRecord, DiscoveredRecord, FollowUp, Overrides,
    PinnedKey, ProbeReport, ServiceSlot, UserKnown,
};
pub use discovery::usable_address;
pub use identity::host_key_alias;
pub use lifecycle::validate_changes;

use device::{MAX_LOCAL_CANDIDATES, RELEASED_RECHECK_MS};
use discovery::{park, tailscale_address, touch_address};
use identity::key_views;
use tailnet::{TailnetView, TAILNET_CHECK_INTERVAL_S};

/// The registry.
pub struct Registry {
    pub cfg: Config,
    th: Thresholds,
    pub allowlist: Allowlist,
    known_hosts_path: PathBuf,
    devices: BTreeMap<String, Device>,
    discovered: BTreeMap<IpAddr, DiscoveredRecord>,
    ring: VecDeque<HistoryEvent>,
    pending: Vec<HistoryEvent>,
    dirty_devices: BTreeSet<String>,
    dirty_discovered: BTreeSet<IpAddr>,
    removed_discovered: BTreeSet<IpAddr>,
    /// Something important changed: flush soon rather than after the debounce.
    pub urgent: bool,
    pub known_hosts_dirty: bool,
    pub snapshot: Option<Snapshot>,
    neighbors: HashMap<IpAddr, (String, u32)>,
    noted_ambiguity: BTreeSet<(IpAddr, String)>,
    /// Cache rows written under an old key (a bare name from before sites)
    /// that must be deleted once rewritten under the device id.
    removed_devices: BTreeSet<String>,
    /// How the active site is chosen.
    pub mode: SiteMode,
    /// The current decision for every site, by site id.
    decisions: BTreeMap<String, Decision>,
    /// The evidence behind each decision, by site id.
    assessments: BTreeMap<String, sites::Assessment>,
    /// Gateway MACs learned per site: `(network name, mac)`.
    learned_gateways: BTreeMap<String, Vec<(String, String)>>,
    /// Pinned host keys seen for devices whose site was not engaged:
    /// device id -> (address, when).
    key_sightings: BTreeMap<String, (IpAddr, u64)>,
    /// The default gateways (interface, address, MAC) at the last site
    /// evaluation, and since when they have been in place. A host key
    /// proven before that may have been proven at another place.
    gateways_seen: Option<Vec<(String, IpAddr, Option<String>)>>,
    gateways_since_ms: u64,
    /// Site mode or learned signatures changed: persist them.
    pub sites_dirty: bool,
    /// Something site detection depends on changed: re-evaluate.
    pub sites_stale: bool,
    /// LabLink's private directory for ssh master connections; `None`
    /// means no reuse (`ControlPath=none`).
    pub control_dir: Option<PathBuf>,
    /// `Config::followed_tailnets`.
    followed: Vec<TailnetConfig>,
    /// Last known state of each followed tailnet, by id.
    tailnets: BTreeMap<String, TailnetView>,
    /// Devices of AWAY sites a tailnet reaches now.
    remote: BTreeSet<String>,
}

fn ms(d: Duration) -> u64 {
    d.as_millis().min(u128::from(u64::MAX)) as u64
}

impl Registry {
    /// Sizes of every long-lived collection, for attributing memory growth.
    pub fn state_sizes(&self) -> Vec<(&'static str, u64)> {
        let sum = |f: &dyn Fn(&Device) -> usize| -> u64 {
            self.devices.values().map(|d| f(d) as u64).sum()
        };
        vec![
            ("ring_events", self.ring.len() as u64),
            ("pending_events", self.pending.len() as u64),
            ("discovered_hosts", self.discovered.len() as u64),
            ("removed_discovered", self.removed_discovered.len() as u64),
            ("dirty_devices", self.dirty_devices.len() as u64),
            ("dirty_discovered", self.dirty_discovered.len() as u64),
            ("neighbors", self.neighbors.len() as u64),
            ("ambiguity_notes", self.noted_ambiguity.len() as u64),
            ("devices", self.devices.len() as u64),
            ("address_records_total", sum(&|d| d.rec.addresses.len())),
            ("learned_macs_total", sum(&|d| d.rec.learned_macs.len())),
            (
                "learned_hostnames_total",
                sum(&|d| d.rec.learned_hostnames.len()),
            ),
            ("mdns_names_total", sum(&|d| d.rec.mdns_names.len())),
            ("observed_keys_total", sum(&|d| d.observed_keys.len())),
        ]
    }

    pub fn new(cfg: Config, known_hosts_path: PathBuf) -> Self {
        let th = Thresholds {
            degraded_after: cfg.daemon.degraded_after,
            offline_after: cfg.daemon.offline_after,
            recover_after: cfg.daemon.recover_after,
        };
        let allowlist = cfg.allowlist();
        let followed = cfg.followed_tailnets();
        let devices = cfg
            .devices()
            .map(|(s, d)| {
                let dev = Device::new(d.clone(), &s.id, true);
                (dev.id.clone(), dev)
            })
            .collect();
        Self {
            followed,
            cfg,
            th,
            allowlist,
            known_hosts_path,
            devices,
            discovered: BTreeMap::new(),
            ring: VecDeque::new(),
            pending: Vec::new(),
            dirty_devices: BTreeSet::new(),
            dirty_discovered: BTreeSet::new(),
            removed_discovered: BTreeSet::new(),
            urgent: false,
            known_hosts_dirty: true,
            snapshot: None,
            control_dir: None,
            tailnets: BTreeMap::new(),
            remote: BTreeSet::new(),
            neighbors: HashMap::new(),
            noted_ambiguity: BTreeSet::new(),
            removed_devices: BTreeSet::new(),
            mode: SiteMode::Auto,
            decisions: BTreeMap::new(),
            assessments: BTreeMap::new(),
            learned_gateways: BTreeMap::new(),
            key_sightings: BTreeMap::new(),
            gateways_seen: None,
            gateways_since_ms: 0,
            sites_dirty: false,
            sites_stale: true,
        }
    }

    // ------------------------------------------------------------ lookups --

    /// The site a record without a site belongs to: the only site, else
    /// the migrated `default` site.
    fn legacy_site(&self) -> Option<String> {
        match self.cfg.sites.as_slice() {
            [one] => Some(one.id.clone()),
            _ => self
                .cfg
                .site(lablink_core::config::DEFAULT_SITE_ID)
                .map(|s| s.id.clone()),
        }
    }

    /// Display name of a site.
    pub fn site_name(&self, site: &str) -> String {
        self.cfg
            .site(site)
            .map(|s| s.name.clone())
            .or_else(|| self.cfg.tailnet(site).map(|t| t.name.clone()))
            .unwrap_or_else(|| site.to_string())
    }

    /// `site` is a tailnet, whose devices come and go with its machines.
    fn is_tailnet(&self, site: &str) -> bool {
        self.cfg.tailnet(site).is_some()
    }

    /// The device id for `reference`: `site/name`, or a bare name or alias
    /// that is unique, or unique among the confidently active site's
    /// devices. Never guesses between sites otherwise.
    pub fn resolve_ref(&self, reference: &str) -> Result<String, ApiError> {
        if let (Some(site), name) = split_ref(reference) {
            return self
                .devices
                .values()
                .find(|d| d.site.eq_ignore_ascii_case(site) && d.cfg.answers_to(name))
                .map(|d| d.id.clone())
                .ok_or_else(|| {
                    let known = self.cfg.site(site).is_some() || self.is_tailnet(site);
                    ApiError::new(
                        ErrorCode::DeviceNotFound,
                        if known {
                            format!("site '{site}' has no device '{name}'")
                        } else {
                            format!("unknown site '{site}' in '{reference}' (see `lablink sites`)")
                        },
                    )
                });
        }
        let mut hits: Vec<&Device> = self
            .devices
            .values()
            .filter(|d| d.cfg.answers_to(reference))
            .collect();
        // A machine joining a tailnet never changes what an existing name
        // means: it is then only reachable as `tailnet/name`.
        if hits.iter().any(|d| !self.is_tailnet(&d.site)) {
            hits.retain(|d| !self.is_tailnet(&d.site));
        }
        match hits.as_slice() {
            [] => {
                let known: Vec<String> = self
                    .devices
                    .values()
                    .map(|d| self.label_of(&d.id))
                    .collect();
                Err(ApiError::new(
                    ErrorCode::DeviceNotFound,
                    format!("unknown device '{reference}' (known: {})", known.join(", ")),
                ))
            }
            [one] => Ok(one.id.clone()),
            many => {
                let confident: Vec<&&Device> = many
                    .iter()
                    .filter(|d| self.decisions.get(&d.site).is_some_and(Decision::confident))
                    .collect();
                if let [one] = confident.as_slice() {
                    return Ok(one.id.clone());
                }
                let mut e =
                    ApiError::new(
                        ErrorCode::Ambiguous,
                        format!(
                        "ambiguous device '{reference}': it exists at {} sites ({}); use site/name",
                        many.len(),
                        many.iter().map(|d| d.id.as_str()).collect::<Vec<_>>().join(", ")
                    ),
                    );
                e.candidates = many
                    .iter()
                    .map(|d| Candidate {
                        id: d.id.clone(),
                        site_name: self.site_name(&d.site),
                        name: d.cfg.name.clone(),
                    })
                    .collect();
                Err(e)
            }
        }
    }

    fn require(&self, reference: &str) -> Result<String, ApiError> {
        self.resolve_ref(reference)
    }

    /// How to name a device in messages: its name when no other site has a
    /// device of that name, else `site/name`.
    pub fn label_of(&self, id: &str) -> String {
        match self.devices.get(id) {
            Some(d)
                if self
                    .devices
                    .values()
                    .filter(|o| o.cfg.name.eq_ignore_ascii_case(&d.cfg.name))
                    .filter(|o| self.is_tailnet(&d.site) || !self.is_tailnet(&o.site))
                    .count()
                    == 1 =>
            {
                d.cfg.name.clone()
            }
            _ => id.to_string(),
        }
    }

    pub fn device(&self, name: &str) -> Option<&Device> {
        self.devices.get(name)
    }

    #[cfg(test)]
    pub fn device_mut(&mut self, name: &str) -> Option<&mut Device> {
        self.devices.get_mut(name)
    }

    pub fn device_names(&self) -> Vec<String> {
        self.devices.keys().cloned().collect()
    }

    /// Devices that are monitored and can be used from here: their site is not
    /// AWAY, or a tailnet reaches them.
    pub fn monitored_names(&self) -> Vec<String> {
        self.devices
            .values()
            .filter(|d| d.monitoring() && self.device_engaged(d))
            .map(|d| d.id.clone())
            .collect()
    }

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

    /// The device should be probed now.
    pub fn engaged(&self, id: &str) -> bool {
        self.devices
            .get(id)
            .is_some_and(|d| d.monitoring() && self.device_engaged(d))
    }

    /// `d` can be reached from anywhere: at its own confirmed tailnet address
    /// or through a gateway that has one.
    fn has_remote_path(&self, d: &Device) -> bool {
        d.remote_ip().is_some()
            || d.cfg.via.as_deref().is_some_and(|gw| {
                self.devices
                    .get(&device_id(&d.site, gw))
                    .is_some_and(|g| g.remote_ip().is_some())
            })
    }

    /// `d` is worked with although its site is AWAY. Only its tailnet path is
    /// used then: the addresses it has at its site may be other machines here.
    fn reached_remotely(&self, d: &Device) -> bool {
        !self.site_engaged(&d.site) && self.has_remote_path(d)
    }

    /// `d` as a machine of the system's own tailnet, at the address the user
    /// gave it (or it was last used at): the tailnet, that address, and
    /// whether it is connected there now. A tailnet address names the same
    /// machine everywhere, unlike the private addresses of a site. Other
    /// tailnets have devices of their own.
    fn tailnet_entry(&self, d: &Device) -> Option<(&TailnetConfig, IpAddr, bool)> {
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
    fn remote_address(&self, d: &Device) -> Option<IpAddr> {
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

    /// LabLink works with `d` now: at its site, or through a tailnet.
    fn device_engaged(&self, d: &Device) -> bool {
        self.site_engaged(&d.site) || self.has_remote_path(d) || self.remote_address(d).is_some()
    }

    /// Point the devices of AWAY sites that a tailnet reaches at their
    /// address there: a private address of the site may be anybody's here.
    /// Those it stopped reaching are parked. Returns the devices to check.
    fn follow_remote(&mut self) -> Vec<String> {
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

    /// Ids of the sites that are not AWAY.
    pub fn engaged_sites(&self) -> Vec<String> {
        self.cfg
            .sites
            .iter()
            .filter(|s| self.site_engaged(&s.id))
            .map(|s| s.id.clone())
            .collect()
    }

    /// The configured network containing `ip`, preferring `site`'s own.
    fn network_name_for(&self, site: Option<&str>, ip: IpAddr) -> Option<String> {
        if let Some(t) = site.and_then(|s| self.cfg.tailnet(s)) {
            return Some(t.id.clone());
        }
        if let Some(t) = self.tailnet_at(ip) {
            return Some(t.name.clone());
        }
        let pref: Vec<String> = match site {
            Some(s) => vec![s.to_string()],
            None => self.engaged_sites(),
        };
        self.allowlist
            .network_for_sites(ip, &pref)
            .map(|n| n.name.clone())
    }

    /// The followed tailnet a scoped address belongs to.
    fn tailnet_at(&self, ip: IpAddr) -> Option<&TailnetConfig> {
        let (scope, _) = lablink_core::tailnet::unscoped(ip)?;
        self.followed
            .iter()
            .find(|t| lablink_core::tailnet::scope(&t.id) == scope)
    }

    /// Identities to match sightings against: devices of engaged sites only,
    /// so an address reused at another site is never attributed to an AWAY
    /// site's device. A tailnet's machines are matched only at that
    /// tailnet's addresses, so the same machine (same host key) on two
    /// networks is two devices, never an ambiguity.
    fn known_identities(&self, ip: IpAddr) -> Vec<KnownIdentity> {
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

    pub fn neighbor_mac(&self, ip: IpAddr) -> Option<String> {
        self.neighbors.get(&ip).map(|(m, _)| m.clone())
    }

    fn ifname(&self, ip: IpAddr) -> Option<String> {
        let s = self.snapshot.as_ref()?;
        if let Some((_, idx)) = self.neighbors.get(&ip) {
            if let Some(n) = s.ifname(*idx) {
                return Some(n.to_string());
            }
        }
        s.interface_for(ip).map(|i| i.name.clone())
    }

    /// True if `ip` is one of this host's own interface addresses.
    pub fn is_local_address(&self, ip: IpAddr) -> bool {
        self.snapshot.as_ref().is_some_and(|s| {
            s.interfaces
                .iter()
                .any(|i| i.addrs.iter().any(|a| a.addr() == ip))
        })
    }

    pub fn local_prefixes(&self) -> Vec<ipnet::IpNet> {
        self.snapshot
            .as_ref()
            .map(Snapshot::local_prefixes)
            .unwrap_or_default()
    }

    /// Default gateways of the last snapshot, sorted.
    pub fn gateways(&self) -> Vec<(String, IpAddr)> {
        let mut v = match &self.snapshot {
            Some(s) => s.gateways.clone(),
            None => Vec::new(),
        };
        v.sort();
        v
    }

    // ------------------------------------------------------------- events --

    /// Record a history event (state transitions only, never heartbeats).
    pub fn event(&mut self, device: Option<&str>, kind: &str, message: String) {
        let message = lablink_core::tailnet::reveal(&message);
        tracing::info!(device = device.unwrap_or("-"), kind, "{message}");
        let ev = HistoryEvent {
            ts_ms: lablink_core::time::now_ms(),
            device: device.map(str::to_string),
            kind: kind.into(),
            message,
        };
        self.ring.push_back(ev.clone());
        while self.ring.len() > EVENT_RING {
            self.ring.pop_front();
        }
        self.pending.push(ev);
    }

    fn mark(&mut self, name: &str) {
        self.dirty_devices.insert(name.to_string());
    }

    // ------------------------------------------------------- snapshot/ARP --

    /// Install a fresh interface/neighbor snapshot. Returns observations for
    /// valid neighbor entries (to be fed to [`Registry::observe`]).
    pub fn set_snapshot(&mut self, s: Snapshot) -> Vec<(Observation, String)> {
        self.neighbors.clear();
        let mut obs = Vec::new();
        for n in &s.neighbors {
            if let Some(o) = self.neighbor_observation(n) {
                obs.push((o, "neighbor".to_string()));
            }
        }
        self.snapshot = Some(s);
        self.sites_stale = true;
        obs
    }

    /// Track one neighbor entry; returns an observation if it is worth matching.
    pub fn neighbor_observation(&mut self, n: &Neighbor) -> Option<Observation> {
        if !n.state.has_valid_lladdr() {
            if self.neighbors.remove(&n.ip).is_some() {
                self.sites_stale = true;
            }
            return None;
        }
        let mac = n.mac.as_deref().and_then(normalize_mac)?;
        if self
            .neighbors
            .insert(n.ip, (mac.clone(), n.ifindex))
            .map(|x| x.0)
            != Some(mac.clone())
        {
            self.sites_stale = true;
        }
        Some(Observation {
            ip: Some(n.ip),
            mac: Some(mac),
            names: vec![],
            host_keys: vec![],
        })
    }

    /// Healthy devices at `ip` (used to react to ARP failures without creating
    /// a probe feedback loop for devices that are already offline).
    pub fn healthy_devices_at(&self, ip: IpAddr) -> Vec<String> {
        self.devices
            .values()
            .filter(|d| d.rec.current_ip == Some(ip) && d.healthy())
            .map(|d| d.id.clone())
            .collect()
    }

    /// Devices currently claiming `ip`.
    pub fn devices_at(&self, ip: IpAddr) -> Vec<String> {
        self.devices
            .values()
            .filter(|d| d.rec.current_ip == Some(ip) && self.device_engaged(d))
            .map(|d| d.id.clone())
            .collect()
    }
}
