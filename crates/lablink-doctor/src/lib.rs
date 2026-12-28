//! Read-only health checks for lab machines (`lablink doctor`).
//!
//! One SSH session per device runs a generated POSIX script made only of fixed
//! read-only command templates (see [`script`]). The session target and its
//! identity checks go through the same path as `lablink exec`: the daemon's
//! `Resolve`, `Target::from_resolve` (which refuses identity mismatches),
//! `build_args` in batch mode, and `run_captured`. This crate is used by the
//! CLI and the GUI and does not depend on either.

pub mod script;

use lablink_core::checks::CheckSpec;
use lablink_core::client::{Client, ClientError};
pub use lablink_core::config::Availability;
use lablink_core::exit;
use lablink_core::model::{
    Color, DeviceStatus, PortState, ResolveResult, StatusReport, SCHEMA_VERSION,
};
use lablink_core::protocol::{ErrorCode, Request};
use lablink_ssh::{
    build_args, classify_ssh_failure, run_captured, shell_quote, Mode, OutputMode, Target,
};
use script::{build_script, evaluate, parse_sections, ScriptEntry, Section};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Ok,
    Warn,
    Fail,
    Skip,
}

impl CheckStatus {
    pub fn word(self) -> &'static str {
        match self {
            CheckStatus::Ok => "OK",
            CheckStatus::Warn => "WARN",
            CheckStatus::Fail => "FAIL",
            CheckStatus::Skip => "SKIP",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResult {
    pub id: String,
    pub kind: String,
    pub label: String,
    pub status: CheckStatus,
    pub detail: String,
    /// Tells the two kinds of `skip` apart. Set: the check could not run
    /// (device not found, no SSH session), so nothing is known. Not set: there
    /// is nothing to check (no temperature sensor, a device without SSH).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub not_checked: bool,
}

/// How many checks ended how. Every check is in exactly one of them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tally {
    pub passed: usize,
    pub warnings: usize,
    pub failed: usize,
    pub skipped: usize,
    pub not_checked: usize,
}
impl Tally {
    pub fn of<'a>(checks: impl IntoIterator<Item = &'a CheckResult>) -> Self {
        let mut t = Self::default();
        for c in checks {
            *match (c.status, c.not_checked) {
                (CheckStatus::Ok, _) => &mut t.passed,
                (CheckStatus::Warn, _) => &mut t.warnings,
                (CheckStatus::Fail, _) => &mut t.failed,
                (CheckStatus::Skip, false) => &mut t.skipped,
                (CheckStatus::Skip, true) => &mut t.not_checked,
            } += 1;
        }
        t
    }
}
impl std::fmt::Display for Tally {
    /// "3 passed, 1 not checked": only what there is.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let warnings = if self.warnings == 1 {
            "warning"
        } else {
            "warnings"
        };
        let parts: Vec<_> = [
            (self.passed, "passed"),
            (self.warnings, warnings),
            (self.failed, "failed"),
            (self.skipped, "skipped"),
            (self.not_checked, "not checked"),
        ]
        .iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, word)| format!("{n} {word}"))
        .collect();
        f.write_str(&parts.join(", "))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceReport {
    pub name: String,
    /// Canonical `site/name`.
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub site: String,
    /// The device's site is AWAY: reported, but never counted as a failure.
    #[serde(default)]
    pub away: bool,
    /// Raw state color. An expected-off device is `gray` here (never red);
    /// read `expected_off` to tell it from a device that was never located.
    pub color: Color,
    /// Configured availability (`always` or `on_demand`) after `--expect`.
    #[serde(default)]
    pub availability: Availability,
    /// An `on_demand` device that is asleep or powered off: reported as
    /// "asleep/off (expected)", never RED, and it does not count toward the
    /// verdict or the exit code.
    #[serde(default)]
    pub expected_off: bool,
    pub ip: Option<String>,
    pub via: Option<String>,
    pub checks: Vec<CheckResult>,
    pub duration_ms: u64,
}

impl DeviceReport {
    /// Counts toward the verdict and exit code (not AWAY, not expected off).
    pub fn counts(&self) -> bool {
        !self.away && !self.expected_off
    }
}

/// The word shown for an expected-off device.
pub const OFF_LABEL: &str = "asleep/off (expected)";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Every device in scope is up and green.
    Ready,
    /// Nothing is red, yellow or gray, but at least one device in scope is
    /// expected off (`availability: on_demand`): nothing that should be up is
    /// down, yet not everything is up. Exit code 0.
    Standby,
    Degraded,
    NotReady,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub schema_version: u32,
    pub verdict: Verdict,
    /// What was checked: a site's name, or "All sites".
    #[serde(default)]
    pub scope: String,
    pub devices: Vec<DeviceReport>,
}

impl Report {
    /// Devices are sorted by site and name; the verdict is derived from the
    /// colors of devices whose site is not AWAY.
    pub fn new(mut devices: Vec<DeviceReport>) -> Self {
        devices.sort_by(|a, b| (&a.site, &a.name).cmp(&(&b.site, &b.name)));
        Self {
            schema_version: SCHEMA_VERSION,
            verdict: verdict(&devices),
            scope: String::new(),
            devices,
        }
    }

    /// 0 when ready, else the exit code of the worst device color
    /// (red > gray > yellow). AWAY and expected-off devices are ignored.
    pub fn exit_code(&self) -> i32 {
        let rank = |c: Color| match c {
            Color::Green => 0,
            Color::Yellow => 1,
            Color::Gray => 2,
            Color::Red => 3,
        };
        match self
            .devices
            .iter()
            .filter(|d| d.counts())
            .map(|d| d.color)
            .max_by_key(|c| rank(*c))
        {
            None | Some(Color::Green) => exit::OK,
            Some(Color::Yellow) => exit::STATUS_YELLOW,
            Some(Color::Gray) => exit::STATUS_GRAY,
            Some(Color::Red) => exit::STATUS_RED,
        }
    }
}

pub fn verdict(devices: &[DeviceReport]) -> Verdict {
    let here: Vec<&DeviceReport> = devices.iter().filter(|d| d.counts()).collect();
    if here
        .iter()
        .any(|d| matches!(d.color, Color::Red | Color::Gray))
    {
        Verdict::NotReady
    } else if here.iter().any(|d| d.color == Color::Yellow) {
        Verdict::Degraded
    } else if devices.iter().any(|d| !d.away && d.expected_off) {
        Verdict::Standby
    } else {
        Verdict::Ready
    }
}

/// Fail beats warn beats ok; `skip` alone does not degrade.
pub fn aggregate(checks: &[CheckResult]) -> Color {
    if checks.iter().any(|c| c.status == CheckStatus::Fail) {
        Color::Red
    } else if checks.iter().any(|c| c.status == CheckStatus::Warn) {
        Color::Yellow
    } else {
        Color::Green
    }
}

// ---- planning ---------------------------------------------------------------

/// One planned check (the implicit `ssh` check has no spec).
#[derive(Debug, Clone)]
pub struct Item {
    pub id: String,
    pub kind: String,
    pub label: String,
    pub spec: Option<CheckSpec>,
    pub reach_ip: Option<IpAddr>,
    pub via: Option<String>,
    /// Result known without running anything (e.g. no address for a target).
    pub immediate: Option<(CheckStatus, String)>,
}

fn default_label(spec: &CheckSpec) -> String {
    match spec {
        CheckSpec::Disk(_) => "Disk".into(),
        CheckSpec::NvidiaGpu(_) | CheckSpec::JetsonGpu => "GPU".into(),
        CheckSpec::Thermal(_) => "Thermal".into(),
        CheckSpec::Ros2(_) => "ROS2".into(),
        CheckSpec::Dds(_) => "DDS".into(),
        CheckSpec::Reach(r) => match (&r.label, &r.target) {
            (Some(l), _) => l.clone(),
            (None, Some(t)) => format!("{t} link"),
            (None, None) => "Reachable".into(),
        },
    }
}

/// Plan the checks for one device. `own_ip` and `gateway` describe the device;
/// `lookup` maps a device name to its known IP (from the daemon's status).
pub fn plan(
    specs: &[CheckSpec],
    ssh_enabled: bool,
    own_ip: Option<&str>,
    gateway: Option<&str>,
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Vec<Item> {
    let mut items = Vec::new();
    if ssh_enabled {
        items.push(Item {
            id: "ssh".into(),
            kind: "ssh".into(),
            label: "SSH".into(),
            spec: None,
            reach_ip: None,
            via: None,
            immediate: None,
        });
    }
    let default_specs;
    let specs = if specs.is_empty() && !ssh_enabled && gateway.is_some() {
        default_specs = vec![CheckSpec::Reach(Default::default())];
        &default_specs[..]
    } else {
        specs
    };
    for spec in specs {
        let kind = spec.kind().to_string();
        let n = items.iter().filter(|i| i.kind == kind).count();
        let id = if n == 0 {
            kind.clone()
        } else {
            format!("{kind}_{}", n + 1)
        };
        let mut item = Item {
            id,
            kind,
            label: default_label(spec),
            spec: Some(spec.clone()),
            reach_ip: None,
            via: None,
            immediate: None,
        };
        if let CheckSpec::Reach(r) = spec {
            let (addr, who) = match &r.target {
                Some(t) => (lookup(t), t.clone()),
                None => (own_ip.map(String::from), "this device".into()),
            };
            match (&r.target, gateway) {
                (None, None) => {
                    item.immediate = Some((
                        CheckStatus::Fail,
                        "reach needs a target, or a device reached via a gateway".into(),
                    ))
                }
                _ => match addr.and_then(|a| a.parse::<IpAddr>().ok()) {
                    Some(ip) => {
                        item.reach_ip = Some(ip);
                        if r.target.is_none() {
                            item.via = gateway.map(String::from);
                        }
                    }
                    None => {
                        item.immediate =
                            Some((CheckStatus::Fail, format!("no known address for {who}")))
                    }
                },
            }
        }
        items.push(item);
    }
    items
}

// ---- outcome -> results --------------------------------------------------------

/// What happened when the session was attempted.
#[derive(Debug)]
pub enum Outcome {
    /// The script ran to its end marker. The string describes the identity.
    Ran(BTreeMap<usize, Section>, String),
    /// The SSH session failed (connection, auth, timeout, no end marker).
    SessionFailed(String),
    /// Host key does not match the pin: nothing was attempted.
    Mismatch(String),
    /// The device (or its gateway) has never been located.
    NotLocated(String),
    /// The machine did not answer at all (timed out, no route, host down, or
    /// the gateway had nobody to connect to): what a sleeping or powered-off
    /// machine looks like. Red unless the device is `on_demand`. Refused
    /// connections, auth, host-key and identity failures are never this.
    Unreachable(String),
}

/// True when ssh's stderr describes a machine that did not answer, as opposed
/// to one that answered and refused (auth, host key, connection refused).
pub fn is_unreachable_failure(stderr: &str) -> bool {
    use lablink_ssh::SshFailure as F;
    match classify_ssh_failure(stderr) {
        F::Timeout | F::NoRoute => true,
        F::Other(_) => {
            // ProxyJump through an up gateway to a host that is down: the
            // gateway closes the hop and ssh names no host.
            stderr.contains("Connection closed by UNKNOWN port 65535")
                || stderr.contains("Host is down")
        }
        _ => false,
    }
}

fn result(i: &Item, status: CheckStatus, detail: impl Into<String>) -> CheckResult {
    CheckResult {
        id: i.id.clone(),
        kind: i.kind.clone(),
        label: i.label.clone(),
        status,
        detail: detail.into(),
        not_checked: false,
    }
}

/// A check that could not run: whether all is well there is not known.
fn not_checked(i: &Item, detail: impl Into<String>) -> CheckResult {
    CheckResult {
        not_checked: true,
        ..result(i, CheckStatus::Skip, detail)
    }
}

/// Combine the plan and the session outcome into check results and a color.
pub fn finish(items: &[Item], outcome: Outcome) -> (Color, Vec<CheckResult>) {
    match outcome {
        Outcome::NotLocated(d) => (
            Color::Gray,
            items.iter().map(|i| not_checked(i, d.clone())).collect(),
        ),
        Outcome::Mismatch(d) | Outcome::SessionFailed(d) | Outcome::Unreachable(d) => {
            let out: Vec<CheckResult> = items
                .iter()
                .enumerate()
                .map(|(n, i)| {
                    if n == 0 {
                        result(i, CheckStatus::Fail, d.clone())
                    } else {
                        not_checked(i, "no SSH session")
                    }
                })
                .collect();
            (Color::Red, out)
        }
        Outcome::Ran(sections, identity) => {
            let out: Vec<CheckResult> = items
                .iter()
                .enumerate()
                .map(|(idx, i)| match (&i.spec, &i.immediate) {
                    // The daemon has not looked at the device yet.
                    (_, Some((CheckStatus::Skip, d))) if i.kind == "network" => {
                        not_checked(i, d.clone())
                    }
                    (_, Some((st, d))) => result(i, *st, d.clone()),
                    (None, None) => result(i, CheckStatus::Ok, identity.clone()),
                    (Some(spec), None) => {
                        let (st, d) = evaluate(spec, i.via.as_deref(), sections.get(&idx));
                        result(i, st, d)
                    }
                })
                .collect();
            (aggregate(&out), out)
        }
    }
}

// ---- running ---------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Named devices (`name` or `site/name`); empty means the default set.
    pub devices: Vec<String>,
    /// Overall time limit for each device's SSH session.
    pub timeout: Duration,
    /// Only this site's devices (default: the site(s) you are at).
    pub site: Option<String>,
    /// Every site's devices (AWAY sites are listed but never fail the run).
    pub all: bool,
    /// Configured availability by device id (`site/name`); absent = `always`
    /// ([`lablink_core::Config::availability_by_id`]).
    pub availability: BTreeMap<String, Availability>,
    /// Devices that must be up now (`--expect`): their availability is
    /// `always` for this run. Names or `site/name`.
    pub expect: Vec<String>,
    /// The checks of a device that has neither checks nor a type. Without it
    /// only its SSH login is looked at.
    pub untyped: Option<lablink_core::profile::Profile>,
}

#[derive(Debug)]
pub enum DoctorError {
    Client(ClientError),
    UnknownDevice(String),
    NoDevices,
}

impl From<ClientError> for DoctorError {
    fn from(e: ClientError) -> Self {
        DoctorError::Client(e)
    }
}

/// The device called `name` at `site` (gateways and reach targets always
/// refer to devices of the same site).
fn find_in_site<'a>(status: &'a StatusReport, site: &str, name: &str) -> Option<&'a DeviceStatus> {
    status
        .devices
        .iter()
        .find(|d| d.site.eq_ignore_ascii_case(site) && d.name.eq_ignore_ascii_case(name))
}

/// Run the doctor. `checks` maps device ids (`site/name`) to their
/// configured checks ([`lablink_core::Config::checks_by_id`]; may be empty).
pub fn run(
    client: &Client,
    checks: &BTreeMap<String, Vec<CheckSpec>>,
    opts: &Options,
) -> Result<Report, DoctorError> {
    let status: StatusReport = client.call_typed(&Request::Status {
        device: None,
        site: opts.site.clone(),
        all: opts.all || !opts.devices.is_empty(),
    })?;
    let in_scope = |d: &DeviceStatus| match &opts.site {
        Some(s) => d.site.eq_ignore_ascii_case(s),
        None => true,
    };
    // (id, daemon status if known, configured checks)
    let mut selection: Vec<(String, Option<DeviceStatus>, Vec<CheckSpec>)> = Vec::new();
    // Configured checks win; otherwise the device profile's defaults.
    let specs_for = |id: &str, ds: Option<&DeviceStatus>| -> Vec<CheckSpec> {
        checks
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(id))
            .map(|(_, v)| v.clone())
            .or_else(|| {
                let known = ds.and_then(|d| d.profile);
                known.or(opts.untyped).map(|p| p.default_checks())
            })
            .unwrap_or_default()
    };
    if !opts.devices.is_empty() {
        for n in &opts.devices {
            // The daemon resolves names, aliases and site/name, and refuses
            // a name that is ambiguous between sites.
            let r: Result<StatusReport, _> = client.call_typed(&Request::Status {
                device: Some(n.clone()),
                site: None,
                all: false,
            });
            let d = match r {
                Ok(r) if !r.devices.is_empty() => r.devices[0].clone(),
                Ok(_) => return Err(DoctorError::UnknownDevice(n.clone())),
                Err(ClientError::Api(a)) if a.code == ErrorCode::DeviceNotFound => {
                    return Err(DoctorError::UnknownDevice(n.clone()))
                }
                Err(e) => return Err(e.into()),
            };
            if selection.iter().all(|s| s.0 != d.id) {
                let specs = specs_for(&d.id, Some(&d));
                selection.push((d.id.clone(), Some(d), specs));
            }
        }
    } else {
        for d in status.devices.iter().filter(|d| in_scope(d)) {
            let configured = checks.keys().any(|k| k.eq_ignore_ascii_case(&d.id));
            if configured || (d.monitoring && (d.profile.is_some() || checks.is_empty())) {
                selection.push((d.id.clone(), Some(d.clone()), specs_for(&d.id, Some(d))));
            }
        }
    }
    if selection.is_empty() {
        return Err(DoctorError::NoDevices);
    }
    // `--expect`: resolve each name the way the daemon does.
    let mut expect_ids: Vec<String> = Vec::new();
    for n in &opts.expect {
        let r: Result<StatusReport, _> = client.call_typed(&Request::Status {
            device: Some(n.clone()),
            site: None,
            all: false,
        });
        match r {
            Ok(r) if !r.devices.is_empty() => expect_ids.push(r.devices[0].id.clone()),
            Ok(_) => return Err(DoctorError::UnknownDevice(n.clone())),
            Err(ClientError::Api(a)) if a.code == ErrorCode::DeviceNotFound => {
                return Err(DoctorError::UnknownDevice(n.clone()))
            }
            Err(e) => return Err(e.into()),
        }
    }
    let availability = |id: &str| effective_availability(&opts.availability, &expect_ids, id);
    let results: Vec<(DeviceReport, bool)> = std::thread::scope(|s| {
        let handles: Vec<_> = selection
            .iter()
            .map(|(id, ds, specs)| {
                let status = &status;
                let avail = availability(id);
                s.spawn(move || {
                    check_device(client, status, id, ds.as_ref(), specs, opts.timeout, avail)
                })
            })
            .collect();
        handles
            .into_iter()
            .zip(&selection)
            .map(|(h, (id, ds, _))| {
                h.join().unwrap_or_else(|_| {
                    (
                        DeviceReport {
                            name: ds.as_ref().map_or_else(|| id.clone(), |d| d.name.clone()),
                            id: id.clone(),
                            site: ds.as_ref().map(|d| d.site.clone()).unwrap_or_default(),
                            away: false,
                            color: Color::Red,
                            availability: availability(id),
                            expected_off: false,
                            ip: ds.as_ref().and_then(|d| d.ip.clone()),
                            via: ds.as_ref().and_then(|d| d.via.clone()),
                            checks: vec![CheckResult {
                                id: "ssh".into(),
                                kind: "ssh".into(),
                                label: "SSH".into(),
                                status: CheckStatus::Fail,
                                detail: "internal error".into(),
                                not_checked: false,
                            }],
                            duration_ms: 0,
                        },
                        false,
                    )
                })
            })
            .collect()
    });
    let devices = propagate_gateway_off(results, &availability, &|site, gw| {
        find_in_site(&status, site, gw).is_some_and(|x| matches!(x.color, Color::Red | Color::Gray))
    });
    let mut report = Report::new(devices);
    report.scope = match (&opts.site, opts.all) {
        (Some(s), _) => status
            .sites
            .iter()
            .find(|x| x.id.eq_ignore_ascii_case(s))
            .map_or_else(|| s.clone(), |x| x.name.clone()),
        (None, true) => "All sites".into(),
        (None, false) => {
            let active: Vec<&str> = status
                .sites
                .iter()
                .filter(|s| s.state == lablink_core::site::SiteState::Active)
                .map(|s| s.name.as_str())
                .collect();
            match active.as_slice() {
                [one] if status.sites.len() > 1 => one.to_string(),
                _ => String::new(),
            }
        }
    };
    Ok(report)
}

/// Configured availability, with `--expect` forcing `always` for this run.
pub fn effective_availability(
    configured: &BTreeMap<String, Availability>,
    expect_ids: &[String],
    id: &str,
) -> Availability {
    if expect_ids.iter().any(|e| e.eq_ignore_ascii_case(id)) {
        return Availability::Always;
    }
    configured
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(id))
        .map_or(Availability::Always, |(_, a)| *a)
}

/// Turn a "did not answer" report of an `on_demand` device into an
/// expected-off report. Only the not-reachable classes get here: security,
/// auth and check failures never do.
fn off_report(mut d: DeviceReport, why: &str) -> DeviceReport {
    d.color = Color::Gray;
    d.expected_off = true;
    for (n, c) in d.checks.iter_mut().enumerate() {
        c.status = CheckStatus::Skip;
        c.not_checked = true;
        c.detail = if n == 0 {
            format!("{OFF_LABEL}: {why}")
        } else {
            "no SSH session".into()
        };
    }
    d
}

/// A device reached through a gateway that is expected off is off too, if
/// it was itself unreachable: "gateway <name> off (expected)".
fn propagate_gateway_off(
    results: Vec<(DeviceReport, bool)>,
    availability: &dyn Fn(&str) -> Availability,
    daemon_says_down: &dyn Fn(&str, &str) -> bool,
) -> Vec<DeviceReport> {
    let off_ids: Vec<String> = results
        .iter()
        .filter(|(d, _)| d.expected_off)
        .map(|(d, _)| d.id.clone())
        .collect();
    let reported: Vec<String> = results.iter().map(|(d, _)| d.id.clone()).collect();
    results
        .into_iter()
        .map(|(d, unreachable)| {
            let Some(g) = d.via.clone().filter(|_| !d.expected_off && unreachable) else {
                return d;
            };
            let gid = lablink_core::config::device_id(&d.site, &g);
            let gateway_off = if reported.iter().any(|r| r.eq_ignore_ascii_case(&gid)) {
                off_ids.iter().any(|r| r.eq_ignore_ascii_case(&gid))
            } else {
                // Not part of this run: judge from the daemon's own state.
                availability(&gid) == Availability::OnDemand && daemon_says_down(&d.site, &g)
            };
            if gateway_off {
                off_report(d, &format!("gateway {g} off (expected)"))
            } else {
                d
            }
        })
        .collect()
}

fn check_device(
    client: &Client,
    status: &StatusReport,
    id: &str,
    ds: Option<&DeviceStatus>,
    specs: &[CheckSpec],
    timeout: Duration,
    availability: Availability,
) -> (DeviceReport, bool) {
    let started = Instant::now();
    let name = ds.map_or(id, |d| d.name.as_str()).to_string();
    let site = ds.map(|d| d.site.clone()).unwrap_or_default();
    let away = ds.is_some_and(|d| !d.in_reach());
    let ssh_enabled = ds.is_none_or(|d| d.ssh_port != PortState::Disabled);
    let own_ip = ds.and_then(|d| d.ip.clone());
    let via = ds.and_then(|d| d.via.clone());
    let via_id = via
        .as_ref()
        .map(|g| lablink_core::config::device_id(&site, g));
    let lookup = |n: &str| find_in_site(status, &site, n).and_then(|d| d.ip.clone());
    let mut items = plan(
        specs,
        ssh_enabled,
        own_ip.as_deref(),
        via.as_deref(),
        &lookup,
    );
    // A network-only device that is directly attached: the daemon's own
    // reachability state is the check; nothing needs an SSH session.
    if let (false, None, Some(d)) = (ssh_enabled, &via, ds) {
        if d.color != Color::Gray && d.ip.is_some() {
            items.insert(0, network_item(d));
            for i in items.iter_mut().skip(1) {
                i.immediate.get_or_insert((
                    CheckStatus::Skip,
                    "needs SSH; this device is network-only".into(),
                ));
            }
            let (color, checks) = finish(&items, Outcome::Ran(BTreeMap::new(), String::new()));
            return (
                DeviceReport {
                    name,
                    id: id.to_string(),
                    site,
                    away,
                    color,
                    availability,
                    expected_off: false,
                    ip: own_ip,
                    via,
                    checks,
                    duration_ms: started.elapsed().as_millis() as u64,
                },
                false,
            );
        }
    }
    let outcome = session(
        client,
        id,
        ds,
        ssh_enabled,
        via_id.as_deref(),
        via.as_deref(),
        &items,
        timeout,
    );
    // Only "nobody answered" outcomes can mean off: never a mismatch, an
    // auth or host-key failure, or a session that ran.
    let (unreachable, why) = match &outcome {
        Outcome::Unreachable(d) => (true, d.clone()),
        Outcome::NotLocated(d) => (ds.is_some_and(|d| d.monitoring), d.clone()),
        _ => (false, String::new()),
    };
    let (color, checks) = finish(&items, outcome);
    let report = DeviceReport {
        name,
        id: id.to_string(),
        site,
        away,
        color,
        availability,
        expected_off: false,
        ip: own_ip,
        via,
        checks,
        duration_ms: started.elapsed().as_millis() as u64,
    };
    if unreachable && availability == Availability::OnDemand {
        return (off_report(report, &why), true);
    }
    (report, unreachable)
}

#[allow(clippy::too_many_arguments)]
fn session(
    client: &Client,
    id: &str,
    ds: Option<&DeviceStatus>,
    ssh_enabled: bool,
    via_id: Option<&str>,
    via_name: Option<&str>,
    items: &[Item],
    timeout: Duration,
) -> Outcome {
    let Some(ds) = ds else {
        return Outcome::NotLocated("not known to the daemon".into());
    };
    if ds.color == Color::Gray || ds.ip.is_none() {
        return Outcome::NotLocated(not_located_detail(ds.monitoring, &ds.reasons));
    }
    let host = if ssh_enabled {
        id
    } else {
        via_id.unwrap_or("")
    };
    if host.is_empty() {
        return Outcome::NotLocated("no SSH and no gateway: nothing can be checked".into());
    }
    let who = if ssh_enabled {
        String::new()
    } else {
        format!("gateway {}: ", via_name.unwrap_or(host))
    };
    let entries: Vec<ScriptEntry> = items
        .iter()
        .enumerate()
        .filter(|(_, i)| i.immediate.is_none())
        .filter_map(|(idx, i)| {
            i.spec.as_ref().map(|spec| ScriptEntry {
                idx,
                spec,
                reach_ip: i.reach_ip,
            })
        })
        .collect();
    let script = match build_script(&entries) {
        Ok(s) => s,
        Err(e) => return Outcome::SessionFailed(format!("invalid check: {e}")),
    };
    let r: ResolveResult = match client.call_typed(&Request::Resolve {
        device: host.to_string(),
        batch: true,
    }) {
        Ok(r) => r,
        Err(ClientError::Api(a)) => {
            return match a.code {
                ErrorCode::IdentityMismatch => Outcome::Mismatch(mismatch_text(&who)),
                ErrorCode::Unreachable | ErrorCode::DeviceNotFound if ssh_enabled => {
                    Outcome::NotLocated(not_located_detail(ds.monitoring, &ds.reasons))
                }
                _ => Outcome::SessionFailed(format!("{who}{}", a.message)),
            }
        }
        Err(e) => return Outcome::SessionFailed(format!("{who}{e}")),
    };
    let t = match Target::from_resolve(&r) {
        Ok(t) => t,
        Err(_) if r.identity == lablink_core::model::IdentityState::Mismatch => {
            return Outcome::Mismatch(mismatch_text(&who));
        }
        Err(e) => return Outcome::SessionFailed(format!("{who}{e}")),
    };
    // Automated sessions only reach machines whose host key LabLink pinned:
    // never OpenSSH's own (prompting or trust-on-first-use) policy.
    if r.host_key_alias.is_none() {
        return Outcome::SessionFailed(format!(
            "{who}host key not pinned: check the fingerprint and run `lablink trust {}` before LabLink runs checks there",
            r.name
        ));
    }
    let args = build_args(
        &t,
        &Mode::Exec {
            command: format!("sh -c {}", shell_quote(&script)),
            batch: true,
        },
        &lablink_ssh::automated_session_args(),
    );
    let out = match run_captured(&t.binary, &args, timeout, OutputMode::Capture, true) {
        Ok(o) => o,
        Err(e) => return Outcome::SessionFailed(format!("{who}cannot run {}: {e}", t.binary)),
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    if !out.timed_out {
        if let Some(sections) = parse_sections(&stdout) {
            return Outcome::Ran(sections, "host key pinned".into());
        }
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    let why = if out.timed_out {
        format!("timed out after {}s", timeout.as_secs())
    } else if out.exit_code == Some(255) {
        let why = classify_ssh_failure(&stderr).describe();
        if is_unreachable_failure(&stderr) {
            return Outcome::Unreachable(format!("{who}{why}"));
        }
        why
    } else if let Some(sig) = out.signal {
        format!("session killed by signal {sig}")
    } else {
        let line = stderr
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("no output");
        format!(
            "session ended without completing (exit {}): {line}",
            out.exit_code.unwrap_or(-1)
        )
    };
    Outcome::SessionFailed(format!("{who}{why}"))
}

/// Why [`run_pinned_script`] did not return the script's output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteError {
    /// The device's host key does not match its pinned identity (security stop).
    Mismatch(String),
    /// No registered device has this name.
    Unknown(String),
    /// The device is not located or unreachable.
    NotLocated(String),
    /// The session did not finish within its time limit.
    TimedOut(String),
    /// The host key is not pinned, so no automated session is started.
    NotPinned(String),
    /// The session failed or timed out.
    Failed(String),
}

impl std::fmt::Display for RemoteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RemoteError::Mismatch(m)
            | RemoteError::Unknown(m)
            | RemoteError::TimedOut(m)
            | RemoteError::NotLocated(m)
            | RemoteError::NotPinned(m)
            | RemoteError::Failed(m) => f.write_str(m),
        }
    }
}

/// The program and arguments of a pinned, batch-mode session that runs
/// `script`: through the daemon's `Resolve` (which refuses identity
/// mismatches) and only with a pinned host key, never trust-on-first-use.
fn pinned_command(
    client: &Client,
    device: &str,
    script: &str,
) -> Result<(String, Vec<String>), RemoteError> {
    let r: ResolveResult = match client.call_typed(&Request::Resolve {
        device: device.to_string(),
        batch: true,
    }) {
        Ok(r) => r,
        Err(ClientError::Api(a)) => {
            return Err(match a.code {
                ErrorCode::IdentityMismatch => RemoteError::Mismatch(mismatch_text("")),
                ErrorCode::DeviceNotFound => RemoteError::Unknown(a.message),
                ErrorCode::Unreachable => RemoteError::NotLocated(a.message),
                _ => RemoteError::Failed(a.message),
            })
        }
        Err(e) => return Err(RemoteError::Failed(e.to_string())),
    };
    let t = match Target::from_resolve(&r) {
        Ok(t) => t,
        Err(_) if r.identity == lablink_core::model::IdentityState::Mismatch => {
            return Err(RemoteError::Mismatch(mismatch_text("")));
        }
        Err(e) => return Err(RemoteError::Failed(e)),
    };
    if r.host_key_alias.is_none() {
        return Err(RemoteError::NotPinned(format!(
            "host key not pinned: check the fingerprint and run `lablink trust {}` first",
            r.name
        )));
    }
    let args = build_args(
        &t,
        &Mode::Exec {
            command: format!("sh -c {}", shell_quote(script)),
            batch: true,
        },
        &lablink_ssh::automated_session_args(),
    );
    Ok((t.binary.clone(), args))
}

/// Like [`run_pinned_script`], for a session whose stdin and stdout the
/// caller connects itself.
pub fn pinned_stream_command(
    client: &Client,
    device: &str,
    script: &str,
) -> Result<(String, Vec<String>), RemoteError> {
    let (bin, mut args) = pinned_command(client, device, script)?;
    lablink_ssh::forward_stdin(&mut args);
    Ok((bin, args))
}

/// Run a fixed, read-only `sh` script on a registered device through the
/// same path as the doctor: the daemon's `Resolve` (which refuses identity
/// mismatches), a pinned host key (required: never trust-on-first-use),
/// batch mode and an overall `timeout`. Returns stdout. The script must be
/// built only from fixed templates and validated, shell-quoted parameters.
pub fn run_pinned_script(
    client: &Client,
    device: &str,
    script: &str,
    timeout: Duration,
) -> Result<String, RemoteError> {
    let (binary, mut args) = pinned_command(client, device, script)?;
    // Says whether the login succeeded: a script that may have run is never
    // run again.
    args.splice(0..0, ["-o".to_string(), "LogLevel=VERBOSE".into()]);
    let mut tries = 0;
    let out = loop {
        let out = run_captured(&binary, &args, timeout, OutputMode::Capture, true)
            .map_err(|e| RemoteError::Failed(format!("cannot run {binary}: {e}")))?;
        tries += 1;
        let again = tries < 5
            && out.exit_code == Some(255)
            && out.stdout.is_empty()
            && lablink_ssh::dropped_before_login(&String::from_utf8_lossy(&out.stderr));
        if !again {
            break out;
        }
        std::thread::sleep(lablink_ssh::next_try(tries));
    };
    if out.timed_out {
        return Err(RemoteError::TimedOut(format!(
            "timed out after {}s",
            timeout.as_secs()
        )));
    }
    if out.exit_code == Some(255) {
        return Err(RemoteError::Failed(
            classify_ssh_failure(&without_verbose(&String::from_utf8_lossy(&out.stderr)))
                .describe(),
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// ssh's stderr without the lines `LogLevel=VERBOSE` adds.
fn without_verbose(stderr: &str) -> String {
    const ADDED: [&str; 3] = ["Authenticated to ", "Transferred: ", "Bytes per second: "];
    stderr
        .lines()
        .filter(|l| !ADDED.iter().any(|a| l.starts_with(a)))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The reachability check of a network-only device, from the daemon's state.
pub fn network_item(d: &DeviceStatus) -> Item {
    use lablink_core::model::NetworkState as N;
    let latency = d
        .latency_ms
        .map(|m| {
            if m == 0 {
                ", <1 ms".to_string()
            } else {
                format!(", {m} ms")
            }
        })
        .unwrap_or_default();
    let r = match d.network {
        N::Online => (CheckStatus::Ok, format!("online{latency}")),
        N::Degraded => (CheckStatus::Warn, "recent checks failed".to_string()),
        N::Offline => (CheckStatus::Fail, "unreachable".to_string()),
        N::Unknown => (CheckStatus::Skip, "not checked yet".to_string()),
    };
    Item {
        id: "network".into(),
        kind: "network".into(),
        label: "Network".into(),
        spec: None,
        reach_ip: None,
        via: None,
        immediate: Some(r),
    }
}

/// Skip detail for a device that is not located: the daemon's first reason,
/// e.g. `not located: gateway 'jetson-a' is not reachable`.
pub fn not_located_detail(monitoring: bool, reasons: &[String]) -> String {
    if !monitoring {
        return "monitoring disabled".into();
    }
    // "not checked yet" says nothing once a more specific reason exists
    // (e.g. "gateway 'jetson-a' is not reachable" right after a restart).
    let specific: Vec<&str> = reasons
        .iter()
        .map(String::as_str)
        .filter(|r| *r != "not checked yet")
        .collect();
    let shown = if specific.is_empty() {
        reasons.iter().map(String::as_str).collect()
    } else {
        specific
    };
    if shown.is_empty() {
        "not located".into()
    } else {
        format!("not located: {}", shown.join("; "))
    }
}

/// Load the `checks:` map the way the CLI does. A missing file is fine unless
/// the path was given explicitly.
pub fn load_checks(
    path: &std::path::Path,
    explicit: bool,
) -> Result<BTreeMap<String, Vec<CheckSpec>>, String> {
    match lablink_core::Config::load(path) {
        Ok(c) => Ok(c.checks_by_id()),
        Err(lablink_core::config::ConfigError::Io { .. }) if !explicit => Ok(BTreeMap::new()),
        Err(e) => Err(e.to_string()),
    }
}

/// Like [`load_checks`], plus the configured availability by device id.
#[allow(clippy::type_complexity)]
pub fn load_config_maps(
    path: &std::path::Path,
    explicit: bool,
) -> Result<
    (
        BTreeMap<String, Vec<CheckSpec>>,
        BTreeMap<String, Availability>,
    ),
    String,
> {
    match lablink_core::Config::load(path) {
        Ok(c) => Ok((c.checks_by_id(), c.availability_by_id())),
        Err(lablink_core::config::ConfigError::Io { .. }) if !explicit => {
            Ok((BTreeMap::new(), BTreeMap::new()))
        }
        Err(e) => Err(e.to_string()),
    }
}

fn mismatch_text(who: &str) -> String {
    format!("{who}identity mismatch: security stop")
}

// ---- rendering ---------------------------------------------------------------------

/// The one-line human text for a check.
pub fn human_text(c: &CheckResult) -> String {
    printable(&match c.status {
        CheckStatus::Ok => match c.kind.as_str() {
            "ssh" if c.detail.contains("NOT") => format!("OK, {}", c.detail),
            "ssh" => "OK".into(),
            "disk" | "reach" | "thermal" | "dds" | "jetson_gpu" | "network"
                if !c.detail.is_empty() =>
            {
                format!("OK {}", c.detail)
            }
            _ if c.detail.is_empty() => "OK".into(),
            _ => c.detail.clone(),
        },
        _ if c.not_checked => format!("NOT CHECKED {}", c.detail),
        st => format!("{} {}", st.word(), c.detail).trim_end().to_string(),
    })
}

fn printable(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control() {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

fn paint(on: bool, code: &str, text: &str) -> String {
    if on {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

fn color_code(c: Color) -> &'static str {
    match c {
        Color::Green => "32",
        Color::Yellow => "33",
        Color::Red => "31",
        Color::Gray => "90",
    }
}

/// Compact human report. `color` enables ANSI (the caller decides: tty and no NO_COLOR).
pub fn render_human(r: &Report, color: bool) -> String {
    let scope = if r.scope.is_empty() {
        "LAB"
    } else {
        r.scope.as_str()
    };
    let scope = printable(scope);
    let head = match r.verdict {
        Verdict::Ready => (format!("{scope} READY"), Color::Green),
        Verdict::Standby => (format!("{scope} STANDBY"), Color::Gray),
        Verdict::Degraded => (format!("{scope} DEGRADED"), Color::Yellow),
        Verdict::NotReady => (format!("{scope} NOT READY"), Color::Red),
    };
    // Names repeat across sites: show site/name then.
    let label = |d: &DeviceReport| {
        let dup = r.devices.iter().filter(|o| o.name == d.name).count() > 1;
        if dup && !d.id.is_empty() {
            printable(&d.id)
        } else {
            printable(&d.name)
        }
    };
    let name_w = r
        .devices
        .iter()
        .map(|d| label(d).len())
        .max()
        .unwrap_or(0)
        .max(7)
        + 2;
    let label_w = r
        .devices
        .iter()
        .flat_map(|d| d.checks.iter().map(|c| printable(&c.label).len()))
        .max()
        .unwrap_or(0)
        .max(9)
        + 2;
    let mut s = format!("{}\n\n", paint(color, color_code(head.1), &head.0));
    for d in &r.devices {
        let shown = label(d);
        let pad = " ".repeat(name_w.saturating_sub(shown.len()));
        let (word, code) = if d.away {
            ("AWAY", color_code(d.color))
        } else if d.expected_off {
            (OFF_LABEL, "34")
        } else {
            (d.color.as_str(), color_code(d.color))
        };
        s.push_str(&format!("{shown}{pad}{}\n", paint(color, code, word)));
        for c in &d.checks {
            let code = match c.status {
                CheckStatus::Ok => "32",
                CheckStatus::Warn => "33",
                CheckStatus::Fail => "31",
                CheckStatus::Skip => "90",
            };
            let shown_label = printable(&c.label);
            let pad = " ".repeat(label_w.saturating_sub(shown_label.len()));
            s.push_str(&format!(
                "  {}{pad}{}\n",
                shown_label,
                paint(color, code, &human_text(c))
            ));
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use script::Section;

    #[test]
    fn remote_details_cannot_control_the_terminal() {
        let mut r = fixture();
        r.scope = "site\x1b]0;owned\x07".into();
        r.devices[0].name = "host\rspoof".into();
        r.devices[0].checks[0].label = "check\nforged".into();
        r.devices[0].checks[0].status = CheckStatus::Fail;
        r.devices[0].checks[0].detail = "\x1b[2Jfake success\r\x07".into();
        let text = render_human(&r, false);
        assert!(!text.contains('\x1b') && !text.contains('\r') && !text.contains('\x07'));
        assert!(text.contains("check\\nforged"));
        assert!(text.contains("\\u{1b}[2J"));
        assert!(!human_text(&r.devices[0].checks[0]).contains('\x1b'));
    }

    fn item(kind: &str, spec: Option<CheckSpec>) -> Item {
        Item {
            id: kind.into(),
            kind: kind.into(),
            label: kind.into(),
            spec,
            reach_ip: None,
            via: None,
            immediate: None,
        }
    }

    fn items() -> Vec<Item> {
        vec![
            item("ssh", None),
            item("disk", Some(CheckSpec::Disk(Default::default()))),
            item("thermal", Some(CheckSpec::Thermal(Default::default()))),
        ]
    }

    fn sections(df_pct: u32, thermal: &str) -> BTreeMap<usize, Section> {
        let mut m = BTreeMap::new();
        m.insert(
            1,
            Section {
                lines: vec!["Filesystem a".into(), format!("/dev/a 1 1 1 {df_pct}% /")],
                rc: Some(0),
            },
        );
        m.insert(
            2,
            Section {
                lines: thermal.lines().map(String::from).collect(),
                rc: Some(0),
            },
        );
        m
    }

    #[test]
    fn aggregation_paths() {
        let (c, r) = finish(
            &items(),
            Outcome::Ran(sections(75, "cpu 60000"), "host key pinned".into()),
        );
        assert_eq!(c, Color::Green);
        assert_eq!(r[0].detail, "host key pinned");
        assert_eq!(r[1].detail, "75% used");
        // warn degrades to yellow, fail to red.
        assert_eq!(
            finish(
                &items(),
                Outcome::Ran(sections(90, "cpu 60000"), String::new())
            )
            .0,
            Color::Yellow
        );
        assert_eq!(
            finish(
                &items(),
                Outcome::Ran(sections(99, "cpu 60000"), String::new())
            )
            .0,
            Color::Red
        );
        // skip alone does not degrade.
        let (c, r) = finish(&items(), Outcome::Ran(sections(10, ""), String::new()));
        assert_eq!((c, r[2].status), (Color::Green, CheckStatus::Skip));
        // No sensor is nothing to check; no session leaves it unknown.
        assert_eq!(Tally::of(&r).to_string(), "2 passed, 1 skipped");
        // identity mismatch: red, ssh fails, nothing else runs.
        let (c, r) = finish(&items(), Outcome::Mismatch(mismatch_text("")));
        assert_eq!(c, Color::Red);
        assert_eq!(
            (r[0].status, r[0].detail.as_str()),
            (CheckStatus::Fail, "identity mismatch: security stop")
        );
        assert!(r[1..].iter().all(|c| c.status == CheckStatus::Skip));
        // ssh failure: red.
        let (c, r) = finish(
            &items(),
            Outcome::SessionFailed("timed out after 25s".into()),
        );
        assert_eq!(
            (c, r[0].status, r[1].status),
            (Color::Red, CheckStatus::Fail, CheckStatus::Skip)
        );
        assert_eq!(Tally::of(&r).to_string(), "1 failed, 2 not checked");
        assert_eq!(human_text(&r[1]), "NOT CHECKED no SSH session");
        // not located: gray, nothing checked.
        let (c, r) = finish(&items(), Outcome::NotLocated("not located".into()));
        let t = Tally::of(&r);
        assert_eq!((t.passed, t.skipped, t.not_checked), (0, 0, 3));
        assert_eq!(c, Color::Gray);
        assert!(r
            .iter()
            .all(|c| c.status == CheckStatus::Skip && c.detail == "not located"));
        // an immediate result is kept without a section.
        let mut it = items();
        it[1].immediate = Some((CheckStatus::Fail, "no known address for robot-a".into()));
        let (c, r) = finish(&it, Outcome::Ran(BTreeMap::new(), String::new()));
        assert_eq!(
            (c, r[1].detail.as_str()),
            (Color::Red, "no known address for robot-a")
        );
    }

    fn dev(name: &str, color: Color) -> DeviceReport {
        DeviceReport {
            name: name.into(),
            id: String::new(),
            site: String::new(),
            away: false,
            color,
            availability: Availability::Always,
            expected_off: false,
            ip: None,
            via: None,
            checks: vec![],
            duration_ms: 1,
        }
    }

    #[test]
    fn not_located_carries_the_daemon_reason() {
        let r = vec![
            "not checked yet".to_string(),
            "gateway 'jetson-a' is not reachable".to_string(),
        ];
        assert_eq!(
            not_located_detail(true, &r),
            "not located: gateway 'jetson-a' is not reachable"
        );
        assert_eq!(
            not_located_detail(true, &["not checked yet".to_string()]),
            "not located: not checked yet"
        );
        assert_eq!(not_located_detail(true, &[]), "not located");
        assert_eq!(not_located_detail(false, &r), "monitoring disabled");
        let missing = std::path::Path::new("/nonexistent/lablink/config.yaml");
        assert!(load_checks(missing, false).unwrap().is_empty());
        assert!(load_checks(missing, true).is_err());
    }

    #[test]
    fn verdict_and_exit_codes() {
        let r = |cs: &[Color]| {
            Report::new(
                cs.iter()
                    .enumerate()
                    .map(|(i, c)| dev(&format!("d{i}"), *c))
                    .collect(),
            )
        };
        let ready = r(&[Color::Green, Color::Green]);
        assert_eq!(
            (ready.verdict, ready.exit_code()),
            (Verdict::Ready, exit::OK)
        );
        let deg = r(&[Color::Green, Color::Yellow]);
        assert_eq!(
            (deg.verdict, deg.exit_code()),
            (Verdict::Degraded, exit::STATUS_YELLOW)
        );
        let gray = r(&[Color::Yellow, Color::Gray]);
        assert_eq!(
            (gray.verdict, gray.exit_code()),
            (Verdict::NotReady, exit::STATUS_GRAY)
        );
        let red = r(&[Color::Gray, Color::Red, Color::Yellow]);
        assert_eq!(
            (red.verdict, red.exit_code()),
            (Verdict::NotReady, exit::STATUS_RED)
        );
    }

    #[test]
    fn planning() {
        let lookup = |n: &str| (n == "robot-a").then(|| "192.168.50.161".to_string());
        let specs = vec![
            CheckSpec::Disk(Default::default()),
            CheckSpec::Disk(Default::default()),
            CheckSpec::Reach(lablink_core::checks::ReachCheck {
                target: Some("robot-a".into()),
                label: Some("robot link".into()),
            }),
            CheckSpec::Reach(lablink_core::checks::ReachCheck {
                target: Some("ghost".into()),
                label: None,
            }),
            CheckSpec::Reach(Default::default()),
        ];
        let p = plan(&specs, true, Some("10.0.0.2"), None, &lookup);
        let ids: Vec<&str> = p.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(
            ids,
            ["ssh", "disk", "disk_2", "reach", "reach_2", "reach_3"]
        );
        assert_eq!(p[3].label, "robot link");
        assert_eq!(p[3].reach_ip, Some("192.168.50.161".parse().unwrap()));
        assert_eq!(p[4].label, "ghost link");
        assert_eq!(
            p[4].immediate.as_ref().unwrap().1,
            "no known address for ghost"
        );
        assert!(p[5]
            .immediate
            .as_ref()
            .unwrap()
            .1
            .contains("needs a target"));
        // A gateway-reached device defaults to reach-via-gateway, no ssh check.
        let p = plan(
            &[],
            false,
            Some("192.168.50.161"),
            Some("jetson-a"),
            &lookup,
        );
        assert_eq!(p.len(), 1);
        assert_eq!(
            (p[0].label.as_str(), p[0].via.as_deref()),
            ("Reachable", Some("jetson-a"))
        );
        assert_eq!(p[0].reach_ip, Some("192.168.50.161".parse().unwrap()));
    }

    pub fn fixture() -> Report {
        let c = |id: &str, kind: &str, label: &str, st, d: &str| CheckResult {
            id: id.into(),
            kind: kind.into(),
            label: label.into(),
            status: st,
            detail: d.into(),
            not_checked: false,
        };
        use CheckStatus::*;
        Report::new(vec![
            DeviceReport {
                name: "jetson-a".into(),
                id: String::new(),
                site: String::new(),
                away: false,
                color: Color::Green,
                availability: Availability::Always,
                expected_off: false,
                ip: Some("192.168.10.71".into()),
                via: None,
                duration_ms: 812,
                checks: vec![
                    c("ssh", "ssh", "SSH", Ok, "host key pinned"),
                    c(
                        "jetson_gpu",
                        "jetson_gpu",
                        "GPU",
                        Ok,
                        "L4T R36.4.7, GPU device present",
                    ),
                    c(
                        "thermal",
                        "thermal",
                        "Thermal",
                        Ok,
                        "max 61.3 C (tj-thermal)",
                    ),
                    c("ros2", "ros2", "ROS2", Ok, "Humble / OK"),
                    c("disk", "disk", "Disk", Ok, "75% used"),
                ],
            },
            DeviceReport {
                name: "robot-a".into(),
                id: String::new(),
                site: String::new(),
                away: false,
                color: Color::Green,
                availability: Availability::Always,
                expected_off: false,
                ip: Some("192.168.50.161".into()),
                via: Some("jetson-a".into()),
                duration_ms: 790,
                checks: vec![c(
                    "reach",
                    "reach",
                    "Reachable",
                    Ok,
                    "via jetson-a, rtt 0.2 ms",
                )],
            },
            DeviceReport {
                name: "gpu-ws".into(),
                id: String::new(),
                site: String::new(),
                away: false,
                color: Color::Yellow,
                availability: Availability::Always,
                expected_off: false,
                ip: Some("192.168.10.80".into()),
                via: None,
                duration_ms: 640,
                checks: vec![
                    c("ssh", "ssh", "SSH", Ok, "host key NOT pinned"),
                    c(
                        "nvidia_gpu",
                        "nvidia_gpu",
                        "GPU",
                        Ok,
                        "NVIDIA RTX A4000, 0% util, 28 C, 457/16303 MiB",
                    ),
                    c("disk", "disk", "Disk", Warn, "88% used"),
                ],
            },
        ])
    }

    #[test]
    fn json_is_deterministic_with_stable_key_order() {
        let r = fixture();
        let a = serde_json::to_string_pretty(&r).unwrap();
        assert_eq!(a, serde_json::to_string_pretty(&r).unwrap());
        let names: Vec<&str> = r.devices.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, ["gpu-ws", "jetson-a", "robot-a"]);
        let v: serde_json::Value = serde_json::from_str(&a).unwrap();
        assert_eq!(v["verdict"], "degraded");
        // Golden key order (serde struct order).
        let pos = |k: &str| a.find(&format!("\"{k}\"")).unwrap();
        let order = [
            "schema_version",
            "verdict",
            "scope",
            "devices",
            "name",
            "id",
            "site",
            "away",
            "color",
            "availability",
            "expected_off",
            "ip",
            "via",
            "checks",
            "kind",
            "label",
            "status",
            "detail",
            "duration_ms",
        ];
        let positions: Vec<usize> = order.iter().map(|k| pos(k)).collect();
        assert!(positions.windows(2).all(|w| w[0] < w[1]), "{positions:?}");
        assert!(a.contains("\"status\": \"warn\"") && a.contains("\"color\": \"yellow\""));
        let back: Report = serde_json::from_str(&a).unwrap();
        assert_eq!(back, r);
    }

    #[test]
    fn human_format() {
        let h = render_human(&fixture(), false);
        let expect = "LAB DEGRADED\n\ngpu-ws    YELLOW\n  SSH        OK, host key NOT pinned\n  GPU        NVIDIA RTX A4000, 0% util, 28 C, 457/16303 MiB\n  Disk       WARN 88% used\njetson-a  GREEN\n  SSH        OK\n  GPU        OK L4T R36.4.7, GPU device present\n  Thermal    OK max 61.3 C (tj-thermal)\n  ROS2       Humble / OK\n  Disk       OK 75% used\nrobot-a   GREEN\n  Reachable  OK via jetson-a, rtt 0.2 ms\n";
        assert_eq!(h, expect);
        assert!(render_human(&fixture(), true).contains("\x1b[33mLAB DEGRADED\x1b[0m"));
        let ready = Report::new(vec![dev("jetson-a", Color::Green)]);
        assert!(render_human(&ready, false).starts_with("LAB READY\n\n"));
    }

    #[test]
    fn network_only_devices_are_judged_by_the_daemon_state() {
        use lablink_core::model::*;
        let mut d = DeviceStatus {
            name: "robot".into(),
            id: String::new(),
            site: "default".into(),
            site_name: "Default".into(),
            site_state: lablink_core::site::SiteState::Active,
            label: None,
            color: Color::Green,
            ip: Some("10.0.0.9".into()),
            discovery: DiscoveryState::Located,
            network: NetworkState::Online,
            ssh_port: PortState::Disabled,
            ssh_auth: AuthState::Disabled,
            identity: IdentityState::Unknown,
            latency_ms: Some(0),
            last_seen_ms: Some(1),
            username: None,
            interface: None,
            network_name: None,
            via: None,
            tailnet: None,
            monitoring: true,
            reasons: vec![],
            services: vec![],
            profile: Some(lablink_core::profile::Profile::NetworkOnly),
            capabilities: vec![],
        };
        let run = |d: &DeviceStatus| {
            let items = vec![network_item(d)];
            finish(&items, Outcome::Ran(BTreeMap::new(), String::new()))
        };
        let (c, checks) = run(&d);
        assert_eq!((c, checks[0].status), (Color::Green, CheckStatus::Ok));
        assert_eq!(human_text(&checks[0]), "OK online, <1 ms");
        d.network = NetworkState::Degraded;
        assert_eq!(run(&d).0, Color::Yellow);
        d.network = NetworkState::Offline;
        assert_eq!(run(&d).0, Color::Red);
        // Profiles pick catalog checks; a network-only profile picks none.
        assert!(lablink_core::profile::Profile::NetworkOnly
            .default_checks()
            .is_empty());
        assert_eq!(
            lablink_core::profile::Profile::GpuWorkstation.default_checks()[1].kind(),
            "nvidia_gpu"
        );
    }

    // ---- expected-off (availability: on_demand) ----

    /// Stderr lines OpenSSH prints when a host does not answer.
    #[test]
    fn only_not_answering_failures_are_unreachable() {
        for s in [
            // a suspended host behind a gateway
            "Connection closed by UNKNOWN port 65535",
            // a host that is powered off
            "ssh: connect to host 192.168.1.2 port 22: Connection timed out",
            "ssh: connect to host 10.0.0.9 port 22: No route to host",
            "ssh: connect to host 10.0.0.9 port 22: Network is unreachable",
            "ssh: connect to host 10.0.0.9 port 22: Host is down",
        ] {
            assert!(is_unreachable_failure(s), "{s}");
        }
        for s in [
            // the host answered: never "off"
            "ssh: connect to host 10.0.0.9 port 22: Connection refused",
            "lab@10.0.0.9: Permission denied (publickey).",
            "@@@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @@@",
            "Host key verification failed.",
            "ssh: Could not resolve hostname x: Name or service not known",
            "Connection closed by 10.0.0.9 port 22",
            "something else entirely",
        ] {
            assert!(!is_unreachable_failure(s), "{s}");
        }
    }

    fn failed(name: &str, via: Option<&str>, why: &str, avail: Availability) -> DeviceReport {
        let mut d = dev(name, Color::Red);
        d.id = format!("lab/{name}");
        d.site = "lab".into();
        d.via = via.map(String::from);
        d.availability = avail;
        d.checks = vec![
            CheckResult {
                id: "ssh".into(),
                kind: "ssh".into(),
                label: "SSH".into(),
                status: CheckStatus::Fail,
                detail: why.into(),
                not_checked: false,
            },
            CheckResult {
                id: "disk".into(),
                kind: "disk".into(),
                label: "Disk".into(),
                status: CheckStatus::Skip,
                detail: "no SSH session".into(),
                not_checked: true,
            },
        ];
        d
    }

    #[test]
    fn off_report_is_never_red_and_keeps_the_reason() {
        let d = off_report(
            failed(
                "gpu-workstation",
                None,
                "connection timed out",
                Availability::OnDemand,
            ),
            "connection timed out",
        );
        assert!(d.expected_off);
        assert_eq!(d.color, Color::Gray);
        assert_eq!(
            d.checks[0].detail,
            "asleep/off (expected): connection timed out"
        );
        assert!(d.checks.iter().all(|c| c.status == CheckStatus::Skip));
        assert!(!d.counts());
    }

    #[test]
    fn off_devices_do_not_change_verdict_or_exit_code() {
        let green = dev("a", Color::Green);
        let off = off_report(
            failed("gpu-workstation", None, "x", Availability::OnDemand),
            "x",
        );
        let r = Report::new(vec![green.clone()]);
        assert_eq!((r.verdict, r.exit_code()), (Verdict::Ready, exit::OK));
        // Green plus off: standby, exit 0.
        let r = Report::new(vec![green.clone(), off.clone()]);
        assert_eq!((r.verdict, r.exit_code()), (Verdict::Standby, exit::OK));
        // Only off devices: standby, exit 0 (nothing that should be up is down).
        let r = Report::new(vec![off.clone()]);
        assert_eq!((r.verdict, r.exit_code()), (Verdict::Standby, exit::OK));
        // An off device of an AWAY site does not make a standby.
        let mut away_off = off.clone();
        away_off.away = true;
        let r = Report::new(vec![green.clone(), away_off]);
        assert_eq!((r.verdict, r.exit_code()), (Verdict::Ready, exit::OK));
        // A real failure still wins, and a plain red device still counts.
        let red = failed(
            "jetson-a",
            None,
            "connection timed out",
            Availability::Always,
        );
        let r = Report::new(vec![green.clone(), off.clone(), red]);
        assert_eq!(
            (r.verdict, r.exit_code()),
            (Verdict::NotReady, exit::STATUS_RED)
        );
        let r = Report::new(vec![dev("y", Color::Yellow), off]);
        assert_eq!(
            (r.verdict, r.exit_code()),
            (Verdict::Degraded, exit::STATUS_YELLOW)
        );
    }

    #[test]
    fn expect_makes_an_on_demand_device_always() {
        let mut cfg = BTreeMap::new();
        cfg.insert("lab/gpu-workstation".to_string(), Availability::OnDemand);
        cfg.insert("lab/jetson-a".to_string(), Availability::OnDemand);
        let eff = |expect: &[&str], id: &str| {
            let e: Vec<String> = expect.iter().map(|s| s.to_string()).collect();
            effective_availability(&cfg, &e, id)
        };
        assert_eq!(eff(&[], "lab/gpu-workstation"), Availability::OnDemand);
        assert_eq!(
            eff(&["lab/gpu-workstation"], "lab/gpu-workstation"),
            Availability::Always
        );
        assert_eq!(
            eff(&["LAB/GPU-WORKSTATION"], "lab/gpu-workstation"),
            Availability::Always
        );
        assert_eq!(
            eff(&["lab/gpu-workstation"], "lab/jetson-a"),
            Availability::OnDemand
        );
        assert_eq!(eff(&[], "lab/robot"), Availability::Always);
    }

    #[test]
    fn a_device_behind_an_off_gateway_is_off_too() {
        let gateway = off_report(
            failed(
                "jetson-a",
                None,
                "connection timed out",
                Availability::OnDemand,
            ),
            "connection timed out",
        );
        let robot = failed("robot-a", Some("jetson-a"), "x", Availability::Always);
        let never = |_: &str, _: &str| false;
        let on_demand = |_: &str| Availability::OnDemand;
        let out = propagate_gateway_off(
            vec![(gateway.clone(), true), (robot.clone(), true)],
            &on_demand,
            &never,
        );
        let robot_out = out.iter().find(|d| d.name == "robot-a").unwrap();
        assert!(robot_out.expected_off);
        assert_eq!(robot_out.color, Color::Gray);
        assert_eq!(
            robot_out.checks[0].detail,
            "asleep/off (expected): gateway jetson-a off (expected)"
        );
        // The gateway was expected (--expect jetson-a): it is red, so robot is not off.
        let gateway_red = failed(
            "jetson-a",
            None,
            "connection timed out",
            Availability::Always,
        );
        let out = propagate_gateway_off(
            vec![(gateway_red, true), (robot.clone(), true)],
            &on_demand,
            &never,
        );
        assert!(out.iter().all(|d| !d.expected_off));
        // A robot that failed a real check (reachable, not a no-answer): untouched.
        let out = propagate_gateway_off(
            vec![(gateway.clone(), true), (robot.clone(), false)],
            &on_demand,
            &never,
        );
        assert!(
            !out.iter()
                .find(|d| d.name == "robot-a")
                .unwrap()
                .expected_off
        );
        // Gateway not in this run: the daemon's state decides, only if on_demand.
        let down = |_: &str, _: &str| true;
        let out = propagate_gateway_off(vec![(robot.clone(), true)], &on_demand, &down);
        assert!(out[0].expected_off);
        let always = |_: &str| Availability::Always;
        let out = propagate_gateway_off(vec![(robot, true)], &always, &down);
        assert!(!out[0].expected_off);
    }

    #[test]
    fn unreachable_outcome_is_red_unless_the_device_is_on_demand() {
        let items = plan(&[], true, None, None, &|_| None);
        let (color, checks) = finish(&items, Outcome::Unreachable("connection timed out".into()));
        assert_eq!(color, Color::Red);
        assert_eq!(checks[0].status, CheckStatus::Fail);
    }

    #[test]
    fn human_report_names_the_off_state_and_json_has_the_flag() {
        let off = off_report(
            failed(
                "gpu-workstation",
                None,
                "connection timed out",
                Availability::OnDemand,
            ),
            "connection timed out",
        );
        let r = Report::new(vec![dev("a", Color::Green), off]);
        let h = render_human(&r, false);
        assert!(h.starts_with("LAB STANDBY\n"), "{h}");
        assert!(
            h.contains("gpu-workstation") && h.contains("asleep/off (expected)"),
            "{h}"
        );
        assert!(!h.contains("RED"), "{h}");
        let v: serde_json::Value = serde_json::to_value(&r).unwrap();
        let d = &v["devices"][1];
        assert_eq!(d["expected_off"], true);
        assert_eq!(d["availability"], "on_demand");
        assert_eq!(d["color"], "gray");
        assert_eq!(v["devices"][0]["expected_off"], false);
        assert_eq!(v["verdict"], "standby");
        assert_eq!(v["schema_version"], 1);
        // Older reports without the new fields still parse.
        let mut old = v.clone();
        for d in old["devices"].as_array_mut().unwrap() {
            d.as_object_mut().unwrap().remove("expected_off");
            d.as_object_mut().unwrap().remove("availability");
        }
        let back: Report = serde_json::from_value(old).unwrap();
        assert!(back.devices.iter().all(|d| !d.expected_off));
    }
}
