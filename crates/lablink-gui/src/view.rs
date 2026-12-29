//! Pure view-model helpers: states in words, check indicators, text formatting.
//! Nothing here touches egui layout, so it is unit-testable.

use lablink_core::model::{AuthState, Color, DeviceStatus, IdentityState, NetworkState, PortState};
use lablink_core::time::format_age;

/// Severity of one check, independent of what the check measures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Good,
    Warn,
    Bad,
    Neutral,
}

/// One small dot-plus-word indicator on a device card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Indicator {
    pub name: &'static str,
    pub word: &'static str,
    pub level: Level,
}

/// Network, SSH port, Login, Identity. Words match `lablink status`.
pub fn indicators(d: &DeviceStatus) -> [Indicator; 4] {
    let network = match d.network {
        // A device that was never located is unknown, not failed.
        _ if d.discovery == lablink_core::model::DiscoveryState::NeverSeen => {
            ("NOT FOUND", Level::Neutral)
        }
        NetworkState::Online => ("ONLINE", Level::Good),
        NetworkState::Degraded => ("DEGRADED", Level::Warn),
        NetworkState::Offline => ("OFFLINE", Level::Bad),
        NetworkState::Unknown => ("UNKNOWN", Level::Neutral),
    };
    let port = match d.ssh_port {
        PortState::Open => ("OPEN", Level::Good),
        PortState::Closed => ("CLOSED", Level::Warn),
        PortState::Filtered => ("FILTERED", Level::Warn),
        PortState::Unknown => ("UNKNOWN", Level::Neutral),
        PortState::Disabled => ("-", Level::Neutral),
    };
    let login = match d.ssh_auth {
        AuthState::Ok => ("OK", Level::Good),
        AuthState::Failed => ("AUTH_FAIL", Level::Bad),
        AuthState::Unavailable => ("UNAVAILABLE", Level::Neutral),
        AuthState::Unknown => ("UNKNOWN", Level::Neutral),
        AuthState::Disabled => ("-", Level::Neutral),
    };
    let identity = match d.identity {
        IdentityState::Verified => ("VERIFIED", Level::Good),
        IdentityState::Unverified => ("UNPINNED", Level::Warn),
        IdentityState::Mismatch => ("MISMATCH", Level::Bad),
        IdentityState::Unknown => ("UNKNOWN", Level::Neutral),
    };
    let ind = |name, (word, level)| Indicator { name, word, level };
    [
        ind("Network", network),
        ind("SSH port", port),
        ind("Login", login),
        ind("Identity", identity),
    ]
}

/// A state word of `lablink status` as a sentence would have it.
pub fn plain(word: &str) -> String {
    match word {
        "-" => "Not used".into(),
        "OK" => "Works".into(),
        "WARN" => "Warning".into(),
        "FAIL" => "Problem".into(),
        "SKIP" => "Skipped".into(),
        "AUTH_FAIL" => "Not accepted".into(),
        "UNPINNED" => "Not verified yet".into(),
        "MISMATCH" => "Changed: security stop".into(),
        "FILTERED" => "Not answering".into(),
        w => {
            let mut c = w.chars();
            c.next()
                .map(|f| {
                    f.to_uppercase()
                        .chain(c.as_str().to_lowercase().chars())
                        .collect()
                })
                .unwrap_or_default()
        }
    }
}

pub fn port_word(p: PortState) -> &'static str {
    match p {
        PortState::Open => "OPEN",
        PortState::Closed => "CLOSED",
        PortState::Filtered => "FILTERED",
        PortState::Unknown => "UNKNOWN",
        PortState::Disabled => "-",
    }
}

pub fn latency_text(ms: Option<u64>) -> String {
    ms.map_or_else(
        || "latency -".into(),
        |m| {
            if m == 0 {
                "<1 ms".into()
            } else {
                format!("{m} ms")
            }
        },
    )
}

pub fn last_seen_text(ms: Option<u64>) -> String {
    ms.map_or_else(
        || "never seen".into(),
        |m| format!("last seen {} ago", format_age(m)),
    )
}

pub fn auth_word(a: AuthState) -> &'static str {
    match a {
        AuthState::Ok => "OK",
        AuthState::Failed => "FAILED",
        AuthState::Unavailable => "unavailable",
        AuthState::Disabled => "not checked",
        AuthState::Unknown => "unknown",
    }
}

pub fn identity_word(i: IdentityState) -> (&'static str, Level) {
    match i {
        IdentityState::Verified => ("VERIFIED", Level::Good),
        IdentityState::Unverified => ("UNPINNED", Level::Warn),
        IdentityState::Mismatch => ("MISMATCH (security stop)", Level::Bad),
        IdentityState::Unknown => ("unknown", Level::Neutral),
    }
}

pub fn service_word(s: lablink_core::model::ServiceState) -> (&'static str, Level) {
    use lablink_core::model::ServiceState as S;
    match s {
        S::Ok => ("OK", Level::Good),
        S::Degraded => ("DEGRADED", Level::Warn),
        S::Failed => ("FAILED", Level::Bad),
        S::Disabled => ("disabled", Level::Neutral),
        S::Unknown => ("unknown", Level::Neutral),
    }
}

/// Words for the background service of this system: a launch agent on macOS,
/// a systemd user service elsewhere.
pub fn service_unmanaged() -> &'static str {
    if cfg!(target_os = "macos") {
        "LabLink cannot manage its background service (a launch agent, started at login) from here. Start the service in Terminal with: lablinkd &"
    } else {
        "This computer has no systemd user session. Start the service in a terminal with: lablinkd &"
    }
}

/// Where to read what the service wrote.
pub fn service_log_hint() -> &'static str {
    if cfg!(target_os = "macos") {
        "its log is ~/Library/Logs/LabLink/lablinkd.log"
    } else {
        "see: journalctl --user -u lablinkd"
    }
}

/// The service in one line.
pub fn service_summary(s: &lablink_setup::service::ServiceStatus) -> String {
    if cfg!(target_os = "macos") && !s.systemd {
        "launch agent: cannot be managed from here".into()
    } else {
        s.describe()
    }
}

#[cfg(test)]
pub mod tests_support {
    use super::*;
    use lablink_core::model::DiscoveryState;

    /// A GREEN, verified SSH device for tests.
    pub fn dev() -> DeviceStatus {
        DeviceStatus {
            name: "jetson-a".into(),
            id: String::new(),
            site: "default".into(),
            site_name: "Default".into(),
            site_state: lablink_core::site::SiteState::Active,
            label: None,
            color: Color::Green,
            ip: Some("10.0.0.5".into()),
            discovery: DiscoveryState::Located,
            network: NetworkState::Online,
            ssh_port: PortState::Open,
            ssh_auth: AuthState::Ok,
            identity: IdentityState::Verified,
            latency_ms: Some(3),
            last_seen_ms: Some(4_000),
            username: None,
            interface: None,
            network_name: None,
            via: None,
            tailnet: None,
            monitoring: true,
            reasons: vec![],
            services: vec![],
            profile: None,
            capabilities: vec![],
        }
    }
}

/// Marker that separates the plain-language part of a message from the raw
/// error text behind it.
pub const DETAILS: &str = "\n\nTechnical details: ";

/// Split a message into what people read first and the technical details
/// shown on request.
pub fn split_details(msg: &str) -> (&str, Option<&str>) {
    match msg.split_once(DETAILS) {
        Some((head, tail)) if !tail.trim().is_empty() => (head, Some(tail)),
        Some((head, _)) => (head, None),
        None => (msg, None),
    }
}

pub fn color_level(c: Color) -> Level {
    match c {
        Color::Green => Level::Good,
        Color::Yellow => Level::Warn,
        Color::Red => Level::Bad,
        Color::Gray => Level::Neutral,
    }
}

/// The one state a person needs to know about a device, in plain words.
/// `on_demand`: it may be asleep or switched off, so no answer is no fault.
pub fn presence(d: &DeviceStatus, on_demand: bool) -> (&'static str, Level) {
    use lablink_core::model::DiscoveryState;
    if d.identity == IdentityState::Mismatch {
        return ("Identity changed", Level::Bad);
    }
    if !d.monitoring {
        return ("Not monitored", Level::Neutral);
    }
    if !d.in_reach() && d.color == Color::Gray {
        return match d.tailnet {
            Some(_) => ("Offline", Level::Neutral),
            None => ("Away", Level::Neutral),
        };
    }
    if d.color == Color::Green {
        return ("Ready", Level::Good);
    }
    let level = color_level(d.color);
    let answers = matches!(d.network, NetworkState::Online | NetworkState::Degraded);
    if !answers {
        return match d.discovery {
            _ if on_demand => ("Asleep or off", Level::Neutral),
            // A computer that left the tailnet was switched off or closed:
            // nothing at a place you are at has failed.
            _ if !connected(d) => ("Offline", Level::Neutral),
            DiscoveryState::NeverSeen => ("Not found yet", Level::Neutral),
            _ if d.network == NetworkState::Offline => ("Offline", level),
            _ => ("Checking", Level::Neutral),
        };
    }
    if d.ssh_port != PortState::Disabled {
        if d.identity == IdentityState::Unverified {
            return ("Verify identity", Level::Warn);
        }
        if d.ssh_auth == AuthState::Failed {
            return ("Set up login", level);
        }
    }
    match d.color {
        Color::Gray => ("Checking", Level::Neutral),
        _ => ("Needs attention", level),
    }
}

/// Its name, with the place when `among` has another one of that name.
pub fn unique_name(d: &DeviceStatus, among: &[DeviceStatus]) -> String {
    let name = display_name(d);
    if among.iter().filter(|o| display_name(o) == name).count() > 1 {
        format!("{name} ({})", d.site_name)
    } else {
        name.to_string()
    }
}

/// Not known to be disconnected from its tailnet.
pub fn connected(d: &DeviceStatus) -> bool {
    d.tailnet.as_ref().is_none_or(|t| t.online)
}

/// How a machine of a tailnet is reached: "Tailscale (Lab Two)".
pub fn tailnet_text(d: &DeviceStatus) -> Option<String> {
    let name = &d.tailnet.as_ref()?.name;
    Some(if name.eq_ignore_ascii_case("tailscale") {
        "Tailscale".into()
    } else {
        format!("Tailscale ({name})")
    })
}

/// What the device is, in words: "NVIDIA Jetson".
pub fn hardware(d: &DeviceStatus) -> &'static str {
    use lablink_core::profile::Profile;
    match d.profile {
        Some(Profile::GenericLinux) => "Linux computer",
        Some(Profile::Jetson) => "NVIDIA Jetson",
        Some(Profile::GpuWorkstation) => "GPU workstation",
        Some(Profile::Ros2Host) => "ROS 2 computer",
        Some(Profile::NetworkOnly) => "Network device",
        None if d.ssh_port == PortState::Disabled => "Network device",
        None => "Computer",
    }
}

pub fn device_icon(d: &DeviceStatus) -> crate::icons::Icon {
    use crate::icons::Icon;
    use lablink_core::profile::Profile;
    match d.profile {
        Some(Profile::Jetson) => Icon::Chip,
        Some(Profile::GpuWorkstation) => Icon::Workstation,
        Some(Profile::Ros2Host) => Icon::Robot,
        Some(Profile::NetworkOnly) => Icon::Network,
        None if d.ssh_port == PortState::Disabled => Icon::Network,
        _ => Icon::Device,
    }
}

/// A problem in the words of this app: what it is, and what to do. The exact
/// text of `lablink status` stays available under Diagnostics.
pub fn plain_problem(d: &DeviceStatus, e: &lablink_core::explain::Explanation) -> (String, String) {
    let (head, text) = if e.security_stop {
        (
            "Security stop: identity changed",
            format!(
                "The computer at {} is not the one you trusted as {}. It may have been reinstalled, or something is impersonating it. LabLink blocks every connection until you have checked.",
                d.ip.as_deref().unwrap_or("its address"),
                display_name(d)
            ),
        )
    } else if d.monitoring && matches!(d.network, NetworkState::Online | NetworkState::Degraded) {
        match (d.identity, d.ssh_auth) {
            (IdentityState::Unverified, _) if d.ssh_port == PortState::Open => (
                "Confirm that this is your device",
                "LabLink reaches it, but you have not confirmed its identity yet. Compare its fingerprint once; it takes a minute.".into(),
            ),
            (IdentityState::Verified, AuthState::Failed) => (
                "Your login is not set up",
                "The device did not accept your SSH login. Set up a key, or correct the username.".into(),
            ),
            _ => return (e.headline.clone(), e.summary.clone()),
        }
    } else if d.monitoring && d.network == NetworkState::Offline && e.color == Color::Red {
        (
            "The device does not answer",
            "Check that it is on and connected. LabLink keeps looking, and recognizes it even at a new address.".into(),
        )
    } else {
        return (e.headline.clone(), e.summary.clone());
    };
    (head.into(), text)
}

/// The name people gave it, else its reference name.
pub fn display_name(d: &DeviceStatus) -> &str {
    d.label
        .as_deref()
        .filter(|l| !l.is_empty())
        .unwrap_or(&d.name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tests_support::dev;

    #[test]
    fn technical_details_are_split_off_not_dropped() {
        assert_eq!(split_details("plain"), ("plain", None));
        let m = format!("Couldn't find it.{DETAILS}failed to lookup address");
        assert_eq!(
            split_details(&m),
            ("Couldn't find it.", Some("failed to lookup address"))
        );
        assert_eq!(split_details(&format!("x{DETAILS}  ")), ("x", None));
    }

    /// Green is only for a device that is ready; one that may sleep is no
    /// failure; a changed identity comes before everything else.
    #[test]
    fn presence_says_the_one_thing_that_matters() {
        let mut d = dev();
        assert_eq!(presence(&d, false), ("Ready", Level::Good));
        d.color = Color::Red;
        d.network = NetworkState::Offline;
        assert_eq!(presence(&d, false), ("Offline", Level::Bad));
        assert_eq!(presence(&d, true), ("Asleep or off", Level::Neutral));
        d.monitoring = false;
        assert_eq!(presence(&d, false).1, Level::Neutral);
        d.identity = IdentityState::Mismatch;
        assert_eq!(presence(&d, true), ("Identity changed", Level::Bad));
        let mut d = dev();
        d.color = Color::Yellow;
        d.identity = IdentityState::Unverified;
        assert_eq!(presence(&d, false), ("Verify identity", Level::Warn));
        d.identity = IdentityState::Verified;
        d.ssh_auth = AuthState::Failed;
        assert_eq!(presence(&d, false).0, "Set up login");
        for c in [Color::Yellow, Color::Red, Color::Gray] {
            d.color = c;
            assert_ne!(presence(&d, false).1, Level::Good);
        }
    }

    #[test]
    fn a_remote_device_is_ready_or_offline_never_failed() {
        use lablink_core::model::TailnetRoute;
        let route = |online| {
            Some(TailnetRoute {
                name: "Lab".into(),
                online,
            })
        };
        let mut d = dev();
        d.site_state = lablink_core::site::SiteState::Away;
        d.tailnet = route(true);
        assert_eq!(presence(&d, false), ("Ready", Level::Good));
        assert_eq!(tailnet_text(&d).unwrap(), "Tailscale (Lab)");
        d.tailnet = route(false);
        d.color = Color::Gray;
        assert_eq!(presence(&d, false), ("Offline", Level::Neutral));
        // Without a tailnet it is only away.
        d.tailnet = None;
        assert_eq!(presence(&d, false).0, "Away");
        // A machine of the tailnet itself, which the daemon found gone.
        d.site_state = lablink_core::site::SiteState::Active;
        d.tailnet = route(false);
        d.color = Color::Red;
        d.network = NetworkState::Offline;
        assert_eq!(presence(&d, false), ("Offline", Level::Neutral));
        // A changed identity is always said.
        d.identity = IdentityState::Mismatch;
        assert_eq!(presence(&d, false).1, Level::Bad);
    }

    #[test]
    fn healthy_device_indicators() {
        let i = indicators(&dev());
        assert_eq!(
            i.map(|x| (x.name, x.word, x.level)),
            [
                ("Network", "ONLINE", Level::Good),
                ("SSH port", "OPEN", Level::Good),
                ("Login", "OK", Level::Good),
                ("Identity", "VERIFIED", Level::Good),
            ]
        );
    }

    #[test]
    fn problem_indicators() {
        let mut d = dev();
        d.network = NetworkState::Offline;
        d.ssh_port = PortState::Closed;
        d.ssh_auth = AuthState::Failed;
        d.identity = IdentityState::Mismatch;
        let i = indicators(&d);
        assert_eq!(i[0].level, Level::Bad);
        assert_eq!((i[1].word, i[1].level), ("CLOSED", Level::Warn));
        assert_eq!((i[2].word, i[2].level), ("AUTH_FAIL", Level::Bad));
        assert_eq!((i[3].word, i[3].level), ("MISMATCH", Level::Bad));
        d.identity = IdentityState::Unverified;
        d.ssh_port = PortState::Disabled;
        let i = indicators(&d);
        assert_eq!((i[3].word, i[3].level), ("UNPINNED", Level::Warn));
        assert_eq!((i[1].word, i[1].level), ("-", Level::Neutral));
    }

    #[test]
    fn text_helpers() {
        assert_eq!(latency_text(Some(12)), "12 ms");
        assert_eq!(latency_text(None), "latency -");
        assert_eq!(last_seen_text(Some(240_000)), "last seen 4m ago");
        assert_eq!(last_seen_text(None), "never seen");
        let mut d = dev();
        assert_eq!(display_name(&d), "jetson-a");
        d.label = Some("bench".into());
        assert_eq!(display_name(&d), "bench");
        d.label = Some(String::new());
        assert_eq!(display_name(&d), "jetson-a");
        assert_eq!(plain("NOT FOUND"), "Not found");
        assert_eq!(plain("-"), "Not used");
    }

    #[test]
    fn a_changed_identity_is_always_said_as_a_security_stop() {
        let mut d = dev();
        d.color = Color::Red;
        d.identity = IdentityState::Mismatch;
        for auth in [AuthState::Failed, AuthState::Ok, AuthState::Unknown] {
            d.ssh_auth = auth;
            let e = lablink_core::explain::explain(&d).unwrap();
            assert!(plain_problem(&d, &e).0.starts_with("Security stop"));
        }
    }
}
