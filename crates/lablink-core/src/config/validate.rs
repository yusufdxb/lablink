//! What a configuration may say: the rules for sites, devices and SSH options,
//! and the accepted form of every name, address and path.

use super::*;

/// The only OpenSSH options accepted in `ssh.options` (lower case). This is an
/// allowlist: anything else could weaken host-key checking or addressing
/// (`StrictHostKeyChecking`, `HostName`, `ProxyCommand`, ...), run or load
/// code (`LocalCommand`, `PKCS11Provider`, `SecurityKeyProvider`, ...), hand
/// the device the user's agent or display (`ForwardAgent`, `ForwardX11*`),
/// open listeners (`*Forward`, `Tunnel`) or send local environment
/// (`SetEnv`, `SendEnv`). LabLink sets addressing, host-key and batch options
/// itself.
const ALLOWED_SSH_OPTIONS: &[&str] = &[
    "addressfamily",
    "certificatefile",
    "ciphers",
    "compression",
    "connectionattempts",
    "fingerprinthash",
    "gssapiauthentication",
    "hostkeyalgorithms",
    "identitiesonly",
    "identityfile",
    "ipqos",
    "kbdinteractiveauthentication",
    "kexalgorithms",
    "loglevel",
    "macs",
    "numberofpasswordprompts",
    "passwordauthentication",
    "preferredauthentications",
    "pubkeyacceptedalgorithms",
    "pubkeyauthentication",
    "rekeylimit",
    "serveralivecountmax",
    "serveraliveinterval",
    "tcpkeepalive",
];

/// Options accepted only to switch a feature OFF (value `no`).
const OFF_ONLY_SSH_OPTIONS: &[&str] = &["forwardagent", "forwardx11", "forwardx11trusted"];

/// Why `ssh.options.<k>` is refused, or None when it is acceptable.
fn ssh_option_problem(k: &str, v: &str) -> Option<String> {
    let lk = k.to_ascii_lowercase();
    if OFF_ONLY_SSH_OPTIONS.contains(&lk.as_str()) {
        if v.trim().eq_ignore_ascii_case("no") {
            return None;
        }
        return Some(format!(
            "ssh.options.{k} may only be 'no': LabLink never forwards your agent or display to a device"
        ));
    }
    if !ALLOWED_SSH_OPTIONS.contains(&lk.as_str()) {
        return Some(format!(
            "ssh.options.{k} is not allowed: LabLink controls host-key verification, addressing and forwarding itself (allowed: {})",
            ALLOWED_SSH_OPTIONS.join(", ")
        ));
    }
    if !valid_ssh_option(k, v) {
        return Some(format!(
            "ssh.options.{k}: option names are letters only and values must be one line without '=' tricks"
        ));
    }
    None
}

impl Config {
    /// Semantic validation. Collects every problem rather than stopping at the first.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let mut errs = Vec::new();
        let d = &self.daemon;

        for (name, wake) in &self.wake {
            let unicast = normalize_mac(&wake.mac)
                .and_then(|m| u8::from_str_radix(&m[..2], 16).ok())
                .is_some_and(|first| first & 1 == 0);
            if !valid_name(name)
                || !unicast
                || !valid_name(&wake.network)
                || wake.port == 0
                || wake.interface.is_empty()
                || wake.interface.len() > 15
                || !wake
                    .interface
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
            {
                errs.push(format!(
                    "wake.{name}: invalid retained Wake-on-LAN settings"
                ));
            }
        }

        if d.check_interval_s == 0 {
            errs.push("daemon.check_interval_s must be at least 1".into());
        }
        if d.offline_backoff_max_s < d.check_interval_s {
            errs.push("daemon.offline_backoff_max_s must be >= daemon.check_interval_s".into());
        }
        if d.degraded_after == 0 || d.offline_after <= d.degraded_after {
            errs.push(format!(
                "daemon thresholds need 1 <= degraded_after < offline_after (got degraded_after={}, offline_after={})",
                d.degraded_after, d.offline_after
            ));
        }
        if d.port_check_interval_s < d.check_interval_s {
            errs.push("daemon.port_check_interval_s must be >= daemon.check_interval_s".into());
        }
        if d.recover_after == 0 {
            errs.push("daemon.recover_after must be at least 1".into());
        }
        if !(100..=30_000).contains(&d.connect_timeout_ms) {
            errs.push("daemon.connect_timeout_ms must be between 100 and 30000".into());
        }
        if d.scan_interval_s != 0 && d.scan_interval_s < 30 {
            errs.push("daemon.scan_interval_s must be 0 (disabled) or at least 30".into());
        }
        if d.via_check_interval_s < d.check_interval_s {
            errs.push("daemon.via_check_interval_s must be >= daemon.check_interval_s".into());
        }
        if d.identity_check_interval_s < 30 {
            errs.push("daemon.identity_check_interval_s must be at least 30".into());
        }
        if d.auth_check_interval_s != 0 && d.auth_check_interval_s < 30 {
            errs.push("daemon.auth_check_interval_s must be 0 (disabled) or at least 30".into());
        }
        if !(1..=256).contains(&d.scan_concurrency) {
            errs.push("daemon.scan_concurrency must be between 1 and 256".into());
        }
        if d.max_scan_hosts == 0 || d.max_scan_hosts > net::HARD_MAX_SCAN_HOSTS {
            errs.push(format!(
                "daemon.max_scan_hosts must be between 1 and {} (hard ceiling)",
                net::HARD_MAX_SCAN_HOSTS
            ));
        }
        for t in &d.mdns_service_types {
            if !t.ends_with("._tcp.local.") && !t.ends_with("._udp.local.") {
                errs.push(format!(
                    "daemon.mdns_service_types: '{t}' must look like '_ssh._tcp.local.'"
                ));
            }
        }
        if self.ssh.connect_timeout_s == 0 || self.ssh.connect_timeout_s > 120 {
            errs.push("ssh.connect_timeout_s must be between 1 and 120".into());
        }
        for (k, v) in &self.ssh.options {
            if let Some(e) = ssh_option_problem(k, v) {
                errs.push(e);
            }
        }
        for (what, bin) in [
            ("ssh.binary", &self.ssh.binary),
            ("ssh.keyscan_binary", &self.ssh.keyscan_binary),
            ("ssh.keygen_binary", &self.ssh.keygen_binary),
        ] {
            if !valid_program(bin) {
                errs.push(format!(
                    "{what} '{bin}' must be a program name or absolute path of [A-Za-z0-9_.+/-]"
                ));
            }
        }

        let mut site_ids = BTreeSet::new();
        let mut site_names = BTreeSet::new();
        for (si, site) in self.sites.iter().enumerate() {
            let at = format!("sites[{si}] ({})", site.id);
            if !valid_site_id(&site.id) {
                errs.push(format!(
                    "{at}: id must match [a-z0-9][a-z0-9-]* (1-32 characters, lower case)"
                ));
            }
            if !site_ids.insert(site.id.to_ascii_lowercase()) {
                errs.push(format!("{at}: duplicate site id"));
            }
            if !valid_display_name(&site.name) {
                errs.push(format!("{at}: name must be 1-64 printable characters"));
            } else if !site_names.insert(site.name.trim().to_lowercase()) {
                errs.push(format!(
                    "{at}: another site is already called '{}'",
                    site.name
                ));
            }
            validate_site(self, site, &at, &mut errs);
        }

        let mut scopes = BTreeSet::new();
        for t in &self.tailnets {
            let at = format!("tailnets ({})", t.id);
            if !valid_site_id(&t.id) {
                errs.push(format!(
                    "{at}: id must match [a-z0-9][a-z0-9-]* (1-32 characters, lower case)"
                ));
            }
            if site_ids.contains(&t.id) || !scopes.insert(crate::tailnet::scope(&t.id)) {
                errs.push(format!("{at}: id is already used by a site or tailnet"));
            }
            if !valid_display_name(&t.name) {
                errs.push(format!("{at}: name must be 1-64 printable characters"));
            }
            // Both end up in an ssh ProxyCommand, which a shell runs.
            if !valid_program(&t.binary) {
                errs.push(format!(
                    "{at}: binary '{}' must be a program name or absolute path of [A-Za-z0-9_.+/-]",
                    t.binary
                ));
            }
            if let Some(s) = &t.socket {
                if !s.starts_with('/') || !valid_program(s) {
                    errs.push(format!(
                        "{at}: socket '{s}' must be an absolute path of [A-Za-z0-9_.+/-]"
                    ));
                }
            }
            for u in &t.usernames {
                if !valid_username(u) {
                    errs.push(format!("{at}: invalid username '{u}'"));
                }
            }
        }
        if self.tailnets.iter().filter(|t| t.socket.is_none()).count() > 1 {
            errs.push("tailnets: only one entry may use the system tailscaled; give the others a `socket`".into());
        }

        if let Some(t) = &self.preferences.terminal {
            if !valid_program(t) {
                errs.push(format!(
                    "preferences.terminal '{t}' must be a program name or absolute path of [A-Za-z0-9_.+/-]"
                ));
            }
        }

        if errs.is_empty() {
            Ok(())
        } else {
            Err(ConfigError::Invalid(errs))
        }
    }
}

/// Validation of one site: names, identity signals and gateways are unique
/// within the site (other sites may reuse the same private addresses).
fn validate_site(cfg: &Config, site: &SiteConfig, at_site: &str, errs: &mut Vec<String>) {
    let d = &cfg.daemon;
    let mut net_names = BTreeSet::new();
    for (i, n) in site.networks.iter().enumerate() {
        let at = format!("{at_site}.networks[{i}] ({})", n.name);
        if !valid_name(&n.name) {
            errs.push(format!(
                "{at}: name must match [A-Za-z0-9_.-]+ (1-64 chars)"
            ));
        }
        if !net_names.insert(n.name.to_ascii_lowercase()) {
            errs.push(format!("{at}: duplicate network name"));
        }
        match net::parse_cidr(&n.cidr) {
            Err(e) => errs.push(format!("{at}: {e}")),
            Ok(parsed) => {
                if n.active_scan {
                    if let Err(e) = net::validate_scan_range(&parsed.to_string(), d.max_scan_hosts)
                    {
                        let hint = match e {
                            ScanRefusal::TooLarge { .. } => {
                                " (set active_scan: false for passive-only monitoring of large networks)"
                            }
                            _ => "",
                        };
                        errs.push(format!("{at}: active_scan refused: {e}{hint}"));
                    }
                }
                if let Some(g) = &n.gateway {
                    match g.parse::<IpAddr>() {
                        Ok(ip) if parsed.contains(&ip) => {}
                        Ok(_) => errs.push(format!("{at}: gateway {g} is not inside {}", n.cidr)),
                        Err(_) => errs.push(format!("{at}: gateway '{g}' is not an IP address")),
                    }
                }
            }
        }
        if let Some(i) = &n.interface {
            if !valid_interface(i) {
                errs.push(format!(
                    "{at}: interface '{i}' is not a valid interface name"
                ));
            }
        }
        if let Some(m) = &n.gateway_mac {
            if normalize_mac(m).is_none() {
                errs.push(format!(
                    "{at}: gateway_mac '{m}' is not a valid MAC address"
                ));
            }
        }
        if let Some(s) = &n.ssid {
            if !valid_ssid(s) {
                errs.push(format!(
                    "{at}: ssid must be 1-32 bytes without control characters"
                ));
            }
        }
    }

    let mut names: BTreeMap<String, String> = BTreeMap::new();
    let mut hostnames: BTreeMap<String, String> = BTreeMap::new();
    let mut ips: BTreeMap<IpAddr, String> = BTreeMap::new();
    let mut macs: BTreeMap<String, String> = BTreeMap::new();
    let mut fps: BTreeMap<String, String> = BTreeMap::new();
    let mut remotes: BTreeMap<String, String> = BTreeMap::new();
    for (i, dev) in site.devices.iter().enumerate() {
        let at = format!("{at_site}.devices[{i}] ({})", dev.name);
        if !valid_name(&dev.name) {
            errs.push(format!(
                "{at}: name must match [A-Za-z0-9_.-]+ (1-64 chars)"
            ));
        }
        if let Some(n) = &dev.notes {
            if !valid_notes(n) {
                errs.push(format!(
                    "{at}: notes must be at most 2000 characters, without control characters other than newline and tab"
                ));
            }
        }
        for n in std::iter::once(&dev.name).chain(dev.aliases.iter()) {
            let key = n.to_ascii_lowercase();
            if n != &dev.name && !valid_name(n) {
                errs.push(format!("{at}: alias '{n}' must match [A-Za-z0-9_.-]+"));
            }
            if let Some(prev) = names.insert(key, dev.name.clone()) {
                if prev != dev.name || n != &dev.name {
                    errs.push(format!(
                        "{at}: name/alias '{n}' is already used by device '{prev}'"
                    ));
                }
            }
        }
        let mut own_hosts = BTreeSet::new();
        for h in &dev.hostnames {
            if !valid_hostname(h) {
                errs.push(format!("{at}: hostname '{h}' is not a valid hostname"));
                continue;
            }
            let key = normalize_hostname(h);
            if !own_hosts.insert(key.clone()) {
                continue; // "x" and "x.local" in one device are fine.
            }
            if let Some(prev) = hostnames.insert(key, dev.name.clone()) {
                errs.push(format!(
                    "{at}: hostname '{h}' is already claimed by device '{prev}'"
                ));
            }
        }
        for s in &dev.expected_ips {
            match s.parse::<IpAddr>() {
                Err(_) => errs.push(format!(
                    "{at}: expected_ips entry '{s}' is not a valid IP address"
                )),
                Ok(ip) => {
                    if let Some(prev) = ips.insert(ip, dev.name.clone()) {
                        errs.push(format!(
                            "{at}: expected IP {ip} is already claimed by device '{prev}'"
                        ));
                    }
                }
            }
        }
        for m in &dev.macs {
            match normalize_mac(m) {
                None => errs.push(format!(
                    "{at}: '{m}' is not a valid MAC address (aa:bb:cc:dd:ee:ff)"
                )),
                Some(norm) => {
                    if let Some(prev) = macs.insert(norm, dev.name.clone()) {
                        errs.push(format!(
                            "{at}: MAC {m} is already claimed by device '{prev}'"
                        ));
                    }
                }
            }
        }
        for f in &dev.host_key_fingerprints {
            if !valid_fingerprint(f) {
                errs.push(format!(
                    "{at}: host_key_fingerprints entry '{f}' must be an OpenSSH SHA256 fingerprint (SHA256:<43 base64 chars>)"
                ));
            } else if let Some(prev) = fps.insert(f.clone(), dev.name.clone()) {
                // Cloned OS images can share host keys; allowed, but only
                // when other signals can tell the devices apart.
                if dev.macs.is_empty() && dev.hostnames.is_empty() && dev.expected_ips.is_empty() {
                    errs.push(format!(
                        "{at}: fingerprint {f} is shared with device '{prev}' and no MAC/hostname/IP is configured to tell them apart"
                    ));
                }
            }
        }
        for n in &dev.expected_networks {
            if !site.networks.iter().any(|x| &x.name == n) {
                errs.push(format!(
                    "{at}: expected_networks refers to unknown network '{n}' (networks of site '{}')",
                    site.id
                ));
            }
        }
        if let Some(f) = &dev.identity_file {
            // OpenSSH would expand or unquote these characters.
            if !f.starts_with('/')
                || f.len() > 4096
                || f.chars().any(|c| c.is_control() || "\"\\%$".contains(c))
            {
                errs.push(format!(
                    "{at}: identity_file must be an absolute path without '\"', '\\', '%', '$' or control characters"
                ));
            }
        }
        if let Some(remote) = &dev.remote {
            validate_remote(dev, remote, &at, &mut remotes, errs);
        }
        for u in &dev.usernames {
            if !valid_username(u) {
                errs.push(format!(
                    "{at}: username '{u}' contains characters not allowed in a login name"
                ));
            }
        }
        if let Some(l) = &dev.label {
            if !valid_display_name(l) {
                errs.push(format!("{at}: label must be 1-64 printable characters"));
            }
        }
        if let Some(h) = &dev.ssh_host {
            if !valid_ssh_host_alias(h) {
                errs.push(format!(
                    "{at}: ssh_host '{h}' must be a plain Host alias from ~/.ssh/config"
                ));
            }
        }
        if let Some(gw) = &dev.via {
            match site.devices.iter().find(|x| &x.name == gw) {
                None => errs.push(format!(
                    "{at}: via refers to unknown device '{gw}' (devices of site '{}')",
                    site.id
                )),
                Some(g) if g.name == dev.name => errs.push(format!("{at}: a device cannot be its own gateway")),
                Some(g) if !g.ssh => errs.push(format!("{at}: gateway '{gw}' must have ssh: true")),
                Some(g) if g.via.is_some() => errs.push(format!("{at}: gateway '{gw}' is itself reached via another device (only one hop is supported)")),
                Some(_) => {}
            }
            if dev.expected_ips.is_empty() {
                errs.push(format!("{at}: a device reached via a gateway needs expected_ips (it cannot be discovered from here)"));
            }
        }
        let mut svc_names = BTreeSet::new();
        for s in &dev.services {
            if !valid_name(&s.name) || !svc_names.insert(s.name.clone()) {
                errs.push(format!(
                    "{at}: service name '{}' must be unique and match [A-Za-z0-9_.-]+",
                    s.name
                ));
            }
            if s.command.trim().is_empty() || s.command.len() > 1000 {
                errs.push(format!(
                    "{at}: service '{}' needs a command of 1-1000 characters",
                    s.name
                ));
            }
            if s.interval_s < 10 || s.timeout_s == 0 || s.timeout_s >= s.interval_s {
                errs.push(format!(
                    "{at}: service '{}' needs interval_s >= 10 and 0 < timeout_s < interval_s",
                    s.name
                ));
            }
            if !dev.ssh {
                errs.push(format!("{at}: service '{}' requires ssh: true", s.name));
            }
        }
        if dev.ssh_port == 0 {
            errs.push(format!("{at}: ssh_port must be 1-65535"));
        }
        if let Some(p) = dev.profile {
            if !p.uses_ssh() && dev.ssh {
                errs.push(format!("{at}: profile {} needs ssh: false", p.as_str()));
            }
        }
        if !dev.ssh && dev.capabilities.contains(&Capability::Ssh) {
            errs.push(format!("{at}: capability ssh contradicts ssh: false"));
        }
        if dev.capabilities.contains(&Capability::Gateway) {
            errs.push(format!(
                "{at}: capability gateway is derived from other devices' `via:` and cannot be declared"
            ));
        }
    }

    for (dev, specs) in &site.checks {
        if !valid_name(dev) {
            errs.push(format!(
                "{at_site}.checks.{dev}: device name must match [A-Za-z0-9_.-]+ (1-64 chars)"
            ));
        }
        for (i, spec) in specs.iter().enumerate() {
            if let Err(e) = spec.validate() {
                errs.push(format!(
                    "{at_site}.checks.{dev}[{i}] ({}): {e}",
                    spec.kind()
                ));
            }
        }
    }
}

/// `remote:` must not weaken the identity model: pinned keys, a direct SSH
/// server and one named tailnet are required.
fn validate_remote(
    dev: &DeviceConfig,
    remote: &RemoteConfig,
    at: &str,
    claimed: &mut BTreeMap<String, String>,
    errs: &mut Vec<String>,
) {
    let Some(t) = &remote.tailscale else {
        errs.push(format!("{at}: remote needs a `tailscale:` section"));
        return;
    };
    let node_id = t.node_id.as_deref();
    if [Some(t.address.as_str()), Some(&t.tailnet), node_id]
        .into_iter()
        .flatten()
        .any(|v| v.trim().to_ascii_lowercase().starts_with("tskey"))
    {
        errs.push(format!(
            "{at}: remote.tailscale contains a Tailscale key; LabLink never stores credentials, remove it"
        ));
        return;
    }
    if !dev.ssh {
        errs.push(format!("{at}: remote access requires ssh: true"));
    }
    if dev.via.is_some() {
        errs.push(format!(
            "{at}: remote and via cannot be combined; set remote on the gateway"
        ));
    }
    if dev.host_key_fingerprints.is_empty() {
        errs.push(format!(
            "{at}: remote access requires host_key_fingerprints: the same pinned host key is verified on every path"
        ));
    }
    let suffix = normalize_dns(&t.tailnet);
    let suffix_ok = valid_hostname(&t.tailnet) && suffix.contains('.');
    if !suffix_ok {
        errs.push(format!(
            "{at}: remote.tailscale.tailnet must be the tailnet's MagicDNS suffix (tail1234.ts.net)"
        ));
    }
    let address_ok = match t.address.parse::<IpAddr>() {
        Ok(ip) => !ip.is_unspecified() && !ip.is_multicast() && !ip.is_loopback(),
        Err(_) => {
            valid_hostname(&t.address)
                && (!suffix_ok
                    || normalize_dns(&t.address)
                        .strip_suffix(&suffix)
                        .is_some_and(|h| h.len() > 1 && h.ends_with('.')))
        }
    };
    if !address_ok {
        errs.push(format!(
            "{at}: remote.tailscale.address must be a Tailscale IP or a name inside the tailnet"
        ));
    }
    if node_id.is_some_and(|n| {
        n.is_empty() || n.len() > 64 || !n.chars().all(|c| c.is_ascii_alphanumeric())
    }) {
        errs.push(format!(
            "{at}: remote.tailscale.node_id must be 1-64 letters and digits"
        ));
    }
    let keys = [Some(normalize_dns(&t.address)), t.node_id.clone()];
    for k in keys.into_iter().flatten() {
        if let Some(prev) = claimed.insert(k.clone(), dev.name.clone()) {
            errs.push(format!(
                "{at}: remote.tailscale: {k} is already used by device '{prev}'"
            ));
        }
    }
}

/// A DNS name in lower case, without a trailing dot.
pub(crate) fn normalize_dns(s: &str) -> String {
    s.trim_end_matches('.').to_ascii_lowercase()
}

/// Logical names: short, shell-safe, no whitespace.
pub fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        && !s.starts_with('-')
}

/// RFC 1123-ish hostname, optional trailing dot.
pub fn valid_hostname(s: &str) -> bool {
    let s = s.strip_suffix('.').unwrap_or(s);
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                && !l.starts_with('-')
        })
}

/// Lower-case, without trailing dot or a `.local` suffix, so that
/// `robot-host`, `Robot-Host.local` and `robot-host.local.` compare equal.
pub fn normalize_hostname(s: &str) -> String {
    let s = s.trim().trim_end_matches('.').to_ascii_lowercase();
    s.strip_suffix(".local").map(str::to_string).unwrap_or(s)
}

/// Canonical `aa:bb:cc:dd:ee:ff`; accepts `:` or `-` separators.
pub fn normalize_mac(s: &str) -> Option<String> {
    let parts: Vec<&str> = s.trim().split([':', '-']).collect();
    if parts.len() != 6
        || parts
            .iter()
            .any(|p| p.len() != 2 || !p.chars().all(|c| c.is_ascii_hexdigit()))
    {
        return None;
    }
    let mac = parts.join(":").to_ascii_lowercase();
    if mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff" {
        return None;
    }
    Some(mac)
}

/// `SHA256:` followed by 43 unpadded standard-base64 characters.
pub fn valid_fingerprint(s: &str) -> bool {
    match s.strip_prefix("SHA256:") {
        Some(b) => {
            b.len() == 43
                && b.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/')
        }
        None => false,
    }
}

/// POSIX-portable login names (plus a few common extras).
pub fn valid_username(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('-')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// A program name or absolute path without whitespace or shell syntax.
pub fn valid_program(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && !s.starts_with('-')
        && (s.starts_with('/') || !s.contains('/'))
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '+' | '/'))
}

/// Site ids: lower-case letters, digits and '-', 1-32 characters, starting
/// with a letter or digit. They appear in `site/device` references and in
/// the HostKeyAlias LabLink writes, so no '/', '.' or whitespace.
pub fn valid_site_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !s.starts_with('-')
}

/// Free-text notes: at most 2000 characters; newlines and tabs are fine,
/// other control characters (terminal escape sequences) are not.
pub fn valid_notes(s: &str) -> bool {
    s.chars().count() <= 2000 && !s.chars().any(|c| c.is_control() && c != '\n' && c != '\t')
}

/// A display name (site name, label): 1-64 printable characters.
pub fn valid_display_name(s: &str) -> bool {
    let t = s.trim();
    !t.is_empty() && s.chars().count() <= 64 && !s.chars().any(char::is_control)
}

/// A Linux interface name (IFNAMSIZ - 1 bytes, no '/' or whitespace).
pub fn valid_interface(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '@'))
}

/// A Wi-Fi SSID: 1-32 bytes, no control characters.
pub fn valid_ssid(s: &str) -> bool {
    !s.is_empty() && s.len() <= 32 && !s.chars().any(char::is_control)
}

/// `ssh.options` entries: an option name of letters and digits, and a
/// one-line value (no newline, no NUL) that cannot smuggle a second option.
fn valid_ssh_option(k: &str, v: &str) -> bool {
    !k.is_empty()
        && k.len() <= 64
        && k.chars().all(|c| c.is_ascii_alphanumeric())
        && v.len() <= 1024
        && !v.chars().any(|c| c.is_control())
}

/// A Host alias: must not start with '-' (option injection) and has no
/// whitespace, wildcards or user@ prefix.
pub fn valid_ssh_host_alias(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && !s.starts_with('-')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// Paths passed through OpenSSH config syntax and ssh-copy-id's shell script.
/// Reject expansion, quoting, whitespace and option injection characters.
pub fn valid_ssh_identity_path(path: &str) -> bool {
    std::path::Path::new(path).is_absolute()
        && path.len() <= 4096
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
}
