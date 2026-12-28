//! Argument construction for the OpenSSH client.

use lablink_core::model::{IdentityState, ResolveResult};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Everything needed to address one device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub binary: String,
    pub ip: String,
    pub port: u16,
    /// Host argument given to ssh, so matching `Host` blocks in ~/.ssh/config apply.
    pub ssh_host: String,
    pub username: Option<String>,
    /// Present only for verified identities.
    pub host_key_alias: Option<String>,
    pub known_hosts_file: Option<PathBuf>,
    pub connect_timeout_s: u64,
    pub options: BTreeMap<String, String>,
    /// OpenSSH ProxyCommand for devices reached through a gateway.
    pub proxy_command: Option<String>,
}

impl Target {
    /// Build a target from the daemon's resolve result. Refuses mismatched identities.
    pub fn from_resolve(r: &ResolveResult) -> Result<Self, String> {
        if r.identity == IdentityState::Mismatch {
            return Err(format!(
                "refusing to connect to '{}': its SSH host key does not match the pinned identity",
                r.name
            ));
        }
        if let Some(kh) = &r.known_hosts_file {
            if ssh_path_word(std::path::Path::new(kh)).is_none() {
                return Err(format!(
                    "refusing to connect to '{}': LabLink's known_hosts path {kh} contains a character \
                     OpenSSH would not read literally (\", \\, %, $ or a control character); \
                     set LABLINK_STATE_DIR to a plain path",
                    r.name
                ));
            }
        }
        Ok(Self {
            binary: r.ssh_binary.clone(),
            ip: r.ip.clone(),
            port: r.port,
            ssh_host: r.ssh_host.clone(),
            username: r.username.clone(),
            host_key_alias: r.host_key_alias.clone(),
            known_hosts_file: r.known_hosts_file.as_ref().map(PathBuf::from),
            connect_timeout_s: r.connect_timeout_s,
            options: r.ssh_options.clone(),
            proxy_command: r.proxy_command.clone(),
        })
    }
}

/// How ssh is being used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    /// Interactive login (`lablink ssh`). Prompts are allowed.
    Interactive,
    /// One remote command (`lablink exec`). `batch` forbids all prompts.
    Exec { command: String, batch: bool },
    /// Daemon login check: batch, never creates a ControlMaster, prints `hostname`.
    AuthProbe,
    /// Proof that the host holds the pinned host key, with no credentials:
    /// a fresh connection (never a ControlMaster, which would skip the key
    /// exchange) with every authentication method off, carried over ssh's
    /// stdin/stdout (`ProxyCommand=-`) by [`crate::prove_host_key`], which
    /// decides from the bytes ssh itself sends, never from printed text.
    KeyProof,
    /// Binary SFTP subsystem on a fresh, noninteractive connection.
    Sftp,
    /// Fresh batch-mode forwarding for an SFTP gateway.
    FilesForward,
}

/// Options for ssh sessions LabLink starts on its own (login checks, service
/// checks, doctor, GUI actions): whatever the user's `~/.ssh/config` says,
/// such a session never forwards the agent, X11 or ports to the device and
/// never runs a `LocalCommand`. Command-line options beat the config file.
pub const AUTOMATED_SESSION_OPTIONS: [&str; 4] = [
    "ForwardAgent=no",
    "ForwardX11=no",
    "ClearAllForwardings=yes",
    "PermitLocalCommand=no",
];

/// [`AUTOMATED_SESSION_OPTIONS`] as `-o` arguments, for `extra`.
pub fn automated_session_args() -> Vec<String> {
    AUTOMATED_SESSION_OPTIONS
        .iter()
        .flat_map(|o| ["-o".to_string(), (*o).to_string()])
        .collect()
}

/// Does this ssh accept the option `setting` (for example
/// `KnownHostsCommand=none`, OpenSSH 8.5+, or `GSSAPIKeyExchange=no`, only
/// in distribution builds with the GSSAPI key-exchange patch)? Asked once
/// per binary and option with `ssh -G`, which parses options without
/// connecting. A client that rejects an option cannot read it from its
/// config files either.
fn supports_option(binary: &str, setting: &str) -> bool {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    static CACHE: OnceLock<Mutex<HashMap<(String, String), bool>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = (binary.to_string(), setting.to_string());
    if let Some(v) = cache.lock().unwrap().get(&key) {
        return *v;
    }
    // -F /dev/null: no config file is read, so a `Match` block that only
    // breaks this probe cannot make LabLink leave the option out.
    let args: Vec<String> = option_probe_args(setting).map(String::from).into();
    let out = crate::run::run_captured(
        binary,
        &args,
        std::time::Duration::from_secs(5),
        crate::run::OutputMode::Capture,
        true,
    );
    match out.ok().as_ref().and_then(probe_verdict) {
        Some(v) => {
            cache.lock().unwrap().insert(key, v);
            v
        }
        // Any other failure (timeout, no fork): pass the option and ask
        // again next time. An ssh that really lacks it then fails closed.
        None => true,
    }
}

/// What an option probe proved: supported (exit 0), unsupported (OpenSSH's
/// own "Bad configuration option"), or nothing.
fn probe_verdict(o: &crate::run::ExecOutput) -> Option<bool> {
    if o.exit_code == Some(0) && !o.timed_out {
        return Some(true);
    }
    String::from_utf8_lossy(&o.stderr)
        .contains("Bad configuration option")
        .then_some(false)
}

fn option_probe_args(setting: &str) -> [&str; 6] {
    [
        "-F",
        "/dev/null",
        "-G",
        "-o",
        setting,
        "lablink-option-check",
    ]
}

fn supports_known_hosts_command(binary: &str) -> bool {
    supports_option(binary, "KnownHostsCommand=none")
}

/// `p` as one OpenSSH option word. OpenSSH parses a `-o` value like a
/// config line, so the path goes in double quotes: a space, `'` or `#` then
/// stays part of it. `None` for characters that quoting does not make
/// literal on every supported OpenSSH: `"` and `\` (quoting), `%` and `$`
/// (expanded by 8.4 and later, not by 8.2), and control characters.
pub fn ssh_path_word(p: &std::path::Path) -> Option<String> {
    if !p.is_absolute() {
        return None;
    }
    let s = p.to_str()?;
    if s.chars().any(|c| c.is_control() || "\"\\%$".contains(c)) {
        return None;
    }
    Some(format!("\"{s}\""))
}

fn opt(args: &mut Vec<String>, k: &str, v: impl AsRef<str>) {
    args.push("-o".into());
    args.push(format!("{k}={}", v.as_ref()));
}

/// Let an exec argument vector (from [`build_args`] with [`Mode::Exec`])
/// pass the caller's stdin to the remote command: drops ssh's `-n`, which
/// only ever appears among LabLink's options before the `--` separator.
pub fn forward_stdin(args: &mut Vec<String>) {
    let end = args.iter().position(|a| a == "--").unwrap_or(args.len());
    if let Some(i) = args[..end].iter().position(|a| a == "-n") {
        args.remove(i);
    }
}

/// Build the argument vector (excluding the binary). `extra` are additional
/// user-supplied ssh options; they come after LabLink's options and therefore
/// cannot override them.
pub fn build_args(t: &Target, mode: &Mode, extra: &[String]) -> Vec<String> {
    let mut a = Vec::new();
    if *mode == Mode::KeyProof {
        // No config file: the proof needs nothing from one (everything is on
        // this command line), and a config could otherwise vouch for a key
        // or print text into stderr (`Match exec`).
        a.push("-F".into());
        a.push("/dev/null".into());
        // The caller carries the connection (direct or through the gateway).
        opt(&mut a, "ProxyCommand", "-");
    } else if let Some(p) = &t.proxy_command {
        opt(&mut a, "ProxyCommand", p);
    }
    // Addressing: always the daemon-resolved address, never DNS at connect time.
    opt(&mut a, "HostName", &t.ip);
    opt(&mut a, "Port", t.port.to_string());
    // Host-key policy for verified devices.
    if let (Some(alias), Some(kh)) = (&t.host_key_alias, &t.known_hosts_file) {
        opt(&mut a, "HostKeyAlias", alias);
        // A path ssh cannot be given literally is refused by `from_resolve`;
        // here it fails closed: no key matches an empty file.
        let kh = ssh_path_word(kh).unwrap_or_else(|| "/dev/null".into());
        opt(&mut a, "UserKnownHostsFile", kh);
        opt(&mut a, "GlobalKnownHostsFile", "/dev/null");
        opt(&mut a, "StrictHostKeyChecking", "yes");
        opt(&mut a, "UpdateHostKeys", "no");
        opt(&mut a, "CheckHostIP", "no");
        // A KnownHostsCommand in ~/.ssh/config or /etc/ssh/ssh_config would
        // add accepted keys next to the pinned file.
        if supports_known_hosts_command(&t.binary) {
            opt(&mut a, "KnownHostsCommand", "none");
        }
        // With VerifyHostKeyDNS=yes in a config file, a DNS answer
        // marked secure would be accepted in place of the pin.
        opt(&mut a, "VerifyHostKeyDNS", "no");
        // Distribution builds can trust a Kerberos exchange instead of the
        // host key (the proof sets this below, with its other options).
        if *mode != Mode::KeyProof && supports_option(&t.binary, "GSSAPIKeyExchange=no") {
            opt(&mut a, "GSSAPIKeyExchange", "no");
        }
    }
    // A master connection is reused by user, address and port alone: one
    // the user's config opened to another machine at this address would
    // carry the session past the pin. The daemon names a master path of
    // LabLink's own (see [`control_path`]) or `none`; a resolve result
    // without one (an older daemon) gets `none`.
    if *mode != Mode::KeyProof && !t.options.contains_key("ControlPath") {
        opt(&mut a, "ControlPath", "none");
    }
    match mode {
        Mode::Interactive => {}
        Mode::Exec { batch, .. } => {
            if *batch {
                opt(&mut a, "BatchMode", "yes");
            }
            opt(&mut a, "ConnectTimeout", t.connect_timeout_s.to_string());
            a.push("-T".into());
            a.push("-n".into());
        }
        Mode::Sftp | Mode::FilesForward => {
            opt(&mut a, "BatchMode", "yes");
            opt(&mut a, "ConnectTimeout", t.connect_timeout_s.to_string());
            opt(&mut a, "ControlMaster", "no");
            opt(&mut a, "ControlPath", "none");
            opt(&mut a, "LogLevel", "ERROR");
            opt(&mut a, "ServerAliveInterval", "10");
            opt(&mut a, "ServerAliveCountMax", "2");
            for o in AUTOMATED_SESSION_OPTIONS {
                a.push("-o".into());
                a.push(o.into());
            }
            a.push("-T".into());
            if *mode == Mode::Sftp {
                a.push("-s".into());
            } else {
                a.extend(["-W".into(), "%h:%p".into()]);
            }
        }
        Mode::KeyProof => {
            opt(&mut a, "BatchMode", "yes");
            opt(&mut a, "ConnectTimeout", t.connect_timeout_s.to_string());
            opt(&mut a, "ControlMaster", "no");
            opt(&mut a, "ControlPath", "none");
            for k in [
                "PubkeyAuthentication",
                "PasswordAuthentication",
                "KbdInteractiveAuthentication",
                "GSSAPIAuthentication",
                "HostbasedAuthentication",
            ] {
                opt(&mut a, k, "no");
            }
            opt(&mut a, "IdentityAgent", "none");
            // A config's ProxyUseFdpass would make ssh refuse ProxyCommand=-.
            opt(&mut a, "ProxyUseFdpass", "no");
            // Distribution builds can trust a Kerberos exchange instead of
            // the host key; the proof must only ever rest on the pin.
            if supports_option(&t.binary, "GSSAPIKeyExchange=no") {
                opt(&mut a, "GSSAPIKeyExchange", "no");
            }
            // stderr only explains a proof that failed (it never proves
            // anything). OpenSSH reports a bad host signature at INFO.
            opt(&mut a, "LogLevel", "INFO");
            for o in AUTOMATED_SESSION_OPTIONS {
                a.push("-o".into());
                a.push(o.into());
            }
            // No -n: stdin carries the connection.
            a.push("-T".into());
        }
        Mode::AuthProbe => {
            opt(&mut a, "BatchMode", "yes");
            opt(&mut a, "ConnectTimeout", t.connect_timeout_s.to_string());
            // Reuse an existing master if the user has one, never start one.
            opt(&mut a, "ControlMaster", "no");
            opt(&mut a, "LogLevel", "ERROR");
            for o in AUTOMATED_SESSION_OPTIONS {
                a.push("-o".into());
                a.push(o.into());
            }
            a.push("-T".into());
            a.push("-n".into());
        }
    }
    if let Some(u) = &t.username {
        a.push("-l".into());
        a.push(u.clone());
    }
    for (k, v) in &t.options {
        opt(&mut a, k, v);
    }
    a.extend(extra.iter().cloned());
    a.push("--".into());
    a.push(t.ssh_host.clone());
    match mode {
        Mode::Interactive => {}
        Mode::Exec { command, .. } => a.push(command.clone()),
        Mode::AuthProbe => a.push("hostname".into()),
        Mode::KeyProof => a.push("true".into()),
        Mode::Sftp => a.push("sftp".into()),
        Mode::FilesForward => {}
    }
    a
}

/// Append a user-supplied remote command to an argv that already ends with
/// `-- <host>`. Everything lands after the destination, so none of it can be
/// read by the local ssh as an option or as the host (the `--` before the host
/// ends option parsing, which OpenSSH keeps doing after the host otherwise).
///
/// One word is a command line for the remote shell (`'echo hi'`, like
/// `lablink exec`). Several words are an argument vector: ssh joins its
/// arguments with spaces for the remote shell, so each is single-quoted here
/// and survives as exactly one word.
pub fn push_remote_command(args: &mut Vec<String>, words: &[String]) {
    match words {
        [] => {}
        [one] => args.push(one.clone()),
        many => args.push(
            many.iter()
                .map(|w| shell_word(w))
                .collect::<Vec<_>>()
                .join(" "),
        ),
    }
}

/// Options that take a value as a separate argument. `--ssh-opt` carries one
/// argv token, so these must be written with the value attached
/// (`-L8765:host:80`, `-oKey=value`).
const VALUE_OPTIONS: &str = "BbcDEeFIiJLlmOopQRSWw";

/// Check one `lablink ssh --ssh-opt` value: a single ssh option token that
/// starts with `-`, is not `--`, and has its value attached when it takes one.
pub fn validate_ssh_opt(o: &str) -> Result<(), String> {
    let bad = |why: &str| {
        Err(format!(
            "--ssh-opt must be one ssh option with its value attached (for example -N, -oKey=value, -L8765:127.0.0.1:8765), not {o:?}: {why}"
        ))
    };
    let mut ch = o.chars();
    if ch.next() != Some('-') {
        return bad("it does not start with '-'");
    }
    let Some(flag) = ch.next() else {
        return bad("no option letter");
    };
    if flag == '-' {
        return bad("'--' would end ssh option parsing");
    }
    if o.chars().any(|c| c.is_control()) {
        return bad("control character");
    }
    // `-Nf` is several options; the first that takes a value has the rest.
    let letters = &o[1..];
    let (at, last) = letters
        .char_indices()
        .find(|(_, c)| VALUE_OPTIONS.contains(*c))
        .unwrap_or((0, flag));
    if VALUE_OPTIONS.contains(last) && at + last.len_utf8() == letters.len() {
        return bad(&format!("-{last} needs its value attached"));
    }
    if last == 'S' {
        return bad("another master connection could lead to a machine whose host key LabLink did not check");
    }
    Ok(())
}

/// `w` as one POSIX shell word.
fn shell_word(w: &str) -> String {
    format!("'{}'", w.replace('\'', "'\\''"))
}

/// The master connection path for a pinned device: a socket in `dir` (a
/// private directory of LabLink's) named after the device's alias and pins,
/// then ssh's `%C` (local host, address, port, user). Only ssh started by
/// LabLink with this device's pinned options can open a master there, so a
/// reused master was itself checked against the same pins. `None` (use
/// `ControlPath=none`) when the path would be too long for a socket or
/// cannot be written as one ssh option word.
pub fn control_path(dir: &std::path::Path, alias: &str, pins: &[&str]) -> Option<String> {
    use sha2::{Digest, Sha256};
    let dir = dir.to_str()?;
    if !dir.starts_with('/')
        || !dir
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-+@%".contains(c))
    {
        return None;
    }
    let mut h = Sha256::new();
    h.update(alias.as_bytes());
    let mut pins = pins.to_vec();
    pins.sort_unstable();
    for p in pins {
        h.update([0]);
        h.update(p.as_bytes());
    }
    let name: String = h.finalize()[..6]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    // sun_path is 108 bytes with the NUL; %C expands to 40 characters and
    // a starting master appends a 17-character temporary suffix.
    let expanded = dir.len() + 1 + name.len() + 1 + 40;
    if expanded + 17 >= 108 {
        return None;
    }
    Some(format!("{}/{name}-%C", dir.replace('%', "%%")))
}

/// Arguments for `ssh-copy-id` that install `pubkey` on the device through
/// exactly the same addressing and pinned host-key options as `lablink ssh`.
/// Refuses unverified targets: the password typed for ssh-copy-id must only
/// ever reach the machine whose identity was pinned.
pub fn copy_id_args(t: &Target, pubkey: &std::path::Path) -> Result<Vec<String>, String> {
    if t.host_key_alias.is_none() || t.known_hosts_file.is_none() {
        return Err("the device's host key is not pinned yet".into());
    }
    if !pubkey
        .to_str()
        .is_some_and(lablink_core::config::valid_ssh_identity_path)
        || t.ip.parse::<std::net::IpAddr>().is_err()
        || !lablink_core::config::valid_hostname(&t.ssh_host)
        || t.username
            .as_deref()
            .is_some_and(|u| !lablink_core::config::valid_username(u))
    {
        return Err("unsafe SSH target or public-key path".into());
    }
    // First options win in OpenSSH. Neither authentication nor host-key
    // verification may reuse a master that authenticated an earlier peer.
    let mut guarded = t.clone();
    for (k, v) in [
        ("ControlMaster", "no"),
        ("ControlPath", "none"),
        ("ForwardAgent", "no"),
        ("ForwardX11", "no"),
        ("ClearAllForwardings", "yes"),
        ("PermitLocalCommand", "no"),
    ] {
        guarded
            .options
            .retain(|key, _| !key.eq_ignore_ascii_case(k));
        guarded.options.insert(k.into(), v.into());
    }
    let ssh = build_args(&guarded, &Mode::Interactive, &[]);
    let mut a = vec!["-i".to_string(), pubkey.display().to_string()];
    let mut i = 0;
    while i < ssh.len() {
        match ssh[i].as_str() {
            "-o" if i + 1 < ssh.len() => {
                a.push("-o".into());
                a.push(ssh[i + 1].clone());
                i += 2;
            }
            "--" => break,
            _ => i += 1,
        }
    }
    let host = match &t.username {
        Some(u) => format!("{u}@{}", t.ssh_host),
        None => t.ssh_host.clone(),
    };
    a.push(host);
    Ok(a)
}

/// One side of a `lablink scp` copy: a local path, or a path on the device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScpPath {
    Local(String),
    Remote(String),
}

/// Arguments for `scp` (excluding the binary) that copy to or from the
/// device through exactly the same addressing and pinned host-key options
/// as `lablink ssh`, with `t.binary` as scp's ssh. `flags` are scp's own
/// flags, chosen by the caller (never user text). Refuses unverified
/// targets, a host word scp would read as more than a host, and copies
/// that are not between this machine and the device.
pub fn scp_args(
    t: &Target,
    flags: &[String],
    sources: &[ScpPath],
    target: &ScpPath,
) -> Result<Vec<String>, String> {
    if t.host_key_alias.is_none() || t.known_hosts_file.is_none() {
        return Err("the device's host key is not pinned yet".into());
    }
    let host_ok = |s: &str| {
        !s.is_empty()
            && !s.starts_with('-')
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || ".-_".contains(c))
    };
    if !host_ok(&t.ssh_host) {
        return Err(format!(
            "the device's SSH host name '{}' cannot be given to scp",
            t.ssh_host
        ));
    }
    if let Some(u) = &t.username {
        if !host_ok(u) {
            return Err(format!("the login name '{u}' cannot be given to scp"));
        }
    }
    let remote = |p: &ScpPath| matches!(p, ScpPath::Remote(_));
    let upload = remote(target);
    if sources.is_empty() || sources.iter().any(|s| remote(s) == upload) {
        return Err("copy between this machine and one device: the sources must all be local and the destination remote, or the reverse".into());
    }
    let mut a = flags.to_vec();
    a.push("-S".into());
    a.push(t.binary.clone());
    // LabLink's -o options, without ssh's own flags (scp's -l is a bandwidth
    // limit, not the login name, which goes into each remote operand).
    let ssh = build_args(t, &Mode::Interactive, &automated_session_args());
    let mut i = 0;
    while i + 1 < ssh.len() && ssh[i] != "--" {
        if ssh[i] == "-o" {
            a.push("-o".into());
            a.push(ssh[i + 1].clone());
            i += 2;
        } else {
            i += 1;
        }
    }
    a.push("-o".into());
    a.push(format!("ConnectTimeout={}", t.connect_timeout_s));
    let host = match &t.username {
        Some(u) => format!("{u}@{}", t.ssh_host),
        None => t.ssh_host.clone(),
    };
    let word = |p: &ScpPath| match p {
        ScpPath::Remote(path) => format!("{host}:{path}"),
        // scp reads `a:b` as a host before the first `/`; `./a:b` is a file.
        ScpPath::Local(path) if !path.starts_with('/') && path.contains(':') => {
            format!("./{path}")
        }
        ScpPath::Local(path) => path.clone(),
    };
    a.push("--".into());
    a.extend(sources.iter().map(word));
    a.push(word(target));
    Ok(a)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scp_target() -> Target {
        Target {
            binary: "/usr/bin/ssh".into(),
            ip: "10.0.0.5".into(),
            port: 2222,
            ssh_host: "jetson".into(),
            username: Some("nvidia".into()),
            host_key_alias: Some("lablink.lab.jetson".into()),
            known_hosts_file: Some("/s/remote/lab.jetson.known_hosts".into()),
            connect_timeout_s: 7,
            options: BTreeMap::new(),
            proxy_command: None,
        }
    }

    /// scp gets the pinned options in front of everything, the device's ssh
    /// via -S, the login name in the operand (never -l, scp's bandwidth
    /// limit), and operands only after `--`.
    #[test]
    fn scp_uses_the_pinned_options_and_operands_after_the_options() {
        let t = scp_target();
        let a = scp_args(
            &t,
            &["-r".into()],
            &[
                ScpPath::Local("-weird".into()),
                ScpPath::Local("a:b".into()),
            ],
            &ScpPath::Remote("dst dir/".into()),
        )
        .unwrap();
        assert_eq!(a[0], "-r");
        assert_eq!(&a[1..3], ["-S", "/usr/bin/ssh"]);
        let dd = a.iter().position(|x| x == "--").unwrap();
        assert_eq!(&a[dd + 1..], ["-weird", "./a:b", "nvidia@jetson:dst dir/"]);
        let opts = &a[..dd];
        for o in [
            "HostName=10.0.0.5",
            "Port=2222",
            "HostKeyAlias=lablink.lab.jetson",
            "UserKnownHostsFile=\"/s/remote/lab.jetson.known_hosts\"",
            "StrictHostKeyChecking=yes",
            "GlobalKnownHostsFile=/dev/null",
            "ControlPath=none",
            "ForwardAgent=no",
            "ConnectTimeout=7",
        ] {
            assert!(opts.contains(&o.to_string()), "{o}: {opts:?}");
        }
        // The pinned host-key options come before anything scp adds after
        // them, so (first value wins) nothing later can replace them.
        let pos = |o: &str| opts.iter().position(|x| x == o).unwrap();
        assert!(pos("StrictHostKeyChecking=yes") < pos("ConnectTimeout=7"));
        assert!(!opts.contains(&"-l".to_string()));
        assert!(!opts.contains(&"nvidia".to_string()));
        // Download: remote sources, local destination.
        let a = scp_args(
            &t,
            &[],
            &[ScpPath::Remote("/var/log/x".into())],
            &ScpPath::Local("/tmp/x".into()),
        )
        .unwrap();
        assert_eq!(&a[a.len() - 2..], ["nvidia@jetson:/var/log/x", "/tmp/x"]);
    }

    #[test]
    fn scp_refuses_unpinned_odd_hosts_and_wrong_directions() {
        let up = (
            vec![ScpPath::Local("f".into())],
            ScpPath::Remote("f".into()),
        );
        let mut t = scp_target();
        t.known_hosts_file = None;
        assert!(scp_args(&t, &[], &up.0, &up.1).is_err());
        let mut t = scp_target();
        t.host_key_alias = None;
        assert!(scp_args(&t, &[], &up.0, &up.1).is_err());
        for bad in ["", "-oProxyCommand=x", "a:b", "a@b", "a b", "a/b", "[::1]"] {
            let mut t = scp_target();
            t.ssh_host = bad.into();
            assert!(scp_args(&t, &[], &up.0, &up.1).is_err(), "{bad}");
        }
        let mut t = scp_target();
        t.username = Some("a@b".into());
        assert!(scp_args(&t, &[], &up.0, &up.1).is_err());
        let t = scp_target();
        let l = || ScpPath::Local("f".into());
        let r = || ScpPath::Remote("f".into());
        assert!(scp_args(&t, &[], &[l()], &l()).is_err());
        assert!(scp_args(&t, &[], &[r()], &r()).is_err());
        assert!(scp_args(&t, &[], &[l(), r()], &r()).is_err());
        assert!(scp_args(&t, &[], &[r(), l()], &l()).is_err());
        assert!(scp_args(&t, &[], &[], &r()).is_err());
    }

    #[test]
    fn copy_id_uses_the_pinned_options_and_refuses_unpinned() {
        let t = target(true);
        let a = copy_id_args(&t, std::path::Path::new("/h/.ssh/id_ed25519.pub")).unwrap();
        assert_eq!(&a[..2], ["-i", "/h/.ssh/id_ed25519.pub"]);
        for o in [
            "HostName=192.168.10.71",
            "HostKeyAlias=lablink.jetson-a",
            "UserKnownHostsFile=\"/s/known_hosts\"",
            "StrictHostKeyChecking=yes",
            "GlobalKnownHostsFile=/dev/null",
        ] {
            let i = a
                .iter()
                .position(|x| x == o)
                .unwrap_or_else(|| panic!("{o}: {a:?}"));
            assert_eq!(a[i - 1], "-o");
        }
        assert_eq!(a.last().unwrap(), "ops@jetson-a");
        assert!(!a.iter().any(|x| x == "--" || x == "-l"));
        assert!(copy_id_args(&target(false), std::path::Path::new("/k.pub")).is_err());
    }

    fn target(verified: bool) -> Target {
        Target {
            binary: "ssh".into(),
            ip: "192.168.10.71".into(),
            port: 22,
            ssh_host: "jetson-a".into(),
            username: Some("ops".into()),
            host_key_alias: verified.then(|| "lablink.jetson-a".to_string()),
            known_hosts_file: verified.then(|| PathBuf::from("/s/known_hosts")),
            connect_timeout_s: 5,
            options: [("ServerAliveInterval".to_string(), "10".to_string())].into(),
            proxy_command: None,
        }
    }

    fn values<'a>(a: &'a [String], key: &str) -> Vec<&'a str> {
        a.iter()
            .filter_map(|x| x.strip_prefix(key)?.strip_prefix('='))
            .collect()
    }

    #[test]
    fn no_session_rides_a_master_the_daemon_did_not_name() {
        // No ControlPath from the daemon (an older one): never reuse.
        for verified in [true, false] {
            for mode in [
                Mode::Interactive,
                Mode::Exec {
                    command: "id".into(),
                    batch: true,
                },
                Mode::AuthProbe,
                Mode::KeyProof,
            ] {
                let a = build_args(&target(verified), &mode, &[]);
                assert_eq!(values(&a, "ControlPath"), ["none"], "{mode:?}: {a:?}");
            }
        }
        // The daemon's private path is the only one on the command line.
        let mut t = target(true);
        t.options
            .insert("ControlPath".into(), "/run/user/7/lablink/ab-%C".into());
        for mode in [
            Mode::Interactive,
            Mode::Exec {
                command: "id".into(),
                batch: true,
            },
            Mode::AuthProbe,
        ] {
            let a = build_args(&t, &mode, &[]);
            assert_eq!(
                values(&a, "ControlPath"),
                ["/run/user/7/lablink/ab-%C"],
                "{a:?}"
            );
        }
        // Key installation never rides any master, not even the daemon's.
        assert_eq!(
            values(
                &copy_id_args(&t, std::path::Path::new("/k.pub")).unwrap(),
                "ControlPath"
            ),
            ["none"]
        );
        // The proof is always a fresh connection, first value wins.
        let a = build_args(&t, &Mode::KeyProof, &[]);
        assert_eq!(values(&a, "ControlPath")[0], "none", "{a:?}");
    }

    #[test]
    fn master_path_is_per_device_and_pins_and_fits_a_socket() {
        let dir = std::path::Path::new("/run/user/1000/lablink");
        let p = control_path(dir, "lablink.home.dev1", &["SHA256:a", "SHA256:b"]).unwrap();
        assert!(
            p.starts_with("/run/user/1000/lablink/") && p.ends_with("-%C"),
            "{p}"
        );
        // Pin order does not matter; alias and pins do.
        assert_eq!(
            Some(&p),
            control_path(dir, "lablink.home.dev1", &["SHA256:b", "SHA256:a"]).as_ref()
        );
        assert_ne!(
            Some(&p),
            control_path(dir, "lablink.lab.dev1", &["SHA256:a", "SHA256:b"]).as_ref()
        );
        assert_ne!(
            Some(&p),
            control_path(dir, "lablink.home.dev1", &["SHA256:a"]).as_ref()
        );
        // %C is 40 characters; a starting master appends 17 more.
        let long = std::path::PathBuf::from(format!("/{}", "d".repeat(35)));
        assert!(control_path(&long, "a", &[]).is_some());
        let too_long = std::path::PathBuf::from(format!("/{}", "d".repeat(36)));
        assert_eq!(control_path(&too_long, "a", &[]), None);
        // One ssh option word, absolute, '%' literal.
        assert_eq!(control_path(std::path::Path::new("/a b"), "a", &[]), None);
        assert_eq!(control_path(std::path::Path::new("rel"), "a", &[]), None);
        assert!(control_path(std::path::Path::new("/a%b"), "a", &[])
            .unwrap()
            .starts_with("/a%%b/"));
    }

    #[test]
    fn pinned_sessions_refuse_a_kerberos_key_exchange() {
        // Only meaningful where this ssh has the option (Debian/Ubuntu).
        if !supports_option("ssh", "GSSAPIKeyExchange=no") {
            return;
        }
        for mode in [
            Mode::Interactive,
            Mode::Exec {
                command: "id".into(),
                batch: true,
            },
            Mode::AuthProbe,
        ] {
            let a = build_args(&target(true), &mode, &[]);
            assert_eq!(values(&a, "GSSAPIKeyExchange"), ["no"], "{mode:?}");
        }
    }

    fn pos(a: &[String], s: &str) -> usize {
        a.iter()
            .position(|x| x == s)
            .unwrap_or_else(|| panic!("{s} missing from {a:?}"))
    }

    #[test]
    fn remote_command_goes_after_the_host_and_is_quoted_per_word() {
        let mut a = build_args(&target(true), &Mode::Interactive, &[]);
        let host = a.len() - 1;
        let words: Vec<String> = [
            "printf",
            "%s\\n",
            "a b",
            "it's",
            "",
            "-oProxyCommand=x",
            "-J",
            "h",
            "u@h",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        push_remote_command(&mut a, &words);
        assert_eq!(a[host], "jetson-a");
        assert_eq!(a[host - 1], "--");
        assert_eq!(a.len(), host + 2, "one remote word after the host: {a:?}");
        assert_eq!(
            a[host + 1],
            "'printf' '%s\\n' 'a b' 'it'\\''s' '' '-oProxyCommand=x' '-J' 'h' 'u@h'"
        );
        // Nothing user-supplied appears before the host.
        assert!(!a[..host]
            .iter()
            .any(|x| x.contains("ProxyCommand=x") || x == "-J"));
    }

    #[test]
    fn single_remote_word_is_a_command_line_and_none_adds_nothing() {
        let base = build_args(&target(false), &Mode::Interactive, &[]);
        let mut a = base.clone();
        push_remote_command(&mut a, &[]);
        assert_eq!(a, base);
        push_remote_command(&mut a, &["-v".to_string()]);
        assert_eq!(&a[a.len() - 2..], ["jetson-a", "-v"]);
    }

    #[test]
    fn real_ssh_reads_nothing_after_the_host_as_an_option() {
        // `ssh -G` parses a command line without connecting. A hostile word
        // after `-- host` must stay a command, not become a ProxyCommand.
        let out = std::process::Command::new("ssh")
            .args([
                "-F",
                "/dev/null",
                "-G",
                "--",
                "jetson-a",
                "-oProxyCommand=evil",
                "-J",
                "evil",
            ])
            .output();
        let Ok(out) = out else { return };
        if !out.status.success() {
            return;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(!text.contains("evil"), "{text}");
        assert!(text.contains("hostname jetson-a"), "{text}");
    }

    #[test]
    fn ssh_opt_validation() {
        for ok in [
            "-N",
            "-T",
            "-t",
            "-q",
            "-oExitOnForwardFailure=yes",
            "-L8765:127.0.0.1:8765",
            "-R5597:127.0.0.1:5597",
            "-p2222",
            "-i/k/id",
            "-Jhop",
            "-Nf",
            "-NL1:h:2",
        ] {
            assert!(validate_ssh_opt(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "ls",
            "-",
            "--",
            "--help",
            "-o",
            "-L",
            "-J",
            "-p",
            "-N\n",
            "-S/tmp/x",
            "-NS/tmp/x",
            "-NL",
            "-No",
        ] {
            assert!(validate_ssh_opt(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn verified_device_pins_host_key_first() {
        let a = build_args(
            &target(true),
            &Mode::Interactive,
            &["-o".into(), "StrictHostKeyChecking=no".into()],
        );
        let strict = pos(&a, "StrictHostKeyChecking=yes");
        let weak = pos(&a, "StrictHostKeyChecking=no");
        assert!(
            strict < weak,
            "LabLink's option must precede user extras: {a:?}"
        );
        assert!(a.contains(&"HostKeyAlias=lablink.jetson-a".to_string()));
        assert!(a.contains(&"HostName=192.168.10.71".to_string()));
        if supports_known_hosts_command("ssh") {
            assert!(a.contains(&"KnownHostsCommand=none".to_string()), "{a:?}");
        }
        assert_eq!(
            &a[a.len() - 2..],
            &["--".to_string(), "jetson-a".to_string()]
        );
    }

    #[test]
    fn unverified_device_leaves_openssh_policy_alone() {
        let a = build_args(&target(false), &Mode::Interactive, &[]);
        assert!(!a.iter().any(|x| x.starts_with("StrictHostKeyChecking")));
        assert!(!a.iter().any(|x| x.starts_with("HostKeyAlias")));
        assert!(!a.iter().any(|x| x.starts_with("UserKnownHostsFile")));
    }

    #[test]
    fn exec_is_batch_and_command_is_single_argument() {
        let a = build_args(
            &target(true),
            &Mode::Exec {
                command: "uname -a; echo 'x y'".into(),
                batch: true,
            },
            &[],
        );
        assert!(a.contains(&"BatchMode=yes".to_string()));
        assert!(a.contains(&"-T".to_string()) && a.contains(&"-n".to_string()));
        assert_eq!(a.last().unwrap(), "uname -a; echo 'x y'");
        assert_eq!(a[a.len() - 2], "jetson-a");
        assert_eq!(a[a.len() - 3], "--");
    }

    #[test]
    fn forward_stdin_drops_only_lablinks_dash_n() {
        let mut a = build_args(
            &target(false),
            &Mode::Exec {
                command: "cat -n".into(),
                batch: true,
            },
            &[],
        );
        forward_stdin(&mut a);
        let sep = a.iter().position(|x| x == "--").unwrap();
        assert!(!a[..sep].contains(&"-n".to_string()), "{a:?}");
        assert!(a.contains(&"-T".to_string()));
        assert_eq!(a.last().unwrap(), "cat -n", "remote command untouched");
    }

    #[test]
    fn files_connections_override_config_and_never_reuse_a_master() {
        for mode in [Mode::Sftp, Mode::FilesForward] {
            let mut t = target(true);
            for (key, value) in [
                ("ControlPath", "/tmp/master"),
                ("ControlMaster", "auto"),
                ("BatchMode", "no"),
                ("ForwardAgent", "yes"),
                ("ForwardX11", "yes"),
                ("PermitLocalCommand", "yes"),
            ] {
                t.options.insert(key.into(), value.into());
            }
            let a = build_args(&t, &mode, &[]);
            for (key, expected) in [
                ("ControlPath", "none"),
                ("ControlMaster", "no"),
                ("BatchMode", "yes"),
                ("ForwardAgent", "no"),
                ("ForwardX11", "no"),
                ("PermitLocalCommand", "no"),
            ] {
                assert_eq!(values(&a, key)[0], expected, "{mode:?}: {a:?}");
            }
            assert_eq!(values(&a, "StrictHostKeyChecking")[0], "yes");
            assert!(!a.contains(&"-n".into()), "binary stream needs stdin");
            if mode == Mode::Sftp {
                assert_eq!(a.last().unwrap(), "sftp");
            }
        }
    }

    #[test]
    fn key_proof_sends_no_credentials_and_never_multiplexes() {
        let a = build_args(&target(true), &Mode::KeyProof, &[]);
        for o in [
            "StrictHostKeyChecking=yes",
            "HostKeyAlias=lablink.jetson-a",
            "BatchMode=yes",
            "ControlPath=none",
            "PubkeyAuthentication=no",
            "PasswordAuthentication=no",
            "KbdInteractiveAuthentication=no",
            "GSSAPIAuthentication=no",
            "HostbasedAuthentication=no",
            "IdentityAgent=none",
            "ForwardAgent=no",
            "VerifyHostKeyDNS=no",
        ] {
            assert_eq!(a[pos(&a, o) - 1], "-o", "{o}");
        }
        assert_eq!(a.last().unwrap(), "true");
        // The connection is LabLink's, whatever the target's route.
        let mut via = target(true);
        via.proxy_command = Some("ssh -W %h:%p gw".into());
        let a = build_args(&via, &Mode::KeyProof, &[]);
        assert_eq!(&a[..4], ["-F", "/dev/null", "-o", "ProxyCommand=-"]);
        assert_eq!(
            a.iter().filter(|x| x.starts_with("ProxyCommand=")).count(),
            1
        );
        assert!(
            !a.contains(&"-n".to_string()),
            "stdin is the transport: {a:?}"
        );
        assert!(a.contains(&"ProxyUseFdpass=no".to_string()));
    }

    #[test]
    fn option_probes_ignore_every_config_file() {
        assert_eq!(&option_probe_args("X=y")[..2], ["-F", "/dev/null"]);
    }

    #[test]
    fn only_openssh_s_own_answer_leaves_an_option_out() {
        let o = |code: Option<i32>, err: &str, timed_out: bool| crate::run::ExecOutput {
            exit_code: code,
            signal: None,
            stdout: Vec::new(),
            stderr: err.as_bytes().to_vec(),
            stdout_truncated: false,
            stderr_truncated: false,
            timed_out,
            duration: std::time::Duration::ZERO,
        };
        assert_eq!(probe_verdict(&o(Some(0), "", false)), Some(true));
        assert_eq!(
            probe_verdict(&o(
                Some(255),
                "command-line: line 0: Bad configuration option: knownhostscommand\n",
                false
            )),
            Some(false)
        );
        for (code, err, t) in [
            (Some(255), "ssh: Could not resolve hostname x\n", false),
            (None, "", true),
            (Some(1), "", false),
        ] {
            assert_eq!(probe_verdict(&o(code, err, t)), None, "{err:?}");
        }
        // A probe that fails for any other reason still passes the option.
        let dir = std::env::temp_dir().join(format!("lablink-probe-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let fake = dir.join("ssh");

        lablink_core::program::write_executable(
            &fake,
            "#!/bin/sh\necho 'ssh: connect: Resource temporarily unavailable' >&2\nexit 255\n",
            0o755,
        )
        .unwrap();
        let mut t = target(true);
        t.binary = fake.display().to_string();
        let a = build_args(&t, &Mode::Interactive, &[]);
        assert!(a.contains(&"KnownHostsCommand=none".to_string()), "{a:?}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn auth_probe_never_creates_master() {
        let a = build_args(&target(true), &Mode::AuthProbe, &[]);
        assert!(a.contains(&"ControlMaster=no".to_string()));
        for o in AUTOMATED_SESSION_OPTIONS {
            let i = pos(&a, o);
            assert_eq!(a[i - 1], "-o");
            assert!(i < pos(&a, "--"), "{a:?}");
        }
        assert!(a.contains(&"BatchMode=yes".to_string()));
        assert_eq!(a.last().unwrap(), "hostname");
    }

    #[test]
    fn mismatch_refused() {
        let r = ResolveResult {
            schema_version: 1,
            name: "jetson-a".into(),
            id: "site-alpha/jetson-a".into(),
            site_name: "Site Alpha".into(),
            shared_name: false,
            site_away: false,
            ip: "192.0.2.4".into(),
            port: 22,
            ssh_host: "jetson-a".into(),
            username: None,
            identity: IdentityState::Mismatch,
            color: lablink_core::model::Color::Red,
            network: lablink_core::model::NetworkState::Online,
            host_key_alias: None,
            known_hosts_file: None,
            ssh_binary: "ssh".into(),
            connect_timeout_s: 5,
            ssh_options: Default::default(),
            proxy_command: None,
            network_path: None,
            fallback_for: None,
        };
        assert!(Target::from_resolve(&r).is_err());
    }

    fn resolved() -> ResolveResult {
        ResolveResult {
            schema_version: 1,
            name: "jetson-a".into(),
            id: "site-alpha/jetson-a".into(),
            site_name: "Site Alpha".into(),
            shared_name: false,
            site_away: false,
            ip: "192.0.2.4".into(),
            port: 22,
            ssh_host: "jetson-a".into(),
            username: None,
            identity: IdentityState::Verified,
            color: lablink_core::model::Color::Green,
            network: lablink_core::model::NetworkState::Online,
            host_key_alias: Some("lablink.site-alpha.jetson-a".into()),
            known_hosts_file: Some("/s/known_hosts".into()),
            ssh_binary: "ssh".into(),
            connect_timeout_s: 5,
            ssh_options: Default::default(),
            proxy_command: None,
            network_path: None,
            fallback_for: None,
        }
    }

    #[test]
    fn the_known_hosts_path_is_one_literal_word_for_openssh() {
        // OpenSSH splits an unquoted value at spaces (the pin file would be
        // two other files, one relative to the working directory) and
        // rejects a bare `'`. Quoted, both are literal on 8.2 to 9.x.
        for (path, word) in [
            ("/s/known_hosts", "\"/s/known_hosts\""),
            (
                "/home/a b/state/known_hosts",
                "\"/home/a b/state/known_hosts\"",
            ),
            ("/home/it's/#x/known_hosts", "\"/home/it's/#x/known_hosts\""),
        ] {
            assert_eq!(
                ssh_path_word(std::path::Path::new(path)).as_deref(),
                Some(word)
            );
            let mut t = target(true);
            t.known_hosts_file = Some(PathBuf::from(path));
            let a = build_args(&t, &Mode::Interactive, &[]);
            assert_eq!(values(&a, "UserKnownHostsFile"), [word], "{a:?}");
            let p = proxy_command_through(&t, true);
            assert!(
                p.contains(&shell_quote(&format!("UserKnownHostsFile={word}"))),
                "{p}"
            );
        }
        // `%` and `$` are expanded by some OpenSSH versions and not others;
        // quotes and backslashes change the quoting. Such a path is refused,
        // and a Target built anyway gets a file that matches no key.
        for path in [
            "relative/known_hosts",
            "~/known_hosts",
            "/s/100%/known_hosts",
            "/s/%h/known_hosts",
            "/s/${HOME}/known_hosts",
            "/s/a\"b/known_hosts",
            "/s/a\\b/known_hosts",
            "/s/a\nb/known_hosts",
        ] {
            assert_eq!(ssh_path_word(std::path::Path::new(path)), None, "{path}");
            let mut t = target(true);
            t.known_hosts_file = Some(PathBuf::from(path));
            let a = build_args(&t, &Mode::Interactive, &[]);
            assert_eq!(values(&a, "UserKnownHostsFile"), ["/dev/null"], "{a:?}");
            let r = ResolveResult {
                known_hosts_file: Some(path.into()),
                ..resolved()
            };
            let e = Target::from_resolve(&r).unwrap_err();
            assert!(e.contains("LABLINK_STATE_DIR"), "{e}");
        }
        assert!(Target::from_resolve(&resolved()).is_ok());
    }
}

/// Quote one argument for a POSIX shell (OpenSSH runs ProxyCommand via `sh -c`).
pub fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "@%+=:,./_-".contains(c))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

/// A ProxyCommand that tunnels through `gateway` (`ssh <gateway args> -W %h:%p`),
/// with the gateway's own pinned host-key options. `batch` forbids prompts.
pub fn proxy_command_through(gateway: &Target, batch: bool) -> String {
    // The hop is a session LabLink starts on its own, whether or not the
    // user's terminal waits on it.
    let mut extra = automated_session_args();
    extra.extend(["-W".to_string(), "%h:%p".to_string()]);
    if batch {
        extra.splice(
            0..0,
            [
                "-o".to_string(),
                "BatchMode=yes".to_string(),
                "-o".to_string(),
                "ControlMaster=no".to_string(),
                // The hop's stderr is merged into the background check's:
                // keep text the gateway side could send out of it.
                "-o".to_string(),
                "LogLevel=FATAL".to_string(),
            ],
        );
    }
    let args = build_args(gateway, &Mode::Interactive, &extra);
    // ssh %-expands ProxyCommand before the shell runs it: a literal '%'
    // (e.g. in the known_hosts path) must be doubled, except in %h:%p.
    std::iter::once(gateway.binary.as_str())
        .chain(args.iter().map(String::as_str))
        .map(|a| {
            if a == "%h:%p" {
                a.to_string()
            } else {
                shell_quote(&a.replace('%', "%%"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Fresh gateway connection with pinned identity and no multiplexing.
pub fn proxy_command_through_files(gateway: &Target) -> String {
    let args = build_args(gateway, &Mode::FilesForward, &[]);
    std::iter::once(gateway.binary.as_str())
        .chain(args.iter().map(String::as_str))
        .map(|a| {
            if a == "%h:%p" {
                a.to_string()
            } else {
                shell_quote(&a.replace('%', "%%"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod proxy_tests {
    use super::*;

    #[test]
    fn quoting() {
        assert_eq!(shell_quote("HostName=10.0.0.1"), "HostName=10.0.0.1");
        assert_eq!(shell_quote("%h:%p"), "%h:%p");
        assert_eq!(shell_quote("a b"), "'a b'");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert_eq!(shell_quote(""), "''");
    }

    #[test]
    fn proxy_command_escapes_percent_outside_the_tokens() {
        let gw = Target {
            binary: "ssh".into(),
            ip: "10.0.0.1".into(),
            port: 22,
            ssh_host: "gw".into(),
            username: Some("op%r".into()),
            host_key_alias: Some("lablink.s.gw".into()),
            known_hosts_file: Some(PathBuf::from("/s/known_hosts")),
            connect_timeout_s: 5,
            options: Default::default(),
            proxy_command: None,
        };
        let p = proxy_command_through(&gw, true);
        assert!(p.contains(" -l op%%r "), "{p}");
        assert!(p.contains(" -W %h:%p "), "{p}");
    }

    #[test]
    fn proxy_command_keeps_gateway_pin_and_goes_first() {
        let gw = Target {
            binary: "ssh".into(),
            ip: "192.168.10.70".into(),
            port: 22,
            ssh_host: "jetson-a".into(),
            username: Some("ops".into()),
            host_key_alias: Some("lablink.jetson-a".into()),
            known_hosts_file: Some(PathBuf::from("/s/known hosts")),
            connect_timeout_s: 5,
            options: Default::default(),
            proxy_command: None,
        };
        let p = proxy_command_through(&gw, true);
        assert!(p.starts_with("ssh -o HostName=192.168.10.70"), "{p}");
        assert!(p.contains("HostKeyAlias=lablink.jetson-a"));
        assert!(p.contains("StrictHostKeyChecking=yes"));
        assert!(p.contains("'UserKnownHostsFile=\"/s/known hosts\"'"), "{p}");
        assert!(p.contains("BatchMode=yes"));
        assert!(p.ends_with("-W %h:%p -- jetson-a"), "{p}");
        // The hop never forwards, listens or runs a LocalCommand, prompted or not.
        for batch in [true, false] {
            let h = proxy_command_through(&gw, batch);
            for o in AUTOMATED_SESSION_OPTIONS {
                assert!(h.contains(&format!(" -o {o} ")), "{o}: {h}");
            }
            assert!(h.contains(" -o ControlPath=none "), "{h}");
        }
        let dev = Target {
            ip: "192.168.50.161".into(),
            ssh_host: "robot-a".into(),
            host_key_alias: None,
            known_hosts_file: None,
            username: None,
            proxy_command: Some(p.clone()),
            ..gw
        };
        let a = build_args(
            &dev,
            &Mode::Exec {
                command: "true".into(),
                batch: true,
            },
            &[],
        );
        assert_eq!(a[0], "-o");
        assert_eq!(a[1], format!("ProxyCommand={p}"));
        assert!(a.contains(&"HostName=192.168.50.161".to_string()));
    }
}

#[cfg(test)]
mod probe_parity_tests {
    use super::*;

    /// The daemon's login check and `lablink exec` must authenticate the same
    /// way: identical address, user, identity-related config and pinned
    /// host-key options. Only the probe-specific flags may differ.
    #[test]
    fn auth_probe_and_exec_share_identity_and_host_key_options() {
        let t = Target {
            binary: "ssh".into(),
            ip: "192.168.10.70".into(),
            port: 22,
            ssh_host: "jetson-a".into(),
            username: Some("ops".into()),
            host_key_alias: Some("lablink.jetson-a".into()),
            known_hosts_file: Some(PathBuf::from("/s/known_hosts")),
            connect_timeout_s: 5,
            options: [("ServerAliveInterval".to_string(), "10".to_string())].into(),
            proxy_command: None,
        };
        let exec = build_args(
            &t,
            &Mode::Exec {
                command: "hostname".into(),
                batch: true,
            },
            &[],
        );
        let probe = build_args(&t, &Mode::AuthProbe, &[]);
        // Probe-only flags; the forwarding switches do not affect
        // authentication.
        let probe_only: Vec<&str> = ["ControlMaster=no", "LogLevel=ERROR"]
            .into_iter()
            .chain(AUTOMATED_SESSION_OPTIONS)
            .collect();
        let strip = |a: &[String]| -> Vec<String> {
            let mut out = Vec::new();
            let mut i = 0;
            while i < a.len() {
                if a[i] == "-o" && probe_only.contains(&a[i + 1].as_str()) {
                    i += 2;
                    continue;
                }
                out.push(a[i].clone());
                i += 1;
            }
            out
        };
        let (e, p) = (strip(&exec), strip(&probe));
        // Same everything up to the remote command, which is the probe's `hostname`.
        assert_eq!(e, p, "exec: {exec:?}\nprobe: {probe:?}");
        for must in [
            "HostKeyAlias=lablink.jetson-a",
            "StrictHostKeyChecking=yes",
            "UserKnownHostsFile=\"/s/known_hosts\"",
            "BatchMode=yes",
        ] {
            assert!(
                probe.contains(&must.to_string()),
                "{must} missing from probe"
            );
        }
        // Neither path disables public-key auth or adds password handling.
        for a in [&exec, &probe] {
            assert!(!a.iter().any(|x| x.starts_with("PubkeyAuthentication")
                || x.starts_with("PasswordAuthentication")));
        }
    }
}
