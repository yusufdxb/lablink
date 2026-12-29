//! launchd per-user agent (macOS): the counterpart of the systemd user
//! service, behind the same functions of [`crate::service`]. It runs
//! `lablinkd` as you (no root) in your GUI login session. It starts at login
//! (RunAtLoad), is restarted if it crashes (KeepAlive on an unsuccessful
//! exit) but not after a clean stop, and logs to `~/Library/Logs/LabLink`.
//!
//! Two kinds of agent ([`Profile`]):
//! - the normal one, label [`LABEL`], with the account's own config, state
//!   and socket (any override in the environment is refused);
//! - an isolated one for trying a build beside the normal one: the label in
//!   `LABLINK_LAUNCHD_LABEL` with `LABLINK_CONFIG`, `LABLINK_STATE_DIR` and
//!   `LABLINK_SOCKET`, and exactly those three variables in the agent.
//!
//! launchd gives the agent `PATH=/usr/bin:/bin:/usr/sbin:/sbin`: helpers
//! installed elsewhere (Homebrew's `tailscale`, a container client) are not
//! found by name; configure them by absolute path.

use crate::service::{ServiceStatus, UnitState};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

/// The launchd label of the normal agent.
pub const LABEL: &str = "local.lablink.lablinkd";
/// Names the isolated agent.
pub const LABEL_VAR: &str = "LABLINK_LAUNCHD_LABEL";
/// What an isolated agent carries, and nothing else.
pub const ISOLATED_VARS: [&str; 3] = ["LABLINK_CONFIG", "LABLINK_STATE_DIR", "LABLINK_SOCKET"];

/// Which agent this process may manage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub label: String,
    /// The agent's `EnvironmentVariables`.
    pub env: Vec<(String, String)>,
    /// Where `Library/LaunchAgents` and `Library/Logs` are.
    pub home: PathBuf,
}

impl Profile {
    pub fn isolated(&self) -> bool {
        self.label != LABEL
    }
    pub fn plist_path(&self) -> PathBuf {
        self.home
            .join("Library")
            .join("LaunchAgents")
            .join(format!("{}.plist", self.label))
    }
    pub fn log_path(&self) -> PathBuf {
        let name = if self.isolated() {
            format!("{}.log", self.label)
        } else {
            "lablinkd.log".to_string()
        };
        self.home
            .join("Library")
            .join("Logs")
            .join("LabLink")
            .join(name)
    }
}

/// Reverse-DNS characters only: it becomes a file name and a launchctl word.
pub fn valid_label(s: &str) -> bool {
    s.len() <= 128
        && s.split('.').count() >= 2
        && s.split('.').all(|part| {
            !part.is_empty()
                && !part.starts_with('-')
                && part.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

/// Why this process must not install or drive the normal agent, if it must
/// not: launchd starts the daemon with the account's home and no LabLink or
/// XDG overrides, so a process whose environment points elsewhere would set
/// up a daemon that serves another config and socket than its own.
pub fn profile_problem(
    env: &dyn Fn(&str) -> Option<String>,
    account_home: Option<&Path>,
) -> Option<String> {
    for var in [
        "LABLINK_CONFIG",
        "LABLINK_STATE_DIR",
        "LABLINK_SOCKET",
        "XDG_CONFIG_HOME",
        "XDG_STATE_HOME",
        "XDG_RUNTIME_DIR",
    ] {
        if env(var).is_some_and(|v| !v.is_empty()) {
            return Some(format!(
                "{var} is set in this environment, but a launchd agent starts without it and would use another config, state or socket; unset it, set {LABEL_VAR} for a separate agent, or run lablinkd yourself"
            ));
        }
    }
    match (env("HOME"), account_home) {
        (Some(h), Some(a)) if Path::new(&h) == a => None,
        (h, a) => Some(format!(
            "HOME ({}) is not this account's home directory ({}), so a launchd agent would use another LabLink profile",
            h.as_deref().unwrap_or("unset"),
            a.map(|p| p.display().to_string()).unwrap_or_else(|| "unknown".into())
        )),
    }
}

/// The agent this environment names, or why it may not manage one.
pub fn resolve(
    env: &dyn Fn(&str) -> Option<String>,
    account_home: Option<&Path>,
) -> Result<Profile, String> {
    let Some(label) = env(LABEL_VAR).filter(|v| !v.is_empty()) else {
        if let Some(why) = profile_problem(env, account_home) {
            return Err(why);
        }
        return Ok(Profile {
            label: LABEL.into(),
            env: vec![("LABLINK_LOG".into(), "info".into())],
            home: PathBuf::from(env("HOME").unwrap_or_default()),
        });
    };
    if !valid_label(&label) {
        return Err(format!(
            "{LABEL_VAR} must be a reverse-DNS name (letters, digits, '-' and '.'), not {label:?}"
        ));
    }
    if label.eq_ignore_ascii_case(LABEL) {
        return Err(format!(
            "{LABEL_VAR} must differ from the normal agent's label {LABEL}"
        ));
    }
    let home = env("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or("HOME is unset or relative")?;
    let account = account_home.ok_or("this account's home directory is unknown")?;
    let live_state = account.join(".local").join("state").join("lablink");
    let live_config = account.join(".config").join("lablink");
    let mut vars = Vec::new();
    for var in ISOLATED_VARS {
        let v = env(var)
            .filter(|v| Path::new(v).is_absolute() && !v.chars().any(char::is_control))
            .ok_or_else(|| {
                format!("{LABEL_VAR} is set, so {var} must be set to an absolute path too")
            })?;
        let p = Path::new(&v);
        if p.components().any(|c| c == std::path::Component::ParentDir)
            || p.starts_with(&live_state)
            || p.starts_with(&live_config)
        {
            return Err(format!(
                "{var} ({v}) must not contain '..' or point into the normal LabLink config or state"
            ));
        }
        vars.push((var.to_string(), v));
    }
    Ok(Profile {
        label,
        env: vars,
        home,
    })
}

/// [`resolve`] for this process.
pub fn current() -> Result<Profile, String> {
    resolve(&|v| std::env::var(v).ok(), account_home().as_deref())
}

/// The home directory in the password database, whatever `HOME` says.
pub fn account_home() -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    // SAFETY: an all-zero passwd is a valid value for getpwuid_r to fill.
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found: *mut libc::passwd = std::ptr::null_mut();
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    // SAFETY: every pointer is valid for the call and `buf.len()` is its
    // size; on success the strings in `pw` point into `buf`.
    let rc = unsafe {
        libc::getpwuid_r(
            libc::getuid(),
            &mut pw,
            buf.as_mut_ptr(),
            buf.len(),
            &mut found,
        )
    };
    if rc != 0 || found.is_null() || pw.pw_dir.is_null() {
        return None;
    }
    // SAFETY: a NUL-terminated string inside `buf`, still alive.
    let dir = unsafe { std::ffi::CStr::from_ptr(pw.pw_dir) };
    Some(PathBuf::from(std::ffi::OsStr::from_bytes(dir.to_bytes()))).filter(|p| p.is_absolute())
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn plist_string(p: &Path, what: &str) -> Result<String, String> {
    let s = p
        .to_str()
        .ok_or_else(|| format!("the {what} path {} is not valid UTF-8", p.display()))?;
    if !p.is_absolute() || s.chars().any(char::is_control) {
        return Err(format!(
            "the {what} path must be absolute and without control characters: {s:?}"
        ));
    }
    Ok(xml_escape(s))
}

/// The bundle id of the app `daemon` runs from. launchd agents are not
/// exempt from Local Network privacy (macOS 15 and later): naming the app
/// makes the prompt and the setting appear as LabLink.
fn associated_bundle(daemon: &Path) -> Option<String> {
    let info = crate::macos_app::bundle_of(daemon)?.join("Contents/Info.plist");
    if !info.is_file() {
        return None;
    }
    let out = lablink_core::program::command("plutil")
        .ok()?
        .args(["-extract", "CFBundleIdentifier", "raw", "-o", "-"])
        .arg(info)
        .stdin(Stdio::null())
        .output()
        .ok()?;
    let id = String::from_utf8(out.stdout).ok()?.trim().to_string();
    (out.status.success() && valid_label(&id)).then_some(id)
}

/// `Interactive`, not `Background`: macOS runs background jobs and all they
/// start on slowed efficiency cores, and what this one starts are ssh
/// sessions and the ROS relay. A Tailscale query took over 5 s that way.
/// The agent definition. `daemon` is an absolute path.
pub fn plist_text(profile: &Profile, daemon: &Path) -> Result<String, String> {
    let associated = associated_bundle(daemon)
        .map(|id| {
            format!(
                "  <key>AssociatedBundleIdentifiers</key>\n  <array><string>{id}</string></array>\n"
            )
        })
        .unwrap_or_default();
    let daemon = plist_string(daemon, "daemon")?;
    let log = plist_string(&profile.log_path(), "log")?;
    let label = xml_escape(&profile.label);
    let env: String = profile
        .env
        .iter()
        .map(|(k, v)| format!("    <key>{k}</key><string>{}</string>\n", xml_escape(v)))
        .collect();
    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{label}</string>
{associated}  <key>ProgramArguments</key>
  <array>
    <string>{daemon}</string>
    <string>--no-color</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
{env}  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key><false/>
  </dict>
  <key>ThrottleInterval</key><integer>10</integer>
  <key>ProcessType</key><string>Interactive</string>
  <key>StandardOutPath</key><string>{log}</string>
  <key>StandardErrorPath</key><string>{log}</string>
</dict>
</plist>
"#
    ))
}

/// The `ProgramArguments[0]` of a plist this module wrote.
pub fn plist_program(text: &str) -> Option<String> {
    let rest = text.split("<key>ProgramArguments</key>").nth(1)?;
    let s = rest.split("<string>").nth(1)?.split("</string>").next()?;
    Some(
        s.replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&amp;", "&"),
    )
}

/// The program the installed agent of this profile runs.
pub fn installed_program(profile: &Profile) -> Option<PathBuf> {
    let text = std::fs::read_to_string(profile.plist_path()).ok()?;
    plist_program(&text).map(PathBuf::from)
}

fn domain() -> String {
    // SAFETY: getuid cannot fail and has no preconditions.
    format!("gui/{}", unsafe { libc::getuid() })
}

fn target(p: &Profile) -> String {
    format!("{}/{}", domain(), p.label)
}

fn launchctl_output(args: &[&str]) -> Result<std::process::Output, String> {
    lablink_core::program::command("launchctl")
        .map_err(|e| format!("cannot run launchctl: {e}"))?
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run launchctl: {e}"))
}

fn launchctl(args: &[&str]) -> Result<(), String> {
    let out = launchctl_output(args)?;
    if out.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&out.stderr);
    let err = err.trim();
    Err(format!(
        "launchctl {} failed ({}){}",
        args.join(" "),
        out.status,
        if err.is_empty() {
            String::new()
        } else {
            format!(": {}", lablink_core::printable(err))
        }
    ))
}

/// Read `launchctl print`: the job's own (first) `state`, `pid` and `last
/// exit code` lines, mapped to the systemd words the callers know.
pub fn parse_print(text: &str) -> UnitState {
    let get = |k: &str| {
        text.lines()
            .find_map(|l| l.trim().strip_prefix(k))
            .map(str::trim)
    };
    let pid: u32 = get("pid = ").and_then(|v| v.parse().ok()).unwrap_or(0);
    let code = get("last exit code = ");
    let exit: Option<i32> =
        code.and_then(|v| v.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok());
    let signal = get("last terminating signal = ").is_some();
    let (active, sub) = if get("state = ") == Some("running") && pid != 0 {
        ("active", "running")
    } else if exit.is_some_and(|c| c != 0) || signal {
        ("activating", "auto-restart")
    } else if exit == Some(0) && get("state = ") != Some("spawn scheduled") {
        ("inactive", "dead")
    } else {
        ("activating", "start")
    };
    UnitState {
        active: active.into(),
        sub: sub.into(),
        restarts: 0,
        main_pid: pid,
        exit_status: exit,
    }
}

fn job(p: &Profile) -> Option<UnitState> {
    let o = launchctl_output(&["print", &target(p)]).ok()?;
    o.status
        .success()
        .then(|| parse_print(&String::from_utf8_lossy(&o.stdout)))
}

/// Whether `launchctl print-disabled` output turns `label` off.
pub fn parse_disabled(text: &str, label: &str) -> bool {
    let key = format!("\"{label}\" => ");
    text.lines()
        .find_map(|l| l.trim().strip_prefix(&key))
        .is_some_and(|v| matches!(v.trim(), "disabled" | "true"))
}

fn disabled(p: &Profile) -> bool {
    launchctl_output(&["print-disabled", &domain()])
        .is_ok_and(|o| parse_disabled(&String::from_utf8_lossy(&o.stdout), &p.label))
}

/// `bootout` returns before the job is gone; a `bootstrap` in between fails.
fn bootout(p: &Profile) -> Result<(), String> {
    launchctl(&["bootout", &target(p)])?;
    let deadline = Instant::now() + Duration::from_secs(15);
    while job(p).is_some() {
        if Instant::now() > deadline {
            return Err(format!("{} did not unload within 15 s", p.label));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

/// Load the plist; a disabled label is enabled for the load only, as systemd
/// starts a unit that does not start at login.
fn bootstrap(p: &Profile) -> Result<(), String> {
    let was_disabled = disabled(p);
    if was_disabled {
        launchctl(&["enable", &target(p)])?;
    }
    let plist = p.plist_path();
    let done = launchctl(&["bootstrap", &domain(), &plist.to_string_lossy()]);
    if was_disabled {
        launchctl(&["disable", &target(p)])?;
    }
    done
}

/// The pid of a daemon that answers on the socket, if any.
fn running_daemon_pid() -> Option<u32> {
    let client = lablink_core::client::Client::new(lablink_core::paths::default_socket_path())
        .with_timeout(Duration::from_secs(2));
    let v = client.call(&lablink_core::protocol::Request::Ping).ok()?;
    v["pid"].as_u64().map(|p| p as u32)
}

/// Whether some process holds the daemon lock in `state_dir`, answering or
/// not. A missing lock file is free; one that cannot be opened counts as
/// held, so install fails closed. The probe lock is released at once.
fn daemon_lock_held(state_dir: &Path) -> bool {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;
    let p = state_dir.join("lablinkd.lock");
    if std::fs::symlink_metadata(&p).is_err() {
        return false;
    }
    let Ok(f) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&p)
    else {
        return true;
    };
    // SAFETY: flock on a valid descriptor owned by `f`.
    unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) != 0 }
}

/// Run from a disk image or a translocated copy, the path would not last.
fn temporary_location(daemon: &Path) -> bool {
    let s = daemon.to_string_lossy();
    s.starts_with("/Volumes/") || s.contains("/AppTranslocation/")
}

/// Write the agent and, with `enable`, load and start it. Refuses while a
/// daemon that launchd did not start is running: two daemons must never
/// share one state directory.
pub fn install_daemon(daemon: &Path, enable: bool) -> Result<Vec<String>, String> {
    let p = current()?;
    if temporary_location(daemon) {
        return Err(format!(
            "{} is on a disk image or a temporary copy; move LabLink.app to Applications first",
            daemon.display()
        ));
    }
    if !p.isolated()
        && crate::macos_app::bundle_of(daemon)
            .is_some_and(|a| crate::macos_app::is_qualification(&a))
    {
        return Err(format!(
            "{} is a qualification build and must not become the normal agent; set the variables it was built with ({LABEL_VAR}, ...)",
            daemon.display()
        ));
    }
    let mut log = Vec::new();
    let plist = p.plist_path();
    let logfile = p.log_path();
    let text = plist_text(&p, daemon)?;
    let loaded = job(&p);
    let job_pid = loaded.as_ref().map_or(0, |j| j.main_pid);
    if let Some(pid) = running_daemon_pid() {
        if job_pid != pid {
            return Err(format!(
                "a lablinkd that launchd did not start is running (pid {pid}); stop it first (it holds the daemon lock), then install the service again"
            ));
        }
    }
    let state = lablink_core::paths::default_state_dir();
    if job_pid == 0 && daemon_lock_held(&state) {
        return Err(format!(
            "another process holds {} (a lablinkd that launchd did not start); stop it first, then install the service again",
            state.join("lablinkd.lock").display()
        ));
    }
    for dir in [plist.parent(), logfile.parent()].into_iter().flatten() {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        lablink_core::paths::trusted_metadata(dir)?;
    }
    if loaded.is_some() {
        // Replace the definition (open SSH sessions are independent of the
        // daemon).
        bootout(&p)?;
        log.push(format!("unloaded the previous {}", p.label));
    }
    write_plist(&plist, &text)?;
    log.push(format!("wrote {}", plist.display()));
    if enable {
        if disabled(&p) {
            launchctl(&["enable", &target(&p)])?;
        }
        launchctl(&["bootstrap", &domain(), &plist.to_string_lossy()])?;
        log.push(format!(
            "loaded and started {} (runs {}); log: {}",
            p.label,
            daemon.display(),
            logfile.display()
        ));
    } else {
        // Without this, launchd would still load it at the next login.
        launchctl(&["disable", &target(&p)])?;
        log.push("not enabled; start it with `lablink install-service`".into());
    }
    Ok(log)
}

/// A fresh 0644 file renamed over the old one.
fn write_plist(path: &Path, text: &str) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let dir = path.parent().unwrap_or(Path::new("."));
    let tmp = dir.join(format!(".lablink-plist.tmp-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&tmp)
        .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    f.write_all(text.as_bytes())
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("cannot replace {}: {e}", path.display())
    })
}

pub fn install(enable: bool) -> Result<Vec<String>, String> {
    current()?;
    install_daemon(&crate::service::find_daemon()?, enable)
}

/// The definition `install` would write for `daemon` (`install-service
/// --print`). With no usable profile there is nothing to print.
pub fn definition_text(daemon: &Path) -> Result<String, String> {
    plist_text(&current()?, daemon)
}

/// Stop and unload the agent and remove its plist (logs are kept).
pub fn uninstall() -> Result<Vec<String>, String> {
    let p = current()?;
    let mut log = Vec::new();
    if job(&p).is_some() {
        bootout(&p)?;
        log.push(format!("stopped and unloaded {}", p.label));
    }
    // A "disabled" override would outlive the plist and surprise a reinstall.
    if disabled(&p) {
        launchctl(&["enable", &target(&p)])?;
    }
    let plist = p.plist_path();
    if plist.exists() {
        std::fs::remove_file(&plist)
            .map_err(|e| format!("cannot remove {}: {e}", plist.display()))?;
        log.push(format!("removed {}", plist.display()));
    }
    if log.is_empty() {
        log.push(format!("{} was not installed", p.label));
    }
    Ok(log)
}

/// `start`, `stop`, `restart`, `enable` (start at login), `disable`.
pub fn control(action: &str) -> Result<(), String> {
    if !matches!(action, "start" | "stop" | "restart" | "enable" | "disable") {
        return Err(format!("unknown service action '{action}'"));
    }
    let p = current()?;
    let state = job(&p);
    let loaded = state.is_some();
    if matches!(action, "start" | "restart") && !loaded && !p.plist_path().is_file() {
        return Err(format!(
            "{} is not installed; run `lablink install-service`",
            p.label
        ));
    }
    match action {
        "enable" => launchctl(&["enable", &target(&p)]),
        "disable" => launchctl(&["disable", &target(&p)]),
        "stop" if loaded => bootout(&p),
        "stop" => Ok(()),
        "start" if state.is_some_and(|s| s.main_pid != 0) => Ok(()),
        // Unload and load, not `kickstart -k`: that returns while the old
        // process is gone and the new one is not yet started (launchd may
        // hold it back for ThrottleInterval), which reads as a failure.
        _ => {
            if loaded {
                bootout(&p)?;
            }
            bootstrap(&p)
        }
    }
}

pub fn systemd_available() -> bool {
    current().is_ok()
}

pub fn status() -> ServiceStatus {
    let unknown = || "unknown".to_string();
    let Ok(p) = current() else {
        return ServiceStatus {
            enabled: unknown(),
            active: unknown(),
            ..ServiceStatus::default()
        };
    };
    let unit = Some(p.plist_path()).filter(|f| f.is_file());
    let active = job(&p).map_or_else(|| "inactive".to_string(), |j| j.active);
    let enabled = match &unit {
        None => "not-found",
        Some(_) if disabled(&p) => "disabled",
        Some(_) => "enabled",
    };
    let last_message = (unit.is_some() && active != "active")
        .then(|| last_log_lines(1).pop())
        .flatten();
    ServiceStatus {
        systemd: true,
        unit,
        packaged: false,
        enabled: enabled.into(),
        active,
        last_message,
    }
}

/// The agent's state; an unloaded job reads as inactive, like a stopped unit.
pub fn unit_state() -> Option<UnitState> {
    let p = current().ok()?;
    Some(job(&p).unwrap_or_else(|| UnitState {
        active: "inactive".into(),
        sub: "dead".into(),
        ..UnitState::default()
    }))
}

/// The last `n` non-empty lines of at most the final 64 KiB of `file`.
fn tail(file: &Path, n: usize) -> Vec<String> {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut f) = std::fs::File::open(file) else {
        return Vec::new();
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let mut buf = Vec::new();
    if f.seek(SeekFrom::Start(len.saturating_sub(64 * 1024)))
        .and_then(|_| f.read_to_end(&mut buf))
        .is_err()
    {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines: Vec<String> = text
        .lines()
        .rev()
        .map(|l| lablink_core::printable(l.trim()))
        .filter(|l| !l.is_empty())
        .take(n)
        .collect();
    lines.reverse();
    lines
}

pub fn last_log_lines(n: usize) -> Vec<String> {
    current().map_or_else(|_| Vec::new(), |p| tail(&p.log_path(), n))
}

pub fn explain_down(_socket: &Path) -> Vec<String> {
    let p = match current() {
        Ok(p) => p,
        Err(e) => return vec![e],
    };
    let mut out = Vec::new();
    match job(&p) {
        Some(st) => out.push(format!("agent {} ({})", st.active, st.sub)),
        None => out.push(format!("agent {} is not loaded", p.label)),
    }
    if let Some(line) = tail(&p.log_path(), 1).pop() {
        out.push(format!("its last message: {line}"));
    }
    out.push(format!("details: {}", p.log_path().display()));
    out
}

/// After `app` replaced the installed one: restart this profile's agent if
/// it runs from there, and wait for a daemon of build `commit`.
pub fn restart_onto(app: &Path, commit: &str) -> Result<Vec<String>, String> {
    let p = match current() {
        Ok(p) => p,
        Err(why) => return Ok(vec![format!("launchd not touched: {why}")]),
    };
    if !installed_program(&p).is_some_and(|d| crate::macos_app::is_inside(&d, app)) {
        return Ok(vec![format!("no agent {} runs this app", p.label)]);
    }
    if job(&p).is_none() {
        return Ok(vec![format!("{} is stopped; left stopped", p.label)]);
    }
    control("restart")?;
    let socket = lablink_core::paths::default_socket_path();
    let client = lablink_core::client::Client::new(&socket).with_timeout(Duration::from_secs(2));
    let deadline = Instant::now() + crate::service::READY_TIMEOUT;
    loop {
        let got = client
            .call(&lablink_core::protocol::Request::Ping)
            .ok()
            .and_then(|v| v["git_sha"].as_str().map(str::to_string));
        if got.as_deref() == Some(commit) {
            return Ok(vec![format!("restarted {} on commit {commit}", p.label)]);
        }
        if Instant::now() > deadline {
            return Err(format!(
                "lablinkd of commit {commit} did not answer on {}: {}",
                socket.display(),
                explain_down(&socket).join("; ")
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let pairs: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k: &str| pairs.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone())
    }

    const HOME: &str = "/Users/alice";

    fn isolated() -> Vec<(&'static str, &'static str)> {
        vec![
            ("HOME", HOME),
            (LABEL_VAR, "local.lablink.qual"),
            ("LABLINK_CONFIG", "/q/config.yaml"),
            ("LABLINK_STATE_DIR", "/q/state"),
            ("LABLINK_SOCKET", "/q/d.sock"),
        ]
    }

    #[test]
    fn a_foreign_profile_never_drives_the_normal_agent() {
        let home = Some(Path::new(HOME));
        assert_eq!(resolve(&env(&[("HOME", HOME)]), home).unwrap().label, LABEL);
        // An empty variable is the same as unset.
        assert!(resolve(
            &env(&[("HOME", HOME), ("XDG_CONFIG_HOME", ""), (LABEL_VAR, "")]),
            home
        )
        .is_ok());
        for bad in [
            &[("HOME", "/tmp/x")][..],
            &[][..],
            &[("HOME", HOME), ("LABLINK_CONFIG", "/x/c.yaml")][..],
            &[("HOME", HOME), ("XDG_RUNTIME_DIR", "/run/x")][..],
            &[("HOME", HOME), ("LABLINK_SOCKET", "/x.sock")][..],
        ] {
            assert!(resolve(&env(bad), home).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn an_isolated_agent_carries_exactly_its_three_variables() {
        let p = resolve(&env(&isolated()), Some(Path::new(HOME))).unwrap();
        assert!(p.isolated());
        assert_eq!(
            p.env.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(),
            ISOLATED_VARS
        );
        assert_eq!(
            p.plist_path(),
            Path::new("/Users/alice/Library/LaunchAgents/local.lablink.qual.plist")
        );
        assert!(p
            .log_path()
            .ends_with("Library/Logs/LabLink/local.lablink.qual.log"));
        let t = plist_text(&p, Path::new("/a/lablinkd")).unwrap();
        assert!(t.contains("<key>LABLINK_SOCKET</key><string>/q/d.sock</string>"));
        assert!(!t.contains("LABLINK_LOG</key>"), "{t}");
    }

    #[test]
    fn an_isolated_agent_needs_all_of_it_and_never_touches_the_normal_one() {
        let home = Some(Path::new(HOME));
        for (var, value) in [
            (LABEL_VAR, LABEL),
            (LABEL_VAR, "nodots"),
            (LABEL_VAR, "a..b"),
            (LABEL_VAR, "a.b/c"),
            (LABEL_VAR, "a.-b"),
            ("LABLINK_CONFIG", ""),
            ("LABLINK_STATE_DIR", "relative"),
            ("LABLINK_SOCKET", "/q/../x.sock"),
            ("LABLINK_STATE_DIR", "/Users/alice/.local/state/lablink"),
            ("LABLINK_CONFIG", "/Users/alice/.config/lablink/config.yaml"),
        ] {
            let mut e = isolated();
            e.retain(|(k, _)| *k != var);
            e.push((var, value));
            assert!(resolve(&env(&e), home).is_err(), "{var}={value}");
        }
    }

    #[test]
    fn plist_restarts_only_after_a_crash_and_escapes_paths() {
        let p = resolve(&env(&[("HOME", HOME)]), Some(Path::new(HOME))).unwrap();
        let daemon = Path::new("/opt/a&b/<x>/lablinkd");
        let t = plist_text(&p, daemon).unwrap();
        assert!(t.contains("<string>local.lablink.lablinkd</string>"));
        assert!(t.contains("/opt/a&amp;b/&lt;x&gt;/lablinkd"), "{t}");
        assert!(t.contains("<key>RunAtLoad</key><true/>"));
        assert!(t.contains("<key>SuccessfulExit</key><false/>"));
        assert!(t.contains("Library/Logs/LabLink/lablinkd.log"));
        assert_eq!(plist_program(&t).as_deref(), daemon.to_str());
        for bad in ["relative/lablinkd", "/opt/x\n</string>", "/opt/\u{1b}x"] {
            assert!(plist_text(&p, Path::new(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn an_agent_run_from_an_app_is_associated_with_it() {
        let d = tempfile::tempdir().unwrap();
        let app = d.path().join("LabLink.app/Contents");
        std::fs::create_dir_all(app.join("MacOS")).unwrap();
        std::fs::write(
            app.join("Info.plist"),
            "<plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>local.lablink.LabLink.qual</string></dict></plist>",
        )
        .unwrap();
        let p = resolve(&env(&isolated()), Some(Path::new(HOME))).unwrap();
        let t = plist_text(&p, &app.join("MacOS/lablinkd")).unwrap();
        assert!(t.contains("<key>AssociatedBundleIdentifiers</key>"), "{t}");
        assert!(t.contains("<string>local.lablink.LabLink.qual</string>"));
        assert_eq!(
            plist_program(&t),
            app.join("MacOS/lablinkd").to_str().map(String::from)
        );
        let loose = plist_text(&p, Path::new("/opt/lablinkd")).unwrap();
        assert!(!loose.contains("AssociatedBundleIdentifiers"));
    }

    #[test]
    fn launchctl_print_maps_to_unit_states() {
        let running = "gui/501/x = {\n\tstate = running\n\tpid = 42\n\tendpoints = {\n\t\tstate = other\n\t}\n\tlast exit code = (never exited)\n}\n";
        let s = parse_print(running);
        assert_eq!((s.active.as_str(), s.main_pid), ("active", 42));
        let crashed = parse_print("\tstate = spawn scheduled\n\tlast exit code = 1\n");
        assert_eq!(
            (crashed.sub.as_str(), crashed.exit_status),
            ("auto-restart", Some(1))
        );
        assert_eq!(
            parse_print("state = not running\nlast exit code = 78: EX_CONFIG\n").exit_status,
            Some(78)
        );
        assert_eq!(
            parse_print("state = not running\nlast terminating signal = Killed: 9\n").sub,
            "auto-restart"
        );
        assert_eq!(
            parse_print("state = not running\nlast exit code = 0\n").active,
            "inactive"
        );
        assert_eq!(
            parse_print("state = spawn scheduled\n").active,
            "activating"
        );
    }

    #[test]
    fn a_scheduled_spawn_after_a_clean_exit_is_not_a_stopped_service() {
        let s = parse_print("state = spawn scheduled\nlast exit code = 0\n");
        assert_eq!(s.active, "activating");
    }

    #[test]
    fn disabled_labels_are_read_in_both_spellings() {
        let t = "disabled services = {\n\t\"a.b\" => disabled\n\t\"a.c\" => enabled\n\t\"a.d\" => true\n}";
        assert!(parse_disabled(t, "a.b") && parse_disabled(t, "a.d"));
        assert!(!parse_disabled(t, "a.c") && !parse_disabled(t, "a.e"));
    }

    #[test]
    fn a_held_daemon_lock_blocks_install_and_a_free_one_does_not() {
        use std::os::unix::io::AsRawFd;
        let d = tempfile::tempdir().unwrap();
        assert!(!daemon_lock_held(d.path()), "no lock file: free");
        let f = std::fs::File::create(d.path().join("lablinkd.lock")).unwrap();
        assert!(!daemon_lock_held(d.path()), "nobody holds it: free");
        // SAFETY: flock on a valid descriptor owned by `f`.
        assert_eq!(
            unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        assert!(daemon_lock_held(d.path()), "held by another descriptor");
        drop(f);
        assert!(!daemon_lock_held(d.path()), "released again");
    }

    #[test]
    fn the_log_tail_returns_the_last_lines() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("l.log");
        std::fs::write(&f, "one\ntwo\n\nthree\n\n").unwrap();
        assert_eq!(tail(&f, 2), ["two", "three"]);
        assert!(tail(&d.path().join("none"), 1).is_empty());
    }
}
