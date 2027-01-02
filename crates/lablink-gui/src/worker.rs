//! Background threads. The UI thread never touches the socket or runs ssh:
//! it sends a [`Cmd`], and the answer comes back as an [`Event`] over mpsc
//! followed by `request_repaint()`.

use eframe::egui;
use lablink_core::client::{Client, ClientError};
use lablink_core::model::{
    DeviceDetail, DiscoverReport, DiscoveredHost, HistoryEvent, ResolveResult, StatusReport,
    TrustReport,
};
use lablink_core::protocol::{DeviceChanges, Request};
use lablink_core::ssh::{build_args, run_captured, Mode, OutputMode, Target};
use serde_json::Value;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::time::Duration;

pub const POLL_INTERVAL: Duration = Duration::from_secs(2);
/// Discovery can take about a minute on a large subnet.
const DISCOVER_TIMEOUT: Duration = Duration::from_secs(150);
const RUN_TIMEOUT: Duration = Duration::from_secs(30);
const HISTORY_LIMIT: u32 = 200;

/// A failed request, reduced to what the UI needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fail {
    pub message: String,
    /// The daemon socket is missing or refused the connection.
    pub unavailable: bool,
}

impl Fail {
    fn msg(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            unavailable: false,
        }
    }
}

impl From<ClientError> for Fail {
    fn from(e: ClientError) -> Self {
        Self {
            unavailable: matches!(e, ClientError::Unavailable { .. }),
            message: e.to_string(),
        }
    }
}

/// Result of one remote command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunResult {
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub truncated: bool,
    pub stdout: String,
    pub stderr: String,
    pub duration: Duration,
}

pub enum Cmd {
    Inspect(String),
    History(String),
    Discovered,
    /// Passive discovery, plus a one-time scan of the given approved,
    /// attached network when the person asked for one.
    Discover(Option<String>),
    Apply {
        device: String,
        changes: DeviceChanges,
    },
    Run {
        device: String,
        command: String,
    },
    /// Start tracking a discovered host (only sent from the explicit Adopt click).
    Adopt {
        ip: String,
        name: String,
        label: Option<String>,
        username: Option<String>,
        profile: Option<String>,
        ssh: Option<bool>,
        site: Option<String>,
    },
    /// Every site with its state, evidence and the local detection signals.
    Sites,
    /// Choose the active site by hand (`Some(id)`), or go back to Auto.
    SetSiteMode(Option<String>),
    /// First-run setup (the wizard): config, service, completion, verify.
    Setup(Box<lablink_setup::init::InitOptions>),
    /// Query the systemd user service.
    Service,
    /// `install`, `start`, `stop`, `restart`, `enable` or `disable`.
    ServiceControl(&'static str),
    /// Validate and write config.yaml, then restart the daemon if it runs as a service.
    SaveConfig {
        cfg: Box<lablink_core::Config>,
        expected: Box<lablink_core::Config>,
        path: std::path::PathBuf,
    },
    /// Batch-mode test login, then ask the daemon to re-check the login.
    TestSsh(String),
    /// Scan host keys without pinning anything (the CLI's trust preview).
    TrustPreview(String),
    /// Pin exactly the previewed fingerprints (the CLI's confirmed trust).
    TrustPin {
        device: String,
        confirm: Vec<String>,
        replace: bool,
    },
    /// Remove a device from LabLink (adopted: daemon cache; configured:
    /// config.yaml plus a daemon restart). Never touches the device.
    Remove {
        device: String,
        config: std::path::PathBuf,
    },
    /// Read-only doctor run. `scope` labels the result ("all" or a device).
    Doctor {
        scope: String,
        devices: Vec<String>,
    },
    /// ROS workspace; reports progress while it runs.
    Ros(crate::ros::Cmd),
    /// `lablink update --check`: only reads the latest version number.
    UpdateCheck,
    /// `lablink update --hold` or `--unhold`, then the check again.
    UpdateHold(bool),
}

/// What `lablink update --check` said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateReport {
    pub available: bool,
    /// Updates are held on this machine.
    pub held: bool,
    pub text: String,
}

/// Read the answer of `lablink update --check` (exit 0: up to date, 10: a
/// newer release exists).
fn parse_update(exit: Option<i32>, out: &str, err: &str) -> Result<UpdateReport, String> {
    let available = match exit {
        Some(0) => false,
        Some(lablink_core::exit::STATUS_YELLOW) => true,
        _ => {
            return Err(format!(
            "LabLink could not look for updates. Check your internet connection and try again.{}{}",
            crate::view::DETAILS,
            err.trim()
        ))
        }
    };
    let (notes, lines): (Vec<&str>, Vec<&str>) = out
        .lines()
        .partition(|l| l.starts_with("Note: updates are held"));
    Ok(UpdateReport {
        available,
        held: !notes.is_empty(),
        text: lines.join(" ").trim().to_string(),
    })
}

fn run_update(args: &[&str]) -> Result<lablink_core::ssh::ExecOutput, String> {
    let bin = crate::term::lablink_binary().map_err(|e| {
        format!(
            "The lablink program was not found.{}{e}",
            crate::view::DETAILS
        )
    })?;
    let mut all = vec!["update".to_string()];
    all.extend(args.iter().map(|a| a.to_string()));
    run_captured(
        &bin.to_string_lossy(),
        &all,
        Duration::from_secs(150),
        OutputMode::Capture,
        true,
    )
    .map_err(|e| e.to_string())
}

fn update_check() -> Result<UpdateReport, String> {
    let o = run_update(&["--check"])?;
    parse_update(
        o.exit_code,
        &String::from_utf8_lossy(&o.stdout),
        &String::from_utf8_lossy(&o.stderr),
    )
}

pub enum Event {
    Ros(crate::ros::Event),
    Poll {
        status: Result<StatusReport, Fail>,
        version: Option<String>,
        build_warning: Option<String>,
        files_warning: Option<String>,
    },
    Detail(String, Result<Box<DeviceDetail>, Fail>),
    History(String, Result<Vec<HistoryEvent>, Fail>),
    Discovered(Result<Vec<DiscoveredHost>, Fail>),
    DiscoverDone(Result<DiscoverReport, Fail>),
    Applied(String, Result<(), Fail>),
    Ran(String, Result<RunResult, Fail>),
    /// `(ip, name, the new device's id)`.
    Adopted(String, String, Result<String, Fail>),
    Sites(Result<lablink_core::site::SitesReport, Fail>),
    SiteModeSet(Result<lablink_core::site::SitesReport, Fail>),
    TrustPreview(String, Result<TrustReport, Fail>),
    TrustPinned(String, Result<TrustReport, Fail>),
    Doctor(String, Result<Box<lablink_core::doctor::Report>, Fail>),
    Setup(Vec<lablink_setup::init::Step>),
    Service(lablink_setup::service::ServiceStatus),
    /// A service action; for those that start the daemon, `Ok` only once
    /// it answered a ping.
    ServiceDone(&'static str, Result<String, String>),
    ConfigSaved(Result<String, String>),
    TestSsh(String, Result<RunResult, Fail>),
    /// `(device, summary or error)`.
    Removed(String, Result<String, String>),
    Update(Result<UpdateReport, String>),
}

/// Handle held by the UI.
pub struct Worker {
    cmd_tx: Sender<Cmd>,
    poke_tx: Sender<()>,
}

impl Worker {
    /// Start the poller (status every [`POLL_INTERVAL`]) and the command
    /// dispatcher. Returns the handle and the event receiver.
    pub fn spawn(socket: PathBuf, ctx: egui::Context) -> (Self, Receiver<Event>) {
        let (ev_tx, ev_rx) = mpsc::channel::<Event>();
        let (cmd_tx, cmd_rx) = mpsc::channel::<Cmd>();
        let (poke_tx, poke_rx) = mpsc::channel::<()>();

        {
            let (ev_tx, ctx, socket) = (ev_tx.clone(), ctx.clone(), socket.clone());
            std::thread::spawn(move || {
                let client = Client::new(socket);
                loop {
                    if ev_tx.send(poll_once(&client)).is_err() {
                        break;
                    }
                    ctx.request_repaint();
                    match poke_rx.recv_timeout(POLL_INTERVAL) {
                        Ok(()) => while poke_rx.try_recv().is_ok() {},
                        Err(RecvTimeoutError::Timeout) => {}
                        Err(RecvTimeoutError::Disconnected) => break,
                    }
                }
            });
        }

        // One short-lived thread per command, so a 60 s discovery never
        // blocks an inspect or the status poller.
        std::thread::spawn(move || {
            for cmd in cmd_rx {
                let (ev_tx, ctx, socket) = (ev_tx.clone(), ctx.clone(), socket.clone());
                std::thread::spawn(move || {
                    let cmd = match cmd {
                        Cmd::Ros(c) => return ros(&socket, c, &ev_tx, &ctx),
                        c => c,
                    };
                    let _ = ev_tx.send(execute(&socket, cmd));
                    ctx.request_repaint();
                });
            }
        });

        (Self { cmd_tx, poke_tx }, ev_rx)
    }

    pub fn send(&self, cmd: Cmd) {
        let _ = self.cmd_tx.send(cmd);
    }

    /// Ask the poller to refresh now instead of waiting for the interval.
    pub fn refresh(&self) {
        let _ = self.poke_tx.send(());
    }
}

fn poll_once(client: &Client) -> Event {
    let (version, build_warning, files_warning) = match client.call(&Request::Ping) {
        Ok(v) => (
            Some(parse_version(&v)),
            daemon_build_warning(&v, lablink_core::GIT_SHA),
            files_protocol_warning(&v),
        ),
        Err(e) => {
            return Event::Poll {
                status: Err(e.into()),
                version: None,
                build_warning: None,
                files_warning: None,
            };
        }
    };
    // Every site: the UI filters by the site view it shows.
    let status = client
        .call_typed::<StatusReport>(&Request::Status {
            device: None,
            site: None,
            all: true,
        })
        .map_err(Fail::from);
    Event::Poll {
        status,
        version,
        build_warning,
        files_warning,
    }
}

/// Commands that resolve, pin or trust host keys or start SSH through the
/// daemon: refused against a different daemon build, like the CLI.
fn needs_current_daemon(cmd: &Cmd) -> bool {
    matches!(
        cmd,
        Cmd::Discover(_)
            | Cmd::Apply { .. }
            | Cmd::Run { .. }
            | Cmd::Adopt { .. }
            | Cmd::TestSsh(_)
            | Cmd::TrustPreview(_)
            | Cmd::TrustPin { .. }
            | Cmd::Doctor { .. }
            | Cmd::Remove { .. }
    )
}

fn refused_event(cmd: Cmd, why: String) -> Event {
    let f = Fail::msg(why);
    match cmd {
        Cmd::Discover(_) => Event::DiscoverDone(Err(f)),
        Cmd::Apply { device, .. } => Event::Applied(device, Err(f)),
        Cmd::Run { device, .. } => Event::Ran(device, Err(f)),
        Cmd::Adopt { ip, name, .. } => Event::Adopted(ip, name, Err(f)),
        Cmd::TestSsh(device) => Event::TestSsh(device, Err(f)),
        Cmd::TrustPreview(device) => Event::TrustPreview(device, Err(f)),
        Cmd::TrustPin { device, .. } => Event::TrustPinned(device, Err(f)),
        Cmd::Doctor { scope, .. } => Event::Doctor(scope, Err(f)),
        Cmd::Remove { device, .. } => Event::Removed(device, Err(f.message)),
        _ => unreachable!("only commands in needs_current_daemon are refused"),
    }
}

/// ROS actions send several events. Like every action that starts SSH, they
/// are refused against another daemon build; reading profiles is not.
fn ros(socket: &std::path::Path, cmd: crate::ros::Cmd, tx: &Sender<Event>, ctx: &egui::Context) {
    let send = |e| {
        let _ = tx.send(Event::Ros(e));
        ctx.request_repaint();
    };
    use crate::ros::Cmd as C;
    if !matches!(cmd, C::Load | C::Envs | C::Env(..) | C::UseEnv(_)) {
        if let Some(why) = build_refusal(socket) {
            return send(crate::ros::Event::Done(Err(why)));
        }
    }
    crate::ros::execute(socket, cmd, &send);
}

fn build_refusal(socket: &std::path::Path) -> Option<String> {
    Client::new(socket)
        .with_timeout(Duration::from_secs(1))
        .call(&Request::Ping)
        .ok()
        .and_then(|v| lablink_core::daemon_build_refusal(&v))
}

fn execute(socket: &PathBuf, cmd: Cmd) -> Event {
    if needs_current_daemon(&cmd) {
        if let Some(why) = build_refusal(socket) {
            return refused_event(cmd, why);
        }
    }
    execute_inner(socket, cmd)
}

fn execute_inner(socket: &PathBuf, cmd: Cmd) -> Event {
    let client = Client::new(socket);
    match cmd {
        Cmd::Ros(_) => unreachable!("handled by `ros`"),
        Cmd::UpdateCheck => Event::Update(update_check()),
        Cmd::UpdateHold(on) => {
            let args: &[&str] = if on {
                &["--hold", "--reason", "set in the LabLink app"]
            } else {
                &["--unhold"]
            };
            let r = run_update(args).and_then(|o| {
                if o.exit_code == Some(0) {
                    update_check()
                } else {
                    Err(String::from_utf8_lossy(&o.stderr).trim().to_string())
                }
            });
            Event::Update(r)
        }
        Cmd::Inspect(d) => {
            let r = client
                .call_typed::<DeviceDetail>(&Request::Inspect { device: d.clone() })
                .map(Box::new)
                .map_err(Fail::from);
            Event::Detail(d, r)
        }
        Cmd::History(d) => {
            let req = Request::History {
                device: Some(d.clone()),
                limit: HISTORY_LIMIT,
            };
            let r = client
                .call(&req)
                .map_err(Fail::from)
                .and_then(|v| parse_events(&v));
            Event::History(d, r)
        }
        Cmd::Discovered => {
            let r = client
                .call(&Request::Discovered)
                .map_err(Fail::from)
                .and_then(|v| parse_discovered(&v));
            Event::Discovered(r)
        }
        Cmd::Discover(scan_cidr) => {
            let r = client
                .with_timeout(DISCOVER_TIMEOUT)
                .call_typed::<DiscoverReport>(&Request::Discover { scan_cidr })
                .map_err(Fail::from);
            Event::DiscoverDone(r)
        }
        Cmd::Apply { device, changes } => {
            let r = client
                .call(&Request::Set {
                    device: device.clone(),
                    changes,
                })
                .map(|_| ())
                .map_err(Fail::from);
            Event::Applied(device, r)
        }
        Cmd::Run { device, command } => {
            let r = run_remote(&client, &device, &command);
            Event::Ran(device, r)
        }
        Cmd::Adopt {
            ip,
            name,
            label,
            username,
            profile,
            ssh,
            site,
        } => {
            let r = client
                .call_typed::<lablink_core::model::DeviceStatus>(&Request::Adopt {
                    ip: ip.clone(),
                    name: name.clone(),
                    label,
                    username,
                    profile,
                    ssh,
                    site,
                })
                .map(|s| s.id)
                .map_err(Fail::from);
            Event::Adopted(ip, name, r)
        }
        Cmd::Sites => Event::Sites(client.call_typed(&Request::Sites).map_err(Fail::from)),
        Cmd::SetSiteMode(site) => Event::SiteModeSet(
            client
                .call_typed(&Request::SetSiteMode { site })
                .map_err(Fail::from),
        ),
        Cmd::Setup(opts) => Event::Setup(lablink_setup::init::run(&opts)),
        Cmd::Service => Event::Service(lablink_setup::service::status()),
        Cmd::ServiceControl(action) => {
            Event::ServiceDone(action, lablink_setup::service::run_verified(action, socket))
        }
        Cmd::SaveConfig {
            cfg,
            expected,
            path,
        } => {
            let r = lablink_setup::configfile::update(&path, |current| {
                if current != expected.as_ref() {
                    return Err("Configuration changed since Settings was opened. Reload Settings and apply your changes again.".into());
                }
                *current = *cfg;
                Ok(())
            }).map(|backup| {
                let mut m = format!("saved {}", path.display());
                if let Some(b) = backup {
                    m.push_str(&format!(" (previous file: {})", b.display()));
                }
                format!("{m}; {}", lablink_setup::service::restart_if_active())
            });
            Event::ConfigSaved(r)
        }
        Cmd::Remove { device, config } => {
            let r = lablink_setup::remove::remove_device(&client, &config, &device)
                .map(|r| r.summary());
            Event::Removed(device, r)
        }
        Cmd::TestSsh(device) => {
            let r = run_remote(&client, &device, "true");
            // Refresh identity and login after failures too: a changed key must
            // not leave the card showing a stale VERIFIED result.
            let _ = client.call(&Request::Set {
                device: device.clone(),
                changes: DeviceChanges {
                    recheck: true,
                    ..Default::default()
                },
            });
            Event::TestSsh(device, r)
        }
        Cmd::TrustPreview(device) => {
            let r = client
                .call_typed::<TrustReport>(&Request::Trust {
                    device: device.clone(),
                    confirm: None,
                    replace: false,
                })
                .map_err(Fail::from);
            Event::TrustPreview(device, r)
        }
        Cmd::TrustPin {
            device,
            confirm,
            replace,
        } => {
            let r = client
                .call_typed::<TrustReport>(&Request::Trust {
                    device: device.clone(),
                    confirm: Some(confirm),
                    replace,
                })
                .map_err(Fail::from);
            Event::TrustPinned(device, r)
        }
        Cmd::Doctor { scope, devices } => Event::Doctor(scope, run_doctor(&client, devices)),
    }
}

/// Resolve through the daemon (it refuses identity mismatches and unreachable
/// devices), then run one batch-mode command through the shared OpenSSH wrapper.
fn run_remote(client: &Client, device: &str, command: &str) -> Result<RunResult, Fail> {
    let resolved: ResolveResult = client.call_typed(&Request::Resolve {
        device: device.to_string(),
        batch: true,
    })?;
    let target = Target::from_resolve(&resolved).map_err(Fail::msg)?;
    // Like the doctor: actions only run on a machine whose key is pinned.
    if target.host_key_alias.is_none() {
        return Err(Fail::msg(format!(
            "the host key of '{}' is not pinned yet: check its fingerprint and use Trust first",
            resolved.name
        )));
    }
    let mode = Mode::Exec {
        command: command.to_string(),
        batch: true,
    };
    let args = build_args(&target, &mode, &lablink_core::ssh::automated_session_args());
    let out = run_captured(
        &target.binary,
        &args,
        RUN_TIMEOUT,
        OutputMode::Capture,
        true,
    )
    .map_err(|e| Fail::msg(format!("failed to run {}: {e}", target.binary)))?;
    Ok(RunResult {
        exit_code: out.exit_code,
        signal: out.signal,
        timed_out: out.timed_out,
        truncated: out.stdout_truncated || out.stderr_truncated,
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        duration: out.duration,
    })
}

/// Same config loading as `lablink doctor`; reuses the read-only doctor run.
fn run_doctor(
    client: &Client,
    devices: Vec<String>,
) -> Result<Box<lablink_core::doctor::Report>, Fail> {
    let (checks, availability) =
        lablink_core::doctor::load_config_maps(&lablink_core::paths::default_config_path(), false)
            .map_err(Fail::msg)?;
    let opts = lablink_core::doctor::Options {
        devices,
        timeout: Duration::from_secs(25),
        site: None,
        all: false,
        availability,
        expect: Vec::new(),
        untyped: Some(lablink_core::profile::Profile::GenericLinux),
    };
    lablink_core::doctor::run(client, &checks, &opts)
        .map(Box::new)
        .map_err(|e| match e {
            lablink_core::doctor::DoctorError::Client(c) => Fail::from(c),
            lablink_core::doctor::DoctorError::UnknownDevice(n) => {
                Fail::msg(format!("unknown device '{n}'"))
            }
            lablink_core::doctor::DoctorError::NoDevices => Fail::msg("no devices to check"),
        })
}

pub fn parse_version(v: &Value) -> String {
    let version = v.get("version").and_then(Value::as_str).unwrap_or("?");
    match v
        .get("git_sha")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        Some(sha) => format!("{version} ({})", sha.chars().take(12).collect::<String>()),
        None => version.to_string(),
    }
}

fn daemon_build_warning(v: &Value, client_sha: Option<&str>) -> Option<String> {
    let mismatch = v["version"].as_str() != Some(lablink_core::VERSION)
        || client_sha.is_some_and(|sha| v["git_sha"].as_str() != Some(sha));
    mismatch.then(|| {
        lablink_core::daemon_build_refusal(v).unwrap_or_else(|| {
            "The running daemon is a different or unknown build. Restart lablinkd after upgrading."
                .into()
        })
    })
}

fn files_protocol_warning(v: &Value) -> Option<String> {
    (v["files_protocol_version"].as_u64()
        != Some(lablink_core::protocol::FILES_PROTOCOL_VERSION as u64))
        .then(|| "The running daemon does not support this Files workspace. Start the matching development daemon.".into())
}

/// `History` returns `{"events": [...]}`.
pub fn parse_events(v: &Value) -> Result<Vec<HistoryEvent>, Fail> {
    serde_json::from_value(v.get("events").cloned().unwrap_or(Value::Null))
        .map_err(|e| Fail::msg(format!("unexpected history shape: {e}")))
}

/// `Discovered` returns `{"discovered": [...]}`.
pub fn parse_discovered(v: &Value) -> Result<Vec<DiscoveredHost>, Fail> {
    serde_json::from_value(v.get("discovered").cloned().unwrap_or(Value::Null))
        .map_err(|e| Fail::msg(format!("unexpected discovered shape: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;

    #[test]
    fn history_and_discovered_shapes() {
        let ev = json!({"events":[{"ts_ms":1,"device":"a","kind":"up","message":"m"}]});
        let e = parse_events(&ev).unwrap();
        assert_eq!((e.len(), e[0].kind.as_str()), (1, "up"));
        assert!(parse_events(&json!({})).is_err());
        let d = json!({"discovered":[{"ip":"10.0.0.9","mac":null,"hostname":null,
            "network_name":null,"interface":null,"sources":["arp"],"ssh_port":"open",
            "fingerprints":[],"matched_device":null,"note":null,
            "first_seen_ms_ago":1,"last_seen_ms_ago":1}]});
        assert_eq!(parse_discovered(&d).unwrap()[0].ip, "10.0.0.9");
        assert_eq!(parse_version(&json!({"version":"0.1.0"})), "0.1.0");
        assert_eq!(parse_version(&json!({})), "?");
    }

    #[test]
    fn missing_socket_is_unavailable() {
        let c = Client::new("/nonexistent/lablink.sock");
        match poll_once(&c) {
            Event::Poll {
                status, version, ..
            } => {
                let f = status.unwrap_err();
                assert!(f.unavailable, "{}", f.message);
                assert!(version.is_none());
            }
            _ => panic!("wrong event"),
        }
    }

    #[test]
    fn daemon_error_message_is_passed_through() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("d.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let t = std::thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&s).read_line(&mut line).unwrap();
            assert!(line.contains("\"resolve\""), "{line}");
            (&s).write_all(
                b"{\"ok\":false,\"error\":{\"code\":\"identity_mismatch\",\"message\":\"host key changed\"}}\n",
            )
            .unwrap();
        });
        let err = run_remote(&Client::new(&sock), "jetson-a", "true").unwrap_err();
        t.join().unwrap();
        assert_eq!(err.message, "host key changed");
        assert!(!err.unavailable);
    }

    #[test]
    fn failed_test_ssh_requests_an_immediate_recheck() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("d.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let t = std::thread::spawn(move || {
            for cmd in ["ping", "resolve", "set"] {
                let (s, _) = listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(&s).read_line(&mut line).unwrap();
                let req: Value = serde_json::from_str(&line).unwrap();
                assert_eq!(req["method"], cmd, "{line}");
                let response = if cmd == "ping" {
                    json!({"ok":true,"result":{
                        "version": lablink_core::VERSION,
                        "protocol_version": lablink_core::protocol::PROTOCOL_VERSION,
                        "git_sha": lablink_core::GIT_SHA,
                    }})
                } else if cmd == "resolve" {
                    json!({"ok":false,"error":{"code":"identity_mismatch","message":"host key changed"}})
                } else {
                    assert_eq!(req["params"]["changes"]["recheck"], true, "{line}");
                    json!({"ok":true,"result":{}})
                };
                writeln!(&s, "{response}").unwrap();
            }
        });
        let Event::TestSsh(_, result) = execute(&sock, Cmd::TestSsh("lab/device".into())) else {
            panic!("wrong event");
        };
        assert_eq!(result.unwrap_err().message, "host key changed");
        t.join().unwrap();
    }

    #[test]
    fn stale_settings_cannot_overwrite_a_newer_config() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        let orig = lablink_core::Config::default();
        let mut newer = orig.clone();
        newer.preferences.terminal = Some("xterm".into());
        lablink_setup::configfile::write(&path, &newer).unwrap();
        let mut edit = orig.clone();
        edit.preferences.terminal = Some("konsole".into());
        let event = execute(
            &dir.path().join("missing.sock"),
            Cmd::SaveConfig {
                cfg: Box::new(edit),
                expected: Box::new(orig),
                path: path.clone(),
            },
        );
        let Event::ConfigSaved(result) = event else {
            panic!("wrong event")
        };
        assert!(result.unwrap_err().contains("Reload Settings"));
        assert_eq!(lablink_core::Config::load(&path).unwrap(), newer);
    }

    #[test]
    fn daemon_build_display_warns_about_stale_or_unknown_release_builds() {
        let v = json!({"version":lablink_core::VERSION,"git_sha":"abcdef1234567890"});
        assert_eq!(
            parse_version(&v),
            format!("{} (abcdef123456)", lablink_core::VERSION)
        );
        assert!(daemon_build_warning(&v, Some("abcdef1234567890")).is_none());
        assert!(daemon_build_warning(&v, Some("old-client-sha")).is_some());
        assert!(daemon_build_warning(
            &json!({"version":lablink_core::VERSION}),
            Some("release-sha")
        )
        .is_some());
        assert!(daemon_build_warning(&json!({"version":lablink_core::VERSION}), None).is_none());
        assert!(daemon_build_warning(&json!({"version":"old-version"}), None).is_some());
    }

    #[test]
    fn files_workspace_requires_explicit_daemon_protocol_capability() {
        assert!(files_protocol_warning(&json!({"version":lablink_core::VERSION})).is_some());
        assert!(files_protocol_warning(&json!({"files_protocol_version":0})).is_some());
        assert!(files_protocol_warning(&json!({"files_protocol_version":
            lablink_core::protocol::FILES_PROTOCOL_VERSION}))
        .is_none());
    }

    #[test]
    fn sensitive_commands_are_refused_by_an_older_daemon() {
        assert!(needs_current_daemon(&Cmd::TrustPin {
            device: "d".into(),
            confirm: vec![],
            replace: false
        }));
        assert!(needs_current_daemon(&Cmd::Run {
            device: "d".into(),
            command: "true".into()
        }));
        assert!(!needs_current_daemon(&Cmd::Sites));
        let why =
            lablink_core::daemon_build_refusal(&json!({"version":"0.3.0","protocol_version":1}))
                .unwrap();
        let Event::Ran(d, Err(f)) = refused_event(
            Cmd::Run {
                device: "d".into(),
                command: "true".into(),
            },
            why,
        ) else {
            panic!("expected a refused Ran event");
        };
        assert_eq!(d, "d");
        assert!(
            f.message.contains("running lablinkd is 0.3.0"),
            "{}",
            f.message
        );
        assert!(f.message.contains(if cfg!(target_os = "macos") {
            "lablink install-service"
        } else {
            "systemctl --user restart lablinkd"
        }));
        assert!(!f.unavailable);
    }

    #[test]
    fn update_answers_are_read_and_never_guessed() {
        let up = parse_update(
            Some(0),
            "LabLink 0.4.4 is up to date (latest release: 0.4.4).\n",
            "",
        )
        .unwrap();
        assert!(!up.available && !up.held && up.text.contains("up to date"));
        let new = parse_update(
            Some(10),
            "Note: updates are held on this machine at 0.4.4 (`lablink update` refuses until `--unhold`).\nLabLink 0.4.5 is available (this is 0.4.4).\n",
            "",
        )
        .unwrap();
        assert!(new.available && new.held);
        assert!(new.text.starts_with("LabLink 0.4.5"));
        for exit in [Some(1), Some(2), None] {
            assert!(parse_update(exit, "", "no network")
                .unwrap_err()
                .contains("no network"));
        }
    }
}
