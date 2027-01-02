//! ROS Connect: finds out why this computer and a robot cannot exchange
//! ROS 2 messages, and builds an environment in which they can.
//!
//! Agentless. The robot side is fixed scripts over the doctor's pinned-key
//! SSH path; this computer needs no ROS installation (a container can stand
//! in). A connection is only ever called connected after messages of
//! LabLink's own arrived in both directions ([`probe`]); SSH, ping and an
//! installed ROS prove nothing. Changes stay inside LabLink's own state
//! directory unless the user allowed more ([`plan::Permission`]), and are
//! undone when they do not lead to a verified connection ([`engine`]).

pub mod dds;
pub mod diagnose;
pub mod engine;
pub mod env;
pub mod helper;
pub mod inspect;
pub mod keys;
#[cfg(target_os = "macos")]
pub mod mac;
pub mod managed;
pub mod monitor;
pub mod netprobe;
pub mod plan;
pub mod probe;
pub mod redact;
pub mod relay;
pub mod script;
pub mod spec;
pub mod store;
pub mod transport;

pub use lablink_core::doctor::RemoteError;

use lablink_core::client::{Client, ClientError};
use lablink_core::model::ResolveResult;
use lablink_core::protocol::Request;
use lablink_core::ssh::{run_captured, OutputMode};
use std::time::Duration;

/// Runs a script on a machine and returns its stdout. The production
/// implementations are [`SshRemote`] and [`LocalHost`]; tests use fakes.
pub trait Remote: Sync {
    fn run(&self, device: &str, script: &str, timeout: Duration) -> Result<String, RemoteError>;
    /// True when this remote is the local Linux host and can run native
    /// in-process Rust helpers (such as [`netprobe::run_native`]) directly.
    fn is_local_native(&self) -> bool {
        false
    }
    /// What [`script::INSPECT`] would print, where no script can.
    fn inspect(&self, _peer: Option<std::net::Ipv4Addr>) -> Option<String> {
        None
    }
    /// The directory a ROS environment of LabLink's own would be in, where it
    /// can install one ([`managed`]).
    fn managed_prefix(&self, _distro: &str) -> Option<String> {
        None
    }
    /// From now on scripts run in this container on that machine; `None`: on
    /// the machine itself.
    fn enter(&self, _container: Option<&script::Container>) {}
}

/// Ask the daemon where `device` is. Refused, with the daemon's own error,
/// when it is unknown, ambiguous, not located or its identity does not match.
pub fn locate(client: &Client, device: &str) -> Result<engine::Located, ClientError> {
    let r: ResolveResult = client.call_typed(&Request::Resolve {
        device: device.to_string(),
        batch: true,
    })?;
    // A connection belongs to one device: under the name of one it would be
    // checked at the address of the other.
    if let Some(asked) = &r.fallback_for {
        return Err(ClientError::Protocol(format!(
            "'{asked}' does not answer at its own address; the same machine is reachable as '{0}', use that name (`lablink ros connect {0}`)",
            r.id
        )));
    }
    let host = pinned_keys(&r);
    Ok(engine::Located {
        host,
        id: if r.id.is_empty() { r.name } else { r.id },
        ip: r.ip.parse().ok(),
        // A tailnet has a proxy too, but its address may be a real one.
        via_gateway: r.proxy_command.is_some() && r.network_path.is_none(),
    })
}

/// Why a relay with commands is not started: see [`same_host`].
pub const OTHER_HOST: &str = "this is not the computer that what may be sent was permitted for (its host key is another one): name it again with `lablink ros connect DEVICE --send TOPIC`, or `--send none`";

/// Fingerprints of the host keys that are pinned for `device`. Empty when they
/// cannot be told.
pub fn host_keys(client: &Client, device: &str) -> Vec<String> {
    let r: Result<ResolveResult, _> = client.call_typed(&Request::Resolve {
        device: device.to_string(),
        batch: true,
    });
    r.map(|r| pinned_keys(&r)).unwrap_or_default()
}

fn pinned_keys(r: &ResolveResult) -> Vec<String> {
    let (Some(alias), Some(file)) = (&r.host_key_alias, &r.known_hosts_file) else {
        return vec![];
    };
    let text = std::fs::read_to_string(file).unwrap_or_default();
    let mut v: Vec<String> = text
        .lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            let (name, kind, blob) = (w.next()?, w.next()?, w.next()?);
            (name.split(',').any(|n| n == alias))
                .then(|| lablink_core::ssh::fingerprint_of_blob(kind, blob).ok())?
        })
        .collect();
    v.sort();
    v.dedup();
    v
}

/// Every key that is pinned now was pinned then. A key that came later can be
/// another computer's, also beside the old ones.
pub fn same_host(then: &[String], now: &[String]) -> bool {
    !now.is_empty() && now.iter().all(|k| then.contains(k))
}

/// Tell the daemon that a connection changed. When it is a relay, wait until
/// the daemon runs it; `Err` says why it does not (yet). Then `ros2` here is
/// told about the robot, so that the first question already has an answer.
pub fn refresh_daemon(client: &Client, store: &store::Store, device: &str) -> Result<(), String> {
    client
        .call(&Request::RosRefresh)
        .map_err(|e| e.to_string())?;
    let Some(p) = store.load(device)? else {
        return Ok(());
    };
    if p.relay().is_none() {
        engine::learn_graph(&LocalHost, store, &p);
        return Ok(());
    }
    let t = std::time::Instant::now();
    while t.elapsed() < Duration::from_secs(30) {
        if store.relay_up(&p, lablink_core::time::now_ms()) {
            engine::learn_graph(&LocalHost, store, &p);
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let e = store.relay_status(device).and_then(|s| s.error);
    Err(format!(
        "the daemon has not started the relay yet{}",
        e.map(|e| format!(": {e}")).unwrap_or_default()
    ))
}

/// Runs scripts through the daemon-resolved, pinned-key SSH path.
pub struct SshRemote<'a> {
    pub client: &'a Client,
    inside: std::sync::Mutex<Option<script::Container>>,
}

impl<'a> SshRemote<'a> {
    pub fn new(client: &'a Client) -> SshRemote<'a> {
        SshRemote {
            client,
            inside: Default::default(),
        }
    }
}

impl Remote for SshRemote<'_> {
    fn run(&self, device: &str, script: &str, timeout: Duration) -> Result<String, RemoteError> {
        let inside = self
            .inside
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let script = match &inside {
            Some(c) => &c.wrap(script),
            None => script,
        };
        lablink_core::doctor::run_pinned_script(self.client, device, script, timeout)
    }

    fn enter(&self, container: Option<&script::Container>) {
        *self.inside.lock().unwrap_or_else(|p| p.into_inner()) = container.cloned();
    }
}

const TIMEOUT: &str = "command -v timeout >/dev/null 2>&1 || timeout() { while :; do case $1 in -k) shift 2 ;; -*) shift ;; *) break ;; esac; done; shift; \"$@\"; }\n";

/// Runs scripts on this computer (the device name is ignored).
pub struct LocalHost;

impl Remote for LocalHost {
    fn is_local_native(&self) -> bool {
        cfg!(any(target_os = "linux", target_os = "macos"))
    }

    #[cfg(target_os = "macos")]
    fn inspect(&self, peer: Option<std::net::Ipv4Addr>) -> Option<String> {
        Some(mac::inspect(peer))
    }

    fn managed_prefix(&self, distro: &str) -> Option<String> {
        (managed::supported() && managed::distros().any(|d| d == distro)).then(|| {
            managed::Home::default()
                .prefix(distro)
                .display()
                .to_string()
        })
    }

    fn run(&self, _: &str, script: &str, timeout: Duration) -> Result<String, RemoteError> {
        // `timeout` came with macOS 27; without it the limit below holds.
        let script = if cfg!(target_os = "macos") {
            &format!("{TIMEOUT}{script}")
        } else {
            script
        };
        // In a process group of its own, so that a time limit stops all of
        // it and the inspection can tell itself from your nodes.
        let args = ["-c", script].map(String::from);
        let out = run_captured("sh", &args, timeout, OutputMode::Capture, true)
            .map_err(|e| RemoteError::Failed(format!("cannot run a local script: {e}")))?;
        if out.timed_out {
            return Err(RemoteError::TimedOut(format!(
                "a local step timed out after {}s",
                timeout.as_secs()
            )));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }
}
