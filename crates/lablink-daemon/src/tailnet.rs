//! Talking to the machines of a tailnet through its own `tailscaled`.
//!
//! Every connection is made by `tailscale nc`, which asks that `tailscaled`
//! to dial. It needs no routes, works with a userspace-mode `tailscaled`, and
//! cannot reach a machine of another tailnet that has the same address.

use crate::state::State;
use crate::tailscale_cli;
use lablink_core::config::TailnetConfig;
use lablink_core::identity::HostKey;
use lablink_core::ssh::{run_captured, OutputMode};
use lablink_core::tailnet::{parse_status, scope, unscoped, Snapshot};
use lablink_core::time::now_ms;
use lablink_discovery::{IcmpOutcome, TcpOutcome};
use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::os::fd::OwnedFd;
use std::os::unix::process::CommandExt;
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How often each `tailscaled` is asked for its peers.
pub const POLL: Duration = Duration::from_secs(15);
/// The next question after one that got no answer, on macOS.
const RETRY: Duration = Duration::from_secs(4);
/// A first packet may wait for a relay (DERP) or a handshake.
const DIAL_TIMEOUT: Duration = Duration::from_secs(6);
const PING_TIMEOUT: Duration = Duration::from_secs(4);
const PROBE_SLOTS: usize = 3;

/// What the last poll said, for skipping probes that cannot succeed.
#[derive(Debug, Clone)]
struct View {
    down: Option<String>,
    /// Peers known to be disconnected, with the reason.
    offline: HashMap<Ipv4Addr, &'static str>,
}

/// The tailnets of one daemon.
#[derive(Clone)]
pub struct Tailnets {
    /// Bounds concurrent probes: every `tailscale` process has a dozen
    /// threads, and they count towards the service's task limit.
    slots: Arc<tokio::sync::Semaphore>,
    nets: Arc<HashMap<u32, TailnetConfig>>,
    views: Arc<Mutex<HashMap<u32, View>>>,
}

/// The arguments after `words` (see [`tailscale_cli`]).
fn args(words: &[String], t: &TailnetConfig, rest: &[&str]) -> Vec<String> {
    words[1..]
        .iter()
        .cloned()
        .chain(t.socket.iter().map(|s| format!("--socket={s}")))
        .chain(rest.iter().map(|s| s.to_string()))
        .collect()
}

/// The ProxyCommand that carries an ssh connection to `ip:port`. Every word
/// is validated (`[A-Za-z0-9_.+/-]`), so no quoting is needed.
pub fn proxy_command(t: &TailnetConfig, ip: Ipv4Addr, port: u16) -> String {
    let mut words = tailscale_cli::last_found(t);
    let rest = args(&words, t, &["nc", &ip.to_string(), &port.to_string()]);
    words.truncate(1);
    words.extend(rest);
    words.join(" ")
}

fn first_line(b: &[u8]) -> Option<String> {
    String::from_utf8_lossy(b)
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(lablink_core::printable)
}

fn stop(mut c: Child) {
    // SAFETY: signals the process group this module created for the child,
    // which has not been waited for yet.
    unsafe { libc::kill(-(c.id() as i32), libc::SIGKILL) };
    let _ = c.wait();
}

impl Tailnets {
    pub fn new(cfg: &[TailnetConfig]) -> Self {
        Self {
            nets: Arc::new(cfg.iter().map(|t| (scope(&t.id), t.clone())).collect()),
            views: Default::default(),
            slots: Arc::new(tokio::sync::Semaphore::new(PROBE_SLOTS)),
        }
    }

    /// The tailnet and real address of a scoped address, or why it cannot be
    /// reached. `None` for ordinary addresses.
    fn route(&self, ip: IpAddr) -> Option<Result<(TailnetConfig, Ipv4Addr), String>> {
        let (s, v4) = unscoped(ip)?;
        let Some(t) = self.nets.get(&s) else {
            return Some(Err("its tailnet is not configured".into()));
        };
        let views = self.views.lock().unwrap_or_else(|p| p.into_inner());
        Some(match views.get(&s) {
            Some(View { down: Some(e), .. }) => Err(format!("{} is down: {e}", t.name)),
            Some(v) if v.offline.contains_key(&v4) => {
                Err(format!("{} in {}", v.offline[&v4], t.name))
            }
            _ => Ok((t.clone(), v4)),
        })
    }

    pub async fn tcp(&self, ip: IpAddr, port: u16) -> Option<TcpOutcome> {
        let (t, v4) = match self.route(ip)? {
            Ok(r) => r,
            Err(e) => return Some(TcpOutcome::Unreachable(e)),
        };
        let _slot = self.slots.acquire().await.ok()?;
        Some(
            tokio::task::spawn_blocking(move || dial_probe(&t, v4, port))
                .await
                .unwrap_or_else(|e| TcpOutcome::Error(e.to_string())),
        )
    }

    /// `tailscale ping`: answered by the peer's `tailscaled`, so it leaves no
    /// trace in the remote sshd log.
    pub async fn ping(&self, ip: IpAddr) -> Option<IcmpOutcome> {
        let (t, v4) = match self.route(ip)? {
            Ok(r) => r,
            Err(e) => return Some(IcmpOutcome::Unreachable(e)),
        };
        let _slot = self.slots.acquire().await.ok()?;
        let out = tokio::task::spawn_blocking(move || {
            let words = tailscale_cli::find(&t).map_err(std::io::Error::other)?;
            let ip = v4.to_string();
            let a = ["ping", "--c=1", "--until-direct=false", "--timeout=3s", &ip];
            let a = args(&words, &t, &a);
            run_captured(&words[0], &a, PING_TIMEOUT, OutputMode::Capture, true)
        })
        .await;
        Some(match out {
            Ok(Ok(o)) => match ping_rtt(&String::from_utf8_lossy(&o.stdout)) {
                Some(rtt) => IcmpOutcome::Reply(rtt),
                None => IcmpOutcome::Timeout,
            },
            _ => IcmpOutcome::Timeout,
        })
    }

    /// `ssh-keyscan` has no ProxyCommand: give it a loopback port that this
    /// process relays into the tailnet for the length of the scan.
    pub async fn keyscan(
        &self,
        keyscan: &str,
        ip: IpAddr,
        port: u16,
    ) -> Option<Result<Vec<HostKey>, String>> {
        let (t, v4) = match self.route(ip)? {
            Ok(r) => r,
            Err(e) => return Some(Err(e)),
        };
        let bin = keyscan.to_string();
        Some(
            tokio::task::spawn_blocking(move || relay_keyscan(&bin, &t, v4, port))
                .await
                .unwrap_or_else(|e| Err(e.to_string())),
        )
    }

    /// Ask one `tailscaled` for its state and peers.
    pub async fn status(&self, id: &str) -> Result<Snapshot, String> {
        let s = scope(id);
        let t = self.nets.get(&s).cloned().ok_or("not configured")?;
        let r = tokio::task::spawn_blocking(move || {
            let words = tailscale_cli::find(&t)?;
            let a = args(&words, &t, &["status", "--json"]);
            let o = run_captured(
                &words[0],
                &a,
                // The app's command starts slowly on a busy Mac.
                Duration::from_secs(if cfg!(target_os = "macos") { 12 } else { 5 }),
                OutputMode::Capture,
                true,
            )
            .map_err(|e| format!("cannot run {}: {e}", t.binary))?;
            if o.timed_out {
                return Err("tailscaled does not answer".to_string());
            }
            parse_status(&String::from_utf8_lossy(&o.stdout))
                .map_err(|e| first_line(&o.stderr).unwrap_or(e))
        })
        .await
        .unwrap_or_else(|e| Err(e.to_string()));
        let view = match &r {
            Err(e) => View {
                down: Some(e.clone()),
                offline: HashMap::new(),
            },
            Ok(n) if n.backend != "Running" => View {
                down: Some(format!("tailscaled is in state {}", n.backend)),
                offline: HashMap::new(),
            },
            // Cut off from the coordination server, the peers' flags are
            // stale while their tunnels may still work: probe everything.
            Ok(n) if !n.self_online => View {
                down: None,
                offline: HashMap::new(),
            },
            Ok(n) => View {
                down: None,
                offline: n
                    .peers
                    .iter()
                    .filter(|p| p.expired || !p.online)
                    .map(|p| {
                        let why = if p.expired { "key expired" } else { "offline" };
                        (p.ip, why)
                    })
                    .collect(),
            },
        };
        self.views
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(s, view);
        r
    }
}

/// `pong from pc (100.64.0.1) via DERP(ord) in 45ms`
fn ping_rtt(out: &str) -> Option<Duration> {
    let l = out.lines().find(|l| l.starts_with("pong "))?;
    let v = l.rsplit(" in ").next()?.trim();
    let (num, unit) = v.split_at(v.find(|c: char| c.is_ascii_alphabetic() || c == 'µ')?);
    let n: f64 = num.parse().ok()?;
    let secs = match unit {
        "s" => n,
        "ms" => n / 1e3,
        _ => n / 1e6,
    };
    Duration::try_from_secs_f64(secs).ok()
}

/// Open the port through the tailnet and wait for the server's first bytes.
/// `tailscale nc` reports nothing on success, so a server that accepts and
/// stays silent counts as not answering (sshd always speaks first).
fn dial_probe(t: &TailnetConfig, ip: Ipv4Addr, port: u16) -> TcpOutcome {
    let start = Instant::now();
    let words = match tailscale_cli::find(t) {
        Ok(w) => w,
        Err(e) => return TcpOutcome::Error(e),
    };
    let child = lablink_core::program::command(&words[0]).and_then(|mut c| {
        let dial = ["nc", &ip.to_string(), &port.to_string()];
        c.args(args(&words, t, &dial))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()
    });
    let mut child = match child {
        Ok(c) => c,
        Err(e) => return TcpOutcome::Error(format!("cannot run {}: {e}", t.binary)),
    };
    let (mut out, mut err) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut b = [0u8; 64];
        let got = matches!(out.read(&mut b), Ok(n) if n > 0);
        let _ = tx.send(got);
    });
    let got = rx.recv_timeout(DIAL_TIMEOUT);
    let rtt = start.elapsed();
    if got == Ok(false) {
        // It closed its output: let it finish explaining why.
        for _ in 0..25 {
            if !matches!(child.try_wait(), Ok(None)) {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    stop(child);
    match got {
        Ok(true) => TcpOutcome::Open(rtt),
        Ok(false) => {
            let mut e = Vec::new();
            let _ = err.by_ref().take(4096).read_to_end(&mut e);
            let e = first_line(&e).unwrap_or_else(|| "connection closed".into());
            if e.contains("refused") {
                TcpOutcome::Refused(rtt)
            } else if e.contains("timed out") || e.contains("timeout") || e.contains("deadline") {
                TcpOutcome::Timeout
            } else {
                TcpOutcome::Unreachable(e)
            }
        }
        Err(_) => TcpOutcome::Timeout,
    }
}

fn relay_keyscan(
    keyscan: &str,
    t: &TailnetConfig,
    ip: Ipv4Addr,
    port: u16,
) -> Result<Vec<HostKey>, String> {
    let fail = |e: std::io::Error| format!("cannot relay ssh-keyscan: {e}");
    let words = tailscale_cli::find(t)?;
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(fail)?;
    l.set_nonblocking(true).map_err(fail)?;
    let local = l.local_addr().map_err(fail)?.port();
    let done = AtomicBool::new(false);
    let out = std::thread::scope(|s| {
        s.spawn(|| {
            let mut kids: Vec<Child> = Vec::new();
            while !done.load(Ordering::Relaxed) {
                match l.accept() {
                    // One connection per key type; more are not ssh-keyscan's.
                    Ok((c, _)) if kids.len() < 8 => {
                        let spawned = c
                            .set_nonblocking(false)
                            .and_then(|()| c.try_clone())
                            .and_then(|c2| {
                                let dial = ["nc", &ip.to_string(), &port.to_string()];
                                lablink_core::program::command(&words[0])?
                                    .args(args(&words, t, &dial))
                                    .stdin(Stdio::from(OwnedFd::from(c2)))
                                    .stdout(Stdio::from(OwnedFd::from(c)))
                                    .stderr(Stdio::null())
                                    .process_group(0)
                                    .spawn()
                            });
                        kids.extend(spawned);
                    }
                    Ok(_) => {}
                    Err(_) => std::thread::sleep(Duration::from_millis(20)),
                }
            }
            kids.into_iter().for_each(stop);
        });
        let a: Vec<String> = [
            "-T",
            "6",
            "-p",
            &local.to_string(),
            "-t",
            "ed25519,ecdsa,rsa",
            "127.0.0.1",
        ]
        .map(String::from)
        .into();
        let r = run_captured(
            keyscan,
            &a,
            Duration::from_secs(12),
            OutputMode::Capture,
            true,
        );
        done.store(true, Ordering::Relaxed);
        r
    })
    .map_err(|e| format!("cannot run ssh-keyscan: {e}"))?;
    let keys = lablink_core::ssh::parse_keyscan_output(&String::from_utf8_lossy(&out.stdout));
    if keys.is_empty() {
        Err("no host keys returned".into())
    } else {
        Ok(keys)
    }
}

/// Follow one tailnet: one task each, so a hung or logged-out `tailscaled`
/// never delays another tailnet or any other device.
pub async fn follow(state: Arc<State>, id: String) {
    let interval = if state.cfg.daemon.check_interval_s < 5 {
        Duration::from_secs(1) // test configurations
    } else {
        POLL
    };
    loop {
        let r = state.prober.tailnet_status(&id).await;
        // macOS runs one command per question, so one can fail on its own.
        let wait = match &r {
            Err(_) if cfg!(target_os = "macos") => interval.min(RETRY),
            _ => interval,
        };
        let (new, wake) = state.reg().apply_tailnet(&id, r, now_ms());
        for n in new {
            state.tracker.spawn(crate::monitor::run(state.clone(), n));
        }
        state.wake_many(wake);
        state.after_update();
        tokio::select! {
            _ = state.cancel.cancelled() => break,
            _ = tokio::time::sleep(wait) => {}
            _ = state.tailnet_wake.notified() => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ping_output() {
        assert_eq!(
            ping_rtt("pong from pc (100.64.0.1) via DERP(ord) in 45ms\n"),
            Some(Duration::from_millis(45))
        );
        assert_eq!(
            ping_rtt("pong from pc (100.64.0.1) via [2606::1]:41641 in 1.5s"),
            Some(Duration::from_millis(1500))
        );
        assert_eq!(ping_rtt("ping \"100.64.0.1\" timed out\nno reply"), None);
    }

    fn fake_tailscale(dir: &std::path::Path, body: &str) -> TailnetConfig {
        use std::os::unix::fs::PermissionsExt;
        let p = dir.join("tailscale");
        let _ = std::fs::remove_file(&p); // of an earlier call

        lablink_core::program::write_executable(&p, format!("#!/bin/sh\n{body}\n"), 0o700).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        TailnetConfig {
            id: "lab".into(),
            name: "Lab".into(),
            socket: Some("/run/x/s.sock".into()),
            binary: p.display().to_string(),
            usernames: vec![],
        }
    }

    #[test]
    fn dial_outcomes() {
        let d = tempfile::tempdir().unwrap();
        let ip = "100.64.0.1".parse().unwrap();
        let t = fake_tailscale(d.path(), "echo SSH-2.0-x; sleep 30");
        assert!(matches!(dial_probe(&t, ip, 22), TcpOutcome::Open(_)));
        let t = fake_tailscale(d.path(), "echo 'dial: connection was refused' >&2; exit 1");
        assert!(matches!(dial_probe(&t, ip, 22), TcpOutcome::Refused(_)));
        let t = fake_tailscale(d.path(), "echo 'context deadline exceeded' >&2; exit 1");
        assert_eq!(dial_probe(&t, ip, 22), TcpOutcome::Timeout);
        assert!(proxy_command(&t, ip, 22).ends_with(" --socket=/run/x/s.sock nc 100.64.0.1 22"));
    }

    #[tokio::test]
    async fn a_dead_tailnet_fails_fast_and_alone() {
        let d = tempfile::tempdir().unwrap();
        let bad = fake_tailscale(
            d.path(),
            "echo 'failed to connect to local tailscaled' >&2; exit 1",
        );
        let n = Tailnets::new(std::slice::from_ref(&bad));
        assert!(n
            .status("lab")
            .await
            .unwrap_err()
            .contains("failed to connect"));
        let a = lablink_core::tailnet::scoped("lab", "100.64.0.1".parse().unwrap());
        let t0 = Instant::now();
        assert!(
            matches!(n.tcp(a, 22).await, Some(TcpOutcome::Unreachable(e)) if e.contains("Lab is down"))
        );
        assert!(t0.elapsed() < Duration::from_secs(1));
        assert!(n.tcp("100.64.0.1".parse().unwrap(), 22).await.is_none());
    }
}
