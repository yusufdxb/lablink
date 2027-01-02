//! The daemon's view of the outside world, behind a trait so that every
//! network interaction can be replaced by a deterministic fake in tests.

use lablink_core::identity::HostKey;
use lablink_core::ssh::{Mode, OutputMode, Target};
use lablink_discovery::{IcmpOutcome, Snapshot, TcpOutcome};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Outcome of a BatchMode SSH login attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthOutcome {
    /// Login worked; `hostname` is the remote `hostname` output.
    Ok { hostname: Option<String> },
    /// The server rejected us.
    Rejected { password_only: bool, detail: String },
    /// The server presented a host key that does not match the pin.
    HostKeyChanged,
    /// Could not decide (network, host key, timeout).
    Error(String),
}

/// Captured result of a remote command.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecOutcome {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
}

/// Everything the daemon does on the network.
pub trait Prober: Send + Sync + 'static {
    fn tcp(&self, addr: SocketAddr, timeout: Duration) -> BoxFut<'_, TcpOutcome>;
    fn icmp(&self, ip: IpAddr, timeout: Duration) -> BoxFut<'_, IcmpOutcome>;
    /// Host keys offered by the SSH server at `ip:port` (via `ssh-keyscan`).
    fn keyscan(
        &self,
        ip: IpAddr,
        port: u16,
        timeout: Duration,
    ) -> BoxFut<'_, Result<Vec<HostKey>, String>>;
    /// Keys the user's own `~/.ssh/known_hosts` already trusts for any of `hosts`.
    fn user_known_keys(&self, hosts: Vec<String>) -> BoxFut<'_, Vec<HostKey>>;
    /// Non-interactive login check.
    fn auth(&self, target: Target, timeout: Duration) -> BoxFut<'_, AuthOutcome>;
    /// Does the host hold the pinned key? No credentials are offered
    /// (`Mode::KeyProof`).
    fn key_proof(
        &self,
        target: Target,
        timeout: Duration,
    ) -> BoxFut<'_, lablink_core::ssh::KeyProof>;
    /// Resolve a hostname (`.local` via mDNS when enabled).
    fn resolve(&self, host: String, timeout: Duration) -> BoxFut<'_, Vec<IpAddr>>;
    /// Run a command on a verified device (service checks), BatchMode.
    fn exec(&self, target: Target, command: String, timeout: Duration) -> BoxFut<'_, ExecOutcome>;
    /// Interfaces and neighbor table.
    fn net_snapshot(&self) -> BoxFut<'_, Option<Snapshot>>;
    /// State and machines of the configured tailnet `id`.
    fn tailnet_status(
        &self,
        id: &str,
    ) -> BoxFut<'_, Result<lablink_core::tailnet::Snapshot, String>>;
}

/// The production implementation.
pub struct RealProber {
    pub keyscan_binary: String,
    pub keygen_binary: String,
    pub user_known_hosts: std::path::PathBuf,
    pub mdns: Option<Arc<lablink_discovery::mdns::Mdns>>,
    /// Bounds concurrent OpenSSH subprocesses.
    pub ssh_slots: Arc<tokio::sync::Semaphore>,
    /// `ssh.reuse_control_master`: false forces fresh connections (ControlPath=none).
    pub reuse_control_master: bool,
    /// Addresses of these networks are dialled through their `tailscaled`.
    pub tailnets: crate::tailnet::Tailnets,
}

impl Prober for RealProber {
    fn tcp(&self, addr: SocketAddr, timeout: Duration) -> BoxFut<'_, TcpOutcome> {
        Box::pin(async move {
            match self.tailnets.tcp(addr.ip(), addr.port()).await {
                Some(r) => r,
                None => lablink_discovery::tcp_probe(addr, timeout).await,
            }
        })
    }

    fn icmp(&self, ip: IpAddr, timeout: Duration) -> BoxFut<'_, IcmpOutcome> {
        Box::pin(async move {
            match self.tailnets.ping(ip).await {
                Some(r) => r,
                None => lablink_discovery::icmp_echo(ip, timeout).await,
            }
        })
    }

    fn tailnet_status(
        &self,
        id: &str,
    ) -> BoxFut<'_, Result<lablink_core::tailnet::Snapshot, String>> {
        let id = id.to_string();
        Box::pin(async move { self.tailnets.status(&id).await })
    }

    fn keyscan(
        &self,
        ip: IpAddr,
        port: u16,
        timeout: Duration,
    ) -> BoxFut<'_, Result<Vec<HostKey>, String>> {
        Box::pin(async move {
            let _slot = self.ssh_slots.acquire().await.map_err(|e| e.to_string())?;
            if let Some(r) = self.tailnets.keyscan(&self.keyscan_binary, ip, port).await {
                return r;
            }
            let bin = self.keyscan_binary.clone();
            let secs = timeout.as_secs().max(1).to_string();
            let args = vec![
                "-T".to_string(),
                secs,
                "-p".to_string(),
                port.to_string(),
                "-t".to_string(),
                "ed25519,ecdsa,rsa".to_string(),
                ip.to_string(),
            ];
            let (out, keys) = tokio::task::spawn_blocking(move || {
                complete_scan(|| {
                    lablink_core::ssh::run_captured(
                        &bin,
                        &args,
                        timeout + Duration::from_secs(2),
                        OutputMode::Capture,
                        true,
                    )
                })
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| format!("cannot run ssh-keyscan: {e}"))?;
            if keys.is_empty() {
                Err(if out.timed_out {
                    "ssh-keyscan timed out".into()
                } else {
                    "no host keys returned".into()
                })
            } else {
                Ok(keys)
            }
        })
    }

    fn user_known_keys(&self, hosts: Vec<String>) -> BoxFut<'_, Vec<HostKey>> {
        Box::pin(async move {
            if !self.user_known_hosts.exists() {
                return Vec::new();
            }
            // Entries in this file can pin keys, so one that another user
            // could have written is not read.
            if let Some(why) = lablink_core::paths::writable_by_others(&self.user_known_hosts) {
                static WARNED: std::sync::Once = std::sync::Once::new();
                WARNED.call_once(|| {
                    tracing::warn!("not reading {}: {why}", self.user_known_hosts.display())
                });
                return Vec::new();
            }
            let bin = self.keygen_binary.clone();
            let file = self.user_known_hosts.clone();
            tokio::task::spawn_blocking(move || {
                let mut keys = Vec::new();
                for h in hosts {
                    let args = vec![
                        "-F".to_string(),
                        h,
                        "-f".to_string(),
                        file.display().to_string(),
                    ];
                    if let Ok(o) = lablink_core::ssh::run_captured(
                        &bin,
                        &args,
                        Duration::from_secs(5),
                        OutputMode::Capture,
                        true,
                    ) {
                        keys.extend(lablink_core::ssh::parse_known_hosts_lines(
                            &String::from_utf8_lossy(&o.stdout),
                        ));
                    }
                }
                keys.sort();
                keys.dedup();
                keys
            })
            .await
            .unwrap_or_default()
        })
    }

    fn key_proof(
        &self,
        target: Target,
        timeout: Duration,
    ) -> BoxFut<'_, lablink_core::ssh::KeyProof> {
        use lablink_core::ssh::KeyProof;
        Box::pin(async move {
            let Ok(_slot) = self.ssh_slots.acquire().await else {
                return KeyProof::Inconclusive("shutting down".into());
            };
            match tokio::task::spawn_blocking(move || {
                lablink_core::ssh::prove_host_key(&target, timeout)
            })
            .await
            {
                Ok(p) => p,
                Err(e) => KeyProof::Inconclusive(e.to_string()),
            }
        })
    }

    fn auth(&self, target: Target, timeout: Duration) -> BoxFut<'_, AuthOutcome> {
        let target = self.no_mux_unless_allowed(target);
        Box::pin(async move {
            let Ok(_slot) = self.ssh_slots.acquire().await else {
                return AuthOutcome::Error("shutting down".into());
            };
            let args = lablink_core::ssh::build_args(&target, &Mode::AuthProbe, &[]);
            let bin = target.binary.clone();
            let res = tokio::task::spawn_blocking(move || {
                lablink_core::ssh::run_captured(&bin, &args, timeout, OutputMode::Capture, true)
            })
            .await;
            match res {
                Ok(Ok(o)) if o.exit_code == Some(0) => {
                    let h = String::from_utf8_lossy(&o.stdout)
                        .lines()
                        .next()
                        .map(|s| s.trim().to_string());
                    AuthOutcome::Ok {
                        hostname: h.filter(|s| !s.is_empty() && s.len() <= 253),
                    }
                }
                Ok(Ok(o)) if o.timed_out => AuthOutcome::Error("ssh login check timed out".into()),
                Ok(Ok(o)) => {
                    match lablink_core::ssh::classify_ssh_failure(&String::from_utf8_lossy(
                        &o.stderr,
                    )) {
                        f @ lablink_core::ssh::SshFailure::AuthFailed { password_only } => {
                            AuthOutcome::Rejected {
                                password_only,
                                detail: f.describe(),
                            }
                        }
                        lablink_core::ssh::SshFailure::HostKeyChanged => {
                            AuthOutcome::HostKeyChanged
                        }
                        f => AuthOutcome::Error(f.describe()),
                    }
                }
                Ok(Err(e)) => AuthOutcome::Error(format!("cannot run ssh: {e}")),
                Err(e) => AuthOutcome::Error(e.to_string()),
            }
        })
    }

    fn resolve(&self, host: String, timeout: Duration) -> BoxFut<'_, Vec<IpAddr>> {
        Box::pin(async move {
            let lower = host.trim_end_matches('.').to_ascii_lowercase();
            if lower.ends_with(".local") {
                if let Some(m) = &self.mdns {
                    let v = m.resolve(&lower, timeout).await;
                    if !v.is_empty() {
                        return v;
                    }
                }
            }
            lablink_discovery::probe::resolve_host(&lower, timeout).await
        })
    }

    fn exec(&self, target: Target, command: String, timeout: Duration) -> BoxFut<'_, ExecOutcome> {
        let target = self.no_mux_unless_allowed(target);
        Box::pin(async move {
            let Ok(_slot) = self.ssh_slots.acquire().await else {
                return ExecOutcome::default();
            };
            let mut args = lablink_core::ssh::build_args(
                &target,
                &Mode::Exec {
                    command,
                    batch: true,
                },
                &lablink_core::ssh::automated_session_args(),
            );
            // Like the auth probe: reuse a user ControlMaster, never create one.
            args.splice(0..0, ["-o".to_string(), "ControlMaster=no".to_string()]);
            let bin = target.binary.clone();
            match tokio::task::spawn_blocking(move || {
                lablink_core::ssh::run_captured(&bin, &args, timeout, OutputMode::Capture, true)
            })
            .await
            {
                Ok(Ok(o)) => ExecOutcome {
                    exit_code: o.exit_code,
                    stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
                    stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
                    timed_out: o.timed_out,
                },
                _ => ExecOutcome {
                    exit_code: Some(255),
                    stderr: "cannot run ssh".into(),
                    ..Default::default()
                },
            }
        })
    }

    fn net_snapshot(&self) -> BoxFut<'_, Option<Snapshot>> {
        Box::pin(async move {
            match lablink_discovery::netlink::snapshot_async(Duration::from_secs(3)).await {
                Ok(s) => Some(s),
                Err(e) => {
                    tracing::warn!(error = %e, "netlink snapshot failed");
                    None
                }
            }
        })
    }
}

impl RealProber {
    fn no_mux_unless_allowed(&self, mut target: Target) -> Target {
        if !self.reuse_control_master {
            target.options.insert("ControlPath".into(), "none".into());
        }
        target
    }
}

/// `ssh-keyscan` asks for each key type over a connection of its own, and a
/// busy server closes some of them. The rest looks like a machine without
/// the pinned key, so such a scan is repeated (at most twice). Keys of
/// different scans are never mixed.
fn complete_scan(
    mut scan: impl FnMut() -> std::io::Result<lablink_core::ssh::ExecOutput>,
) -> std::io::Result<(lablink_core::ssh::ExecOutput, Vec<HostKey>)> {
    let mut best: Option<(lablink_core::ssh::ExecOutput, Vec<HostKey>)> = None;
    for n in 1..=3 {
        let out = scan()?;
        let keys = lablink_core::ssh::parse_keyscan_output(&String::from_utf8_lossy(&out.stdout));
        let err = String::from_utf8_lossy(&out.stderr);
        let partial = !keys.is_empty()
            && err.lines().any(|l| {
                l.contains("Connection closed by remote host")
                    || l.contains("Connection reset by peer")
            });
        if best.as_ref().is_none_or(|(_, b)| keys.len() > b.len()) {
            best = Some((out, keys));
        }
        if !partial || n == 3 {
            break;
        }
        std::thread::sleep(lablink_core::ssh::next_try(n));
    }
    Ok(best.expect("at least one scan"))
}

#[cfg(test)]
mod scan_tests {
    use super::*;

    fn out(stdout: &str, stderr: &str) -> lablink_core::ssh::ExecOutput {
        lablink_core::ssh::ExecOutput {
            exit_code: Some(0),
            signal: None,
            stdout: stdout.into(),
            stderr: stderr.into(),
            stdout_truncated: false,
            stderr_truncated: false,
            duration: Duration::ZERO,
            timed_out: false,
        }
    }

    #[test]
    fn a_scan_the_server_cut_short_is_repeated_and_never_mixed() {
        const ED: &str =
            "h ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJjJdPZmyZPCnaXLkxqG1pqYyIYWYwLyqG3H8nD1Rr0c\n";
        assert_eq!(lablink_core::ssh::parse_keyscan_output(ED).len(), 1);
        let closed = "10.0.0.1: Connection closed by remote host\n";
        let mut n = 0;
        let r = complete_scan(|| {
            n += 1;
            Ok(if n == 1 { out(ED, closed) } else { out(ED, "") })
        });
        assert_eq!((r.unwrap().1.len(), n), (1, 2));
        // A complete scan, or a machine that closes everything: once.
        for (o, e) in [(ED, ""), ("", closed)] {
            let mut n = 0;
            complete_scan(|| {
                n += 1;
                Ok(out(o, e))
            })
            .unwrap();
            assert_eq!(n, 1);
        }
        let mut n = 0;
        complete_scan(|| {
            n += 1;
            Ok(out(ED, closed))
        })
        .unwrap();
        assert_eq!(n, 3, "bounded");
    }
}
