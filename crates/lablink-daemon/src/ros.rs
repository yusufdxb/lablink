//! Watches the ROS connections the user made ([`lablink_ros`]). Without a
//! stored connection this task wakes once a minute to read an absent
//! directory, and nothing ROS-related ever runs.
//!
//! Checks run one at a time on a thread of their own: they take seconds,
//! and the daemon must stay responsive and able to stop.

use crate::relay::Relays;
use crate::state::State;
use lablink_core::client::Client;
use lablink_core::model::{AuthState, DeviceStatus, IdentityState, NetworkState};
use lablink_core::time::now_ms;
use lablink_ros::engine::{Engine, Outcome};
use lablink_ros::monitor;
use lablink_ros::plan::Permission;
use lablink_ros::relay::SshRelay;
use lablink_ros::store::{State as RosState, Store};
use lablink_ros::{locate, LocalHost, SshRemote};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const IDLE: Duration = Duration::from_secs(60);
const ACTIVE: Duration = Duration::from_secs(10);
/// How long a relay may take to be replaced after a connect.
const HANDOVER: Duration = Duration::from_secs(20);
const RELAYS: Duration = Duration::from_secs(2);

/// What a check depends on; a difference starts one.
#[derive(Clone, PartialEq, Eq)]
struct Signature {
    ip: Option<String>,
    prefixes: Vec<ipnet::IpNet>,
}

#[derive(Clone, Copy, Default)]
struct Relayed {
    /// It was up, or has only just been replaced.
    up: bool,
    /// Topics offered.
    topics: u32,
    /// The connect it belongs to, and since when that is known.
    made: Option<u64>,
    since: Option<Instant>,
}

impl Relayed {
    /// What is seen now, and whether the relay is being replaced: somebody
    /// connected anew, and its absence for a moment is no failure.
    fn next(self, up: bool, topics: u32, made: Option<u64>, now: Instant) -> (Self, bool) {
        let since = match self.since {
            Some(t) if self.made == made => t,
            _ => now,
        };
        let replacing = now.saturating_duration_since(since) < HANDOVER;
        let next = Self {
            up: up || (self.up && replacing),
            topics,
            made,
            since: Some(since),
        };
        (next, replacing)
    }
}

fn is_ready(d: Option<&DeviceStatus>) -> bool {
    d.is_some_and(|d| {
        d.identity == IdentityState::Verified
            && d.ssh_auth == AuthState::Ok
            && d.network != NetworkState::Offline
    })
}

/// This computer left the network a direct connection uses: whatever the
/// daemon last knew about the robot, its topics cannot arrive. Another
/// address on the same interface can still work; a check decides that.
fn away(interface: &str, address: Ipv4Addr, attached: &[(String, ipnet::IpNet)]) -> bool {
    !attached.iter().any(|(name, n)| {
        n.contains(&IpAddr::V4(address)) || (name == interface && n.addr().is_ipv4())
    })
}

pub async fn run(state: Arc<State>) {
    let store = Store::new(&state.paths.state_dir);
    let mut seen: HashMap<String, Signature> = HashMap::new();
    let mut pause = Duration::from_secs(5);
    // Each connection's relay at the last look.
    let mut relayed: HashMap<String, Relayed> = HashMap::new();
    loop {
        tokio::select! {
            _ = state.cancel.cancelled() => return,
            _ = state.ros_wake.notified() => {}
            _ = tokio::time::sleep(pause) => {}
        }
        let profiles: Vec<_> = store.list().into_iter().flatten().collect();
        pause = if profiles.iter().any(|p| p.policy.monitor) {
            ACTIVE
        } else {
            IDLE
        };
        relayed.retain(|id, _| profiles.iter().any(|p| p.device == *id));
        seen.retain(|id, _| profiles.iter().any(|p| p.device == *id));
        for p in profiles {
            let now = now_ms();
            let (ready, lost, sig) = {
                let reg = state.reg();
                let d = reg.status(&p.device, now);
                // Unknown networks are not lost ones.
                let attached: Option<Vec<_>> = reg.snapshot.as_ref().map(|s| {
                    let up = s.interfaces.iter().filter(|i| i.up && !i.loopback);
                    up.flat_map(|i| i.addrs.iter().map(|a| (i.name.clone(), *a)))
                        .collect()
                });
                let away = attached.is_some_and(|a| match (&p.verified, &p.native) {
                    (Some(v), _) => !v.spec.relay && away(&v.spec.interface, v.spec.address, &a),
                    (None, Some(n)) => away(&n.interface, n.address, &a),
                    _ => false,
                });
                (
                    is_ready(d.as_ref()),
                    // Settled states only: right after a start nothing is
                    // known yet, and that is not a loss.
                    d.as_ref()
                        .and_then(|d| {
                            if d.identity == IdentityState::Mismatch {
                                Some((
                                    RosState::IdentityMismatch,
                                    "the robot's host key no longer matches its pinned identity",
                                ))
                            } else if d.network == NetworkState::Offline {
                                Some((RosState::Unreachable, "the robot is offline"))
                            } else {
                                None
                            }
                        })
                        .or(away.then_some((
                            RosState::Unreachable,
                            "this computer is not on the network of this connection now",
                        ))),
                    Signature {
                        ip: d.and_then(|d| d.ip),
                        // Only the network this connection uses: starting any
                        // container changes the others.
                        prefixes: reg
                            .local_prefixes()
                            .into_iter()
                            .filter(|n| match (&p.verified, &p.native) {
                                (Some(v), _) => {
                                    !v.spec.relay && n.contains(&IpAddr::V4(v.spec.address))
                                }
                                (None, Some(x)) => n.contains(&IpAddr::V4(x.address)),
                                _ => false,
                            })
                            .collect(),
                    },
                )
            };
            let is_relay = p.relay().is_some();
            let up = is_relay && store.relay_up(&p, now);
            let topics = store
                .relay_status(&p.device)
                .filter(|_| up)
                .map_or(0, |s| s.topics);
            let made = p.verified.as_ref().map(|v| v.at_ms);
            let old = relayed.get(&p.device).copied().unwrap_or_default();
            let (next, replacing) = old.next(up, topics, made, Instant::now());
            relayed.insert(p.device.clone(), next);
            let (was_up, had) = (old.up, old.topics);
            // Its nodes stopped, or moved to other settings.
            let silent = up && had > 0 && topics == 0;
            // One that is only starting is not lost: it was not up, and has
            // no failure to report yet.
            let broke = is_relay
                && !up
                && p.policy.granted(now).contains(&Permission::Relay)
                && ((was_up && !replacing)
                    || store
                        .relay_status(&p.device)
                        .is_some_and(|s| s.error.is_some()));
            let lost = lost.or(broke.then_some((
                RosState::Unreachable,
                "the relay to the robot is interrupted; LabLink restarts it",
            )));
            if let Some((to, why)) = lost.filter(|_| p.state.works()) {
                let nowhere = Client::new(&state.paths.socket);
                let e = Engine {
                    here: &LocalHost,
                    robot: &SshRemote { client: &nowhere },
                    relay: &SshRelay { client: &nowhere },
                    unattended: true,
                    store: &store,
                    progress: &|_| {},
                    cancel: None,
                };
                // Only writes the profile. Busy: the next round does it.
                let _ = e.lost(&p.device, to, why);
            }
            if !ready {
                // Coming back counts as a change.
                if seen.contains_key(&p.device) {
                    seen.insert(
                        p.device.clone(),
                        Signature {
                            ip: None,
                            prefixes: vec![],
                        },
                    );
                }
                continue;
            }
            // The first look after a start is not a change by itself.
            let changed = match seen.get(&p.device) {
                Some(old) => *old != sig,
                None => {
                    seen.insert(p.device.clone(), sig.clone());
                    false
                }
            };
            // A relay that came up proves nothing yet: verify it at once. One
            // that is down is being restarted; nothing to check meanwhile,
            // unless that does not help for a while.
            let why = if up && !was_up && !p.state.works() && p.policy.monitor {
                Some(monitor::Reason::Changed)
            } else if silent && p.policy.monitor {
                Some(monitor::Reason::Silent)
            } else {
                monitor::due(&p, ready, changed, now)
            };
            let Some(why) = why else {
                continue;
            };
            seen.insert(p.device.clone(), sig);
            tracing::info!(device = %p.device, reason = why.label(), "checking the ROS connection");
            let before = p.state;
            let r = check(
                &state,
                p.device.clone(),
                why != monitor::Reason::Periodic && why != monitor::Reason::Retry,
            )
            .await;
            // The daemon's own check renews the time too, and replaces nothing.
            if let (Some(x), Ok(Some(q))) = (relayed.get_mut(&p.device), store.load(&p.device)) {
                x.made = q.verified.as_ref().map(|v| v.at_ms);
            }
            match r {
                None => return,
                Some(Ok(o)) if o.state != before => {
                    let msg: String = o.summary.chars().take(300).collect();
                    state.reg().event(
                        Some(&p.device),
                        "ros_connection",
                        lablink_core::printable(&format!("ROS {}: {msg}", o.state.label())),
                    );
                    state.request_persist();
                }
                Some(Ok(_)) => {}
                Some(Err(e)) => {
                    tracing::debug!(device = %p.device, error = %e, "ROS connection not checked")
                }
            }
        }
    }
}

/// Keeps the relays of permitted connections running. A task of its own: a
/// check takes many seconds, and starting or ending a relay must not wait.
pub async fn run_relays(state: Arc<State>) {
    let store = Store::new(&state.paths.state_dir);
    let mut relays = Relays::default();
    let mut pause = Duration::from_secs(5);
    loop {
        tokio::select! {
            _ = state.cancel.cancelled() => {
                let _ = tokio::task::spawn_blocking(move || relays.stop()).await;
                return;
            }
            _ = state.relay_wake.notified() => {}
            _ = tokio::time::sleep(pause) => {}
        }
        let profiles: Vec<_> = store
            .list()
            .into_iter()
            .flatten()
            .filter(|p| p.relay().is_some())
            .collect();
        let ready = {
            let reg = state.reg();
            let now = now_ms();
            profiles
                .iter()
                .map(|p| {
                    (
                        p.device.clone(),
                        is_ready(reg.status(&p.device, now).as_ref()),
                    )
                })
                .collect()
        };
        relays.sync(&state, &profiles, &ready);
        // A permission may end at any time, and a relay that is stopping
        // may have to be followed by the next one.
        pause = if profiles.is_empty() && relays.is_empty() {
            IDLE
        } else {
            RELAYS
        };
    }
}

/// `None` when the daemon is stopping.
async fn check(
    state: &Arc<State>,
    device: String,
    changed: bool,
) -> Option<Result<Outcome, String>> {
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, rx) = tokio::sync::oneshot::channel();
    let (socket, dir, flag) = (
        state.paths.socket.clone(),
        state.paths.state_dir.clone(),
        stop.clone(),
    );
    // Not the runtime's blocking pool: that would hold up a stop until the
    // current step ends. Every step is bounded by its own time limit.
    let spawned = std::thread::Builder::new()
        .name("ros-connect".into())
        .spawn(move || {
            let client = Client::new(socket);
            let _ = tx.send(
                locate(&client, &device)
                    .map_err(|e| e.to_string())
                    .and_then(|at| {
                        Engine {
                            here: &LocalHost,
                            robot: &SshRemote { client: &client },
                            relay: &SshRelay { client: &client },
                            unattended: true,
                            store: &Store::new(&dir),
                            progress: &|_| {},
                            cancel: Some(&flag),
                        }
                        .recover(&at, changed)
                    }),
            );
        });
    if let Err(e) = spawned {
        return Some(Err(e.to_string()));
    }
    tokio::select! {
        _ = state.cancel.cancelled() => {
            stop.store(true, Ordering::Relaxed);
            None
        }
        r = rx => Some(r.unwrap_or_else(|_| Err("the check ended unexpectedly".into()))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_direct_connection_ends_with_its_network() {
        let here: Ipv4Addr = "10.9.0.2".parse().unwrap();
        let away = |a: &[(String, ipnet::IpNet)]| away("wlan0", here, a);
        let on = |v: &[(&str, &str)]| -> Vec<(String, ipnet::IpNet)> {
            v.iter()
                .map(|(n, a)| (n.to_string(), a.parse().unwrap()))
                .collect()
        };
        assert!(!away(&on(&[("wlan0", "10.9.0.2/24")])));
        assert!(!away(&on(&[("wlan0", "10.7.0.5/24")])));
        assert!(!away(&on(&[("dock0", "10.9.0.7/24")])));
        assert!(away(&on(&[("docker0", "172.17.0.1/16")])));
        assert!(away(&[]));
    }

    #[test]
    fn a_replaced_relay_is_no_lost_one() {
        let t = Instant::now();
        let at = |s: u64| t + Duration::from_secs(s);
        let (r, _) = Relayed::default().next(true, 9, Some(1), at(0));
        // Lost long after the connect: at once.
        let (_, replacing) = r.next(false, 0, Some(1), at(60));
        assert!(r.up && !replacing);
        // Connected anew: it may be gone for a moment.
        let (r, replacing) = r.next(false, 0, Some(2), at(70));
        assert!(r.up && replacing);
        let (r, replacing) = r.next(false, 0, Some(2), at(80));
        assert!(r.up && replacing);
        // Not for longer: then it counts as lost.
        let (_, replacing) = r.next(false, 0, Some(2), at(91));
        assert!(r.up && !replacing);
    }
}
