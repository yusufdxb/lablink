//! Keeps the ROS relays of permitted connections running. One plain thread
//! per relay: it starts both ends, publishes their status for clients, and
//! starts them again after growing pauses for as long as the permission
//! lasts and the profile asks for it.

use crate::state::State;
use lablink_core::client::Client;
use lablink_core::time::now_ms;
use lablink_ros::plan::Permission;
use lablink_ros::relay::{
    backoff, Counts, Plan, Relay, SshRelay, Status, SETUP_MS, STATUS_FRESH_MS,
};
use lablink_ros::store::{Profile, Store};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// A relay that ran this long starts over with short pauses.
const STABLE: Duration = Duration::from_secs(20);

struct Handle {
    key: String,
    stop: Arc<AtomicBool>,
    /// The robot just came back: do not wait out the pause.
    kick: Arc<AtomicBool>,
    was_ready: bool,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[derive(Default)]
pub struct Relays {
    running: HashMap<String, Handle>,
}

impl Relays {
    /// Start, stop and replace relays so that they match the profiles.
    /// `ready`: devices whose identity and login are proven right now.
    pub fn sync(
        &mut self,
        state: &Arc<State>,
        profiles: &[Profile],
        ready: &HashMap<String, bool>,
    ) {
        let now = now_ms();
        let store = Store::new(&state.paths.state_dir);
        // Two robots in one domain here would get each other's commands. The
        // relay stops at once; the next check gives it another domain.
        let claims = store.claims().unwrap_or_default();
        let wanted: HashMap<&str, Plan> = profiles
            .iter()
            .filter(|p| !store.relay_shares(p, &claims))
            .filter(|p| p.policy.granted(now).contains(&Permission::Relay))
            .filter(|p| !store.relay_held(&p.device, now))
            .filter_map(|p| Some((p.device.as_str(), p.relay()?)))
            .collect();
        self.running.retain(|id, h| {
            // One that was told to stop does not come back, even when the
            // same connection is made again meanwhile.
            let keep = !h.stop.load(Ordering::Relaxed)
                && wanted.get(id.as_str()).is_some_and(|p| p.key() == h.key);
            if !keep {
                h.stop.store(true, Ordering::Relaxed);
            }
            // A stopped relay stays listed until its processes are gone, so
            // two never run for one robot.
            keep || h.thread.as_ref().is_some_and(|t| !t.is_finished())
        });
        for (id, plan) in wanted {
            let is_ready = ready.get(id).copied().unwrap_or(false);
            if let Some(h) = self.running.get_mut(id) {
                if is_ready && !h.was_ready {
                    h.kick.store(true, Ordering::Relaxed);
                }
                h.was_ready = is_ready;
                continue;
            }
            if !is_ready {
                continue;
            }
            let (stop, kick) = (Arc::new(AtomicBool::new(false)), Arc::default());
            let key = plan.key();
            let (st, device, s, k) = (
                state.clone(),
                id.to_string(),
                stop.clone(),
                Arc::clone(&kick),
            );
            match std::thread::Builder::new()
                .name("ros-relay".into())
                .spawn(move || supervise(&st, &device, &plan, &s, &k))
            {
                Ok(t) => {
                    self.running.insert(
                        id.to_string(),
                        Handle {
                            key,
                            stop,
                            kick,
                            was_ready: true,
                            thread: Some(t),
                        },
                    );
                }
                Err(e) => tracing::warn!(error = %e, "cannot start a relay"),
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.running.is_empty()
    }

    /// Ask every relay to stop and give its processes a moment to end. The
    /// robot's end also stops by itself when its session closes.
    pub fn stop(&mut self) {
        for h in self.running.values() {
            h.stop.store(true, Ordering::Relaxed);
        }
        let t = Instant::now();
        while t.elapsed() < Duration::from_secs(4)
            && self
                .running
                .values()
                .any(|h| h.thread.as_ref().is_some_and(|t| !t.is_finished()))
        {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

fn supervise(state: &Arc<State>, device: &str, plan: &Plan, stop: &AtomicBool, kick: &AtomicBool) {
    let store = Store::new(&state.paths.state_dir);
    let client = Client::new(&state.paths.socket);
    let relay = SshRelay { client: &client };
    let key = plan.key();
    let (mut restarts, mut failures) = (0u32, 0u32);
    let stopped = || stop.load(Ordering::Relaxed) || state.cancel.is_cancelled();
    let publish =
        |s: Status, counts: &Counts, restarts: u32, since: Option<u64>, error: Option<String>| {
            let mut s = counts.with(s);
            s.key = key.clone();
            s.restarts = restarts;
            if !s.up {
                s.updated_ms = now_ms();
            }
            s.since_ms = since;
            s.error = error.map(|e| lablink_core::printable(&e));
            store.write_relay_status(device, &s);
        };
    // Shown while it lasts; the history keeps that it was.
    let event = |kind: &str, m: String| {
        let m = lablink_core::printable(&m);
        state.reg().event(Some(device), kind, m);
        state.request_persist();
    };
    let mut counts = Counts::resume(store.relay_status(device));
    let mut lost = (
        counts.with(Status::default()).commands_lost,
        None::<Instant>,
    );
    // Whatever an earlier run left behind says nothing about this one, but
    // for its counts.
    publish(Status::default(), &counts, 0, None, None);
    while !stopped() {
        // Nobody else runs one, and the connection still asks for this one:
        // whoever changes it waits for this lock after saying so, so the
        // question comes after the lock.
        let lock = match store.relay_lock(device) {
            Ok(Some(l)) => l,
            // Not possible is not the same as taken: said, not tried in haste.
            Err(e) => {
                publish(Status::default(), &counts, restarts, None, Some(e));
                let t = Instant::now();
                while t.elapsed() < Duration::from_secs(5) && !stopped() {
                    std::thread::sleep(Duration::from_millis(100));
                }
                continue;
            }
            Ok(None) => {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        let wanted = store.load(device).ok().flatten().and_then(|p| p.relay());
        if wanted.is_none_or(|p| p.key() != key) || store.relay_held(device, now_ms()) {
            stop.store(true, Ordering::Relaxed);
            publish(Status::default(), &counts, restarts, None, None);
            break;
        }
        let started = Instant::now();
        let mut since = None;
        let mut counting = false;
        let why = match store
            .dir(device)
            .and_then(|dir| relay.start(device, plan, &dir))
        {
            Err(e) => e,
            Ok(mut session) => {
                let mut told = Status::default();
                let (mut full, mut said_full) = (None::<Instant>, false);
                let why = loop {
                    if stopped() {
                        break "stopped".into();
                    }
                    if let Some(e) = session.ended() {
                        break e;
                    }
                    let s = session.status();
                    if s.up && since.is_none() {
                        since = Some(now_ms());
                        tracing::info!(device, restarts, "ROS relay up");
                    }
                    // Counted from when its topics are subscribed again.
                    if since.is_some_and(|t| now_ms().saturating_sub(t) >= SETUP_MS) && !counting {
                        counting = true;
                        counts.up(now_ms());
                    }
                    // Its own report, with its own time: an end that hangs
                    // must not look alive.
                    if s.up && now_ms().saturating_sub(s.updated_ms) > STATUS_FRESH_MS {
                        break "this computer's end stopped reporting".into();
                    }
                    if s != told {
                        publish(s.clone(), &counts, restarts, since, None);
                        if s.up && !told.up {
                            state.ros_wake.notify_one();
                        }
                        let all = counts.with(s.clone()).commands_lost;
                        let quiet = lost.1.is_some_and(|t: Instant| t.elapsed().as_secs() < 60);
                        if all > lost.0 && !quiet {
                            let n = all - lost.0;
                            event(
                                "ros_commands_lost",
                                format!("{n} message(s) sent to the robot were not delivered"),
                            );
                            lost = (all, Some(Instant::now()));
                        }
                        full = s.link_full.then(|| full.unwrap_or_else(Instant::now));
                        let now_full = full.is_some_and(|t| t.elapsed().as_secs() >= 10);
                        if now_full != said_full && (now_full || full.is_none()) {
                            said_full = now_full;
                            event(
                                "ros_link",
                                if now_full {
                                    format!(
                                        "the ROS relay's link is full at {:.1} Mbit/s; messages are dropped",
                                        s.rate_bps as f64 / 1e6
                                    )
                                } else {
                                    "the ROS relay's link carries everything again".into()
                                },
                            );
                        }
                        told = s;
                    }
                    if !told.up && started.elapsed() > Duration::from_secs(30) {
                        break "it did not come up within 30 s".into();
                    }
                    std::thread::sleep(Duration::from_millis(200));
                };
                // Its last words: they include what was still under way.
                let n = counts.end(&session.status(), now_ms());
                if n > 0 {
                    event(
                        "ros_commands_unknown",
                        format!("{n} message(s) to the robot were under way when the connection broke: they may or may not have been carried out, and are not sent again"),
                    );
                }
                why
            }
        };
        // The session is gone, its processes with it.
        drop(lock);
        if stopped() {
            // Meant to end: no failure to report.
            publish(Status::default(), &counts, restarts, None, None);
            break;
        }
        publish(
            Status::default(),
            &counts,
            restarts,
            None,
            Some(why.clone()),
        );
        if since.is_some() {
            tracing::info!(device, reason = %lablink_core::printable(&why), "ROS relay down");
            state.ros_wake.notify_one();
            // One that ends soon after every start is not worth a storm.
            if started.elapsed() > STABLE {
                failures = 0;
            }
        }
        restarts += 1;
        let pause = backoff(failures);
        failures += 1;
        kick.store(false, Ordering::Relaxed);
        let t = Instant::now();
        while t.elapsed() < pause && !stopped() {
            // Back within reach: at most the first pause still applies.
            if kick.load(Ordering::Relaxed) && t.elapsed() > Duration::from_secs(2) {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}
