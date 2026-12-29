//! Daemon assembly: task ownership, startup, and graceful shutdown.
//!
//! Every long-lived task is spawned on one [`TaskTracker`] and observes one
//! [`CancellationToken`]. Shutdown cancels the token, waits (bounded) for all
//! tasks, writes a final cache flush, and removes the socket.
//!
//! Long-lived tasks: IPC accept loop, discovery coordinator, persistence,
//! netlink monitor, network-change debouncer, mDNS consumer (+1 per browsed
//! service type), the ROS connection watcher, and one monitor per tracked
//! device. Short-lived tasks: one
//! per IPC connection (capped) and bounded scan workers during discovery.

use crate::discovery::DiscoverCmd;
use crate::ipc;
use crate::metrics::{add, inc};
use crate::probe::{Prober, RealProber};
use crate::registry::Registry;
use crate::state::{Paths, State};
use crate::store::{OpenNote, Store};
use lablink_core::config::Config;
use lablink_core::time::now_ms;
use lablink_discovery::{netlink, NetEvent};
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot, Notify};
use tokio_util::sync::CancellationToken;

/// How to run a daemon instance.
pub struct RunOptions {
    pub config: Config,
    pub socket: PathBuf,
    pub state_dir: PathBuf,
    /// Subscribe to the kernel's network change events.
    pub netlink: bool,
    /// Allow mDNS (also requires `daemon.mdns` in the config).
    pub mdns: bool,
    /// Run a discovery pass right after startup.
    pub startup_discovery: bool,
    /// Replace all network access (tests).
    pub prober: Option<Arc<dyn Prober>>,
    pub cancel: CancellationToken,
    /// Signalled once the socket is accepting connections.
    pub ready: Option<oneshot::Sender<()>>,
}

struct LockFile {
    _file: std::fs::File,
}

fn lock_state_dir(dir: &std::path::Path) -> Result<LockFile, String> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let p = dir.join("lablinkd.lock");
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(&p)
        .map_err(|e| format!("cannot open {}: {e}", p.display()))?;
    // Older releases created the lock with the umask's mode (0664 under a
    // umask of 002). It is empty and only ever flock()ed, so its contents
    // vouch for nothing; tighten it through the open descriptor so the next
    // start does not refuse it.
    let mode = f
        .metadata()
        .map_err(|e| format!("cannot check {}: {e}", p.display()))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        f.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("cannot chmod 600 {}: {e}", p.display()))?;
    }
    // SAFETY: flock on a valid fd owned by `f`.
    let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        return Err(format!("another lablinkd is using {}", dir.display()));
    }
    Ok(LockFile { _file: f })
}

/// `dir` when it is a directory of ours that nobody else can write or
/// rearrange (the socket directory, for ssh master connections).
fn private_dir(dir: Option<&std::path::Path>) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let dir = dir?;
    let m = std::fs::symlink_metadata(dir).ok()?;
    // SAFETY: getuid has no preconditions and cannot fail.
    let me = unsafe { libc::getuid() };
    (m.is_dir()
        && m.uid() == me
        && m.mode() & 0o077 == 0
        && lablink_core::paths::writable_by_others(dir).is_none())
    .then(|| dir.to_path_buf())
}

pub async fn run(opts: RunOptions) -> Result<(), String> {
    let t0 = Instant::now();
    let cfg = opts.config;
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&opts.state_dir)
            .map_err(|e| format!("cannot create state dir {}: {e}", opts.state_dir.display()))?;
        // The state dir holds the pins: it must be this user's own, private
        // directory, in a path no other user can rearrange.
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::symlink_metadata(&opts.state_dir)
            .map_err(|e| format!("cannot check state dir {}: {e}", opts.state_dir.display()))?;
        // SAFETY: getuid has no preconditions and cannot fail.
        let me = unsafe { libc::getuid() };
        let refuse = |hint: &str| {
            format!(
                "state dir {} must belong to you with mode 0700 (it belongs to uid {}, mode {:o}); {hint}",
                opts.state_dir.display(),
                m.uid(),
                m.mode() & 0o7777
            )
        };
        if !m.is_dir() || m.uid() != me {
            return Err(refuse(
                "move it aside and start lablinkd again to create a new one",
            ));
        }
        if m.mode() & 0o777 != 0o700 {
            // LabLink 0.4.2 and earlier could create it with the umask's
            // mode (the desktop app's Files preferences: 0775 under umask
            // 002), and every start then failed. A directory no other user
            // could have written (0755, or 0775 for the user's private
            // group) vouches for its contents: tighten it. One another user
            // could have written stays refused, untouched.
            // The sticky bit and write for everyone are refused outright:
            // the path check accepts sticky directories (only an owner can
            // replace a file there), but anyone could have created files.
            if m.mode() & 0o700 != 0o700
                || m.mode() & 0o1002 != 0
                || lablink_core::paths::writable_by_others(&opts.state_dir).is_some()
            {
                return Err(refuse(&format!(
                    "another user could have changed it: check its files, then run `chmod 700 {}`",
                    opts.state_dir.display()
                )));
            }
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&opts.state_dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("cannot chmod 700 {}: {e}", opts.state_dir.display()))?;
            tracing::warn!(
                path = %opts.state_dir.display(),
                was = format!("{:o}", m.mode() & 0o7777),
                "state dir was not private; changed its mode to 0700"
            );
        }
        // A private parent does not vouch for files planted before it
        // became private. Never take pins from a foreign file or a link.
        for name in ["cache.db", "cache.db-wal", "cache.db-shm", "lablinkd.lock"] {
            let path = opts.state_dir.join(name);
            match std::fs::symlink_metadata(&path) {
                // A second link could be another file of yours that SQLite
                // would then write or truncate.
                Ok(m) if !m.is_file() || m.uid() != me || m.nlink() != 1 => {
                    return Err(format!(
                        "refusing state file {}: must be a regular file owned by you, with no other links",
                        path.display()
                    ));
                }
                // The lock holds no data; lock_state_dir makes it 0600.
                Ok(_) if name == "lablinkd.lock" => {}
                Ok(_) => {
                    if let Some(why) = lablink_core::paths::writable_by_others(&path) {
                        return Err(format!("refusing state file {}: {why}", path.display()));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("cannot check state file {}: {e}", path.display())),
            }
        }
        if let Some(why) = lablink_core::paths::writable_by_others(&opts.state_dir) {
            return Err(format!(
                "refusing state dir {}: {why}",
                opts.state_dir.display()
            ));
        }
    }
    let lock = lock_state_dir(&opts.state_dir)?;
    let paths = Paths {
        socket: opts.socket.clone(),
        state_dir: opts.state_dir.clone(),
        db: lablink_core::paths::cache_db_path(&opts.state_dir),
        known_hosts: lablink_core::paths::known_hosts_path(&opts.state_dir),
    };

    let (store, note) = Store::open(&paths.db, cfg.daemon.history_retention)?;
    let loaded = store.load(crate::registry::EVENT_RING as u32)?;
    let mut reg = Registry::new(cfg.clone(), paths.known_hosts.clone());
    for w in reg.restore(&loaded.devices, &loaded.discovered, loaded.events) {
        tracing::warn!("{w}");
    }
    let meta = |k: &str| {
        loaded
            .meta
            .iter()
            .find(|(key, _)| key == k)
            .map(|(_, v)| v.clone())
    };
    reg.restore_sites(
        meta("site_mode").as_deref(),
        meta("learned_gateways").as_deref(),
    );
    match &note {
        OpenNote::RecoveredFromCorruption(aside, why) => {
            tracing::warn!(moved_to = %aside.display(), reason = %why, "cache was corrupt; started with an empty cache");
            reg.event(
                None,
                "cache_recovered",
                format!(
                    "cache was unreadable ({why}); moved to {} and started fresh",
                    aside.display()
                ),
            );
        }
        n => tracing::debug!(?n, path = %paths.db.display(), "cache opened"),
    }
    reg.event(
        None,
        "daemon_started",
        format!(
            "lablinkd {} started ({} sites, {} devices, {} networks)",
            env!("CARGO_PKG_VERSION"),
            cfg.sites.len(),
            cfg.device_count(),
            cfg.network_count()
        ),
    );

    let mdns = if opts.mdns && cfg.daemon.mdns && opts.prober.is_none() {
        match lablink_discovery::mdns::Mdns::start() {
            Ok(m) => Some(Arc::new(m)),
            Err(e) => {
                tracing::warn!(error = %e, "mDNS unavailable");
                None
            }
        }
    } else {
        None
    };
    let tailnets = cfg.followed_tailnets();
    // Tests replace all network access; ROS checks would bypass that.
    let real_network = opts.prober.is_none();
    let prober: Arc<dyn Prober> = match opts.prober {
        Some(p) => p,
        None => Arc::new(RealProber {
            keyscan_binary: cfg.ssh.keyscan_binary.clone(),
            keygen_binary: cfg.ssh.keygen_binary.clone(),
            user_known_hosts: lablink_core::paths::user_known_hosts(),
            mdns: mdns.clone(),
            ssh_slots: Arc::new(tokio::sync::Semaphore::new(4)),
            reuse_control_master: cfg.ssh.reuse_control_master,
            tailnets: crate::tailnet::Tailnets::new(&tailnets),
        }),
    };

    let (tx, rx) = mpsc::channel::<DiscoverCmd>(8);
    let state = Arc::new(State::new(
        cfg.clone(),
        reg,
        store,
        prober,
        tx,
        opts.cancel.clone(),
        paths.clone(),
    ));

    // Initial interface/neighbor snapshot before monitors start.
    if let Some(s) = state.prober.net_snapshot().await {
        let now = now_ms();
        let mut reg = state.reg();
        let obs = reg.set_snapshot(s);
        for (o, src) in obs {
            reg.observe(&o, &src, None, now);
        }
    }
    // Decide which site we are at before any monitor probes anything.
    let _ = state.reg().refresh_sites(now_ms());

    let listener = ipc::bind(&paths.socket)?;
    state.reg().control_dir = private_dir(paths.socket.parent());
    let tracker = state.tracker.clone();
    tracker.spawn(ipc::serve(state.clone(), listener));
    tracker.spawn(crate::discovery::run_coordinator(state.clone(), rx));
    tracker.spawn(persist_task(state.clone()));
    for name in state.reg().device_names() {
        tracker.spawn(crate::monitor::run(state.clone(), name));
    }
    for t in &tailnets {
        tracker.spawn(crate::tailnet::follow(state.clone(), t.id.clone()));
    }
    if real_network {
        tracker.spawn(crate::ros::run(state.clone()));
        tracker.spawn(crate::ros::run_relays(state.clone()));
    }
    let netchange = Arc::new(Notify::new());
    if opts.netlink {
        tracker.spawn(netlink_task(state.clone(), netchange.clone()));
        tracker.spawn(netchange_task(state.clone(), netchange.clone()));
        #[cfg(target_os = "macos")]
        tracker.spawn(sleep_task(state.clone(), netchange.clone()));
    }
    if let Some(m) = &mdns {
        let (stx, mut srx) = mpsc::channel(64);
        for h in m.browse(&cfg.daemon.mdns_service_types, stx, state.cancel.clone()) {
            // Browse tasks end on cancellation; track their completion too.
            tracker.spawn(async move {
                let _ = h.await;
            });
        }
        let st = state.clone();
        tracker.spawn(async move {
            loop {
                let s = tokio::select! {
                    _ = st.cancel.cancelled() => break,
                    s = srx.recv() => match s { Some(s) => s, None => break },
                };
                inc(&st.metrics.mdns_sightings);
                // Names from the network are untrusted input.
                let name = s.hostname.trim_end_matches('.');
                if !lablink_core::config::valid_hostname(name) {
                    tracing::debug!(ip = %s.ip, "ignoring mDNS answer with an invalid host name");
                    continue;
                }
                let obs = lablink_core::identity::Observation {
                    ip: Some(s.ip),
                    mac: None,
                    names: vec![s.hostname.clone()],
                    host_keys: vec![],
                };
                let wake = st.reg().observe(&obs, "mdns", None, now_ms());
                st.wake_many(wake);
                st.after_update();
            }
        });
    }
    if opts.startup_discovery {
        let _ = state.discover_tx.try_send(DiscoverCmd {
            scan_cidr: None,
            reason: "startup",
            reply: None,
        });
    }
    tracing::info!(
        socket = %lablink_core::printable(&paths.socket.display().to_string()),
        state_dir = %lablink_core::printable(&paths.state_dir.display().to_string()),
        devices = cfg.device_count(),
        startup_ms = t0.elapsed().as_millis() as u64,
        "lablinkd ready"
    );
    if let Some(r) = opts.ready {
        let _ = r.send(());
    }

    state.cancel.cancelled().await;
    tracing::info!("shutting down");
    tracker.close();
    if tokio::time::timeout(Duration::from_secs(5), tracker.wait())
        .await
        .is_err()
    {
        tracing::warn!(
            remaining = tracker.len(),
            "some tasks did not stop within 5 s"
        );
    }
    {
        let mut reg = state.reg();
        reg.event(None, "daemon_stopped", "lablinkd stopped".into());
        reg.mark_all();
    }
    ipc::flush(&state).await;
    let _ = std::fs::remove_file(&paths.socket);
    drop(mdns);
    drop(lock);
    tracing::info!("stopped cleanly");
    Ok(())
}

async fn persist_task(state: Arc<State>) {
    let interval = Duration::from_secs(state.cfg.daemon.persist_interval_s.max(1));
    'outer: loop {
        tokio::select! {
            _ = state.cancel.cancelled() => break,
            _ = state.persist.notified() => {}
        }
        let deadline = tokio::time::Instant::now()
            + if state.reg().urgent {
                Duration::from_secs(1)
            } else {
                interval
            };
        loop {
            let d = if state.reg().urgent {
                deadline.min(tokio::time::Instant::now() + Duration::from_secs(1))
            } else {
                deadline
            };
            tokio::select! {
                _ = state.cancel.cancelled() => break 'outer,
                _ = tokio::time::sleep_until(d) => break,
                _ = state.persist.notified() => continue,
            }
        }
        ipc::flush(&state).await;
    }
}

async fn netlink_task(state: Arc<State>, netchange: Arc<Notify>) {
    let mut mon = match netlink::Monitor::new() {
        Ok(m) => m,
        Err(e) => {
            tracing::warn!(error = %e, "network change monitor unavailable; network changes will only be noticed by periodic discovery");
            return;
        }
    };
    loop {
        let evs = tokio::select! {
            _ = state.cancel.cancelled() => break,
            r = mon.next() => r,
        };
        let evs = match evs {
            Ok(e) => e,
            Err(e) => {
                tracing::warn!(error = %e, "netlink receive failed");
                tokio::select! {
                    _ = state.cancel.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_secs(1)) => continue,
                }
            }
        };
        add(&state.metrics.netlink_events, evs.len() as u64);
        let mut wake = Vec::new();
        let mut changed = false;
        {
            let mut reg = state.reg();
            let now = now_ms();
            for e in evs {
                match e {
                    NetEvent::Neighbor { neighbor, deleted } => {
                        if deleted || !neighbor.state.has_valid_lladdr() {
                            if deleted || neighbor.state == lablink_discovery::NeighState::Failed {
                                wake.extend(reg.healthy_devices_at(neighbor.ip));
                            }
                            reg.neighbor_observation(&neighbor);
                        } else if let Some(o) = reg.neighbor_observation(&neighbor) {
                            wake.extend(reg.observe(&o, "neighbor", None, now));
                        }
                    }
                    NetEvent::Address { .. } | NetEvent::Link { .. } | NetEvent::DefaultRoute => {
                        changed = true
                    }
                    NetEvent::Overrun => {
                        inc(&state.metrics.netlink_overruns);
                        changed = true;
                    }
                }
            }
        }
        wake.sort();
        wake.dedup();
        state.wake_many(wake);
        state.after_update();
        if changed {
            netchange.notify_one();
        }
    }
}

/// How long this computer has been asleep since it started. Timers stand
/// still during sleep, so this is the only trace of it. Unlike the wall
/// clock, neither clock here is ever set.
#[cfg(target_os = "macos")]
fn time_asleep() -> Duration {
    let read = |clock| {
        let mut t = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `t` is a valid out pointer.
        let rc = unsafe { libc::clock_gettime(clock, &mut t) };
        if rc != 0 {
            return Duration::ZERO;
        }
        Duration::new(t.tv_sec.max(0) as u64, t.tv_nsec as u32)
    };
    // Read in this order the difference is never too large.
    let total = read(libc::CLOCK_MONOTONIC_RAW);
    total.saturating_sub(read(libc::CLOCK_UPTIME_RAW))
}

/// After sleep the computer may be anywhere: check everything at once instead
/// of when the timers that stood still run out.
#[cfg(target_os = "macos")]
async fn sleep_task(state: Arc<State>, netchange: Arc<Notify>) {
    let mut before = time_asleep();
    loop {
        tokio::select! {
            _ = state.cancel.cancelled() => break,
            _ = tokio::time::sleep(Duration::from_secs(2)) => {}
        }
        let now = time_asleep();
        let slept = now.saturating_sub(before);
        before = now;
        if slept >= Duration::from_secs(5) {
            after_sleep(&state, &netchange, slept);
        }
    }
}

#[cfg(target_os = "macos")]
fn after_sleep(state: &State, netchange: &Notify, slept: Duration) {
    state.reg().event(
        None,
        "wake",
        format!(
            "this computer slept for {} s; checking everything again",
            slept.as_secs()
        ),
    );
    *state.woke.lock().unwrap_or_else(|p| p.into_inner()) = Some(Instant::now());
    let names = state.reg().monitored_names();
    state.wake_many(names);
    state.tailnet_wake.notify_waiters();
    netchange.notify_one();
}

/// The part of a snapshot whose change means another network. On macOS the
/// routing socket reports the default route too, so it counts there.
fn network_of(reg: &Registry) -> (Vec<ipnet::IpNet>, Vec<(String, std::net::IpAddr)>) {
    let gateways = if cfg!(target_os = "macos") {
        reg.gateways()
    } else {
        Vec::new()
    };
    (reg.local_prefixes(), gateways)
}

/// Debounce link/address changes, then refresh the snapshot and, if the set
/// of local prefixes changed, re-run discovery.
async fn netchange_task(state: Arc<State>, netchange: Arc<Notify>) {
    let (mut last, mut last_gateways) = network_of(&state.reg());
    loop {
        tokio::select! {
            _ = state.cancel.cancelled() => break,
            _ = netchange.notified() => {}
        }
        // Absorb the burst of events an interface change produces.
        loop {
            tokio::select! {
                _ = state.cancel.cancelled() => return,
                _ = netchange.notified() => continue,
                _ = tokio::time::sleep(Duration::from_secs(2)) => break,
            }
        }
        let Some(s) = state.prober.net_snapshot().await else {
            continue;
        };
        // For a while after sleep every change counts: Wi-Fi often comes back
        // with the address it had.
        let woke = {
            let mut w = state.woke.lock().unwrap_or_else(|p| p.into_inner());
            *w = w.filter(|t| t.elapsed() < Duration::from_secs(60));
            w.is_some()
        };
        let mut reg = state.reg();
        let obs = reg.set_snapshot(s);
        let (now_prefixes, now_gateways) = network_of(&reg);
        let mut wake = Vec::new();
        for (o, src) in obs {
            wake.extend(reg.observe(&o, &src, None, now_ms()));
        }
        let moved = now_prefixes != last;
        let rerouted = now_gateways != last_gateways;
        if rerouted && !moved {
            let list: Vec<String> = now_gateways
                .iter()
                .map(|(i, ip)| format!("{ip} on {i}"))
                .collect();
            reg.event(
                None,
                "network_change",
                format!("default gateways are now [{}]", list.join(", ")),
            );
        }
        last_gateways = now_gateways;
        if moved {
            let added: Vec<String> = now_prefixes
                .iter()
                .filter(|p| !last.contains(p))
                .map(|p| p.to_string())
                .collect();
            let removed: Vec<String> = last
                .iter()
                .filter(|p| !now_prefixes.contains(p))
                .map(|p| p.to_string())
                .collect();
            reg.event(
                None,
                "network_change",
                format!(
                    "local networks changed: added [{}], removed [{}]",
                    added.join(", "),
                    removed.join(", ")
                ),
            );
            last = now_prefixes;
        }
        if moved || rerouted || woke {
            wake.extend(reg.monitored_names());
            drop(reg);
            let _ = state.discover_tx.try_send(DiscoverCmd {
                scan_cidr: None,
                reason: "network_change",
                reply: None,
            });
            state.ros_wake.notify_one();
            if cfg!(target_os = "macos") {
                state.tailnet_wake.notify_waiters();
            }
        } else {
            drop(reg);
        }
        wake.sort();
        wake.dedup();
        state.wake_many(wake);
        state.after_update();
        state.request_persist();
    }
}

#[cfg(all(test, target_os = "macos"))]
mod sleep_tests {
    use super::*;

    #[test]
    fn time_asleep_stands_still_while_awake() {
        let before = time_asleep();
        std::thread::sleep(Duration::from_millis(100));
        assert!(time_asleep().saturating_sub(before) < Duration::from_millis(20));
    }

    #[tokio::test]
    async fn waking_up_checks_every_device_and_tailnet_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = crate::testing::fast_config("devices:\n- name: box\n  hostnames: [box]\n");
        let (tx, _rx) = mpsc::channel(8);
        let file = |n: &str| dir.path().join(n);
        let state = State::new(
            cfg.clone(),
            Registry::new(cfg, file("known_hosts")),
            Store::open(&file("cache.db"), 10).unwrap().0,
            crate::testing::FakeNet::new(&[]),
            tx,
            CancellationToken::new(),
            Paths {
                socket: file("s"),
                state_dir: dir.path().into(),
                db: file("cache.db"),
                known_hosts: file("known_hosts"),
            },
        );
        let netchange = Notify::new();
        let tailnets = state.tailnet_wake.notified();
        tokio::pin!(tailnets);
        tailnets.as_mut().enable();
        after_sleep(&state, &netchange, Duration::from_secs(3600));
        let device = state.waker("default/box");
        let all = async { tokio::join!(device.notified(), netchange.notified(), tailnets) };
        tokio::time::timeout(Duration::from_secs(1), all)
            .await
            .expect("all were woken");
        assert!(state.woke.lock().unwrap().is_some());
    }
}
