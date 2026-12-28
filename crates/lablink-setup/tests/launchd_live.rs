//! The functions the GUI and CLI call, against the real launchd, as an
//! isolated agent with a temp home and a unique label. Opt in with the daemon
//! to run:
//!
//!   LABLINK_LIVE_LAUNCHD_DAEMON=$PWD/target/release/lablinkd \
//!     cargo test -p lablink-setup --test launchd_live
#![cfg(target_os = "macos")]

use lablink_setup::{launchd, service};
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// Removes the agent however the test ends.
struct Cleanup;
impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = service::uninstall();
    }
}

fn wait(what: &str, ok: impl Fn() -> bool) {
    let end = Instant::now() + Duration::from_secs(30);
    while !ok() {
        assert!(Instant::now() < end, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
fn an_isolated_agent_installs_stops_starts_recovers_and_uninstalls() {
    let Some(daemon) = std::env::var_os("LABLINK_LIVE_LAUNCHD_DAEMON").map(PathBuf::from) else {
        eprintln!("skipped: set LABLINK_LIVE_LAUNCHD_DAEMON");
        return;
    };
    // Short: a socket path has about 100 bytes.
    let d = tempfile::Builder::new()
        .prefix("ll")
        .tempdir_in("/private/tmp")
        .unwrap();
    let label = format!("local.lablink.test{}", std::process::id());
    let socket = d.path().join("d.sock");
    for (k, v) in [
        ("HOME", d.path().to_path_buf()),
        ("LABLINK_LAUNCHD_LABEL", PathBuf::from(&label)),
        ("LABLINK_CONFIG", d.path().join("config.yaml")),
        ("LABLINK_STATE_DIR", d.path().join("state")),
        ("LABLINK_SOCKET", socket.clone()),
    ] {
        std::env::set_var(k, v);
    }
    assert_eq!(launchd::current().unwrap().label, label);
    let _cleanup = Cleanup;

    launchd::install_daemon(&daemon, true).unwrap();
    let ready = service::wait_ready(&socket, service::READY_TIMEOUT, || None, Vec::new).unwrap();
    println!("installed: {ready}");
    let st = service::status();
    println!("{}", st.describe());
    assert!(st.is_active() && st.is_enabled(), "{st:?}");

    service::run_verified("stop", &socket).unwrap();
    let st = service::status();
    println!("after stop: {}", st.describe());
    assert!(!st.is_active() && st.is_enabled(), "{st:?}");
    assert!(std::os::unix::net::UnixStream::connect(&socket).is_err());

    // "Starts at login" off does not stop or block a manual start.
    service::run_verified("disable", &socket).unwrap();
    println!(
        "start: {}",
        service::run_verified("start", &socket).unwrap()
    );
    let st = service::status();
    assert!(st.is_active() && !st.is_enabled(), "{st:?}");
    service::run_verified("enable", &socket).unwrap();
    assert!(service::status().is_enabled());

    println!(
        "restart: {}",
        service::run_verified("restart", &socket).unwrap()
    );

    // KeepAlive: a crash is followed by a new process.
    let pid = service::unit_state().unwrap().main_pid;
    assert_ne!(pid, 0);
    // SAFETY: the pid launchd reports for this test's own agent.
    assert_eq!(unsafe { libc::kill(pid as i32, libc::SIGKILL) }, 0);
    wait("a restart after SIGKILL", || {
        service::unit_state().is_some_and(|s| s.main_pid != 0 && s.main_pid != pid)
    });
    println!(
        "restarted after a crash: {pid} -> {}",
        service::unit_state().unwrap().main_pid
    );

    // Installing again replaces the loaded agent in place.
    let log = launchd::install_daemon(&daemon, true).unwrap().join("; ");
    assert!(log.contains("unloaded the previous"), "{log}");

    let log = service::uninstall().unwrap().join("; ");
    println!("{log}");
    let st = service::status();
    assert!(st.unit.is_none() && !st.is_active(), "{st:?}");
    assert!(!launchd::current().unwrap().plist_path().exists());
}
