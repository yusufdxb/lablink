//! `lablink ros` without ROS, a robot or a daemon: usage, exit codes and
//! what stored connections look like to a script. The engine's behaviour is
//! tested in `lablink-ros`; the real thing in `tests/ros-harness`.

use serde_json::Value;
use std::path::Path;
use std::process::{Command, Output};

fn lablink(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_lablink"))
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", dir)
        .env("LABLINK_STATE_DIR", dir.join("state"))
        .env("LABLINK_CONFIG", dir.join("config.yaml"))
        .env("LABLINK_SOCKET", dir.join("none.sock"))
        .output()
        .unwrap()
}

fn json(o: &Output) -> Value {
    serde_json::from_slice(&o.stdout).unwrap_or_else(|e| panic!("{e}: {o:?}"))
}

fn store(dir: &Path, change: impl FnOnce(&mut Value)) {
    let mut p = serde_json::json!({
        "schema_version": 1, "device": "lab/orin", "state": "connected",
        "summary": "messages pass", "checked_ms": 1000,
        "verified": {"at_ms": 1000, "limits": [], "spec": {
            "distro": "humble", "runtime": {"kind": "native"}, "domain": 7,
            "rmw": "rmw_fastrtps_cpp", "interface": "wlan0", "address": "10.9.0.2",
            "robot_address": "10.9.0.11", "multicast": true}},
    });
    change(&mut p);
    let d = dir.join("state/ros/lab+orin");
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("profile.json"), p.to_string()).unwrap();
}

#[test]
fn nothing_stored_is_not_an_error_and_creates_nothing() {
    let t = tempfile::tempdir().unwrap();
    let o = lablink(t.path(), &["ros", "status", "--json"]);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(json(&o)["connections"], serde_json::json!([]));
    assert!(!t.path().join("state").exists());
    for args in [
        vec!["ros", "status", "orin", "--json"],
        vec!["ros", "history", "orin", "--json"],
        vec!["ros", "exec", "orin", "--", "true"],
        vec!["ros", "disconnect", "orin", "--json"],
    ] {
        // `disconnect` asks the daemon first, like every action.
        let c = lablink(t.path(), &args).status.code();
        assert!(matches!(c, Some(3) | Some(4)), "{args:?}: {c:?}");
    }
}

#[test]
fn permissions_are_a_closed_list() {
    let t = tempfile::tempdir().unwrap();
    let o = lablink(
        t.path(),
        &["ros", "connect", "orin", "--allow", "everything"],
    );
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("robot-env"));
    let o = lablink(t.path(), &["ros", "connect", "orin", "--json"]);
    assert_eq!(o.status.code(), Some(3), "daemon down");
    assert_eq!(json(&o)["status"], "lablink_error");
}

#[test]
fn an_old_success_is_not_a_current_one() {
    let t = tempfile::tempdir().unwrap();
    store(t.path(), |_| ());
    let o = lablink(t.path(), &["ros", "status", "orin", "--json"]);
    assert_eq!(o.status.code(), Some(12));
    let c = &json(&o)["connections"][0];
    assert_eq!(
        (c["state"].as_str(), c["fresh"].as_bool()),
        (Some("connected"), Some(false))
    );
    store(t.path(), |p| p["state"] = "failed".into());
    let o = lablink(t.path(), &["ros", "status", "lab/orin"]);
    assert_eq!(o.status.code(), Some(11));
}

#[test]
fn a_tampered_environment_is_refused() {
    let t = tempfile::tempdir().unwrap();
    for (k, v) in [
        ("interface", "x\"/><evil"),
        ("rmw", "rmw_x; reboot"),
        ("distro", "../../tmp"),
    ] {
        store(t.path(), |p| p["verified"]["spec"][k] = v.into());
        let o = lablink(t.path(), &["ros", "exec", "orin", "--", "echo", "ran"]);
        assert_eq!(o.status.code(), Some(1), "{k}: {o:?}");
        assert!(!String::from_utf8_lossy(&o.stdout).contains("ran"));
    }
}

/// Stored by an earlier version, still "connected": no program may start.
#[test]
fn an_environment_that_can_crash_the_robot_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let run = |distro: &str, rmw: &str, robot: Option<&str>| {
        store(t.path(), |p| {
            p["verified"]["spec"]["distro"] = distro.into();
            p["verified"]["spec"]["rmw"] = rmw.into();
            if let Some(r) = robot {
                let end = |d: &str| serde_json::json!({"distro": d, "rmw": rmw, "nodes": 1, "isolated": false});
                p["ends"] = serde_json::json!({"here": end(distro), "robot": end(r), "path": null, "domain": 7});
            }
        });
        let e = String::from_utf8_lossy(
            &lablink(t.path(), &["ros", "exec", "orin", "--", "true"]).stderr,
        )
        .to_string();
        e.contains("can crash")
    };
    let (fast, cyclone) = ("rmw_fastrtps_cpp", "rmw_cyclonedds_cpp");
    assert!(run("lyrical", fast, Some("humble")));
    assert!(run("lyrical", fast, None), "an unknown robot");
    assert!(!run("lyrical", fast, Some("lyrical")));
    assert!(!run("lyrical", cyclone, Some("humble")));
    assert!(!run("humble", fast, Some("humble")));
}

#[test]
fn policy_is_stored_and_validated() {
    let t = tempfile::tempdir().unwrap();
    store(t.path(), |_| ());
    let run = |a: &[&str]| {
        lablink(
            t.path(),
            &[&["ros", "policy", "orin", "--json"], a].concat(),
        )
    };
    let o = run(&["--allow", "firewall", "--auto-repair", "off"]);
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    let p = &json(&o)["policy"];
    assert_eq!(p["allow"], serde_json::json!(["firewall"]));
    assert_eq!(p["auto_repair"], false);
    assert_eq!(run(&["--interval", "5"]).status.code(), Some(2));
    assert_eq!(run(&["--allow", "root"]).status.code(), Some(2));
    assert_eq!(
        json(&run(&["--allow", "none"]))["policy"]["allow"],
        serde_json::json!([])
    );
}
