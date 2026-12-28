//! [integration, simulated] Two tailnets next to ordinary devices: complete
//! daemons on a simulated network; nothing touches the real network.

use lablink_core::client::ClientError;
use lablink_core::config::OWN_TAILNET_ID;
use lablink_core::model::*;
use lablink_core::protocol::{ErrorCode, Request};
use lablink_core::tailnet::{parse_status, scoped, Snapshot};
use lablink_daemon::testing::{fake_key, fast_config, FakeHost, FakeNet, TestDaemon};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn wait<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(25);
    loop {
        if let Some(v) = f() {
            return v;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn status(d: &TestDaemon, device: Option<&str>) -> Result<StatusReport, ClientError> {
    d.client().call_typed(&Request::Status {
        device: device.map(str::to_string),
        site: None,
        all: false,
    })
}

fn dev(d: &TestDaemon, name: &str) -> Option<DeviceStatus> {
    status(d, Some(name)).ok()?.devices.into_iter().next()
}

fn green(d: &TestDaemon, name: &str) {
    wait(&format!("{name} green"), || {
        (dev(d, name)?.color == Color::Green).then_some(())
    });
}

fn resolve(d: &TestDaemon, name: &str) -> Result<ResolveResult, ClientError> {
    d.client().call_typed(&Request::Resolve {
        device: name.into(),
        batch: true,
    })
}

fn trust(d: &TestDaemon, name: &str, key: &str) {
    let _: TrustReport = d
        .client()
        .call_typed(&Request::Trust {
            device: name.into(),
            confirm: Some(vec![fake_key(key).fingerprint]),
            replace: false,
        })
        .unwrap();
}

fn net(peers: &[(&str, &str, bool)]) -> Snapshot {
    let peers: Vec<String> = peers
        .iter()
        .map(|(n, ip, on)| {
            format!(
                r#""{n}":{{"HostName":"{n}","DNSName":"{n}.t.ts.net.","OS":"linux","TailscaleIPs":["{ip}"],"Online":{on},"LastSeen":"2026-12-01T00:00:00Z"}}"#
            )
        })
        .collect();
    parse_status(&format!(
        r#"{{"BackendState":"Running","Self":{{"HostName":"me","TailscaleIPs":["100.64.0.250"],"Online":true}},"Peer":{{{}}}}}"#,
        peers.join(",")
    ))
    .unwrap()
}

fn host(key: &str) -> FakeHost {
    let mut h = FakeHost::ssh_host(vec![fake_key(key)], "");
    h.mac = None;
    h
}

const LAB: &str = "lab2";

fn lab(ip: &str) -> String {
    scoped(LAB, ip.parse().unwrap()).to_string()
}

/// `ws` is configured (personal tailnet, 100.64.0.1). The lab tailnet has
/// another machine at that same address, the same `ws` machine under
/// another address, and a machine that shares a name with `robot`.
fn world() -> (Arc<FakeNet>, lablink_core::Config) {
    let n = FakeNet::new(&["10.9.0.2/24"]);
    n.add("100.64.0.1", host("ws"));
    n.add("10.9.0.40", host("robot"));
    n.add(&lab("100.64.0.1"), host("pc1"));
    n.add(&lab("100.64.0.2"), host("ws"));
    n.add(&lab("100.64.0.3"), host("other-robot"));
    n.with(|w| {
        w.tailnets.insert(
            "personal".into(),
            net(&[("ws", "100.64.0.1", true), ("laptop", "100.64.0.8", false)]),
        );
        w.tailnets.insert(
            LAB.into(),
            net(&[
                ("pc1", "100.64.0.1", true),
                ("ws", "100.64.0.2", true),
                ("robot", "100.64.0.3", true),
            ]),
        );
    });
    let cfg = fast_config(&format!(
        "tailnets:\n  - id: personal\n    name: Personal\n  - id: lab2\n    name: LAB2\n    socket: /run/x/ts.sock\n    usernames: [lab]\nsites:\n  - id: default\n    name: Default\n    networks:\n      - name: lab\n        cidr: 10.9.0.0/24\n    devices:\n      - name: ws\n        usernames: [ops]\n        expected_ips: [100.64.0.1]\n        host_key_fingerprints: [\"{}\"]\n      - name: robot\n        usernames: [ops]\n        expected_ips: [10.9.0.40]\n        host_key_fingerprints: [\"{}\"]\n",
        fake_key("ws").fingerprint,
        fake_key("robot").fingerprint
    ));
    (n, cfg)
}

#[test]
fn machines_of_both_tailnets_are_found_and_kept_apart() {
    let dir = tempfile::tempdir().unwrap();
    let (n, cfg) = world();
    let d = TestDaemon::start(cfg, n.clone(), dir.path().into(), true).unwrap();
    for x in ["ws", "robot", "lab2/ws"] {
        green(&d, x);
    }
    let r = status(&d, None).unwrap();
    // Existing output is unchanged: configured devices only, one site.
    let names: Vec<&str> = r.devices.iter().map(|x| x.name.as_str()).collect();
    assert_eq!(names, ["robot", "ws"]);
    assert_eq!(r.sites.len(), 1);
    assert_eq!(r.tailnets.len(), 2);
    assert!(r
        .tailnets
        .iter()
        .all(|t| t.state == TailnetState::Connected));
    let of = |t: usize, p: &str| {
        let x = r.tailnets[t].peers.iter().find(|x| x.name == p).unwrap();
        (x.ip.clone(), x.online, x.device.clone())
    };
    // A configured device is not tracked twice; names that exist already
    // keep their meaning.
    assert_eq!(
        of(0, "ws"),
        ("100.64.0.1".into(), Some(true), Some("ws".into()))
    );
    assert_eq!(of(0, "laptop").1, Some(false));
    assert_eq!(
        of(1, "pc1"),
        ("100.64.0.1".into(), Some(true), Some("lab2/pc1".into()))
    );
    assert_eq!(of(1, "robot").2.as_deref(), Some("lab2/robot"));
    assert!(dev(&d, "personal/ws").is_none());

    // Same address, different machines: each goes its own way.
    let ws = resolve(&d, "ws").unwrap();
    assert_eq!((ws.ip.as_str(), ws.proxy_command), ("100.64.0.1", None));
    wait("pc1 unverified", || {
        (dev(&d, "pc1")?.identity == IdentityState::Unverified).then_some(())
    });
    let pc = resolve(&d, "pc1").unwrap();
    assert_eq!(pc.ip, "100.64.0.1");
    assert_eq!(
        pc.host_key_alias, None,
        "a new machine is never trusted by itself"
    );
    assert_eq!(pc.username.as_deref(), Some("lab"));
    let nc = "ailscale --socket=/run/x/ts.sock nc 100.64.0.1 22";
    if cfg!(target_os = "macos") {
        // The command inside the Tailscale app, told to be a command.
        let p = pc.proxy_command.unwrap();
        assert!(p.starts_with("/usr/bin/env TAILSCALE_BE_CLI=1 /") && p.ends_with(nc));
    } else {
        assert_eq!(pc.proxy_command.as_deref(), Some(&*format!("t{nc}")));
    }
    trust(&d, "pc1", "pc1");
    green(&d, "pc1");
    assert_eq!(
        resolve(&d, "pc1").unwrap().host_key_alias.as_deref(),
        Some("lablink.lab2.pc1")
    );
    // Scoped addresses never reach a client.
    for req in [
        Request::Inspect {
            device: "pc1".into(),
        },
        Request::History {
            device: None,
            limit: 500,
        },
    ] {
        let v = d.client().call(&req).unwrap().to_string();
        assert!(!v.contains("fd4c:6162"), "{v}");
    }
    d.stop().unwrap();
}

#[test]
fn the_same_machine_is_reached_through_the_network_that_works() {
    let dir = tempfile::tempdir().unwrap();
    let (n, cfg) = world();
    let d = TestDaemon::start(cfg, n.clone(), dir.path().into(), true).unwrap();
    green(&d, "ws");
    green(&d, "lab2/ws");
    // It logs in like the configured device it is.
    let r = resolve(&d, "lab2/ws").unwrap();
    assert_eq!(
        (r.username.as_deref(), r.ssh_host.as_str()),
        (Some("ops"), "ws")
    );

    n.host("100.64.0.1", |h| h.up = false);
    let r = wait("fallback", || {
        resolve(&d, "ws").ok().filter(|r| r.fallback_for.is_some())
    });
    assert_eq!((r.id.as_str(), r.ip.as_str()), ("lab2/ws", "100.64.0.2"));
    assert!(r.host_key_alias.is_some());
    // Naming the network means that network.
    assert_eq!(resolve(&d, "default/ws").unwrap().fallback_for, None);
    n.host("100.64.0.1", |h| h.up = true);
    wait("back to the direct route", || {
        resolve(&d, "ws").ok().filter(|r| r.fallback_for.is_none())
    });

    // A wrong key at the device's own address is a security stop, not an
    // outage to route around.
    n.host("100.64.0.1", |h| h.keys = vec![fake_key("evil")]);
    let _: serde_json::Value = d
        .client()
        .call_typed(&Request::Set {
            device: "ws".into(),
            changes: lablink_core::protocol::DeviceChanges {
                recheck: true,
                ..Default::default()
            },
        })
        .unwrap();
    wait("mismatch refused", || {
        matches!(resolve(&d, "ws"), Err(ClientError::Api(e)) if e.code == ErrorCode::IdentityMismatch)
            .then_some(())
    });
    d.stop().unwrap();
}

#[test]
fn one_tailnet_failing_leaves_everything_else_alone() {
    let dir = tempfile::tempdir().unwrap();
    let (n, cfg) = world();
    let d = TestDaemon::start(cfg, n.clone(), dir.path().into(), true).unwrap();
    green(&d, "lab2/ws");
    let saved = n.with(|w| w.tailnets.remove(LAB)).unwrap();
    n.host(&lab("100.64.0.2"), |h| h.up = false);
    let r = wait("lab2 unavailable", || {
        let r = status(&d, None).ok()?;
        (r.tailnets[1].state == TailnetState::Unavailable).then_some(r)
    });
    assert!(r.tailnets[1]
        .error
        .as_deref()
        .unwrap()
        .contains("not running"));
    assert_eq!(
        r.tailnets[1].peers.len(),
        3,
        "last known machines stay listed"
    );
    assert!(r.tailnets[1].peers.iter().all(|p| p.online.is_none()));
    assert_eq!(r.tailnets[0].state, TailnetState::Connected);
    // Unreachable because of this computer's network: gray, not red.
    // At once, without waiting for checks to fail.
    let s = dev(&d, "lab2/ws").unwrap();
    assert_eq!(s.network, NetworkState::Unknown);
    assert!(
        matches!(resolve(&d, "lab2/ws"), Err(ClientError::Api(e)) if e.code == ErrorCode::Unreachable && e.message.contains("LAB2 is not connected"))
    );
    assert_eq!(s.color, Color::Gray);
    assert!(
        s.reasons[0].contains("LAB2 is not connected"),
        "{:?}",
        s.reasons
    );
    assert_eq!(dev(&d, "ws").unwrap().color, Color::Green);
    // It comes back on its own.
    n.host(&lab("100.64.0.2"), |h| h.up = true);
    n.with(|w| w.tailnets.insert(LAB.into(), saved));
    green(&d, "lab2/ws");
    d.stop().unwrap();
}

#[test]
fn enrolled_moved_and_replaced_machines() {
    let dir = tempfile::tempdir().unwrap();
    let (n, cfg) = world();
    let d = TestDaemon::start(cfg.clone(), n.clone(), dir.path().into(), true).unwrap();
    green(&d, "lab2/ws");
    // A machine enrolled later needs no configuration and no restart.
    n.add(&lab("100.64.0.9"), host("pc2"));
    let set = |peers: &[(&str, &str, bool)]| {
        n.with(|w| w.tailnets.insert(LAB.into(), net(peers)));
    };
    set(&[("ws", "100.64.0.2", true), ("pc2", "100.64.0.9", true)]);
    wait("pc2 unverified", || {
        (dev(&d, "pc2")?.identity == IdentityState::Unverified).then_some(())
    });
    trust(&d, "pc2", "pc2");
    green(&d, "pc2");
    // It gets another address: followed, still the same pinned machine.
    n.move_host(&lab("100.64.0.9"), &lab("100.64.0.10"));
    set(&[("ws", "100.64.0.2", true), ("pc2", "100.64.0.10", true)]);
    wait("pc2 moved", || {
        dev(&d, "pc2").filter(|s| s.color == Color::Green && s.ip.as_deref() == Some("100.64.0.10"))
    });
    // Pins survive a daemon restart.
    d.stop().unwrap();
    let d = TestDaemon::start(cfg, n.clone(), dir.path().into(), true).unwrap();
    green(&d, "pc2");
    // Another machine takes over the name: refused until the user decides.
    n.add(&lab("100.64.0.11"), host("impostor"));
    set(&[("ws", "100.64.0.2", true), ("pc2", "100.64.0.11", true)]);
    wait("pc2 mismatch", || {
        (dev(&d, "pc2")?.identity == IdentityState::Mismatch).then_some(())
    });
    assert!(resolve(&d, "pc2").is_err());
    d.stop().unwrap();
}

/// A site we are not at, with a device that has a place in a tailnet and one
/// behind it (the shape LabLink 0.3 for macOS wrote).
fn remote_world(node: &str) -> (Arc<FakeNet>, lablink_core::Config) {
    let n = FakeNet::new(&["10.9.0.2/24"]);
    n.add(&own("100.64.0.7"), host("box"));
    n.add("127.0.0.1", host("inner"));
    n.with(|w| w.tailnets.insert(OWN_TAILNET_ID.into(), own_tailnet(node)));
    let (pin, inner) = (fake_key("box").fingerprint, fake_key("inner").fingerprint);
    let cfg = fast_config(&format!(
        "sites:\n- id: home\n  name: Home\n  networks: [{{name: lan, cidr: 10.8.0.0/24}}]\n  devices:\n  - name: box\n    usernames: [me]\n    expected_ips: [10.8.0.7]\n    identity_file: /Users/me/.ssh/id_box\n    host_key_fingerprints: ['{pin}']\n    remote:\n      tailscale: {{address: 100.64.0.7, tailnet: t.ts.net, node_id: nBOX}}\n  - name: inner\n    via: box\n    ssh_port: 2205\n    usernames: [me]\n    expected_ips: [127.0.0.1]\n    host_key_fingerprints: ['{inner}']\n"
    ));
    (n, cfg)
}

fn own(ip: &str) -> String {
    scoped(OWN_TAILNET_ID, ip.parse().unwrap()).to_string()
}

fn own_tailnet(node: &str) -> Snapshot {
    parse_status(&format!(
        r#"{{"BackendState":"Running","MagicDNSSuffix":"t.ts.net","Self":{{"HostName":"me","TailscaleIPs":["100.64.0.250"],"Online":true}},
        "Peer":{{"a":{{"ID":"{node}","HostName":"box","DNSName":"box.t.ts.net.","OS":"linux","TailscaleIPs":["100.64.0.7"],"Online":true}},
        "b":{{"ID":"nX","HostName":"x","DNSName":"x.t.ts.net.","OS":"linux","TailscaleIPs":["100.64.0.8"],"Online":true}}}}}}"#
    ))
    .unwrap()
}

fn probed(n: &FakeNet, ip: &str) -> bool {
    let calls = n.calls.lock().unwrap();
    calls.iter().any(|c| c.ends_with(&format!(" {ip}")))
}

#[test]
fn a_device_with_remote_is_used_over_its_tailnet_while_its_site_is_away() {
    let dir = tempfile::tempdir().unwrap();
    let (n, cfg) = remote_world("nBOX");
    let d = TestDaemon::start(cfg, n.clone(), dir.path().into(), true).unwrap();
    green(&d, "box");
    green(&d, "inner");
    let s = dev(&d, "box").unwrap();
    assert_eq!(s.ip.as_deref(), Some("100.64.0.7"));
    assert_eq!(s.network_name.as_deref(), Some("Tailscale"));
    assert_eq!(s.identity, IdentityState::Verified);
    // Its address at the site may be another machine's here.
    assert!(!probed(&n, "10.8.0.7"));
    let r = resolve(&d, "box").unwrap();
    assert!(!r.site_away && r.host_key_alias.is_some());
    assert!(r.proxy_command.unwrap().ends_with(" nc 100.64.0.7 22"));
    assert_eq!(r.ssh_options["IdentityFile"], "\"/Users/me/.ssh/id_box\"");
    assert_eq!(r.ssh_options["IdentitiesOnly"], "yes");
    let r = resolve(&d, "inner").unwrap();
    let hop = r.proxy_command.unwrap();
    assert!(hop.contains(" nc 100.64.0.7 22") && hop.contains("StrictHostKeyChecking=yes"));
    // The tailnet itself was not configured: its other machines stay out.
    let all = status(&d, None).unwrap();
    assert!(all.tailnets.is_empty());
    assert!(dev(&d, "x").is_none());
    // Nothing an older version cannot use is left in the cache.
    let state = d.state_dir.clone();
    d.stop().unwrap();
    let db = std::fs::read(state.join("cache.db")).unwrap();
    let wal = std::fs::read(state.join("cache.db-wal")).unwrap_or_default();
    for (name, bytes) in [("cache.db", db), ("wal", wal)] {
        let text = String::from_utf8_lossy(&bytes);
        assert!(!text.contains("fd4c:6162:4c6b"), "{name}");
    }
}

#[test]
fn a_remote_that_is_not_confirmed_is_never_contacted() {
    for (what, change) in [
        ("another machine", own_tailnet("nEVIL")),
        ("not t.ts.net", {
            let mut s = own_tailnet("nBOX");
            s.suffix = Some("other.ts.net".into());
            s
        }),
        ("login needed", {
            let mut s = own_tailnet("nBOX");
            s.backend = "NeedsLogin".into();
            s
        }),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (n, cfg) = remote_world("nBOX");
        n.with(|w| w.tailnets.insert(OWN_TAILNET_ID.into(), change.clone()));
        let d = TestDaemon::start(cfg, n.clone(), dir.path().into(), true).unwrap();
        let s = wait(what, || {
            let s = dev(&d, "box")?;
            s.reasons.iter().any(|r| r.contains(what)).then_some(s)
        });
        assert_ne!(s.color, Color::Green, "{what}");
        assert!(!probed(&n, &own("100.64.0.7")) && !probed(&n, "100.64.0.7"));
        assert!(resolve(&d, "box").is_err(), "{what}");
        assert!(resolve(&d, "inner").is_err(), "{what}");
        // Confirmed: used at once. No longer confirmed: dropped at once.
        n.with(|w| {
            w.tailnets
                .insert(OWN_TAILNET_ID.into(), own_tailnet("nBOX"))
        });
        green(&d, "inner");
        n.with(|w| w.tailnets.insert(OWN_TAILNET_ID.into(), change));
        wait("path dropped", || resolve(&d, "box").err());
        assert!(resolve(&d, "inner").is_err(), "{what}");
        for name in ["box", "inner"] {
            assert_ne!(dev(&d, name).unwrap().color, Color::Green, "{what}: {name}");
        }
        d.stop().unwrap();
    }
}

#[test]
fn a_wrong_host_key_at_the_confirmed_address_is_a_mismatch() {
    let dir = tempfile::tempdir().unwrap();
    let (n, cfg) = remote_world("nBOX");
    n.host(&own("100.64.0.7"), |h| h.keys = vec![fake_key("impostor")]);
    let d = TestDaemon::start(cfg, n, dir.path().into(), true).unwrap();
    wait("mismatch", || {
        (dev(&d, "box")?.identity == IdentityState::Mismatch).then_some(())
    });
    for name in ["box", "inner"] {
        assert!(resolve(&d, name).is_err(), "{name}");
    }
    d.stop().unwrap();
}

/// At its site the device is used on the local network; the tailnet takes
/// over when nothing answers there.
#[test]
fn the_local_network_comes_first_and_the_tailnet_takes_over() {
    let dir = tempfile::tempdir().unwrap();
    let (n, cfg) = remote_world("nBOX");
    n.with(|w| w.local = vec!["10.8.0.2/24".parse().unwrap()]);
    n.add("10.8.0.7", host("box"));
    let d = TestDaemon::start(cfg, n.clone(), dir.path().into(), true).unwrap();
    green(&d, "box");
    let r = resolve(&d, "box").unwrap();
    assert_eq!((r.ip.as_str(), r.proxy_command), ("10.8.0.7", None));
    n.host("10.8.0.7", |h| h.up = false);
    wait("tailnet path", || {
        let s = dev(&d, "box")?;
        (s.color == Color::Green && s.ip.as_deref() == Some("100.64.0.7")).then_some(())
    });
    assert!(resolve(&d, "box").unwrap().proxy_command.is_some());
    d.stop().unwrap();
}

/// Away from the site: its device that is in the system's tailnet is used at
/// its tailnet address and nowhere else, and only with its pinned key.
#[test]
fn a_device_of_an_away_site_is_used_through_the_tailnet() {
    let dir = tempfile::tempdir().unwrap();
    let (_, cfg) = world();
    let n = FakeNet::new(&["10.77.0.2/24", "100.64.0.250/32"]);
    n.add("100.64.0.1", host("ws"));
    // Somebody else's machine at the robot's address, here.
    n.add("10.9.0.40", host("stranger"));
    let peer = |on| net(&[("ws", "100.64.0.1", on)]);
    n.with(|w| w.tailnets.insert("personal".into(), peer(true)));
    let d = TestDaemon::start(cfg, n.clone(), dir.path().into(), true).unwrap();
    green(&d, "ws");
    let s = dev(&d, "ws").unwrap();
    assert_eq!(s.site_state, lablink_core::site::SiteState::Away);
    assert_eq!(s.ip.as_deref(), Some("100.64.0.1"));
    assert!(s.in_reach() && s.tailnet.as_ref().unwrap().name == "Personal");
    let r = resolve(&d, "ws").unwrap();
    assert!(!r.site_away && r.host_key_alias.is_some());
    // Nobody reads, or pins, the key of whoever has the robot's address here.
    let trust: Result<TrustReport, _> = d.client().call_typed(&Request::Trust {
        device: "robot".into(),
        confirm: None,
        replace: false,
    });
    assert!(matches!(trust, Err(ClientError::Api(e)) if e.message.contains("AWAY")));
    // What is not in the tailnet stays alone, and scripts see no change.
    let robot = dev(&d, "robot").unwrap();
    assert_eq!(
        (robot.color, robot.network),
        (Color::Gray, NetworkState::Unknown)
    );
    assert!(!robot.in_reach() && robot.tailnet.is_none());
    assert!(status(&d, None).unwrap().devices.is_empty());

    // It leaves the tailnet: gray at once, with nothing stale, not red.
    n.host("100.64.0.1", |h| h.up = false);
    n.with(|w| w.tailnets.insert("personal".into(), peer(false)));
    let s = wait("offline", || dev(&d, "ws").filter(|s| !s.in_reach()));
    assert_eq!(
        (s.color, s.network, s.identity),
        (Color::Gray, NetworkState::Unknown, IdentityState::Unknown)
    );
    assert!(!s.tailnet.unwrap().online);
    n.host("100.64.0.1", |h| h.up = true);
    n.with(|w| w.tailnets.insert("personal".into(), peer(true)));
    green(&d, "ws");

    // Another key at that address is a security stop here too.
    n.host("100.64.0.1", |h| h.up = false);
    n.with(|w| w.tailnets.insert("personal".into(), peer(false)));
    wait("offline again", || dev(&d, "ws").filter(|s| !s.in_reach()));
    n.host("100.64.0.1", |h| {
        h.up = true;
        h.keys = vec![fake_key("evil")];
    });
    n.with(|w| w.tailnets.insert("personal".into(), peer(true)));
    wait("mismatch", || {
        (dev(&d, "ws")?.identity == IdentityState::Mismatch).then_some(())
    });
    assert!(resolve(&d, "ws").is_err());
    d.stop().unwrap();
}

/// The simulated kernel announces no change: a discovery reads the networks.
fn look(d: &TestDaemon) {
    let _: DiscoverReport = d
        .client()
        .with_timeout(Duration::from_secs(60))
        .call_typed(&Request::Discover { scan_cidr: None })
        .unwrap();
}

/// The last address at the site is not used elsewhere, and the way back to
/// the site needs no restart.
#[test]
fn leaving_and_returning_to_a_site_changes_the_way_not_the_device() {
    let dir = tempfile::tempdir().unwrap();
    let n = FakeNet::new(&["10.9.0.2/24", "100.64.0.250/32"]);
    n.add("10.9.0.41", host("ws"));
    n.add("100.64.0.1", host("ws"));
    n.with(|w| {
        w.tailnets
            .insert("personal".into(), net(&[("ws", "100.64.0.1", false)]))
    });
    let cfg = fast_config(&format!(
        "tailnets:\n  - id: personal\n    name: Personal\nsites:\n  - id: default\n    name: Default\n    networks:\n      - name: lab\n        cidr: 10.9.0.0/24\n    devices:\n      - name: ws\n        usernames: [ops]\n        expected_ips: [10.9.0.41, 100.64.0.1]\n        host_key_fingerprints: [\"{}\"]\n",
        fake_key("ws").fingerprint
    ));
    let d = TestDaemon::start(cfg, n.clone(), dir.path().into(), true).unwrap();
    green(&d, "ws");
    assert_eq!(dev(&d, "ws").unwrap().ip.as_deref(), Some("10.9.0.41"));
    // Another place, where that address is a stranger's.
    n.host("10.9.0.41", |h| h.keys = vec![fake_key("stranger")]);
    n.with(|w| {
        w.tailnets
            .insert("personal".into(), net(&[("ws", "100.64.0.1", true)]));
    });
    n.with(|w| {
        w.local = ["10.77.0.2/24", "100.64.0.250/32"]
            .map(|a| a.parse().unwrap())
            .to_vec()
    });
    look(&d);
    wait("tailnet address", || {
        dev(&d, "ws").filter(|s| {
            s.color == Color::Green && s.ip.as_deref() == Some("100.64.0.1") && s.in_reach()
        })
    });
    n.host("10.9.0.41", |h| h.keys = vec![fake_key("ws")]);
    n.with(|w| {
        w.local = ["10.9.0.2/24", "100.64.0.250/32"]
            .map(|a| a.parse().unwrap())
            .to_vec()
    });
    look(&d);
    wait("back on the site's own network", || {
        dev(&d, "ws").filter(|s| {
            s.color == Color::Green
                && s.site_state == lablink_core::site::SiteState::Active
                && s.ip.as_deref() == Some("10.9.0.41")
                && s.tailnet.is_none()
        })
    });
    d.stop().unwrap();
}

/// Configured at two sites, one machine stays one: it is used as one of them.
#[test]
fn a_machine_configured_at_two_away_sites_is_not_ambiguous() {
    let dir = tempfile::tempdir().unwrap();
    let n = FakeNet::new(&["10.77.0.2/24", "100.64.0.250/32"]);
    n.add("100.64.0.1", host("ws"));
    n.with(|w| {
        w.tailnets
            .insert("personal".into(), net(&[("ws", "100.64.0.1", true)]))
    });
    let site = |id: &str, cidr: &str| {
        format!("  - id: {id}\n    name: {id}\n    networks:\n      - name: n\n        cidr: {cidr}\n    devices:\n      - name: ws\n        usernames: [ops]\n        expected_ips: [100.64.0.1]\n        host_key_fingerprints: [\"{}\"]\n", fake_key("ws").fingerprint)
    };
    let cfg = fast_config(&format!(
        "tailnets:\n  - id: personal\n    name: Personal\nsites:\n{}{}",
        site("alpha", "10.9.0.0/24"),
        site("beta", "10.8.0.0/24")
    ));
    let d = TestDaemon::start(cfg, n, dir.path().into(), true).unwrap();
    green(&d, "alpha/ws");
    assert!(!dev(&d, "beta/ws").unwrap().in_reach());
    d.stop().unwrap();
}

/// A userspace-mode `tailscaled` gives this computer no address: its peers
/// are not dialled as if it did.
#[test]
fn without_an_address_in_the_tailnet_nothing_is_dialled_there() {
    let dir = tempfile::tempdir().unwrap();
    let (_, cfg) = world();
    let n = FakeNet::new(&["10.77.0.2/24"]);
    n.add("100.64.0.1", host("ws"));
    n.with(|w| {
        w.tailnets
            .insert("personal".into(), net(&[("ws", "100.64.0.1", true)]))
    });
    let d = TestDaemon::start(cfg, n, dir.path().into(), true).unwrap();
    std::thread::sleep(Duration::from_secs(3));
    let s = dev(&d, "ws").unwrap();
    assert_eq!((s.color, s.network), (Color::Gray, NetworkState::Unknown));
    d.stop().unwrap();
}
