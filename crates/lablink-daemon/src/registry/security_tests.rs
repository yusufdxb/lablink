use super::*;
use crate::testing::fake_key;

fn reg(yaml: &str) -> Registry {
    let cfg = Config::parse(yaml, "t").unwrap();
    Registry::new(cfg, PathBuf::from("/tmp/lablink-test-known_hosts"))
}

#[test]
fn the_login_check_tries_only_an_overridden_user() {
    let mut r = reg("devices:\n  - name: dev1\n    usernames: [ops, tech]\n");
    let d = r.device_mut("default/dev1").unwrap();
    assert_eq!(
        d.auth_usernames(),
        [Some("ops".to_string()), Some("tech".to_string())]
    );
    d.rec.overrides.username = Some("tech".into());
    assert_eq!(d.username().as_deref(), Some("tech"));
    assert_eq!(d.auth_usernames(), [Some("tech".to_string())]);
}

#[test]
fn adopted_ssh_hosts_are_distinct_at_different_sites() {
    let cfg = Config::parse("devices:\n  - name: robot\n", "test")
        .unwrap()
        .sites[0]
        .devices[0]
        .clone();
    let a = Device::new(cfg.clone(), "lab", false);
    let b = Device::new(cfg.clone(), "club", false);
    assert_eq!(a.ssh_host(true), "lab.robot");
    assert_eq!(b.ssh_host(true), "club.robot");
    assert_ne!(a.ssh_host(true), b.ssh_host(true));
    assert_eq!(a.ssh_host(false), "robot");
    let configured = Device::new(cfg, "lab", true);
    assert_eq!(configured.ssh_host(true), "robot");
}

#[test]
fn scan_memos_expire_when_the_selected_site_changes() {
    let mut r = reg("sites:\n  - id: lab\n    name: Lab\n    networks:\n      - name: lan\n        cidr: 10.9.0.0/24\n        active_scan: true\n  - id: club\n    name: Club\n    networks:\n      - name: lan\n        cidr: 10.9.0.0/24\n        active_scan: true\n");
    let ip: IpAddr = "10.9.0.22".parse().unwrap();
    r.set_mode(Some("lab"), 1).unwrap();
    r.observe(
        &Observation {
            ip: Some(ip),
            mac: None,
            names: vec![],
            host_keys: vec![],
        },
        "scan",
        None,
        2,
    );
    r.record_scan(ip, PortState::Open, 10);
    r.record_keyscan_attempt(ip, 10);
    r.refresh_sites(30);
    assert!(!r.scan_tcp_due(ip, 30, 600_000));
    assert!(!r.scan_keys_due(ip, 30, 600_000));
    r.set_mode(Some("club"), 30).unwrap();
    assert!(r.scan_tcp_due(ip, 30, 600_000));
    assert!(r.scan_keys_due(ip, 30, 600_000));
    // The new site's next successful scan starts a fresh memo.
    r.record_scan(ip, PortState::Open, 31);
    r.record_keyscan_attempt(ip, 31);
    r.refresh_sites(32);
    assert!(!r.scan_tcp_due(ip, 32, 600_000));
    assert!(!r.scan_keys_due(ip, 32, 600_000));
}

#[test]
fn an_away_sites_last_address_does_not_hide_a_host_from_scans() {
    // wsF-F4: the lab robot last seen at .22 must not stop the club's
    // robot, now at .22, from being checked once the lab is AWAY.
    let mut r = reg("sites:\n  - id: lab\n    name: Lab\n    networks:\n      - name: lan\n        cidr: 10.9.0.0/24\n        active_scan: true\n    devices:\n      - name: robot\n  - id: club\n    name: Club\n    networks:\n      - name: lan\n        cidr: 10.9.0.0/24\n        active_scan: true\n");
    let ip: IpAddr = "10.9.0.22".parse().unwrap();
    r.set_mode(Some("lab"), 1).unwrap();
    r.refresh_sites(2);
    r.device_mut("lab/robot").unwrap().rec.current_ip = Some(ip);
    assert!(
        !r.scan_tcp_due(ip, 3, 600_000),
        "the lab robot's monitor owns .22"
    );
    r.set_mode(Some("club"), 4).unwrap();
    r.refresh_sites(5);
    assert!(!r.site_engaged("lab"));
    assert!(r.scan_tcp_due(ip, 6, 600_000));
}

#[test]
fn scan_memos_expire_when_gateway_identity_changes_even_with_the_same_site() {
    let mut r = reg("devices: []\n");
    let ip: IpAddr = "10.9.0.22".parse().unwrap();
    let mut signals = sites::LocalSignals::default();
    signals.gateways.push(sites::Gateway {
        interface: "eth0".into(),
        ip: "10.9.0.1".parse().unwrap(),
        mac: Some("02:00:00:00:00:01".into()),
    });
    r.note_gateways(&signals, 1);
    r.observe(
        &Observation {
            ip: Some(ip),
            mac: None,
            names: vec![],
            host_keys: vec![],
        },
        "scan",
        None,
        2,
    );
    r.record_scan(ip, PortState::Open, 10);
    r.record_keyscan_attempt(ip, 10);
    r.note_gateways(&signals, 30);
    assert!(!r.scan_tcp_due(ip, 30, 600_000));
    assert!(!r.scan_keys_due(ip, 30, 600_000));
    signals.gateways[0].mac = Some("02:00:00:00:00:02".into());
    r.note_gateways(&signals, 30);
    assert!(r.scan_tcp_due(ip, 30, 600_000));
    assert!(r.scan_keys_due(ip, 30, 600_000));
}

#[test]
fn ambiguity_notes_are_bounded() {
    let k = fake_key("clone");
    // Config validation rejects shared pins, so pin the same key by hand
    // to model a cloned image.
    let mut r = reg("devices:\n  - name: a\n  - name: b\n");
    for n in ["default/a", "default/b"] {
        r.device_mut(n).unwrap().rec.pinned.push(PinnedKey {
            key_type: k.key_type.clone(),
            fingerprint: k.fingerprint.clone(),
            public_key: k.public_key.clone(),
            source: "trust".into(),
            pinned_at_ms: 1,
        });
    }
    let n = MAX_AMBIGUITY_NOTES + 300;
    for i in 0..n {
        let ip: IpAddr = format!("10.{}.{}.{}", 20 + i / 65_536, (i / 256) % 256, i % 256)
            .parse()
            .unwrap();
        let obs = Observation {
            ip: Some(ip),
            mac: None,
            names: vec![],
            host_keys: vec![k.clone()],
        };
        r.observe(&obs, "test", None, 1_000 + i as u64);
        let notes = r
            .state_sizes()
            .into_iter()
            .find(|(k, _)| *k == "ambiguity_notes");
        assert!(notes.unwrap().1 as usize <= MAX_AMBIGUITY_NOTES);
    }
    // The cap was actually reached and wrapped (not just never filled).
    let notes = r
        .state_sizes()
        .into_iter()
        .find(|(k, _)| *k == "ambiguity_notes");
    let notes = notes.unwrap().1 as usize;
    assert!(notes > 0 && notes < n, "notes={notes}");
}

#[test]
fn files_resolution_preserves_site_identity_and_rejects_shared_pins() {
    let mut r = reg("sites:\n  - id: alpha\n    name: Alpha\n    devices:\n      - name: workstation\n  - id: beta\n    name: Beta\n    devices:\n      - name: workstation\n");
    assert_eq!(
        r.resolve_files("workstation").unwrap_err().code,
        ErrorCode::Ambiguous
    );
    assert!(r.resolve_files("alpha/workstation").is_err());
    let key = fake_key("alpha");
    for (id, ip) in [
        ("alpha/workstation", "192.0.2.10"),
        ("beta/workstation", "198.51.100.10"),
    ] {
        let d = r.device_mut(id).unwrap();
        d.rec.current_ip = Some(ip.parse().unwrap());
        d.identity = IdentityState::Verified;
        d.rec.pinned.push(PinnedKey {
            key_type: key.key_type.clone(),
            fingerprint: key.fingerprint.clone(),
            public_key: key.public_key.clone(),
            source: "trust".into(),
            pinned_at_ms: 1,
        });
    }
    assert_eq!(
        r.resolve_files("alpha/workstation").unwrap_err().code,
        ErrorCode::IdentityMismatch
    );
    r.device_mut("beta/workstation").unwrap().rec.pinned.clear();
    let resolved = r.resolve_files("alpha/workstation").unwrap();
    assert_eq!(resolved.id, "alpha/workstation");
    assert_eq!(
        resolved.host_key_alias.as_deref(),
        Some("lablink.alpha.workstation")
    );
    assert_eq!(resolved.ssh_options["ControlPath"], "none");
    r.device_mut("alpha/workstation").unwrap().identity = IdentityState::Mismatch;
    assert_eq!(
        r.resolve_files("alpha/workstation").unwrap_err().code,
        ErrorCode::IdentityMismatch
    );
}

#[test]
fn files_gateway_is_fresh_batch_pinned_and_refuses_duplicate_gateway_pins() {
    let mut r = reg("ssh:\n  reuse_control_master: true\ndevices:\n  - name: gateway\n  - name: payload\n    via: gateway\n    expected_ips: [192.0.2.20]\n  - name: other\n");
    r.control_dir = Some(PathBuf::from("/run/user/7/lablink"));
    for id in ["default/gateway", "default/payload"] {
        let key = fake_key(id);
        let d = r.device_mut(id).unwrap();
        d.rec.current_ip = Some("192.0.2.10".parse().unwrap());
        d.identity = IdentityState::Verified;
        d.rec.pinned.push(PinnedKey {
            key_type: key.key_type,
            fingerprint: key.fingerprint,
            public_key: key.public_key,
            source: "trust".into(),
            pinned_at_ms: 1,
        });
    }
    let resolved = r.resolve_files("default/payload").unwrap();
    let proxy = resolved.proxy_command.unwrap();
    for required in [
        "ControlPath=none",
        "ControlMaster=no",
        "BatchMode=yes",
        "StrictHostKeyChecking=yes",
        "HostKeyAlias=lablink.default.gateway",
    ] {
        assert!(proxy.contains(required), "{required}: {proxy}");
    }
    assert_eq!(resolved.ssh_options["ControlPath"], "none");
    let pin = r.device("default/gateway").unwrap().rec.pinned[0].clone();
    r.device_mut("default/other").unwrap().rec.pinned.push(pin);
    assert_eq!(
        r.resolve_files("default/payload").unwrap_err().code,
        ErrorCode::IdentityMismatch
    );
}

#[test]
fn resolve_refuses_tunnel_through_unverified_gateway() {
    let mut r = reg("devices:\n  - name: jetson-a\n  - name: payload\n    via: jetson-a\n    expected_ips: [192.168.50.20]\n");
    let k = fake_key("jetson-a");
    {
        let o = r.device_mut("default/jetson-a").unwrap();
        o.rec.current_ip = Some("10.9.0.31".parse().unwrap());
        o.identity = IdentityState::Unverified;
        let p = r.device_mut("default/payload").unwrap();
        p.rec.current_ip = Some("192.168.50.20".parse().unwrap());
    }
    let e = r.resolve("payload", false).unwrap_err();
    assert_eq!(e.code, ErrorCode::Refused, "{}", e.message);
    assert!(e.message.contains("not verified"), "{}", e.message);
    // Once the gateway is verified against a pin, the tunnel is allowed and
    // carries the gateway's pinned host-key options.
    {
        let o = r.device_mut("default/jetson-a").unwrap();
        o.identity = IdentityState::Verified;
        o.rec.pinned.push(PinnedKey {
            key_type: k.key_type.clone(),
            fingerprint: k.fingerprint.clone(),
            public_key: k.public_key.clone(),
            source: "trust".into(),
            pinned_at_ms: 1,
        });
    }
    let ok = r.resolve("payload", false).unwrap();
    let pc = ok.proxy_command.unwrap();
    assert!(
        pc.contains("HostKeyAlias=lablink.default.jetson-a")
            && pc.contains("StrictHostKeyChecking=yes"),
        "{pc}"
    );
    // `lablink ssh` may prompt for the hop on the user's terminal; a
    // batch exec must not, or the hop stops waiting on a prompt in the
    // background until the timeout.
    assert!(!pc.contains("BatchMode=yes"), "{pc}");
    let pc = r.resolve("payload", true).unwrap().proxy_command.unwrap();
    assert!(pc.contains("BatchMode=yes"), "{pc}");
}

#[test]
fn resolve_names_a_master_path_of_its_own_or_none() {
    let k = fake_key("dev");
    let cp =
        |r: &Registry, n: &str| r.resolve(n, false).unwrap().ssh_options["ControlPath"].clone();
    let mut r = reg("devices:\n  - name: dev\n  - name: other\n");
    for n in ["default/dev", "default/other"] {
        let d = r.device_mut(n).unwrap();
        d.rec.current_ip = Some("10.9.0.40".parse().unwrap());
        d.identity = IdentityState::Unverified;
    }
    // Unpinned, or no private directory: never reuse a master.
    assert_eq!(cp(&r, "dev"), "none");
    r.control_dir = Some(PathBuf::from("/run/user/7/lablink"));
    assert_eq!(cp(&r, "dev"), "none");
    for n in ["default/dev", "default/other"] {
        let d = r.device_mut(n).unwrap();
        d.identity = IdentityState::Verified;
        d.rec.pinned.push(PinnedKey {
            key_type: k.key_type.clone(),
            fingerprint: k.fingerprint.clone(),
            public_key: k.public_key.clone(),
            source: "trust".into(),
            pinned_at_ms: 1,
        });
    }
    // Pinned: a path in LabLink's directory, one per device even at
    // the same address, user and port.
    let dev = cp(&r, "dev");
    assert!(
        dev.starts_with("/run/user/7/lablink/") && dev.ends_with("-%C"),
        "{dev}"
    );
    assert_ne!(dev, cp(&r, "other"));
    // reuse_control_master: false
    r.cfg.ssh.reuse_control_master = false;
    assert_eq!(cp(&r, "dev"), "none");
}

#[test]
fn known_hosts_entry_keyed_by_ip_alone_is_not_enough_for_a_history_only_address() {
    let ip: IpAddr = "10.9.0.77".parse().unwrap();
    let k = fake_key("someone-else");
    let setup = |source: &str, named_at: u64| {
        let mut r = reg("devices:\n  - name: dev\n");
        let d = r.device_mut("default/dev").unwrap();
        d.rec.current_ip = Some(ip);
        d.rec.addresses.push(AddressRecord {
            ip,
            network_name: None,
            interface: None,
            mac: None,
            source: source.into(),
            first_seen_ms: 1,
            last_seen_ms: 1,
            last_adopted_ms: if source == "adopt" { named_at } else { 0 },
        });
        r
    };
    let by_ip = UserKnown {
        by_name: vec![],
        by_ip: vec![k.clone()],
    };
    // History-only address: the IP-keyed entry is ignored.
    let mut r = setup("probe", 0);
    r.apply_keys("default/dev", ip, Ok(vec![k.clone()]), &by_ip, 10);
    assert_eq!(
        r.device("default/dev").unwrap().identity,
        IdentityState::Unverified
    );
    assert!(r.device("default/dev").unwrap().rec.pinned.is_empty());
    // Address from an mDNS/DNS answer (forgeable by anyone on the
    // network): the IP-keyed entry is ignored, nothing is pinned.
    for src in ["mdns", "dns"] {
        let mut r = setup(src, 5);
        r.apply_keys("default/dev", ip, Ok(vec![k.clone()]), &by_ip, 10);
        assert_eq!(
            r.device("default/dev").unwrap().identity,
            IdentityState::Unverified,
            "{src}"
        );
        assert!(r.device("default/dev").unwrap().rec.pinned.is_empty());
    }
    // The user adopted the device at this address: pinned, and Verified
    // once the host proves it holds the key.
    let mut r = setup("adopt", 5);
    r.apply_keys("default/dev", ip, Ok(vec![k.clone()]), &by_ip, 10);
    assert_eq!(r.device("default/dev").unwrap().rec.pinned.len(), 1);
    assert_eq!(r.device("default/dev").unwrap().key_proof_due, Some(ip));
    assert_ne!(
        r.device("default/dev").unwrap().identity,
        IdentityState::Verified
    );
    r.apply_key_proof("default/dev", ip, &KeyProof::Proven, 11);
    assert_eq!(
        r.device("default/dev").unwrap().identity,
        IdentityState::Verified
    );
    // ...but only while that evidence is current (DHCP may have reassigned it).
    let mut r = setup("adopt", 5);
    r.apply_keys(
        "default/dev",
        ip,
        Ok(vec![k.clone()]),
        &by_ip,
        5 + NAME_EVIDENCE_TTL_MS + 1,
    );
    assert_eq!(
        r.device("default/dev").unwrap().identity,
        IdentityState::Unverified
    );
    // Entry keyed by one of the device's names: accepted even for history.
    let mut r = setup("probe", 0);
    let by_name = UserKnown {
        by_name: vec![k.clone()],
        by_ip: vec![],
    };
    r.apply_keys("default/dev", ip, Ok(vec![k]), &by_name, 10);
    assert_eq!(r.device("default/dev").unwrap().key_proof_due, Some(ip));
    r.apply_key_proof("default/dev", ip, &KeyProof::Proven, 11);
    assert_eq!(
        r.device("default/dev").unwrap().identity,
        IdentityState::Verified
    );
}

#[test]
fn an_unmatched_host_whose_mac_changes_is_scanned_again() {
    let mut r = reg("devices:\n  - name: dev\n");
    let ip: IpAddr = "10.9.0.5".parse().unwrap();
    let obs = |mac: &str| Observation {
        ip: Some(ip),
        mac: Some(mac.into()),
        names: vec![],
        host_keys: vec![],
    };
    r.upsert_discovered(&obs("aa:00:00:00:00:01"), "scan", None, 1);
    r.record_scan(ip, PortState::Open, 2);
    r.record_keyscan_attempt(ip, 3);
    let hour = 3_600_000;
    assert!(!r.scan_keys_due(ip, 4, hour));
    assert!(!r.scan_tcp_due(ip, 4, hour));
    // Same MAC again: nothing new to learn.
    r.upsert_discovered(&obs("aa:00:00:00:00:01"), "neighbor", None, 5);
    assert!(!r.scan_keys_due(ip, 6, hour));
    // A different machine answers at the address now.
    r.upsert_discovered(&obs("bb:00:00:00:00:02"), "neighbor", None, 7);
    assert!(r.scan_tcp_due(ip, 8, hour));
    assert!(r.scan_keys_due(ip, 8, hour));
}

#[test]
fn a_released_address_leaves_the_check_plan_for_a_while() {
    let mut r = reg("devices:\n  - name: dev\n");
    let ip: IpAddr = "10.9.0.5".parse().unwrap();
    let d = r.device_mut("default/dev").unwrap();
    d.rec.current_ip = Some(ip);
    touch_address(&mut d.rec, ip, "probe", None, None, None, 1);
    assert!(r.release_ip("default/dev", "test".into()));
    let now = lablink_core::time::now_ms();
    let plan = r.plan("default/dev", now).unwrap();
    assert!(!plan.candidates.contains(&ip), "{:?}", plan.candidates);
    let later = r
        .plan("default/dev", now + RELEASED_RECHECK_MS + 1)
        .unwrap();
    assert!(later.candidates.contains(&ip), "{:?}", later.candidates);
}

/// A discovery scan that saw the key before the proof leaves a re-check
/// due on a verified device; a new MAC address then still counts.
#[test]
fn a_new_mac_counts_while_an_identity_check_is_due() {
    let ip: IpAddr = "10.9.0.31".parse().unwrap();
    let mut r = reg(
        "sites:\n- id: a\n  name: A\n  devices:\n  - name: box\n    expected_ips: [10.9.0.31]\n",
    );
    let d = r.device_mut("a/box").unwrap();
    d.rec.current_ip = Some(ip);
    d.rec.learned_macs.insert("02:4c:4c:00:00:01".into());
    d.identity = IdentityState::Verified;
    d.identity_ip = Some(ip);
    d.identity_recheck = true;
    let sighting = Observation {
        ip: Some(ip),
        mac: Some("02:4c:4c:00:00:99".into()),
        names: vec![],
        host_keys: vec![],
    };
    assert_eq!(r.observe(&sighting, "neighbor", None, 1), ["a/box"]);
    assert_eq!(r.device("a/box").unwrap().identity, IdentityState::Unknown);
    // Reported once.
    assert!(r.observe(&sighting, "neighbor", None, 2).is_empty());
}

#[test]
fn losing_the_address_does_not_clear_a_mismatch() {
    let mut r = reg("devices:\n  - name: dev\n");
    let d = r.device_mut("default/dev").unwrap();
    d.rec.current_ip = Some("10.9.0.5".parse().unwrap());
    d.identity = IdentityState::Mismatch;
    assert!(r.release_ip("default/dev", "test".into()));
    assert_eq!(
        r.device("default/dev").unwrap().identity,
        IdentityState::Mismatch
    );
}
