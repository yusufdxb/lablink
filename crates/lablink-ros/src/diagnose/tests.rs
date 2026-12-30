use super::*;
use crate::env::RosProcess;
use crate::inspect::{Addr, Distro, Firewall, Host, Link};
use crate::probe::{DeliverySide, Endpoint, NetSide, Watched};

fn link(n: &str) -> Link {
    Link {
        name: n.into(),
        up: true,
        multicast: true,
        wireless: n.starts_with("wl"),
        mtu: Some(1500),
    }
}

fn addr(i: &str, net: &str) -> Addr {
    Addr {
        interface: i.into(),
        net: net.parse().unwrap(),
    }
}

fn machine(name: &str, ip: &str, distro: &str) -> Inspection {
    let mut i = Inspection {
        domains: Default::default(),
        container: None,
        contained: false,
        beside: false,
        unseen: false,
        containers: vec![],
        device: name.into(),
        host: Host {
            hostname: name.into(),
            bash: true,
            python3: true,
            ..Default::default()
        },
        distros: vec![],
        distro: None,
        shell: Default::default(),
        session_env: Default::default(),
        processes: vec![],
        processes_truncated: false,
        unreadable_processes: 0,
        processes_agree: true,
        effective: Default::default(),
        effective_source: EnvSource::Defaults,
        links: vec![link("lo"), link("wlan0"), link("eth0")],
        addresses: vec![
            addr("lo", "127.0.0.1/8"),
            addr("wlan0", &format!("{ip}/24")),
        ],
        routes: vec![],
        multicast_route: Some("wlan0".into()),
        ip_tool: true,
        firewall: Firewall::default(),
        udp_buffer: Some(4 << 20),
        udp_overflows: Some(0),
        daemons: vec![],
        dds: vec![],
        peer_route: None,
        notes: vec![],
        duration_ms: 0,
    };
    with_ros(&mut i, Some(distro));
    i
}

pub(crate) fn with_ros(i: &mut Inspection, distro: Option<&str>) {
    i.distro = distro.map(str::to_string);
    i.distros = distro
        .map(|d| Distro {
            setup: None,
            name: d.into(),
            ros2_cli: true,
            prefix: None,
            managed: false,
            rmws: vec!["rmw_fastrtps_cpp".into(), "rmw_cyclonedds_cpp".into()],
            packages: Default::default(),
        })
        .into_iter()
        .collect();
}

pub(crate) fn with_env(i: &mut Inspection, line: &str) {
    let (k, v) = line.split_once('=').unwrap();
    i.effective.vars.insert(k.into(), v.into());
}

pub(crate) fn net(unicast: bool, multicast: bool) -> NetResult {
    let s = NetSide {
        unicast_rx: 9 * u32::from(unicast),
        multicast_rx: 9 * u32::from(multicast),
        large_rx: 9 * u32::from(unicast),
        large_each: 1,
        sent: 30,
        ping: Some(unicast),
        ..Default::default()
    };
    NetResult {
        here_address: "10.9.0.2".parse().unwrap(),
        robot_address: "10.9.0.11".parse().unwrap(),
        here: s.clone(),
        robot: s,
    }
}

/// Two healthy machines on one Wi-Fi; the robot runs one node.
pub(crate) fn facts(here: &str, robot: &str) -> Facts {
    let h = machine("ws", "10.9.0.2", here);
    let mut r = machine("robot", "10.9.0.11", robot);
    r.effective_source = EnvSource::RunningNodes;
    r.processes = vec![RosProcess {
        pid: 10,
        comm: "python3".into(),
        node: Some("talker".into()),
        ros_args: true,
        helper: false,
        udp: vec![],
        env: Default::default(),
    }];
    let ip = Some("10.9.0.11".parse().unwrap());
    Facts {
        device: "robot".into(),
        path: paths(&h, &r, ip).into_iter().next(),
        here: h,
        robot: r,
        robot_ip: ip,
        via_gateway: false,
        net: Some(net(true, true)),
        net_error: None,
        local_network_denied: false,
    }
}

fn blocking(f: &Facts) -> Vec<(Code, Side)> {
    static_causes(f, None)
        .into_iter()
        .filter(|c| c.blocking)
        .map(|c| (c.code, c.side))
        .collect()
}

#[test]
fn healthy_pair_has_no_static_cause_and_no_health_claim() {
    let f = facts("humble", "humble");
    assert!(static_causes(&f, None).is_empty());
    for c in checks(&f, None, &[], None) {
        if ["delivery", "discovery", "types", "qos"].contains(&c.id.as_str()) {
            assert_eq!(
                c.verdict,
                Verdict::NotTested,
                "{}: no probe, no claim",
                c.id
            );
        }
    }
}

#[test]
fn nothing_passes_for_a_robot_without_ros() {
    let mut f = facts("humble", "humble");
    with_ros(&mut f.robot, None);
    let c = checks(&f, None, &static_causes(&f, None), None);
    for c in c.iter().filter(|c| c.verdict == Verdict::Pass) {
        assert!(
            ["routing", "isolation", "firewall", "multicast"].contains(&c.id.as_str()),
            "{c:?}"
        );
    }
}

#[test]
fn historical_failures_are_named() {
    type Change = fn(&mut Facts);
    let cases: Vec<(Change, Code, Side)> = vec![
        (
            |f| with_env(&mut f.robot, "ROS_DOMAIN_ID=9"),
            Code::DomainMismatch,
            Side::Between,
        ),
        (
            |f| with_env(&mut f.here, "ROS_DOMAIN_ID=abc"),
            Code::DomainInvalid,
            Side::Here,
        ),
        (
            |f| with_env(&mut f.robot, "ROS_LOCALHOST_ONLY=1"),
            Code::LocalhostOnly,
            Side::Robot,
        ),
        (
            |f| f.net = Some(net(true, false)),
            Code::MulticastBlocked,
            Side::Between,
        ),
        (
            // The probes pass and ROS does not.
            |f| f.local_network_denied = true,
            Code::FirewallHere,
            Side::Here,
        ),
        (
            |f| f.net = Some(net(false, false)),
            Code::ClientIsolation,
            Side::Between,
        ),
        (|f| f.via_gateway = true, Code::BehindGateway, Side::Between),
        (|f| f.path = None, Code::NoRoute, Side::Between),
        (
            |f| with_ros(&mut f.here, None),
            Code::RosMissingHere,
            Side::Here,
        ),
        (
            |f| {
                f.robot.distros[0].rmws = vec!["rmw_fastrtps_cpp".into()];
                with_env(&mut f.robot, "RMW_IMPLEMENTATION=rmw_cyclonedds_cpp");
            },
            Code::RmwNotInstalled,
            Side::Robot,
        ),
        (
            |f| f.net.as_mut().unwrap().robot.unicast_rx = 0,
            Code::FirewallRobot,
            Side::Robot,
        ),
    ];
    for (change, code, side) in cases {
        let mut f = facts("humble", "humble");
        change(&mut f);
        assert_eq!(blocking(&f), [(code, side)], "{code:?}");
    }
}

#[test]
fn a_path_that_loses_packets_is_named() {
    let mut f = facts("humble", "humble");
    assert!(lossy(&f).is_none());
    let n = f.net.as_mut().unwrap();
    (n.robot.unicast_rx, n.robot.large_each, n.robot.large_rx) = (10, 3, 28);
    assert!(lossy(&f).is_none(), "one lost packet says nothing");
    f.net.as_mut().unwrap().robot.large_rx = 23;
    let c = lossy(&f).unwrap();
    assert!(c.summary.contains("23 %") && !c.blocking);
}

#[test]
fn cyclone_interface_mistakes() {
    let cy = |n: &str| {
        let mut f = facts("humble", "humble");
        with_env(&mut f.robot, "RMW_IMPLEMENTATION=rmw_cyclonedds_cpp");
        with_env(&mut f.here, "RMW_IMPLEMENTATION=rmw_cyclonedds_cpp");
        f.robot.dds = vec![crate::dds::parse_cyclone(
            &format!("<CycloneDDS><Domain><General><Interfaces><NetworkInterface name=\"{n}\"/></Interfaces></General></Domain></CycloneDDS>"),
            "cyclone.xml",
        )];
        f
    };
    assert_eq!(
        blocking(&cy("enP8p1s0")),
        [(Code::InterfaceMissing, Side::Robot)]
    );
    assert_eq!(blocking(&cy("eth0")), [(Code::InterfaceWrong, Side::Robot)]);
    assert!(blocking(&cy("wlan0")).is_empty());
    // A Cyclone file is irrelevant to nodes that run Fast DDS.
    let mut f = cy("enP8p1s0");
    f.robot.effective.vars.clear();
    f.here.effective.vars.clear();
    assert!(blocking(&f).is_empty());
    // No configuration, but the running nodes chose the other interface.
    let mut f = cy("wlan0");
    f.robot.dds.clear();
    f.robot.addresses.push(addr("eth0", "192.168.123.18/24"));
    f.robot.processes[0].udp = vec![("192.168.123.18".parse().unwrap(), 40000)];
    assert_eq!(blocking(&f), [(Code::InterfaceWrong, Side::Robot)]);
    f.robot.processes[0].udp = vec![("10.9.0.11".parse().unwrap(), 40000)];
    assert!(blocking(&f).is_empty());
}

#[test]
fn stale_environments_and_mixed_distributions_warn() {
    let mut f = facts("jazzy", "humble");
    f.robot.shell.sourced = vec!["humble".into()];
    f.robot.shell.lines = vec![crate::env::ShellLine {
        file: "/home/u/.bashrc".into(),
        line: 3,
        key: "ROS_DOMAIN_ID".into(),
        value: "42".into(),
        approximate: false,
    }];
    let c = static_causes(&f, None);
    let codes: Vec<Code> = c.iter().map(|c| c.code).collect();
    assert_eq!(codes, [Code::StaleShellEnv, Code::DistroMismatch]);
    assert!(c.iter().all(|c| !c.blocking));
}

#[test]
fn paths_skip_container_bridges_and_find_tailscale() {
    let mut h = machine("ws", "10.9.0.2", "humble");
    let mut r = machine("robot", "10.9.1.11", "humble");
    h.links.push(link("docker0"));
    r.links.push(link("docker0"));
    h.addresses.push(addr("docker0", "172.17.0.1/16"));
    r.addresses.push(addr("docker0", "172.17.0.2/16"));
    assert!(paths(&h, &r, None).is_empty(), "docker0 connects nothing");
    r.links.push(link("tailscale0"));
    r.addresses.push(addr("tailscale0", "100.64.0.9/32"));
    h.peer_route = Some(("tailscale0".into(), "100.64.0.1".parse().unwrap()));
    let p = paths(&h, &r, Some("100.64.0.9".parse().unwrap()));
    assert_eq!(p.len(), 1);
    assert_eq!(p[0].kind, PathKind::Tailscale);
    // Reached at an address the robot does not hold: NAT, no path.
    assert!(paths(&h, &r, Some("100.64.0.77".parse().unwrap())).is_empty());
}

fn delivered() -> Delivery {
    let s = DeliverySide {
        small_rx: 5,
        big_rx: 2,
        ..Default::default()
    };
    Delivery {
        here: s.clone(),
        robot: s,
        expected: vec![],
        relay: false,
    }
}

#[test]
fn delivery_results() {
    let f = facts("humble", "humble");
    let codes = |change: fn(&mut Delivery)| -> Vec<(Code, bool)> {
        let mut d = delivered();
        change(&mut d);
        delivery_causes(&f, true, &Ok(d), None)
            .into_iter()
            .map(|c| (c.code, c.blocking))
            .collect()
    };
    assert!(codes(|_| ()).is_empty());
    assert_eq!(
        codes(|d| d.robot.small_rx = 0),
        [(Code::OneWayDelivery, true)]
    );
    assert_eq!(
        codes(|d| d.here.big_rx = 0),
        [(Code::LargeMessagesLost, false)]
    );
    assert_eq!(
        codes(|d| d.here.error = Some("failed to create domain".into())),
        [(Code::ProbeFailed, true)]
    );
    assert_eq!(
        codes(|d| d.robot.nodes = vec!["/talker".into()]),
        [(Code::GraphHidden, true)]
    );
    // Finding each other and passing messages are told apart.
    let mut d = delivered();
    (d.here.small_rx, d.here.matched_ms, d.robot.matched_ms) = (0, None, Some(2100));
    assert_eq!(
        delivery_causes(&f, true, &Ok(d), None)[0].evidence,
        [
            "this computer did not find the other end",
            "robot found the other end after 2.1 s"
        ]
    );
    // Between distributions that is how it always looks.
    let mut d = delivered();
    d.robot.nodes = vec!["/talker".into()];
    assert!(!delivery_causes(&f, false, &Ok(d), None)[0].blocking);
}

#[test]
fn qos_types_and_watched_topics() {
    let f = facts("humble", "humble");
    let ep = |n: &str, r: &str| Endpoint {
        node: n.into(),
        type_name: "sensor_msgs/msg/Image".into(),
        reliability: r.into(),
        durability: "VOLATILE".into(),
    };
    let mut d = delivered();
    d.here.topics = vec![Topic {
        name: "/camera".into(),
        types: vec![],
        pubs: vec![ep("/cam", "BEST_EFFORT")],
        subs: vec![ep("/view", "RELIABLE"), ep("/ok", "BEST_EFFORT")],
    }];
    // Both ends report the same graph; the problem is listed once.
    d.robot.topics = d.here.topics.clone();
    d.here.watched = vec![
        Watched {
            topic: "/go2".into(),
            type_name: Some("unitree_go/msg/LowState".into()),
            publishers: 1,
            error: Some("missing-type".into()),
            ..Default::default()
        },
        Watched {
            topic: "/quiet".into(),
            publishers: 1,
            ..Default::default()
        },
    ];
    let defs = |x: Option<&str>| -> MsgDefs {
        [("a_msgs/msg/T".to_string(), x.map(str::to_string))].into()
    };
    let c = delivery_causes(&f, true, &Ok(d), Some((&defs(Some("1")), &defs(Some("2")))));
    let codes: Vec<Code> = c.iter().map(|c| c.code).collect();
    assert_eq!(
        codes,
        [
            Code::MissingMessageType,
            Code::TopicSilent,
            Code::QosIncompatible,
            Code::TypeDefinitionMismatch
        ]
    );
    let c = delivery_causes(
        &f,
        true,
        &Ok(delivered()),
        Some((&defs(None), &defs(Some("2")))),
    );
    assert_eq!(c[0].code, Code::MissingMessageType);
}

#[test]
fn secrets_in_settings_are_not_reported() {
    let mut f = facts("humble", "humble");
    with_env(&mut f.robot, "ROS_DOMAIN_ID=<Password>hunter2</Password>");
    let c = static_causes(&f, None);
    assert!(!c.is_empty() && !format!("{c:?}").contains("hunter2"));
}

fn announced(from: &str, at: &[&str]) -> crate::probe::Announced {
    crate::probe::Announced {
        from: from.into(),
        vendor: "fastdds".into(),
        addresses: at.iter().map(|s| s.to_string()).collect(),
    }
}

#[test]
fn announced_addresses_are_compared_with_the_path() {
    let f = facts("humble", "humble");
    let mut d = Delivery {
        here: DeliverySide::default(),
        robot: DeliverySide::default(),
        expected: vec![],
        relay: false,
    };
    d.robot.announced = vec![announced("10.9.0.11", &["10.9.0.11", "172.17.0.1"])];
    assert!(locators(&f, &d).is_empty(), "one that is right is enough");
    d.robot.announced = vec![announced("10.9.0.11", &["10.9.0.99"])];
    let c = &locators(&f, &d)[0];
    assert_eq!(
        (c.finding.as_deref(), c.side),
        (Some("stale-locators"), Side::Robot)
    );
    let r = remedy(c).unwrap();
    assert!(!r.automatic && r.restart == Some(Side::Robot));
    // Both have a 127.0.0.1: what this end hears from it is its own.
    let mut e = d.clone();
    e.robot.announced.clear();
    e.here.announced = vec![announced("127.0.0.1", &["127.0.0.1"])];
    assert!(locators(&f, &e).iter().all(|c| c.side == Side::Here));
    let mut f = f;
    f.robot.addresses.push(addr("eth0", "10.55.0.1/24"));
    d.robot.announced = vec![announced("10.9.0.11", &["10.55.0.1"])];
    assert_eq!(
        locators(&f, &d)[0].finding.as_deref(),
        Some("unreachable-locators")
    );
}

#[test]
fn discovery_and_delivery_are_told_apart() {
    let f = facts("humble", "humble");
    let of = |here: Option<u64>, robot: Option<u64>, own: u32| {
        let d = Delivery {
            here: DeliverySide {
                matched_ms: here,
                self_rx: Some(own),
                ..Default::default()
            },
            robot: DeliverySide {
                matched_ms: robot,
                self_rx: Some(1),
                ..Default::default()
            },
            expected: vec![],
            relay: false,
        };
        delivery_causes(&f, true, &Ok(d), None)
            .into_iter()
            .map(|c| (c.finding.unwrap_or_default(), c.side))
            .collect::<Vec<_>>()
    };
    let one = |s: &str| vec![(s.to_string(), Side::Between)];
    assert_eq!(of(None, None, 1), one("not-discovered"));
    assert_eq!(of(Some(1), None, 1), one("discovered-one-way"));
    assert_eq!(of(Some(1), Some(1), 1), one("discovered-but-no-data"));
    assert_eq!(
        of(None, None, 0)[0],
        ("local-ros-failure".to_string(), Side::Here)
    );
}

#[test]
fn every_blocking_static_cause_has_a_correction() {
    let mut f = facts("humble", "humble");
    with_env(&mut f.here, "ROS_DOMAIN_ID=3");
    with_env(&mut f.robot, "ROS_LOCALHOST_ONLY=1");
    f.net = Some(net(true, false));
    for c in static_causes(&f, None).iter().filter(|c| c.blocking) {
        let r = remedy(c).unwrap_or_else(|| panic!("{c:?}"));
        assert_eq!(r.permission.is_some(), c.side == Side::Robot, "{c:?}");
    }
}

#[test]
fn a_discovery_server_has_two_right_names() {
    let mut f = facts("humble", "humble");
    with_env(&mut f.robot, "ROS_DISCOVERY_SERVER=127.0.0.1:11811");
    let code = |f: &Facts| {
        static_causes(f, None)
            .into_iter()
            .find(|c| c.code == Code::DiscoveryServer)
    };
    let c = code(&f).unwrap();
    assert!(remedy(&c).unwrap().automatic);
    with_env(&mut f.here, "ROS_DISCOVERY_SERVER=10.9.0.11:11811");
    assert!(code(&f).is_none());
    // Only this computer uses one: nothing LabLink could join.
    let mut f = facts("humble", "humble");
    with_env(&mut f.here, "ROS_DISCOVERY_SERVER=10.9.0.11:11811");
    assert!(!remedy(&code(&f).unwrap()).unwrap().automatic);
}

#[test]
fn a_receive_buffer_too_small_for_cyclone_is_named_on_its_side() {
    let sides = |f: &Facts| {
        receive_buffers(f)
            .iter()
            .map(|c| (c.side, c.finding.clone().unwrap(), c.blocking))
            .collect::<Vec<_>>()
    };
    let small = |b: bool| ("receive-buffer".to_string(), b);
    let mut f = facts("humble", "humble");
    (f.here.udp_buffer, f.robot.udp_buffer) = (Some(212_992), Some(212_992));
    f.robot.udp_overflows = Some(1234);
    assert_eq!(sides(&f), [], "Fast DDS on both");

    // The robot uses Cyclone DDS: then so does an environment for it here.
    with_env(&mut f.robot, "RMW_IMPLEMENTATION=rmw_cyclonedds_cpp");
    let (n, b) = small(false);
    assert_eq!(
        sides(&f),
        [(Side::Here, n.clone(), b), (Side::Robot, n.clone(), b)]
    );
    let c = &receive_buffers(&f)[1];
    assert!(c.evidence[0].contains("212992") && c.evidence[1].contains("1234"));
    let r = remedy(c).unwrap();
    assert!(r.what.contains("net.core.rmem_max=1048576") && r.what.contains("of robot"));
    assert!(!r.automatic && r.permission.is_none() && r.restart == Some(Side::Robot));

    // Just enough, just not, and unknown.
    (f.here.udp_buffer, f.robot.udp_buffer) = (Some(1 << 19), None);
    assert_eq!(
        sides(&f),
        [(Side::Robot, "receive-buffer-unknown".into(), false)]
    );
    f.here.udp_buffer = Some((1 << 19) - 1);
    assert_eq!(sides(&f)[0], (Side::Here, n, b));
    assert!(remedy(&receive_buffers(&f)[0]).unwrap().restart == Some(Side::Here));

    // Configured sizes, on the robot, in its domain.
    f.here.udp_buffer = Some(1 << 20);
    with_env(&mut f.robot, "ROS_DOMAIN_ID=7");
    let mut set = |have: u64, x: &[&str]| {
        f.robot.udp_buffer = Some(have);
        f.robot.dds = x
            .iter()
            .map(|x| crate::dds::parse_cyclone(&format!("<CycloneDDS>{x}</CycloneDDS>"), "x"))
            .collect();
        receive_buffers(&f)
    };
    let size = |a: &str| format!("<SocketReceiveBufferSize {a}/>");
    let c = set(1 << 20, &[&size("max=\"4MB\"")]);
    assert!(!c[0].blocking && c[0].hint.as_ref().unwrap().contains("rmem_max=4194304"));
    let ten = size("min=\"10MB\"");
    let c = set(1 << 20, &[&ten]);
    assert!(c[0].blocking && c[0].summary.contains("do not start"));
    assert!(
        set(1 << 20, &[&size("min=\"2MB\"")]).is_empty(),
        "exactly twice"
    );
    // Smaller sizes than the default are a choice.
    assert!(set(212_992, &[&size("min=\"100kB\"")]).is_empty());
    assert!(set(212_992, &[&size("max=\"300kB\"")]).is_empty());
    // Another file, or another domain: no claim that nothing starts.
    assert!(set(212_992, &[&ten, &size("min=\"100kB\"")]).is_empty());
    let other = |d: u32| format!("<Domain id=\"{d}\">{ten}</Domain>");
    assert!(!set(212_992, &[&other(1)])[0].blocking);
    assert!(set(212_992, &[&other(7)])[0].blocking);
}

#[test]
fn a_mac_that_keeps_lablink_off_the_network_is_named_and_a_relay_gets_around_it() {
    let mut f = facts("humble", "humble");
    f.local_network_denied = true;
    let c = static_causes(&f, None);
    let c = c.iter().find(|c| c.code == Code::FirewallHere).unwrap();
    assert!(c.summary.contains("macOS") && crate::plan::relay_helps(c));
    assert!(c.hint.as_ref().unwrap().contains("Local Network"));
    // Over a tailnet it does not matter.
    f.path.as_mut().unwrap().kind = PathKind::Tailscale;
    assert!(!static_causes(&f, None)
        .iter()
        .any(|c| c.code == Code::FirewallHere));
}
