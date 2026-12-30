//! The repair transaction against a simulated pair of machines: scripts are
//! recognized by their content and answered from a small world state, so
//! every change the engine makes is visible.

use super::*;
use std::sync::Mutex;

#[derive(Default)]
struct World {
    here_env: String,
    robot_env: String,
    here_distro: Option<&'static str>,
    robot_distro: Option<&'static str>,
    /// Cyclone DDS is not installed here.
    fast_only: bool,
    ufw: bool,
    /// UDP from the robot is dropped here until a rule allows it.
    here_blocked: bool,
    /// Messages arrive (when nothing blocks them).
    delivers: bool,
    /// Not in the user's own environment, though.
    own_fails: bool,
    rule: bool,
    undo_fails: bool,
    sudo_fails: bool,
    file: bool,
    relay_fails: bool,
    keys_fail: bool,
    /// Test messages pass, but the robot's own nodes are not reachable.
    nodes_hidden: bool,
    /// It fails because SSH was dropped before the login: tried again.
    relay_dropped: bool,
    relay_delay: Option<Duration>,
    no_path: bool,
    /// The robot's SSH session fails like this.
    ssh: Option<RemoteError>,
    images: &'static str,
    /// What the robot says about its containers.
    containers: &'static str,
    /// More sections of what the robot says about itself.
    more: &'static str,
    log: Vec<String>,
}

struct End<'a> {
    world: &'a Mutex<World>,
    robot: bool,
}

fn inspection(
    distro: Option<&str>,
    env: &str,
    ip: &str,
    peer: &str,
    node: bool,
    ufw: bool,
) -> String {
    let d = distro
        .map(|d| format!("distro={d} ros2=yes\n  rmw=rmw_fastrtps_cpp\n  rmw=rmw_cyclonedds_cpp\n"))
        .unwrap_or_default();
    let vars: String = env.lines().map(|l| format!("  env {l}\n")).collect();
    let proc = if node {
        format!(
            "pid=10 comm=python3\n  node=talker\n  rosargs=yes\n  env ROS_DISTRO={}\n{vars}",
            distro.unwrap_or("")
        )
    } else {
        String::new()
    };
    format!("@@ll:host@@\nhome=/h\nuser=u\nhostname=x\narch=x86_64\nbash=yes\npython3=yes\n@@ll:distros@@\n{d}@@ll:session_env@@\n{env}\n@@ll:shell_files@@\n@@ll:processes@@\n{proc}@@ll:interfaces@@\n2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n@@ll:addresses@@\n2: eth0    inet {ip}/24 scope global eth0\n@@ll:peer_route@@\n{peer} dev eth0 src {ip} uid 0\n@@ll:udp_buffer@@\nmax=212992\noverflows=5\n@@ll:firewall@@\nENABLED={}\n@@ll:end@@\n", if ufw { "yes" } else { "no" })
}

impl Remote for End<'_> {
    fn run(&self, _: &str, s: &str, _: Duration) -> Result<String, RemoteError> {
        let mut w = self.world.lock().unwrap();
        if self.robot {
            if let Some(e) = &w.ssh {
                return Err(e.clone());
            }
        }
        let blocked = w.here_blocked && !w.rule;
        Ok(if s.contains("@@ll:host@@") {
            if self.robot {
                inspection(
                    w.robot_distro,
                    &w.robot_env,
                    if w.no_path {
                        "192.168.7.7"
                    } else {
                        "10.9.0.11"
                    },
                    "10.9.0.2",
                    true,
                    false,
                )
                .replace("@@ll:end@@", &format!("{}@@ll:end@@", w.more))
            } else {
                let i = inspection(
                    w.here_distro,
                    &w.here_env,
                    "10.9.0.2",
                    "10.9.0.11",
                    false,
                    w.ufw,
                );
                if w.fast_only {
                    i.replace("  rmw=rmw_cyclonedds_cpp\n", "")
                } else {
                    i
                }
            }
        } else if s == crate::script::CONTAINERS {
            w.containers.to_string()
        } else if s.contains("ros2 daemon") {
            assert!(
                !self.robot,
                "ros2 daemon refresh must never run on the robot"
            );
            // With a relay the helper would tell other accounts the topics.
            if s.contains("ros2 daemon start") {
                assert_eq!(
                    s.contains("ROS_SECURITY_KEYSTORE="),
                    s.contains("/etc/passwd") || s.contains("dscl . ")
                );
            }
            w.log.push(
                if s.contains("ros2 daemon start") {
                    "ros2 helper started"
                } else {
                    "ros2 helper ended"
                }
                .into(),
            );
            "@@ll:end@@\n".into()
        } else if s.contains("create_keystore") {
            w.log.push("keys".into());
            if w.keys_fail {
                return Ok("ros2: invalid choice: 'security'\n@@ll:end@@\n".into());
            }
            let k: std::collections::BTreeMap<_, _> =
                crate::keys::FILES.iter().map(|n| (*n, "pem")).collect();
            format!("@@keys {}\n", serde_json::to_string(&k).unwrap())
        } else if s.contains("LLN u") {
            let n = u8::from(self.robot || !blocked);
            format!("@@probe {{\"unicast_rx\":{n},\"multicast_rx\":{n},\"large_rx\":{n},\"ping\":true}}\n")
        } else if s.contains("_lablink_probe_") {
            w.log.push(format!(
                "probe {}",
                if self.robot { "robot" } else { "here" }
            ));
            // Bound to another interface: no program of the robot's is seen
            // from here, while the test's own two ends reach each other.
            let talker =
                if w.nodes_hidden && !self.robot && !s.contains("export ROS_SECURITY_KEYSTORE") {
                    ""
                } else {
                    "\"/talker\""
                };
            // Only a managed environment has a file to look at.
            let own = !self.robot && !s.contains("env.sh");
            if own {
                w.log.push("probe own".into());
            }
            let n = u8::from(w.delivers && (self.robot || !blocked) && !(own && w.own_fails));
            format!("@@probe {{\"small_rx\":{n},\"big_rx\":{n},\"nodes\":[{talker}],\"matched_ms\":5}}\n")
        } else if s.contains("image inspect") && s.contains("for e in") {
            w.images.to_string()
        } else if s.contains("ufw show added") {
            if w.undo_fails || w.sudo_fails {
                "sudo: a password is required\n".into()
            } else if w.rule {
                "@@present\n@@ok\n".into()
            } else {
                "@@absent\n@@ok\n".into()
            }
        } else if s.contains("if [ -e") && s.contains("ros-env") {
            if w.file {
                "@@present\n@@ok\n"
            } else {
                "@@absent\n@@ok\n"
            }
            .into()
        } else if s.contains("ufw delete") {
            w.log.push("ufw delete".into());
            if w.undo_fails {
                "sudo: a password is required\n".into()
            } else {
                w.rule = false;
                "@@ok\n".into()
            }
        } else if s.contains("ufw allow") {
            w.log.push("ufw allow".into());
            w.rule = true;
            "@@ok\n".into()
        } else if s.contains("rm -f") && s.contains("ros-env") {
            w.log.push("robot file removed".into());
            w.file = false;
            "@@ok\n".into()
        } else if s.contains("ros-env") {
            w.log.push("robot file".into());
            w.file = true;
            "@@ok\n".into()
        } else {
            w.log.push(format!("other: {}", &s[..s.len().min(60)]));
            String::new()
        })
    }
}

/// A relay that comes up unless the world says otherwise.
struct FakeRelay<'a>(&'a Mutex<World>);
struct FakeSession(bool, bool);
impl Session for FakeSession {
    fn status(&self) -> crate::relay::Status {
        crate::relay::Status {
            up: self.0,
            missing_on_robot: vec!["unitree_go/msg/LowState".into()],
            ..Default::default()
        }
    }
    fn ended(&mut self) -> Option<String> {
        (!self.0).then(|| {
            if self.1 {
                "robot: kex_exchange_identification: read: Connection reset by peer".into()
            } else {
                "robot: no rclpy".into()
            }
        })
    }
}
impl Relay for FakeRelay<'_> {
    fn start(&self, _: &str, p: &Plan, _: &Path) -> Result<Box<dyn Session>, String> {
        let mut w = self.0.lock().unwrap();
        w.log.push(format!("relay send={:?}", p.send));
        if let Some(d) = w.relay_delay {
            drop(w);
            std::thread::sleep(d);
            w = self.0.lock().unwrap();
        }
        Ok(Box::new(FakeSession(!w.relay_fails, w.relay_dropped)))
    }
}

struct Lab {
    dir: tempfile::TempDir,
    world: Mutex<World>,
}

impl Lab {
    fn new(change: impl FnOnce(&mut World)) -> Lab {
        let mut w = World {
            here_distro: Some("humble"),
            robot_distro: Some("humble"),
            robot_env: "ROS_DOMAIN_ID=7".into(),
            delivers: true,
            containers: "@@ll:end@@\n",
            more: "",
            ..Default::default()
        };
        change(&mut w);
        Lab {
            dir: tempfile::tempdir().unwrap(),
            world: Mutex::new(w),
        }
    }
    fn at() -> Located {
        Located {
            host: vec!["SHA256:k".into()],
            id: "lab/robot".into(),
            ip: Some("10.9.0.11".parse().unwrap()),
            via_gateway: false,
        }
    }
    fn store(&self) -> Store {
        Store::new(self.dir.path())
    }
    fn with<T>(&self, f: impl FnOnce(&Engine) -> T) -> T {
        let store = self.store();
        f(&Engine {
            here: &End {
                world: &self.world,
                robot: false,
            },
            robot: &End {
                world: &self.world,
                robot: true,
            },
            store: &store,
            relay: &FakeRelay(&self.world),
            unattended: false,
            progress: &|_| {},
            cancel: None,
        })
    }
    fn connect(&self, allow: &[Permission]) -> Outcome {
        self.with(|e| {
            e.connect(
                &Lab::at(),
                &ConnectOptions {
                    allow: allow.to_vec(),
                    background: false,
                    keep_relay: false,
                },
            )
            .unwrap()
        })
    }
    fn profile(&self) -> Profile {
        self.store().load("lab/robot").unwrap().unwrap()
    }
    fn set(&self, f: impl FnOnce(&mut World)) {
        f(&mut self.world.lock().unwrap())
    }
    fn log(&self) -> Vec<String> {
        std::mem::take(&mut self.world.lock().unwrap().log)
    }
    fn files(&self) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(self.store().dir("lab/robot").unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }
}

fn blocked(w: &mut World) {
    w.ufw = true;
    w.here_blocked = true;
}

#[test]
fn a_verified_environment_is_kept_and_remembered() {
    let l = Lab::new(|_| ());
    let o = l.connect(&[]);
    assert_eq!(o.state, State::Connected, "{o:?}");
    assert_eq!(l.files(), ["env.sh", "profile.json"]);
    let env = std::fs::read_to_string(o.env_file.unwrap()).unwrap();
    assert!(env.contains("export ROS_DOMAIN_ID=7\n"));
    let p = l.profile();
    assert_eq!(p.verified.unwrap().spec.domain, 7);
    assert!(p.applied.is_empty() && p.retry.failures == 0);
}

#[test]
fn working_ssh_and_network_without_messages_is_never_a_connection() {
    let l = Lab::new(|w| w.delivers = false);
    let o = l.connect(&[]);
    assert_eq!(o.state, State::Failed);
    assert!(o.environment.is_none() && o.env_file.is_none());
    assert_eq!(l.files(), ["profile.json"], "no candidate stays");
    assert!(o.attempts.iter().all(|a| a.result == AttemptResult::Failed));
    let c = l.with(|e| e.check(&Lab::at()).unwrap());
    assert!(!c.state.works());
}

#[test]
fn a_check_changes_nothing() {
    let l = Lab::new(blocked);
    let o = l.with(|e| e.check(&Lab::at()).unwrap());
    assert!(!o.state.works() && o.causes.iter().any(|c| c.code == Code::FirewallHere));
    assert!(l.log().iter().all(|x| x.starts_with("probe")));
    assert_eq!(l.files(), ["profile.json"]);
}

#[test]
fn the_firewall_needs_permission() {
    let l = Lab::new(blocked);
    let o = l.connect(&[]);
    assert_eq!(o.state, State::ActionRequired);
    assert!(o
        .needs
        .iter()
        .any(|n| n.permission == Some(Permission::Firewall)));
    assert!(!l.world.lock().unwrap().rule && l.log().is_empty());
    let o = l.connect(&[Permission::Firewall]);
    assert_eq!(o.state, State::Connected, "{o:?}");
    assert!(l.profile().applied[0].committed);
    // Used by a verified connection: only `disconnect` removes it.
    l.connect(&[]);
    assert!(l.world.lock().unwrap().rule);
    assert_eq!(l.with(|e| e.disconnect(&Lab::at()).unwrap()).len(), 1);
    assert!(!l.world.lock().unwrap().rule);
    assert!(l.store().load("lab/robot").unwrap().is_none());
}

#[test]
fn a_failed_repair_is_rolled_back() {
    let l = Lab::new(|w| {
        blocked(w);
        w.delivers = false;
    });
    let o = l.connect(&[Permission::Firewall]);
    assert!(!o.state.works());
    assert!(!o.attempts[0].rolled_back.is_empty());
    assert!(!l.world.lock().unwrap().rule);
    assert!(l.profile().applied.is_empty());
    let log = l.log();
    let n = |s: &str| log.iter().filter(|x| *x == s).count();
    assert_eq!(n("ufw allow"), n("ufw delete"));
}

#[test]
fn a_rule_that_was_already_there_is_never_recorded_or_removed() {
    let l = Lab::new(|w| w.rule = true);
    let a = Action::AllowUdp {
        tool: "ufw".into(),
        from: "10.9.0.11".parse().unwrap(),
        low: 9150,
        high: 9399,
    };
    l.with(|e| {
        let mut p = Profile::new("lab/robot");
        e.apply(&Lab::at(), &mut p, &a).unwrap();
        assert!(p.applied.is_empty());
        assert!(e.rollback(&Lab::at(), &mut p).unwrap().is_empty());
    });
    assert!(l.world.lock().unwrap().rule && l.log().is_empty());
}

#[test]
fn a_missing_sudo_changes_and_records_nothing() {
    let l = Lab::new(|w| {
        blocked(w);
        w.sudo_fails = true;
    });
    for _ in 0..2 {
        let o = l.connect(&[Permission::Firewall]);
        assert!(!o.state.works());
        assert!(o.attempts[0].detail.contains("password is required"));
        assert!(o.attempts[0].rolled_back.is_empty());
        assert!(l.profile().applied.is_empty());
    }
    l.with(|e| e.disconnect(&Lab::at())).unwrap();
}

#[test]
fn a_lost_rule_is_applied_again() {
    let l = Lab::new(blocked);
    l.connect(&[Permission::Firewall]);
    l.set(|w| w.rule = false);
    let o = l.connect(&[Permission::Firewall]);
    assert_eq!(o.state, State::Connected);
    assert!(l.world.lock().unwrap().rule);
    assert_eq!(l.profile().applied.len(), 1);
    assert!(l.profile().applied[0].committed);
}

#[test]
fn a_rule_does_not_outlive_a_connect_that_needs_the_robot_to_change() {
    let l = Lab::new(|w| {
        blocked(w);
        w.robot_env = "ROS_DOMAIN_ID=7\nROS_LOCALHOST_ONLY=1".into();
    });
    let o = l.connect(&[Permission::Firewall, Permission::RobotEnv]);
    assert_eq!(o.state, State::ActionRequired);
    assert!(!l.world.lock().unwrap().rule);
    let a = l.profile().applied;
    assert!(a.len() == 1 && a[0].action.on_robot());
}

#[test]
fn a_permission_for_one_run_does_not_cover_later_checks() {
    let l = Lab::new(|w| w.here_distro = Some("jazzy"));
    assert!(l.connect(&[Permission::CrossDistro]).state.works());
    l.log();
    for o in [
        l.with(|e| e.check(&Lab::at()).unwrap()),
        l.with(|e| e.recover(&Lab::at(), false).unwrap()),
    ] {
        assert!(!o.state.works());
    }
    assert!(l.log().is_empty(), "no node joined");
    l.with(|e| {
        e.configure(&Lab::at(), |p| {
            p.policy.allow = vec![Permission::CrossDistro];
            Ok(())
        })
        .unwrap()
    });
    assert_eq!(
        l.with(|e| e.check(&Lab::at()).unwrap()).state,
        State::Limited
    );
    // The robot was upgraded after a plain connection.
    let l = Lab::new(|_| ());
    l.connect(&[]);
    l.set(|w| w.robot_distro = Some("jazzy"));
    l.log();
    assert_eq!(
        l.with(|e| e.check(&Lab::at()).unwrap()).state,
        State::Unverified
    );
    assert!(l.log().is_empty());
}

#[test]
fn a_lost_robot_is_not_shown_as_connected() {
    let l = Lab::new(|_| ());
    l.connect(&[]);
    l.with(|e| e.lost("lab/robot", State::Unreachable, "offline").unwrap());
    let p = l.profile();
    assert_eq!(p.state, State::Unreachable);
    assert!(p.verified.is_some(), "remembered for when it returns");
}

fn interrupted(l: &Lab) {
    let mut p = Profile::new("lab/robot");
    p.applied.push(Applied {
        action: Action::AllowUdp {
            tool: "ufw".into(),
            from: "10.9.0.11".parse().unwrap(),
            low: 9150,
            high: 9399,
        },
        committed: false,
        at_ms: 1,
        until: None,
    });
    l.store().save(&p).unwrap();
    l.set(|w| w.rule = true);
}

#[test]
fn an_interrupted_repair_is_undone_by_the_next_run() {
    let l = Lab::new(|_| ());
    interrupted(&l);
    l.with(|e| e.check(&Lab::at()).unwrap());
    assert!(!l.world.lock().unwrap().rule);
    let p = l.profile();
    assert!(p.applied.is_empty());
    assert!(p.history.iter().any(|h| h.event == "rollback"));
}

#[test]
fn a_change_that_cannot_be_undone_stays_on_record() {
    let l = Lab::new(|w| w.undo_fails = true);
    interrupted(&l);
    let e = l.with(|e| e.disconnect(&Lab::at())).unwrap_err();
    assert!(e.contains("password is required"), "{e}");
    assert_eq!(l.profile().applied.len(), 1);
    l.set(|w| w.undo_fails = false);
    l.with(|e| e.disconnect(&Lab::at())).unwrap();
    assert!(!l.world.lock().unwrap().rule);
}

#[test]
fn the_daemon_never_downloads_or_touches_a_firewall() {
    let l = Lab::new(|_| ());
    l.connect(&[]);
    l.with(|e| {
        e.configure(&Lab::at(), |p| {
            p.policy.allow = Permission::ALL.to_vec();
            Ok(())
        })
        .unwrap()
    });
    l.set(blocked);
    l.log();
    let o = l.with(|e| e.recover(&Lab::at(), true).unwrap());
    assert!(!o.state.works());
    assert!(!l.log().iter().any(|x| x.starts_with("ufw")));
    let p = l.profile();
    assert_eq!(p.retry.failures, 1);
    assert!(p.verified.is_some(), "the last working setup is kept");
}

#[test]
fn the_daemon_follows_a_robot_that_changed_domain() {
    let l = Lab::new(|_| ());
    l.connect(&[]);
    // The remembered domain no longer delivers; the new one does.
    l.set(|w| w.robot_env = "ROS_DOMAIN_ID=8".into());
    // The fake cannot tell domains apart, so the check itself still passes;
    // the static cause is what must be reported.
    let o = l.with(|e| e.check(&Lab::at()).unwrap());
    assert!(o
        .causes
        .iter()
        .any(|c| c.code == Code::DomainMismatch && c.blocking));
    let o = l.connect(&[]);
    assert_eq!(o.environment.unwrap().domain, 8);
}

#[test]
fn identity_mismatch_and_lost_ssh_stop_without_forgetting() {
    let l = Lab::new(|_| ());
    l.connect(&[]);
    for (e, want) in [
        (
            RemoteError::Mismatch("host key".into()),
            State::IdentityMismatch,
        ),
        (RemoteError::Failed("no route".into()), State::Unreachable),
    ] {
        l.set(|w| w.ssh = Some(e));
        l.log();
        let o = l.with(|e| e.recover(&Lab::at(), false).unwrap());
        assert_eq!(o.state, want);
        assert!(l.log().is_empty(), "no probe, no repair");
        assert!(l.profile().verified.is_some());
    }
}

#[test]
fn mixed_distributions_are_not_joined_without_permission() {
    let l = Lab::new(|w| w.here_distro = Some("jazzy"));
    let o = l.connect(&[]);
    assert_eq!(o.state, State::ActionRequired);
    assert!(l.log().is_empty(), "no node of another distribution");
    let c = l.with(|e| e.check(&Lab::at()).unwrap());
    assert!(l.log().is_empty() && !c.state.works());
    let o = l.connect(&[Permission::CrossDistro]);
    assert_eq!(o.state, State::Limited, "never plain connected");
    // An isolated environment of the right distribution is not a compromise.
    let l = Lab::new(|w| {
        w.here_distro = Some("jazzy");
        w.images = "engine=docker\nimage=lablink-ros-env:humble\n";
    });
    let o = l.connect(&[]);
    assert_eq!(o.state, State::Connected, "{o:?}");
    assert!(matches!(
        o.environment.unwrap().runtime,
        Runtime::Container { .. }
    ));
}

#[test]
fn an_environment_that_can_crash_the_robots_nodes_is_never_used() {
    let cyclone = "ROS_DOMAIN_ID=7\nRMW_IMPLEMENTATION=rmw_cyclonedds_cpp";
    let lab = |here, robot, env: &str, fast_only| {
        Lab::new(|w| {
            (w.here_distro, w.robot_distro) = (Some(here), Some(robot));
            (w.robot_env, w.fast_only) = (env.into(), fast_only);
        })
    };
    for robot in ["humble", "jazzy"] {
        let l = lab("lyrical", robot, cyclone, true);
        let o = l.connect(&[Permission::CrossDistro]);
        assert!(!o.state.works(), "{o:?}");
        assert!(l.log().is_empty(), "no node joined the robot's domain");
        let c = o.causes.iter().find(|c| c.code == Code::DistroMismatch);
        assert!(c.unwrap().hint.as_ref().unwrap().contains("crash"));
        // Nor with a robot that seems to use Fast DDS: LabLink cannot see
        // every program there.
        let l = lab("lyrical", robot, "ROS_DOMAIN_ID=7", true);
        assert!(!l.connect(&[Permission::CrossDistro]).state.works());
        assert!(l.log().is_empty());
        // With Cyclone DDS here it is only not recommended.
        let l = lab("lyrical", robot, cyclone, false);
        assert_eq!(l.connect(&[Permission::CrossDistro]).state, State::Limited);
    }
    let l = lab("jazzy", "humble", cyclone, true);
    assert_eq!(l.connect(&[Permission::CrossDistro]).state, State::Limited);
    // Stored by an earlier version.
    l.with(|e| {
        e.configure(&Lab::at(), |p| {
            p.policy.allow = vec![Permission::CrossDistro];
            let spec = &mut p.verified.as_mut().unwrap().spec;
            (spec.distro, spec.rmw) = ("lyrical".into(), "rmw_fastrtps_cpp".into());
            Ok(())
        })
        .unwrap()
    });
    l.set(|w| w.here_distro = Some("lyrical"));
    l.log();
    for o in [
        l.with(|e| e.check(&Lab::at()).unwrap()),
        l.with(|e| e.recover(&Lab::at(), false).unwrap()),
    ] {
        assert!(!o.state.works(), "{o:?}");
    }
    assert!(l.log().is_empty(), "no node joined");
}

#[test]
fn a_robot_that_must_change_is_offered_a_file_and_never_called_connected() {
    let l = Lab::new(|w| w.robot_env = "ROS_DOMAIN_ID=7\nROS_LOCALHOST_ONLY=1".into());
    let o = l.connect(&[]);
    assert_eq!(o.state, State::ActionRequired);
    assert_eq!(o.attempts[0].result, AttemptResult::RobotMustChange);
    assert!(!l.log().iter().any(|x| x.contains("robot file")));
    let o = l.connect(&[Permission::RobotEnv]);
    assert_eq!(
        o.state,
        State::ActionRequired,
        "its nodes still run as before"
    );
    assert!(l.log().contains(&"robot file".to_string()));
    l.with(|e| e.disconnect(&Lab::at()).unwrap());
    assert!(l.log().contains(&"robot file removed".to_string()));
}

#[test]
fn stored_settings_are_validated() {
    let l = Lab::new(|_| ());
    let set = |f: fn(&mut Profile)| {
        l.with(|e| {
            e.configure(&Lab::at(), |p| {
                f(p);
                Ok(())
            })
            .is_ok()
        })
    };
    assert!(set(|p| p.watch = vec!["/a/b".into()]));
    assert!(!set(|p| p.watch = vec!["/a; reboot".into()]));
    assert!(!set(|p| p.overlays = vec!["/x/../setup.bash".into()]));
    assert!(!set(|p| p.policy.verify_interval_s = 1));
    assert_eq!(
        l.profile().watch,
        ["/a/b"],
        "refused changes are not stored"
    );
}

fn no_path() -> Lab {
    Lab::new(|w| {
        w.here_distro = Some("jazzy");
        w.no_path = true;
        w.images = "engine=docker\nimage=lablink-ros-env:humble\n";
    })
}

#[test]
fn without_a_network_path_a_relay_needs_permission_and_expires() {
    let l = no_path();
    let o = l.connect(&[]);
    assert_eq!(o.state, State::ActionRequired);
    assert!(o
        .needs
        .iter()
        .any(|n| n.permission == Some(Permission::Relay)));
    assert!(l.log().is_empty(), "nothing started on the robot");
    let o = l.connect(&[Permission::Relay]);
    assert_eq!(o.state, State::Limited, "{o:?}");
    assert!(
        o.environment.unwrap().relay
            && o.summary
                .contains("services, actions and parameters you name")
    );
    let p = l.profile();
    let now = now_ms();
    assert!(p.policy.granted(now).contains(&Permission::Relay));
    assert!(p.policy.granted(now + RELAY_GRANT_MS + 1000).is_empty());
    assert!(p.relay().is_some());
    // The daemon is not running it yet: no claim.
    assert_eq!(l.store().shown(p.clone(), now).state, State::Unreachable);
    l.store().write_relay_status(
        "lab/robot",
        &crate::relay::Status {
            up: true,
            key: p.relay().unwrap().key(),
            updated_ms: now,
            ..Default::default()
        },
    );
    assert_eq!(l.store().shown(p, now).state, State::Limited);
    assert_eq!(
        l.with(|e| e.check(&Lab::at()).unwrap()).state,
        State::Limited
    );
    // Expired: stopped is what it is, whatever the last check said.
    l.with(|e| {
        e.configure(&Lab::at(), |p| {
            p.grant(Permission::Relay, Some(1));
            Ok(())
        })
        .unwrap()
    });
    l.log();
    let p = l.store().shown(l.profile(), now);
    assert_eq!(p.state, State::ActionRequired);
    let o = l.connect(&[]);
    assert_eq!(o.state, State::ActionRequired);
    assert!(l.log().is_empty());
}

/// Three commands reached a robot after `ros disconnect` had returned.
#[test]
fn it_is_not_over_before_the_relay_has_ended() {
    let l = no_path();
    assert!(l.connect(&[Permission::Relay]).state.works());
    let running = l.store().relay_lock("lab/robot").unwrap().unwrap();
    l.with(|e| e.disconnect(&Lab::at()).unwrap());
    let t = Instant::now();
    std::thread::scope(|s| {
        s.spawn(|| {
            std::thread::sleep(Duration::from_millis(300));
            drop(running);
        });
        l.store().relay_gone("lab/robot").unwrap();
    });
    assert!(t.elapsed() >= Duration::from_millis(300));
}

/// F3 of the qualification of 9d28aff: the relay's local domain was open.
#[test]
fn no_relay_starts_without_keys_and_repairs_keep_them() {
    let l = no_path();
    l.set(|w| w.keys_fail = true);
    let o = l.connect(&[Permission::Relay]);
    assert!(!o.state.works() && !ran_relay(&l), "fails closed");
    assert!(o.attempts[0].detail.contains("sros2"), "{o:?}");
    l.set(|w| w.keys_fail = false);
    assert!(l.connect(&[Permission::Relay]).state.works());
    let made = |l: &Lab| l.log().iter().filter(|x| *x == "keys").count();
    assert_eq!(made(&l), 1);
    let d = l.store().dir("lab/robot").unwrap().join("keys");
    assert!(crate::keys::complete(&d));
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&d), 0o700);
    assert_eq!(mode(&d.join("enclaves/lablink/key.pem")), 0o600);
    // Programs that run hold these keys.
    assert!(l.connect(&[Permission::Relay]).state.works());
    assert_eq!(made(&l), 0);
    l.with(|e| e.disconnect(&Lab::at()).unwrap());
    assert!(!d.exists());
    assert!(l.connect(&[Permission::Relay]).state.works());
    assert_eq!(made(&l), 1, "another connection has other keys");
}

#[test]
fn a_relay_that_does_not_deliver_is_not_kept() {
    let l = no_path();
    l.set(|w| w.relay_fails = true);
    let o = l.connect(&[Permission::Relay]);
    assert!(!o.state.works() && l.profile().verified.is_none());
    assert!(o.attempts[0].detail.contains("no rclpy"));
    l.set(|w| {
        w.relay_fails = false;
        w.delivers = false;
    });
    let o = l.connect(&[Permission::Relay]);
    assert!(!o.state.works() && l.profile().policy.allow.is_empty());
}

#[test]
fn an_expired_firewall_permission_removes_the_rule() {
    let l = Lab::new(blocked);
    l.with(|e| {
        e.configure(&Lab::at(), |p| {
            p.grant(Permission::Firewall, Some(now_ms() + 60_000));
            Ok(())
        })
        .unwrap()
    });
    assert_eq!(l.connect(&[]).state, State::Connected);
    assert!(l.world.lock().unwrap().rule);
    l.with(|e| {
        e.configure(&Lab::at(), |p| {
            p.grant(Permission::Firewall, Some(1));
            Ok(())
        })
        .unwrap()
    });
    // The daemon has no sudo: it leaves the rule and does not claim it gone.
    l.log();
    l.with(|e| {
        let e2 = Engine {
            unattended: true,
            ..*e
        };
        e2.recover(&Lab::at(), false).unwrap()
    });
    assert!(l.world.lock().unwrap().rule && l.profile().applied.len() == 1);
    // The next command does.
    let o = l.with(|e| e.check(&Lab::at()).unwrap());
    assert!(!l.world.lock().unwrap().rule && l.profile().applied.is_empty());
    assert!(!o.state.works());
}

#[test]
fn a_command_waits_for_a_background_check() {
    let l = Lab::new(|_| ());
    l.connect(&[]);
    let store = l.store();
    let held = store.lock("lab/robot").unwrap();
    std::thread::scope(|s| {
        s.spawn(move || {
            std::thread::sleep(Duration::from_millis(400));
            drop(held);
        });
        l.with(|e| {
            e.configure(&Lab::at(), |p| {
                p.policy.allow.clear();
                Ok(())
            })
            .unwrap()
        });
    });
    // The daemon gives way instead.
    // A program that another test starts in this moment has a copy of the lock
    // just given back until it runs.
    let _held = (0..200)
        .find_map(|_| {
            store.lock("lab/robot").ok().or_else(|| {
                std::thread::sleep(Duration::from_millis(10));
                None
            })
        })
        .unwrap();
    l.with(|e| {
        let d = Engine {
            unattended: true,
            ..*e
        };
        assert!(d.recover(&Lab::at(), false).is_err());
    });
}

#[test]
fn an_ended_relay_permission_is_never_renewed_by_itself() {
    let l = no_path();
    assert!(l.connect(&[Permission::Relay]).state.works());
    let end = |t: Option<u64>| {
        l.with(|e| {
            e.configure(&Lab::at(), |p| {
                p.grant(Permission::Relay, t);
                Ok(())
            })
            .unwrap()
        })
    };
    // Too little left for a trial, and one that ends during the check.
    end(Some(now_ms() + 2000));
    l.set(|w| w.relay_delay = Some(Duration::from_millis(100)));
    l.log();
    let o = l.with(|e| e.recover(&Lab::at(), true).unwrap());
    assert!(!o.state.works());
    assert!(!l.log().iter().any(|x| x.starts_with("relay")));
    assert!(l.profile().policy.until["relay"] <= now_ms() + 2000);
    // The end the user chose stays; a longer one is not cut either.
    let t = now_ms() + 60_000;
    end(Some(t));
    assert!(l.connect(&[]).state.works());
    assert_eq!(l.profile().policy.until["relay"], t);
    end(None);
    l.connect(&[Permission::Relay]);
    assert!(l.profile().policy.until.is_empty());
    // Asked for again: eight hours from now.
    end(Some(t));
    l.connect(&[Permission::Relay]);
    assert!(l.profile().policy.until["relay"] > t);
}

#[test]
fn a_trial_waits_until_it_is_the_only_relay() {
    let l = no_path();
    l.connect(&[Permission::Relay]);
    let s = l.store();
    let up = |key: String| crate::relay::Status {
        up: true,
        key,
        updated_ms: now_ms(),
        ..Default::default()
    };
    // The daemon's relay is this very one: no second one is started.
    let key = l.profile().relay().unwrap().key();
    s.write_relay_status("lab/robot", &up(key));
    l.log();
    assert!(l.connect(&[]).state.works());
    assert!(!l.log().iter().any(|x| x.starts_with("relay")));
    // Another one runs: it is held, and the trial starts once it ended.
    s.write_relay_status("lab/robot", &up("other".into()));
    std::thread::scope(|sc| {
        sc.spawn(|| {
            let t = Instant::now();
            while !s.relay_held("lab/robot", now_ms()) {
                assert!(t.elapsed() < Duration::from_secs(10));
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(!l
                .world
                .lock()
                .unwrap()
                .log
                .iter()
                .any(|x| x.starts_with("relay")));
            s.write_relay_status("lab/robot", &Default::default());
        });
        assert!(l.connect(&[]).state.works());
    });
    assert!(l.log().iter().any(|x| x.starts_with("relay")));
    assert!(!s.relay_held("lab/robot", now_ms()), "released");
}

#[test]
fn a_rule_follows_the_permission_it_rests_on() {
    let rule = |l: &Lab| l.world.lock().unwrap().rule;
    let set = |l: &Lab, f: &dyn Fn(&mut Profile)| {
        l.with(|e| {
            e.configure(&Lab::at(), |p| {
                f(p);
                Ok(())
            })
            .unwrap();
            e.settle(&Lab::at()).unwrap();
        })
    };
    let timed = || {
        let l = Lab::new(blocked);
        set(&l, &|p| {
            p.grant(Permission::Firewall, Some(now_ms() + 60_000))
        });
        assert!(l.connect(&[]).state.works() && rule(&l));
        l
    };
    // Withdrawn: gone at once. Another permission changes nothing.
    let l = timed();
    set(&l, &|p| p.grant(Permission::Relay, None));
    assert!(rule(&l));
    set(&l, &|p| p.withdraw(Permission::Firewall));
    assert!(!rule(&l) && l.profile().applied.is_empty());
    // Given for good later: stays.
    let l = timed();
    set(&l, &|p| p.grant(Permission::Firewall, None));
    assert_eq!(l.profile().applied[0].until, None);
    // One run, after an old grant ended: not undone by the next check.
    let l = Lab::new(blocked);
    set(&l, &|p| p.grant(Permission::Firewall, Some(1)));
    assert!(l.connect(&[Permission::Firewall]).state.works());
    assert!(l.with(|e| e.check(&Lab::at()).unwrap()).state.works() && rule(&l));
}

#[test]
fn two_robots_in_one_domain_are_separated_or_said_so() {
    // Another robot is connected directly, in the same domain.
    let other = |l: &Lab, domain: u32| {
        let mut p = Profile::new("lab/other");
        let mut spec = crate::spec::tests::spec();
        spec.domain = domain;
        p.verified = Some(Verified {
            spec,
            at_ms: 1,
            limits: vec![],
            robot: None,
            robot_arch: None,
        });
        l.store().save(&p).unwrap();
        l.store().settle_claim("lab/other").unwrap();
    };
    let l = Lab::new(|_| ());
    other(&l, 7);
    let o = l.connect(&[]);
    assert_eq!(o.state, State::Limited, "never plain connected");
    assert!(o.summary.contains("reaches the others"), "{}", o.summary);
    other(&l, 8);
    assert_eq!(l.connect(&[]).state, State::Connected);
    // A relay gets a domain of its own here; the robot keeps its own.
    let l = no_path();
    other(&l, 7);
    let o = l.connect(&[Permission::Relay]);
    assert!(o.state.works() && !o.summary.contains("here: what you publish"));
    assert!(
        o.summary
            .contains("lab/other all use ROS domain 7 themselves"),
        "the robots may reach each other: {}",
        o.summary
    );
    let p = l.profile().relay().unwrap();
    assert_ne!(p.spec.domain, 7);
    assert_eq!(p.robot.domain, Some(7));
    assert_eq!(
        l.connect(&[]).environment.unwrap().domain,
        p.spec.domain,
        "stable"
    );
    // Another robot turns up in the relay's domain: the relay gives way by
    // itself, at the daemon's next check.
    other(&l, p.spec.domain);
    let o = l.with(|e| e.recover(&Lab::at(), false).unwrap());
    assert!(o.state.works(), "{}", o.summary);
    assert_ne!(l.profile().relay().unwrap().spec.domain, p.spec.domain);
    assert!(
        o.summary
            .contains("cannot load message type unitree_go/msg/LowState"),
        "a type the robot's end lacks is said: {}",
        o.summary
    );
    // Alone, a relay still keeps out of the robot's domain here.
    let l = no_path();
    let o = l.connect(&[Permission::Relay]);
    assert_ne!(o.environment.unwrap().domain, 7);
    assert!(!o.summary.contains("reaches the others"));
}

#[test]
fn a_topic_that_goes_to_the_robot_is_not_missed_here() {
    let f = crate::diagnose::tests::facts("humble", "humble");
    let mut d = Delivery {
        here: Default::default(),
        robot: Default::default(),
        expected: vec![],
        relay: false,
    };
    d.robot.topics = vec![crate::probe::Topic {
        name: "/goal".into(),
        pubs: vec![crate::probe::Endpoint {
            node: "/panel".into(),
            ..Default::default()
        }],
        ..Default::default()
    }];
    assert!(topics_missing(&f, &d, &[]).is_some());
    assert!(topics_missing(&f, &d, &["/goal".into()]).is_none());
}

// ---- transport modes -----------------------------------------------------

#[test]
fn a_rule_the_own_environment_needs_is_kept_and_named() {
    let l = own();
    l.set(blocked);
    ask(&l, Some(Mode::Dds));
    assert!(l.connect(&[Permission::Firewall]).state.works());
    // Once more: with the rule in place the user's own environment works.
    let o = l.connect(&[]);
    assert_eq!(used(&l), Some(Effective::NativeDds), "{o:?}");
    assert!(l.world.lock().unwrap().rule, "what works is not destroyed");
    assert!(o.summary.contains("allow UDP") && !o.summary.contains("changed nothing"));
    assert!(l.with(|e| e.check(&Lab::at()).unwrap()).state.works());
    l.with(|e| e.disconnect(&Lab::at()).unwrap());
    assert!(!l.world.lock().unwrap().rule);
}

#[test]
fn a_rollback_takes_a_later_firewall_rule_away() {
    let l = own();
    l.connect(&[]);
    l.set(|w| {
        blocked(w);
        w.own_fails = true;
    });
    ask(&l, Some(Mode::Dds));
    assert!(l.connect(&[Permission::Firewall]).state.works());
    assert!(l.world.lock().unwrap().rule);
    l.with(|e| e.restore(&Lab::at()).unwrap());
    assert!(!l.world.lock().unwrap().rule && l.profile().applied.is_empty());
    // Forward again: the rule is not added by a rollback, and that is said.
    let p = l.with(|e| e.restore(&Lab::at()).unwrap());
    assert!(!l.world.lock().unwrap().rule);
    assert!(p.summary.contains("--allow firewall"), "{}", p.summary);
}

#[test]
fn a_check_never_makes_a_connection_of_another_kind() {
    for m in [Mode::Relay, Mode::Direct] {
        let l = own();
        ask(&l, Some(m));
        if m == Mode::Relay {
            assert!(!l.connect(&[]).state.works());
        }
        l.log();
        let o = l.with(|e| e.check(&Lab::at()).unwrap());
        assert!(!o.state.works(), "{o:?}");
        assert!(l.log().is_empty() && used(&l).is_none());
        let load = probe::Load {
            seconds: 5,
            size: 100,
            hz: 10,
            stream_size: 1,
            stream_hz: 0,
        };
        assert!(l.with(|e| e.benchmark(&Lab::at(), &load, false)).is_err());
    }
}

#[test]
fn a_relay_that_still_runs_unreported_is_waited_for() {
    let l = no_path();
    ask(&l, Some(Mode::Relay));
    l.connect(&[Permission::Relay]);
    ask(&l, Some(Mode::Dds));
    // Its processes live, its last report says it is not up.
    let s = l.store();
    let held = s.relay_lock("lab/robot").unwrap().unwrap();
    assert!(s.relay_lock("lab/robot").unwrap().is_none());
    l.log();
    let t = Instant::now();
    std::thread::scope(|sc| {
        sc.spawn(move || {
            std::thread::sleep(Duration::from_millis(400));
            drop(held);
        });
        l.connect(&[]);
    });
    assert!(t.elapsed() >= Duration::from_millis(400));
}

#[test]
fn a_setting_lablink_cannot_use_is_not_tested_without_it() {
    let l = Lab::new(|w| {
        w.here_env = "ROS_DOMAIN_ID=7\nCYCLONEDDS_URI=file:///home/u/My Robot/c.xml".into()
    });
    ask(&l, Some(Mode::Dds));
    let o = l.connect(&[]);
    assert!(o.attempts[0].detail.contains("CYCLONEDDS_URI"), "{o:?}");
    assert_ne!(used(&l), Some(Effective::NativeDds));
}

use crate::transport::{report, Configuration, Effective};

/// The user's own environment is right, and works.
fn own() -> Lab {
    Lab::new(|w| w.here_env = "ROS_DOMAIN_ID=7".into())
}

fn ask(l: &Lab, m: Option<Mode>) {
    l.with(|e| {
        e.configure(&Lab::at(), |p| {
            p.mode = m;
            Ok(())
        })
        .unwrap()
    });
}

fn used(l: &Lab) -> Option<Effective> {
    let s = l.store();
    let p = s.shown(l.profile(), now_ms());
    let r = report(&s, &p, now_ms());
    assert_eq!(
        r.effective.is_some(),
        r.configuration == Configuration::Verified
    );
    r.effective
}

fn ran_relay(l: &Lab) -> bool {
    l.log().iter().any(|x| x.starts_with("relay"))
}

/// What the daemon would write while it runs this connection's relay.
fn relay_runs(l: &Lab, up: bool) {
    let key = l.profile().relay().map(|r| r.key()).unwrap_or_default();
    l.store().write_relay_status(
        "lab/robot",
        &crate::relay::Status {
            up,
            key,
            updated_ms: now_ms(),
            ..Default::default()
        },
    );
}

#[test]
fn dds_leaves_a_working_environment_alone() {
    let l = own();
    ask(&l, Some(Mode::Dds));
    let o = l.connect(&[]);
    assert_eq!(o.state, State::Connected, "{o:?}");
    assert!(o.environment.is_none() && o.env_file.is_none());
    assert_eq!(l.files(), ["profile.json"]);
    assert_eq!(used(&l), Some(Effective::NativeDds));
    // Checked as it was found, also by the daemon.
    l.log();
    assert!(l.with(|e| e.check(&Lab::at()).unwrap()).state.works());
    assert!(l.log().contains(&"probe own".to_string()));
    // It breaks: said so, and then repaired without touching it.
    l.set(|w| w.own_fails = true);
    assert_eq!(
        l.with(|e| e.check(&Lab::at()).unwrap()).state,
        State::Failed
    );
    assert_eq!(used(&l), None);
    assert!(l
        .with(|e| e.recover(&Lab::at(), true).unwrap())
        .state
        .works());
    assert_eq!(used(&l), Some(Effective::ManagedDds));
}

#[test]
fn dds_configures_an_environment_only_when_the_own_one_fails() {
    let l = own();
    l.set(|w| w.own_fails = true);
    ask(&l, Some(Mode::Dds));
    let o = l.connect(&[]);
    assert_eq!(o.state, State::Connected, "{o:?}");
    assert_eq!(o.attempts[0].result, AttemptResult::Failed);
    assert_eq!(used(&l), Some(Effective::ManagedDds));
    // Without a mode nothing is different from before: no own test at all.
    let l = own();
    l.connect(&[]);
    assert!(!l.log().contains(&"probe own".to_string()));
    assert_eq!(used(&l), Some(Effective::Direct));
}

#[test]
fn dds_and_direct_never_become_a_relay() {
    for m in [Mode::Dds, Mode::Direct] {
        let l = no_path();
        ask(&l, Some(m));
        for allow in [&[][..], &[Permission::Relay]] {
            let o = l.connect(allow);
            assert!(!o.state.works() && o.environment.is_none());
            assert!(!o
                .needs
                .iter()
                .any(|n| n.permission == Some(Permission::Relay)));
            assert!(o.needs.iter().any(|n| n.what.contains("--mode relay")));
            assert!(o.summary.contains(m.name()), "{}", o.summary);
        }
        assert!(!ran_relay(&l) && l.profile().relay().is_none());
        assert_eq!(used(&l), None);
    }
}

#[test]
fn relay_never_becomes_dds() {
    let l = own();
    l.set(|w| w.images = "engine=docker\nimage=lablink-ros-env:humble\n");
    ask(&l, Some(Mode::Relay));
    let o = l.connect(&[]);
    assert_eq!(o.state, State::ActionRequired);
    assert!(l.log().is_empty(), "nothing joined the robot's domain");
    let o = l.connect(&[Permission::Relay]);
    assert!(o.environment.unwrap().relay);
    relay_runs(&l, true);
    assert_eq!(used(&l), Some(Effective::Relay));
    // It cannot start: a failure, although DDS would work.
    let l = own();
    l.set(|w| w.relay_fails = true);
    ask(&l, Some(Mode::Relay));
    let o = l.connect(&[Permission::Relay]);
    assert!(!o.state.works() && o.attempts.iter().all(|a| a.environment.contains("relayed")));
}

#[test]
fn a_relay_ends_before_dds_begins() {
    let l = no_path();
    ask(&l, Some(Mode::Relay));
    l.connect(&[Permission::Relay]);
    relay_runs(&l, true);
    assert_eq!(used(&l), Some(Effective::Relay));
    // From the moment another transport is asked for, nobody may run it.
    ask(&l, Some(Mode::Dds));
    assert!(l.profile().relay().is_none(), "the daemon stops it");
    assert_eq!(used(&l), None);
    l.log();
    let s = l.store();
    std::thread::scope(|sc| {
        sc.spawn(|| {
            std::thread::sleep(Duration::from_millis(500));
            assert!(l.world.lock().unwrap().log.is_empty(), "nothing before");
            s.write_relay_status("lab/robot", &Default::default());
        });
        assert!(!l.connect(&[]).state.works());
    });
    assert!(!l.files().contains(&"env.sh".to_string()));
    // Not back to a relay while `dds` is in force, wherever it was set.
    let barred = |l: &Lab| {
        let before = l.files();
        let e = l.with(|e| e.restore(&Lab::at())).unwrap_err().to_string();
        assert!(e.contains("--mode relay"), "{e}");
        assert!(l.profile().relay().is_none() && !l.profile().can_go_back());
        assert_eq!(l.files(), before, "nothing was changed");
    };
    barred(&l);
    ask(&l, None);
    let set = |m| {
        l.store().change_settings(|s| s.global = m).unwrap();
        ask(&l, None);
    };
    set(Some(Mode::Direct));
    barred(&l);
    // Without such a setting: the same environment, not yet proven.
    set(None);
    let p = l.with(|e| e.restore(&Lab::at()).unwrap());
    assert_eq!((p.mode, p.state), (Some(Mode::Relay), State::Unverified));
    assert!(p.relay().is_some() && l.files().contains(&"env.sh".to_string()));
}

#[test]
fn a_rollback_restores_the_files_exactly() {
    let l = own();
    let o = l.connect(&[]);
    let read = |o: &Outcome| std::fs::read(o.env_file.as_ref().unwrap()).unwrap();
    let before = read(&o);
    assert!(l.with(|e| e.restore(&Lab::at())).is_err(), "nothing yet");
    ask(&l, Some(Mode::Dds));
    assert!(l.connect(&[]).env_file.is_none());
    let p = l.with(|e| e.restore(&Lab::at()).unwrap());
    assert_eq!(p.state, State::Unverified, "not called working");
    let c = l.with(|e| e.check(&Lab::at()).unwrap());
    assert_eq!(read(&c), before);
}

#[test]
fn auto_prefers_dds_and_changes_only_when_asked() {
    let l = own();
    ask(&l, Some(Mode::Auto));
    l.connect(&[Permission::Relay]);
    assert_eq!(used(&l), Some(Effective::NativeDds));
    assert!(!ran_relay(&l));
    // DDS is gone. The daemon may repair DDS, not start a relay, even with
    // the permission; a person's connect may.
    l.with(|e| {
        e.configure(&Lab::at(), |p| {
            p.grant(Permission::Relay, None);
            Ok(())
        })
        .unwrap()
    });
    l.set(|w| w.no_path = true);
    l.log();
    assert!(!l
        .with(|e| e.recover(&Lab::at(), true).unwrap())
        .state
        .works());
    assert!(!ran_relay(&l));
    assert!(l.connect(&[]).state.works());
    relay_runs(&l, true);
    assert_eq!(used(&l), Some(Effective::Relay));
    // DDS is back: again a person's decision.
    l.set(|w| w.no_path = false);
    assert!(l
        .with(|e| e.recover(&Lab::at(), true).unwrap())
        .state
        .works());
    assert_eq!(used(&l), Some(Effective::Relay));
}

/// F4 of the qualification of 9d28aff, a GO2's Jetson: nothing known before
/// the first message says that the robot's nodes cannot be reached.
#[test]
fn auto_takes_a_permitted_relay_when_only_the_test_messages_pass() {
    let l = own();
    l.set(|w| {
        w.nodes_hidden = true;
        w.images = "engine=docker\nimage=lablink-ros-env:humble\n";
    });
    ask(&l, Some(Mode::Auto));
    let o = l.connect(&[]);
    assert!(!o.state.works() && !ran_relay(&l), "not permitted: {o:?}");
    assert!(o.summary.contains("--allow relay"), "{}", o.summary);
    let needs = |o: &Outcome| {
        o.needs
            .iter()
            .any(|n| n.permission == Some(Permission::Relay))
    };
    assert!(needs(&o));
    let dds = |o: &Outcome| {
        let ran = |a: &&Attempt| a.result == AttemptResult::Failed;
        o.attempts.iter().filter(ran).count()
    };
    assert!(dds(&o) <= 3, "the same settings are not tried twice: {o:?}");
    let o = l.connect(&[Permission::Relay]);
    assert!(o.state.works(), "{o:?}");
    relay_runs(&l, true);
    assert_eq!(used(&l), Some(Effective::Relay));
    relay_runs(&l, false);
    // Never in the modes that exclude it.
    for m in [Mode::Dds, Mode::Direct] {
        ask(&l, Some(m));
        l.log();
        assert!(!l.connect(&[Permission::Relay]).state.works());
        assert!(!ran_relay(&l), "{m:?}");
    }
    // And no relay in place of DDS that works.
    l.set(|w| w.nodes_hidden = false);
    ask(&l, Some(Mode::Auto));
    l.log();
    assert!(l.connect(&[Permission::Relay]).state.works());
    assert!(!ran_relay(&l));
}

#[test]
fn a_setting_for_all_counts_at_once_and_a_damaged_one_stops() {
    let l = no_path();
    l.connect(&[Permission::Relay]);
    assert!(l.profile().relay().is_some());
    let s = l.store();
    s.change_settings(|x| x.global = Some(Mode::Dds)).unwrap();
    assert!(l.profile().relay().is_none());
    let p = s.shown(l.profile(), now_ms());
    assert_eq!(p.state, State::ActionRequired);
    assert!(p.summary.contains("`dds`"));
    std::fs::write(l.dir.path().join("ros/transport.json"), "{").unwrap();
    assert!(s.load("lab/robot").unwrap_err().contains("damaged"));
}

#[test]
fn doctor_and_preview_store_nothing() {
    let l = own();
    l.set(|w| w.own_fails = true);
    ask(&l, Some(Mode::Dds));
    let before = (l.files(), l.profile());
    let d = l.with(|e| e.doctor(&Lab::at()).unwrap());
    assert!(!d.healthy && d.native.tested && !d.native.works);
    assert!(!d.proposals.is_empty() && d.remedies.len() == d.causes.len());
    let v = l.with(|e| e.preview(&Lab::at()).unwrap());
    assert!(v[0].files[0].1.contains("ROS_DOMAIN_ID=7"));
    assert_eq!((l.files(), l.profile()), before);
    l.set(|w| w.own_fails = false);
    assert!(l.with(|e| e.doctor(&Lab::at()).unwrap()).healthy);
}

#[test]
fn an_older_lablink_can_still_read_the_profile() {
    let l = own();
    ask(&l, Some(Mode::Dds));
    l.connect(&[]);
    let f = l.store().dir("lab/robot").unwrap().join("profile.json");
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(f).unwrap()).unwrap();
    assert_eq!(v["schema_version"], 1);
    // What an older one knows keeps its shape and its values.
    let known = [
        "connected",
        "limited",
        "action-required",
        "failed",
        "unreachable",
        "identity-mismatch",
        "unverified",
    ];
    assert!(known.contains(&v["state"].as_str().unwrap()));
    assert!(v["verified"].is_null() && v["prefer_relay"] == false);
    assert!(v.get("requested").is_none());
}

#[test]
fn an_environment_lablink_made_is_never_the_users_own() {
    // A terminal opened with `ros shell`, or a program started in one.
    let l = own();
    l.set(|w| {
        w.here_env = "ROS_DOMAIN_ID=9\nROS_DISTRO=humble\nAMENT_PREFIX_PATH=/opt/ros/humble\nLABLINK_ROS_ENV=1".into()
    });
    ask(&l, Some(Mode::Dds));
    let o = l.connect(&[]);
    assert_ne!(used(&l), Some(Effective::NativeDds), "{o:?}");
    let env = std::fs::read_to_string(o.env_file.unwrap()).unwrap();
    assert!(env.contains("export LABLINK_ROS_ENV=1\n"));
}

#[test]
fn a_rollback_goes_back_one_step_not_two() {
    let l = own();
    l.connect(&[]);
    l.set(blocked);
    ask(&l, Some(Mode::Dds));
    l.connect(&[Permission::Firewall]);
    l.connect(&[]);
    assert_eq!(used(&l), Some(Effective::NativeDds));
    // Before: the same environment as at first, but with the rule.
    let p = l.with(|e| e.restore(&Lab::at()).unwrap());
    assert!(l.world.lock().unwrap().rule && p.mode == Some(Mode::Dds));
    assert!(p.verified.is_some() && !p.summary.contains("rested"));
}

#[test]
fn a_check_does_not_test_half_an_environment_either() {
    let l = Lab::new(|w| {
        w.here_env = "ROS_DOMAIN_ID=7\nCYCLONEDDS_URI=file:///home/u/My Robot/c.xml".into()
    });
    ask(&l, Some(Mode::Dds));
    let o = l.with(|e| e.check(&Lab::at()).unwrap());
    assert!(
        !o.state.works() && o.summary.contains("CYCLONEDDS_URI"),
        "{o:?}"
    );
    assert!(!l.log().iter().any(|x| x.contains("own")));
}

#[test]
fn a_rollback_never_loses_what_was_asked_for() {
    // The same environment, first without a mode, then as `dds`; then native.
    let l = own();
    l.set(|w| w.own_fails = true);
    l.connect(&[]);
    ask(&l, Some(Mode::Dds));
    l.connect(&[]);
    assert_eq!(used(&l), Some(Effective::ManagedDds));
    l.set(|w| w.own_fails = false);
    l.connect(&[]);
    assert_eq!(used(&l), Some(Effective::NativeDds));
    let p = l.with(|e| e.restore(&Lab::at()).unwrap());
    assert_eq!(
        p.mode,
        Some(Mode::Dds),
        "never a relay, also after a rollback"
    );
    assert!(p.verified.is_some() && !p.contradicts());

    // A rule whose permission has ended goes on the way to another mode.
    let l = own();
    l.set(|w| {
        blocked(w);
        w.own_fails = true;
    });
    ask(&l, Some(Mode::Dds));
    l.with(|e| {
        e.configure(&Lab::at(), |p| {
            p.grant(Permission::Firewall, Some(now_ms() + 60_000));
            Ok(())
        })
        .unwrap()
    });
    assert!(l.connect(&[]).state.works());
    l.with(|e| {
        e.configure(&Lab::at(), |p| {
            p.grant(Permission::Firewall, Some(1));
            p.mode = Some(Mode::Relay);
            Ok(())
        })
        .unwrap()
    });
    l.connect(&[]);
    let p = l.with(|e| e.restore(&Lab::at()).unwrap());
    assert_eq!(p.mode, Some(Mode::Dds));
    assert!(p.verified.is_some_and(|v| !v.spec.relay));

    // Asked for something else in between and never connected: the one that
    // was in use comes back.
    let l = own();
    ask(&l, Some(Mode::Dds));
    l.connect(&[]);
    ask(&l, Some(Mode::Relay));
    ask(&l, Some(Mode::Direct));
    l.connect(&[]);
    assert_eq!(used(&l), Some(Effective::Direct));
    let p = l.with(|e| e.restore(&Lab::at()).unwrap());
    assert_eq!((p.mode, p.native.is_some()), (Some(Mode::Dds), true));
}

#[test]
fn a_rollback_after_a_failed_switch_goes_back_one_step() {
    // relay, then direct, then `dds` fails: back to direct, not to the relay.
    let l = own();
    ask(&l, Some(Mode::Relay));
    l.connect(&[Permission::Relay]);
    relay_runs(&l, true);
    assert_eq!(used(&l), Some(Effective::Relay));
    ask(&l, Some(Mode::Direct));
    l.store()
        .write_relay_status("lab/robot", &Default::default());
    l.connect(&[]);
    assert_eq!(used(&l), Some(Effective::Direct));
    l.set(blocked);
    ask(&l, Some(Mode::Dds));
    assert!(!l.connect(&[]).state.works());
    let p = l.with(|e| e.restore(&Lab::at()).unwrap());
    assert_eq!(p.mode, Some(Mode::Direct));
    assert!(p.verified.as_ref().is_some_and(|v| !v.spec.relay) && p.relay().is_none());
    // Again: what was asked for in between, still no relay.
    let p = l.with(|e| e.restore(&Lab::at()).unwrap());
    assert_eq!((p.mode, p.relay().is_none()), (Some(Mode::Dds), true));

    // A mode that never worked can be taken back, too.
    let l = own();
    l.connect(&[]);
    ask(&l, Some(Mode::Dds));
    let p = l.with(|e| e.restore(&Lab::at()).unwrap());
    assert_eq!((p.mode, p.verified.is_some()), (None, true));
}

#[test]
fn a_rollback_out_of_dds_needs_a_new_permission_for_the_relay() {
    // Direct, no mode, the relay permitted; `dds` fails; back. The repair in
    // the background may then use a relay by its mode, but not by permission.
    let permit = |l: &Lab| {
        l.with(|e| {
            e.configure(&Lab::at(), |p| {
                p.grant(Permission::Relay, None);
                Ok(())
            })
            .unwrap()
        })
    };
    let l = own();
    permit(&l);
    l.connect(&[]);
    assert!(l.profile().policy.allow.contains(&Permission::Relay));
    l.set(|w| w.no_path = true);
    ask(&l, Some(Mode::Dds));
    assert!(!l.connect(&[]).state.works());
    let p = l.with(|e| e.restore(&Lab::at()).unwrap());
    assert_eq!((p.mode, p.verified.is_some()), (None, true));
    assert!(!p.policy.allow.contains(&Permission::Relay) && p.summary.contains("withdrawn"));
    l.log();
    let o = l.with(|e| e.recover(&Lab::at(), false).unwrap());
    assert!(!o.state.works());
    assert!(o
        .needs
        .iter()
        .any(|n| n.permission == Some(Permission::Relay)));
    assert!(!ran_relay(&l) && l.profile().relay().is_none());

    // Between `dds` and `direct` nothing has to be given again.
    let l = own();
    ask(&l, Some(Mode::Direct));
    permit(&l);
    l.connect(&[]);
    ask(&l, Some(Mode::Dds));
    let p = l.with(|e| e.restore(&Lab::at()).unwrap());
    assert!(p.mode == Some(Mode::Direct) && p.policy.allow.contains(&Permission::Relay));

    // Also while `dds` for all still forbids it: that can be unset later.
    let l = own();
    l.store()
        .change_settings(|s| s.global = Some(Mode::Dds))
        .unwrap();
    permit(&l);
    l.connect(&[]);
    ask(&l, Some(Mode::Dds));
    let p = l.with(|e| e.restore(&Lab::at()).unwrap());
    assert!(p.mode.is_none() && !p.policy.allow.contains(&Permission::Relay));
}

#[test]
fn a_relay_is_not_tried_again_once_dds_was_asked_for() {
    let l = no_path();
    l.set(|w| (w.relay_fails, w.relay_dropped) = (true, true));
    let starts = |l: &Lab| {
        let w = l.world.lock().unwrap();
        w.log.iter().filter(|x| x.starts_with("relay")).count()
    };
    let s = l.store();
    let o = std::thread::scope(|sc| {
        sc.spawn(|| {
            // Before the first new try, 0.3 s after the first one failed.
            while starts(&l) == 0 {
                std::thread::sleep(Duration::from_millis(5));
            }
            s.change_settings(|s| s.global = Some(Mode::Dds)).unwrap();
        });
        l.connect(&[Permission::Relay])
    });
    assert_eq!(starts(&l), 1);
    assert!(!o.state.works() && l.profile().relay().is_none());
    assert!(o
        .attempts
        .iter()
        .any(|a| a.detail.contains("set to `dds` meanwhile")));
}

/// Where it is uncertain which ROS system would get it, nothing is forwarded.
#[test]
fn uncertainty_about_the_destination_forwards_nothing() {
    let nav = "engine=docker\nc=nav|bridge|humble,|0|1\n@@ll:end@@\n";
    for (there, named, ok) in [
        ("@@ll:end@@\n", None, true),
        ("engine=docker\n@@ll:end@@\n", None, true),
        // A container with ROS in which no program looks like a node.
        (nav, None, false),
        (nav, Some("none"), true),
        // One that cannot be looked into, or no complete answer.
        ("unseen=0123456789ab\n@@ll:end@@\n", None, false),
        ("unseen=0123456789ab\n@@ll:end@@\n", Some("none"), true),
        ("contained=yes\n@@ll:end@@\n", None, false),
        ("contained=yes\n@@ll:end@@\n", Some("none"), true),
        ("", None, false),
    ] {
        let l = own();
        l.set(|w| w.containers = there);
        limit(&l, Some(Mode::Relay), &["/goal"]).unwrap();
        if let Some(n) = named {
            l.with(|e| {
                e.configure(&Lab::at(), |p| {
                    p.source.container = Some(n.into());
                    Ok(())
                })
                .unwrap()
            });
        }
        let o = l.connect(&[Permission::Relay]);
        assert_eq!(o.state.works(), ok, "{there:?} {named:?}: {}", o.summary);
        assert_eq!(l.profile().relay().is_some(), ok, "{there:?} {named:?}");
        assert_eq!(ran_relay(&l), ok);
    }
}

/// More domains than the one of the node that is known, 7, or a program whose domain cannot be seen.
#[test]
fn being_connected_to_one_of_several_is_no_answer() {
    for more in [
        "@@ll:ports@@\n7400 1\n7410 1\n8650 1\n8660 1\n",
        "@@ll:unreadable@@\ncount=3\n",
    ] {
        let l = own();
        l.set(|w| w.more = more);
        limit(&l, Some(Mode::Relay), &[]).unwrap();
        assert!(l.connect(&[Permission::Relay]).state.works());
        l.log();
        name(&l, &Lab::at(), None, Some("/goal"), None);
        assert!(l.profile().relay().is_none());
        let o = l.connect(&[Permission::Relay]);
        assert_eq!(o.state, State::ActionRequired, "{more}: {}", o.summary);
        assert!(l.profile().relay().is_none() && !ran_relay(&l));
        // Named, with the computer itself.
        l.with(|e| {
            e.configure(&Lab::at(), |p| {
                (p.source.domain, p.source.container) = (Some(7), Some("none".into()));
                Ok(())
            })
            .unwrap()
        });
        let o = l.connect(&[Permission::Relay]);
        assert!(
            o.state.works() && l.profile().relay().is_some(),
            "{more}: {}",
            o.summary
        );
    }
}

/// A name can be given to another computer, and the daemon decides nothing.
#[test]
fn commands_are_for_one_computer_and_only_a_person_says_so() {
    let l = own();
    limit(&l, Some(Mode::Relay), &["/goal"]).unwrap();
    // Nobody connected yet: not by itself.
    let o = l.with(|e| e.recover(&Lab::at(), true).unwrap());
    assert!(!o.state.works() && !ran_relay(&l));
    assert!(l.connect(&[Permission::Relay]).state.works());
    assert_eq!(l.profile().relay().unwrap().host, ["SHA256:k"]);
    l.log();
    let at = |host: &[&str]| Located {
        host: host.iter().map(|h| h.to_string()).collect(),
        ..Lab::at()
    };
    let connect = |at: &Located| {
        let o = ConnectOptions {
            allow: vec![Permission::Relay],
            ..Default::default()
        };
        l.with(|e| e.connect(at, &o).unwrap())
    };
    // Another key, none, or a new one beside the old.
    for host in [&["SHA256:other"][..], &[], &["SHA256:k", "SHA256:z"]] {
        let o = connect(&at(host));
        assert_eq!(o.state, State::ActionRequired, "{host:?}");
        assert!(o.summary.contains("host key") && !ran_relay(&l));
    }
    assert!(connect(&at(&["SHA256:k"])).state.works());
    // Another system is chosen: what was permitted stays with the first.
    l.with(|e| {
        e.configure(&Lab::at(), |p| {
            p.source.domain = Some(77);
            Ok(())
        })
        .unwrap()
    });
    l.log();
    let o = l.connect(&[Permission::Relay]);
    assert!(o.state == State::ActionRequired && o.summary.contains("permitted for"));
    assert!(!ran_relay(&l));
}

fn on(host: &str) -> Located {
    Located {
        host: vec![host.into()],
        ..Lab::at()
    }
}

/// `ros connect --send ... --call ...`, up to the connecting.
fn name(l: &Lab, at: &Located, domain: Option<u32>, send: Option<&str>, call: Option<&str>) {
    try_name(l, at, domain, send, call).unwrap();
}

fn try_name(
    l: &Lab,
    at: &Located,
    domain: Option<u32>,
    send: Option<&str>,
    call: Option<&str>,
) -> Result<Profile, EngineError> {
    l.with(|e| {
        e.configure(at, |p| {
            p.source.domain = domain.or(p.source.domain);
            p.named_source = domain.is_some();
            (p.named_send, p.named_call) = (send.is_some(), call.is_some());
            if let Some(x) = send {
                p.send = vec![x.into()];
                p.send.retain(|x| x != "none");
            }
            if let Some(x) = call {
                p.call = vec![x.into()];
                p.call.retain(|x| x != "none");
            }
            Ok(())
        })
    })
}

#[test]
fn a_repair_never_takes_commands_to_a_replaced_computer() {
    let l = own();
    limit(&l, Some(Mode::Relay), &["/goal"]).unwrap();
    assert!(l.connect(&[Permission::Relay]).state.works());
    assert!(l.profile().relay().is_some());
    l.log();
    let o = l.with(|e| e.recover(&on("SHA256:other"), true).unwrap());
    assert!(!o.state.works() && !ran_relay(&l), "{}", o.summary);
    assert_eq!(l.profile().commands_host, ["SHA256:k"]);
}

#[test]
fn a_new_computer_is_tested_before_commands_go_there() {
    for before in [&[][..], &["/goal"]] {
        let l = own();
        limit(&l, Some(Mode::Relay), before).unwrap();
        assert!(l.connect(&[Permission::Relay]).state.works());
        name(&l, &on("SHA256:other"), None, Some("/goal"), None);
        // Not before a person connected, also not by the daemon.
        assert!(l.profile().relay().is_none());
        l.log();
        let o = l.with(|e| e.recover(&on("SHA256:other"), true).unwrap());
        assert!(!o.state.works() && !ran_relay(&l));
        assert!(l.profile().relay().is_none());
        // Nothing is taken over from the other computer: containers there ask.
        l.set(|w| w.containers = "contained=yes\n@@ll:end@@\n");
        let c = ConnectOptions {
            allow: vec![Permission::Relay],
            ..Default::default()
        };
        let o = l.with(|e| e.connect(&on("SHA256:other"), &c).unwrap());
        assert_eq!(o.state, State::ActionRequired);
        l.set(|w| w.containers = "@@ll:end@@\n");
        let o = l.with(|e| e.connect(&on("SHA256:other"), &c).unwrap());
        assert!(o.state.works(), "{}", o.summary);
        assert_eq!(l.profile().relay().unwrap().host, ["SHA256:other"]);
    }
}

#[test]
fn naming_one_list_for_another_system_does_not_move_the_other() {
    let l = own();
    limit(&l, Some(Mode::Relay), &["/cmd_vel"]).unwrap();
    assert!(l.connect(&[Permission::Relay]).state.works());
    // For the same system both stay, and the relay goes on.
    name(&l, &Lab::at(), None, None, Some("/arm"));
    let p = l.profile();
    assert!(p.relay().is_some() && p.send == ["/cmd_vel"] && p.call == ["/arm"]);
    // Another domain, or another computer: both are named, or nothing changes
    // and the limit on commands stays.
    for at in [&Lab::at(), &on("SHA256:other")] {
        for (send, call) in [
            (Some("/goal"), None),
            (None, Some("/arm")),
            (Some("none"), None),
        ] {
            let e = try_name(&l, at, Some(77), send, call)
                .unwrap_err()
                .to_string();
            assert!(e.contains("nothing was changed"), "{e}");
            assert_eq!(l.profile().commands_for, p.commands_for);
            assert!(l.profile().send == p.send && l.profile().call == p.call);
        }
    }
    name(&l, &Lab::at(), Some(77), Some("none"), Some("/arm"));
    let p = l.profile();
    assert!(p.relay().is_none() && p.send.is_empty() && p.call == ["/arm"]);
}

fn limit(l: &Lab, m: Option<Mode>, send: &[&str]) -> Result<Profile, EngineError> {
    l.with(|e| {
        e.configure(&Lab::at(), |p| {
            p.mode = m;
            p.send = send.iter().map(|t| t.to_string()).collect();
            Ok(())
        })
    })
}

/// DDS cannot hold commands back. A connection that limits them to named
/// topics never gets one, however healthy DDS is and whoever asks.
#[test]
fn a_limit_on_commands_is_never_traded_for_dds() {
    for m in [Some(Mode::Auto), None, Some(Mode::Relay)] {
        let l = own();
        limit(&l, m, &["/goal"]).unwrap();
        // Healthy DDS, no permission for a relay: nothing, and why.
        let o = l.connect(&[]);
        assert_eq!(o.state, State::ActionRequired, "{m:?}: {o:?}");
        if m != Some(Mode::Relay) {
            assert!(o.summary.contains("/goal"), "{}", o.summary);
        }
        assert!(o.summary.contains("--allow relay") || !o.needs.is_empty());
        assert!(o
            .needs
            .iter()
            .any(|n| n.permission == Some(Permission::Relay)));
        assert!(!l.log().iter().any(|x| x.starts_with("probe")), "{m:?}");
        assert_eq!(used(&l), None);
        assert!(!l.with(|e| e.check(&Lab::at()).unwrap()).state.works());

        assert!(l.connect(&[Permission::Relay]).state.works());
        // The trial carries nothing that was permitted; what is stored does.
        assert!(l.log().contains(&"relay send=[]".to_string()));
        assert_eq!(l.profile().relay().unwrap().send, ["/goal"]);
        relay_runs(&l, true);
        assert_eq!(used(&l), Some(Effective::Relay));
        // The permission ends while DDS would work: no way round.
        l.with(|e| {
            e.configure(&Lab::at(), |p| {
                p.grant(Permission::Relay, Some(1));
                Ok(())
            })
            .unwrap()
        });
        relay_runs(&l, false);
        l.log();
        let o = l.with(|e| e.recover(&Lab::at(), true).unwrap());
        assert!(!o.state.works() && l.log().is_empty(), "{m:?}: {o:?}");
        let o = l.connect(&[]);
        assert!(!o.state.works(), "{m:?}: {o:?}");
        assert_eq!(used(&l), None);
        // Given up in so many words: then DDS may be used.
        if m != Some(Mode::Relay) {
            limit(&l, m, &[]).unwrap();
            let o = l.connect(&[]);
            assert!(o.state.works() && !ran_relay(&l), "{o:?}");
            assert!(o.summary.contains("does not limit"), "{}", o.summary);
        }
    }
}

#[test]
fn dds_and_a_limit_on_commands_exclude_each_other() {
    let l = own();
    for m in [Mode::Dds, Mode::Direct] {
        limit(&l, Some(Mode::Relay), &["/goal"]).unwrap();
        l.connect(&[Permission::Relay]);
        relay_runs(&l, true);
        // Refused as a whole: the relay that runs goes on as it is.
        let e = limit(&l, Some(m), &["/goal"]).unwrap_err().to_string();
        assert!(e.contains("--send none"), "{e}");
        assert_eq!(l.profile().mode, Some(Mode::Relay));
        assert_eq!(used(&l), Some(Effective::Relay));
        relay_runs(&l, false);
        // Set for all devices it cannot be refused there: nothing is used.
        limit(&l, None, &["/goal"]).unwrap();
        l.store().change_settings(|s| s.global = Some(m)).unwrap();
        l.log();
        for unattended in [false, true] {
            let o = if unattended {
                l.with(|e| e.recover(&Lab::at(), true).unwrap())
            } else {
                l.connect(&[Permission::Relay])
            };
            assert_eq!(o.state, State::ActionRequired);
            assert!(o.summary.contains("--send none"), "{}", o.summary);
        }
        assert!(!l
            .log()
            .iter()
            .any(|x| x.starts_with("probe") || x.starts_with("relay")));
        assert!(l.profile().relay().is_none() && used(&l).is_none());
        l.store().change_settings(|s| s.global = None).unwrap();
        // Both at once is a decision.
        limit(&l, Some(m), &[]).unwrap();
        assert!(l.connect(&[]).state.works());
        assert_eq!(l.profile().send, Vec::<String>::new());
        // And the other way round: the limit is not set in passing.
        assert!(limit(&l, Some(m), &["/goal"]).is_err());
        assert!(l.connect(&[]).state.works());
    }
}

/// Profiles written before: DDS was used although topics were named.
#[test]
fn a_stored_direct_connection_with_a_limit_is_no_longer_used() {
    for m in [Some(Mode::Auto), None, Some(Mode::Dds)] {
        let l = own();
        ask(&l, m);
        assert!(l.connect(&[]).state.works());
        let mut p = l.profile();
        p.send = vec!["/goal".into()];
        l.store().save(&p).unwrap();
        let p = l.store().shown(l.profile(), now_ms());
        assert_eq!((p.state, used(&l)), (State::ActionRequired, None), "{m:?}");
        assert!(p.contradicts() && p.summary.contains("--send none"));
        assert!(!l.with(|e| e.check(&Lab::at()).unwrap()).state.works());
        assert!(!l
            .with(|e| e.recover(&Lab::at(), true).unwrap())
            .state
            .works());
        // Nor is the way back to it open, once it was put aside.
        assert!(!l.connect(&[]).state.works());
        assert!(!l.profile().can_go_back());
        let e = l.with(|e| e.restore(&Lab::at())).unwrap_err().to_string();
        assert!(e.contains("--send none"), "{e}");
    }
}

/// Without a mode too: DDS that works again takes no relay's place by itself.
#[test]
fn the_daemon_never_turns_a_relay_into_dds() {
    for m in [None, Some(Mode::Auto)] {
        let l = own();
        l.set(|w| w.no_path = true);
        ask(&l, m);
        assert!(l.connect(&[Permission::Relay]).state.works());
        l.set(|w| w.no_path = false);
        l.log();
        // The relay is down, and DDS would work.
        let o = l.with(|e| e.recover(&Lab::at(), true).unwrap());
        assert!(o.state.works() && ran_relay(&l), "{m:?}: {o:?}");
        l.with(|e| {
            e.configure(&Lab::at(), |p| {
                p.withdraw(Permission::Relay);
                Ok(())
            })
            .unwrap()
        });
        let o = l.with(|e| e.recover(&Lab::at(), true).unwrap());
        assert!(!o.state.works(), "{m:?}: {o:?}");
        assert!(l.profile().native.is_none());
    }
}

/// The `ros2` helper that remembers another graph is ended with every change
/// a person makes, and never on the robot (the fake machine checks that).
#[test]
fn the_remembered_graph_goes_with_the_connection() {
    let helper = |l: &Lab| -> Vec<String> {
        let mut v = l.log();
        v.retain(|x| x.starts_with("ros2 helper"));
        v
    };
    let (end, new) = ("ros2 helper ended", "ros2 helper started");
    let learn = |l: &Lab| l.with(|e| super::learn_graph(e.here, e.store, &l.profile()));
    let l = own();
    ask(&l, Some(Mode::Relay));
    l.connect(&[Permission::Relay]);
    assert_eq!(helper(&l), [end], "connected");
    learn(&l);
    assert_eq!(helper(&l), [new], "in the new environment");
    l.connect(&[]);
    assert_eq!(helper(&l), [end], "connected again");
    ask(&l, Some(Mode::Dds));
    l.connect(&[]);
    learn(&l);
    assert_eq!(helper(&l), [end], "the user's own environment is theirs");
    l.with(|e| e.restore(&Lab::at())).unwrap_err();
    // Back from a relay: its helper goes, although nothing takes its place.
    ask(&l, Some(Mode::Relay));
    l.connect(&[Permission::Relay]);
    learn(&l);
    assert_eq!(helper(&l), [end, new]);
    l.with(|e| e.restore(&Lab::at())).unwrap();
    assert!(helper(&l).contains(&end.to_string()), "back to DDS");
    ask(&l, Some(Mode::Relay));
    l.connect(&[Permission::Relay]);
    l.log();
    l.with(|e| e.disconnect(&Lab::at()).unwrap());
    assert_eq!(helper(&l), [end], "disconnected");
}

/// The app connects like this: a button named "Check and repair" is no
/// decision to stop holding commands back.
#[test]
fn a_relay_that_is_to_be_kept_does_not_become_dds() {
    for m in [None, Some(Mode::Auto)] {
        let l = own();
        l.set(|w| w.no_path = true);
        ask(&l, m);
        assert!(l.connect(&[Permission::Relay]).state.works());
        l.set(|w| w.no_path = false);
        let keep = |keep_relay| {
            l.with(|e| {
                e.connect(
                    &Lab::at(),
                    &ConnectOptions {
                        keep_relay,
                        ..Default::default()
                    },
                )
                .unwrap()
            })
        };
        let o = keep(true);
        assert!(o.state.works() && o.environment.unwrap().relay, "{m:?}");
        assert!(l.profile().back_is_barred() == l.profile().back_opens());
        assert!(!keep(false).environment.is_some_and(|e| e.relay), "{m:?}");
        // Without a relay it changes nothing.
        assert!(keep(true).state.works());
    }
}

/// The setting changed between the daemon's look and its repair.
#[test]
fn a_repair_never_follows_a_change_of_the_setting() {
    let l = own();
    l.set(|w| w.no_path = true);
    ask(&l, None);
    assert!(l.connect(&[Permission::Relay]).state.works());
    l.set(|w| w.no_path = false);
    l.store()
        .change_settings(|s| s.global = Some(Mode::Dds))
        .unwrap();
    let o = l.with(|e| e.recover(&Lab::at(), true).unwrap());
    assert_eq!(o.state, State::ActionRequired, "{o:?}");
    assert!(l.profile().native.is_none() && o.env_file.is_none());
}

/// A file from before must not be a way round the limit either.
#[test]
fn the_files_of_a_direct_connection_go_when_commands_are_limited() {
    let l = own();
    ask(&l, None);
    assert!(l.connect(&[]).env_file.is_some());
    assert!(l.files().contains(&"env.sh".to_string()));
    limit(&l, None, &["/goal"]).unwrap();
    assert!(!l.files().contains(&"env.sh".to_string()));
    // The same for a profile an older version wrote.
    limit(&l, None, &[]).unwrap();
    l.connect(&[]);
    let mut p = l.profile();
    p.send = vec!["/goal".into()];
    l.store().save(&p).unwrap();
    let o = l.with(|e| e.check(&Lab::at()).unwrap());
    assert!(o.env_file.is_none() && !l.files().contains(&"env.sh".to_string()));
}

/// Run for real: it finds this user's helper for the domain, not itself, and
/// not one of another domain.
#[test]
fn only_a_real_helper_of_the_domain_is_ended() {
    let l = own();
    ask(&l, Some(Mode::Relay));
    l.connect(&[Permission::Relay]);
    let mut spec = l.profile().verified.unwrap().spec;
    // Several test runs may share this computer.
    let domain = 100 + (std::process::id() % 130) as u16;
    spec.domain = domain.into();
    let run = |spec: &EnvSpec| {
        let s = super::forget_script(spec);
        assert_eq!(s.matches("timeout -k 2 10 bash").count(), 1);
        let o = std::process::Command::new("sh")
            .args(["-c", &s.replace("timeout -k 2 10 bash", "echo FOUND; true")])
            .output()
            .unwrap();
        // What `true` was given goes to /dev/null, FOUND does not.
        String::from_utf8_lossy(&o.stdout).contains("FOUND")
    };
    assert!(!run(&spec), "it found itself");
    let mut fake = std::process::Command::new("python3")
        .args(["-c", "import time; time.sleep(30)"])
        .args(
            format!("--name ros2-daemon --ros-domain-id {domain} --rmw-implementation x")
                .split(' '),
        )
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let found = run(&spec);
    spec.domain = (domain / 10).into();
    let other = run(&spec);
    let _ = fake.kill();
    let _ = fake.wait();
    assert!(found && !other);
}

#[test]
fn a_question_of_macos_is_suspected_only_when_the_network_works_and_ros_does_not() {
    let mut f = crate::diagnose::tests::facts("humble", "humble");
    let cause = |code| Cause {
        code,
        side: Side::Between,
        blocking: true,
        summary: String::new(),
        hint: None,
        evidence: vec![],
        finding: None,
    };
    assert!(held_back(&f, &[cause(Code::NoDelivery)]));
    assert!(held_back(&f, &[cause(Code::GraphHidden)]));
    assert!(!held_back(&f, &[cause(Code::QosIncompatible)]));
    f.path.as_mut().unwrap().kind = PathKind::Tailscale;
    assert!(!held_back(&f, &[cause(Code::NoDelivery)]));
}
