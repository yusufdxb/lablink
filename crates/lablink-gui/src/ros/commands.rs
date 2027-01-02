//! The actions behind the page, run on a worker thread: each calls the engine
//! and reports back as events. Nothing here draws.

use super::*;

/// ROS 2 on this Mac ([`lablink_ros::managed`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EnvJob {
    Install,
    Repair,
    Remove,
    /// The user's own environment is no longer used.
    Forget,
}

/// One distribution: LabLink's installation, its size, the user's own.
pub struct EnvRow {
    pub(super) distro: String,
    pub(super) state: lablink_ros::managed::State,
    pub(super) bytes: u64,
    pub(super) own: Option<String>,
}

/// The installation that runs is to end. One runs at a time.
pub(super) static STOP: AtomicBool = AtomicBool::new(false);

pub enum Cmd {
    /// What is installed on this Mac.
    Envs,
    Env(String, EnvJob),
    /// Use the environment of the user's own in this folder.
    UseEnv(std::path::PathBuf),
    /// Read the stored profiles.
    Load,
    Connect {
        device: String,
        allow: Vec<Permission>,
        topics: Option<Vec<String>>,
        /// Another transport from now on; `Some(None)`: none in particular.
        mode: Option<Option<Mode>>,
        /// Topics a relay may carry to the robot from now on; `None`: as
        /// before, and nothing unless the person ever named one.
        send: Option<Vec<String>>,
        /// The same for services, actions and nodes (their parameters).
        call: Option<Vec<String>>,
        /// Another ROS system on that device from now on.
        source: Option<Chosen>,
        /// Given up: DDS may take a relay's place.
        open: bool,
    },
    /// The topics visible through a working connection. Only listens.
    Topics(String),
    Check(String),
    /// The mode of every connection that has none of its own.
    DefaultMode(Option<Mode>),
    /// Native DDS on both ends; stores nothing.
    Doctor(String),
    /// What would be tried; changes nothing.
    Preview(String),
    Rollback(String),
    Policy {
        device: String,
        monitor: bool,
        auto_repair: bool,
    },
    Disconnect(String),
}

pub enum Event {
    Envs(Vec<EnvRow>),
    Profiles(Vec<(Profile, Report)>, Settings),
    Diagnosed(Box<Diagnosis>),
    Proposed(String, Vec<Proposal>),
    Topics(String, Result<Vec<String>, String>),
    Step(String),
    /// An action ended; `Err` when it could not run at all.
    Done(Result<String, String>),
}

/// Run one action on a worker thread, reporting through `send`.
pub fn execute(socket: &Path, cmd: Cmd, send: &(dyn Fn(Event) + Sync)) {
    let store = Store::new(&lablink_core::paths::default_state_dir());
    let client = Client::new(socket);
    let step = |m: &str| send(Event::Step(m.to_string()));
    let engine = Engine {
        here: &LocalHost,
        robot: &SshRemote::new(&client),
        relay: &SshRelay { client: &client },
        unattended: false,
        store: &store,
        progress: &step,
        cancel: Some(&STOP),
    };
    let at = |d: &str| locate(&client, d).map_err(|e| e.to_string());
    let envs = lablink_ros::managed::Home::default();
    let stop = || STOP.load(Ordering::Relaxed);
    let done = match cmd {
        Cmd::Load => None,
        Cmd::Envs => return send(Event::Envs(read_envs(&envs))),
        Cmd::Env(d, job) => {
            let r = match job {
                EnvJob::Install => envs.install(&d, &step, &stop).map(|_| ()),
                EnvJob::Repair => envs.repair(&d, &step, &stop).map(|_| ()),
                EnvJob::Remove => envs.remove(&d).map(|_| ()),
                EnvJob::Forget => envs.unchoose(&d).map(|_| ()),
            };
            send(Event::Envs(read_envs(&envs)));
            Some(match r {
                // Stopped by the person who watches it: nothing to report.
                Err(_) if stop() => Ok("stopped".into()),
                r => r.map(|()| "done".into()),
            })
        }
        Cmd::UseEnv(p) => {
            let r = envs
                .choose(&p)
                .map(|i| format!("ROS 2 {} is used", i.distro));
            send(Event::Envs(read_envs(&envs)));
            Some(r)
        }
        Cmd::Topics(d) => {
            let l = list_topics(&d);
            return send(Event::Topics(d, l));
        }
        Cmd::Connect {
            device,
            allow,
            topics,
            mode,
            send: to_robot,
            call,
            source,
            open,
        } => Some(at(&device).and_then(|at| {
            if topics.is_some() || mode.is_some() || to_robot.is_some() || source.is_some() {
                engine.configure(&at, |p| {
                    if let Some(l) = call {
                        p.call = l;
                    }
                    if let Some(x) = source {
                        p.named_source = true;
                        p.source = x;
                    }
                    // The dialog shows both lists and asks for both.
                    (p.named_send, p.named_call) = (to_robot.is_some(), to_robot.is_some());
                    if let Some(l) = to_robot {
                        p.send = l;
                    }
                    if let Some(t) = topics {
                        p.watch = t;
                    }
                    if let Some(m) = mode {
                        p.mode = m;
                        p.prefer_relay = false;
                    }
                    Ok(())
                })?;
            }
            let opts = ConnectOptions {
                allow,
                background: false,
                keep_relay: !open,
            };
            let o = engine.connect(&at, &opts)?;
            refresh_daemon(&client, &store, &at.id).map(|_| o.summary)
        })),
        Cmd::DefaultMode(m) => Some(store.change_settings(|s| s.global = m).and_then(|_| {
            // A relay that is not allowed any more ends now.
            let _ = client.call(&lablink_core::protocol::Request::RosRefresh);
            for p in store.list().into_iter().flatten() {
                if p.verified.as_ref().is_some_and(|v| v.spec.relay) && p.relay().is_none() {
                    store.relay_gone(&p.device)?;
                }
            }
            Ok("saved".into())
        })),
        Cmd::Check(d) => Some(at(&d).and_then(|at| engine.check(&at).map(|o| o.summary))),
        Cmd::Doctor(d) => Some(at(&d).and_then(|at| {
            engine.doctor(&at).map(|r| {
                let s = r.summary.clone();
                send(Event::Diagnosed(Box::new(r)));
                s
            })
        })),
        Cmd::Preview(d) => Some(at(&d).and_then(|at| {
            engine.preview(&at).map(|l| {
                send(Event::Proposed(at.id.clone(), l));
                "nothing was changed".into()
            })
        })),
        Cmd::Rollback(d) => Some(at(&d).and_then(|at| {
            engine.restore(&at)?;
            refresh_daemon(&client, &store, &at.id)
                .map(|_| "the previous configuration is back".into())
        })),
        Cmd::Policy {
            device,
            monitor,
            auto_repair,
        } => Some(at(&device).and_then(|at| {
            engine
                .configure(&at, |p| {
                    p.policy.monitor = monitor;
                    p.policy.auto_repair = auto_repair;
                    Ok(())
                })
                .map(|_| "saved".into())
        })),
        Cmd::Disconnect(d) => Some(at(&d).and_then(|at| {
            let l = engine.disconnect(&at)?;
            let _ = client.call(&lablink_core::protocol::Request::RosRefresh);
            store.relay_gone(&at.id).map(|_| {
                if l.is_empty() {
                    "removed".into()
                } else {
                    l.join("; ")
                }
            })
        })),
    };
    let now = now_ms();
    let list = store
        .list()
        .into_iter()
        .flatten()
        .map(|p| store.shown(p, now))
        .map(|p| (transport::report(&store, &p, now), p))
        .map(|(r, p)| (p, r))
        .collect();
    let done = match store.settings() {
        Ok(s) => {
            send(Event::Profiles(list, s));
            done
        }
        // Not known what was asked for: said, never guessed.
        Err(e) => {
            send(Event::Profiles(list, Settings::default()));
            Some(Err(e))
        }
    };
    if let Some(r) = done {
        send(Event::Done(r));
    }
}

fn read_envs(h: &lablink_ros::managed::Home) -> Vec<EnvRow> {
    let mut own = h.chosen();
    lablink_ros::managed::distros()
        .map(|d| EnvRow {
            distro: d.into(),
            state: h.state(d, true),
            bytes: h.size(d),
            own: own.remove(d),
        })
        .collect()
}

/// Ask the `lablink` beside this app what the connection shows, in the
/// environment the connection was verified in.
fn list_topics(device: &str) -> Result<Vec<String>, String> {
    let failed = |why: &str| format!("The topic list could not be read.{}{why}", view::DETAILS);
    let bin = crate::term::lablink_binary().map_err(|e| failed(&e))?;
    // Without the ROS daemon: it would stay behind after the question, and
    // answers wrongly while it starts. The time is for finding the robot.
    let args: Vec<String> = [
        "ros",
        "exec",
        device,
        "--",
        "ros2",
        "topic",
        "list",
        "-v",
        "--no-daemon",
        "--spin-time",
        "3",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let out = lablink_core::ssh::run_captured(
        &bin.to_string_lossy(),
        &args,
        std::time::Duration::from_secs(40),
        lablink_core::ssh::OutputMode::Capture,
        true,
    )
    .map_err(|e| failed(&e.to_string()))?;
    if out.exit_code != Some(0) {
        let why = clean(&String::from_utf8_lossy(&out.stderr));
        return Err(failed(why.trim()));
    }
    Ok(parse_topics(&String::from_utf8_lossy(&out.stdout)))
}

/// The robot's topics: LabLink's own and ROS's housekeeping are left out.
/// `ros2 topic list -v`: what is published, with its type. A topic that
/// somebody only listens to brings no data.
pub(super) fn parse_topics(text: &str) -> Vec<String> {
    let mut l: Vec<String> = text
        .lines()
        .skip_while(|t| !t.starts_with("Published topics"))
        .take_while(|t| !t.starts_with("Subscribed topics"))
        .filter_map(|t| t.trim().strip_prefix("* "))
        .filter_map(|t| {
            let (name, rest) = t.split_once(' ')?;
            let ty = rest.strip_prefix('[')?.split_once(']')?.0;
            Some((clean(name), clean(&ty.replace("/msg/", "/"))))
        })
        .filter(|(t, _)| t.starts_with('/') && !t.contains(char::is_whitespace))
        .filter(|(t, _)| !t.contains("lablink_") && t != "/rosout" && t != "/parameter_events")
        .map(|(t, ty)| format!("{t}   {ty}"))
        .take(500)
        .collect();
    l.sort();
    l.dedup();
    l
}
