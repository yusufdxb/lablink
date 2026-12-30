//! `lablink ros ...`: the command line of ROS Connect. The same engine as
//! the desktop app and the daemon; this file only parses and prints.

use crate::{print_json, Fail, R};
use clap::Subcommand;
use lablink_core::client::Client;
use lablink_core::exit;
use lablink_core::time::{format_age, now_ms};
use lablink_ros::diagnose::{Cause, Check, Verdict};
use lablink_ros::engine::{ConnectOptions, Diagnosis, Engine, Located, Outcome, Proposal, Tested};
use lablink_ros::plan::Permission;
use lablink_ros::redact::{redact_json, redact_secrets};
use lablink_ros::relay::SshRelay;
use lablink_ros::store::{Profile, State, Store};
use lablink_ros::transport::{self, Mode};
use lablink_ros::{inspect, locate, probe, refresh_daemon, LocalHost, SshRemote};
use serde_json::{json, Value};
use std::io::IsTerminal;
use std::time::Duration;

/// Remote text for the terminal: secrets removed, control characters shown.
fn p(s: &str) -> String {
    lablink_core::printable(&redact_secrets(s))
}

fn print(v: Value) {
    let mut v = v;
    redact_json(&mut v);
    print_json(&v);
}

fn permission(s: &str) -> Result<Permission, String> {
    Permission::parse(s).ok_or_else(|| {
        format!(
            "one of: {}",
            Permission::ALL
                .iter()
                .map(|p| p.name())
                .collect::<Vec<_>>()
                .join(", ")
        )
    })
}

fn mode(s: &str) -> Result<Mode, String> {
    Mode::parse(s).ok_or_else(|| "one of: dds, direct, relay, auto".into())
}

fn duration(s: &str) -> Result<Duration, String> {
    let bad = || "a number and s, m, h or d, for example 8h".to_string();
    let i = s.find(|c: char| !c.is_ascii_digit()).ok_or_else(bad)?;
    let n: u64 = s[..i].parse().map_err(|_| bad())?;
    let unit = match &s[i..] {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return Err(bad()),
    };
    match n.checked_mul(unit) {
        Some(t) if (1..=365 * 86_400).contains(&t) => Ok(Duration::from_secs(t)),
        _ => Err("between 1s and 365d".into()),
    }
}

/// `--domain`: a number, or whatever most nodes use.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Wanted {
    Auto,
    Domain(u32),
}

fn domain(s: &str) -> Result<Wanted, String> {
    match s.parse::<u32>() {
        _ if s == "auto" => Ok(Wanted::Auto),
        Ok(d) if d <= 232 => Ok(Wanted::Domain(d)),
        _ => Err("a ROS domain is a number from 0 to 232, or `auto`".into()),
    }
}

/// When a permission given now for `d` ends.
fn until(d: Option<Duration>) -> Option<u64> {
    d.map(|d| now_ms() + d.as_millis() as u64)
}

#[derive(Subcommand, Debug)]
pub enum RosAction {
    /// Establish or repair a verified ROS 2 connection to a robot. Changes only
    /// LabLink's own files on this computer unless --allow permits more; undone when
    /// it does not work. Exit 0 connected, 10 with limits, 7 needs you, 11 failed
    Connect {
        device: String,
        /// Permit one change beyond LabLink's own files, for this run (repeatable):
        /// download, cross-distro, firewall, robot-env, relay (8 hours).
        #[arg(long, value_parser = permission, value_name = "WHAT")]
        allow: Vec<Permission>,
        /// Store the given --allow permissions for this connection.
        #[arg(long, requires = "allow")]
        remember: bool,
        /// Store the given --allow permissions for this long (90s, 30m, 8h, 2d).
        /// Then a relay is stopped and a firewall rule is removed.
        #[arg(long = "for", requires = "allow", conflicts_with = "remember", value_parser = duration, value_name = "TIME")]
        lasting: Option<Duration>,
        /// A robot topic that must deliver messages here (repeatable, up to 5;
        /// replaces the stored list). LabLink only listens.
        #[arg(long = "topic", value_name = "TOPIC")]
        topics: Vec<String>,
        /// A topic of this computer that a relay may carry TO the robot (repeatable;
        /// replaces the stored list, `none` clears it). The robot acts on what you send.
        /// While topics are named only a relay is used: DDS cannot hold the others back.
        #[arg(long = "send", value_name = "TOPIC")]
        send: Vec<String>,
        /// A service, an action, or a node (for its parameters) of the robot that programs
        /// here may call (repeatable; replaces the stored list, `none` clears it). The robot
        /// acts on it. As with --send only a relay is used while something is named.
        #[arg(long = "call", value_name = "NAME")]
        call: Vec<String>,
        /// Carry at most HZ messages per second of a robot topic (repeatable; replaces
        /// the stored list, `none` clears it). Relay only; never for topics you --send.
        #[arg(long = "rate", value_name = "TOPIC=HZ")]
        rates: Vec<String>,
        /// Offer a robot camera also as JPEG, as TOPIC/compressed (repeatable; replaces
        /// the stored list, `none` clears it). Relay only; needs OpenCV or Pillow there.
        #[arg(long = "jpeg", value_name = "TOPIC")]
        jpeg: Vec<String>,
        /// auto: connect ROS directly when that works, else by a relay. relay: use the
        /// relay in any case, for its rate limits and JPEG on a weak link. Stored.
        /// Older form of --mode, less strict: `--mode` never uses another transport.
        #[arg(long, value_parser = ["auto", "relay"], value_name = "WAY")]
        via: Option<String>,
        /// The only transport to use, stored for this connection. dds: native DDS, your own
        /// environment if it works, else a managed one. direct: managed DDS. relay: through
        /// SSH. auto: the best of these. It never changes to another one by itself.
        #[arg(long, value_parser = mode, conflicts_with = "via", value_name = "dds|direct|relay|auto")]
        mode: Option<Mode>,
        /// The ROS system in this container on the device (docker or podman; the login there
        /// must be allowed to use it). `none`: the device's own ROS. `auto`: LabLink looks. Stored. Needed only when
        /// LabLink does not find the right one by itself.
        #[arg(long, value_name = "NAME")]
        container: Option<String>,
        /// The ROS domain to connect to, when the device runs ROS in several. `auto`: the one
        /// most of its nodes use, but while something may be sent (--send, --call) the one that was
        /// named for. Stored.
        #[arg(long, value_parser = domain, value_name = "N|auto")]
        domain: Option<Wanted>,
        /// Show the DDS configuration that would be tried, and change nothing.
        #[arg(long, conflicts_with_all = ["allow", "topics", "send", "call", "rates", "jpeg", "via", "mode", "overlays", "container", "domain"])]
        preview: bool,
        /// setup.bash of a workspace with extra message packages (repeatable; replaces the stored list).
        #[arg(long = "overlay", value_name = "PATH")]
        overlays: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Diagnose the connection without changing anything: network, firewalls, multicast,
    /// ROS environment, DDS configuration, message delivery, QoS. Exit codes as `connect`
    Check {
        device: String,
        #[arg(long)]
        json: bool,
    },
    /// Examine native DDS on both ends, without LabLink's transports: what each side finds and
    /// receives, why not, what corrects it and what that takes. Changes nothing, stores nothing.
    /// Exit 0 when native DDS works, 11 when it does not
    Doctor {
        device: String,
        #[arg(long)]
        json: bool,
    },
    /// Show or set the transport for all connections, or for one device: dds, direct, relay,
    /// auto, or `unset`. A connection's own `connect --mode` comes first
    Mode {
        #[arg(value_name = "dds|direct|relay|auto|unset")]
        mode: Option<String>,
        /// For this device only.
        #[arg(long)]
        device: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Measure the connection in use: latency, jitter, loss, order, throughput, CPU. Uses
    /// topics of its own; loads the network for the given time
    Benchmark {
        device: String,
        /// Your own ROS environment instead, without anything of LabLink.
        #[arg(long)]
        own: bool,
        #[arg(long, default_value_t = 10)]
        seconds: u32,
        /// Bytes of each message that goes to the robot and back.
        #[arg(long, default_value_t = 1000)]
        size: u32,
        #[arg(long, default_value_t = 100)]
        hz: u32,
        /// Bytes of each message of a stream from the robot, as a camera sends.
        #[arg(long, default_value_t = 100_000)]
        stream_size: u32,
        /// Its rate; 0 for none.
        #[arg(long, default_value_t = 0)]
        stream_hz: u32,
        #[arg(long)]
        json: bool,
    },
    /// Go back to the transport and environment before the last change
    Rollback {
        device: String,
        #[arg(long)]
        json: bool,
    },
    /// Stored connections and their last verified state (no network access)
    Status {
        device: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// What was checked, repaired and rolled back for a connection
    History {
        device: String,
        #[arg(long)]
        json: bool,
    },
    /// ROS setup of a robot, or of this computer: distributions, middleware, domain, DDS
    /// files, overlays, running nodes, network. Reads files only; starts no ROS process
    Fingerprint {
        /// Leave out for this computer.
        device: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Open a shell in the verified environment of a connection
    Shell { device: String },
    /// Run one command in the verified environment: `lablink ros exec orin -- ros2 topic list`
    Exec {
        device: String,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Show or change what LabLink may do for a connection on its own
    Policy {
        device: String,
        /// Permissions granted without asking again (repeatable; `--allow none` clears).
        #[arg(long, value_name = "WHAT")]
        allow: Vec<String>,
        /// Let the given --allow permissions end after this long (90s, 30m, 8h, 2d).
        #[arg(long = "for", requires = "allow", value_parser = duration, value_name = "TIME")]
        lasting: Option<Duration>,
        /// on|off: the daemon re-verifies the connection.
        #[arg(long, value_parser = crate::parse_on_off)]
        monitor: Option<bool>,
        /// on|off: the daemon repairs it, within LabLink's own files.
        #[arg(long, value_parser = crate::parse_on_off)]
        auto_repair: Option<bool>,
        /// Seconds between full verifications (60-86400).
        #[arg(long, value_name = "SECONDS")]
        interval: Option<u64>,
        /// Carry at most HZ messages per second of a robot topic (repeatable; replaces
        /// the stored list, `none` clears it). Relay only; never for topics you --send.
        #[arg(long = "rate", value_name = "TOPIC=HZ")]
        rates: Vec<String>,
        /// Offer a robot camera also as JPEG, as TOPIC/compressed (repeatable; replaces
        /// the stored list, `none` clears it). Relay only; needs OpenCV or Pillow there.
        #[arg(long = "jpeg", value_name = "TOPIC")]
        jpeg: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// ROS 2 on this Mac: what is installed, and LabLink's own installation of it
    #[command(name = "env")]
    Env {
        #[command(subcommand)]
        action: crate::ros_env::EnvAction,
    },
    /// Undo every change made for a connection and forget it
    Disconnect {
        device: String,
        #[arg(long)]
        json: bool,
    },
}

pub fn json_mode(a: &RosAction) -> bool {
    use RosAction::*;
    match a {
        Connect { json, .. }
        | Check { json, .. }
        | Doctor { json, .. }
        | Mode { json, .. }
        | Rollback { json, .. }
        | Benchmark { json, .. }
        | Status { json, .. }
        | History { json, .. }
        | Fingerprint { json, .. }
        | Policy { json, .. }
        | Disconnect { json, .. } => *json,
        Env { action } => action.json(),
        Shell { .. } | Exec { .. } => false,
    }
}

/// It opens SSH sessions through the daemon.
pub fn needs_daemon(a: &RosAction) -> bool {
    use RosAction::*;
    matches!(
        a,
        Connect { .. }
            | Check { .. }
            | Doctor { .. }
            | Rollback { .. }
            | Benchmark { .. }
            | Disconnect { .. }
            | Fingerprint {
                device: Some(_),
                ..
            }
    )
}

pub fn exit_code(s: State) -> i32 {
    match s {
        State::Connected => exit::OK,
        State::Limited => exit::STATUS_YELLOW,
        State::Failed => exit::STATUS_RED,
        State::Unverified => exit::STATUS_GRAY,
        State::ActionRequired => exit::REFUSED,
        State::Unreachable => exit::DEVICE_UNREACHABLE,
        State::IdentityMismatch => exit::IDENTITY_MISMATCH,
    }
}

pub(crate) fn fail(m: String) -> Fail {
    Fail::new(exit::FAILURE, "ros", m)
}

fn store() -> Store {
    Store::new(&lablink_core::paths::default_state_dir())
}

/// A stored connection by `site/name` or bare name, without the daemon.
fn stored(store: &Store, device: &str) -> Result<Profile, Fail> {
    let mut found: Vec<Profile> = store
        .list()
        .into_iter()
        .flatten()
        .filter(|p| p.device == device || p.device.rsplit('/').next() == Some(device))
        .collect();
    match found.len() {
        1 => Ok(found.remove(0)),
        0 => {
            // A damaged profile is worth its own message.
            if let Err(e) = store.load(device) {
                return Err(fail(e));
            }
            Err(Fail::new(
                exit::DEVICE_NOT_FOUND,
                "no_connection",
                format!(
                    "no ROS connection to '{device}' is stored: run `lablink ros connect {device}`"
                ),
            ))
        }
        _ => Err(Fail::new(
            exit::AMBIGUOUS,
            "ambiguous",
            format!(
                "'{device}' could be {}",
                found
                    .iter()
                    .map(|p| p.device.as_str())
                    .collect::<Vec<_>>()
                    .join(" or ")
            ),
        )),
    }
}

/// Where a stored connection's device is, or its id alone when the daemon
/// cannot say (undoing local changes must not need the robot).
fn located_or_stored(client: &Client, id: &str) -> Located {
    locate(client, id).unwrap_or(Located {
        host: vec![],
        id: id.to_string(),
        ip: None,
        via_gateway: false,
    })
}

pub fn cmd_ros(client: &Client, action: RosAction) -> R {
    let local = matches!(
        action,
        RosAction::Connect { .. }
            | RosAction::Check { .. }
            | RosAction::Doctor { .. }
            | RosAction::Benchmark { .. }
            | RosAction::Fingerprint { device: None, .. }
    );
    if local && !cfg!(target_os = "linux") && !lablink_ros::managed::supported() {
        return Err(Fail::new(
            exit::REFUSED,
            "unsupported",
            "ROS Connect needs Linux or a Mac with Apple silicon on this computer. `lablink ros fingerprint <device>` works.",
        ));
    }
    if let RosAction::Env { action } = action {
        return crate::ros_env::cmd(action);
    }
    let st = store();
    let quiet = json_mode(&action) || !std::io::stderr().is_terminal();
    let progress = |m: &str| {
        if !quiet {
            eprintln!("  {}...", p(m));
        }
    };
    let robot = SshRemote::new(client);
    let engine = Engine {
        here: &LocalHost,
        robot: &robot,
        relay: &SshRelay { client },
        unattended: false,
        store: &st,
        progress: &progress,
        cancel: None,
    };
    match action {
        RosAction::Connect {
            device,
            allow,
            remember,
            lasting,
            topics,
            send,
            call,
            rates,
            jpeg,
            via,
            mode,
            container,
            domain,
            preview,
            overlays,
            json,
        } => {
            let at = locate(client, &device)?;
            if preview {
                let list = engine.preview(&at).map_err(fail)?;
                if json {
                    print(json!({"schema_version": 1, "device": at.id, "proposals": list}));
                } else if list.is_empty() {
                    println!(
                        "There is no DDS configuration to try; `lablink ros doctor {}` says why.",
                        p(&at.id)
                    );
                } else {
                    println!("Would be tried in this order. Nothing was changed.");
                    list.iter().for_each(proposal);
                }
                return Ok(exit::OK);
            }
            let store_allow = remember || lasting.is_some();
            let mut left = vec![];
            if store_allow
                || !topics.is_empty()
                || !send.is_empty()
                || !call.is_empty()
                || !overlays.is_empty()
                || !rates.is_empty()
                || !jpeg.is_empty()
                || via.is_some()
                || mode.is_some()
                || container.is_some()
                || domain.is_some()
            {
                let bad = |m| Fail::new(exit::USAGE, "bad_request", m);
                left = engine
                    .configure(&at, |p| {
                        if store_allow {
                            for a in &allow {
                                p.grant(*a, until(lasting));
                            }
                        }
                        (p.named_send, p.named_call) = (!send.is_empty(), !call.is_empty());
                        if !send.is_empty() {
                            p.send = if send == ["none"] {
                                vec![]
                            } else {
                                send.clone()
                            };
                        }
                        if !call.is_empty() {
                            let named = if call == ["none"] {
                                vec![]
                            } else {
                                call.clone()
                            };
                            if let Some(x) =
                                named.iter().find(|x| !lablink_ros::script::valid_topic(x))
                            {
                                return Err(format!(
                                    "'{x}' is not an absolute ROS name such as /navigate_to_pose"
                                ));
                            }
                            if named.len() > 20 {
                                return Err("at most 20 names with --call".into());
                            }
                            p.call = named;
                        }
                        reshape(p, &rates, &jpeg)?;
                        if let Some(v) = &via {
                            p.prefer_relay = v == "relay";
                            p.mode = None;
                        }
                        if mode.is_some() {
                            p.mode = mode;
                            p.prefer_relay = false;
                        }
                        if let Some(c) = &container {
                            if !lablink_ros::script::Container::valid_name(c) {
                                return Err(format!("'{c}' is not the name of a container"));
                            }
                            p.source.container = Some(c.clone()).filter(|c| c != "auto");
                        }
                        match domain {
                            Some(Wanted::Domain(d)) => p.source.domain = Some(d),
                            Some(Wanted::Auto) => p.source.domain = None,
                            None => {}
                        }
                        if !topics.is_empty() {
                            p.watch = topics.clone();
                        }
                        if !overlays.is_empty() {
                            p.overlays = overlays.clone();
                        }
                        Ok(())
                    })
                    .map_err(bad)?
                    .left_behind;
            }
            // What was stored above is governed by its own end.
            let allow = if store_allow { vec![] } else { allow };
            let mut o = engine
                .connect(
                    &at,
                    &ConnectOptions {
                        allow,
                        background: false,
                        // The result says when DDS takes a relay's place.
                        keep_relay: false,
                    },
                )
                .map_err(fail)?;
            if !left.is_empty() {
                o.summary = format!(
                    "{}; no longer permitted, because it was named for another ROS system: {}",
                    o.summary,
                    left.join(", ")
                );
            }
            if let Err(e) = refresh_daemon(client, &st, &at.id) {
                // Verified a moment ago, but nothing keeps it running.
                if o.state.works() && o.environment.as_ref().is_some_and(|e| e.relay) {
                    o.state = State::Unreachable;
                    o.summary = format!("the relay was verified, but it is not running now: {e}");
                }
            }
            report(&st, &o, json);
            Ok(exit_code(o.state))
        }
        RosAction::Check { device, json } => {
            let at = locate(client, &device)?;
            let o = engine.check(&at).map_err(fail)?;
            report(&st, &o, json);
            Ok(exit_code(o.state))
        }
        RosAction::Doctor { device, json } => {
            let at = locate(client, &device)?;
            let d = engine.doctor(&at).map_err(|m| {
                let code = if m.starts_with("identity mismatch") {
                    exit::IDENTITY_MISMATCH
                } else if m.starts_with("ROS was not evaluated") {
                    exit::DEVICE_UNREACHABLE
                } else {
                    exit::FAILURE
                };
                Fail::new(code, "ros", m)
            })?;
            let code = if d.healthy {
                exit::OK
            } else {
                exit::STATUS_RED
            };
            if json {
                let mut v = serde_json::to_value(&d).unwrap_or_default();
                v["schema_version"] = json!(1);
                v["exit_code"] = json!(code);
                print(v);
            } else {
                diagnosis(&d);
            }
            Ok(code)
        }
        RosAction::Mode { mode, device, json } => modes(client, &st, mode, device, json),
        RosAction::Benchmark {
            device,
            own,
            seconds,
            size,
            hz,
            stream_size,
            stream_hz,
            json,
        } => {
            let at = locate(client, &device)?;
            let load = probe::Load {
                seconds,
                size,
                hz,
                stream_size,
                stream_hz,
            };
            load.validate()
                .map_err(|m| Fail::new(exit::USAGE, "bad_request", m))?;
            let (what, a, b) = engine.benchmark(&at, &load, own).map_err(fail)?;
            if json {
                print(
                    json!({"schema_version": 1, "device": at.id, "transport": what,
                             "load": load, "here": a, "robot": b}),
                );
            } else {
                benchmark(&at.id, &what, &a, &b);
            }
            Ok(exit::OK)
        }
        RosAction::Rollback { device, json } => {
            let id = stored(&st, &device)?.device;
            let pr = engine
                .restore(&located_or_stored(client, &id))
                .map_err(|m| Fail::new(exit::REFUSED, "ros", m))?;
            let up = refresh_daemon(client, &st, &id);
            let pr = st.shown(st.load(&id).map_err(fail)?.unwrap_or(pr), now_ms());
            if json {
                print(json!({"schema_version": 1, "connection": profile_json(&st, &pr, now_ms())}));
            } else {
                println!("{}  {}", p(&pr.device), pr.state.label());
                println!("  {}", p(&pr.summary));
                print_transport(&transport::report(&st, &pr, now_ms()));
                if let Err(e) = up {
                    println!("  {}", p(&e));
                }
                println!("  Test it: lablink ros check {}", p(&pr.device));
            }
            Ok(exit::OK)
        }
        RosAction::Status { device, json } => status(&st, device, json),
        RosAction::History { device, json } => {
            let pr = stored(&st, &device)?;
            if json {
                print(json!({"schema_version": 1, "device": pr.device, "history": pr.history}));
            } else {
                for h in &pr.history {
                    println!(
                        "{:>9} ago  {:<10} {:<16} {}",
                        format_age(now_ms().saturating_sub(h.at_ms)),
                        p(&h.event),
                        h.state.label(),
                        p(&h.detail)
                    );
                }
            }
            Ok(exit::OK)
        }
        RosAction::Fingerprint { device, json } => {
            let t = Duration::from_secs(30);
            let ins = match &device {
                Some(d) => {
                    let at = locate(client, d)?;
                    inspect::inspect(&robot, &at.id, None, t)
                }
                None => inspect::inspect(&LocalHost, "this computer", None, t),
            }
            .map_err(|e| fail(e.to_string()))?;
            if json {
                print(json!({"schema_version": 1, "fingerprint": ins}));
            } else {
                fingerprint(&ins);
            }
            Ok(exit::OK)
        }
        RosAction::Env { .. } => unreachable!("answered above"),
        RosAction::Shell { device } => enter(&st, &device, &[]),
        RosAction::Exec { device, command } => enter(&st, &device, &command),
        RosAction::Policy {
            device,
            allow,
            lasting,
            monitor,
            auto_repair,
            interval,
            rates,
            jpeg,
            json,
        } => {
            let id = stored(&st, &device)?.device;
            let clear = allow == ["none"];
            let allow: Vec<Permission> = if clear {
                vec![]
            } else {
                allow
                    .iter()
                    .map(|a| permission(a))
                    .collect::<Result<_, _>>()
                    .map_err(|e| Fail::new(exit::USAGE, "bad_request", format!("--allow: {e}")))?
            };
            let at = Located {
                host: vec![],
                id,
                ip: None,
                via_gateway: false,
            };
            let pr = engine
                .configure(&at, |p| {
                    if clear || !allow.is_empty() {
                        for old in p.policy.allow.clone() {
                            if !allow.contains(&old) {
                                p.withdraw(old);
                            }
                        }
                        for a in &allow {
                            p.grant(*a, until(lasting));
                        }
                    }
                    p.policy.monitor = monitor.unwrap_or(p.policy.monitor);
                    p.policy.auto_repair = auto_repair.unwrap_or(p.policy.auto_repair);
                    p.policy.verify_interval_s = interval.unwrap_or(p.policy.verify_interval_s);
                    reshape(p, &rates, &jpeg)?;
                    Ok(())
                })
                .map_err(|m| Fail::new(exit::USAGE, "bad_request", m))?;
            engine
                .settle(&located_or_stored(client, &at.id))
                .map_err(fail)?;
            // A withdrawn permission takes effect now, not at the next look.
            let _ = client.call(&lablink_core::protocol::Request::RosRefresh);
            if !pr.policy.granted(now_ms()).contains(&Permission::Relay) {
                st.relay_gone(&at.id).map_err(fail)?;
            }
            if json {
                print(
                    json!({"schema_version": 1, "device": pr.device, "policy": pr.policy, "shape": pr.shape}),
                );
            } else {
                let on = |b| if b { "on" } else { "off" };
                let now = now_ms();
                let names: Vec<String> = pr
                    .policy
                    .allow
                    .iter()
                    .map(|a| match pr.policy.until.get(a.name()) {
                        Some(t) if *t <= now => format!("{} (expired)", a.name()),
                        Some(t) => format!("{} (for {} more)", a.name(), format_age(t - now)),
                        None => a.name().to_string(),
                    })
                    .collect();
                println!("{}", p(&pr.device));
                println!(
                    "  monitoring    {}, full check every {} s",
                    on(pr.policy.monitor),
                    pr.policy.verify_interval_s
                );
                println!("  auto-repair   {}", on(pr.policy.auto_repair));
                println!(
                    "  allowed       {}",
                    if names.is_empty() {
                        "nothing beyond LabLink's own files".into()
                    } else {
                        names.join(", ")
                    }
                );
                if !pr.shape.is_empty() {
                    println!("  link          {}", p(&shape_text(&pr)));
                }
            }
            Ok(exit::OK)
        }
        RosAction::Disconnect { device, json } => {
            let id = stored(&st, &device)?.device;
            let log = engine
                .disconnect(&located_or_stored(client, &id))
                .map_err(fail)?;
            let _ = client.call(&lablink_core::protocol::Request::RosRefresh);
            st.relay_gone(&id).map_err(fail)?;
            if json {
                print(json!({"schema_version": 1, "device": id, "removed": true, "undone": log}));
            } else {
                log.iter().for_each(|l| println!("{}", p(l)));
                println!("Removed the ROS connection to {}.", p(&id));
            }
            Ok(exit::OK)
        }
    }
}

/// The user's limits, and that they do nothing without a relay.
fn shape_text(p: &Profile) -> String {
    let mut s = p.shape.describe().join(", ");
    if p.verified.as_ref().is_some_and(|v| !v.spec.relay) {
        s.push_str(" (no effect: ROS connects directly; `--via relay` changes that)");
    }
    s
}

/// `--rate` and `--jpeg` into the profile; each given list replaces the old.
fn reshape(p: &mut Profile, rates: &[String], jpeg: &[String]) -> Result<(), String> {
    if !rates.is_empty() {
        p.shape.rates_mhz.clear();
        for r in rates.iter().filter(|_| rates != ["none"]) {
            let hz = |v: &str| v.parse::<f64>().ok().filter(|v| (0.1..=1000.0).contains(v));
            let (t, v) = r
                .split_once('=')
                .and_then(|(t, v)| Some((t, hz(v)?)))
                .ok_or_else(|| format!("--rate {r}: expected TOPIC=HZ, 0.1 to 1000"))?;
            p.shape
                .rates_mhz
                .insert(t.to_string(), (v * 1000.0).round() as u32);
        }
    }
    if !jpeg.is_empty() {
        p.shape.jpeg = if jpeg == ["none"] {
            vec![]
        } else {
            jpeg.to_vec()
        };
    }
    Ok(())
}

/// What a script needs of a stored connection.
fn profile_json(st: &Store, p: &Profile, now: u64) -> Value {
    json!({
        "device": p.device,
        "state": p.state,
        "fresh": p.is_fresh(now),
        "relay": st.relay_now(p, now),
        "send": p.send,
        "shape": p.shape,
        "prefer_relay": p.prefer_relay,
        "transport": transport::report(st, p, now),
        "native": p.native,
        "previous": p.can_go_back(),
        "checked_ms": p.checked_ms,
        "summary": p.summary,
        "environment": p.verified.as_ref().map(|v| &v.spec),
        "verified_ms": p.verified.as_ref().map(|v| v.at_ms),
        "env_file": p.verified.as_ref().filter(|_| !p.contradicts()).and_then(|_| st.dir(&p.device).ok()).map(|d| d.join("env.sh")),
        "policy": p.policy,
        "topics": p.watch,
        "overlays": p.overlays,
        "changes": p.applied,
        "checks": p.checks,
        "causes": p.causes,
        "needs": p.needs,
        "ends": p.ends,
        "retry": p.retry,
    })
}

fn status(st: &Store, device: Option<String>, json: bool) -> R {
    let now = now_ms();
    let list: Vec<Result<Profile, String>> = match &device {
        Some(d) => vec![Ok(stored(st, d)?)],
        None => st.list(),
    };
    let list: Vec<_> = list
        .into_iter()
        .map(|r| r.map(|p| st.shown(p, now)))
        .collect();
    let errors: Vec<&String> = list.iter().filter_map(|r| r.as_ref().err()).collect();
    let ok: Vec<&Profile> = list.iter().filter_map(|r| r.as_ref().ok()).collect();
    if json {
        print(json!({
            "schema_version": 1,
            "connections": ok.iter().map(|p| profile_json(st, p, now)).collect::<Vec<_>>(),
            "errors": errors,
        }));
    } else {
        if list.is_empty() {
            println!("No ROS connections. Start with `lablink ros connect <device>`.");
        }
        for pr in &ok {
            let age = match pr.checked_ms {
                Some(t) => format!("checked {} ago", format_age(now.saturating_sub(t))),
                None => "never checked".into(),
            };
            let old = if pr.state.works() && !pr.is_fresh(now) {
                " (not current)"
            } else {
                ""
            };
            println!("{}  {}{old}, {age}", p(&pr.device), pr.state.label());
            println!("  {}", p(&pr.summary));
            print_transport(&transport::report(st, pr, now));
            if let Some(r) = st.relay_now(pr, now).filter(|r| r.up) {
                println!(
                    "  relay: {} topic(s), {} in use, {} ms round trip, {} restart(s)",
                    r.topics,
                    r.active,
                    r.rtt_ms.unwrap_or(0),
                    r.restarts
                );
                println!("  programs: {}", p(&r.programs()));
                println!("  messages: {}", p(&r.accounting()));
                println!(
                    "  link: {:.1} Mbit/s now{}",
                    r.rate_bps as f64 / 1e6,
                    if r.link_full { ", FULL" } else { "" }
                );
            }
            if !pr.shape.is_empty() {
                println!("  asked for: {}", p(&shape_text(pr)));
            }
        }
        for pr in ok
            .iter()
            .filter(|p| p.relay().is_some() && p.requested.limited)
        {
            println!(
                "  sent to {}: {}",
                p(&pr.device),
                p(&format!(
                    "{} ({})",
                    pr.send
                        .iter()
                        .chain(&pr.call)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", "),
                    pr.target().describe()
                ))
            );
        }
        for e in errors {
            eprintln!("lablink: {}", p(e));
        }
    }
    // One device: its state, and "not evaluated" once the result is old.
    Ok(match (&device, ok.first()) {
        (Some(_), Some(p)) if p.state.works() && !p.is_fresh(now) => exit::STATUS_GRAY,
        (Some(_), Some(p)) => exit_code(p.state),
        _ => exit::OK,
    })
}

/// Replace this process with a shell or command in the environment.
fn enter(st: &Store, device: &str, argv: &[String]) -> R {
    use std::os::unix::process::CommandExt;
    let pr = st.shown(stored(st, device)?, now_ms());
    if pr.contradicts() {
        return Err(Fail::new(
            exit::REFUSED,
            "other_transport",
            pr.summary.clone(),
        ));
    }
    if let (None, Some(n)) = (&pr.verified, &pr.native) {
        n.env.validate().map_err(fail)?;
        // The environment that was tested, from the user's own settings.
        let argv: Vec<String> = if argv.is_empty() {
            ["bash", "--norc", "--noprofile", "-i"]
                .map(String::from)
                .into()
        } else {
            argv.to_vec()
        };
        let e = std::process::Command::new("bash")
            .args(["--norc", "--noprofile", "-c"])
            .arg(format!("{}exec \"$@\"", n.env.prelude()))
            .arg("lablink")
            .args(&argv)
            .exec();
        return Err(fail(format!("cannot start bash: {e}")));
    }
    let Some(v) = &pr.verified else {
        return Err(Fail::new(
            exit::REFUSED,
            "not_connected",
            format!(
                "the ROS connection to {} was never verified: run `lablink ros connect {}`",
                pr.device, pr.device
            ),
        ));
    };
    v.spec
        .validate()
        .map_err(|e| fail(format!("the stored environment is invalid: {e}")))?;
    let robot = pr.ends.as_ref().and_then(|e| e.robot.distro.as_deref());
    if lablink_ros::plan::forbidden(&v.spec, robot) {
        return Err(Fail::new(
            exit::REFUSED,
            "can_crash_robot",
            format!(
                "programs of this environment (ROS 2 {}, Fast DDS) can crash Cyclone DDS nodes on the robot; run `lablink ros connect {}` for another one",
                v.spec.distro, pr.device
            ),
        ));
    }
    let dir = st.dir(&pr.device).map_err(fail)?;
    if !pr.state.works() || !pr.is_fresh(now_ms()) {
        eprintln!(
            "lablink: this environment last worked {} ago (now: {}); `lablink ros check {}` tests it",
            format_age(now_ms().saturating_sub(v.at_ms)),
            pr.state.label(),
            p(&pr.device)
        );
    }
    let tty = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    let name = format!("lablink-ros-{}", probe::token());
    let c = v.spec.command(&dir, argv, tty, &name);
    let e = std::process::Command::new(&c[0]).args(&c[1..]).exec();
    Err(fail(format!("cannot start {}: {e}", c[0])))
}

/// `lablink ros mode`.
fn modes(
    client: &Client,
    st: &Store,
    want: Option<String>,
    device: Option<String>,
    json: bool,
) -> R {
    let bad = |m: String| Fail::new(exit::USAGE, "bad_request", m);
    let device = match device {
        // A stored connection or a device the daemon knows: a name that is
        // neither would be a setting without effect.
        Some(d) => Some(match stored(st, &d) {
            Ok(p) => p.device,
            Err(_) => locate(client, &d)?.id,
        }),
        None => None,
    };
    if let Some(w) = &want {
        let m = match w.as_str() {
            "unset" => None,
            s => Some(mode(s).map_err(bad)?),
        };
        st.change_settings(|s| match (&device, m) {
            (Some(d), Some(m)) => {
                s.devices.insert(d.clone(), m);
            }
            (Some(d), None) => {
                s.devices.remove(d);
            }
            (None, m) => s.global = m,
        })
        .map_err(fail)?;
        // A relay that is not allowed any more ends now.
        let _ = client.call(&lablink_core::protocol::Request::RosRefresh);
        for p in st.list().into_iter().flatten() {
            if p.verified.as_ref().is_some_and(|v| v.spec.relay) && p.relay().is_none() {
                st.relay_gone(&p.device).map_err(fail)?;
            }
        }
    }
    let s = st.settings().map_err(fail)?;
    let now = now_ms();
    let list: Vec<Profile> = st
        .list()
        .into_iter()
        .flatten()
        .map(|p| st.shown(p, now))
        .collect();
    if json {
        print(
            json!({"schema_version": 1, "global": s.global, "devices": s.devices,
            "connections": list.iter().map(|p| json!({"device": p.device, "transport": transport::report(st, p, now)})).collect::<Vec<_>>()}),
        );
        return Ok(exit::OK);
    }
    match s.global {
        Some(m) => println!("all connections  {}: {}", m.name(), m.explain()),
        None => {
            println!("all connections  default: DDS configured by LabLink, else a permitted relay")
        }
    }
    for (d, m) in &s.devices {
        println!("{}  {}: {}", p(d), m.name(), m.explain());
    }
    for pr in &list {
        println!("\n{}  {}", p(&pr.device), pr.state.label());
        print_transport(&transport::report(st, pr, now));
        if pr.contradicts() {
            println!("  {}", p(&pr.summary));
        }
    }
    Ok(exit::OK)
}

fn benchmark(device: &str, what: &str, a: &Value, b: &Value) {
    let ms = |v: &Value| v.as_f64().map_or("?".into(), |x| format!("{:.2}", x / 1e3));
    let line = |name: &str, q: &Value| {
        println!(
            "  {name:<22} {} median, {} P95, {} P99 ms",
            ms(&q["p50"]),
            ms(&q["p95"]),
            ms(&q["p99"])
        )
    };
    println!("{}  over {what}", p(device));
    println!(
        "  found each other in    {:.0} ms (not part of the latency below)",
        a["discovery_ms"].as_f64().unwrap_or(0.0)
    );
    line("round trip", &a["round_trip_us"]);
    line("to the robot", &a["to_robot_us"]);
    println!(
        "  {:<22} +-{} ms, half the fastest round trip; the clocks are not compared otherwise",
        "  uncertainty",
        ms(&a["clock_uncertainty_us"])
    );
    println!("  {:<22} {} ms", "jitter", ms(&a["jitter_us"]));
    let m = &a["messages"];
    println!(
        "  {:<22} {} sent, {} lost, {} twice, {} out of order",
        "messages", m["sent"], m["lost"], m["duplicates"], m["reordered"]
    );
    if !a["stream"].is_null() {
        let s = &a["stream"];
        println!(
            "  {:<22} {} of {} arrived, {:.1} Mbit/s",
            "stream from the robot",
            s["arrived"],
            b["stream_sent"],
            s["throughput_bps"].as_f64().unwrap_or(0.0) / 1e6
        );
        line("  its latency", &s["to_here_us"]);
    }
    for (side, v) in [("here", a), ("robot", b)] {
        println!(
            "  {:<22} test program {} cores; LabLink {} cores, {} program(s)",
            format!("CPU {side}"),
            v["cpu_cores"],
            v["lablink_cores"],
            v["lablink"]["programs"]
        );
    }
}

fn print_transport(t: &transport::Report) {
    let from = match t.source {
        transport::Source::Connection => "for this connection",
        transport::Source::Device => "for this device",
        transport::Source::Global => "for all connections",
        transport::Source::BuiltIn => "nothing was chosen",
    };
    println!("  transport: asked for {} ({from})", t.requested);
    println!(
        "             in use: {}; relay {}",
        t.effective.map_or("nothing", |e| e.label()),
        if t.bridge_active { "RUNNING" } else { "off" }
    );
    if let Some(c) = t.commands {
        println!("             commands to the robot: {}", c.label());
    } else if t.limited {
        println!("             commands to the robot are limited: a relay only, never DDS");
    }
    if let Some(f) = &t.flow {
        println!("             {}", flow(f));
    }
}

/// Finding each other and passing messages are said apart.
fn flow(f: &transport::Flow) -> String {
    let both = |a: bool, b: bool| match (a, b) {
        (true, true) => "both ways",
        (true, false) => "only from the robot to here",
        (false, true) => "only from here to the robot",
        (false, false) => "neither way",
    };
    format!(
        "discovery {}, messages {}{}",
        match (f.found_robot, f.found_here) {
            (true, true) => "both ways",
            (true, false) => "only here finds the robot",
            (false, true) => "only the robot finds this computer",
            (false, false) => "neither way",
        },
        both(f.to_here, f.to_robot),
        f.rtt_us
            .map(|r| format!(", round trip {:.1} ms", r as f64 / 1e3))
            .unwrap_or_default()
    )
}

fn proposal(x: &Proposal) {
    println!("\n{}", p(&x.environment));
    for n in &x.needs {
        println!("  needs permission: {} ({})", n.name(), n.explain());
    }
    for c in &x.changes {
        println!("  would change: {}", p(c));
    }
    if x.robot_file.is_some() {
        println!(
            "  the robot's nodes must be started with other settings (LabLink restarts nothing):"
        );
    }
    for l in x.robot_file.iter().flat_map(|f| f.lines()) {
        println!("    | {}", p(l));
    }
    for (name, text) in &x.files {
        println!("  {}", p(name));
        for l in text.lines() {
            println!("    | {}", p(l));
        }
    }
    x.restart.iter().for_each(restart);
}

fn restart(r: &lablink_ros::engine::Running) {
    println!(
        "  still runs with its old settings until you restart it: {} (pid {}; other {})",
        p(&r.name),
        r.pid,
        p(&r.differs.join(", "))
    );
}

fn diagnosis(d: &Diagnosis) {
    use lablink_ros::diagnose::Side;
    println!(
        "{}  {}",
        p(&d.device),
        if d.healthy {
            "NATIVE DDS WORKS"
        } else {
            "NATIVE DDS DOES NOT WORK"
        }
    );
    println!("  {}\n", p(&d.summary));
    let one = |name: &str, t: &Tested| {
        println!(
            "  {name}: {}",
            match (t.tested, t.works) {
                (false, _) => "not tested",
                (_, true) => "works",
                _ => "does not work",
            }
        );
        println!("      {}", p(&t.why));
        if let Some(f) = &t.flow {
            println!("      {}", flow(f));
        }
    };
    one("your own ROS environment", &d.native);
    if let Some(m) = &d.managed {
        one("LabLink's environment", m);
    }
    println!();
    d.checks.iter().for_each(print_check);
    for (side, title) in [
        (Side::Here, "This computer"),
        (Side::Robot, "The robot"),
        (Side::Between, "Between them"),
    ] {
        let mut first = true;
        for (c, r) in d
            .causes
            .iter()
            .zip(&d.remedies)
            .filter(|(c, _)| c.side == side)
        {
            if first {
                println!("\n{title}:");
                first = false;
            }
            println!(
                "  {} {}",
                if c.blocking {
                    "[prevents]"
                } else {
                    "[note]    "
                },
                p(&c.summary)
            );
            for e in &c.evidence {
                println!("      seen: {}", p(e));
            }
            let Some(r) = r else { continue };
            println!("      correction: {}", p(&r.what));
            println!(
                "      takes: {}; {}",
                match (r.automatic, r.permission) {
                    (true, Some(x)) => format!("your permission (--allow {})", x.name()),
                    (true, None) => "nothing, LabLink does it when you connect".into(),
                    _ => "you".into(),
                },
                match r.restart {
                    Some(Side::Robot) => "the robot's programs must be started again",
                    Some(_) if r.automatic => "programs here must be started in it",
                    Some(_) => "programs here must be started again",
                    None => "no restart",
                }
            );
        }
    }
    if !d.proposals.is_empty() {
        println!("\nProposed, neither applied nor tested: `lablink ros connect {} --preview` shows every file, `--mode dds` tries it.", p(&d.device));
        for x in &d.proposals {
            println!("  - {}", p(&x.environment));
        }
    }
}

fn report(st: &Store, o: &Outcome, json: bool) {
    let now = now_ms();
    let t = st
        .load(&o.device)
        .ok()
        .flatten()
        .map(|p| transport::report(st, &st.shown(p, now), now));
    if json {
        let mut v = serde_json::to_value(o).unwrap_or_default();
        v["transport"] = serde_json::to_value(&t).unwrap_or_default();
        v["schema_version"] = json!(1);
        v["exit_code"] = json!(exit_code(o.state));
        print(v);
        return;
    }
    println!("{}  {}", p(&o.device), o.state.label());
    println!("  {}", p(&o.summary));
    if let Some(t) = &t {
        print_transport(t);
    }
    if !o.checks.is_empty() {
        println!();
        o.checks.iter().for_each(print_check);
    }
    let shown: Vec<&Cause> = o.causes.iter().filter(|c| c.blocking).collect();
    if !shown.is_empty() {
        println!("\nWhat is wrong:");
        for c in shown {
            println!("  - {}", p(&c.summary));
            for e in &c.evidence {
                println!("      {}", p(e));
            }
        }
    }
    if !o.attempts.is_empty() {
        println!("\nTried:");
        for a in &o.attempts {
            let r = serde_json::to_value(&a.result).unwrap_or_default();
            println!("  [{}] {}", r.as_str().unwrap_or("?"), p(&a.environment));
            println!("      {}", p(&a.detail));
            a.rolled_back
                .iter()
                .for_each(|l| println!("      {}", p(l)));
        }
    }
    if !o.needs.is_empty() {
        println!("\nWhat you can do:");
        for n in &o.needs {
            match n.permission {
                Some(perm) => println!(
                    "  - lablink ros connect {} --allow {}\n      {}",
                    p(&o.device),
                    perm.name(),
                    p(&n.what)
                ),
                None => {
                    n.what.lines().enumerate().for_each(|(i, l)| {
                        println!("  {} {}", if i == 0 { "-" } else { "   " }, p(l))
                    })
                }
            }
        }
    }
    o.restart.iter().for_each(restart);
    if o.state.works() && o.environment.is_some() {
        println!("\nUse it:");
        println!("  lablink ros shell {}", p(&o.device));
        println!("  lablink ros exec {} -- ros2 topic list", p(&o.device));
    }
}

fn print_check(c: &Check) {
    use lablink_core::model::Color;
    let color = match c.verdict {
        Verdict::Pass => Color::Green,
        Verdict::Warn => Color::Yellow,
        Verdict::Fail => Color::Red,
        Verdict::NotTested => Color::Gray,
    };
    println!(
        "  {}  {:<33} {}",
        crate::output::paint(color, &format!("{:<10}", c.verdict.label())),
        c.title,
        p(&c.summary)
    );
}

fn fingerprint(i: &inspect::Inspection) {
    println!(
        "{}  {} {} ({})",
        p(&i.device),
        p(&i.host.os),
        p(&i.host.arch),
        p(&i.host.hostname)
    );
    if i.distros.is_empty() {
        println!("  ROS 2         not installed under /opt/ros");
    }
    for d in &i.distros {
        let v = |k: &str| {
            d.packages
                .get(k)
                .map(|v| format!(" {v}"))
                .unwrap_or_default()
        };
        println!(
            "  ROS 2 {:<8}{}",
            p(&d.name),
            d.rmws
                .iter()
                .map(|r| format!("{}{}", p(r), p(&v(r))))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    println!(
        "  in use        {}, domain {}, {} (from {})",
        p(i.distro.as_deref().unwrap_or("none")),
        i.effective_domain(),
        p(&i.effective_rmw()),
        i.effective_source.label()
    );
    let nodes = i.processes.iter().filter(|x| x.is_node()).count();
    println!(
        "  processes     {nodes} node(s), {} with a ROS environment",
        i.processes.len()
    );
    let over: Vec<String> = i
        .effective
        .prefixes()
        .into_iter()
        .filter(|x| !x.starts_with("/opt/ros/"))
        .collect();
    let over = if over.is_empty() {
        i.shell.overlays.clone()
    } else {
        over
    };
    if !over.is_empty() {
        println!("  overlays      {}", p(&over.join(", ")));
    }
    for d in &i.dds {
        println!(
            "  DDS file      {}{}",
            p(&d.source),
            d.problem
                .as_ref()
                .map(|x| format!(" ({})", p(x)))
                .unwrap_or_default()
        );
    }
    for a in i.addresses.iter().filter(|a| !a.net.addr().is_loopback()) {
        let wifi = i.link(&a.interface).is_some_and(|l| l.wireless);
        println!(
            "  network       {} {}{}",
            p(&a.interface),
            a.net,
            if wifi { " (Wi-Fi)" } else { "" }
        );
    }
    i.notes
        .iter()
        .for_each(|n| println!("  note          {}", p(n)));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_verified_connection_exits_zero() {
        for s in [
            State::Limited,
            State::ActionRequired,
            State::Failed,
            State::Unreachable,
            State::IdentityMismatch,
            State::Unverified,
        ] {
            assert_ne!(exit_code(s), 0, "{s:?}");
        }
        assert_eq!(exit_code(State::Connected), 0);
    }

    #[test]
    fn durations() {
        assert_eq!(duration("90s"), Ok(Duration::from_secs(90)));
        assert_eq!(duration("8h"), Ok(Duration::from_secs(28_800)));
        for bad in ["", "8", "h", "0s", "-1h", "9999d", "18446744073709551615d"] {
            assert!(duration(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn permissions_are_a_closed_list() {
        assert_eq!(permission("firewall"), Ok(Permission::Firewall));
        assert!(permission("root").unwrap_err().contains("robot-env"));
    }
}
