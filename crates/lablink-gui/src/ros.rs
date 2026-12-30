//! ROS Connect: choose a robot, press Connect. The engine is
//! [`lablink_ros`], shared with `lablink ros` and the daemon; this file only
//! shows its stored profiles and starts its actions. Nothing here runs on
//! the UI thread, and nothing here decides what a transport may do: a mode is
//! kept, and a relay is permitted, by the engine alone.

use crate::icons::Icon;
use crate::kit;
use crate::theme::pal;
use crate::view::{self, Level};
use eframe::egui::{self, RichText};
use lablink_core::client::Client;
use lablink_core::model::{AuthState, DeviceStatus, IdentityState};
use lablink_core::time::{format_age, now_ms};
use lablink_ros::diagnose::{remedy, Cause, PathKind, Remedy, Side, Verdict};
use lablink_ros::engine::{ConnectOptions, Diagnosis, Engine, Proposal, Tested};
use lablink_ros::plan::Permission;
use lablink_ros::redact::redact_secrets;
use lablink_ros::relay::SshRelay;
use lablink_ros::store::{Chosen, Ends, Profile, State, Store};
use lablink_ros::transport::{
    self, Configuration, Effective, Flow, Mode, Report, Settings, Source,
};
use lablink_ros::{locate, refresh_daemon, LocalHost, SshRemote};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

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
    distro: String,
    state: lablink_ros::managed::State,
    bytes: u64,
    own: Option<String>,
}

/// The installation that runs is to end. One runs at a time.
static STOP: AtomicBool = AtomicBool::new(false);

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
    let out = lablink_ssh::run_captured(
        &bin.to_string_lossy(),
        &args,
        std::time::Duration::from_secs(40),
        lablink_ssh::OutputMode::Capture,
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
fn parse_topics(text: &str) -> Vec<String> {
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

pub enum Action {
    Run(Cmd),
    /// Open a terminal running `lablink <args>`.
    Terminal(Vec<String>),
    /// Show the device's own page (trust, login).
    Details(String),
    /// Pick the folder of a ROS environment.
    ChooseEnv,
}

/// A device, and when its connection was verified.
type Made = (String, Option<u64>);

/// The dialog in which topics are named that may go to the robot.
struct Forwarding {
    text: String,
    calls: String,
    understood: bool,
}

/// What would put a direct connection in a relay's place.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Open {
    Connect,
    Previous,
}

/// Commands to the robot are held back now, and a direct mode would end that.
fn opens(p: Option<&Profile>, s: &Settings, id: &str, chosen: Option<Mode>) -> bool {
    let mode = chosen.or_else(|| s.devices.get(id).copied().or(s.global));
    let held =
        p.is_some_and(|p| p.requested.limited || p.verified.as_ref().is_some_and(|v| v.spec.relay));
    held && mode.is_some_and(|m| !m.allows_relay())
}

#[derive(Default)]
pub struct RosPanel {
    pub device: Option<String>,
    profiles: BTreeMap<String, Profile>,
    reports: BTreeMap<String, Report>,
    settings: Settings,
    /// The transport chosen in the list, for `topics_for`; it applies with
    /// the next connect.
    mode: Option<Mode>,
    diagnosis: Option<Box<Diagnosis>>,
    proposals: Option<(String, Vec<Proposal>)>,
    loaded: bool,
    /// The device being worked on.
    busy: Option<String>,
    step: String,
    error: Option<String>,
    /// Editable list of topics that must deliver, for `topics_for`.
    topics: String,
    topics_for: Option<String>,
    confirm_disconnect: bool,
    /// Approved here for a connection that has not worked yet. Each approval
    /// runs one connect, and that one may need another approval as well.
    given: Option<(String, Vec<Permission>)>,
    forwarding: Option<Forwarding>,
    /// What programs here may call, on its way from the dialog to the engine.
    call: Vec<String>,
    /// Which ROS system on the device, for `topics_for`; empty: LabLink finds it.
    domain: String,
    container: String,
    /// What these two showed at first.
    shown: Chosen,
    /// Asked whether commands shall be limited, which only a relay can.
    confirm_limit: bool,
    /// Asked whether a direct connection, which holds no command back, shall
    /// take the relay's place.
    confirm_open: Option<Open>,
    /// What the connection shows, and for which one.
    seen: Option<(Made, Result<Vec<String>, String>)>,
    /// The list being read now.
    listing: Option<Made>,
    filter: String,
    envs: Option<Vec<EnvRow>>,
    /// Asked whether this one shall be removed.
    confirm_remove: Option<String>,
}

/// All that programs here may send to the robot or call there, and to which of
/// its ROS systems.
fn named_for(p: &Profile) -> String {
    let v: Vec<&str> = p.send.iter().chain(&p.call).map(String::as_str).collect();
    let to = match p.target() {
        t if t.is_empty() => String::new(),
        t => format!(" ({})", t.describe()),
    };
    format!("{}{to}", v.join(", "))
}

/// What was typed under "ROS on the device". What is no domain is none.
fn chosen(domain: &str, container: &str) -> Chosen {
    let c = container.trim();
    Chosen {
        domain: domain.trim().parse().ok().filter(|d| *d <= 232),
        container: Some(c.to_string()).filter(|c| lablink_ros::script::Container::valid_name(c)),
    }
}

/// What is wrong with what was typed there. Never taken for "automatic": that
/// could send commands to another ROS system than the person means.
fn source_problem(domain: &str, container: &str) -> Option<&'static str> {
    let (d, c) = (domain.trim(), container.trim());
    if !d.is_empty() && chosen(d, "").domain.is_none() {
        return Some("The ROS domain is a number from 0 to 232. Empty means automatic.");
    }
    (!c.is_empty() && chosen("", c).container.is_none())
        .then_some("The container is its plain name, without a slash. Empty means automatic, none means the computer's own ROS.")
}

/// Whether the robot's own data arrives, for the row of that name.
fn data(p: Option<&Profile>, works: bool) -> (&'static str, Level) {
    match p.filter(|_| works).and_then(|p| p.flow.as_ref()) {
        Some(f) if f.live => ("Live", Level::Good),
        Some(f) if f.unproven => ("Arriving, sender not proven", Level::Neutral),
        Some(_) => ("Connected, nothing sent yet", Level::Warn),
        None => ("None", Level::Neutral),
    }
}

/// The state in words and its color. An old success is not shown as one.
pub fn headline(p: Option<&Profile>, now: u64) -> (&'static str, Level) {
    match p {
        None => ("Not connected", Level::Neutral),
        Some(p) if p.state.works() && !p.is_fresh(now) => ("Not recently verified", Level::Neutral),
        Some(p) => match p.state {
            State::Connected => ("Connected", Level::Good),
            State::Limited => ("Connected with limits", Level::Warn),
            State::ActionRequired => ("Needs your approval", Level::Warn),
            State::Failed => ("Could not connect", Level::Bad),
            State::IdentityMismatch => ("Identity changed", Level::Bad),
            State::Unreachable => ("Robot unreachable", Level::Neutral),
            State::Unverified => ("Not connected", Level::Neutral),
        },
    }
}

/// Height of the row of buttons, or of the progress in its place.
const ACTIONS: f32 = 44.0;
/// Height of the messages and the topics together.
const SLOT: f32 = 384.0;
const TOPICS_MIN: f32 = 96.0;

/// Takes `height`, whatever `add` needs of it; more only when it needs more.
fn fixed_height(ui: &mut egui::Ui, height: f32, add: impl FnOnce(&mut egui::Ui)) {
    let mut rect =
        egui::Rect::from_min_size(ui.cursor().min, egui::vec2(ui.available_width(), height));
    let mut child = ui.new_child(egui::UiBuilder::new().max_rect(rect));
    add(&mut child);
    rect.max.y = rect.max.y.max(child.min_rect().bottom());
    ui.advance_cursor_after_rect(rect);
}

/// The main button: what one click will do.
pub fn button_text(p: Option<&Profile>, other_mode: bool) -> &'static str {
    match p {
        Some(_) if other_mode => "Connect with this mode",
        Some(p) if p.state.works() => "Check and repair",
        Some(p) if p.verified.is_some() => "Reconnect",
        _ => "Connect",
    }
}

/// Devices ROS can be connected to: identity proven and SSH login working.
fn ready(d: &DeviceStatus) -> bool {
    d.identity == IdentityState::Verified && d.ssh_auth == AuthState::Ok
}

fn clean(s: &str) -> String {
    redact_secrets(s)
        .chars()
        .filter(|c| !c.is_control() || *c == '\n')
        .collect()
}

fn split_topics(text: &str) -> Vec<String> {
    text.split([' ', ',', '\n'])
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect()
}

/// The mode shown for a connection. A new one is automatic, unless the
/// person already set a mode for this device or for all of them: that one is
/// kept, so "DDS only" everywhere cannot be undone by pressing Connect.
fn initial_mode(p: Option<&Profile>, s: &Settings, id: &str) -> Option<Mode> {
    match p {
        Some(p) => p.mode,
        None if s.devices.contains_key(id) || s.global.is_some() => None,
        None => Some(Mode::Auto),
    }
}

impl RosPanel {
    pub fn handle(&mut self, ev: Event) {
        match ev {
            Event::Profiles(l, settings) => {
                self.loaded = true;
                // Used, or the connection is gone: asked again the next time.
                self.given
                    .take_if(|(d, _)| !l.iter().any(|(p, _)| p.device == *d && !p.state.works()));
                // The mode was changed elsewhere (`lablink ros`): it is
                // followed, unless another one is chosen here and waiting.
                let stored = |r: &Self| {
                    let id = r.topics_for.as_ref()?;
                    Some(initial_mode(r.profiles.get(id), &r.settings, id))
                };
                let unchanged = stored(self) == Some(self.mode);
                self.settings = settings;
                (self.profiles, self.reports) = l
                    .into_iter()
                    .map(|(p, r)| ((p.device.clone(), p.clone()), (p.device, r)))
                    .unzip();
                if let Some(m) = stored(self).filter(|_| unchanged) {
                    self.mode = m;
                }
                self.follow_source();
            }
            Event::Envs(l) => self.envs = Some(l),
            Event::Diagnosed(d) => self.diagnosis = Some(d),
            Event::Proposed(d, l) => self.proposals = Some((d, l)),
            Event::Topics(d, l) => {
                if let Some(k) = self.listing.take_if(|k| k.0 == d) {
                    self.seen = Some((k, l));
                }
            }
            Event::Step(s) => self.step = s,
            Event::Done(r) => {
                self.busy = None;
                self.step.clear();
                self.error = r.err();
            }
        }
    }

    fn start(&mut self, device: &str, cmd: Cmd) -> Action {
        STOP.store(false, Ordering::Relaxed);
        self.busy = Some(device.to_string());
        self.step = "Starting".into();
        self.error = None;
        self.confirm_disconnect = false;
        self.confirm_limit = false;
        self.confirm_open = None;
        // Both describe a moment that is over.
        self.diagnosis = None;
        self.proposals = None;
        Action::Run(cmd)
    }

    /// A connection to this device exists.
    pub fn has(&self, id: &str) -> bool {
        self.profiles.contains_key(id)
    }

    pub fn ui(&mut self, ui: &mut egui::Ui, devices: &[DeviceStatus]) -> Vec<Action> {
        let mut out = Vec::new();
        // Ready devices first, then those a connection exists for, then the
        // rest, whose card says what is missing.
        let mut choices: Vec<&DeviceStatus> = devices
            .iter()
            .filter(|d| d.ssh_auth != AuthState::Disabled || self.profiles.contains_key(&d.id))
            .collect();
        choices.sort_by_key(|d| (!self.profiles.contains_key(&d.id), !ready(d)));
        if !self
            .device
            .as_ref()
            .is_some_and(|d| choices.iter().any(|c| c.id == *d))
        {
            self.device = choices.first().map(|d| d.id.clone());
        }
        kit::page(ui, "ros", 640.0, |ui| {
            let several = choices.len() > 1;
            kit::header(
                ui,
                "ROS Connect",
                "Use a robot's ROS 2 topics on this computer.",
                |ui| {
                    if several {
                        self.device_choice(ui, &choices);
                    }
                },
            );
            let live = self
                .device
                .as_ref()
                .and_then(|id| choices.iter().find(|d| d.id == *id))
                .copied();
            let Some(d) = live else {
                kit::empty(
                    ui,
                    Icon::Ros,
                    "No robot to connect yet",
                    "Add a device and verify its identity first. It then appears here.",
                    |_| {},
                );
                self.this_mac(ui, &mut out);
                return;
            };
            self.device_page(ui, d, &mut out);
            self.this_mac(ui, &mut out);
        });
        let id = self.device.clone().unwrap_or_default();
        self.dialogs(ui.ctx(), &id, &mut out);
        out
    }

    /// ROS 2 on this Mac. Nobody needs it before a robot is connected, and
    /// connecting offers it; so it is closed until somebody looks.
    fn this_mac(&mut self, ui: &mut egui::Ui, out: &mut Vec<Action>) {
        if !lablink_ros::managed::supported() {
            return;
        }
        if self.envs.is_none() {
            self.envs = Some(vec![]);
            out.push(Action::Run(Cmd::Envs));
        }
        let envs = self.envs.take().unwrap_or_default();
        let free = self.busy.is_none();
        ui.add_space(6.0);
        kit::disclosure(ui, "ros-this-mac", "ROS 2 on this Mac", false, |ui| {
            use lablink_ros::managed::State as S;
            kit::muted(ui, "Only for ROS Connect. LabLink keeps it in a folder of its own and changes nothing else on this Mac.");
            ui.add_space(4.0);
            for e in &envs {
                let name = format!("ROS 2 {}", capital(&e.distro));
                let about = match (&e.own, &e.state) {
                    (Some(p), _) => format!("Your own environment: {}", clean(p)),
                    (None, S::Missing) => "Not installed. About 600 MB.".into(),
                    (None, S::Ready) => format!("Installed, {} MB", e.bytes / 1_000_000),
                    (None, S::Outdated) => "Installed. This LabLink has newer packages.".into(),
                    (None, S::Unfinished) => "The installation did not finish.".into(),
                    (None, S::Broken(why)) => format!("Needs repair: {}", clean(why)),
                };
                let working = self.busy.as_deref() == Some(e.distro.as_str());
                kit::setting(ui, &name, &about, |ui| {
                    let mut run = |s: &mut Self, job| {
                        out.push(s.start(&e.distro, Cmd::Env(e.distro.clone(), job)));
                    };
                    if working {
                        let ending = STOP.load(Ordering::Relaxed);
                        if ui
                            .add_enabled(!ending, kit::button("Cancel").small())
                            .clicked()
                        {
                            STOP.store(true, Ordering::Relaxed);
                        }
                        return;
                    }
                    if e.own.is_some() {
                        if ui
                            .add_enabled(free, kit::button("Stop using it").small())
                            .clicked()
                        {
                            run(self, EnvJob::Forget);
                        }
                        return;
                    }
                    if !matches!(e.state, S::Missing) {
                        if ui.add_enabled(free, kit::ghost("Remove").small()).clicked() {
                            self.confirm_remove = Some(e.distro.clone());
                        }
                        if matches!(e.state, S::Ready | S::Outdated)
                            && ui.add(kit::button("Open terminal").small()).clicked()
                        {
                            out.push(Action::Terminal(vec![
                                "ros".into(),
                                "env".into(),
                                "shell".into(),
                                e.distro.clone(),
                            ]));
                            return;
                        }
                    }
                    let (text, job) = match e.state {
                        S::Missing => ("Install", EnvJob::Install),
                        S::Outdated => ("Update", EnvJob::Install),
                        S::Unfinished => ("Continue", EnvJob::Install),
                        S::Broken(_) => ("Repair", EnvJob::Repair),
                        S::Ready => return,
                    };
                    if ui.add_enabled(free, kit::button(text).small()).clicked() {
                        run(self, job);
                    }
                });
                kit::divider(ui);
            }
            if self
                .busy
                .as_ref()
                .is_some_and(|b| envs.iter().any(|e| e.distro == *b))
            {
                ui.add_space(4.0);
                kit::busy(ui, clean(&self.step));
            }
            ui.add_space(4.0);
            if ui
                .add_enabled(
                    free,
                    kit::ghost("Use an environment of my own")
                        .small()
                        .icon(Icon::Folder),
                )
                .on_hover_text(
                    "A Pixi or Conda environment with ROS 2: the folder that contains bin/ros2",
                )
                .clicked()
            {
                out.push(Action::ChooseEnv);
            }
        });
        self.envs = Some(envs);
    }

    /// The folder that was picked for [`Action::ChooseEnv`].
    pub fn use_env(&mut self, folder: std::path::PathBuf) -> Action {
        self.start("this Mac", Cmd::UseEnv(folder))
    }

    fn device_choice(&mut self, ui: &mut egui::Ui, choices: &[&DeviceStatus]) {
        let shown = choices
            .iter()
            .find(|d| Some(&d.id) == self.device.as_ref())
            .map_or("Choose a device", |d| view::display_name(d));
        kit::combo_name(
            kit::combo("ros-device")
                .selected_text(shown)
                .width(170.0)
                .show_ui(ui, |ui| {
                    for d in choices {
                        let twice = choices
                            .iter()
                            .filter(|o| view::display_name(o) == view::display_name(d))
                            .count()
                            > 1;
                        let name = if twice {
                            format!("{} ({})", view::display_name(d), d.site_name)
                        } else {
                            view::display_name(d).to_string()
                        };
                        ui.selectable_value(&mut self.device, Some(d.id.clone()), name);
                    }
                }),
            "Robot",
        );
    }

    fn device_page(&mut self, ui: &mut egui::Ui, d: &DeviceStatus, out: &mut Vec<Action>) {
        let id = d.id.clone();
        let now = now_ms();
        let profile = self.profiles.get(&id).cloned();
        if self.topics_for.as_ref() != Some(&id) && self.loaded {
            self.topics = profile
                .as_ref()
                .map(|p| p.watch.join(" "))
                .unwrap_or_default();
            self.mode = initial_mode(profile.as_ref(), &self.settings, &id);
            let source = profile
                .as_ref()
                .map(|p| p.source.clone())
                .unwrap_or_default();
            self.shown = source.clone();
            self.domain = source.domain.map(|d| d.to_string()).unwrap_or_default();
            self.container = source.container.unwrap_or_default();
            self.topics_for = Some(id.clone());
            self.confirm_disconnect = false;
            self.confirm_limit = false;
            self.confirm_open = None;
            self.forwarding = None;
        }
        let wrong = source_problem(&self.domain, &self.container);
        let can = self.busy.is_none() && self.loaded && ready(d) && wrong.is_none();
        let p = profile.as_ref();
        let works = p.is_some_and(|p| p.state.works() && p.is_fresh(now));
        let stored = p.and_then(|p| p.mode);
        // For a connection not made yet the choice is simply the first one.
        let other_mode = p.is_some() && self.mode != stored;

        kit::card(ui, |ui| {
            let mut what = vec![view::hardware(d).to_string()];
            if let Some(distro) = p
                .and_then(|p| p.ends.as_ref())
                .and_then(|e| e.robot.distro.as_ref())
            {
                what.push(format!("ROS 2 {}", capital(&clean(distro))));
            }
            if let Some(ip) = &d.ip {
                what.push(ip.clone());
            }
            kit::row_head(
                ui,
                view::device_icon(d),
                view::display_name(d),
                &what.join("  \u{b7}  "),
                |ui| trust_status(ui, d),
            );
            ui.add_space(6.0);
            kit::divider(ui);
            if !ready(d) {
                ui.add_space(4.0);
                self.not_ready(ui, d, out);
                return;
            }
            // The same rows in every state: what is below must not move
            // while a connection is made or lost.
            let working = self.busy.as_deref() == Some(id.as_str());
            let (word, level) = if working {
                ("Working\u{2026}", Level::Neutral)
            } else {
                headline(p, now)
            };
            kit::setting(ui, "Status", "", |ui| {
                kit::pill(ui, level, word);
            });
            kit::divider(ui);
            let limited = p.is_some_and(|p| p.requested.limited);
            let about = if limited && self.mode.is_none_or(Mode::allows_relay) {
                "Limited to the topics you named: secure relay only."
            } else {
                short_explain(self.mode).unwrap_or_default()
            };
            let name = self.mode_text(&id, self.mode);
            kit::setting(ui, "ROS data", "", |ui| {
                let (word, level) = data(p, works && !working);
                kit::pill(ui, level, word);
            });
            kit::divider(ui);
            kit::setting(ui, "Connection mode", about, |ui| {
                ui.label(name);
            });
            kit::divider(ui);
            let report = self.reports.get(&id).filter(|_| works);
            let used = match report {
                Some(r) => {
                    let mut t = r
                        .effective
                        .map_or("Starting\u{2026}", transport_name)
                        .to_string();
                    if let Some(us) = r.flow.and_then(|f| f.rtt_us) {
                        t.push_str(&format!("  \u{b7}  {:.1} ms", us as f64 / 1e3));
                    }
                    t
                }
                None => "None".into(),
            };
            kit::setting(ui, "Transport in use", "", |ui| {
                ui.label(used);
            });
            ui.add_space(12.0);
            fixed_height(ui, ACTIONS, |ui| {
                if working {
                    kit::busy(ui, clean(&self.step));
                    // The one step that takes minutes.
                    if self.step.contains("ROS 2") && self.step.contains("packages") {
                        ui.vertical_centered(|ui| {
                            if ui.add(kit::ghost("Cancel").small()).clicked() {
                                STOP.store(true, Ordering::Relaxed);
                            }
                        });
                    }
                } else if works && !other_mode {
                    ui.horizontal_wrapped(|ui| {
                        if ui
                            .add(kit::primary("Open ROS terminal").icon(Icon::Terminal))
                            .clicked()
                        {
                            out.push(Action::Terminal(vec![
                                "ros".into(),
                                "shell".into(),
                                id.clone(),
                            ]));
                        }
                        if ui.add_enabled(can, kit::button("Disconnect")).clicked() {
                            self.confirm_disconnect = true;
                        }
                        kit::more_menu(ui, "More ROS actions", |ui| {
                            if kit::menu_item(ui, Icon::Refresh, button_text(p, false), can) {
                                out.push(self.connect(&id, vec![], stored, None));
                            }
                            if kit::menu_item(ui, Icon::Copy, "Copy example command", true) {
                                ui.ctx()
                                    .copy_text(format!("lablink ros exec {id} -- ros2 topic list"));
                            }
                        });
                    });
                } else {
                    // While an approval is waiting, that is the main button.
                    let waiting = !other_mode
                        && p.is_some_and(|p| p.needs.iter().any(|n| n.permission.is_some()));
                    let made = p.is_some_and(|p| {
                        p.verified.is_some() || p.native.is_some() || !p.applied.is_empty()
                    });
                    ui.horizontal(|ui| {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if made && ui.add_enabled(can, kit::button("Disconnect")).clicked() {
                                self.confirm_disconnect = true;
                            }
                            let b = if waiting {
                                kit::button("Try again").full()
                            } else {
                                kit::primary(button_text(p, other_mode)).full()
                            };
                            if ui
                                .add_enabled(can, b)
                                .on_disabled_hover_text("One action at a time")
                                .clicked()
                            {
                                // A direct connection cannot keep the limit on
                                // commands: giving it up is a decision of its own.
                                if opens(p, &self.settings, &id, self.mode) {
                                    self.confirm_open = Some(Open::Connect);
                                } else {
                                    out.push(self.connect(&id, vec![], stored, None));
                                }
                            }
                        });
                    });
                }
            });
        });
        if !ready(d) {
            return;
        }

        // Messages and topics share one place of a fixed height.
        fixed_height(ui, SLOT, |ui| {
            let top = ui.cursor().top();
            if let Some(why) = wrong {
                ui.add_space(4.0);
                kit::notice(ui, Level::Bad, why, false);
            }
            if let Some(e) = &self.error {
                ui.add_space(4.0);
                kit::notice(ui, Level::Bad, &clean(e), false);
            }
            if let Some(b) = self.busy.as_ref().filter(|b| **b != id) {
                ui.add_space(4.0);
                kit::busy(ui, format!("Working on {b}: {}", clean(&self.step)));
            }
            if let Some(p) = p {
                let quiet = p.state == State::Unverified && p.needs.is_empty();
                if !p.needs.is_empty() {
                    self.needs(ui, &id, p, can, out);
                } else if (!works || p.state == State::Limited) && !quiet && self.busy.is_none() {
                    ui.add_space(4.0);
                    let relayed = p.verified.as_ref().is_some_and(|v| v.spec.relay);
                    let msg = format!(
                        "{}{}{}",
                        situation(p.state, works, relayed),
                        view::DETAILS,
                        clean(&p.summary)
                    );
                    // A relay's limits are what a relay is, not a fault.
                    let level = if works && relayed {
                        Level::Neutral
                    } else {
                        headline(Some(p), now).1
                    };
                    kit::notice(ui, level, &msg, false);
                }
            }
            let room = SLOT - (ui.cursor().top() - top);
            self.topic_card(ui, &id, p, works, room, out);
        });
        self.permissions(ui, p, works, can);
        ui.add_space(6.0);
        kit::disclosure(
            ui,
            ("ros-advanced", &id),
            "Advanced connection settings",
            false,
            |ui| self.advanced(ui, &id, p, can, out),
        );
        let results = self.diagnosis.as_ref().is_some_and(|x| x.device == id)
            || self.proposals.as_ref().is_some_and(|x| x.0 == id);
        if p.is_some() || results {
            kit::disclosure(
                ui,
                ("ros-diagnostics", &id, results),
                "Diagnostics",
                results,
                |ui| self.diagnostics(ui, &id, p, now),
            );
        }
    }

    /// The stored choice of a ROS system is followed, unless another one was
    /// typed here and waits.
    fn follow_source(&mut self) {
        let Some(id) = &self.topics_for else { return };
        let now = self.profiles.get(id).map(|p| p.source.clone());
        let now = now.unwrap_or_default();
        if chosen(&self.domain, &self.container) == self.shown {
            self.domain = now.domain.map(|d| d.to_string()).unwrap_or_default();
            self.container = now.container.clone().unwrap_or_default();
        }
        self.shown = now;
    }

    fn connect(
        &mut self,
        id: &str,
        allow: Vec<Permission>,
        stored: Option<Mode>,
        send: Option<Vec<String>>,
    ) -> Action {
        self.given = None;
        let topics = self.topic_list();
        let mode = (self.mode != stored).then_some(self.mode);
        let call = send.as_ref().map(|_| std::mem::take(&mut self.call));
        // Only what was changed here: the command line may have chosen meanwhile.
        let source = chosen(&self.domain, &self.container);
        // What may be sent is for what the person sees chosen here.
        let source = (send.is_some() || source != self.shown).then_some(source);
        self.start(
            id,
            Cmd::Connect {
                device: id.into(),
                allow,
                topics: Some(topics),
                mode,
                // Given up with the limit itself, and only in the dialog.
                open: false,
                call,
                source,
                send,
            },
        )
    }

    /// One more approval for this connection: with those given before it.
    fn approve(&mut self, id: &str, perm: Permission, stored: Vec<Permission>) -> Vec<Permission> {
        let mut given = self.given.take().filter(|(d, _)| d == id);
        let list = &mut given.get_or_insert_with(|| (id.into(), vec![])).1;
        if !list.contains(&perm) {
            list.push(perm);
        }
        let mut allow = stored;
        allow.extend(
            list.iter()
                .filter(|p| !allow.contains(p))
                .copied()
                .collect::<Vec<_>>(),
        );
        self.given = given;
        allow
    }

    /// After the dialog that says what it means, and from nowhere else.
    fn connect_open(&mut self, id: &str, stored: Option<Mode>) -> Action {
        let mut a = self.connect(id, vec![], stored, Some(vec![]));
        if let Action::Run(Cmd::Connect { open, .. }) = &mut a {
            *open = true;
        }
        a
    }

    fn topic_list(&self) -> Vec<String> {
        split_topics(&self.topics)
    }

    /// What is missing before ROS can be connected, and the way there.
    fn not_ready(&self, ui: &mut egui::Ui, d: &DeviceStatus, out: &mut Vec<Action>) {
        let (text, action) = match d.identity {
            IdentityState::Mismatch => (
                "Security stop: this device's identity changed. Nothing runs on it until you have checked why.",
                "Review identity",
            ),
            IdentityState::Verified => (
                "The device must be reachable and accept your SSH login before ROS can be connected.",
                "Open device",
            ),
            _ => (
                "Verify this device's identity before connecting. It takes a minute, once.",
                "Verify identity",
            ),
        };
        kit::muted(ui, text);
        ui.add_space(8.0);
        if ui.add(kit::primary(action).full()).clicked() {
            out.push(Action::Details(d.id.clone()));
        }
    }

    /// What LabLink may not do by itself, each with its own button.
    fn needs(
        &mut self,
        ui: &mut egui::Ui,
        id: &str,
        p: &Profile,
        can: bool,
        out: &mut Vec<Action>,
    ) {
        for n in &p.needs {
            ui.add_space(4.0);
            kit::alert_card(ui, Level::Warn, |ui| {
                let Some(perm) = n.permission else {
                    ui.label(kit::title("One thing only you can do"));
                    kit::muted(ui, clean(&n.what));
                    return;
                };
                let (name, plain, button, icon) = authorization(perm);
                // Asked for, so whether another way exists was not looked at.
                let chosen = (p.requested.mode == Some(Mode::Relay) || p.requested.limited)
                    && perm == Permission::Relay;
                let plain = if chosen {
                    "You chose the relay. LabLink carries the robot's topics through your verified SSH connection for the next 8 hours."
                } else {
                    plain
                };
                ui.horizontal(|ui| {
                    let c = pal(ui).warn;
                    kit::glyph(ui, icon, 20.0, c);
                    ui.label(kit::title(name));
                });
                kit::body(ui, plain);
                if perm == Permission::Relay {
                    let about = if !p.requested.limited {
                        "Topics from the robot only. Commands are not forwarded unless you allow them below.".to_string()
                    } else {
                        format!(
                            "From the robot, and to the robot what you allowed: {}",
                            named_for(p)
                        )
                    };
                    kit::small(ui, clean(&about));
                }
                ui.add_space(6.0);
                if ui.add_enabled(can, kit::primary(button)).clicked() {
                    // Not stored; a stored permission is `lablink ros policy`.
                    let allow = self.approve(id, perm, p.policy.granted(now_ms()));
                    let source = self::chosen(&self.domain, &self.container);
                    let source = (source != self.shown).then_some(source);
                    out.push(self.start(
                        id,
                        Cmd::Connect {
                            device: id.into(),
                            allow,
                            topics: None,
                            mode: None,
                            send: None,
                            call: None,
                            source,
                            open: false,
                        },
                    ));
                }
                kit::disclosure(
                    ui,
                    ("need", perm.name()),
                    "What this does exactly",
                    false,
                    |ui| {
                        kit::small(ui, clean(&n.what));
                        if n.what != perm.explain() {
                            kit::small(ui, perm.explain());
                        }
                    },
                );
            });
        }
    }

    /// The topics visible through the connection, read once for each time it
    /// was verified and on request.
    fn topic_card(
        &mut self,
        ui: &mut egui::Ui,
        id: &str,
        p: Option<&Profile>,
        works: bool,
        room: f32,
        out: &mut Vec<Action>,
    ) {
        let made = p.and_then(|p| {
            p.verified
                .as_ref()
                .map(|v| v.at_ms)
                .or(p.native.as_ref().map(|n| n.at_ms))
        });
        let key = (id.to_string(), made);
        let known = self.seen.as_ref().is_some_and(|s| s.0 == key);
        let mut read = works && !known && self.listing.is_none() && self.busy.is_none();
        ui.add_space(4.0);
        let end = ui.cursor().top() + room.max(TOPICS_MIN);
        kit::card(ui, |ui| {
            let list = self.seen.as_ref().filter(|s| s.0 == key).map(|s| &s.1);
            ui.horizontal(|ui| {
                ui.label(kit::title("Available topics"));
                if let Some(Ok(l)) = list {
                    let c = pal(ui).muted;
                    ui.label(RichText::new(l.len().to_string()).color(c));
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if !works {
                        return;
                    }
                    if self.listing.is_some() {
                        ui.add(egui::Spinner::new().size(15.0));
                    } else if kit::icon_button(ui, Icon::Refresh, "Read the topics again").clicked()
                    {
                        read = true;
                    }
                });
            });
            // The margin of the card below the list.
            let left = |ui: &egui::Ui| (end - ui.cursor().top() - 25.0).max(0.0);
            match list {
                _ if !works => {
                    kit::muted(ui, "The robot's topics appear here once it is connected.");
                }
                None => {
                    kit::muted(ui, "Reading the robot's topics\u{2026}");
                }
                Some(Err(e)) => {
                    let (head, details) = view::split_details(e);
                    kit::muted(ui, head);
                    if let Some(d) = details {
                        kit::disclosure(ui, "topics-error", "Technical details", false, |ui| {
                            kit::code_block(ui, d)
                        });
                    }
                }
                Some(Ok(l)) if l.is_empty() => {
                    kit::muted(ui, "The robot offers no topics right now. Start its ROS programs, then refresh.");
                }
                Some(Ok(l)) => {
                    if l.len() > 8 {
                        let w = ui.available_width();
                        kit::input(ui, &mut self.filter, "Filter topics", w).widget_info(|| {
                            egui::WidgetInfo::labeled(egui::Role::TextInput, true, "Filter topics")
                        });
                    }
                    let f = self.filter.trim().to_lowercase();
                    let shown: Vec<&String> = l
                        .iter()
                        .filter(|t| l.len() <= 8 || t.to_lowercase().contains(&f))
                        .collect();
                    egui::ScrollArea::vertical()
                        .id_salt("ros-topics")
                        .max_height((left(ui) - ui.spacing().item_spacing.y).max(40.0))
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            for t in &shown {
                                kit::mono(ui, t.as_str());
                            }
                            if shown.is_empty() {
                                kit::muted(ui, "No topic matches.");
                            }
                        });
                }
            }
            ui.add_space(left(ui));
        });
        if read {
            self.listing = Some(key);
            out.push(Action::Run(Cmd::Topics(id.into())));
        }
    }

    /// Watching the robot and steering it are two different things, and only
    /// a relay holds the second one back.
    fn permissions(&mut self, ui: &mut egui::Ui, p: Option<&Profile>, works: bool, can: bool) {
        let effective = p
            .filter(|_| works)
            .and_then(|p| self.reports.get(&p.device))
            .and_then(|r| r.effective);
        let gate = gate(
            effective,
            p.is_some_and(|p| p.requested.limited),
            self.mode.or(p.and_then(|p| p.requested.mode)),
        );
        let named = p.map(|p| p.send.len() + p.call.len()).unwrap_or(0);
        ui.add_space(4.0);
        kit::card(ui, |ui| {
            ui.label(kit::title("What this connection may do"));
            ui.add_space(4.0);
            kit::setting(
                ui,
                "Watch the robot",
                "Receive the robot's topics on this computer.",
                |ui| {
                    kit::pill(ui, Level::Neutral, "Allowed");
                },
            );
            kit::divider(ui);
            if gate != Gate::Relay {
                // DDS has no gate that LabLink could close: said, not hidden.
                let about = if gate == Gate::Direct {
                    "On a direct connection LabLink does not hold commands back: any ROS program on this computer can send to the robot."
                } else {
                    "A direct connection does not hold commands back. If LabLink needs a relay instead, that sends nothing until you name topics."
                };
                kit::setting(ui, "Send commands", about, |ui| {
                    let b = kit::button("Limit\u{2026}").small();
                    if ui.add_enabled(can, b).clicked() {
                        self.confirm_limit = true;
                    }
                    if gate == Gate::Direct {
                        kit::pill(ui, Level::Warn, "Not limited");
                    } else {
                        kit::pill(ui, Level::Neutral, "Depends on path");
                    }
                });
            } else {
                let about = if named == 0 {
                    "Off. The relay carries nothing to the robot.".to_string()
                } else {
                    format!(
                        "The relay carries {}: {}",
                        if named == 1 { "one name" } else { "these" },
                        p.map(named_for).unwrap_or_default()
                    )
                };
                kit::setting(ui, "Send commands", &clean(&about), |ui| {
                    let b = kit::button(if named == 0 {
                        "Allow\u{2026}"
                    } else {
                        "Change\u{2026}"
                    })
                    .small();
                    if ui.add_enabled(can, b).clicked() {
                        self.forwarding = Some(Forwarding {
                            text: p.map(|p| p.send.join("\n")).unwrap_or_default(),
                            calls: p.map(|p| p.call.join("\n")).unwrap_or_default(),
                            understood: false,
                        });
                    }
                    if named == 0 {
                        kit::pill(ui, Level::Neutral, "Off");
                    } else {
                        kit::pill(ui, Level::Warn, "On");
                    }
                });
            }
        });
    }

    fn dialogs(&mut self, ctx: &egui::Context, id: &str, out: &mut Vec<Action>) {
        if let Some(d) = self.confirm_remove.clone() {
            let mut answer = None;
            let m = kit::modal(ctx, "ros-env-remove", 440.0, |ui| {
                kit::modal_title(
                    ui,
                    &format!("Remove ROS 2 {}?", capital(&d)),
                    "Connections to robots with this ROS version stop working until it is installed again. Your devices and files are not touched.",
                );
                kit::modal_actions(ui, |ui| {
                    if ui.add(kit::danger("Remove")).clicked() {
                        answer = Some(true);
                    }
                    if ui.add(kit::button("Cancel")).clicked() {
                        answer = Some(false);
                    }
                });
            });
            if answer == Some(true) {
                out.push(self.start(&d, Cmd::Env(d.clone(), EnvJob::Remove)));
            }
            if answer.is_some() || m.should_close() {
                self.confirm_remove = None;
            }
        }
        let stored = self.profiles.get(id).and_then(|p| p.mode);
        let had = self.profiles.get(id).is_some_and(|p| p.requested.limited);
        if let Some(mut f) = self.forwarding.take() {
            let mut close = false;
            let mut set: Option<Vec<String>> = None;
            let m = kit::modal(ctx, "ros-forwarding", 480.0, |ui| {
                kit::modal_title(
                    ui,
                    "Allow commands to the robot?",
                    "Name what the relay may carry from this computer to the robot. Everything else stays blocked.",
                );
                kit::small(ui, "Topics");
                ui.add(
                    egui::TextEdit::multiline(&mut f.text)
                        .hint_text("/goal_pose")
                        .desired_rows(2)
                        .margin(egui::Margin::symmetric(12, 9))
                        .desired_width(f32::INFINITY)
                        .font(egui::TextStyle::Monospace),
                )
                .widget_info(|| {
                    egui::WidgetInfo::labeled(egui::Role::TextInput, true, "Topics to the robot")
                });
                ui.add_space(6.0);
                kit::small(
                    ui,
                    "Services, actions, and nodes whose parameters may be used",
                );
                ui.add(
                    egui::TextEdit::multiline(&mut f.calls)
                        .hint_text("/navigate_to_pose")
                        .desired_rows(2)
                        .margin(egui::Margin::symmetric(12, 9))
                        .desired_width(f32::INFINITY)
                        .font(egui::TextStyle::Monospace),
                )
                .widget_info(|| {
                    egui::WidgetInfo::labeled(egui::Role::TextInput, true, "Services and actions")
                });
                ui.add_space(4.0);
                kit::notice(
                    ui,
                    Level::Warn,
                    "The robot acts on what you send. A motion topic or a navigation goal can make it move.",
                    false,
                );
                ui.add_space(4.0);
                kit::confirm(
                    ui,
                    &mut f.understood,
                    "I know what these do, and it is safe for the robot to act on them.",
                );
                let l = split_topics(&f.text);
                let calls = split_topics(&f.calls);
                let bad = l.iter().chain(&calls).find(|t| !t.starts_with('/'));
                if let Some(t) = bad {
                    kit::small(
                        ui,
                        format!("{t}: a name starts with a slash, such as /goal_pose."),
                    );
                }
                kit::modal_actions(ui, |ui| {
                    let ok = f.understood && !(l.is_empty() && calls.is_empty()) && bad.is_none();
                    if ui
                        .add_enabled(ok, kit::primary("Allow and connect"))
                        .clicked()
                    {
                        set = Some(l.clone());
                        self.call = calls.clone();
                    }
                    if ui.add(kit::button("Cancel")).clicked() {
                        close = true;
                    }
                    if had && ui.add(kit::ghost("Turn off")).clicked() {
                        self.call.clear();
                        set = Some(vec![]);
                    }
                });
            });
            if let Some(l) = set {
                if l.is_empty() && self.call.is_empty() {
                    // Off means that nothing is sent, not that nothing is
                    // held back any more.
                    self.mode = Some(Mode::Relay);
                }
                out.push(self.connect(id, vec![], stored, Some(l)));
            } else if !close && !m.should_close() {
                self.forwarding = Some(f);
            }
        }
        if self.confirm_limit {
            let (mut go, mut close) = (false, false);
            let m = kit::modal(ctx, "ros-limit", 460.0, |ui| {
                kit::modal_title(
                    ui,
                    "Limit commands to the robot?",
                    "LabLink then uses only its secure relay for this robot. The relay sends nothing to the robot except what you name.",
                );
                kit::small(
                    ui,
                    "A relay carries topics, and only the services and actions you name. It does not hold back programs that reach the robot without LabLink.",
                );
                kit::modal_actions(ui, |ui| {
                    go = ui.add(kit::primary("Use the secure relay")).clicked();
                    close = ui.add(kit::button("Cancel")).clicked();
                });
            });
            if go {
                self.mode = Some(Mode::Relay);
                out.push(self.connect(id, vec![], stored, None));
            } else if close || m.should_close() {
                self.confirm_limit = false;
            }
        }
        if let Some(how) = self.confirm_open {
            let (mut go, mut close) = (false, false);
            let named = self
                .profiles
                .get(id)
                .map(|p| clean(&named_for(p)))
                .unwrap_or_default();
            let m = kit::modal(ctx, "ros-open", 460.0, |ui| {
                kit::modal_title(
                    ui,
                    "Give up the limit on commands?",
                    &format!(
                        "{} A direct connection cannot keep that: any ROS program on this computer could send to the robot.",
                        if named.is_empty() {
                            "The relay sends nothing to the robot.".to_string()
                        } else {
                            format!("Commands are limited to {named}.")
                        }
                    ),
                );
                kit::modal_actions(ui, |ui| {
                    close = ui.add(kit::primary("Keep the limit")).clicked();
                    go = ui.add(kit::button("Connect without limit")).clicked();
                });
            });
            if go {
                out.push(match how {
                    Open::Connect => self.connect_open(id, stored),
                    Open::Previous => {
                        self.topics_for = None;
                        self.start(id, Cmd::Rollback(id.into()))
                    }
                });
            } else if close || m.should_close() {
                self.confirm_open = None;
                // Back to what is stored: nothing was changed.
                self.mode = stored;
            }
        }
        if self.confirm_disconnect {
            let mut close = false;
            let mut go = false;
            let m = kit::modal(ctx, "ros-disconnect", 420.0, |ui| {
                kit::modal_title(
                    ui,
                    "Disconnect ROS?",
                    "LabLink removes its ROS setup for this robot and undoes the changes it made. The robot's own programs keep running.",
                );
                kit::modal_actions(ui, |ui| {
                    go = ui.add(kit::primary("Disconnect")).clicked();
                    close = ui.add(kit::button("Cancel")).clicked();
                });
            });
            if go {
                self.topics_for = None;
                self.seen = None;
                out.push(self.start(id, Cmd::Disconnect(id.into())));
            } else if close || m.should_close() {
                self.confirm_disconnect = false;
            }
        }
    }

    fn advanced(
        &mut self,
        ui: &mut egui::Ui,
        id: &str,
        profile: Option<&Profile>,
        can: bool,
        out: &mut Vec<Action>,
    ) {
        kit::card(ui, |ui| {
            ui.label(kit::title("Connection mode"));
            ui.add_space(2.0);
            let mut modes = vec![
                Some(Mode::Auto),
                Some(Mode::Dds),
                Some(Mode::Direct),
                Some(Mode::Relay),
            ];
            // Only offered where it means something: a setting made for the
            // device or for all of them, or a connection that has none.
            if initial_mode(profile, &self.settings, id).is_none() {
                modes.push(None);
            }
            for m in modes {
                let name = self.mode_text(id, m);
                if kit::choice(ui, self.mode == m, &name, &self.explain(id, m)) {
                    self.mode = m;
                }
            }
            kit::small(ui, "Applies with the next connect. LabLink keeps to it: if it does not work, it says so and never uses another.");
        });
        ui.add_space(4.0);
        kit::card(ui, |ui| {
            ui.label(kit::title("ROS on the device"));
            kit::small(ui, "LabLink finds it by itself. Only for a device that runs ROS in several domains or containers.");
            kit::field(ui, "ROS domain", &mut self.domain, "Automatic");
            kit::field(ui, "Container", &mut self.container, "Automatic");
            if let Some(why) = source_problem(&self.domain, &self.container) {
                kit::status_line(ui, Level::Bad, why);
            }
        });
        ui.add_space(4.0);
        kit::card(ui, |ui| {
            kit::field(
                ui,
                "Topics that must arrive",
                &mut self.topics,
                "/camera/image /scan",
            );
            kit::small(
                ui,
                "Up to 5, checked with every connect. LabLink only listens to them.",
            );
            let Some(p) = profile else { return };
            kit::divider(ui);
            let (mut monitor, mut auto) = (p.policy.monitor, p.policy.auto_repair);
            ui.add_enabled_ui(can, |ui| {
                kit::toggle(ui, &mut monitor, "Keep checking in the background", "");
                ui.add_enabled_ui(monitor, |ui| {
                    kit::toggle(
                        ui,
                        &mut auto,
                        "Repair automatically",
                        "Within LabLink's own files and what you allowed.",
                    );
                });
            });
            if (monitor, auto) != (p.policy.monitor, p.policy.auto_repair) {
                out.push(self.start(
                    id,
                    Cmd::Policy {
                        device: id.into(),
                        monitor,
                        auto_repair: auto,
                    },
                ));
            }
            if !p.policy.allow.is_empty() || !p.applied.is_empty() {
                kit::divider(ui);
            }
            for a in &p.policy.allow {
                let end = match p.policy.until.get(a.name()) {
                    Some(t) if *t <= now_ms() => "expired".to_string(),
                    Some(t) => format!("for {} more", format_age(t - now_ms())),
                    None => "until you withdraw it".to_string(),
                };
                kit::fact_text(
                    ui,
                    "Allowed",
                    format!("{} ({end})", authorization(*a).0.trim_end_matches('?')),
                );
            }
            for a in &p.applied {
                kit::fact_text(ui, "In effect", clean(&a.action.describe()));
            }
        });
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(can, kit::button("Test only").small())
                .on_hover_text("Tests this connection and changes nothing")
                .clicked()
            {
                out.push(self.start(id, Cmd::Check(id.into())));
            }
            if ui
                .add_enabled(can, kit::button("Examine direct network").small())
                .on_hover_text("Tests native DDS on both ends, whatever this connection uses, and says what corrects it. Changes nothing")
                .clicked()
            {
                out.push(self.start(id, Cmd::Doctor(id.into())));
            }
            if ui
                .add_enabled(can, kit::button("Preview changes").small())
                .on_hover_text("Shows the DDS configuration LabLink would try. Changes nothing")
                .clicked()
            {
                out.push(self.start(id, Cmd::Preview(id.into())));
            }
            if profile.is_some_and(Profile::can_go_back)
                && ui
                    .add_enabled(can, kit::button("Previous configuration").small())
                    .on_hover_text("Go back to the transport and the environment before the last change")
                    .clicked()
            {
                if profile.is_some_and(Profile::back_opens) {
                    self.confirm_open = Some(Open::Previous);
                } else {
                    self.topics_for = None;
                    out.push(self.start(id, Cmd::Rollback(id.into())));
                }
            }
        });
    }

    fn diagnostics(&self, ui: &mut egui::Ui, id: &str, profile: Option<&Profile>, now: u64) {
        if let Some(d) = self.diagnosis.as_ref().filter(|d| d.device == id) {
            diagnosis(ui, d);
            ui.add_space(4.0);
        }
        if let Some((_, l)) = self.proposals.as_ref().filter(|(d, _)| d == id) {
            proposals(ui, l);
            ui.add_space(4.0);
        }
        let Some(p) = profile else { return };
        kit::card(ui, |ui| {
            ui.label(kit::title("Connection"));
            kit::small(ui, clean(&p.summary));
            if let Some(t) = p.checked_ms {
                kit::fact_text(
                    ui,
                    "Checked",
                    format!("{} ago", format_age(now.saturating_sub(t))),
                );
            }
            let (here, robot, link) = labels(p.ends.as_ref(), Some(p));
            for (name, l) in [
                ("This computer", here),
                ("Robot", robot),
                ("Between them", link),
            ] {
                if !l.is_empty() {
                    kit::fact_text(ui, name, clean(&l.join("  \u{b7}  ")));
                }
            }
            if let Some(r) = self.reports.get(id) {
                kit::divider(ui);
                for (k, v, l) in transport_rows(r) {
                    kit::fact(ui, k, |ui| state_text(ui, l, &clean(&v)));
                }
            }
        });
        if !p.checks.is_empty() {
            ui.add_space(4.0);
            kit::card(ui, |ui| {
                ui.label(kit::title("Checks"));
                for c in &p.checks {
                    let l = match c.verdict {
                        Verdict::Pass => Level::Good,
                        Verdict::Warn => Level::Warn,
                        Verdict::Fail => Level::Bad,
                        Verdict::NotTested => Level::Neutral,
                    };
                    kit::fact(ui, &c.title, |ui| {
                        state_text(ui, l, c.verdict.label());
                        kit::small(ui, clean(&c.summary));
                    });
                }
                if !p.causes.is_empty() {
                    kit::disclosure(ui, "ros-causes", "Evidence and corrections", false, |ui| {
                        for c in &p.causes {
                            cause(ui, c, remedy(c).as_ref());
                        }
                    });
                }
            });
        }
        if !p.history.is_empty() {
            kit::disclosure(ui, "ros-history", "History", false, |ui| {
                for h in p.history.iter().rev().take(40) {
                    kit::fact(
                        ui,
                        &format!("{} ago", format_age(now.saturating_sub(h.at_ms))),
                        |ui| {
                            kit::body(
                                ui,
                                format!(
                                    "{}: {}",
                                    capital(&h.event),
                                    h.state.label().to_lowercase()
                                ),
                            );
                            kit::small(ui, clean(&h.detail));
                        },
                    );
                }
            });
        }
    }

    /// The mode of connections that have none of their own, once it is known.
    pub fn default_mode(&self) -> Option<Option<Mode>> {
        self.loaded.then_some(self.settings.global)
    }

    /// The name of a mode. Without one, the setting for the device or for
    /// all connections applies and is named.
    fn mode_text(&self, id: &str, m: Option<Mode>) -> String {
        if let Some(m) = m {
            return mode_name(m).into();
        }
        match (self.settings.devices.get(id), self.settings.global) {
            (Some(m), _) => format!("Set for this device: {}", mode_name(*m)),
            (_, Some(m)) => format!("Set for all devices: {}", mode_name(m)),
            _ => "LabLink's default".into(),
        }
    }

    /// What a choice means here.
    fn explain(&self, id: &str, m: Option<Mode>) -> String {
        let m = m.or_else(|| {
            self.settings
                .devices
                .get(id)
                .copied()
                .or(self.settings.global)
        });
        match m {
            Some(m) => capital(m.explain()),
            None => "DDS configured by LabLink, else a relay if you permitted it".into(),
        }
    }
}

/// Whether something holds back what this computer sends to the robot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Gate {
    /// A relay is or will be the only way: nothing but named topics.
    Relay,
    /// Direct: LabLink holds nothing back.
    Direct,
    /// Not connected, and either may come of it.
    Open,
}

fn gate(effective: Option<Effective>, limited: bool, mode: Option<Mode>) -> Gate {
    match (effective, mode) {
        (Some(Effective::Relay), _) => Gate::Relay,
        (Some(_), _) => Gate::Direct,
        _ if limited => Gate::Relay,
        (None, Some(Mode::Relay)) => Gate::Relay,
        (None, Some(Mode::Dds | Mode::Direct)) => Gate::Direct,
        (None, _) => Gate::Open,
    }
}

/// What a state means for the person; the engine's own words are the details.
fn situation(s: State, works: bool, relayed: bool) -> &'static str {
    match s {
        State::Limited if works && relayed => {
            "A relay carries topics, and only the services and actions you allow."
        }
        State::Connected | State::Limited if works => {
            "ROS works, with some limits. The details say which."
        }
        State::Connected | State::Limited => {
            "This connection has not been checked for a while. Check it before you rely on it."
        }
        State::ActionRequired => "This connection needs something from you before it can be used.",
        State::Failed => {
            "LabLink found no working way to this robot's ROS. Diagnostics says what was tried."
        }
        State::Unreachable => {
            "The connection is down. Check that the robot is on, then connect again."
        }
        State::IdentityMismatch => {
            "Security stop: this robot's identity changed. Nothing was run on it."
        }
        State::Unverified => "This connection has not been checked yet.",
    }
}

fn capital(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map(|f| f.to_uppercase().chain(c).collect())
        .unwrap_or_default()
}

fn trust_status(ui: &mut egui::Ui, d: &DeviceStatus) {
    let (level, text) = match d.identity {
        IdentityState::Verified => (Level::Good, "Trusted"),
        IdentityState::Mismatch => (Level::Bad, "Identity changed"),
        _ => (Level::Warn, "Not verified"),
    };
    kit::pill(ui, level, text)
        .on_hover_text("Whether the device proved its identity with the SSH host key you verified");
}

pub fn mode_name(m: Mode) -> &'static str {
    match m {
        Mode::Auto => "Automatic",
        Mode::Dds => "Direct network only",
        Mode::Direct => "Direct network, set up by LabLink",
        Mode::Relay => "Secure relay only",
    }
}

fn short_explain(m: Option<Mode>) -> Option<&'static str> {
    Some(match m? {
        Mode::Auto => "LabLink finds the best way, and asks before it uses a relay.",
        Mode::Dds | Mode::Direct => "Robot and computer talk directly. Never a relay.",
        Mode::Relay => "Everything goes through your verified SSH connection.",
    })
}

fn transport_name(e: Effective) -> &'static str {
    match e {
        Effective::NativeDds => "Direct network, your ROS setup",
        Effective::ManagedDds | Effective::Direct => "Direct network",
        Effective::Relay => "Secure relay over SSH",
    }
}

/// An authorization in plain words: title, meaning, button, icon.
fn authorization(p: Permission) -> (&'static str, &'static str, &'static str, Icon) {
    match p {
        Permission::Relay => (
            "Use a secure relay?",
            "There is no direct ROS path to this robot. LabLink can carry its topics through your verified SSH connection for the next 8 hours.",
            "Allow for 8 hours",
            Icon::Lock,
        ),
        Permission::Download if lablink_ros::managed::supported() => (
            "Set up ROS 2 on this Mac?",
            "This robot needs a matching ROS 2 here. LabLink downloads it (about 600 MB) into a folder of its own. Nothing else on this Mac is changed, and you can remove it at any time.",
            "Set up and connect",
            Icon::Download,
        ),
        Permission::Download => (
            "Download ROS for this connection?",
            "This computer has no matching ROS 2. LabLink can download the official container image (several hundred MB). Nothing is installed.",
            "Allow download",
            Icon::Download,
        ),
        Permission::CrossDistro => (
            "Connect different ROS versions?",
            "This computer and the robot use different ROS 2 releases. Topics usually work; some ROS tools on the robot may not while you are connected.",
            "Connect anyway",
            Icon::Warning,
        ),
        Permission::Firewall => (
            "Open this computer's firewall for the robot?",
            "The firewall blocks ROS. LabLink can add one rule, limited to this robot, and removes it when you disconnect.",
            "Allow this rule",
            Icon::Shield,
        ),
        Permission::RobotEnv => (
            "Write a settings file to the robot?",
            "The robot's ROS programs need different settings. LabLink can place a file in its own folder there. Nothing is restarted.",
            "Write the file",
            Icon::File,
        ),
    }
}

/// A word in the color of its state; neutral ones in the text color.
fn state_text(ui: &mut egui::Ui, l: Level, text: &str) {
    let c = if l == Level::Neutral {
        pal(ui).text
    } else {
        crate::theme::level_color(ui, l)
    };
    ui.add(egui::Label::new(RichText::new(text).color(c)).wrap());
}

/// The rows of the transport table, in words.
fn transport_rows(r: &Report) -> Vec<(&'static str, String, Level)> {
    let rmw = |x: &Option<String>| {
        x.as_deref()
            .map(|x| {
                x.trim_start_matches("rmw_")
                    .trim_end_matches("_cpp")
                    .to_string()
            })
            .unwrap_or_else(|| "not known".into())
    };
    let both = |f: &Flow, a: bool, b: bool| {
        let _ = f;
        match (a, b) {
            (true, true) => ("both ways".to_string(), Level::Good),
            (false, false) => ("neither way".into(), Level::Bad),
            (true, false) => ("only from the robot to here".into(), Level::Bad),
            (false, true) => ("only from here to the robot".into(), Level::Bad),
        }
    };
    let none = || ("not tested".to_string(), Level::Neutral);
    let found = r
        .flow
        .as_ref()
        .map_or_else(none, |f| match (f.found_robot, f.found_here) {
            (true, false) => ("only here finds the robot".into(), Level::Bad),
            (false, true) => ("only the robot finds this computer".into(), Level::Bad),
            (a, b) => both(f, a, b),
        });
    let sent = r
        .flow
        .as_ref()
        .map_or_else(none, |f| both(f, f.to_here, f.to_robot));
    let from = match r.source {
        Source::Connection => "for this connection",
        Source::Device => "for this device",
        Source::Global => "for all connections",
        Source::BuiltIn => "nothing was chosen",
    };
    vec![
        (
            "Asked for",
            format!("{} ({from})", r.requested),
            Level::Neutral,
        ),
        match r.effective {
            Some(e) => ("In use", e.label().into(), Level::Good),
            None => ("In use", "nothing".into(), Level::Warn),
        },
        if r.bridge_active {
            ("Relay", "running".into(), Level::Neutral)
        } else {
            ("Relay", "off".into(), Level::Neutral)
        },
        (
            "Configuration",
            match r.configuration {
                Configuration::None => "nothing configured",
                Configuration::Proposed => "proposed, waits for you",
                Configuration::Applied => "in place, not shown to work now",
                Configuration::Verified => "shown to work",
            }
            .into(),
            match r.configuration {
                Configuration::Verified => Level::Good,
                Configuration::None => Level::Neutral,
                _ => Level::Warn,
            },
        ),
        (
            "Middleware",
            format!(
                "here {}, robot {}",
                rmw(&r.middleware_here),
                rmw(&r.middleware_robot)
            ),
            Level::Neutral,
        ),
        ("Discovery", found.0, found.1),
        ("Messages", sent.0, sent.1),
        (
            "Interface",
            r.interface.clone().unwrap_or_else(|| "not known".into()),
            Level::Neutral,
        ),
        (
            "Round trip",
            r.flow
                .and_then(|f| f.rtt_us)
                .map(|t| format!("{:.1} ms at the last test", t as f64 / 1e3))
                .unwrap_or_else(|| "not measured".into()),
            Level::Neutral,
        ),
    ]
}

/// One cause: what was seen, what corrects it and what that takes.
fn cause(ui: &mut egui::Ui, c: &Cause, r: Option<&Remedy>) {
    kit::body(ui, clean(&c.summary));
    for e in &c.evidence {
        kit::fact(ui, "Seen", |ui| {
            kit::small(ui, clean(e));
        });
    }
    let Some(r) = r else { return };
    kit::fact(ui, "Correction", |ui| {
        kit::small(ui, clean(&r.what));
    });
    kit::fact(ui, "Takes", |ui| {
        kit::small(ui, takes(r));
    });
    ui.add_space(6.0);
}

fn takes(r: &Remedy) -> String {
    let who = match (r.automatic, r.permission) {
        (true, Some(p)) => format!("your permission ({})", p.name()),
        (true, None) => "nothing, LabLink does it when you connect".into(),
        _ => "you".into(),
    };
    let restart = match r.restart {
        Some(Side::Robot) => "the robot's programs must be started again",
        Some(_) if r.automatic => "programs here must be started in it",
        Some(_) => "programs here must be started again",
        None => "no restart",
    };
    format!("{who}; {restart}")
}

fn diagnosis(ui: &mut egui::Ui, d: &Diagnosis) {
    kit::card(ui, |ui| {
        ui.label(kit::title(if d.healthy {
            "The direct network works"
        } else {
            "The direct network does not work"
        }));
        kit::body(ui, clean(&d.summary));
        let one = |ui: &mut egui::Ui, name: &str, t: &Tested| {
            let (w, l) = match (t.tested, t.works) {
                (false, _) => ("Not tested", Level::Neutral),
                (_, true) => ("Works", Level::Good),
                _ => ("Does not work", Level::Bad),
            };
            kit::fact(ui, name, |ui| {
                state_text(ui, l, w);
                if !t.works {
                    kit::small(ui, clean(&t.why));
                }
            });
        };
        one(ui, "Your ROS setup", &d.native);
        if let Some(m) = &d.managed {
            one(ui, "LabLink's setup", m);
        }
        for (side, title) in [
            (Side::Here, "This computer"),
            (Side::Robot, "The robot"),
            (Side::Between, "Between them"),
        ] {
            let mine: Vec<_> = d
                .causes
                .iter()
                .zip(&d.remedies)
                .filter(|(c, _)| c.side == side)
                .collect();
            if !mine.is_empty() {
                kit::divider(ui);
                ui.label(kit::strong(title));
            }
            for (c, r) in mine {
                cause(ui, c, r.as_ref());
            }
        }
    });
}

fn proposals(ui: &mut egui::Ui, l: &[Proposal]) {
    kit::card(ui, |ui| {
        ui.label(kit::title("What LabLink would try, in this order"));
        kit::small(ui, "Nothing was changed.");
        if l.is_empty() {
            kit::body(
                ui,
                "There is no DDS configuration to try. \"Examine direct network\" says why.",
            );
        }
        for (i, x) in l.iter().enumerate() {
            kit::disclosure(ui, ("proposal", i), &clean(&x.environment), false, |ui| {
                for n in &x.needs {
                    kit::body(ui, format!("Needs your permission: {}", n.explain()));
                }
                for c in &x.changes {
                    kit::body(ui, format!("Would change: {}", clean(c)));
                }
                if let Some(f) = &x.robot_file {
                    kit::body(ui, "The robot's nodes would have to be started with:");
                    kit::code_block(ui, &clean(f));
                }
                for (name, text) in &x.files {
                    kit::small(ui, clean(name));
                    kit::code_block(ui, &clean(text));
                }
                for r in &x.restart {
                    kit::body(
                        ui,
                        format!(
                            "Keeps its old settings until you restart it: {} (pid {})",
                            clean(&r.name),
                            r.pid
                        ),
                    );
                }
            });
        }
    });
}

/// Both ends in words: this computer, the robot, and the line between them.
fn labels(ends: Option<&Ends>, p: Option<&Profile>) -> (Vec<String>, Vec<String>, Vec<String>) {
    let Some(e) = ends else {
        return (vec![], vec!["not checked yet".into()], vec![]);
    };
    let end = |x: &lablink_ros::store::End| {
        vec![
            match (&x.distro, x.isolated) {
                (Some(d), true) => format!("ROS 2 {d}, isolated"),
                (Some(d), false) => format!("ROS 2 {d}"),
                (None, _) => "no ROS 2 found".into(),
            },
            x.rmw
                .trim_start_matches("rmw_")
                .trim_end_matches("_cpp")
                .to_string(),
        ]
    };
    let (mut h, mut r) = (end(&e.here), end(&e.robot));
    r[1] = format!("{}, {} node(s)", r[1], e.robot.nodes);
    let mut link = vec![];
    if let Some(path) = &e.path {
        h.push(format!("{} {}", path.here_interface, path.here_address));
        r.push(format!("{} {}", path.robot_interface, path.robot_address));
        link.push(
            match (path.kind, path.wireless) {
                (PathKind::Lan, true) => "Wi-Fi",
                (PathKind::Lan, false) => "same network",
                (PathKind::Tailscale, _) => "Tailscale",
                (PathKind::Routed, _) => "routed",
            }
            .to_string(),
        );
    } else {
        link.push(
            match p.and_then(|p| p.verified.as_ref()) {
                Some(v) if v.spec.relay => "no direct path, bridged",
                _ => "no direct path",
            }
            .into(),
        );
    }
    let how = p.and_then(|p| p.verified.as_ref()).map(|v| {
        if v.spec.relay {
            "SSH relay"
        } else if v.spec.multicast {
            "multicast"
        } else {
            "unicast"
        }
    });
    link.push(match how {
        Some(h) => format!("domain {}, {h}", e.domain),
        None => format!("domain {}", e.domain),
    });
    (h, r, link)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(state: State) -> Profile {
        let mut p = Profile::new("lab/orin");
        p.state = state;
        p.checked_ms = Some(1_000_000);
        p
    }

    #[test]
    fn only_a_recent_verified_connection_is_green() {
        for s in [
            State::Limited,
            State::ActionRequired,
            State::Failed,
            State::Unreachable,
            State::IdentityMismatch,
            State::Unverified,
        ] {
            assert_ne!(
                headline(Some(&profile(s)), 1_000_000).1,
                Level::Good,
                "{s:?}"
            );
        }
        let p = profile(State::Connected);
        assert_eq!(headline(Some(&p), 1_000_000).1, Level::Good);
        let later = 1_000_001 + lablink_ros::store::FRESH_MS;
        assert_eq!(
            headline(Some(&p), later),
            ("Not recently verified", Level::Neutral)
        );
        assert_eq!(headline(None, 0).1, Level::Neutral);
    }

    fn with_report(p: Profile) -> (Profile, Report) {
        let t = tempfile::tempdir().unwrap();
        let r = transport::report(&Store::new(t.path()), &p, now_ms());
        (p, r)
    }

    #[test]
    fn the_transport_table_never_claims_what_was_not_seen() {
        let (_, r) = with_report(profile(State::Unverified));
        let rows = transport_rows(&r);
        let row = |k: &str| rows.iter().find(|r| r.0 == k).unwrap();
        assert_eq!(row("In use").1, "nothing");
        assert_eq!(row("Messages").1, "not tested");
        assert!(rows.iter().all(|r| r.2 != Level::Good));
        // Discovery alone is not delivery.
        let mut p = profile(State::Failed);
        p.flow = Some(Flow {
            found_here: true,
            found_robot: true,
            ..Default::default()
        });
        let rows = transport_rows(&with_report(p).1);
        assert_eq!(
            rows.iter().find(|r| r.0 == "Discovery").unwrap().2,
            Level::Good
        );
        assert_eq!(
            rows.iter().find(|r| r.0 == "Messages").unwrap().2,
            Level::Bad
        );
    }

    #[test]
    fn one_action_at_a_time_and_errors_are_kept() {
        let mut r = RosPanel::default();
        r.start("lab/orin", Cmd::Check("lab/orin".into()));
        assert_eq!(r.busy.as_deref(), Some("lab/orin"));
        r.handle(Event::Step("Testing".into()));
        r.handle(Event::Profiles(
            vec![with_report(profile(State::Failed))],
            Settings::default(),
        ));
        assert!(r.busy.is_some() && !r.profiles.is_empty());
        r.handle(Event::Done(Err("daemon is down".into())));
        assert!(r.busy.is_none() && r.error.as_deref() == Some("daemon is down"));
    }

    /// A new Mac, or a computer without the robot's ROS, may need a download
    /// and a relay: the second approval must not undo the first.
    #[test]
    fn approvals_add_up_until_the_connection_works() {
        use Permission::*;
        let mut r = RosPanel::default();
        let ends = |r: &mut RosPanel, s| {
            r.handle(Event::Profiles(
                vec![with_report(profile(s))],
                Settings::default(),
            ))
        };
        let id = profile(State::ActionRequired).device;
        assert_eq!(r.approve(&id, Download, vec![]), [Download]);
        ends(&mut r, State::ActionRequired);
        assert_eq!(r.approve(&id, Relay, vec![]), [Download, Relay]);
        assert_eq!(r.approve(&id, Relay, vec![Relay]), [Relay, Download]);
        assert_eq!(r.approve("lab/other", Relay, vec![]), [Relay], "one robot");
        assert_eq!(r.approve(&id, Download, vec![]), [Download]);
        ends(&mut r, State::Connected);
        assert_eq!(r.approve(&id, Relay, vec![]), [Relay], "used up");
        r.approve(&id, Download, vec![]);
        r.connect(&id, vec![], None, None);
        assert_eq!(r.approve(&id, Relay, vec![]), [Relay], "started again");
    }

    /// What a person may be about to click stays where it is while a connect
    /// runs and when it ends, however it ends.
    #[test]
    fn controls_stay_in_place_while_a_connection_changes() {
        fn find(s: &egui::Shape, text: &str) -> Option<f32> {
            match s {
                egui::Shape::Vec(v) => v.iter().find_map(|s| find(s, text)),
                egui::Shape::Text(t) if t.galley.text() == text => Some(t.pos.y),
                _ => None,
            }
        }
        let mut device = crate::app::placeholder();
        device.id = "lab/orin".into();
        device.name = "orin".into();
        device.identity = IdentityState::Verified;
        device.ssh_auth = AuthState::Ok;
        let now = now_ms();
        let with = |state, f: &dyn Fn(&mut Profile)| {
            let mut p = profile(state);
            p.checked_ms = Some(now);
            p.summary = "a summary".into();
            f(&mut p);
            vec![with_report(p)]
        };
        let relay = |p: &mut Profile| {
            p.needs = vec![lablink_ros::store::Need {
                permission: Some(Permission::Relay),
                what: Permission::Relay.explain().into(),
            }]
        };
        type Case = (&'static str, bool, Vec<(Profile, Report)>);
        // With a list longer than its place, and with a short one.
        let listed = |n: usize| (0..n).map(|i| format!("/topic_{i}")).collect::<Vec<_>>();
        let states: Vec<Case> = vec![
            ("never connected", false, vec![]),
            ("connecting", true, vec![]),
            ("connected", false, with(State::Connected, &|_| {})),
            ("limited", false, with(State::Limited, &|_| {})),
            ("checking", true, with(State::Connected, &|_| {})),
            ("failed", false, with(State::Failed, &|_| {})),
            ("lost", false, with(State::Unreachable, &|_| {})),
            ("approval", false, with(State::ActionRequired, &relay)),
        ];
        let mut at: Vec<(&str, f32)> = vec![];
        let lists = [None, Some(listed(3)), Some(listed(40))];
        for ((what, busy, profiles), topics) in states
            .iter()
            .flat_map(|s| lists.iter().map(move |l| (s.clone(), l.clone())))
        {
            let mut r = RosPanel::default();
            r.handle(Event::Profiles(profiles, Settings::default()));
            if let Some(l) = topics {
                r.seen = Some((("lab/orin".into(), None), Ok(l)));
            }
            if busy {
                r.start("lab/orin", Cmd::Check("lab/orin".into()));
            }
            let ctx = egui::Context::default();
            crate::theme::install(&ctx);
            let mut frame = || {
                let input = egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1120.0, 1600.0),
                    )),
                    ..Default::default()
                };
                let mut out = ctx.run_ui(input, |ui| drop(r.ui(ui, &[device.clone()])));
                out.textures_delta.clear();
                out.shapes
            };
            for _ in 0..4 {
                frame();
            }
            let shapes = frame();
            let y = |t: &str| shapes.iter().find_map(|c| find(&c.shape, t));
            at.push((what, y("Advanced connection settings").expect(what)));
        }
        for (what, y) in &at {
            assert!((y - at[0].1).abs() < 2.0, "{what} moves it: {at:?}");
        }
    }

    #[test]
    fn remote_text_cannot_draw_control_characters_or_secrets() {
        assert_eq!(clean("a\u{1b}[2Jb"), "a[2Jb");
        assert!(!clean("<Password>hunter2</Password>").contains("hunter2"));
    }

    #[test]
    fn topics_are_split() {
        let r = RosPanel {
            topics: " /a, /b  /c".into(),
            ..Default::default()
        };
        assert_eq!(r.topic_list(), ["/a", "/b", "/c"]);
    }

    /// Automatic is the default for a new connection, but never replaces a
    /// mode the person set, above all not one that forbids relays.
    #[test]
    fn automatic_by_default_but_a_chosen_mode_is_kept() {
        let mut s = Settings::default();
        assert_eq!(initial_mode(None, &s, "lab/orin"), Some(Mode::Auto));
        s.devices.insert("lab/orin".into(), Mode::Dds);
        assert_eq!(initial_mode(None, &s, "lab/orin"), None);
        assert_eq!(initial_mode(None, &s, "lab/other"), Some(Mode::Auto));
        s.global = Some(Mode::Dds);
        assert_eq!(initial_mode(None, &s, "lab/other"), None);
        for m in [None, Some(Mode::Dds), Some(Mode::Relay)] {
            let mut p = profile(State::Connected);
            p.mode = m;
            assert_eq!(initial_mode(Some(&p), &Settings::default(), "lab/orin"), m);
        }
    }

    /// Pressing Connect must not undo what was set with the command line.
    #[test]
    fn a_mode_set_elsewhere_is_followed_and_a_choice_here_is_kept() {
        let show = |r: &mut RosPanel, m| {
            let mut p = profile(State::Connected);
            p.mode = Some(m);
            r.handle(Event::Profiles(vec![with_report(p)], Settings::default()));
        };
        let mut r = RosPanel {
            topics_for: Some("lab/orin".into()),
            mode: Some(Mode::Auto),
            ..Default::default()
        };
        show(&mut r, Mode::Auto);
        show(&mut r, Mode::Relay);
        assert_eq!(r.mode, Some(Mode::Relay));
        r.mode = Some(Mode::Dds);
        show(&mut r, Mode::Relay);
        assert_eq!(r.mode, Some(Mode::Dds));
    }

    /// "Off" is said only where LabLink really holds commands back.
    #[test]
    fn a_direct_connection_never_looks_limited() {
        for m in Mode::ALL.map(Some).into_iter().chain([None]) {
            for e in [
                Effective::NativeDds,
                Effective::ManagedDds,
                Effective::Direct,
            ] {
                assert_eq!(gate(Some(e), false, m), Gate::Direct);
                assert_eq!(gate(Some(e), true, m), Gate::Direct);
            }
            assert_eq!(gate(Some(Effective::Relay), false, m), Gate::Relay);
            let made = gate(None, false, m);
            assert_eq!(made == Gate::Relay, m == Some(Mode::Relay), "{m:?}");
        }
        assert_eq!(gate(None, false, Some(Mode::Auto)), Gate::Open);
        assert_eq!(gate(None, true, Some(Mode::Auto)), Gate::Relay);
    }

    /// Whatever would end a relay in favor of DDS asks first; and no command
    /// but the one from that dialog lets the engine do it.
    #[test]
    fn a_relay_is_given_up_only_in_the_dialog() {
        let s = Settings::default();
        let mut p = profile(State::Limited);
        assert!(!opens(Some(&p), &s, "lab/orin", Some(Mode::Dds)));
        p.requested.limited = true;
        for m in [Mode::Dds, Mode::Direct] {
            assert!(opens(Some(&p), &s, "lab/orin", Some(m)));
            let all = Settings {
                global: Some(m),
                ..Default::default()
            };
            assert!(opens(Some(&p), &all, "lab/orin", None));
        }
        assert!(!opens(Some(&p), &s, "lab/orin", Some(Mode::Auto)));
        assert!(!opens(None, &s, "lab/orin", Some(Mode::Dds)));
        let mut r = RosPanel::default();
        for (a, want) in [
            (r.connect("lab/orin", vec![], None, None), false),
            (r.connect("lab/orin", vec![], None, Some(vec![])), false),
            (r.connect_open("lab/orin", None), true),
        ] {
            let Action::Run(Cmd::Connect { open, .. }) = a else {
                panic!()
            };
            assert_eq!(open, want);
        }
    }

    /// Connecting asks for no permission and names no topic to send: both
    /// have their own button.
    #[test]
    fn connect_grants_nothing_by_itself() {
        let mut r = RosPanel {
            mode: Some(Mode::Auto),
            ..Default::default()
        };
        let Action::Run(Cmd::Connect {
            allow, send, mode, ..
        }) = r.connect("lab/orin", vec![], None, None)
        else {
            panic!()
        };
        assert!(allow.is_empty() && send.is_none());
        assert_eq!(mode, Some(Some(Mode::Auto)));
        // An unchanged mode is not sent again.
        let Action::Run(Cmd::Connect { mode, .. }) =
            r.connect("lab/orin", vec![], Some(Mode::Auto), None)
        else {
            panic!()
        };
        assert_eq!(mode, None);
    }

    /// Text that is no domain and no container is an error, not "automatic".
    #[test]
    fn what_was_typed_wrong_is_not_automatic() {
        for (d, c, ok) in [
            ("", "", true),
            (" 7 ", "nav", true),
            ("", "none", true),
            ("300", "", false),
            ("7a", "", false),
            ("-1", "", false),
            ("", "/nav", false),
            ("7", "a b", false),
        ] {
            assert_eq!(source_problem(d, c).is_none(), ok, "{d:?} {c:?}");
        }
    }

    /// What may be sent goes to the ROS system that is shown.
    #[test]
    fn the_chosen_system_is_the_one_shown() {
        let of = |r: &mut RosPanel, send: Option<Vec<String>>| {
            let Action::Run(Cmd::Connect { source, .. }) =
                r.connect("lab/orin", vec![], None, send)
            else {
                panic!()
            };
            r.busy = None;
            source.map(|s| s.domain)
        };
        let mut r = RosPanel {
            topics_for: Some("lab/orin".into()),
            ..Default::default()
        };
        let stored = |r: &mut RosPanel, d| {
            let mut p = Profile::new("lab/orin");
            p.source.domain = d;
            r.profiles.insert("lab/orin".into(), p);
            r.follow_source();
        };
        stored(&mut r, Some(5));
        assert_eq!(r.domain, "5");
        assert_eq!(of(&mut r, None), None);
        r.domain = "7".into();
        assert_eq!(of(&mut r, None), Some(Some(7)));
        stored(&mut r, Some(7));
        // Back again, and cleared: both are said.
        r.domain = "5".into();
        assert_eq!(of(&mut r, Some(vec!["/cmd".into()])), Some(Some(5)));
        r.domain.clear();
        assert_eq!(of(&mut r, None), Some(None));
        // Changed on the command line meanwhile: shown, and meant.
        r.domain = "7".into();
        stored(&mut r, Some(9));
        assert_eq!(r.domain, "9");
        assert_eq!(of(&mut r, Some(vec!["/cmd".into()])), Some(Some(9)));
    }

    #[test]
    fn only_the_robots_topics_are_listed() {
        assert_eq!(
            parse_topics("WARN: x\nPublished topics:\n * /scan [sensor_msgs/msg/LaserScan] 1 publisher\n * /rosout [rcl_interfaces/msg/Log] 2 publishers\n * /lablink_probe_1_a [std_msgs/msg/String] 1 publisher\n * /camera/image [sensor_msgs/msg/Image] 1 publisher\n\nSubscribed topics:\n * /cmd_vel [geometry_msgs/msg/Twist] 1 subscriber\n"),
            ["/camera/image   sensor_msgs/Image", "/scan   sensor_msgs/LaserScan"]
        );
    }

    #[test]
    fn a_topic_list_for_another_device_is_ignored() {
        let mut r = RosPanel {
            listing: Some(("lab/a".into(), Some(1))),
            ..Default::default()
        };
        r.handle(Event::Topics("lab/b".into(), Ok(vec!["/x".into()])));
        assert!(r.seen.is_none() && r.listing.is_some());
        r.handle(Event::Topics("lab/a".into(), Ok(vec!["/x".into()])));
        assert!(r.seen.is_some() && r.listing.is_none());
    }
}
