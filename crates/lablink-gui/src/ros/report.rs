//! What the engine found, in words, colors and rows. Nothing here acts.

use super::*;

/// What a state means for the person; the engine's own words are the details.
pub(super) fn situation(s: State, works: bool, relayed: bool) -> &'static str {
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

pub(super) fn capital(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map(|f| f.to_uppercase().chain(c).collect())
        .unwrap_or_default()
}

pub(super) fn trust_status(ui: &mut egui::Ui, d: &DeviceStatus) {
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

pub(super) fn short_explain(m: Option<Mode>) -> Option<&'static str> {
    Some(match m? {
        Mode::Auto => "LabLink finds the best way, and asks before it uses a relay.",
        Mode::Dds | Mode::Direct => "Robot and computer talk directly. Never a relay.",
        Mode::Relay => "Everything goes through your verified SSH connection.",
    })
}

pub(super) fn transport_name(e: Effective) -> &'static str {
    match e {
        Effective::NativeDds => "Direct network, your ROS setup",
        Effective::ManagedDds | Effective::Direct => "Direct network",
        Effective::Relay => "Secure relay over SSH",
    }
}

/// An authorization in plain words: title, meaning, button, icon.
pub(super) fn authorization(p: Permission) -> (&'static str, &'static str, &'static str, Icon) {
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
pub(super) fn state_text(ui: &mut egui::Ui, l: Level, text: &str) {
    let c = if l == Level::Neutral {
        pal(ui).text
    } else {
        crate::theme::level_color(ui, l)
    };
    ui.add(egui::Label::new(RichText::new(text).color(c)).wrap());
}

/// The rows of the transport table, in words.
pub(super) fn transport_rows(r: &Report) -> Vec<(&'static str, String, Level)> {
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
pub(super) fn cause(ui: &mut egui::Ui, c: &Cause, r: Option<&Remedy>) {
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

pub(super) fn diagnosis(ui: &mut egui::Ui, d: &Diagnosis) {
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

pub(super) fn proposals(ui: &mut egui::Ui, l: &[Proposal]) {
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
pub(super) fn labels(
    ends: Option<&Ends>,
    p: Option<&Profile>,
) -> (Vec<String>, Vec<String>, Vec<String>) {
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
