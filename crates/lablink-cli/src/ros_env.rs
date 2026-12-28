//! `lablink ros env`: ROS 2 on a Mac, see [`lablink_ros::managed`].

use crate::ros_cmds::fail;
use crate::{exit, Fail, R};
use clap::Subcommand;
use lablink_ros::managed::{self, Home, State};
use lablink_ros::script::QueryEnv;
use serde_json::json;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Subcommand, Debug)]
pub enum EnvAction {
    /// What is installed, and whether it is complete
    List {
        #[arg(long)]
        json: bool,
    },
    /// Install ROS 2 (humble or jazzy) in LabLink's own folder, or finish an installation
    Install { distro: String },
    /// Install it again from scratch
    Repair { distro: String },
    /// Remove what LabLink installed. Environments of your own are never touched
    Remove { distro: String },
    /// Use your own Pixi or Conda environment (the folder with bin/ros2) from now on
    Use { path: PathBuf },
    /// Go back from your own environment to LabLink's
    Forget { distro: String },
    /// Open a shell with this ROS 2, without a connection to a robot
    Shell { distro: String },
    /// Build a workspace with message packages of your own, for `ros connect --overlay`
    Build { distro: String, workspace: PathBuf },
}

impl EnvAction {
    pub fn json(&self) -> bool {
        matches!(self, EnvAction::List { json: true })
    }
}

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn stop(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

fn mb(b: u64) -> String {
    format!("{} MB", b / 1_000_000)
}

pub fn cmd(a: EnvAction) -> R {
    let h = Home::default();
    let say = |m: &str| eprintln!("  {m}");
    let cancelled = || STOP.load(Ordering::Relaxed);
    let on_signals = || {
        for s in [libc::SIGINT, libc::SIGTERM] {
            // SAFETY: the handler only stores to an atomic.
            unsafe { libc::signal(s, stop as *const () as libc::sighandler_t) };
        }
    };
    let known = |d: &str| -> Result<(), Fail> {
        managed::distros()
            .any(|x| x == d)
            .then_some(())
            .ok_or_else(|| {
                Fail::new(
                    exit::USAGE,
                    "usage",
                    format!(
                        "no ROS 2 '{d}': LabLink has {}",
                        managed::distros().collect::<Vec<_>>().join(" and ")
                    ),
                )
            })
    };
    match a {
        EnvAction::List { json } => {
            let own = h.chosen();
            let rows: Vec<_> = managed::distros()
                .map(|d| (d, h.state(d, true), own.get(d), h.size(d)))
                .collect();
            if json {
                println!(
                    "{}",
                    json!({"schema_version": 1, "folder": h.dir, "supported": managed::supported(),
                    "environments": rows.iter().map(|(d, s, own, size)| json!({"distro": d, "managed": s, "size_bytes": size, "own": own})).collect::<Vec<_>>()})
                );
                return Ok(exit::OK);
            }
            for (d, s, own, size) in rows {
                let t = match s {
                    State::Missing => "not installed".to_string(),
                    State::Ready => format!("installed by LabLink ({})", mb(size)),
                    State::Outdated => format!(
                        "installed by LabLink ({}); newer packages: `lablink ros env install {d}`",
                        mb(size)
                    ),
                    State::Unfinished => {
                        format!("not finished; go on with `lablink ros env install {d}`")
                    }
                    State::Broken(why) => format!("damaged: {why}; `lablink ros env repair {d}`"),
                };
                println!(
                    "{d:<8} {}",
                    own.map_or(t, |p| format!("yours: {}", lablink_core::printable(p)))
                );
            }
            println!("Folder: {}", h.dir.display());
        }
        EnvAction::Install { distro } => {
            known(&distro)?;
            on_signals();
            let i = h.install(&distro, &say, &cancelled).map_err(fail)?;
            println!("ROS 2 {distro} is ready ({}).", mb(h.size(&i.distro)));
        }
        EnvAction::Repair { distro } => {
            known(&distro)?;
            on_signals();
            h.repair(&distro, &say, &cancelled).map_err(fail)?;
            println!("ROS 2 {distro} is ready.");
        }
        EnvAction::Remove { distro } => {
            known(&distro)?;
            let had = h.remove(&distro).map_err(fail)?;
            println!(
                "{}",
                if had {
                    format!("Removed ROS 2 {distro}.")
                } else {
                    format!("ROS 2 {distro} was not installed.")
                }
            );
        }
        EnvAction::Use { path } => {
            let i = h.choose(&path).map_err(fail)?;
            println!(
                "LabLink uses ROS 2 {} in {} from now on, and changes nothing there.",
                i.distro, i.prefix
            );
        }
        EnvAction::Forget { distro } => {
            let had = h.unchoose(&distro).map_err(fail)?;
            println!(
                "{}",
                if had {
                    "Forgotten; the environment itself is unchanged."
                } else {
                    "No environment of yours was in use."
                }
            );
        }
        EnvAction::Shell { distro } => {
            use std::os::unix::process::CommandExt;
            let i = installed(&h, &distro)?;
            let q = QueryEnv {
                root: Some(i),
                ..QueryEnv::new(&distro)
            };
            q.validate().map_err(fail)?;
            let e = lablink_core::program::command("bash")
                .map_err(|e| fail(e.to_string()))?
                .args(["--norc", "--noprofile", "-c"])
                .arg(format!("{}export BASH_SILENCE_DEPRECATION_WARNING=1 PS1='(ros {distro}) \\w $ '; exec bash --norc --noprofile -i", q.prelude()))
                .exec();
            return Err(fail(format!("cannot start bash: {e}")));
        }
        EnvAction::Build { distro, workspace } => {
            known(&distro)?;
            on_signals();
            let ws = workspace
                .canonicalize()
                .map_err(|e| fail(format!("{}: {e}", workspace.display())))?;
            if !ws.join("src").is_dir() {
                return Err(Fail::new(
                    exit::USAGE,
                    "usage",
                    format!("{} has no src folder", ws.display()),
                ));
            }
            let p = h
                .install_build_tools(&distro, &say, &cancelled)
                .map_err(fail)?;
            let q = QueryEnv {
                root: Some(p.display().to_string()),
                ..QueryEnv::new(&distro)
            };
            q.validate().map_err(fail)?;
            let ok = lablink_core::program::command("bash")
                .map_err(|e| fail(e.to_string()))?
                .args(["--norc", "--noprofile", "-c"])
                // The compiler's own variables come from its activation files.
                .arg(format!("{}for f in \"$CONDA_PREFIX\"/etc/conda/activate.d/*clang*.sh; do [ -r \"$f\" ] && . \"$f\" >/dev/null; done; exec colcon build --merge-install --cmake-args -GNinja -DBUILD_TESTING=OFF -DPython_EXECUTABLE=\"$CONDA_PREFIX/bin/python3\" -DPython3_EXECUTABLE=\"$CONDA_PREFIX/bin/python3\"", q.tool_prelude()))
                .current_dir(&ws)
                .status()
                .is_ok_and(|s| s.success());
            if !ok {
                return Err(fail("the build failed; its messages are above".to_string()));
            }
            println!(
                "Built. Use it with: lablink ros connect <robot> --overlay {}",
                ws.join("install/setup.bash").display()
            );
        }
    }
    Ok(exit::OK)
}

fn installed(h: &Home, distro: &str) -> Result<String, Fail> {
    h.installs()
        .into_iter()
        .find(|i| i.distro == distro)
        .map(|i| i.prefix)
        .ok_or_else(|| {
            Fail::new(
                exit::REFUSED,
                "not_installed",
                format!("ROS 2 {distro} is not installed: `lablink ros env install {distro}`"),
            )
        })
}
