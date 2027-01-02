//! External system actions, rollback, and robot-side environment offers.

use super::*;

impl Engine<'_> {
    // ---- changes outside LabLink's files -------------------------------------

    pub(super) fn run_action(
        &self,
        at: &Located,
        a: &Action,
        script: &str,
    ) -> Result<String, String> {
        let t = Duration::from_secs(30);
        let out = if a.on_robot() {
            self.robot.run(&at.id, script, t)
        } else {
            self.here.run("", script, t)
        }
        .map_err(|e| e.to_string())?;
        if out.lines().any(|l| l == "@@ok") {
            Ok(out)
        } else {
            Err(out
                .lines()
                .rfind(|l| !l.trim().is_empty() && !l.starts_with("@@"))
                .unwrap_or("no confirmation")
                .to_string())
        }
    }

    pub(super) fn present(&self, at: &Located, a: &Action) -> Result<bool, String> {
        let out = self.run_action(at, a, &a.scripts()?.query)?;
        Ok(out.lines().any(|l| l == "@@present"))
    }

    pub(super) fn apply(&self, at: &Located, p: &mut Profile, a: &Action) -> Result<(), String> {
        let fail = |e: String| format!("could not {}: {e}", a.describe());
        // Looking first needs the same privileges, so a missing one is
        // found before anything is recorded or changed.
        if self.present(at, a).map_err(fail)? {
            return Ok(());
        }
        self.say(&format!("Applying: {}", a.describe()));
        // On record before it happens: if LabLink dies now, the next run
        // undoes it. A committed change that got lost starts over.
        p.applied.retain(|x| x.action != *a);
        p.applied.push(Applied {
            action: a.clone(),
            committed: false,
            at_ms: now_ms(),
            until: None,
        });
        self.store.save(p)?;
        self.run_action(at, a, &a.scripts()?.apply)
            .map(|_| ())
            .map_err(fail)
    }

    /// Undo every change that no verified connection uses. A change that
    /// cannot be undone stays on record and is reported.
    pub(super) fn rollback(
        &self,
        at: &Located,
        p: &mut Profile,
    ) -> Result<Vec<String>, EngineError> {
        self.undo(at, p, |x| !x.committed)
    }

    pub(super) fn undo(
        &self,
        at: &Located,
        p: &mut Profile,
        which: impl Fn(&Applied) -> bool,
    ) -> Result<Vec<String>, EngineError> {
        let mut log = Vec::new();
        let mut keep = Vec::new();
        for x in std::mem::take(&mut p.applied) {
            let hands_off = self.unattended && x.action.permission() == Permission::Firewall;
            if !which(&x) || hands_off {
                keep.push(x);
                continue;
            }
            let r = match self.present(at, &x.action) {
                Ok(false) => continue,
                Ok(true) => x
                    .action
                    .scripts()
                    .and_then(|s| self.run_action(at, &x.action, &s.undo)),
                Err(e) => Err(e),
            };
            match r {
                Ok(_) => log.push(format!("undone: {}", x.action.describe())),
                Err(e) => {
                    log.push(format!("NOT undone: {}: {e}", x.action.describe()));
                    keep.push(x);
                }
            }
        }
        p.applied = keep;
        if !log.is_empty() {
            log.iter().for_each(|l| self.say(l));
            p.record("rollback", log.join("; "));
        }
        self.store.save(p)?;
        Ok(log)
    }

    /// The environment the robot's nodes need: written there when allowed,
    /// shown otherwise. Never used by anything until the user does.
    pub(super) fn offer_robot_env(
        &self,
        at: &Located,
        p: &mut Profile,
        q: &QueryEnv,
        allow: &[Permission],
        needs: &mut Vec<Need>,
    ) -> Result<(), EngineError> {
        needs.clear();
        let content = plan::robot_env_file(q);
        // A name of its own: other computers may connect to the same robot.
        let old = p.applied.iter().find_map(|x| match &x.action {
            Action::RobotEnvFile { name, .. } => Some(name.clone()),
            _ => None,
        });
        let name = old.unwrap_or_else(|| format!("connection-{}.sh", &probe::token()[..8]));
        let source = format!("source ~/.local/state/lablink/ros-env/{name}");
        let a = Action::RobotEnvFile {
            name,
            content: content.clone(),
        };
        if allow.contains(&Permission::RobotEnv) {
            // Ours with other content: replace it.
            self.undo(at, p, |x| x.action.on_robot() && x.action != a)?;
            match self.apply(at, p, &a) {
                Ok(()) => {
                    p.applied
                        .iter_mut()
                        .for_each(|x| x.committed |= x.action == a);
                    self.store.save(p)?;
                    needs.push(Need {
                        permission: None,
                        what: format!("on the robot, when it is safe to restart its nodes: `{source}` before starting them, then run `lablink ros connect` again"),
                    });
                    return Ok(());
                }
                Err(e) => {
                    self.rollback(at, p)?;
                    needs.push(Need {
                        permission: None,
                        what: e,
                    });
                }
            }
        }
        needs.push(Need {
            permission: Some(Permission::RobotEnv),
            what: a.describe(),
        });
        needs.push(Need {
            permission: None,
            what: format!("or set this yourself before starting the robot's nodes:\n{content}"),
        });
        Ok(())
    }
}
