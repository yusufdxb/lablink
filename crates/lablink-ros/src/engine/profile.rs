//! Profile persistence, configuration, disconnection, and ROS graph learning.

use super::*;

impl Engine<'_> {
    // ---- profile -------------------------------------------------------------

    /// The connection's profile, after undoing whatever an interrupted
    /// repair left behind.
    pub(super) fn open(&self, at: &Located) -> Result<Profile, EngineError> {
        let mut p = self.store.load_or_new(&at.id)?;
        self.no_open_way_round(&p)?;
        if p.applied.iter().any(|a| !a.committed) {
            self.say("Undoing an interrupted repair");
            self.rollback(at, &mut p)?;
        }
        let now = now_ms();
        let over = |a: &Applied| a.until.is_some_and(|t| t <= now);
        if p.applied.iter().any(over) {
            self.say("Undoing a change whose permission has ended");
            self.undo(at, &mut p, over)?;
        }
        Ok(p)
    }

    /// Commands are limited now, and the files of a direct connection from
    /// before would let a program that reads them send anything.
    fn no_open_way_round(&self, p: &Profile) -> Result<(), EngineError> {
        if p.requested.limited && p.verified.as_ref().is_some_and(|v| !v.spec.relay) {
            self.store.clear_env(&p.device)?;
        }
        Ok(())
    }

    pub(super) fn finish(
        &self,
        p: &mut Profile,
        o: &Outcome,
        event: &str,
    ) -> Result<(), EngineError> {
        p.state = o.state;
        p.summary = o.summary.clone();
        p.causes = o.causes.clone();
        p.checks = o.checks.clone();
        p.needs = o.needs.clone();
        p.ends = o.ends.clone();
        p.flow = o.flow;
        p.checked_ms = Some(now_ms());
        if o.state.works() {
            p.retry = Default::default();
            if let Some(v) = p.verified.as_mut() {
                v.at_ms = now_ms();
            }
            if let Some(n) = p.native.as_mut() {
                n.at_ms = now_ms();
            }
        }
        p.record(event, o.summary.clone());
        self.store.save(p)
    }

    pub(super) fn env_file(&self, id: &str, exists: bool) -> Option<String> {
        let d = self.store.dir(id).ok().filter(|_| exists)?;
        Some(d.join("env.sh").display().to_string())
    }

    /// Change the stored settings of a connection.
    pub fn configure(
        &self,
        at: &Located,
        change: impl FnOnce(&mut Profile) -> Result<(), String>,
    ) -> Result<Profile, EngineError> {
        let _lock = self.lock(&at.id)?;
        let mut p = self.store.load_or_new(&at.id)?;
        // Fixed before the setting changes.
        p.made = Some(p.made());
        let (mode, send, call) = (p.mode, p.send.clone(), p.call.clone());
        let before = p.clone();
        (p.named_send, p.named_call, p.named_source) = (false, false, false);
        change(&mut p)?;
        p.name_commands(&before, &at.host)?;
        p.requested = self.store.settings()?.requested(&p);
        if p.watch.len() > 5 || !p.watch.iter().all(|t| valid_topic(t)) {
            return Err("at most 5 topics, each an absolute ROS name such as /camera/image".into());
        }
        if p.send.len() > 20 || !p.send.iter().all(|t| valid_topic(t)) {
            return Err(
                "at most 20 topics to send, each an absolute ROS name such as /goal".into(),
            );
        }
        if p.call.len() > 20 || !p.call.iter().all(|t| valid_topic(t)) {
            return Err("at most 20 names to call, each an absolute ROS name such as /navigate_to_pose: letters, digits and underscores".into());
        }
        // Asked for in one breath, or against what is stored: nothing is
        // changed, and what runs now goes on.
        if (p.mode, &p.send, &p.call) != (mode, &send, &call) && p.requested.impossible() {
            return Err(format!(
                "`{}` was not set: {}",
                p.requested.name(),
                p.limit_text()
            ));
        }
        p.shape.validate(&p.send)?;
        if !p
            .overlays
            .iter()
            .all(|o| crate::env::valid_path(o) && o.ends_with("/setup.bash"))
        {
            return Err("an overlay is the absolute path of a workspace's setup.bash".into());
        }
        if !(60..=86_400).contains(&p.policy.verify_interval_s) {
            return Err("the verification interval must be 60 to 86400 seconds".into());
        }
        self.store.save(&p)?;
        self.no_open_way_round(&p)?;
        Ok(p)
    }

    /// Undo what no permission covers any more, now.
    pub fn settle(&self, at: &Located) -> Result<(), EngineError> {
        let _lock = self.lock(&at.id)?;
        if self.store.load(&at.id)?.is_some() {
            self.open(at)?;
        }
        Ok(())
    }

    /// Undo everything LabLink did for this connection and forget it.
    pub fn disconnect(&self, at: &Located) -> Result<Vec<String>, EngineError> {
        let _lock = self.lock(&at.id)?;
        let Some(mut p) = self.store.load(&at.id)? else {
            return Ok(vec![]);
        };
        let old = p.verified.as_ref().map(|v| v.spec.clone());
        let log = self.undo(at, &mut p, |_| true)?;
        if !p.applied.is_empty() {
            return Err(format!(
                "kept the connection, because not everything could be undone: {}",
                log.join("; ")
            ));
        }
        self.store.remove(&at.id)?;
        if let Some(old) = old {
            self.forget_graph(&old);
        }
        Ok(log)
    }

    /// The `ros2` command line keeps a helper for each domain that remembers
    /// the graph, with the keys and the DDS settings it was started with. After
    /// a connection was made, changed or removed it would go on showing the old
    /// one. Only this user's helper in the connection's domain here is ended;
    /// `ros2` starts another when it needs one. Never on the robot, and never
    /// a reason for a connection to fail.
    pub(super) fn forget_graph(&self, spec: &EnvSpec) {
        if !spec.runtime.is_here() || spec.validate().is_err() {
            return;
        }
        let script = forget_script(spec);
        let _ = self.here.run("", &script, Duration::from_secs(15));
    }
}

/// Only this user's own helper counts. `ros2 daemon stop` asks whoever holds
/// the domain's port, so it runs only when that is ours; and the pattern does
/// not match the shell that looks for it.
pub(super) fn forget_script(spec: &EnvSpec) -> String {
    let env = QueryEnv {
        root: spec.runtime.root().map(str::to_string),
        domain: Some(spec.domain),
        ..QueryEnv::new(&spec.distro)
    };
    if cfg!(target_os = "macos") {
        return format!(
            "cd /; pgrep -U \"$(id -u)\" -f -- '--name [r]os2-daemon --ros-domain-id {} ' >/dev/null && \
             timeout -k 2 10 bash --norc --noprofile -c {} >/dev/null 2>&1; echo {}\n",
            spec.domain,
            lablink_core::ssh::shell_quote(&format!("{}exec ros2 daemon stop", env.tool_prelude())),
            crate::script::END
        );
    }
    format!(
        "cd /; for d in /proc/[0-9]*; do [ -O \"$d\" ] || continue; \
         tr '\\0' ' ' < \"$d/cmdline\" 2>/dev/null | grep -q -- '--name [r]os2-daemon --ros-domain-id {} ' || continue; \
         timeout -k 2 10 bash --norc --noprofile -c {} >/dev/null 2>&1; break; done\necho {}\n",
        spec.domain,
        lablink_core::ssh::shell_quote(&format!("{}exec ros2 daemon stop", env.tool_prelude())),
        crate::script::END
    )
}

/// Ends the script where another person has an account on this computer, or
/// where accounts come from a directory and cannot be counted.
const UNLESS_SHARED: &str = concat!(
    "if grep -qE '^passwd:.*(sss|ldap|nis|winbind)' /etc/nsswitch.conf 2>/dev/null || ",
    "awk -F: -v me=\"$(id -u)\" '$3 >= 1000 && $3 < 65000 && $3 != me && $7 !~ /(nologin|false)$/ { f = 1 } END { exit !f }' /etc/passwd; ",
    "then echo @@ll:end@@; exit 0; fi\n"
);

/// The same on macOS, where people's accounts start at 501. Not knowing counts
/// as shared.
const UNLESS_SHARED_MAC: &str = "l=$(dscl . -list /Users UniqueID 2>/dev/null); if [ -z \"$l\" ] || dscl /Search -read / CSPSearchPath 2>/dev/null | grep -qE '/(LDAPv3|Active Directory)' || printf '%s\\n' \"$l\" | awk -v me=\"$(id -u)\" '$2 >= 501 && $2 != me && $1 !~ /^_/ { f = 1 } END { exit !f }'; then echo @@ll:end@@; exit 0; fi\n";

/// Start the `ros2` helper in a connection a person just made, and wait until
/// it knows the robot. Left to `ros2` itself, the first command starts it, and
/// one that follows at once is told that there are no topics. `here`: this
/// computer; the connection must be up.
///
/// The helper tells every account on this computer the names of the topics,
/// without any key. For a relay, whose keys keep other accounts out, LabLink
/// therefore starts none where somebody else may log in.
pub fn learn_graph(here: &dyn Remote, store: &Store, p: &Profile) {
    let (Ok(dir), Some(v)) = (store.dir(&p.device), &p.verified) else {
        return;
    };
    let env = v.spec.query_env(&dir);
    if !v.spec.runtime.is_here() || !p.state.works() || env.validate().is_err() {
        return;
    }
    // Two equal answers that name more than ROS's own topics; a robot
    // without any has nothing to wait for.
    let body = format!(
        "{}ros2 daemon start; old=; for i in 1 2 3 4 5 6 7 8 9 10; do \
         new=$(ros2 topic list 2>/dev/null | grep -vxF -e /rosout -e /parameter_events); \
         [ -n \"$new\" ] && [ \"$new\" = \"$old\" ] && break; old=$new; sleep 0.2; done",
        env.tool_prelude()
    );
    let guard = match v.spec.relay {
        true if cfg!(target_os = "macos") => UNLESS_SHARED_MAC,
        true => UNLESS_SHARED,
        false => "",
    };
    let script = format!(
        "{guard}cd /; timeout -k 2 12 bash --norc --noprofile -c {} >/dev/null 2>&1 </dev/null\necho {}\n",
        lablink_core::ssh::shell_quote(&body),
        crate::script::END
    );
    let _ = here.run("", &script, Duration::from_secs(16));
}
