//! One candidate environment: apply it, verify it, keep it or undo it, with the
//! relay or image it needs.

use super::*;

impl Engine<'_> {
    /// One candidate: apply, verify, and undo unless it works.
    #[allow(clippy::type_complexity)]
    pub(super) fn attempt(
        &self,
        at: &Located,
        f: &Facts,
        p: &mut Profile,
        c: &Candidate,
        sub: &str,
    ) -> Result<(Judged, Vec<Cause>, Option<Delivery>, Attempt), EngineError> {
        let failed = |why: String| Judged {
            state: State::Failed,
            limits: vec![],
            summary: why,
        };
        c.spec.validate()?;
        let Some(robot) = c.robot_env(f) else {
            return Err("the robot's environment is unknown".into());
        };
        if c.needs.contains(&Permission::Download) {
            if let Err(e) = self.build_image(&c.spec) {
                let a = attempt(c, AttemptResult::Failed, e.clone());
                return Ok((failed(e), vec![], None, a));
            }
        }
        self.still_wanted(p, c.spec.relay)?;
        if c.spec.relay {
            if let Err(e) = self.keys(&at.id, &c.spec) {
                let a = attempt(c, AttemptResult::Failed, e.clone());
                return Ok((failed(e), vec![], None, a));
            }
        }
        let dir = self.store.write_env(&at.id, sub, &c.spec)?;
        for a in &c.actions {
            if let Err(e) = self.apply(at, p, a) {
                let rolled_back = self.rollback(at, p)?;
                let mut x = attempt(c, AttemptResult::Failed, e.clone());
                x.rolled_back = rolled_back;
                return Ok((failed(e), vec![], None, x));
            }
        }
        // Kept until the messages were judged; the daemon runs its own.
        let relay = if c.spec.relay {
            match self.start_relay(at, p, &c.spec, (&robot, arch(f)), &dir) {
                Ok(s) => s,
                Err(e) => {
                    let a = attempt(c, AttemptResult::Failed, e.clone());
                    return Ok((failed(e), vec![], None, a));
                }
            }
        } else {
            None
        };
        let trial = Trial {
            spec: &c.spec,
            dir: &dir,
            robot: &robot,
            indexed: c.probe_index,
            restart: c.robot_change.is_some(),
            limits: &c.limits,
            watch: &p.watch,
            send: &p.send,
            relay: relay.as_ref().map(|(s, _, _)| &**s),
        };
        let (j, causes, d) = self.verify(f, &trial);
        let result = match (j.state.works(), c.robot_change.is_some()) {
            (false, _) => AttemptResult::Failed,
            (true, true) => AttemptResult::RobotMustChange,
            (true, false) => AttemptResult::Verified,
        };
        let mut a = attempt(c, result, j.summary.clone());
        if a.result != AttemptResult::Verified {
            a.rolled_back = self.rollback(at, p)?;
        }
        Ok((j, causes, d, a))
    }

    /// The keys of the relay's local ROS domain. Kept while the connection
    /// is, so that programs that run stay in it over a repair.
    pub(super) fn keys(&self, id: &str, spec: &EnvSpec) -> Result<(), String> {
        if self.store.has_keys(id, spec.domain) {
            return Ok(());
        }
        self.say("Making the keys of the local ROS domain");
        let dir = self.store.private_dir(id)?;
        let script = spec.wrap(
            &dir,
            &crate::keys::make_script(spec),
            &format!("lablink-ros-keys-{}", probe::token()),
        );
        let out = self
            .here
            .run("", &script, Duration::from_secs(75))
            .map_err(|e| e.to_string())?;
        self.store
            .write_keys(id, spec.domain, &crate::keys::parse(&out)?)
    }

    fn start_relay(
        &self,
        at: &Located,
        p: &Profile,
        spec: &EnvSpec,
        (robot, robot_arch): (&QueryEnv, Option<String>),
        dir: &Path,
    ) -> Result<Option<Trialed>, String> {
        // What is not verified yet carries no command: only test messages, and
        // the robot's topics. The daemon's relay does, once this is stored.
        let plan = Plan {
            spec: spec.clone(),
            robot: robot.clone(),
            send: vec![],
            call: vec![],
            shape: p.shape.clone(),
            robot_arch: robot_arch.clone(),
            host: vec![],
        };
        let real = Plan {
            send: p.send.clone(),
            call: p.call.clone(),
            host: p.commands_host.clone(),
            ..plan.clone()
        };
        let running = |now| {
            self.store
                .relay_status(&at.id)
                .filter(|s| s.is_up(&s.key, now))
        };
        if running(now_ms()).is_some_and(|s| s.key == real.key()) {
            // The daemon's own is exactly this one: test that.
            return Ok(None);
        }
        self.say("Starting a relay through the SSH session");
        let hold = self.store.hold_relay(&at.id)?;
        let t0 = Instant::now();
        while running(now_ms()).is_some() {
            if t0.elapsed() > RELAY_START || self.cancelled() {
                return Err("the relay that is running did not stop".into());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        // Its processes may outlive its last report.
        let lock = loop {
            if let Some(l) = self.store.relay_lock(&at.id)? {
                break l;
            }
            if t0.elapsed() > RELAY_START || self.cancelled() {
                return Err("the relay that is running did not stop".into());
            }
            std::thread::sleep(Duration::from_millis(100));
        };
        // Asked again before every start, and while it comes up: the setting
        // can be changed without waiting for this connect.
        let start = || {
            self.still_wanted(p, true)?;
            self.relay.start(&at.id, &plan, dir)
        };
        let t0 = Instant::now();
        let mut tries = 0;
        let mut s = start()?;
        while !s.status().up {
            self.still_wanted(p, true)?;
            if let Some(e) = s.ended() {
                let dropped = e
                    .split("; ")
                    .filter_map(|x| x.strip_prefix("robot: "))
                    .any(lablink_core::ssh::dropped_before_login);
                tries += 1;
                if !dropped || tries > 4 {
                    return Err(format!("the relay ended: {e}"));
                }
                drop(s);
                std::thread::sleep(lablink_core::ssh::next_try(tries));
                s = start()?;
            }
            if t0.elapsed() > RELAY_START || self.cancelled() {
                return Err("the relay did not come up in time".into());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(Some((s, hold, lock)))
    }

    /// After a connect, whatever came of it: claim only the domains that
    /// the stored connection uses.
    pub(super) fn settled<T>(&self, id: &str, r: Result<T, EngineError>) -> Result<T, EngineError> {
        let s = self.store.settle_claim(id);
        let v = r?;
        s?;
        Ok(v)
    }

    fn build_image(&self, spec: &EnvSpec) -> Result<(), String> {
        if let Runtime::Prefix { managed: true, .. } = &spec.runtime {
            let stop = || self.cancelled();
            return crate::managed::Home::default()
                .install(&spec.distro, &|m| self.say(m), &stop)
                .map(|_| ());
        }
        let Runtime::Container { engine, image } = &spec.runtime else {
            return Ok(());
        };
        if *image != plan::managed_image(&spec.distro) {
            return Ok(());
        }
        self.say(
            "Downloading and building the isolated ROS environment (this can take several minutes)",
        );
        let s = format!(
            "printf '%s' {} | timeout --foreground {} {engine} build -t {image} - 2>&1 | tail -n 5\n{engine} image inspect {image} >/dev/null 2>&1 && echo @@ok\n",
            lablink_core::ssh::shell_quote(&plan::managed_dockerfile(&spec.distro)),
            BUILD_LIMIT.as_secs()
        );
        let out = self
            .here
            .run("", &s, BUILD_LIMIT + Duration::from_secs(30))
            .map_err(|e| e.to_string())?;
        if out.lines().any(|l| l == "@@ok") {
            Ok(())
        } else {
            Err(format!(
                "the container image could not be built: {}",
                out.lines().last().unwrap_or("no output")
            ))
        }
    }
}
