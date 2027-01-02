//! Preview, doctor, benchmark, restore, and relay/image attempt execution.

use super::*;

impl Engine<'_> {
    // ---- look without changing -----------------------------------------------

    /// What `connect` would try, in order, with every file. Sends no ROS
    /// message and writes nothing.
    pub fn preview(&self, at: &Located) -> Result<Vec<Proposal>, EngineError> {
        let p = self.store.load_or_new(&at.id)?;
        let f = self.facts(at).map_err(|e| e.to_string())?;
        let causes = diagnose::static_causes(&f, None);
        self.proposals(&p, &f, &causes)
    }

    pub(super) fn proposals(
        &self,
        p: &Profile,
        f: &Facts,
        causes: &[Cause],
    ) -> Result<Vec<Proposal>, EngineError> {
        let ways = Ways::of(p, false, false);
        if !ways.dds {
            return Ok(vec![]);
        }
        let containers = f
            .robot_distro()
            .map(|d| self.containers(d))
            .unwrap_or_default();
        let servers = p.requested.mode.and_then(|_| plan::joinable_servers(f));
        let dir = self.store.dir(&p.device)?;
        let list = plan::candidates(f, causes, &containers, &p.overlays, servers.as_deref());
        Ok(list
            .into_iter()
            .take(MAX_ATTEMPTS)
            .map(|c| Proposal {
                environment: c.spec.describe(),
                files: c
                    .spec
                    .files(&dir)
                    .into_iter()
                    .map(|(n, t)| (dir.join(n).display().to_string(), t))
                    .collect(),
                changes: c.actions.iter().map(Action::describe).collect(),
                robot_file: c.robot_change.as_ref().map(plan::robot_env_file),
                restart: running(f, &c.spec, &dir),
                needs: c.needs,
                spec: c.spec,
            })
            .collect())
    }

    /// Examine both ends. The user's own environment is tested whatever the
    /// connection uses, and so is LabLink's when there is one. Stores
    /// nothing: the connection stays as it is.
    pub fn doctor(&self, at: &Located) -> Result<Diagnosis, EngineError> {
        let _lock = self.lock(&at.id)?;
        let t0 = Instant::now();
        let p = self.store.load_or_new(&at.id)?;
        let f = self.facts_as(at, As::Session).map_err(|e| match e {
            RemoteError::Mismatch(m) => format!("identity mismatch, nothing was run: {m}"),
            e => format!("ROS was not evaluated: {e}"),
        })?;
        let mut causes = diagnose::static_causes(&f, None);
        let allowed = p.policy.granted(now_ms());
        let mut seen: Vec<Delivery> = vec![];
        let mut native = Tested::default();
        match self.try_own(&f, &p, &causes, &allowed) {
            Err(why) => native.why = why,
            Ok((_, j, cs, d)) => {
                native = Tested {
                    tested: true,
                    works: j.state.works(),
                    why: j.summary,
                    flow: d.as_ref().map(Delivery::flow),
                };
                causes.extend(cs);
                seen.extend(d);
            }
        }
        let mut managed = None;
        let dir = self.store.dir(&at.id)?;
        if let Some(v) = p.verified.as_ref().filter(|v| {
            !v.spec.relay
                && !p.contradicts()
                && !plan::forbidden(&v.spec, f.robot_distro())
                && (f.robot_distro() == Some(v.spec.distro.as_str())
                    || allowed.contains(&Permission::CrossDistro))
        }) {
            let indexed = !v.spec.multicast && v.spec.cyclone();
            if let Some(robot) = plan::robot_probe_env(&f, indexed) {
                let trial = Trial {
                    spec: &v.spec,
                    dir: &dir,
                    robot: &robot,
                    indexed,
                    restart: false,
                    limits: &v.limits,
                    watch: &p.watch,
                    send: &p.send,
                    relay: None,
                };
                let (j, cs, d) = self.verify(&f, &trial);
                managed = Some(Tested {
                    tested: true,
                    works: j.state.works(),
                    why: j.summary,
                    flow: d.as_ref().map(Delivery::flow),
                });
                for c in cs {
                    if !causes.iter().any(|x| x.summary == c.summary) {
                        causes.push(c);
                    }
                }
                seen.extend(d);
            }
        }
        if native.works {
            // It works in spite of them.
            causes.iter_mut().for_each(|c| c.blocking = false);
        } else {
            for d in &seen {
                for c in diagnose::locators(&f, d) {
                    if !causes.iter().any(|x| x.summary == c.summary) {
                        causes.push(c);
                    }
                }
            }
        }
        causes.extend(diagnose::competing_interfaces(&f));
        let mut buffers = diagnose::receive_buffers(&f);
        buffers.iter_mut().for_each(|c| c.blocking &= !native.works);
        causes.extend(buffers);
        causes.sort_by_key(|c| !c.blocking);
        let healthy = native.works || managed.as_ref().is_some_and(|m| m.works);
        let summary = match (&native, &managed) {
            (n, _) if n.works => "native DDS works in your own environment".to_string(),
            (_, Some(m)) if m.works => {
                "native DDS works in the environment LabLink configured, not in your own".into()
            }
            _ => causes
                .iter()
                .find(|c| c.blocking)
                .map(|c| c.summary.clone())
                .unwrap_or_else(|| format!("native DDS was not shown to work: {}", native.why)),
        };
        let proposals = if healthy {
            vec![]
        } else {
            let before = diagnose::static_causes(&f, None);
            self.proposals(&p, &f, &before)?
        };
        Ok(Diagnosis {
            device: at.id.clone(),
            healthy,
            summary,
            native,
            managed,
            remedies: causes.iter().map(diagnose::remedy).collect(),
            checks: diagnose::checks(&f, None, &causes, seen.last()),
            causes,
            ends: Some(ends(&f, None)),
            proposals,
            duration_ms: t0.elapsed().as_millis() as u64,
        })
    }

    /// Measure the connection in use, or with `own` the user's environment
    /// without LabLink. Changes nothing.
    pub fn benchmark(
        &self,
        at: &Located,
        load: &probe::Load,
        own: bool,
    ) -> Result<(String, serde_json::Value, serde_json::Value), EngineError> {
        load.validate()?;
        let _lock = self.lock(&at.id)?;
        let p = self.store.load_or_new(&at.id)?;
        if p.contradicts() && !own {
            return Err(
                "the connection does not match the requested transport; connect first".into(),
            );
        }
        let f = self.facts(at).map_err(|e| e.to_string())?;
        let why = |e: ProbeError| e.to_string();
        let say = "Measuring; do not judge the network by anything else meanwhile";
        let iface = f.path.as_ref().map_or("", |p| p.here_interface.as_str());
        let v = p.verified.as_ref().filter(|_| !own);
        if v.is_none() && p.native.is_none() && !own {
            return Err(
                "nothing is connected; connect first, or measure your own environment (--own)"
                    .into(),
            );
        }
        let Some(v) = v else {
            let robot = f.robot_env().ok_or("the robot's ROS cannot be tested")?;
            let q = p
                .native
                .as_ref()
                .filter(|_| !own)
                .map(|n| n.env.clone())
                .or_else(|| own_env(&f))
                .ok_or("no ROS 2 environment of your own on this computer")?;
            let rmw = q
                .rmw
                .clone()
                .unwrap_or_else(|| crate::env::default_rmw(Some(&q.distro)).into());
            if plan::crashes_robot(&q.distro, &rmw, f.robot_distro()) {
                return Err("programs of your ROS 2 installation can crash the robot's Cyclone DDS nodes; nothing was started".into());
            }
            if f.robot_distro() != Some(q.distro.as_str())
                && !p
                    .policy
                    .granted(now_ms())
                    .contains(&Permission::CrossDistro)
            {
                return Err("your ROS 2 distribution is not the robot's; joining its domain needs the stored permission cross-distro".into());
            }
            if own || p.native.is_none() {
                whole(&q, &f)?;
            }
            self.say(say);
            let r = probe::run_bench(
                self.here,
                self.robot,
                &at.id,
                &HereEnv::AsIs(&q),
                &robot,
                iface,
                load,
            );
            return r.map_err(why).map(|(a, b)| ("native-dds".into(), a, b));
        };
        if v.spec.relay && !self.store.relay_up(&p, now_ms()) {
            return Err("the relay is not running".into());
        }
        if plan::forbidden(&v.spec, f.robot_distro()) {
            return Err(
                "programs of this environment can crash the robot's nodes; connect again".into(),
            );
        }
        let robot =
            plan::robot_probe_env(&f, !v.spec.multicast && v.spec.cyclone() && !v.spec.relay)
                .ok_or("the robot's ROS cannot be tested")?;
        let dir = self.store.dir(&at.id)?;
        self.say(say);
        let name = match (v.spec.relay, p.requested.mode) {
            (true, _) => "relay",
            (_, Some(Mode::Dds | Mode::Auto)) => "managed-dds",
            _ => "direct",
        };
        let env = HereEnv::Managed(&v.spec, &dir);
        let r = probe::run_bench(self.here, self.robot, &at.id, &env, &robot, iface, load);
        r.map_err(why).map(|(a, b)| (name.into(), a, b))
    }

    /// Go back to the connection before the last change: its transport and
    /// its environment, byte for byte. It is not called working until a
    /// check has shown it.
    pub fn restore(&self, at: &Located) -> Result<Profile, EngineError> {
        let _lock = self.lock(&at.id)?;
        let mut p = self.open(at)?;
        p.requested = self.store.settings()?.requested(&p);
        if p.back_is_barred() {
            return Err(format!("the connection before this was a relay, and `{}` is in force, which never uses one, so it was not taken up. To use the relay: lablink ros connect {} --mode relay --allow relay", p.requested.name(), at.id));
        }
        if p.back_is_unlimited() {
            return Err(format!(
                "the connection before this was a direct one, so it was not taken up: {}",
                p.limit_text()
            ));
        }
        if p.only_asked() {
            // The step back is to the connection that is still here, not to
            // the one before it.
            p.remember();
            p.made = Some(p.asked());
        }
        if p.commands() {
            // Where the step back leads, below: to what is here, or before it.
            let mut back = p.clone();
            if let Some(o) = p.previous.as_ref().filter(|_| !p.only_asked()) {
                (back.verified, back.native) = (o.verified.clone(), o.native.clone());
            }
            if back.made_with() != p.target() {
                return Err(format!("it leads to another ROS system on {0} than the one that what may be sent was named for, so it was not taken up; `lablink ros connect {0} --send none --call none` first", at.id));
            }
        }
        let own = |p: &Profile| p.mode.is_none_or(|m| m.allows_relay());
        let (strict, own_strict) = (!crate::transport::permits(&p.requested, true), !own(&p));
        let Some(old) = p.previous.take() else {
            return Err("nothing to go back to: this connection was not changed since it was made (`lablink ros disconnect` undoes it as a whole)".into());
        };
        let Previous {
            mode,
            prefer_relay,
            verified,
            native,
            changes,
            source,
            made_in,
        } = *old;
        let left = p.verified.as_ref().map(|v| v.spec.clone());
        p.remember();
        (p.mode, p.prefer_relay) = (mode, prefer_relay);
        (p.source, p.made_in) = (source, made_in);
        p.made = Some(p.asked());
        (p.verified, p.native) = (verified, native);
        p.requested = self.store.settings()?.requested(&p);
        p.flow = None;
        p.state = State::Unverified;
        p.summary = "the previous configuration is back; not tested yet".into();
        // The earlier setting may allow what the one that is left did not.
        // A repair in the background must not use that by itself.
        if (strict && crate::transport::permits(&p.requested, true) || own_strict && own(&p))
            && p.policy.allow.contains(&Permission::Relay)
        {
            p.withdraw(Permission::Relay);
            p.summary.push_str(
                "; the permission for the relay was withdrawn, `--allow relay` gives it again",
            );
        }
        // First the relay, in case the one that is left was one.
        self.store.save(&p)?;
        if p.relay().is_none() {
            self.relay_ended(&p)?;
        }
        if let Some(left) = left {
            self.forget_graph(&left);
        }
        match &p.verified {
            Some(v) => {
                self.store.write_env(&at.id, "", &v.spec)?;
                self.forget_graph(&v.spec);
            }
            None => self.store.clear_env(&at.id)?,
        }
        // Outside LabLink's files, too: what came later goes, and what is
        // missing now is said. Adding it again is a matter of permission.
        let log = self.undo(at, &mut p, |x| {
            !x.action.on_robot() && !changes.contains(&x.action)
        })?;
        let open: Vec<String> = log
            .iter()
            .filter(|l| l.starts_with("NOT"))
            .cloned()
            .collect();
        let missing: Vec<String> = changes
            .iter()
            .filter(|a| !p.applied.iter().any(|x| x.action == **a))
            .map(|a| format!("it also rested on this change, which is not in effect: {}; `lablink ros connect {} --allow {}` makes it again", a.describe(), at.id, a.permission().name()))
            .collect();
        for m in open.iter().chain(&missing) {
            p.summary = format!("{}; {m}", p.summary);
        }
        let _ = self.store.settle_claim(&at.id);
        p.record("rollback", "back to the previous configuration");
        self.store.save(&p)?;
        Ok(p)
    }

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

    pub(super) fn start_relay(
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
                    .any(lablink_ssh::dropped_before_login);
                tries += 1;
                if !dropped || tries > 4 {
                    return Err(format!("the relay ended: {e}"));
                }
                drop(s);
                std::thread::sleep(lablink_ssh::next_try(tries));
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

    pub(super) fn build_image(&self, spec: &EnvSpec) -> Result<(), String> {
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
            lablink_ssh::shell_quote(&plan::managed_dockerfile(&spec.distro)),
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
