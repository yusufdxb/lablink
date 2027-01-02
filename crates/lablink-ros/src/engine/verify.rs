//! Candidate verification and read-only connection checks.

use super::*;

impl Engine<'_> {
    // ---- verify ------------------------------------------------------------

    /// Run messages through `spec` (rendered in `dir`) and judge the result.
    /// The only way to a working state.
    pub(super) fn verify(&self, f: &Facts, t: &Trial) -> (Judged, Vec<Cause>, Option<Delivery>) {
        let (spec, dir, robot, watch) = (t.spec, t.dir, t.robot, t.watch);
        self.say("Exchanging test messages with the robot");
        let settle = if spec.relay { RELAY_SETTLE_S } else { SETTLE_S };
        let mut d = self.deliver(f, HereEnv::Managed(spec, dir), robot, watch, settle);
        let further = |d: &Delivery| {
            diagnose::delivery_causes(f, true, &Ok(d.clone()), None)
                .iter()
                .any(|c| c.finding.as_deref() == Some(diagnose::ELSEWHERE))
        };
        if !spec.relay
            && !t.restart
            && !matches!(&d, Ok(x) if further(x))
            && matches!(&d, Ok(x) if x.both_ways() && x.graph_visible() == Some(false))
        {
            // Graph information of a busy robot can arrive late.
            self.say("Messages pass; looking again for the robot's nodes");
            let again = self.deliver(f, HereEnv::Managed(spec, dir), robot, watch, 3.0 * SETTLE_S);
            if matches!(&again, Ok(x) if x.both_ways()) {
                d = again;
            }
        }
        let defs = match &d {
            Ok(x) if x.both_ways() => {
                self.definitions(f, (&spec.query_env(dir), Some((spec, dir))), x)
            }
            _ => None,
        };
        // Node names do not cross a relay.
        let same = !spec.relay && f.robot_distro() == Some(spec.distro.as_str());
        let mut causes = diagnose::delivery_causes(f, same, &d, defs.as_ref().map(|(a, b)| (a, b)));
        if spec.relay {
            // Its two ends compare the types they carry themselves, below.
            causes.retain(|c| c.code != Code::TypeDefinitionMismatch);
        }
        if spec.relay || t.restart {
            causes.retain(|c| c.code != Code::GraphHidden);
        }
        if spec.relay {
            if let Some(c) = d.as_ref().ok().and_then(|d| topics_missing(f, d, t.send)) {
                causes.push(c);
            }
            let s = t.relay.map(|s| s.status());
            if let Some(s) = s.or_else(|| self.store.relay_status(&f.device)) {
                for c in diagnose::relay_types(&f.device, &s) {
                    if !causes.iter().any(|x| x.summary == c.summary) {
                        causes.push(c);
                    }
                }
            }
        }
        if !spec.relay && !causes.iter().any(|c| c.code == Code::LargeMessagesLost) {
            causes.extend(diagnose::lossy(f));
        }
        if let Ok(x) = &d {
            if x.both_ways() {
                match self.store.claims() {
                    Ok(c) => causes.extend(diagnose::shared_domain(
                        &f.device,
                        spec,
                        f.robot.effective_domain(),
                        &c,
                    )),
                    Err(e) => causes.push(Cause {
                        code: Code::SharedDomain,
                        side: Side::Here,
                        blocking: spec.relay,
                        summary: format!(
                            "not known whether another robot shares this ROS domain: {e}"
                        ),
                        evidence: vec![],
                        hint: None,
                        finding: None,
                    }),
                }
            }
        }
        let j = judge(f, spec, d.as_ref().ok(), &causes, t.indexed, t.limits);
        (j, causes, d.ok())
    }

    /// Messages in the user's own environment `q`, exactly as it is.
    /// `known`: what is known about the two machines already.
    pub(super) fn test_own(
        &self,
        f: &Facts,
        q: &QueryEnv,
        robot: &QueryEnv,
        watch: &[String],
        known: &[Cause],
    ) -> (Judged, Vec<Cause>, Option<Delivery>) {
        self.say("Exchanging test messages in your current ROS environment");
        let same = f.robot_distro() == Some(q.distro.as_str());
        let d = self.deliver(f, HereEnv::AsIs(q), robot, watch, 2.0 * SETTLE_S);
        let defs = match &d {
            Ok(x) if x.both_ways() => self.definitions(f, (q, None), x),
            _ => None,
        };
        let mut c = diagnose::delivery_causes(f, same, &d, defs.as_ref().map(|(a, b)| (a, b)));
        if q.discovery_server.is_some() {
            // Its clients are told only about topics they use: not seeing
            // the robot's nodes is how it works.
            c.iter_mut()
                .filter(|c| c.code == Code::GraphHidden)
                .for_each(|c| c.blocking = false);
        }
        c.extend(diagnose::lossy(f));
        let d = d.ok();
        let ok = d.as_ref().is_some_and(Delivery::both_ways) && !c.iter().any(|c| c.blocking);
        let all: Vec<Cause> = known.iter().chain(&c).cloned().collect();
        if !ok {
            return (broken(&all, "no message passed in both directions"), c, d);
        }
        let limits: Vec<String> = all
            .iter()
            .filter(|c| limits_connection(c))
            .map(|c| c.summary.clone())
            .collect();
        let j = Judged {
            state: if limits.is_empty() {
                State::Connected
            } else {
                State::Limited
            },
            summary: format!(
                "your current ROS environment reaches the robot; LabLink manages nothing; {}",
                d.as_ref().map(|d| d.live().describe()).unwrap_or_default()
            ),
            limits,
        };
        (j, c, d)
    }

    // ---- check -------------------------------------------------------------

    /// Diagnose without changing anything. With a verified environment, it
    /// is tested; without one, the user's own environment is.
    pub fn check(&self, at: &Located) -> Result<Outcome, EngineError> {
        let _lock = self.lock(&at.id)?;
        let mut p = self.open(at)?;
        let o = self.check_locked(at, &mut p)?;
        self.finish(&mut p, &o, "check")?;
        Ok(o)
    }

    pub(super) fn check_locked(
        &self,
        at: &Located,
        p: &mut Profile,
    ) -> Result<Outcome, EngineError> {
        let t0 = Instant::now();
        // The user's environment that was found to work, not the one this
        // command happens to run in.
        let whose = match &p.native {
            Some(n) => As::Env(n.env.as_found()),
            None => As::Found,
        };
        let relay_only = (p.requested.mode == Some(Mode::Relay) || p.requested.limited)
            && p.verified.as_ref().is_some_and(|v| v.spec.relay);
        let f = match self.facts_with(at, whose, !relay_only) {
            Ok(f) => f,
            Err(e) => return Ok(unreachable(p, at, &e, t0)),
        };
        let spec = p.verified.as_ref().map(|v| v.spec.clone());
        let limits = p
            .verified
            .as_ref()
            .map(|v| v.limits.clone())
            .unwrap_or_default();
        let mut causes = diagnose::static_causes(&f, spec.as_ref());
        let old = match (&p.verified, &p.native) {
            (Some(v), _) if !v.spec.relay => diagnose::moved(
                &f,
                &v.spec.interface,
                v.spec.address,
                Some(v.spec.robot_address),
            ),
            (None, Some(n)) => diagnose::moved(&f, &n.interface, n.address, None),
            _ => None,
        };
        causes.extend(old.filter(|_| p.requested.mode.is_some()));
        let mut delivery = None;
        let j = match (&spec, f.robot_env()) {
            (None, _) if p.native.is_none() && p.requested.limited => Judged {
                state: State::ActionRequired,
                limits: vec![],
                summary: format!("there is no relay to test; {}", p.limit_text()),
            },
            // Nothing was connected yet, and the user's own environment is
            // neither a relay nor one LabLink configured.
            (None, _) if p.native.is_none() && p.requested.mode.is_some_and(|m| !m.tries_own()) => {
                Judged {
                    state: State::Failed,
                    limits: vec![],
                    summary: format!("there is no connection over `{}` to test; connect first", p.requested.name()),
                }
            }
            _ if p.contradicts() => Judged {
                state: State::ActionRequired,
                limits: vec![],
                summary: p.contradiction(),
            },
            (_, None) => broken(&causes, "the robot's ROS cannot be tested"),
            // Two names for a discovery server do not make it two servers:
            // the user's own environment is tested in spite of that.
            _ if plan::fatal(&causes).iter().any(|c| {
                c.code != Code::DiscoveryServer
                    || p.verified.is_some()
                    || p.requested.mode.is_none()
            }) =>
            {
                broken(&causes, "")
            }
            (Some(s), _) if plan::forbidden(s, f.robot_distro()) => Judged {
                state: State::Unverified,
                limits: vec![],
                summary: format!("messages were not tested: programs of this connection's environment (ROS 2 {}, Fast DDS) can crash the robot's Cyclone DDS nodes; connect again for another one", s.distro),
            },
            // The robot may run another distribution by now, and a
            // permission for one run does not cover later ones.
            (Some(s), _)
                if !s.relay
                    && f.robot_distro() != Some(s.distro.as_str())
                    && !p.policy.granted(now_ms()).contains(&Permission::CrossDistro) =>
            {
                Judged {
                    state: State::Unverified,
                    limits: vec![],
                    summary: format!("messages were not tested: {} runs another ROS distribution than this connection's environment, and testing across distributions needs a stored permission (`lablink ros policy {} --allow cross-distro`)", at.id, at.id),
                }
            }
            (Some(s), _) if s.relay && !self.store.relay_up(p, now_ms()) => {
                let allowed = p.policy.granted(now_ms()).contains(&Permission::Relay);
                let summary = if allowed {
                    let e = self.store.relay_status(&at.id).and_then(|s| s.error);
                    format!("the relay is not running{}", e.map(|e| format!(" ({e})")).unwrap_or_default())
                } else {
                    "the relay is stopped: its permission has expired or was withdrawn".into()
                };
                causes.push(Cause {
                    code: Code::RelayDown,
                    side: Side::Between,
                    blocking: true,
                    summary: summary.clone(),
                    evidence: vec![],
                    hint: allowed.then(|| "The daemon (lablinkd) runs the relay and keeps restarting it while the robot is reachable.".into()),
                    finding: None,
                });
                Judged {
                    state: if allowed { State::Failed } else { State::ActionRequired },
                    limits: vec![],
                    summary,
                }
            }
            (Some(s), Some(_)) => {
                // Judged as it is stored: `connect` is what adapts it.
                s.validate()
                    .map_err(|e| format!("the stored environment is invalid: {e}"))?;
                let dir = self.store.dir(&at.id)?;
                let indexed = !s.multicast && s.cyclone();
                let robot = plan::robot_probe_env(&f, indexed).ok_or("no robot environment")?;
                let (j, c, d) = self.verify(
                    &f,
                    &Trial {
                        spec: s,
                        dir: &dir,
                        robot: &robot,
                        indexed,
                        restart: false,
                        limits: &limits,
                        watch: &p.watch,
                        send: &p.send,
                        relay: None,
                    },
                );
                causes.extend(c);
                delivery = d;
                j
            }
            (None, Some(robot)) => {
                let q = p.native.as_ref().map(|n| n.env.clone()).or_else(|| {
                    let mut q = own_env(&f)?;
                    if p.requested.mode.is_none() {
                        (q.prefixes, q.super_client) = (vec![], false);
                    }
                    Some(q)
                });
                // The robot may run another distribution than it did then.
                let mixed = q.as_ref().map(|q| q.distro.as_str()) != f.robot_distro();
                let lost = match &q {
                    Some(q) if p.native.is_none() && p.requested.mode.is_some() => whole(q, &f),
                    _ => Ok(()),
                };
                match q {
                    _ if lost.is_err() => broken(&[], &lost.unwrap_err()),
                    // A test node of another distribution can break graph
                    // queries on the robot, so a plain check never sends one.
                    Some(_) if mixed => {
                        broken(&causes, "different distributions; messages were not tested")
                    }
                    Some(q) => {
                        let (j, c, d) = self.test_own(&f, &q, &robot, &p.watch, &causes);
                        if j.state.works() {
                            // Messages say more than what the files suggest.
                            causes.iter_mut().for_each(|c| c.blocking = false);
                        }
                        causes.extend(c);
                        delivery = d;
                        j
                    }
                    None => broken(&causes, ""),
                }
            }
        };
        let checks = diagnose::checks(&f, spec.as_ref(), &causes, delivery.as_ref());
        let state = if j.state.works() || p.verified.is_some() || p.native.is_some() {
            j.state
        } else if plan::fatal(&causes).is_empty() {
            State::Unverified
        } else {
            State::ActionRequired
        };
        let needs = if state.works() {
            vec![]
        } else {
            advice(&causes)
        };
        Ok(Outcome {
            device: at.id.clone(),
            state,
            summary: j.summary,
            causes,
            checks,
            attempts: vec![],
            needs,
            ends: Some(ends(&f, spec.as_ref())),
            env_file: self.env_file(&at.id, spec.is_some() && !p.contradicts()),
            flow: delivery.as_ref().map(Delivery::flow),
            restart: vec![],
            environment: spec,
            duration_ms: t0.elapsed().as_millis() as u64,
        })
    }
}
