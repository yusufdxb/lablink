//! Connection, recovery, and transport/relay session lifecycle.

use super::*;

impl Engine<'_> {
    // ---- connect -----------------------------------------------------------

    /// Why it is not certain which ROS system there is meant, when something may
    /// be sent. `None`: it is certain, or nothing may be sent.
    pub(super) fn uncertain(&self, p: &Profile, f: &Facts) -> Option<String> {
        if !p.commands() {
            return None;
        }
        let r = &f.robot;
        let target = p.target();
        // Whatever led here: what was found is what was named, or nothing goes.
        let found = crate::store::Chosen {
            domain: Some(r.effective_domain()),
            container: Some(container_name(f)),
        };
        if target.domain.is_some() && target.domain != found.domain
            || target.container.is_some() && target.container != found.container
        {
            return Some(format!(
                "{} was found, not {}",
                found.describe(),
                target.describe()
            ));
        }
        if p.established() {
            return None;
        }
        let domains = r.domains_in_use();
        let list = domains.iter().map(u32::to_string).collect::<Vec<_>>();
        let list = list.join(", ");
        let inside = r.container.as_ref().map(|c| c.name.as_str());
        // Being connected to one of several is no answer: LabLink chose it.
        if p.source.domain.is_none() && domains.len() > 1 {
            return Some(format!("ROS runs in the domains {list}"));
        }
        if let Some(d) = target.domain {
            if !domains.is_empty() && !domains.contains(&d) {
                let at = inside.map_or(String::new(), |c| format!(" in the container {c}"));
                return Some(format!(
                    "ROS runs{at} in the domain(s) {list} and not in {d}, which was named"
                ));
            }
        }
        let named = p.source.domain.is_some() && p.source.container.is_some();
        if r.unreadable_processes > 0 && !named && !r.others_seen() {
            return Some(format!(
                "{} ROS process(es) of another account run, whose domain cannot be seen",
                r.unreadable_processes
            ));
        }
        // Named by the user for just this, not taken over from a connection.
        if p.source.container.is_some() && p.source.container == target.container {
            return None;
        }
        let used = inside.map_or("on the computer itself".into(), |c| {
            format!("in the container {c}")
        });
        let others: Vec<&str> = r
            .containers
            .iter()
            .filter(|c| Some(&c.container) != r.container.as_ref())
            .map(|c| c.container.name.as_str())
            .collect();
        if !others.is_empty() {
            return Some(format!(
                "ROS is {used} and in the container(s) {}",
                others.join(", ")
            ));
        }
        if r.beside {
            return Some(format!("ROS runs {used} and on the computer itself"));
        }
        if r.contained && r.container.is_none() || r.unseen {
            return Some(format!(
                "ROS is {used}, and containers run there that LabLink cannot look into"
            ));
        }
        if target.domain.is_some() && target.container.is_none() && inside.is_some() {
            return Some(format!("ROS runs {used}, which was not named"));
        }
        None
    }

    /// Establish or repair the connection.
    pub fn connect(&self, at: &Located, o: &ConnectOptions) -> Result<Outcome, EngineError> {
        let _lock = self.lock(&at.id)?;
        let mut p = self.open(at)?;
        let r = self.connect_locked(at, o, &mut p).and_then(|out| {
            self.finish(&mut p, &out, "connect")?;
            Ok(out)
        });
        self.settled(&at.id, r)
    }

    /// What the daemon does when a check is due: verify, and repair within
    /// the stored policy when that fails. Never asks, never downloads, never
    /// changes a firewall. `changed`: something new happened, so earlier
    /// failures no longer count.
    pub fn recover(&self, at: &Located, changed: bool) -> Result<Outcome, EngineError> {
        let _lock = self.lock(&at.id)?;
        let mut p = self.open(at)?;
        if changed {
            p.retry = Default::default();
        }
        let mut o = self.check_locked(at, &mut p)?;
        let mut event = "monitor";
        // One that the setting excludes by now waits for a person: a repair
        // would put another transport in its place.
        let repairable = !o.state.works()
            && !matches!(o.state, State::Unreachable | State::IdentityMismatch)
            && !p.contradicts();
        if repairable && p.policy.auto_repair && !self.cancelled() {
            event = "recover";
            let opts = ConnectOptions {
                background: true,
                ..Default::default()
            };
            let r = self.connect_locked(at, &opts, &mut p).and_then(|o| {
                self.store.save(&p)?;
                Ok(o)
            });
            o = self.settled(&at.id, r)?;
        }
        if !o.state.works() {
            p.retry = crate::monitor::after_failure(&p.retry, now_ms());
        }
        self.finish(&mut p, &o, event)?;
        Ok(o)
    }

    /// The daemon lost the robot: a working state is no longer current.
    pub fn lost(&self, id: &str, state: State, why: &str) -> Result<(), EngineError> {
        let _lock = self.lock(id)?;
        if let Some(mut p) = self.store.load(id)?.filter(|p| p.state.works()) {
            p.state = state;
            p.summary = why.into();
            p.record("monitor", why);
            self.store.save(&p)?;
        }
        Ok(())
    }

    pub(super) fn connect_locked(
        &self,
        at: &Located,
        o: &ConnectOptions,
        p: &mut Profile,
    ) -> Result<Outcome, EngineError> {
        let t0 = Instant::now();
        let mode = p.requested.mode;
        let relayed = p.verified.as_ref().is_some_and(|v| v.spec.relay);
        if mode.is_some() || p.requested.limited {
            self.leave(at, p)?;
        }
        if p.requested.impossible() {
            return Ok(refused(p, at, t0));
        }
        if let Some(why) = withheld(p, at, o.background) {
            return Ok(ActionNeeded::from(why).outcome(p, at, t0));
        }
        if p.commands() {
            // What is read next is looked for by what is stored.
            self.store.save(p)?;
        }
        let ways = Ways::of(p, o.background, o.keep_relay);
        let whose = match &p.native {
            _ if !ways.own => As::Found,
            // The daemon runs in no ROS environment of the user's.
            Some(n) if self.unattended => As::Env(n.env.as_found()),
            _ => As::Session,
        };
        let probe_net = ways.dds || ways.own;
        let f = match self.facts_with(at, whose, probe_net) {
            Ok(f) => f,
            Err(e) => return Ok(unreachable(p, at, &e, t0)),
        };
        // Which robot gets the commands is not LabLink's to guess.
        if let Some(why) = self.uncertain(p, &f) {
            return Ok(ambiguous(p, at, &f, why, t0));
        }
        // What was wrong is judged against the user's own environment, so
        // the report explains why ROS did not work by itself.
        let mut causes = diagnose::static_causes(&f, None);
        if !probe_net {
            // Explicit relay mode intentionally skipped WAN UDP probing.
            causes.retain(|c| c.code != Code::NetworkUntested);
        }
        // Asked again before every step: a permission can end meanwhile.
        let allowed = |p: &Profile, ahead: u64| {
            let mut v = p.policy.granted(now_ms() + ahead);
            v.extend(&o.allow);
            if o.background {
                v.retain(|x| !matches!(x, Permission::Download | Permission::Firewall));
            }
            v
        };
        let containers = f
            .robot_distro()
            .filter(|d| {
                // Skip container engine probes in explicit relay mode when
                // the matching native ROS distro is already installed locally.
                probe_net || !f.here.distros.iter().any(|x| x.name == *d)
            })
            .map(|d| self.containers(d))
            .unwrap_or_default();
        let servers = mode.and_then(|_| plan::joinable_servers(&f));
        let mut list = if ways.dds {
            plan::candidates(&f, &causes, &containers, &p.overlays, servers.as_deref())
        } else {
            vec![]
        };
        // Asked for `auto`, a permitted relay is the last resort whatever is
        // known by now: that the robot's own nodes cannot be reached often
        // shows only when messages were exchanged.
        let resort = ways.relay_first || mode == Some(Mode::Auto);
        // Claimed before the first message is sent; `settled` narrows it.
        let relay = ways.relay && plan::relay_possible(&causes, resort);
        // Its end here is of the robot's distribution; nothing else fits.
        let relay_runs = plan::relay_runs(&f, &containers);
        let mine = [f.here.effective_domain()];
        let own = self.store.claim(
            &at.id,
            f.robot.effective_domain(),
            !list.is_empty() || ways.own,
            relay.then_some(&mine[..]),
        )?;
        if let Some(d) = own {
            list.extend(plan::relay_candidates(
                &f,
                &causes,
                &containers,
                &p.overlays,
                d,
                resort,
            ));
        }
        if let Some(v) = &p.verified {
            remembered_first(&mut list, &v.spec);
        }
        if ways.relay_first {
            list.sort_by_key(|c| !c.spec.relay);
        } else if mode.is_some() {
            // Whatever worked last: DDS before the relay. Only what cannot
            // connect before somebody restarts the robot's nodes comes after
            // a relay that may be used now.
            let may = allowed(p, RELAY_TRIAL_MS).contains(&Permission::Relay);
            list.sort_by_key(|c| match c.spec.relay {
                true => 1,
                false if may && c.robot_change.is_some() => 2,
                false => 0,
            });
        }

        let mut attempts: Vec<Attempt> = Vec::new();
        let mut last_flow = None;
        // The user's own environment first. It is kept at once when nothing
        // LabLink configures could be better, and in the end when nothing is.
        let mut fallback = None;
        if ways.own {
            match self.try_own(&f, p, &causes, &allowed(p, 0)) {
                Err(why) => attempts.push(own_attempt(AttemptResult::Failed, why)),
                Ok((q, j, cs, d)) => {
                    let works = j.state.works();
                    attempts.push(own_attempt(
                        if works {
                            AttemptResult::Verified
                        } else {
                            AttemptResult::Failed
                        },
                        j.summary.clone(),
                    ));
                    last_flow = d.as_ref().map(Delivery::flow);
                    let improvable = causes.iter().chain(&cs).any(|c| {
                        matches!(
                            c.code,
                            Code::RmwMismatch
                                | Code::DistroMismatch
                                | Code::GraphHidden
                                | Code::GraphBroken
                                | Code::LargeMessagesLost
                        )
                    });
                    if works && !improvable {
                        return self
                            .keep_own(at, p, &f, t0, causes, attempts, (q, j, cs, d))
                            .map(|o| opened(o, relayed));
                    }
                    if works {
                        fallback = Some((q, j, cs, d));
                    }
                }
            }
        }
        let mut needs: Vec<Need> = Vec::new();
        let mut best: Option<(Judged, Candidate, Vec<Cause>, Delivery)> = None;
        let mut robot_must: Option<QueryEnv> = None;
        let mut last: Vec<Cause> = vec![];
        let mut last_d: Option<Delivery> = None;
        // Settings under which test messages passed and the robot's own nodes
        // still were not there. Another program with the same ones, the
        // container instead of this computer's ROS, does not change that.
        let mut hidden: Vec<(bool, String)> = vec![];
        for (i, c) in list.iter().enumerate() {
            let way = (c.spec.multicast, c.spec.rmw.clone());
            // No setting makes a way to a network that this computer is not on.
            let further = |c: &Cause| c.finding.as_deref() == Some(diagnose::ELSEWHERE);
            if !c.spec.relay
                && (robot_must.is_some() || hidden.contains(&way) || last.iter().any(further))
            {
                continue;
            }
            if c.spec.relay && fallback.is_some() && !ways.relay_first {
                // DDS works, if not perfectly: a relay is no improvement.
                continue;
            }
            let missing: Vec<Permission> = c
                .needs
                .iter()
                .filter(|n| {
                    let ahead = if **n == Permission::Relay {
                        RELAY_TRIAL_MS
                    } else {
                        0
                    };
                    !allowed(p, ahead).contains(n)
                })
                .copied()
                .collect();
            if !missing.is_empty() {
                for m in &missing {
                    let what = c
                        .actions
                        .iter()
                        .find(|a| a.permission() == *m)
                        .map(|a| a.describe())
                        .unwrap_or_else(|| m.explain().to_string());
                    if !needs.iter().any(|n| n.permission == Some(*m)) {
                        needs.push(Need {
                            permission: Some(*m),
                            what,
                        });
                    }
                }
                let detail = format!(
                    "needs permission: {}",
                    missing
                        .iter()
                        .map(|m| m.name())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                attempts.push(attempt(c, AttemptResult::NotAllowed, detail));
                continue;
            }
            let tried = attempts
                .iter()
                .filter(|a| a.result != AttemptResult::NotAllowed)
                .count();
            // Another transport was asked for meanwhile: what is left is not
            // wanted any more, and the report says what was tried.
            if self.cancelled() || i > 0 && self.still_wanted(p, c.spec.relay).is_err() {
                break;
            }
            if tried >= MAX_ATTEMPTS && !c.spec.relay {
                continue;
            }
            self.say(&format!("Trying {}", c.spec.describe()));
            let sub = format!("try-{i}");
            let r = self.attempt(at, &f, p, c, &sub);
            self.store.discard_env(&at.id, &sub);
            let (j, cs, d, a) = r?;
            attempts.push(a);
            last = cs.clone();
            if d.is_some() {
                last_flow = d.as_ref().map(Delivery::flow);
                last_d = d.clone();
            }
            if !j.state.works() {
                let gone = |c: &Cause| c.code == Code::GraphHidden && c.blocking;
                if !c.spec.relay && c.robot_change.is_none() && last.iter().any(gone) {
                    hidden.push(way);
                }
                continue;
            }
            if c.robot_change.is_some() {
                // Only a relay reaches its nodes as they run now.
                robot_must = c.robot_change.clone();
                continue;
            }
            if let Some(d) = d {
                best = Some((j, c.clone(), cs, d));
                break;
            }
        }

        if best.is_none()
            && ways.relay
            && !allowed(p, RELAY_TRIAL_MS).contains(&Permission::Relay)
            && last
                .iter()
                .any(|c| c.finding.as_deref() == Some(diagnose::ELSEWHERE))
            && !needs
                .iter()
                .any(|n| n.permission == Some(Permission::Relay))
        {
            needs.push(Need {
                permission: Some(Permission::Relay),
                what: Permission::Relay.explain().to_string(),
            });
        }

        let dur = || t0.elapsed().as_millis() as u64;
        if let Some((j, c, cs, d)) = best {
            // Verified: only now does it replace what was there.
            let changed = p.native.is_some() || p.verified.as_ref().is_some_and(|v| v.spec != c.spec)
                    // Two robots can have the same settings here.
                    || p.source_domain().is_some_and(|d| d != f.robot.effective_domain())
                    || p.source_container().is_some_and(|c| {
                        c != f.robot.container.as_ref().map(|x| x.name.as_str())
                    });
            let old = p.verified.as_ref().map(|v| v.spec.clone());
            if changed || p.made() != p.asked() {
                p.remember();
            }
            p.made = Some(p.asked());
            self.store.write_env(&at.id, "", &c.spec)?;
            p.native = None;
            p.verified = Some(Verified {
                spec: c.spec.clone(),
                at_ms: now_ms(),
                limits: c.limits.clone(),
                robot: c.spec.relay.then(|| c.robot_env(&f)).flatten(),
                robot_arch: c.spec.relay.then(|| arch(&f)).flatten(),
            });
            p.made_in = Some(container_name(&f));
            if p.commands() && !o.background {
                // A person connects, and nothing was uncertain.
                p.commands_for = Some(p.made_with());
                p.commands_host = at.host.clone();
                p.commands_ok = true;
            }
            // Only what a person just allowed is stored, never by the daemon
            // and never in place of an end they chose.
            if c.spec.relay && !o.background && o.allow.contains(&Permission::Relay) {
                let end = now_ms() + RELAY_GRANT_MS;
                let longer = p.policy.allow.contains(&Permission::Relay)
                    && p.policy
                        .until
                        .get(Permission::Relay.name())
                        .is_none_or(|t| *t > end);
                if !longer {
                    p.grant(Permission::Relay, Some(end));
                }
            }
            if mode.is_some() && !c.spec.relay {
                self.relay_ended(p)?;
            }
            let (granted, until) = (p.policy.granted(now_ms()), p.policy.until.clone());
            for a in &mut p.applied {
                if c.actions.contains(&a.action) && !a.committed {
                    a.committed = true;
                    let perm = a.action.permission();
                    a.until = until
                        .get(perm.name())
                        .copied()
                        .filter(|_| granted.contains(&perm));
                }
            }
            let mut now = diagnose::static_causes(&f, Some(&c.spec));
            now.extend(cs);
            let checks = diagnose::checks(&f, Some(&c.spec), &now, Some(&d));
            // Keep what was repaired, for the report; it no longer blocks.
            let mut causes = causes;
            causes.retain(|x| !now.iter().any(|n| n.code == x.code && n.side == x.side));
            causes.iter_mut().for_each(|c| c.blocking = false);
            causes.extend(now);
            let mut summary = j.summary;
            if !j.limits.is_empty() {
                summary = format!("{summary}; limits: {}", j.limits.join("; "));
            }
            if let Some(old) = old.filter(|x| x.domain != c.spec.domain) {
                self.forget_graph(&old);
            }
            if changed || !o.background {
                self.forget_graph(&c.spec);
            }
            let direct = !c.spec.relay;
            let out = Outcome {
                device: at.id.clone(),
                state: j.state,
                summary,
                causes,
                checks,
                attempts,
                needs: vec![],
                ends: Some(ends(&f, Some(&c.spec))),
                env_file: self.env_file(&at.id, true),
                flow: Some(d.flow()),
                restart: if c.spec.relay {
                    vec![]
                } else {
                    running(&f, &c.spec, &self.store.dir(&at.id)?)
                },
                environment: Some(c.spec),
                duration_ms: dur(),
            };
            return Ok(opened(out, relayed && direct));
        }

        if let Some(own) = fallback {
            return self
                .keep_own(at, p, &f, t0, causes, attempts, own)
                .map(|o| opened(o, relayed));
        }

        if mode.is_some() {
            let more = last_d.iter().flat_map(|d| diagnose::locators(&f, d));
            last.extend(more);
            last.extend(diagnose::competing_interfaces(&f));
        }
        let mut all = causes;
        for c in &last {
            if !all.iter().any(|x| x.code == c.code && x.side == c.side) {
                all.push(c.clone());
            }
        }
        let checks = diagnose::checks(&f, None, &all, None);
        let (state, summary) = if let Some(q) = &robot_must {
            self.offer_robot_env(at, p, q, &allowed(p, 0), &mut needs)?;
            if attempts
                .iter()
                .any(|a| a.result == AttemptResult::NotAllowed)
                && resort
            {
                needs.push(Need {
                    permission: Some(Permission::Relay),
                    what: Permission::Relay.explain().to_string(),
                });
            }
            (
                State::ActionRequired,
                format!("the network and this computer are ready, but {}'s running nodes cannot be reached with their current settings; start them with the environment below (LabLink restarts nothing)", at.id),
            )
        } else {
            let tried = attempts.iter().any(|a| a.result == AttemptResult::Failed);
            if last_d.is_some() {
                // Installed or fetched meanwhile: it did run here.
                all.retain(|c| c.code != Code::RosMissingHere);
            }
            if cfg!(target_os = "macos") && held_back(&f, &last) {
                needs.push(Need {
                    permission: None,
                    what: "If macOS asks whether LabLink may find devices on local networks, choose Allow, then connect again. Until you answer, macOS holds back the ROS that LabLink starts. The setting is in System Settings, Privacy & Security, Local Network.".into(),
                });
            }
            needs.extend(advice(&all));
            // What the last attempt still ran into says more than what the
            // user's own environment had wrong.
            let lead = last
                .iter()
                .find(|c| c.blocking && c.code != Code::NoDelivery)
                .or_else(|| all.iter().find(|c| c.blocking))
                .map(|c| c.summary.clone());
            // The path works; only a restart of the robot's nodes is left.
            let nodes = all
                .iter()
                .any(|c| c.code == Code::GraphHidden && c.blocking);
            let state = if needs.iter().any(|n| n.permission.is_some()) || !tried || nodes {
                State::ActionRequired
            } else {
                State::Failed
            };
            let lead = lead.unwrap_or_else(|| "no environment led to a verified connection".into());
            (state, lead)
        };
        let mut lead = summary;
        if relay && !relay_runs {
            let what = plan::relay_lacks(&f);
            if !ways.dds {
                lead = what.clone();
            }
            needs.push(Need {
                permission: None,
                what,
            });
        }
        if mode.is_some_and(|m| !m.allows_relay()) && plan::relay_possible(&all, true) {
            lead = format!(
                "{lead}; nothing else was used, because the transport is set to `{}`",
                p.requested.name()
            );
        }
        if mode.is_some_and(|m| !m.allows_relay()) && plan::relay_possible(&all, true) && relay_runs
        {
            needs.push(Need {
                permission: None,
                what: format!("Or carry topics through SSH, which works here: `lablink ros connect {} --mode relay --allow relay`. It is a relay, not DDS: topics, and only the services and actions you name with --call.", at.id),
            });
        }
        if p.requested.limited {
            lead = format!(
                "{lead}; native DDS was not used, because {}",
                p.limit_text()
            );
        } else if mode == Some(Mode::Auto)
            && needs
                .iter()
                .any(|n| n.permission == Some(Permission::Relay))
        {
            lead = format!(
                "{lead}; a relay through SSH may be the way around it, and that needs your permission: `lablink ros connect {} --mode auto --allow relay`",
                at.id
            );
        }
        let summary = lead;
        let env = p.verified.as_ref().map(|v| v.spec.clone());
        Ok(Outcome {
            device: at.id.clone(),
            state,
            summary,
            causes: all,
            checks,
            attempts,
            needs,
            ends: Some(ends(&f, env.as_ref())),
            env_file: self.env_file(&at.id, env.is_some()),
            flow: last_flow,
            restart: vec![],
            environment: env,
            duration_ms: dur(),
        })
    }

    /// A connection that the requested transport does not allow is put
    /// aside before anything else happens, and its relay has ended when this
    /// returns: whatever comes next, it is not carried on in secret.
    pub(super) fn leave(&self, at: &Located, p: &mut Profile) -> Result<(), EngineError> {
        if p.contradicts() {
            self.say("Putting the connection over another transport aside");
            let old = p.verified.as_ref().map(|v| v.spec.clone());
            p.remember();
            p.verified = None;
            p.native = None;
            p.flow = None;
            p.state = State::Unverified;
            p.summary = "the transport was changed".into();
            self.store.clear_env(&at.id)?;
            self.store.save(p)?;
            if let Some(old) = old {
                self.forget_graph(&old);
            }
        }
        if p.requested.mode.is_some_and(|m| !m.allows_relay()) {
            self.relay_ended(p)?;
        }
        Ok(())
    }

    /// Returns when no process of a relay for this connection is left, in
    /// this program or any other, and none can start: whoever runs one holds
    /// its lock, and asks the stored connection again once it has it.
    pub(super) fn relay_ended(&self, p: &Profile) -> Result<(), EngineError> {
        let ended = || -> Result<bool, EngineError> {
            // A daemon of an earlier version knows no lock, but reports.
            let up = self
                .store
                .relay_status(&p.device)
                .is_some_and(|s| s.is_up(&s.key, now_ms()));
            Ok(!up && self.store.relay_lock(&p.device)?.is_some())
        };
        // Saved first: from here on no relay may start for it.
        self.store.save(p)?;
        if ended()? {
            return Ok(());
        }
        self.say("Waiting for the relay to end");
        let t0 = Instant::now();
        while !ended()? {
            if t0.elapsed() > RELAY_START || self.cancelled() {
                return Err("the relay of this connection did not end, so nothing else was started: two ways to the robot at once could deliver a command twice".into());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(())
    }

    /// The transport can be changed for a device or for all while a connect
    /// runs, and what is asked for now is what counts.
    pub(super) fn still_wanted(&self, p: &Profile, relay: bool) -> Result<(), String> {
        let now = self.store.settings()?.requested(p);
        if crate::transport::permits(&now, relay) {
            return Ok(());
        }
        Err(format!(
            "the transport was set to `{}` meanwhile",
            now.name()
        ))
    }

    /// Test the user's own environment. `Err`: why it was not.
    #[allow(clippy::type_complexity)]
    pub(super) fn try_own(
        &self,
        f: &Facts,
        p: &Profile,
        causes: &[Cause],
        allowed: &[Permission],
    ) -> Result<(QueryEnv, Judged, Vec<Cause>, Option<Delivery>), String> {
        // Settings of this computer that exclude every message. All others
        // are tested: LabLink's reading of a configuration can be wrong.
        const CERTAIN: [Code; 6] = [
            Code::DomainMismatch,
            Code::DomainInvalid,
            Code::LocalhostOnly,
            Code::DiscoveryRange,
            Code::SharedMemoryOnly,
            Code::RmwNotInstalled,
        ];
        let fatal = plan::fatal(causes);
        // How each side names a discovery server is no proof of which one it
        // is, so that alone is tested.
        if let Some(c) = fatal.iter().find(|c| c.code != Code::DiscoveryServer) {
            return Err(format!("not tested: {}", c.summary));
        }
        if let Some(c) = causes
            .iter()
            .find(|c| c.blocking && c.side != Side::Robot && CERTAIN.contains(&c.code))
        {
            return Err(format!("not tested: {}", c.summary));
        }
        let q = own_env(f).ok_or("no ROS 2 environment of your own on this computer")?;
        q.validate()?;
        whole(&q, f)?;
        let robot = f.robot_env().ok_or("the robot's ROS cannot be tested")?;
        if f.robot_distro() != Some(q.distro.as_str()) {
            if plan::crashes_robot(&q.distro, &f.here.effective_rmw(), f.robot_distro()) {
                return Err("not tested: programs of your ROS 2 installation can crash the robot's Cyclone DDS nodes".into());
            }
            if !allowed.contains(&Permission::CrossDistro) {
                return Err("not tested: your ROS 2 distribution is not the robot's, and joining its domain needs the cross-distro permission".into());
            }
        }
        let (j, c, d) = self.test_own(f, &q, &robot, &p.watch, causes);
        Ok((q, j, c, d))
    }

    /// The user's own environment is the connection. Nothing is written but
    /// the record of it.
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    pub(super) fn keep_own(
        &self,
        at: &Located,
        p: &mut Profile,
        f: &Facts,
        t0: Instant,
        mut causes: Vec<Cause>,
        attempts: Vec<Attempt>,
        (env, j, found, d): (QueryEnv, Judged, Vec<Cause>, Option<Delivery>),
    ) -> Result<Outcome, EngineError> {
        let old = p.verified.as_ref().map(|v| v.spec.clone());
        if p.verified.is_some() || p.made() != p.asked() {
            p.remember();
        }
        p.made = Some(p.asked());
        let path = f.path.as_ref().ok_or("no network path")?;
        p.verified = None;
        p.made_in = Some(container_name(f));
        p.native = Some(Native {
            env,
            at_ms: now_ms(),
            interface: path.here_interface.clone(),
            address: path.here_address,
            limits: j.limits.clone(),
        });
        self.relay_ended(p)?;
        self.store.clear_env(&at.id)?;
        if let Some(old) = old {
            self.forget_graph(&old);
        }
        causes.iter_mut().for_each(|c| c.blocking = false);
        causes.extend(found);
        let checks = diagnose::checks(f, None, &causes, d.as_ref());
        // A firewall rule lets the user's own programs through as well: it
        // stays, and it is not passed over.
        let rests: Vec<String> = p
            .applied
            .iter()
            .filter(|a| !a.action.on_robot())
            .map(|a| a.action.describe())
            .collect();
        let mut summary = format!(
            "your own ROS environment reaches {} in both directions; {}",
            at.id,
            if rests.is_empty() {
                "LabLink changed nothing".into()
            } else {
                format!("it needs what you allowed before: {}", rests.join("; "))
            }
        );
        if !j.limits.is_empty() {
            summary = format!("{summary}; limits: {}", j.limits.join("; "));
        }
        Ok(Outcome {
            device: at.id.clone(),
            state: j.state,
            summary,
            causes,
            checks,
            attempts,
            needs: vec![],
            ends: Some(ends(f, None)),
            environment: None,
            env_file: None,
            flow: d.as_ref().map(Delivery::flow),
            restart: vec![],
            duration_ms: t0.elapsed().as_millis() as u64,
        })
    }
}
