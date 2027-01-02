//! Host/robot observation, ROS source inspection, and probe delivery.

use super::*;

impl Engine<'_> {
    // ---- observe -----------------------------------------------------------

    /// Both machines and the network between them. Reads only; the network
    /// test sends a few UDP datagrams of its own.
    pub fn facts(&self, at: &Located) -> Result<Facts, RemoteError> {
        self.facts_as(at, As::Found)
    }

    /// `whose`: the environment of this computer that is judged.
    pub(super) fn facts_as(&self, at: &Located, whose: As) -> Result<Facts, RemoteError> {
        self.facts_with(at, whose, true)
    }

    /// `probe_net`: when false (explicit `--mode relay`), skips WAN UDP/multicast
    /// discovery probes and inspects both ends in parallel while preserving
    /// SSH host-key verification and full ROS environment inspection.
    pub(super) fn facts_with(
        &self,
        at: &Located,
        whose: As,
        probe_net: bool,
    ) -> Result<Facts, RemoteError> {
        self.say("Reading the ROS setup of both machines");
        self.robot.enter(None);
        let known = self.store.load(&at.id).ok().flatten();
        let bound = known.as_ref().is_some_and(Profile::commands);
        let made = known.as_ref().map(Profile::made_with).unwrap_or_default();
        let made_with = made.domain;
        let want = known.map(|p| p.target()).unwrap_or_default();
        let source = |back| {
            let read = |want: &crate::store::Chosen| {
                self.robot.enter(None);
                let host =
                    inspect::inspect_source(self.robot, &at.id, back, INSPECT_LIMIT, want.domain)?;
                self.source(at, want, host, back, bound)
            };
            // One that only receives stays in its container while that runs;
            // by itself LabLink does not leave it.
            let inside = made.container.clone().filter(|c| {
                want.is_empty() && !bound && (self.unattended || c != crate::store::HOST)
            });
            let found = match inside {
                Some(c) => {
                    let stay = crate::store::Chosen {
                        container: Some(c),
                        domain: None,
                    };
                    match read(&stay) {
                        Err(RemoteError::Failed(_)) if !self.unattended => read(&want)?,
                        r => r?,
                    }
                }
                None => read(&want)?,
            };
            // It stays with its robot for as long as that runs. By itself it
            // follows only where nothing else can be meant: that domain is
            // gone, and there is one other.
            // The old domain says nothing about another container, and with
            // something to send a domain that nobody named is asked for.
            let stay = made_with.filter(|d| {
                let there = found.domains_in_use();
                !bound
                    && want.is_empty()
                    && *d != found.effective_domain()
                    && (there.contains(d) || self.unattended && there.len() != 1)
            });
            match stay {
                Some(d) => read(&crate::store::Chosen {
                    domain: Some(d),
                    container: want.container.clone().or(match &found.container {
                        Some(c) => Some(c.name.clone()),
                        None => Some(crate::store::HOST.into()),
                    }),
                }),
                None => Ok(found),
            }
        };
        let (here, robot) = if probe_net {
            let here =
                inspect::inspect_as(self.here, "this computer", at.ip, INSPECT_LIMIT, whose)?;
            let back = here.peer_route.as_ref().map(|(_, a)| *a);
            (here, source(back)?)
        } else {
            std::thread::scope(|s| {
                let h = s.spawn(|| {
                    inspect::inspect_as(self.here, "this computer", at.ip, INSPECT_LIMIT, whose)
                });
                let r = source(None);
                let here = h.join().unwrap_or_else(|_| {
                    Err(RemoteError::Failed(
                        "local inspection thread panicked".into(),
                    ))
                })?;
                let robot = r?;
                Ok::<_, RemoteError>((here, robot))
            })?
        };
        // A container with a network of its own is reached like a machine
        // behind a gateway: through the session, not by DDS.
        let via_gateway =
            at.via_gateway || robot.container.as_ref().is_some_and(|c| !c.host_network);
        let paths = if via_gateway {
            vec![]
        } else {
            diagnose::paths(&here, &robot, at.ip)
        };
        let mut f = Facts {
            device: at.id.clone(),
            path: paths.first().cloned(),
            here,
            robot,
            robot_ip: at.ip,
            via_gateway,
            net: None,
            net_error: None,
            // The unit tests simulate the network: not this Mac's permission.
            local_network_denied: probe_net
                && !cfg!(test)
                && lablink_platform::local_network_denied(),
        };
        if !probe_net {
            return Ok(f);
        }
        if !f.here.host.python3 || !f.robot.host.python3 {
            f.net_error = Some("python3 is missing on one of the machines".into());
            return Ok(f);
        }
        self.say("Testing unicast, multicast and large datagrams between them");
        let domain = f.robot.effective_domain();
        for p in &paths {
            match probe::run_net(
                self.here,
                self.robot,
                &at.id,
                p.here_address,
                p.robot_address,
                domain,
            ) {
                Ok(n) => {
                    let works = n.unicast();
                    if works || f.net.is_none() {
                        f.path = Some(p.clone());
                        f.net = Some(n);
                    }
                    if works {
                        break;
                    }
                }
                Err(ProbeError::Remote(e @ RemoteError::Mismatch(_))) => return Err(e),
                Err(e) => f.net_error = Some(e.to_string()),
            }
        }
        Ok(f)
    }

    /// The ROS system on that machine that is meant: its own, or one in a
    /// container there. From then on the engine works inside.
    pub(super) fn source(
        &self,
        at: &Located,
        want: &crate::store::Chosen,
        host: inspect::Inspection,
        back: Option<Ipv4Addr>,
        all: bool,
    ) -> Result<inspect::Inspection, RemoteError> {
        let nodes = host.effective_source == crate::env::EnvSource::RunningNodes;
        let usable = host
            .distro
            .as_ref()
            .is_some_and(|d| host.distros.iter().any(|x| x.name == *d));
        let itself = want.container.as_deref() == Some(crate::store::HOST);
        if itself && !all {
            return Ok(host);
        }
        // `all`: something may be sent, so other systems there matter.
        if want.container.is_none() && nodes && usable && !all {
            return Ok(host);
        }
        let out = self
            .robot
            .run(&at.id, crate::script::CONTAINERS, INSPECT_LIMIT)?;
        let (found, contained, unseen) = inspect::parse_containers(&out);
        let mut host = host;
        host.contained = contained;
        host.unseen = unseen;
        host.containers = found.clone();
        if itself {
            return Ok(host);
        }
        let chosen = match &want.container {
            Some(n) => match found.iter().filter(|c| c.container.name == *n).count() {
                1 => found.iter().find(|c| c.container.name == *n),
                2.. => {
                    return Err(RemoteError::Failed(format!(
                        "both docker and podman have a container '{n}' on {}: LabLink cannot tell which is meant",
                        at.id
                    )))
                }
                0 => {
                    return Err(RemoteError::Failed(format!(
                        "no running container '{n}' with ROS 2 on {}{}; `--container auto` lets LabLink look for the right one, `--container none` takes the computer's own ROS",
                        at.id,
                        match found.is_empty() {
                            true => String::new(),
                            false => format!(
                                " (there are {})",
                                found.iter().map(|c| c.container.name.as_str()).collect::<Vec<_>>().join(", ")
                            ),
                        }
                    )))
                }
            },
            None if nodes && usable => None,
            None => {
                let mut busy: Vec<_> = found.iter().filter(|c| c.nodes > 0).collect();
                if busy.is_empty() {
                    busy = found.iter().filter(|c| c.programs > 0).collect();
                }
                match (&busy[..], &found[..]) {
                    ([one], _) => Some(*one),
                    // Nothing says which: the machine's own ROS, if any.
                    ([], [one]) if !usable => Some(one),
                    _ => None,
                }
            }
        };
        let Some(c) = chosen.map(|c| c.container.clone()) else {
            return Ok(host);
        };
        self.say(&format!(
            "Reading the ROS setup in the container {}",
            c.name
        ));
        self.robot.enter(Some(&c));
        // The computer's own programs, seen by their ports: they are not the
        // container's, which has a network of its own.
        let beside = !c.host_network && host.own_domains();
        let mut ins =
            inspect::inspect_source(self.robot, &at.id, back, INSPECT_LIMIT, want.domain)?;
        if c.host_network {
            // The same network, and the machine has the tools to describe it.
            ins.links = host.links;
            ins.addresses = host.addresses;
            ins.routes = host.routes;
            ins.multicast_route = host.multicast_route;
            ins.ip_tool = host.ip_tool;
            ins.firewall = host.firewall;
            ins.udp_buffer = host.udp_buffer;
            ins.peer_route = host.peer_route;
        }
        ins.containers = host.containers;
        ins.contained = host.contained;
        ins.unseen = host.unseen;
        ins.container = Some(c);
        ins.beside = beside;
        Ok(ins)
    }

    pub(super) fn containers(&self, distro: &str) -> Containers {
        let list: Vec<String> = plan::known_images(distro)
            .into_iter()
            .map(|(i, _)| i)
            .filter(|i| crate::spec::valid_image(i))
            .collect();
        let s = format!(
            "for e in docker podman; do command -v $e >/dev/null 2>&1 || continue\ntimeout 10 $e version >/dev/null 2>&1 || continue\necho \"engine=$e\"\nfor i in {}; do timeout 10 $e image inspect \"$i\" >/dev/null 2>&1 && echo \"image=$i\"; done\nbreak\ndone\n",
            list.join(" ")
        );
        let mut c = Containers {
            managed: self.here.managed_prefix(distro),
            ..Containers::default()
        };
        // Where LabLink brings ROS itself, an engine runs in a virtual machine
        // whose network is not this computer's.
        if c.managed.is_some() {
            return c;
        }
        for l in self
            .here
            .run("", &s, Duration::from_secs(70))
            .unwrap_or_default()
            .lines()
        {
            if let Some(e) = l.strip_prefix("engine=") {
                c.engine = Some(e.to_string());
            } else if let Some(i) = l.strip_prefix("image=") {
                c.images.push(i.to_string());
            }
        }
        c
    }

    /// Exchange messages. That the robot's own data does not arrive is said
    /// only after a second, longer look.
    pub(super) fn deliver(
        &self,
        f: &Facts,
        here: HereEnv,
        robot: &QueryEnv,
        watch: &[String],
        settle: f32,
    ) -> Result<Delivery, ProbeError> {
        let once = |live_s| {
            let here = match &here {
                HereEnv::Managed(s, d) => HereEnv::Managed(s, d),
                HereEnv::AsIs(q) => HereEnv::AsIs(q),
            };
            self.deliver_once(f, here, robot, watch, settle, live_s)
        };
        let d = once(probe::LIVE_S)?;
        if !(d.both_ways() && d.suspect()) {
            return Ok(d);
        }
        self.say("Test messages pass; waiting for the robot's own topics");
        Ok(once(probe::LIVE_LONG_S)
            .ok()
            .filter(Delivery::both_ways)
            .unwrap_or(d))
    }

    pub(super) fn deliver_once(
        &self,
        f: &Facts,
        here: HereEnv,
        robot: &QueryEnv,
        watch: &[String],
        settle: f32,
        live_s: u32,
    ) -> Result<Delivery, ProbeError> {
        let own = |i: &inspect::Inspection| i.addresses.iter().map(|a| a.net.addr()).collect();
        let p = DeliveryPlan {
            domain: f.robot.effective_domain(),
            addresses: [own(&f.here), own(&f.robot)],
            settle,
            live_s,
            device: &f.device,
            here,
            robot,
            watch,
            send: &self
                .store
                .load(&f.device)
                .ok()
                .flatten()
                .map(|p| p.send)
                .unwrap_or_default(),
            expected: f
                .robot
                .processes
                .iter()
                .filter(|p| p.is_node())
                .filter_map(|p| p.node.clone())
                .collect(),
        };
        probe::run_delivery(self.here, self.robot, &p)
    }

    /// The definitions of the message types in use, on both machines.
    pub(super) fn definitions(
        &self,
        f: &Facts,
        here: (&QueryEnv, Option<(&EnvSpec, &Path)>),
        d: &Delivery,
    ) -> Option<(MsgDefs, MsgDefs)> {
        let mut types: Vec<String> = d
            .robot
            .topics
            .iter()
            .chain(&d.here.topics)
            .flat_map(|t| t.types.iter().cloned())
            .collect();
        types.sort();
        types.dedup();
        if types.is_empty() {
            return None;
        }
        let a = probe::msgdefs_script(here.0, &types, &[]).ok()?;
        let a = match here.1 {
            Some((spec, dir)) => {
                spec.wrap(dir, &a, &format!("lablink-ros-types-{}", probe::token()))
            }
            None => a,
        };
        let prefixes: Vec<String> = f
            .robot
            .processes
            .iter()
            .flat_map(|p| p.env.prefixes())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        let b = probe::msgdefs_script(&f.robot_env()?, &types, &prefixes).ok()?;
        let t = Duration::from_secs(30);
        let a = probe::parse_msgdefs(self.here.run("", &a, t)).ok()?;
        let b = probe::parse_msgdefs(self.robot.run(&f.device, &b, t)).ok()?;
        Some((a, b))
    }
}
