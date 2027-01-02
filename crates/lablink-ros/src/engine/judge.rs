//! Pure diagnosis judgment, candidate ordering, and outcome builders.

use super::*;

pub(super) fn arch(f: &Facts) -> Option<String> {
    Some(f.robot.host.arch.clone()).filter(|a| !a.is_empty())
}

pub(super) fn ends(f: &Facts, spec: Option<&EnvSpec>) -> Ends {
    let end = |i: &inspect::Inspection| End {
        distro: i.distro.clone(),
        rmw: i.effective_rmw(),
        nodes: i.processes.iter().filter(|p| p.is_node()).count() as u32,
        isolated: false,
    };
    let mut here = end(&f.here);
    if let Some(s) = spec {
        here.distro = Some(s.distro.clone());
        here.rmw = s.rmw.clone();
        here.isolated = !s.runtime.is_here();
    }
    Ends {
        here,
        robot: end(&f.robot),
        path: f.path.clone(),
        domain: f.robot.effective_domain(),
    }
}

/// `q` is all of the user's environment. Tested without a part of it, the
/// result would be about another one.
pub(super) fn whole(q: &QueryEnv, f: &Facts) -> Result<(), String> {
    let lost = q.left_out(&f.here.effective);
    if lost.is_empty() {
        return Ok(());
    }
    Err(format!(
        "not tested: LabLink cannot use your setting of {} (a path with spaces, or ROS security?), and a test without it would say nothing about your environment",
        lost.join(", ")
    ))
}

/// The user's own ROS environment on this computer, when it has one.
pub(super) fn own_env(f: &Facts) -> Option<QueryEnv> {
    let d = f
        .here
        .distro
        .as_deref()
        .filter(|d| f.here.distros.iter().any(|x| x.name == *d))?;
    let mut q = QueryEnv::from_env(d, &f.here.effective);
    q.root = f
        .here
        .distros
        .iter()
        .find(|x| x.name == d)
        .and_then(|x| x.prefix.clone());
    q.setup = f.here.installation().and_then(|x| x.setup.clone());
    q.super_client = f
        .here
        .effective
        .get("ROS_SUPER_CLIENT")
        .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");
    // Their own message packages, from their workspaces.
    q.prefixes = f.here.effective.prefixes();
    q.prefixes
        .retain(|p| !p.starts_with("/opt/ros/") && Some(p) != q.root.as_ref());
    Some(q)
}

pub(super) fn own_attempt(result: AttemptResult, detail: String) -> Attempt {
    Attempt {
        environment: "your own ROS environment, as it is".into(),
        fixes: vec![],
        result,
        detail,
        rolled_back: vec![],
    }
}

/// ROS programs of the user that run here with other settings than `spec`.
/// A DDS configuration is read once, at the start.
pub(super) fn running(f: &Facts, spec: &EnvSpec, dir: &Path) -> Vec<Running> {
    let want = spec.query_env(dir);
    let mut out: Vec<Running> = f
        .here
        .processes
        .iter()
        .filter(|p| p.is_node())
        .filter_map(|p| {
            let d = p.env.distro().unwrap_or(&spec.distro);
            let has = QueryEnv::from_env(d, &p.env);
            let rmw = has
                .rmw
                .clone()
                .unwrap_or_else(|| crate::env::default_rmw(Some(d)).into());
            let mut differs = vec![];
            for (what, differ) in [
                ("distribution", d != spec.distro),
                ("domain", has.domain.unwrap_or(0) != spec.domain),
                ("middleware", rmw != spec.rmw),
                (
                    "DDS configuration",
                    has.cyclone_uri != want.cyclone_uri
                        || has.fastdds_profile != want.fastdds_profile
                        || has.discovery_server != want.discovery_server,
                ),
            ] {
                if differ {
                    differs.push(what.to_string());
                }
            }
            (!differs.is_empty()).then(|| Running {
                pid: p.pid,
                name: p.node.clone().unwrap_or_else(|| p.comm.clone()),
                differs,
            })
        })
        .collect();
    out.truncate(50);
    out
}

pub(super) fn attempt(c: &Candidate, result: AttemptResult, detail: String) -> Attempt {
    Attempt {
        environment: c.spec.describe(),
        fixes: c.fixes.clone(),
        result,
        detail,
        rolled_back: vec![],
    }
}

/// The last verified way to connect goes first, adapted to today's
/// addresses: the candidates are always built from current facts.
pub(super) fn remembered_first(list: &mut [Candidate], old: &EnvSpec) {
    list.sort_by_key(|c| {
        !(c.spec.distro == old.distro
            && c.spec.runtime == old.runtime
            && c.spec.rmw == old.rmw
            && c.spec.multicast == old.multicast
            && c.spec.relay == old.relay)
    });
}

/// Causes that make a working connection a limited one.
pub(super) fn limits_connection(c: &Cause) -> bool {
    matches!(
        c.code,
        Code::FragmentsLost
            | Code::LargeMessagesLost
            | Code::GraphHidden
            | Code::GraphBroken
            | Code::DistroMismatch
            | Code::RmwMismatch
            | Code::SharedDomain
            | Code::TypeDefinitionMismatch
            | Code::MissingMessageType
            | Code::TopicNotPublished
            | Code::TopicSilent
            | Code::QosIncompatible
            | Code::TypeNameMismatch
    )
}

/// The robot's nodes publish, but none of it is offered here.
pub(super) fn topics_missing(f: &Facts, d: &Delivery, send: &[String]) -> Option<Cause> {
    let theirs: Vec<&str> = d
        .robot
        .topics
        .iter()
        .filter(|t| !["/rosout", "/parameter_events"].contains(&t.name.as_str()))
        // Hidden ones, those of actions above all, are not offered.
        .filter(|t| !t.name.contains("/_"))
        .filter(|t| !send.contains(&t.name))
        .filter(|t| t.pubs.iter().any(|p| !p.node.contains("/_lablink_")))
        .map(|t| t.name.as_str())
        .collect();
    let seen = theirs
        .iter()
        .any(|n| d.here.topics.iter().any(|t| t.name == *n));
    (!theirs.is_empty() && !seen).then(|| Cause {
        code: Code::GraphHidden,
        side: Side::Between,
        blocking: true,
        summary: format!(
            "test messages pass the relay, but none of {}'s topics is offered here",
            f.device
        ),
        evidence: theirs.iter().take(6).map(|t| t.to_string()).collect(),
        hint: None,
        finding: None,
    })
}

/// The state a delivery probe proves. `causes`: what the probe found.
pub(super) fn judge(
    f: &Facts,
    spec: &EnvSpec,
    d: Option<&Delivery>,
    causes: &[Cause],
    indexed: bool,
    limits: &[String],
) -> Judged {
    let Some(d) = d.filter(|d| d.both_ways()) else {
        return broken(causes, "no message passed in both directions");
    };
    if causes.iter().any(|c| c.blocking) {
        return broken(causes, "");
    }
    let mut limits = limits.to_vec();
    if indexed && d.graph_visible().is_none() {
        // The probe listened on a well-known port, nodes will not: only
        // seeing nodes themselves shows that they are reachable.
        limits.push("the robot runs no ROS nodes yet; without multicast, its nodes are found only after LabLink checks again once they run".into());
    }
    if !spec.relay
        && d.graph_visible().is_none()
        && f.robot.processes.iter().any(|p| p.is_node())
        && !indexed
    {
        limits.push("the robot runs ROS nodes, but their names could not be read, so it is not known whether they are visible here".into());
    }
    limits.extend(
        causes
            .iter()
            .filter(|c| limits_connection(c))
            .map(|c| c.summary.clone()),
    );
    limits.dedup();
    let nodes = d.robot.real_nodes().len().max(d.expected.len());
    Judged {
        state: if limits.is_empty() {
            State::Connected
        } else {
            State::Limited
        },
        limits,
        summary: format!(
            "messages pass in both directions to {} ({}; {nodes} robot node(s)); {}",
            f.device,
            spec.describe(),
            d.live().describe()
        ),
    }
}

pub(super) fn broken(causes: &[Cause], fallback: &str) -> Judged {
    let lead = causes.iter().find(|c| c.blocking);
    Judged {
        state: State::Failed,
        limits: vec![],
        summary: lead
            .map(|c| c.summary.clone())
            .unwrap_or_else(|| fallback.to_string()),
    }
}

/// The network lets the small probes through in both directions and ROS not:
/// on macOS that is what an unanswered question about the local network looks
/// like. No program can ask whether one is open.
pub(super) fn held_back(f: &Facts, last: &[Cause]) -> bool {
    f.path.as_ref().is_some_and(|p| p.kind == PathKind::Lan)
        && f.net.as_ref().is_some_and(|n| n.unicast())
        && last.iter().any(|c| {
            matches!(
                c.code,
                Code::NoDelivery | Code::OneWayDelivery | Code::GraphHidden
            )
        })
}

/// What a person can do about the blocking causes.
pub(super) fn advice(causes: &[Cause]) -> Vec<Need> {
    causes
        .iter()
        .filter(|c| c.blocking && c.side != Side::Here || c.code == Code::FirewallHere)
        .filter_map(|c| c.hint.clone())
        .map(|what| Need {
            permission: None,
            what,
        })
        .collect()
}

/// A limit that no permitted way can keep: nothing was tried.
pub(super) fn refused(p: &Profile, at: &Located, t0: Instant) -> Outcome {
    Outcome {
        state: State::ActionRequired,
        summary: format!(
            "nothing was connected: the transport is set to `{}`, but {}",
            p.requested.name(),
            p.limit_text()
        ),
        ..unreachable(p, at, &RemoteError::Failed(String::new()), t0)
    }
}

/// Something may be sent, and it is not certain to whom. Before anything is
/// looked at: what is stored says so. Changes the profile only to answer what a
/// person says by connecting.
pub(super) fn withheld(p: &mut Profile, at: &Located, background: bool) -> Option<String> {
    if !p.commands() {
        return None;
    }
    let what: Vec<&str> = p.send.iter().chain(&p.call).map(String::as_str).collect();
    let what = what.join(", ");
    let again = format!("name it again with `lablink ros connect {} --send TOPIC` (or `--call NAME`), or give it up with `--send none --call none`", at.id);
    if background {
        // By itself LabLink never decides where commands go.
        return (!p.established() || p.conflict() || !crate::same_host(&p.commands_host, &at.host)).then(|| format!("what may be sent ({what}) waits until you connect: it is not established for which ROS system it is"));
    }
    if at.host.is_empty() {
        return Some(format!("the host key of {} cannot be read, so it is not certain that it is the computer that what may be sent ({what}) is for", at.id));
    }
    if p.commands_for.is_none() {
        // Made by a version that did not note it: from here on this choice.
        p.commands_for = Some(p.source.clone());
        p.commands_host = at.host.clone();
    }
    if !crate::same_host(&p.commands_host, &at.host) {
        return Some(format!("{} has another host key than the computer that what may be sent ({what}) was permitted for; {again}", at.id));
    }
    p.conflict().then(|| {
        let c = p.target();
        format!("what may be sent ({what}) was permitted for {}, and another ROS system is chosen now; {again}", c.describe())
    })
}

/// Nothing was connected, and a person has to say something.
pub(super) struct ActionNeeded(String);

impl From<String> for ActionNeeded {
    fn from(s: String) -> Self {
        ActionNeeded(s)
    }
}

impl ActionNeeded {
    pub(super) fn outcome(self, p: &Profile, at: &Located, t0: Instant) -> Outcome {
        Outcome {
            state: State::ActionRequired,
            summary: match p.established() && crate::same_host(&p.commands_host, &at.host) {
                true => format!(
                    "nothing was changed, the connection to {} stays: {}",
                    p.target().describe(),
                    self.0
                ),
                false => format!("nothing was connected: {}", self.0),
            },
            needs: vec![Need {
                permission: None,
                what: self.0,
            }],
            ..unreachable(p, at, &RemoteError::Failed(String::new()), t0)
        }
    }
}

/// Several ROS systems run on that computer, or may run there, and it was not
/// said which one is meant.
pub(super) fn ambiguous(
    p: &Profile,
    at: &Located,
    f: &Facts,
    there: String,
    t0: Instant,
) -> Outcome {
    let causes = diagnose::static_causes(f, None);
    Outcome {
        causes: causes
            .into_iter()
            .filter(|c| c.code == Code::NodesDisagree && c.side == Side::Robot)
            .collect(),
        ..ActionNeeded(format!(
            "on {0} {there}, and what you permitted to be sent could reach the wrong one; choose with `lablink ros connect {0} --domain N` and `--container NAME` (`none`: the computer's own ROS), together with `--send` or `--call`, in the app under Advanced connection settings",
            at.id
        ))
        .outcome(p, at, t0)
    }
}

/// The container the ROS system there runs in, or [`crate::store::HOST`].
pub(super) fn container_name(f: &Facts) -> String {
    let c = f.robot.container.as_ref();
    c.map_or(crate::store::HOST, |c| &c.name).to_string()
}

/// A relay gave way to DDS because a person connected again: what that means
/// for commands is said, not left to be found out.
pub(super) fn opened(mut o: Outcome, was_relay: bool) -> Outcome {
    if was_relay && o.state.works() {
        o.summary.push_str("; this replaces the relay, and unlike it does not limit what ROS programs here send to the robot (`--mode relay` keeps the relay)");
    }
    o
}

pub(super) fn unreachable(p: &Profile, at: &Located, e: &RemoteError, t0: Instant) -> Outcome {
    let state = match e {
        RemoteError::Mismatch(_) => State::IdentityMismatch,
        _ => State::Unreachable,
    };
    Outcome {
        device: at.id.clone(),
        state,
        summary: format!("ROS was not evaluated: {e}"),
        causes: vec![],
        checks: vec![],
        attempts: vec![],
        needs: vec![],
        ends: p.ends.clone(),
        environment: p.verified.as_ref().map(|v| v.spec.clone()),
        env_file: None,
        flow: None,
        restart: vec![],
        duration_ms: t0.elapsed().as_millis() as u64,
    }
}
