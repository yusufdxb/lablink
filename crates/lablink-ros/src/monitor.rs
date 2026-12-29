//! When the daemon looks at a connection again. Pure: the daemon supplies
//! the events and the clock.
//!
//! Only connections that were verified once are watched. A full check runs
//! at a slow interval, soon after something relevant changed, and after a
//! failure at growing distances for a bounded number of times. Then it
//! stops until the next change or the user.

use crate::store::{Profile, Retry};

/// Seconds before each retry after a failure.
const RETRY_S: [u64; 5] = [30, 60, 120, 240, 480];
/// Events never start checks closer together than this.
const MIN_GAP_MS: u64 = 20_000;
/// Discovery ports read from running nodes change when those restart, and
/// a relay does not notice that they moved to another domain.
const PORTS_INTERVAL_S: u64 = 120;

/// Why a check starts now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Changed,
    Periodic,
    Retry,
    /// A relay runs, but the robot offers nothing any more.
    Silent,
}

impl Reason {
    pub fn label(self) -> &'static str {
        match self {
            Reason::Changed => "the network or the robot's address changed",
            Reason::Periodic => "periodic verification",
            Reason::Retry => "retry after a failure",
            Reason::Silent => "the robot's topics disappeared",
        }
    }
}

/// `ready`: the device is identified and its SSH login works. `changed`:
/// its address, its availability or this computer's networks changed since
/// the last check.
pub fn due(p: &Profile, ready: bool, changed: bool, now: u64) -> Option<Reason> {
    // One the requested transport does not allow waits for a person.
    let kept = (p.verified.is_some() || p.native.is_some()) && !p.contradicts();
    if !(kept && p.policy.monitor && ready) {
        return None;
    }
    let often = p
        .verified
        .as_ref()
        .is_some_and(|v| !v.spec.robot_ports.is_empty() || v.spec.relay);
    let since = now.saturating_sub(p.checked_ms.unwrap_or(0));
    if changed {
        return (since >= MIN_GAP_MS).then_some(Reason::Changed);
    }
    if p.state.works() {
        let s = if !often {
            p.policy.verify_interval_s
        } else {
            p.policy.verify_interval_s.min(PORTS_INTERVAL_S)
        };
        return (since >= s * 1000).then_some(Reason::Periodic);
    }
    match p.retry.next_ms {
        Some(t) => (now >= t).then_some(Reason::Retry),
        // Failed outside the daemon (a `ros check`): start the retries.
        None => (p.retry.failures == 0 && since >= RETRY_S[0] * 1000).then_some(Reason::Retry),
    }
}

/// The retry state after another failure.
pub fn after_failure(r: &Retry, now: u64) -> Retry {
    let failures = r.failures + 1;
    Retry {
        failures,
        next_ms: RETRY_S.get(failures as usize - 1).map(|s| now + s * 1000),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{State, Verified};

    fn profile(state: State) -> Profile {
        let mut p = Profile::new("lab/orin");
        let mut spec = crate::spec::tests::spec();
        spec.robot_ports.clear();
        p.verified = Some(Verified {
            spec,
            at_ms: 0,
            limits: vec![],
            robot: None,
            robot_arch: None,
        });
        p.state = state;
        p.checked_ms = Some(1_000_000);
        p
    }

    #[test]
    fn working_connections_are_checked_rarely_and_after_changes() {
        let mut p = profile(State::Connected);
        let t = |s: u64| 1_000_000 + s * 1000;
        assert_eq!(due(&p, true, false, t(599)), None);
        assert_eq!(due(&p, true, false, t(600)), Some(Reason::Periodic));
        assert_eq!(due(&p, true, true, t(25)), Some(Reason::Changed));
        assert_eq!(due(&p, true, true, t(5)), None, "not in bursts");
        assert_eq!(due(&p, false, true, t(9999)), None, "robot is not there");
        p.verified.as_mut().unwrap().spec.robot_ports = vec![40000];
        assert_eq!(due(&p, true, false, t(120)), Some(Reason::Periodic));
        p.policy.monitor = false;
        assert_eq!(due(&p, true, true, t(9999)), None);
        p.policy.monitor = true;
        p.verified = None;
        assert_eq!(due(&p, true, true, t(9999)), None, "never worked");
    }

    #[test]
    fn retries_grow_and_end() {
        let mut p = profile(State::Failed);
        let mut now = 1_000_000;
        let mut gaps = vec![];
        loop {
            p.retry = after_failure(&p.retry, now);
            let Some(next) = p.retry.next_ms else { break };
            assert_eq!(due(&p, true, false, next - 1), None);
            assert_eq!(due(&p, true, false, next), Some(Reason::Retry));
            gaps.push((next - now) / 1000);
            now = next;
        }
        assert_eq!(gaps, RETRY_S);
        assert_eq!(due(&p, true, false, now + 86_400_000), None, "bounded");
        p.checked_ms = Some(now);
        assert_eq!(
            due(&p, true, true, now + 86_400_000),
            Some(Reason::Changed),
            "a change starts again"
        );
    }
}
