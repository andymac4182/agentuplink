//! Read-only health observations for one supervised backend generation.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Monitor {
    Ready,
    Confirming,
    Draining,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Observation {
    Working,
    ProbeFailed,
    Exited,
}

/// A failed read gets one confirmation. Once retired, a generation cannot
/// resume service. A new negotiation starts its own monitor.
pub(super) const fn observe(state: Monitor, event: Observation) -> Monitor {
    match (state, event) {
        (Monitor::Draining, _) | (_, Observation::Exited) => Monitor::Draining,
        (_, Observation::Working) => Monitor::Ready,
        (Monitor::Ready, Observation::ProbeFailed) => Monitor::Confirming,
        (Monitor::Confirming, Observation::ProbeFailed) => Monitor::Draining,
    }
}

#[cfg(test)]
mod tests {
    use super::{Monitor::*, Observation::*, observe};

    #[test]
    fn every_health_transition() {
        for (before, after) in [
            (Ready, [Ready, Confirming, Draining]),
            (Confirming, [Ready, Draining, Draining]),
            (Draining, [Draining, Draining, Draining]),
        ] {
            assert_eq!(
                [Working, ProbeFailed, Exited].map(|event| observe(before, event)),
                after
            );
        }
    }
}
