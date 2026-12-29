extern crate self as tunnel_cua;

pub mod capability {
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct ProbeEvidence(pub u8);
}

pub mod outcome {
    #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
    pub struct FailureCode(pub u8);

    #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
    pub struct NotDispatched(pub u8);
}

#[path = "../../../crates/tunnel-cua-export/src/health/verdict.rs"]
mod verdict;

use capability::ProbeEvidence;
use outcome::{FailureCode, NotDispatched};
use verdict::{Health, Unhealthy};

#[kani::proof]
fn only_a_working_verdict_permits_dispatch_and_carries_evidence() {
    let kind: u8 = kani::any();
    let evidence: u8 = kani::any();
    kani::assume(kind < 8);
    let health = match kind {
        0 => Health::NotStarted,
        1 => Health::Started,
        2 => Health::Working(ProbeEvidence(evidence)),
        3 => Health::Exited,
        4 => Health::Unhealthy(Unhealthy::ProbeNotDispatched(NotDispatched(evidence))),
        5 => Health::Unhealthy(Unhealthy::ProbeFailed(FailureCode(evidence))),
        6 => Health::Unhealthy(Unhealthy::ProbeUnknown),
        _ => Health::Unhealthy(Unhealthy::NotAProbe),
    };
    assert_eq!(health.permits_dispatch(), kind == 2);
    assert_eq!(health.process_is_running(), !matches!(kind, 0 | 3));
    assert_eq!(
        health.evidence().map(|found| found.0),
        (kind == 2).then_some(evidence)
    );

    kani::cover!(health.permits_dispatch() && health.process_is_running());
    kani::cover!(kind == 1 && !health.permits_dispatch() && health.process_is_running());
    kani::cover!(kind == 6 && !health.permits_dispatch() && health.process_is_running());
    kani::cover!(kind == 3 && !health.process_is_running());
}
