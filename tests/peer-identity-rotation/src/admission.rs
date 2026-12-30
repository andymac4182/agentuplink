//! Pure admission decision shared with the standalone Kani proof.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AdmissionDecision<G> {
    Unapproved,
    MissingCredentialGeneration,
    WrongGeneration(G),
    Admitted { revision: u64 },
}

pub(super) fn admission_decision<G: Eq>(
    revision: Option<u64>,
    actual_generation: Option<G>,
    expected_generation: G,
) -> AdmissionDecision<G> {
    let Some(revision) = revision else {
        return AdmissionDecision::Unapproved;
    };
    let Some(actual_generation) = actual_generation else {
        return AdmissionDecision::MissingCredentialGeneration;
    };
    if actual_generation != expected_generation {
        return AdmissionDecision::WrongGeneration(actual_generation);
    }
    AdmissionDecision::Admitted { revision }
}
