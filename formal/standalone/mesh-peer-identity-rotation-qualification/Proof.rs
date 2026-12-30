#[path = "../../../tests/peer-identity-rotation/src/admission.rs"]
mod admission;

#[kani::proof]
fn current_revision_and_generation_control_admission() {
    let revision = kani::any::<Option<u64>>();
    let actual_generation = kani::any::<Option<u8>>();
    let expected_generation = kani::any::<u8>();

    use admission::AdmissionDecision::*;
    let decision = admission::admission_decision(revision, actual_generation, expected_generation);
    match decision {
        Unapproved => assert!(revision.is_none()),
        MissingCredentialGeneration => {
            assert!(revision.is_some() && actual_generation.is_none());
        }
        WrongGeneration(actual) => {
            assert!(revision.is_some());
            assert_eq!(actual_generation, Some(actual));
            assert_ne!(actual, expected_generation);
        }
        Admitted {
            revision: admitted_revision,
        } => {
            assert_eq!(Some(admitted_revision), revision);
            assert_eq!(actual_generation, Some(expected_generation));
        }
    }

    kani::cover!(matches!(decision, Unapproved) && actual_generation == Some(expected_generation));
    kani::cover!(matches!(decision, MissingCredentialGeneration));
    kani::cover!(matches!(decision, WrongGeneration(_)));
    kani::cover!(matches!(decision, Admitted { .. }));
}
