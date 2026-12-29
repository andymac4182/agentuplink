#[path = "../../../crates/tunnel-authority/src/online_state/publication.rs"]
mod publication;

use publication::{IllegalTransition, MembershipVersion, Publication, PublicationEvent};

impl MembershipVersion for u64 {
    fn version(&self) -> u64 {
        *self
    }
}

#[kani::proof]
fn authority_publication_is_monotonic_and_fatal_is_absorbing() {
    let phase: u8 = kani::any();
    kani::assume(phase <= 3);
    let old: u64 = kani::any();
    let version: u64 = kani::any();
    let fail: bool = kani::any();

    let mut publication: Publication<u64, ()> = match phase {
        0 => Publication::restored(None),
        1 => Publication::restored(Some(old)),
        2 => Publication::Fresh {
            confirmation: old,
            deadline: (),
        },
        _ => Publication::Fatal,
    };
    let event = if fail {
        PublicationEvent::PersistenceFailed
    } else {
        PublicationEvent::Confirmed {
            confirmation: version,
            deadline: (),
        }
    };
    let result = publication.transition(event);
    let advance = phase != 3 && (phase == 0 || version > old);

    if fail {
        assert_eq!(result.is_ok(), phase != 3);
        assert!(matches!(publication, Publication::Fatal));
        assert_eq!(
            publication.transition(PublicationEvent::Confirmed {
                confirmation: version,
                deadline: (),
            }),
            Err(IllegalTransition)
        );
    } else if advance {
        assert!(result.is_ok());
        assert!(
            matches!(publication, Publication::Fresh { confirmation, .. } if confirmation == version)
        );
    } else {
        assert_eq!(result, Err(IllegalTransition));
        assert_eq!(
            publication.confirmation().copied(),
            (phase != 3).then_some(old)
        );
    }

    kani::cover!(phase == 1 && !fail && version == old && result.is_err());
    kani::cover!(phase == 1 && !fail && version > old && result.is_ok());
    kani::cover!(phase == 2 && fail && result.is_ok());
    kani::cover!(phase == 3 && !fail && result.is_err());
}
