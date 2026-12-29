#[path = "../../../crates/tunnel-authority-core/src/recovery/version.rs"]
mod version;

use version::{Decision, decision};

#[kani::proof]
fn anchored_recovery_accepts_only_a_strictly_newer_version() {
    let stored: Option<u64> = kani::any();
    let received: u64 = kani::any();
    let found = decision(stored, received);

    if let Some(highest) = stored {
        assert_eq!(found == Decision::Advance, highest < received);
        assert_eq!(
            found == Decision::Conflict { version: received },
            highest == received
        );
        assert_eq!(
            found == Decision::Rollback { highest, received },
            highest > received
        );
    } else {
        assert_eq!(found, Decision::Advance);
    }

    kani::cover!(stored.is_none() && found == Decision::Advance);
    kani::cover!(
        stored == Some(u64::MAX)
            && received == u64::MAX
            && found == Decision::Conflict { version: u64::MAX }
    );
    kani::cover!(
        stored == Some(u64::MAX)
            && received < u64::MAX
            && found
                == Decision::Rollback {
                    highest: u64::MAX,
                    received
                }
    );
    kani::cover!(
        stored == Some(u64::MAX - 1) && received == u64::MAX && found == Decision::Advance
    );
}
