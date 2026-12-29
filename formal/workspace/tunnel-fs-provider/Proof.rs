extern crate core;
extern crate self as tunnel_fs_core;

#[path = "../../../crates/tunnel-fs-core/src/capability.rs"]
pub mod capability;
pub use capability::CapabilitySet;

#[path = "../../../crates/tunnel-fs-provider/src/authority.rs"]
mod authority;

use authority::{Authorization, RecheckDecision, recheck_authorization};

#[kani::proof]
fn authorization_recheck_preserves_precedence_and_laziness() {
    let admitted_revision: u64 = kani::any();
    let live_revision: u64 = kani::any();
    let fresh: bool = kani::any();
    let primitives_permitted: bool = kani::any();
    let live_grant = CapabilitySet::DENY.with(
        capability::Capability::ALL
            [(kani::any::<u8>() as usize) % capability::Capability::ALL.len()],
    );
    let live = Authorization {
        revision: live_revision,
        grant: live_grant,
        fresh,
    };
    let mut observed_grant = None;
    let result = recheck_authorization(admitted_revision, live, |grant| {
        observed_grant = Some(grant);
        primitives_permitted
    });

    let expected = if live_revision != admitted_revision {
        RecheckDecision::RevisionChanged
    } else if !fresh {
        RecheckDecision::Expired
    } else if !primitives_permitted {
        RecheckDecision::GrantDenied
    } else {
        RecheckDecision::Dispatch
    };
    assert_eq!(result, expected);
    let primitive_check_called = live_revision == admitted_revision && fresh;
    assert_eq!(
        observed_grant,
        if primitive_check_called {
            Some(live.grant)
        } else {
            None
        }
    );

    kani::cover!(live_revision != admitted_revision && !fresh && !primitives_permitted);
    kani::cover!(live_revision == admitted_revision && !fresh && !primitives_permitted);
    kani::cover!(live_revision == admitted_revision && fresh && !primitives_permitted);
    kani::cover!(live_revision == admitted_revision && fresh && primitives_permitted);
}
