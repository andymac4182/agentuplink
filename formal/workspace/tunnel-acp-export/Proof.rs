#[path = "../../../crates/tunnel-acp-export/src/capacity.rs"]
mod capacity;

use capacity::{MAX_CONNECTIONS_PER_BINDING, MAX_TRACKED_CONNECTIONS, admits};

#[kani::proof]
fn connection_admission_enforces_global_and_principal_caps() {
    let live: usize = kani::any();
    let held: usize = kani::any();
    let expected = live < MAX_TRACKED_CONNECTIONS && held < MAX_CONNECTIONS_PER_BINDING;

    assert!(admits(live, held) == expected);
    assert!(MAX_CONNECTIONS_PER_BINDING < MAX_TRACKED_CONNECTIONS);

    kani::cover!(admits(0, 0));
    kani::cover!(live == MAX_TRACKED_CONNECTIONS && held == 0);
    kani::cover!(live == 0 && held == MAX_CONNECTIONS_PER_BINDING);
    kani::cover!(live == MAX_TRACKED_CONNECTIONS - 1 && held == MAX_CONNECTIONS_PER_BINDING - 1);
}
