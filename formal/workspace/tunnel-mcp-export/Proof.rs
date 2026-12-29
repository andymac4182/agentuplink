#[path = "../../../crates/tunnel-mcp-export/src/resource_limits.rs"]
mod resource_limits;

use resource_limits::{
    DEFAULT_MAX_CHILDREN, DEFAULT_SESSION_IDLE_SECONDS, MAX_CHILDREN, MAX_SESSION_IDLE_SECONDS,
    max_children_ok, session_idle_seconds_ok,
};

#[kani::proof]
fn configured_child_and_idle_limits_enforce_inclusive_bounds() {
    let children: usize = kani::any();
    let idle_seconds: u64 = kani::any();

    assert!(max_children_ok(children) == (children != 0 && children <= MAX_CHILDREN));
    assert!(
        session_idle_seconds_ok(idle_seconds)
            == (idle_seconds != 0 && idle_seconds <= MAX_SESSION_IDLE_SECONDS)
    );
    assert!(max_children_ok(DEFAULT_MAX_CHILDREN));
    assert!(session_idle_seconds_ok(DEFAULT_SESSION_IDLE_SECONDS));

    kani::cover!(children == 0);
    kani::cover!(children == 1);
    kani::cover!(children == MAX_CHILDREN);
    kani::cover!(children > MAX_CHILDREN);
    kani::cover!(idle_seconds == 0);
    kani::cover!(idle_seconds == 1);
    kani::cover!(idle_seconds == MAX_SESSION_IDLE_SECONDS);
    kani::cover!(idle_seconds > MAX_SESSION_IDLE_SECONDS);
    kani::cover!(children == DEFAULT_MAX_CHILDREN);
    kani::cover!(idle_seconds == DEFAULT_SESSION_IDLE_SECONDS);
}
