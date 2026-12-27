// A standalone Kani crate. Deadlines uses only Copy and comparisons of
// tokio::time::Instant. Substitute ordered ticks without modifying the index.
#![forbid(unsafe_code)]
extern crate self as tokio;
pub mod time {
    pub type Instant = u8;
}

#[allow(dead_code)]
#[path = "../../crates/redis-twin/src/deadlines.rs"]
mod deadlines;
use deadlines::Deadlines;

#[kani::proof]
#[kani::unwind(3)]
fn twin_timer_retirement() {
    let now: u8 = kani::any();
    let mut q = Deadlines::new();
    let a = q.push(2, 10u8);
    let b = q.push(1, 20);
    assert!(q.front() == Some(a) && q.next() == Some(1));
    assert!(q.due(now) == (now >= 1).then_some(b));

    // The earlier deadline expires first. It stays a live physical slot
    // until its frame is drained and cannot be readmitted as a vacant id.
    q.disarm(b);
    q.disarm(b);
    assert!(q.vacant() != b && q.present(b) == Some(&20));
    assert!(q.next() == Some(2));
    assert!(q.due(now) == (now >= 2).then_some(a));
    assert!(q.remove(a) == 10 && q.next().is_none());
    assert!(q.remove(b) == 20);
    assert!(q.present(b).is_none());
    let reused = q.push(3, 30);
    assert!(reused == b && q.present(reused) == Some(&30));
    assert!(
        q.due(now) == (now >= 3).then_some(reused),
        "stale deadline survived id reuse"
    );
    kani::cover!(now == 0, "nothing due");
    kani::cover!(now == 1, "early timer only");
    kani::cover!(now == 2, "old deadlines only");
    kani::cover!(now == 3, "reused slot due");
}
