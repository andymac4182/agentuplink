// The runner copies Group, Target and impl Target verbatim from lane.rs.
// Their transitions never inspect owned payloads. Model a payload by a byte
// and a producer by a closed flag and an observable, non-panicking drop.
// The real handoff checks in handoff.rs use the real Producer and Value.
use crate::wire;
use std::sync::atomic::{AtomicUsize, Ordering};

type Value = u8;
static DROPS: AtomicUsize = AtomicUsize::new(0);

pub(crate) struct Producer(bool);
impl Producer {
    fn is_closed(&self) -> bool {
        self.0
    }
}
impl Drop for Producer {
    fn drop(&mut self) {
        DROPS.fetch_add(1, Ordering::Relaxed);
    }
}

include!(concat!(env!("CARGO_MANIFEST_DIR"), "/proof-target.rs"));

fn detached(target: &Target, pipeline: bool, view: bool, n: usize, budget: usize) -> bool {
    match target {
        Target::One(None, retained) => !pipeline && *retained == view,
        Target::Pipeline {
            reply: None,
            values: Group::Owned(values),
            count,
            bytes_left,
        } => pipeline && values.is_empty() && *count == n && *bytes_left == budget,
        _ => false,
    }
}

#[kani::proof]
#[kani::unwind(3)]
fn twin_expiry() {
    let (pipeline, view, cancelled): (bool, bool, bool) = kani::any();
    let (count, budget): (usize, usize) = kani::any();
    kani::assume((1..=1024).contains(&count));
    let reply = Some(Producer(cancelled));
    let mut target = if pipeline {
        let values = if view {
            Group::View(wire::ArrayLayout::pipeline(count))
        } else if count < 1024 {
            Group::Owned(vec![kani::any()])
        } else {
            Group::Owned(Vec::new())
        };
        Target::Pipeline {
            reply,
            values,
            count,
            bytes_left: budget,
        }
    } else {
        Target::One(reply, view)
    };
    if let Target::Pipeline {
        values: Group::View(layout),
        ..
    } = &target
    {
        assert!(*layout == wire::ArrayLayout::pipeline(count));
    }
    assert!(target.withdrawn() == cancelled);
    assert!(DROPS.load(Ordering::Relaxed) == 0);
    target.expire();
    assert!(
        DROPS.load(Ordering::Relaxed) == 1,
        "expiry did not release exactly one producer"
    );
    assert!(
        detached(&target, pipeline, view, count, budget),
        "expiry changed reply debt"
    );
    assert!(!target.withdrawn());

    // Receipt of a late frame may call expire again after the timer fired.
    target.expire();
    assert!(detached(&target, pipeline, view, count, budget));
    drop(target);
    assert!(
        DROPS.load(Ordering::Relaxed) == 1,
        "repeated producer release"
    );
    kani::cover!(
        pipeline && view && count == 1024 && !cancelled,
        "full retained pipeline"
    );
    kani::cover!(
        pipeline && !view && count == 1 && budget == 0,
        "owned partial group"
    );
    kani::cover!(!pipeline && !cancelled, "single expiry");
    kani::cover!(pipeline && cancelled, "withdrawn group");
}
