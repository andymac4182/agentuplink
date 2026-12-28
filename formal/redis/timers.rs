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

// Use the same verbatim Target transitions as the expiry check. Neither
// withdrawal nor the timer loop reads a payload or calls an I/O method.
type Value = u8;
mod wire {
    pub struct ArrayLayout;
}
struct NoWrites;
impl NoWrites {
    fn extend_from_slice(&mut self, _: &[u8]) {
        panic!("detached frame copied")
    }
}
pub(crate) struct Producer {
    closed: bool,
    buffer: NoWrites,
}
impl Producer {
    fn new(closed: bool) -> Self {
        Self {
            closed,
            buffer: NoWrites,
        }
    }
    fn is_closed(&self) -> bool {
        self.closed
    }
}
struct Request {
    reply: Producer,
}
struct Driver {
    active: Deadlines<Slot>,
    waiting: Deadlines<Request>,
}
use time::Instant;
include!(concat!(env!("TWIN_TRANSITIONS"), "/proof-target.rs"));
include!(concat!(env!("TWIN_TRANSITIONS"), "/proof-time.rs"));

fn request(closed: bool) -> Request {
    Request {
        reply: Producer::new(closed),
    }
}

fn slot(closed: bool) -> Slot {
    Slot {
        target: Target::Pipeline {
            reply: Some(Producer::new(closed)),
            values: Group::View(wire::ArrayLayout),
            count: 2,
            bytes_left: 16,
        },
        end_of_batch: true,
    }
}

fn check_active(active: &Deadlines<Slot>, id: usize, detached: bool) {
    assert!(active.vacant() != id);
    let current = active
        .present(id)
        .expect("active reply removed before final frame");
    assert!(current.end_of_batch);
    let Target::Pipeline {
        reply,
        count,
        bytes_left,
        values,
    } = &current.target
    else {
        panic!("lost group")
    };
    assert!(*count == 2 && *bytes_left == 16);
    assert!(
        reply.is_none() == detached,
        "active hint displaced current owner"
    );
    assert!(active.next() == (!detached).then_some(2));
    match values {
        Group::Owned(items) => assert!(detached && items.is_empty()),
        Group::View(_) => assert!(!detached),
    }
}

// Make both maps reuse index 0. A mark from the previous occupant must
// consult only the new occupant and must never delete outstanding replies.
#[kani::proof]
#[kani::unwind(3)]
fn twin_timer_withdrawal() {
    let (sent, parked, active): (bool, bool, bool) = kani::any();
    let mut driver = Driver {
        active: Deadlines::new(),
        waiting: Deadlines::new(),
    };
    let id = driver.active.push(
        1,
        Slot {
            target: Target::One(None, false),
            end_of_batch: true,
        },
    );
    // Assume the previous group's final reply and waiting removal.
    driver.active.remove(id);
    assert!(driver.active.push(2, slot(active)) == id);
    assert!(driver.waiting.push(1, request(true)) == id);
    driver.waiting.remove(id);
    assert!(driver.waiting.push(3, request(parked)) == id);
    driver.withdraw(id, sent);
    let removed = !sent && parked;
    assert!(driver.waiting.present(id).is_none() == removed);
    assert!(driver.waiting.next() == (!removed).then_some(3));
    check_active(&driver.active, id, sent && active);
    kani::cover!(sent && active, "disarm and detach only the active owner");
    kani::cover!(!sent && parked, "remove only the waiting owner");
    kani::cover!(sent && !active && parked, "stale active mark");
    kani::cover!(!sent && !parked && active, "stale waiting mark");
}

#[kani::proof]
#[kani::unwind(3)]
fn twin_timer_priority() {
    let due: u8 = kani::any();
    let mut driver = Driver {
        active: Deadlines::new(),
        waiting: Deadlines::new(),
    };
    let id = driver.active.push(2, slot(false));
    let w = driver.waiting.push(due, request(false));
    let mut left = 1;
    driver.expire(u8::MAX, &mut left);
    assert!(left == 0);
    assert!(driver.waiting.present(w).is_none() == (due < 2));
    check_active(&driver.active, id, due >= 2);
    kani::cover!(due == 1, "queue deadline earlier");
    kani::cover!(due == 2, "active wins deadline tie");
    kani::cover!(due == 3, "active deadline earlier");
}

mod drain;

#[kani::proof]
#[kani::unwind(3)]
fn twin_reply_debt() {
    drain::debt();
}
