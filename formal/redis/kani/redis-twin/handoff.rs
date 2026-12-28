// Stop after the transitions under test. ManuallyDrop excludes exchange
// recycling and dropping a still-attached producer.
use super::*;
use std::mem::ManuallyDrop;

// No mock cache responses. Access would fail the proof. In particular, only
// a withdrawal before indexing is executed here, so it emits no bitmap hint.
struct Detached;
impl AsRef<Cache> for Detached {
    fn as_ref(&self) -> &Cache {
        panic!("unexpected cache access")
    }
}

fn receiver(state: usize, packet: OnceLock<Box<Packet>>) -> ManuallyDrop<Exchange<Detached>> {
    ManuallyDrop::new(Exchange {
        cache: Detached,
        cell: Some(Arc::new(Cell {
            state: AtomicUsize::new(state),
            packet,
            ready: Arc::new(Signal::new()),
        })),
        generation: 0,
        reusable: false,
    })
}

fn attached(ticket: &Exchange<Detached>) -> Producer {
    Producer(Box::new(Packet {
        owner: ticket.cell.clone(),
        buffer: vec![],
        dispatch: None,
        output: None,
    }))
}

#[kani::proof]
#[kani::unwind(2)]
fn twin_commit() {
    let ticket = receiver(QUEUED, OnceLock::new());
    let producer = ManuallyDrop::new(attached(&ticket));
    let (parked, cancelled, wrong): (bool, bool, bool) = kani::any();
    let (waiting, active, other): (usize, usize, usize) = kani::any();
    kani::assume(waiting < 65_536 && active < 16_384 && other < 65_536 && other != waiting);
    if cancelled {
        ticket.withdraw();
    }
    if parked {
        assert!(producer.park(waiting) != cancelled);
    }
    let actual = parked.then_some(waiting);
    let expected = if wrong { Some(other) } else { actual };
    let committed = producer.commit_at(expected, active);
    assert!(
        committed == (!wrong && !cancelled),
        "withdrawn or stale owner dispatched"
    );
    if wrong && !cancelled {
        assert!(
            producer.commit_at(actual, active),
            "stale attempt displaced live owner"
        );
    }
    assert!(!producer.park(other));
    assert!(!producer.commit_at(None, active));
    assert!(!producer.commit_at(Some(waiting), active));
    let state = ticket.cell().state.load(Ordering::Acquire);
    if cancelled {
        assert!(state == 2);
    } else {
        assert!(state >> 2 == active + 1 && state & 3 == 1);
    }
    kani::cover!(committed && parked && active == 16_383, "indexed commit");
    kani::cover!(committed && !parked, "direct commit");
    kani::cover!(cancelled && !wrong && !committed, "withdrawal wins");
    kani::cover!(
        wrong && parked && !cancelled && !committed,
        "stale slot refused"
    );
}

// At exclusive handoff, producer ownership is gone. A missing packet can be
// the result of timeout or disconnect. The sent bit alone decides ambiguity.
#[kani::proof]
#[kani::unwind(2)]
fn twin_lost_reply() {
    let (parked, committed): (bool, bool) = kani::any();
    let id: usize = kani::any();
    kani::assume(id < if committed { 16_384 } else { 65_536 });
    let state = if committed {
        position(id) | SENT
    } else if parked {
        position(id)
    } else {
        QUEUED
    };
    let mut ticket = receiver(state, OnceLock::new());
    let result = ticket.take_result(EXCLUSIVE);
    assert!(
        matches!(result, Err(Error::OutcomeUnknown)) == committed,
        "dispatch ambiguity lost"
    );
    assert!(matches!(result, Err(Error::NotDispatched)) != committed);
    assert!(!ticket.reusable);
    kani::cover!(committed, "lost after dispatch");
    kani::cover!(parked && !committed, "expired in queue");
}

#[kani::proof]
#[kani::unwind(3)]
fn twin_owned_delivery() {
    let value: i64 = kani::any();
    let packet = Box::new(Packet {
        owner: None,
        buffer: vec![],
        dispatch: None,
        output: Some(Ok(Output::Owned(Value::Integer(value)))),
    });
    let mut ticket = receiver(position(0) | SENT, OnceLock::from(packet));
    // Stop with the moved result still in the consumer's hands.
    let result = ManuallyDrop::new(ticket.take_result(EXCLUSIVE));
    assert!(matches!(&*result, Ok(Output::Owned(Value::Integer(v))) if *v == value));
    assert!(ticket.reusable);
    let packet = ticket.cell().packet.get().unwrap();
    assert!(
        packet.output.is_none(),
        "owned output delivered more than once"
    );
    kani::cover!(value == i64::MIN, "full-width payload moved");
}

// Driver::withdraw consults the current target even when a mark predates
// index reuse. A hint cannot retire an unmarked successor.
#[kani::proof]
#[kani::unwind(2)]
fn twin_hint_owner() {
    use crate::lane::Target;

    let id: usize = kani::any();
    kani::assume(id < 16_384);
    let cancelled: bool = kani::any();
    let state = position(id) | SENT | if cancelled { CANCELLED } else { 0 };
    let ticket = receiver(state, OnceLock::new());
    let producer = attached(&ticket);
    let target = ManuallyDrop::new(Target::One(Some(producer), false));
    assert!(
        target.withdrawn() == cancelled,
        "hint used without checking the owner"
    );
    let detached = ManuallyDrop::new(Target::One(None, false));
    assert!(!detached.withdrawn());
    kani::cover!(!cancelled && id == 0, "first slot reused by a live caller");
    kani::cover!(cancelled && id == 16_383, "current owner cancelled");
}

// Request::commit_at is copied from lane.rs. It only reads these fields.
#[derive(PartialEq, PartialOrd)]
struct Instant(u8);
impl Instant {
    fn now() -> Self {
        Self(1)
    }
}
struct Request {
    reply: Producer,
    deadline: Instant,
}
// Exchange::withdraw needs the shared cell and the cache's bitmap only.
struct Notices {
    cancellations: Cancellations,
}
struct Indexed {
    ticket: ManuallyDrop<Exchange<Detached>>,
    cache: Arc<Notices>,
}
impl Indexed {
    fn cell(&self) -> &Cell {
        self.ticket.cell()
    }
}
include!(concat!(env!("CARGO_MANIFEST_DIR"), "/proof-commit.rs"));

// Start at a parked request with an initialized bitmap, no registered task
// and no producer result. Cross the dispatch point in either order.
#[kani::proof]
#[kani::unwind(3)]
fn twin_indexed() {
    let ticket = Indexed {
        ticket: receiver(QUEUED, OnceLock::new()),
        cache: Arc::new(Notices {
            cancellations: Cancellations::proof_word(32),
        }),
    };
    let (first, deadline, waiting, active): (bool, u8, usize, usize) = kani::any();
    kani::assume(waiting < 32 && active < 32);
    let request = ManuallyDrop::new(Request {
        reply: attached(&ticket.ticket),
        deadline: Instant(deadline),
    });
    assert!(request.reply.park(waiting));
    if first {
        ticket.withdraw();
    }
    let sent = request.commit_at(Some(waiting), active);
    assert!(sent == (!first && deadline > 1), "dispatch crossed cutoff");
    if !first {
        ticket.withdraw();
    }
    assert!(request.reply.is_closed());
    assert!(!request.reply.commit_at(Some(waiting), active));
    let mut hint = None;
    let mut budget = 64;
    assert!(
        ticket
            .cache
            .cancellations
            .drain(0, &mut budget, |i, committed| {
                assert!(hint.replace((i, committed)).is_none());
            })
            == 0
    );
    let id = if sent { active } else { waiting };
    assert!(
        hint == Some((id, sent)),
        "withdrawal targeted the wrong index"
    );
    assert!(budget == 63);
    kani::cover!(
        first && deadline > 1 && waiting != active,
        "parked withdrawal won"
    );
    kani::cover!(!first && deadline == 1, "deadline equality");
    kani::cover!(!first && deadline == 0, "deadline passed");
    kani::cover!(sent && waiting != active, "committed before withdrawal");
}

mod recycle {
    include!("../../recycle.rs");
}

#[kani::proof]
#[kani::unwind(3)]
fn twin_recycle() {
    recycle::retained();
}

mod checkout {
    include!("../../checkout.rs");
}

#[kani::proof]
#[kani::unwind(3)]
fn twin_checkout() {
    checkout::reissue();
}
