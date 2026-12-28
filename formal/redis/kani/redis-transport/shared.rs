// Verbatim gather, expire, deliver, Owed and Parcel on a single request.
// Observe the driver's decisions at the boundary of the return channel.
use super::{Arc, Error, Kind, Ordering, Sent, Stage, Taken, VecDeque};
use crate::words::Gone;
use std::marker::PhantomData;
use std::sync::atomic::AtomicU8;

mod replies {
    include!("../../replies.rs");
}

#[kani::proof]
#[kani::unwind(4)]
fn transport_reply_debt() {
    replies::debt();
}

mod mailbox {
    include!("../../mailbox.rs");

    pub(super) mod caller {
        include!("../../caller.rs");
    }
}

#[kani::proof]
#[kani::unwind(3)]
fn transport_caller_loss() {
    mailbox::caller::loss();
}

#[kani::proof]
#[kani::unwind(3)]
fn transport_caller_drop() {
    mailbox::caller::cancel();
}

#[kani::proof]
#[kani::unwind(4)]
fn transport_collect() {
    mailbox::collect();
}

#[kani::proof]
#[kani::unwind(3)]
fn transport_shutdown() {
    mailbox::shutdown();
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Instant(u8);

impl Instant {
    fn now() -> Self {
        Self(1)
    }
}

// The sender snapshots the receiver state and rejects sends after closure.
struct UnboundedSender<T>(bool, PhantomData<T>);
impl<T> Clone for UnboundedSender<T> {
    fn clone(&self) -> Self {
        Self(self.0, PhantomData)
    }
}

const UNSENT: u8 = 1;
const UNKNOWN: u8 = 2;
const ANSWER: u8 = 3;
static OUTCOME: AtomicU8 = AtomicU8::new(0);

impl UnboundedSender<Box<Parcel>> {
    fn is_closed(&self) -> bool {
        self.0
    }
    fn send(&self, parcel: Box<Parcel>) -> Result<(), Box<Parcel>> {
        if self.is_closed() {
            return Err(parcel);
        }
        let value = match &parcel.outcome {
            Ok(()) => ANSWER,
            Err(error) => {
                assert!(error.timed_out());
                match (error.stage(), error.sent()) {
                    (Stage::Queue, Sent::No) => UNSENT,
                    (Stage::Reply, Sent::Unknown) => UNKNOWN,
                    _ => panic!("invalid timeout classification"),
                }
            }
        };
        assert!(
            OUTCOME.swap(value, Ordering::Relaxed) == 0,
            "returned a second outcome"
        );
        Ok(())
    }
}

// Record the exact total passed to Room::leave without involving Tokio.
struct Room(u64);
impl Room {
    fn leave(&mut self, share: u64) {
        self.0 += share;
    }
}
struct Config {
    batch_commands: usize,
    batch_bytes: usize,
}
struct Driver {
    room: Room,
    config: Config,
    waiting: VecDeque<Box<Parcel>>,
    owed: VecDeque<Owed>,
    batches: usize,
    out: Vec<u8>,
    silent: Option<Instant>,
    earliest: Option<Instant>,
    drained: VecDeque<Box<Parcel>>,
}

impl Driver {
    fn set_silent(&mut self, since: Option<Instant>) {
        self.silent = since;
    }
}
include!(concat!(env!("CARGO_MANIFEST_DIR"), "/proof-driver.rs"));

const PING: &[u8] = b"*1\r\n$4\r\nPING\r\n";

fn waiting(closed: bool, deadline: u8, swap: bool) -> (Driver, Arc<Gone>) {
    let sent = Arc::new(Gone::new());
    let parcel = Box::new(Parcel {
        bytes: PING.to_vec(),
        commands: 1,
        deadline: Instant(deadline),
        outcome: Ok(()),
        sent: sent.clone(),
        back: UnboundedSender(closed, PhantomData),
    });
    // A connection with room for this batch already allocated.
    let driver = Driver {
        room: Room(0),
        config: Config {
            batch_commands: 1,
            batch_bytes: if swap { 1 } else { PING.len() },
        },
        waiting: VecDeque::from([parcel]),
        owed: VecDeque::with_capacity(1),
        batches: 0,
        out: Vec::with_capacity(PING.len()),
        silent: None,
        earliest: Some(Instant(deadline)),
        drained: VecDeque::new(),
    };

    (driver, sent)
}

#[kani::proof]
#[kani::unwind(5)]
fn transport_dispatch() {
    let (closed, deadline, swap, withdrew): (bool, u8, bool, bool) = kani::any();
    let (mut driver, sent) = waiting(closed, deadline, swap);
    // Waits::drop wins the CAS before closing the channel. An open channel
    // alone cannot authorize dispatch while the caller is between these steps.
    if withdrew || closed {
        assert!(sent.withdraw());
    }
    driver.gather();
    let committed = !closed && !withdrew && deadline > 1;
    assert!(
        sent.get() == committed,
        "expired or abandoned command dispatched"
    );
    assert!(
        driver.out.len() == PING.len() * usize::from(committed),
        "lost claim reached the output buffer"
    );
    assert!(driver.waiting.is_empty() && driver.batches == usize::from(committed));
    assert!(driver.room.0 == Taken::share(1, PING.len()));
    let refused = !closed && deadline <= 1;
    assert!(OUTCOME.load(Ordering::Relaxed) == if refused { UNSENT } else { 0 });

    assert!(driver.owed.len() == usize::from(committed));
    if committed {
        let owed = &driver.owed[0];
        assert!(owed.left == 1 && owed.ends_batch == Some(Instant::now()));
        assert!(owed.parcel.is_some());
    }
    kani::cover!(refused && deadline == 1, "handoff cutoff");
    kani::cover!(closed && deadline > 1, "cancelled before handoff");
    kani::cover!(
        withdrew && !closed && deadline > 1,
        "withdrawn with open return channel"
    );
    kani::cover!(committed && swap, "dispatch by swap");
    kani::cover!(committed && !swap, "dispatch by copy");
}

// Keep the initial queue shape fixed for each proof. Only a sent timeout
// leaves a physical position to inspect again on a later sweep.
fn expiry(committed: bool, deadline: u8, now: u8, again: bool) {
    let (mut driver, sent) = waiting(false, deadline, false);
    if committed {
        // Seed the dispatched snapshot independently of the gather proof.
        let mut parcel = driver.waiting.pop_front().unwrap();
        assert!(parcel.sent.set());
        parcel.bytes.clear();
        driver.owed.push_back(Owed {
            parcel: Some(parcel),
            left: 1,
            ends_batch: Some(Instant::now()),
        });
        driver.batches = 1;
    }
    driver.expire(Instant(now));
    let expired = deadline <= now;
    if expired && again {
        driver.expire(Instant(now));
    }
    let refused = !committed && expired;
    assert!(sent.get() == committed);
    let refund = if refused {
        Taken::share(1, PING.len())
    } else {
        0
    };
    assert!(driver.room.0 == refund, "wrong expiry refund");
    assert!(driver.waiting.len() == usize::from(!committed && !expired));
    assert!(driver.owed.len() == usize::from(committed));
    if committed {
        let owed = &driver.owed[0];
        assert!(owed.left == 1 && owed.ends_batch == Some(Instant::now()));
        assert!(owed.parcel.is_some() != expired);
    }
    assert!(driver.earliest == (!expired).then_some(Instant(deadline)));
    let expected = if refused {
        UNSENT
    } else if expired {
        UNKNOWN
    } else {
        0
    };
    assert!(
        OUTCOME.load(Ordering::Relaxed) == expected,
        "driver lost dispatch ambiguity"
    );
}

#[kani::proof]
#[kani::unwind(5)]
fn transport_queued_expiry() {
    let (deadline, now): (u8, u8) = kani::any();
    expiry(false, deadline, now, false);
    kani::cover!(deadline == now, "queued at cutoff");
    kani::cover!(deadline < now, "overdue refund");
    kani::cover!(deadline > now, "still queued");
}

#[kani::proof]
#[kani::unwind(5)]
fn transport_owed_expiry() {
    let (deadline, now, again): (u8, u8, bool) = kani::any();
    kani::assume(deadline > 1 && now >= 1);
    expiry(true, deadline, now, again);
    kani::cover!(deadline == now && !again, "expired after dispatch");
    kani::cover!(deadline < now && again, "repeat after detachment");
    kani::cover!(deadline > now, "waiting for reply");
}

// Driver::deliver rechecks the deadline if a complete frame won the poll
// against the timer. No decoding or I/O is needed at this point.
#[kani::proof]
#[kani::unwind(5)]
fn transport_ready_reply() {
    let deadline: u8 = kani::any();
    let closed: bool = kani::any();
    let sent = Arc::new(Gone::new());
    assert!(sent.set());
    let parcel = Box::new(Parcel {
        bytes: b"+OK\r\n".to_vec(),
        commands: 1,
        deadline: Instant(deadline),
        outcome: Ok(()),
        sent,
        back: UnboundedSender(closed, PhantomData),
    });
    Driver::deliver(parcel);
    let observed = OUTCOME.load(Ordering::Relaxed);
    let expected = if closed {
        0
    } else if deadline > 1 {
        ANSWER
    } else {
        UNKNOWN
    };
    assert!(observed == expected, "a late reply cannot confirm dispatch");
    kani::cover!(deadline == 1 && observed == UNKNOWN, "read at cutoff");
    kani::cover!(observed == ANSWER, "early success");
    kani::cover!(closed && deadline > 1 && observed == 0, "lost receiver");
}
