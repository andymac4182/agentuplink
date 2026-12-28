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

    pub(super) mod shutdown {
        include!("../../shutdown.rs");
    }

    pub(super) mod caller {
        include!("../../caller.rs");
    }
}

#[kani::proof]
#[kani::unwind(3)]
fn transport_caller_loss() {
    let claimed = mailbox::caller::accepted_loss();
    kani::cover!(!claimed, "driver gone before claim");
    kani::cover!(claimed, "driver gone after claim before first write");
}

#[kani::proof]
#[kani::unwind(3)]
fn transport_caller_refusal() {
    mailbox::caller::refusal();
}

#[kani::proof]
#[kani::unwind(3)]
fn transport_caller_drop() {
    let earlier = mailbox::caller::cancel(false);
    kani::cover!(!earlier, "new cancellation wake");
    kani::cover!(earlier, "coalesced cancellation");
}

#[kani::proof]
#[kani::unwind(3)]
fn transport_sent_drop() {
    let earlier = mailbox::caller::cancel(true);
    kani::cover!(!earlier, "no wake after dispatch");
    kani::cover!(earlier, "earlier wake retained after dispatch");
}

#[kani::proof]
#[kani::unwind(4)]
fn transport_collect() {
    mailbox::collect();
}

#[kani::proof]
#[kani::unwind(3)]
fn transport_shutdown() {
    mailbox::shutdown::shutdown();
}

#[kani::proof]
#[kani::unwind(4)]
fn transport_notices() {
    mailbox::notices();
}

#[kani::proof]
#[kani::unwind(4)]
fn transport_terminal() {
    mailbox::shutdown::terminal();
}

#[kani::proof]
#[kani::unwind(4)]
fn transport_interrupted() {
    mailbox::shutdown::interrupted();
}

#[kani::proof]
#[kani::unwind(4)]
fn transport_resume() {
    mailbox::shutdown::resume();
}

#[kani::proof]
#[kani::unwind(4)]
fn transport_gap() {
    mailbox::shutdown::gap();
}

include!("../../clock.rs");

#[kani::proof]
#[kani::unwind(4)]
fn transport_drain() {
    limits();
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
const LOST: u8 = 4;
static ATTEMPTS: AtomicU8 = AtomicU8::new(0);
static OUTCOME: AtomicU8 = AtomicU8::new(0);

impl UnboundedSender<Answer> {
    fn is_closed(&self) -> bool {
        self.0
    }
    // Both production sites immediately discard the send result. Dispose
    // of a refused answer here instead of forwarding the box to the caller.
    fn send(&self, answer: Answer) -> Result<(), ()> {
        assert!(
            ATTEMPTS.fetch_add(1, Ordering::Relaxed) == 0,
            "second return attempt"
        );
        if let Some(parcel) = &answer {
            assert!(parcel.back.is_none(), "reply retained its sender");
        }
        if self.is_closed() {
            drop(answer);
            return Err(());
        }
        let Some(parcel) = answer else {
            OUTCOME.store(LOST, Ordering::Relaxed);
            return Ok(());
        };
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
impl Room {
    fn leave(&mut self, share: u64) {
        self.refunded += share;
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
}

impl Driver {
    fn set_silent(&mut self, since: Option<Instant>) {
        self.silent = since;
    }
}
include!(concat!(env!("CARGO_MANIFEST_DIR"), "/proof-driver.rs"));
include!(concat!(env!("CARGO_MANIFEST_DIR"), "/proof-parcel.rs"));

const PING: &[u8] = b"*1\r\n$4\r\nPING\r\n";

fn waiting(closed: bool, deadline: u8, swap: bool) -> (Driver, Arc<Gone>) {
    let sent = Arc::new(Gone::new());
    let parcel = Box::new(Parcel {
        bytes: PING.to_vec(),
        commands: 1,
        deadline: Instant(u64::from(deadline)),
        outcome: Ok(()),
        sent: sent.clone(),
        back: Some(UnboundedSender(closed, PhantomData)),
    });
    // A connection with room for this batch already allocated.
    let driver = Driver {
        room: Room::new(),
        config: Config {
            batch_commands: 1,
            batch_bytes: if swap { 1 } else { PING.len() },
        },
        waiting: VecDeque::from([parcel]),
        owed: VecDeque::with_capacity(1),
        batches: 0,
        out: Vec::with_capacity(PING.len()),
        silent: None,
        earliest: Some(Instant(u64::from(deadline))),
    };

    (driver, sent)
}

fn dispatch(swap: bool) -> bool {
    let (closed, deadline, withdrew): (bool, u8, bool) = kani::any();
    let (mut driver, sent) = waiting(closed, deadline, swap);
    let drain: Option<u8> = kani::any();
    if let Some(end) = drain {
        assert!(driver.room.shorten(Instant(u64::from(end))));
    }
    let timely = deadline > 1 && drain.is_none_or(|end| end > 1);
    // Waits::drop wins the CAS before closing the channel. An open channel
    // alone cannot authorize dispatch while the caller is between these steps.
    if withdrew || closed {
        assert!(sent.withdraw());
    }
    driver.gather();
    let committed = !closed && !withdrew && timely;
    assert!(
        sent.get() == committed,
        "expired or abandoned command dispatched"
    );
    assert!(
        driver.out.len() == PING.len() * usize::from(committed),
        "lost claim reached the output buffer"
    );
    assert!(driver.waiting.is_empty() && driver.batches == usize::from(committed));
    assert!(driver.room.refunded == Taken::share(1, PING.len()));
    let refused = !closed && !timely;
    let expected = if refused {
        UNSENT
    } else if !closed && withdrew {
        LOST
    } else {
        0
    };
    assert!(OUTCOME.load(Ordering::Relaxed) == expected);
    assert!(ATTEMPTS.load(Ordering::Relaxed) == u8::from(!committed));

    assert!(driver.owed.len() == usize::from(committed));
    if committed {
        let owed = &driver.owed[0];
        assert!(owed.left == 1 && owed.ends_batch == Some(Instant::now()));
        assert!(owed.parcel.is_some());
    }
    kani::cover!(
        refused && deadline == 1 && drain.is_none(),
        "handoff cutoff"
    );
    kani::cover!(
        refused && deadline > 1 && drain == Some(1) && !withdrew,
        "drain blocks dispatch at equality"
    );
    kani::cover!(closed && deadline > 1, "cancelled before handoff");
    kani::cover!(
        withdrew && !closed && timely,
        "withdrawn with open return channel"
    );
    committed
}

#[kani::proof]
#[kani::unwind(5)]
fn transport_dispatch() {
    let committed = dispatch(false);
    kani::cover!(committed, "dispatch by copy");
}

#[kani::proof]
#[kani::unwind(5)]
fn transport_dispatch_swap() {
    let committed = dispatch(true);
    kani::cover!(committed, "dispatch by swap");
}

// Keep the initial queue shape fixed for each proof. Only a sent timeout
// leaves a physical position to inspect again on a later sweep.
fn expiry(driver: &mut Driver, sent: &Gone, committed: bool, deadline: u8, now: u8, again: bool) {
    driver.expire(Instant(u64::from(now)));
    let expired = deadline <= now;
    if expired && again {
        driver.expire(Instant(u64::from(now)));
    }
    let refused = !committed && expired;
    assert!(sent.get() == committed);
    let refund = if refused {
        Taken::share(1, PING.len())
    } else {
        0
    };
    assert!(driver.room.refunded == refund, "wrong expiry refund");
    assert!(driver.waiting.len() == usize::from(!committed && !expired));
    assert!(driver.owed.len() == usize::from(committed));
    assert!(driver.earliest == (!expired).then_some(Instant(u64::from(deadline))));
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
    let (mut driver, sent) = waiting(false, deadline, false);
    expiry(&mut driver, &sent, false, deadline, now, false);
    kani::cover!(deadline == now, "queued at cutoff");
    kani::cover!(deadline < now, "overdue refund");
    kani::cover!(deadline > now, "still queued");
}

#[kani::proof]
#[kani::unwind(5)]
fn transport_owed_expiry() {
    let (deadline, now, again): (u8, u8, bool) = kani::any();
    kani::assume(deadline > 1 && now >= 1);
    let (mut driver, sent) = waiting(false, deadline, false);
    // Only a dispatched snapshot has debt to inspect. Keep both the
    // setup and its oracle out of the queued-only harness.
    let mut parcel = driver.waiting.pop_front().unwrap();
    assert!(parcel.sent.set());
    parcel.bytes.clear();
    driver.owed.push_back(Owed {
        parcel: Some(parcel),
        left: 1,
        ends_batch: Some(Instant::now()),
    });
    driver.batches = 1;
    expiry(&mut driver, &sent, true, deadline, now, again);
    let owed = &driver.owed[0];
    assert!(owed.left == 1 && owed.ends_batch == Some(Instant::now()));
    assert!(owed.parcel.is_some() == (deadline > now));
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
        deadline: Instant(u64::from(deadline)),
        outcome: Ok(()),
        sent,
        back: Some(UnboundedSender(closed, PhantomData)),
    });
    let drain: Option<u8> = kani::any();
    let driver = Driver {
        room: Room::new(),
        config: Config {
            batch_commands: 1,
            batch_bytes: PING.len(),
        },
        waiting: VecDeque::new(),
        owed: VecDeque::new(),
        batches: 0,
        out: Vec::new(),
        silent: None,
        earliest: None,
    };
    if let Some(end) = drain {
        assert!(driver.room.shorten(Instant(u64::from(end))));
    }
    driver.deliver(parcel);
    assert!(ATTEMPTS.load(Ordering::Relaxed) == 1);
    let observed = OUTCOME.load(Ordering::Relaxed);
    let expected = if closed {
        0
    } else if deadline > 1 && drain.is_none_or(|end| end > 1) {
        ANSWER
    } else {
        UNKNOWN
    };
    assert!(observed == expected, "a late reply cannot confirm dispatch");
    kani::cover!(
        deadline == 1 && drain.is_none() && observed == UNKNOWN,
        "read at cutoff"
    );
    kani::cover!(
        deadline > 1 && drain == Some(1) && observed == UNKNOWN,
        "drain at reply cutoff"
    );
    kani::cover!(observed == ANSWER, "early success");
    kani::cover!(closed && deadline > 1 && observed == 0, "lost receiver");
}
