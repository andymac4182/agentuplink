// Driver::collect and Room's queue accounting. One message is visible
// before a Pending receive. The earlier sweep may already have run.
use super::super::{ARRIVED, Kind, Left, Room as ProductionRoom, Taken};
use super::{Error, Instant, PING, Sent, Stage};
use std::collections::VecDeque;
use std::ops::{Deref, RangeFull};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Weak};
use std::task::{Context, Poll, Waker};

#[derive(Default)]
struct Calls(AtomicU8);
impl Calls {
    fn close(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
    fn notify_one(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
    fn count(&self) -> u8 {
        self.0.load(Ordering::Relaxed)
    }
}

struct Room {
    publishers: Weak<()>,
    taken: Taken,
    left: Left,
    closed: AtomicU8,
    line: Calls,
    freed: Calls,
    clock: super::Room,
}

impl Deref for Room {
    type Target = super::Room;
    fn deref(&self) -> &Self::Target {
        &self.clock
    }
}

impl Room {
    const CLOSED: u8 = ProductionRoom::CLOSED;
    const PROTOCOL: u8 = ProductionRoom::PROTOCOL;
    const SILENT: u8 = ProductionRoom::SILENT;
}

fn room(limit: usize, publishers: Weak<()>) -> Arc<Room> {
    Arc::new(Room {
        publishers,
        taken: Taken::new(limit, limit * PING.len()),
        left: Left::new(),
        closed: AtomicU8::new(0),
        line: Calls::default(),
        freed: Calls::default(),
        clock: super::Room::new(),
    })
}

struct Parcel {
    commands: usize,
    bytes: &'static [u8],
    deadline: u8,
    abandoned: bool,
    owner: usize,
}

// Observe the driver's one attempt to return a queue or reply error.
// The actual return channel and loss signal have separate checks.
const CLOSED: u8 = 1;
const TIMEOUT: u8 = 2;
const UNKNOWN: u8 = 3;
static RECEIPTS: [AtomicU8; 4] = [const { AtomicU8::new(0) }; 4];

fn receipt(owner: usize) -> u8 {
    RECEIPTS[owner].load(Ordering::Relaxed)
}

impl Parcel {
    fn abandoned(&self) -> bool {
        self.abandoned
    }
    fn go_back(self: Box<Self>, result: Result<(), Error>) {
        let Err(error) = result else {
            panic!("success during rejection")
        };
        let value = match (error.stage(), error.sent(), error.kind()) {
            (Stage::Queue, Sent::No, Kind::Closed) => CLOSED,
            (Stage::Queue, Sent::No, Kind::TimedOut) => TIMEOUT,
            (Stage::Reply, Sent::Unknown, Kind::TimedOut) => UNKNOWN,
            _ => panic!("incorrect rejection"),
        };
        assert!(
            RECEIPTS[self.owner].swap(value, Ordering::Relaxed) == 0,
            "second rejection"
        );
    }
}

fn command(owner: usize, abandoned: bool, deadline: u8) -> Box<Parcel> {
    Box::new(Parcel {
        commands: 1,
        bytes: PING,
        deadline,
        abandoned,
        owner,
    })
}

include!(concat!(env!("CARGO_MANIFEST_DIR"), "/proof-mail.rs"));

#[derive(Default)]
struct Inbox {
    next: Option<Mail>,
}

#[derive(Default)]
struct Arrivals(Option<Mail>);
impl Arrivals {
    fn drain(&mut self, _: RangeFull) -> std::option::IntoIter<Mail> {
        self.0.take().into_iter()
    }
}

impl Inbox {
    fn poll_recv_many(
        &mut self,
        _: &mut Context<'_>,
        arrived: &mut Arrivals,
        limit: usize,
    ) -> Poll<usize> {
        assert!(limit > 0);
        if let Some(next) = self.next.take() {
            assert!(arrived.0.replace(next).is_none());
            Poll::Ready(1)
        } else {
            Poll::Pending
        }
    }
}

struct Driver {
    room: Arc<Room>,
    mailbox: Inbox,
    arrived: Arrivals,
    waiting: VecDeque<Box<Parcel>>,
    ending: bool,
    earliest: Option<u8>,
}

include!(concat!(env!("CARGO_MANIFEST_DIR"), "/proof-mailbox.rs"));

fn driver() -> Driver {
    Driver {
        room: room(2, Weak::new()),
        mailbox: Inbox::default(),
        arrived: Arrivals::default(),
        waiting: VecDeque::with_capacity(1),
        ending: false,
        earliest: None,
    }
}

// Probe each component after filling exactly the expected free space.
// Another full PING alone cannot expose an extra byte or command.
fn full(taken: &Taken) {
    assert!(
        !taken.enter_from_line(Taken::share(1, 0)),
        "excess command refund"
    );
    assert!(
        !taken.enter_from_line(Taken::share(0, 1)),
        "excess byte refund"
    );
}

pub(super) fn collect() {
    let (drain, abandoned, deadline): (bool, bool, u8) = kani::any();
    let mut driver = driver();
    let room = driver.room.clone();
    let share = Taken::share(1, PING.len());
    assert!(room.taken.enter(share)); // unrelated reservation
    if !drain {
        assert!(room.taken.enter(share));
    }
    room.taken.line_up();
    assert!(room.left.tell());
    if abandoned && !drain {
        assert!(!room.left.tell());
    }
    room.left.hear();
    driver.mailbox.next = Some(if drain {
        room.close(false);
        assert!(room.shorten(Instant(u64::from(deadline))));
        Mail::Drain
    } else {
        Mail::Command(command(0, abandoned, deadline))
    });
    driver.collect(&mut Context::from_waker(Waker::noop()));
    let refund = !drain && abandoned;
    assert!(
        room.taken.enter_from_line(share) == (drain || refund),
        "cancelled arrival kept queue credit"
    );
    full(&room.taken);
    assert!(
        !room.taken.enter_from_line(share),
        "lost the unrelated reservation"
    );
    room.taken.step_out();
    assert!(room.freed.count() == u8::from(refund || drain));
    let queued = !drain && !abandoned;
    assert!(driver.waiting.len() == usize::from(queued));
    assert!(driver.ending == drain && receipt(0) == 0);
    assert!(driver.earliest == queued.then_some(deadline));
    assert!(room.drain_deadline() == drain.then_some(Instant(u64::from(deadline))));
    assert!(room.drain_notice.tell(), "drain notice was not consumed");
    kani::cover!(refund, "cancelled after the last poll");
    kani::cover!(drain, "drain without a surviving joiner seals the queue");
    kani::cover!(queued, "live arrival stays charged");
}

pub(super) fn notices() {
    let (sweep, abandoned): (bool, bool) = kani::any();
    let mut driver = driver();
    let share = Taken::share(1, PING.len());
    let room = driver.room.clone();
    assert!(room.taken.enter(share) && room.taken.enter(share));
    if sweep {
        driver.waiting.push_back(command(0, abandoned, 2));
        assert!(room.left.tell());
        driver.mailbox.next = Some(Mail::Sweep);
    } else {
        // The drain notice has already been collected. A command with an
        // earlier reservation can still appear after that cutoff.
        room.close(false);
        driver.ending = true;
        driver.mailbox.next = Some(Mail::Command(command(0, abandoned, 2)));
    }
    driver.collect(&mut Context::from_waker(Waker::noop()));
    let retained = sweep && !abandoned;
    assert!(room.taken.enter(share) != retained);
    full(&room.taken);
    assert!(room.left.tell() && driver.ending != sweep);
    assert!(driver.waiting.len() == usize::from(retained));
    assert!(
        receipt(0) == if sweep { 0 } else { CLOSED },
        "wrong side of drain cutoff"
    );
    kani::cover!(retained, "sweep left a live owner");
    kani::cover!(sweep && abandoned, "sweep released a cancelled owner");
    kani::cover!(!sweep && !abandoned, "late publication rejected");
}
