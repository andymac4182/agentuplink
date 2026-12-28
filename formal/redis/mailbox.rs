// The Kani runner includes this inside shared::proofs. Observe the real
// collect, leave, close, queue_failure and Driver::drop at their I/O boundary.
use super::super::{ARRIVED, Kind, Left, Room as ProductionRoom, Taken};
use std::collections::VecDeque;
use std::ops::RangeFull;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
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
    taken: Taken,
    left: Left,
    closed: AtomicU8,
    line: Calls,
    freed: Calls,
}

impl Room {
    const CLOSED: u8 = ProductionRoom::CLOSED;
    const PROTOCOL: u8 = ProductionRoom::PROTOCOL;
    const SILENT: u8 = ProductionRoom::SILENT;
}

struct Parcel {
    commands: usize,
    bytes: &'static [u8],
    deadline: u8,
    abandoned: bool,
}

impl Parcel {
    fn abandoned(&self) -> bool {
        self.abandoned
    }
}

// Supply one arrival, then Pending. The previous wake has already been
// consumed. No cancellation word accompanies this parcel.
#[derive(Default)]
struct Inbox {
    next: Option<Parcel>,
    closed: bool,
}

// One receive can return exactly one parcel in this scenario. Preserve
// drain's move-out semantics without allocating a second input buffer.
#[derive(Default)]
struct Arrivals(Option<Option<Parcel>>);

impl Arrivals {
    fn drain(&mut self, _: RangeFull) -> std::option::IntoIter<Option<Parcel>> {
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
            assert!(arrived.0.replace(Some(next)).is_none());
            Poll::Ready(1)
        } else {
            Poll::Pending
        }
    }

    fn close(&mut self) {
        self.closed = true;
    }
}

struct Driver<S> {
    _stream: S,
    room: Arc<Room>,
    mailbox: Inbox,
    arrived: Arrivals,
    waiting: VecDeque<Parcel>,
    drained: VecDeque<Parcel>,
    ending: bool,
    earliest: Option<u8>,
}

include!(concat!(env!("CARGO_MANIFEST_DIR"), "/proof-mailbox.rs"));

fn room() -> Arc<Room> {
    Arc::new(Room {
        taken: Taken::new(2, 2 * super::PING.len()),
        left: Left::new(),
        closed: AtomicU8::new(0),
        line: Calls::default(),
        freed: Calls::default(),
    })
}

fn driver() -> Driver<()> {
    Driver {
        _stream: (),
        room: room(),
        mailbox: Inbox::default(),
        arrived: Arrivals::default(),
        waiting: VecDeque::with_capacity(1),
        drained: VecDeque::with_capacity(1),
        ending: false,
        earliest: None,
    }
}

pub(super) fn collect() {
    let (marker, abandoned, deadline): (bool, bool, u8) = kani::any();
    let mut driver = driver();
    let room = driver.room.clone();
    let share = Taken::share(1, super::PING.len());
    assert!(room.taken.enter(share)); // unrelated reservation
    if !marker {
        assert!(room.taken.enter(share));
    }
    room.taken.line_up();
    assert!(room.left.tell()); // B's notification
    if abandoned && !marker {
        assert!(!room.left.tell()); // C coalesced before the previous sweep
    }
    room.left.hear();
    driver.mailbox.next = Some(Parcel {
        commands: usize::from(!marker),
        bytes: if marker { &[] } else { super::PING },
        deadline,
        abandoned,
    });
    driver.collect(&mut Context::from_waker(Waker::noop()));
    let refund = !marker && abandoned;
    assert!(
        room.taken.enter_from_line(share) == (marker || refund),
        "cancelled arrival kept queue credit"
    );
    assert!(
        !room.taken.enter_from_line(share),
        "lost the unrelated reservation"
    );
    room.taken.step_out();
    assert!(room.freed.count() == u8::from(refund));
    assert!(driver.waiting.len() == usize::from(!marker && !abandoned));
    assert!(driver.drained.len() == usize::from(marker));
    assert!(driver.mailbox.closed == marker);
    assert!(driver.earliest == (!refund).then_some(deadline));
    kani::cover!(refund, "cancelled after the last poll");
    kani::cover!(
        marker && abandoned,
        "dropped drain still closes admission to the mailbox"
    );
    kani::cover!(!marker && !abandoned, "live arrival stays charged");
}

pub(super) fn shutdown() {
    let driver = driver();
    let room = driver.room.clone();
    let previous: u8 = kani::any();
    kani::assume(matches!(
        previous,
        0 | Room::CLOSED | Room::SILENT | Room::PROTOCOL
    ));
    room.closed.store(previous, Ordering::Release);
    drop(driver); // includes the unpolled runtime shutdown path
    let cause = if previous == 0 {
        Room::CLOSED
    } else {
        previous
    };
    assert!(room.closed.load(Ordering::Acquire) == cause && cause != 0);
    assert!(room.line.count() == 1, "line waiters missed shutdown");
    assert!(room.freed.count() == 1, "head waiter missed shutdown");
    assert!(matches!(room.queue_failure(), Kind::TimedOut) == (cause == Room::SILENT));
    room.close(true);
    assert!(room.closed.load(Ordering::Acquire) == cause);
    kani::cover!(previous == 0, "driver never polled");
    kani::cover!(previous == Room::SILENT, "timeout preserved");
    kani::cover!(previous == Room::PROTOCOL, "protocol failure preserved");
    kani::cover!(previous == Room::CLOSED, "close repeated");
}
