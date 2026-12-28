// Real Driver::poll, end, Drop and last-publisher cleanup. The FIFO
// exposes one ready notice, then a command paused inside publication.
use super::{
    CLOSED, Error, Instant, Kind, Mail, PING, Parcel, Room, TIMEOUT, Taken, UNKNOWN, command, full,
    receipt, room,
};
use std::cell::OnceCell as OnceLock;
use std::future::poll_fn;
use std::marker::PhantomData;
use std::ops::RangeFull;
use std::pin::{Pin, pin};
use std::sync::{Arc, Weak, atomic::Ordering};
use std::task::{Context, Poll, Waker, ready};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream};

struct UnboundedReceiver<T> {
    ready: Option<T>,
    pending: Option<T>,
    closed: bool,
}
impl<T> UnboundedReceiver<T> {
    fn close(&mut self) {
        self.closed = true;
    }
    fn poll_recv(&mut self, _: &mut Context<'_>) -> Poll<Option<T>> {
        assert!(self.closed, "last poll before close");
        if let Some(mail) = self.ready.take() {
            return Poll::Ready(Some(mail));
        }
        if self.pending.is_some() {
            Poll::Pending
        } else {
            Poll::Ready(None)
        }
    }
    // A send that already had a place in the closed FIFO completes.
    fn publish_pending(&mut self) {
        assert!(self.closed && self.ready.is_none() && self.pending.is_some());
        self.ready = self.pending.take();
    }
    // Called by the last publisher. Its formerly pending message is
    // now visible, behind any already visible message.
    fn try_recv(&mut self) -> Result<T, ()> {
        assert!(self.closed);
        self.ready.take().or_else(|| self.pending.take()).ok_or(())
    }
}

fn unbounded_channel<T>() -> ((), UnboundedReceiver<T>) {
    (
        (),
        UnboundedReceiver {
            ready: None,
            pending: None,
            closed: false,
        },
    )
}

fn unconstrained<F>(future: F) -> F {
    future
}

struct Slot<T>(Option<T>);
impl<T> Slot<T> {
    fn drain(&mut self, _: RangeFull) -> std::option::IntoIter<T> {
        self.0.take().into_iter()
    }
}

struct Driver<S> {
    _stream: PhantomData<S>,
    step_result: Option<Result<(), Kind>>,
    room: Arc<Room>,
    publishers: Arc<Publishers>,
    mailbox: UnboundedReceiver<Mail>,
    owed: Slot<Owed>,
    waiting: Slot<Box<Parcel>>,
    ending: bool,
    ended: Option<Result<(), Kind>>,
}

include!(concat!(env!("CARGO_MANIFEST_DIR"), "/proof-shutdown.rs"));

impl<S> Driver<S> {
    // Begin at the step that ends the connection. Reentering the I/O
    // loop instead of resuming pending cleanup is an error.
    fn step(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Kind>> {
        assert!(self.step_result.is_some(), "repeated terminal step");
        Poll::Ready(self.step_result.take().unwrap())
    }
}

fn driver(result: Result<(), Kind>) -> Driver<DuplexStream> {
    Driver {
        _stream: PhantomData,
        step_result: Some(result),
        room: room(3, Weak::new()),
        publishers: Arc::new(Publishers(OnceLock::new())),
        mailbox: unbounded_channel().1,
        owed: Slot(None),
        waiting: Slot(None),
        ending: false,
        ended: None,
    }
}

pub(crate) fn shutdown() {
    let driver = driver(Ok(()));
    let room = driver.room.clone();
    let previous: u8 = kani::any();
    kani::assume(matches!(
        previous,
        0 | Room::CLOSED | Room::SILENT | Room::PROTOCOL
    ));
    room.closed.store(previous, Ordering::Release);
    drop(driver);
    let cause = if previous == 0 {
        Room::CLOSED
    } else {
        previous
    };
    assert!(room.closed.load(Ordering::Acquire) == cause && cause != 0);
    assert!(room.line.count() == 1, "line waiters missed shutdown");
    assert!(room.freed.count() == 1, "head waiter missed shutdown");
    assert!(matches!(room.queue_failure(), Kind::TimedOut) == (cause == Room::SILENT));
    assert!(matches!(room.outcome.get(), Some(Err(Kind::Closed))));
    assert!(room.notifications() == 1);
    room.close(true);
    assert!(room.closed.load(Ordering::Acquire) == cause);
    kani::cover!(previous == 0, "driver never polled");
    kani::cover!(previous == Room::SILENT, "timeout preserved");
    kani::cover!(previous == Room::PROTOCOL, "protocol failure preserved");
    kani::cover!(previous == Room::CLOSED, "close repeated");
}

pub(crate) fn terminal() {
    let mut driver = driver(Err(Kind::TimedOut));
    let room = driver.room.clone();
    let share = Taken::share(1, PING.len());
    assert!(room.taken.enter(share) && room.taken.enter(share) && room.taken.enter(share));
    // One unrelated charge remains. Sent work has already returned its
    // queue credit, even if a repeated expiry detached its parcel.
    let detached: bool = kani::any();
    driver.owed.0 = Some(Owed {
        left: 2,
        ends_batch: Some(Instant(0)),
        parcel: (!detached).then(|| {
            Box::new(Parcel {
                commands: 2,
                bytes: &[],
                deadline: 2,
                abandoned: false,
                owner: 0,
            })
        }),
    });
    driver.waiting.0 = Some(command(1, false, 2));
    driver.mailbox.ready = Some(Mail::Command(command(2, false, 2)));
    room.close(false);
    let status = Pin::new(&mut driver).poll(&mut Context::from_waker(Waker::noop()));
    assert!(status.is_ready() && driver.mailbox.closed);
    assert!(receipt(0) == if detached { 0 } else { UNKNOWN });
    assert!(receipt(1) == TIMEOUT && receipt(2) == TIMEOUT);
    assert!(
        room.taken.enter(share + share),
        "terminal queue refund lost"
    );
    full(&room.taken);
    let wakes = room.line.count();
    drop(driver);
    assert!(room.line.count() == wakes && room.notifications() == 1);
    assert!(matches!(room.outcome.get(), Some(Err(Kind::TimedOut))));
    kani::cover!(detached, "already expired debt gets no second reply");
    kani::cover!(!detached, "unanswered owner stays ambiguous");
}

// Resume through Future::poll while the driver is still alive. Starting
// open exercises publication of SILENT. A prior drain already closed
// admission but must not mask the terminal timeout for earlier owners.
pub(crate) fn resume() {
    let draining: bool = kani::any();
    let mut driver = driver(Err(Kind::TimedOut));
    let room = driver.room.clone();
    let share = Taken::share(1, PING.len());
    // Waiting, paused inside publication and one unrelated reservation.
    assert!(room.taken.enter(share + share) && room.taken.enter(share));
    driver.waiting.0 = Some(command(1, false, 2));
    driver.mailbox.ready = Some(if draining {
        room.close(false);
        Mail::Drain
    } else {
        Mail::Sweep
    });
    let publisher = driver.publishers.clone();
    driver.mailbox.pending = Some(Mail::Command(command(0, false, 2)));
    let initial = if draining { Room::CLOSED } else { 0 };
    assert!(room.closed.load(Ordering::Acquire) == initial);

    let mut context = Context::from_waker(Waker::noop());
    assert!(Pin::new(&mut driver).poll(&mut context).is_pending());
    assert!(driver.step_result.is_none() && driver.ending == draining);
    assert!(matches!(driver.ended, Some(Err(Kind::TimedOut))));
    assert!(room.outcome.get().is_none() && room.notifications() == 0);
    let admission = if draining { Room::CLOSED } else { Room::SILENT };
    let cause = if draining {
        Kind::Closed
    } else {
        Kind::TimedOut
    };
    assert!(
        room.closed.load(Ordering::Acquire) == admission,
        "timeout lost silent admission"
    );
    assert!(room.queue_failure() == cause);
    assert!(receipt(1) == TIMEOUT && receipt(0) == 0);
    // A refill measures Taken directly, without reopening admission.
    assert!(room.taken.enter(share), "first poll lost waiting credit");
    full(&room.taken);

    driver.mailbox.publish_pending();
    drop(publisher);
    assert!(receipt(0) == 0 && driver.publishers.0.get().is_none());
    full(&room.taken);
    assert!(Pin::new(&mut driver).poll(&mut context).is_ready());
    assert!(driver.mailbox.ready.is_none() && driver.mailbox.pending.is_none());
    assert!(driver.publishers.0.get().is_none() && driver.step_result.is_none());
    assert!(
        matches!(room.outcome.get(), Some(Err(Kind::TimedOut))),
        "resumed cleanup lost timeout"
    );
    assert!(room.notifications() == 1);
    assert!(receipt(0) == if draining { CLOSED } else { TIMEOUT });
    assert!(receipt(1) == TIMEOUT && room.taken.enter(share));
    full(&room.taken);
    let wakes = room.line.count();
    drop(driver);
    assert!(room.notifications() == 1 && room.line.count() == wakes);
    assert!(room.closed.load(Ordering::Acquire) == admission);
    assert!(room.queue_failure() == cause);
    full(&room.taken);
    kani::cover!(!draining && receipt(0) == TIMEOUT, "open timeout resumed");
    kani::cover!(draining && receipt(0) == CLOSED, "resumed after cutoff");
}

pub(crate) fn gap() {
    let after_cutoff: bool = kani::any();
    let mut driver = driver(Err(Kind::TimedOut));
    let room = driver.room.clone();
    let share = Taken::share(1, PING.len());
    assert!(room.taken.enter(share + share) && room.taken.enter(share));
    room.close(false);
    let publisher = driver.publishers.clone();
    let other = publisher.clone();
    driver.mailbox.ready = Some(if after_cutoff {
        Mail::Drain
    } else {
        Mail::Sweep
    });
    driver.mailbox.pending = Some(Mail::Command(command(0, false, 2)));
    let mut context = Context::from_waker(Waker::noop());
    assert!(Pin::new(&mut driver).poll(&mut context).is_pending());
    assert!(driver.ending == after_cutoff && room.outcome.get().is_none());
    drop(driver);
    assert!(
        matches!(room.outcome.get(), Some(Err(Kind::TimedOut))),
        "interrupted cleanup lost timeout"
    );
    assert!(publisher.0.get().is_some() && room.notifications() == 1);
    assert!(receipt(0) == 0);
    full(&room.taken);
    drop(other);
    assert!(receipt(0) == 0);
    full(&room.taken);
    drop(publisher);
    assert!(
        receipt(0) == if after_cutoff { CLOSED } else { TIMEOUT },
        "lost FIFO rejection cutoff"
    );
    assert!(room.taken.enter(share), "pending refund lost");
    full(&room.taken);
    assert!(room.notifications() == 1);
    kani::cover!(after_cutoff, "late command rejected by last publisher");
    kani::cover!(!after_cutoff, "timeout before drain notice");
}

// Interruption after the result is known. An incomplete normal cleanup
// cannot confirm success. A protocol failure remains the drain outcome.
pub(crate) fn interrupted() {
    let protocol: bool = kani::any();
    let ended = if protocol {
        Err(Kind::Protocol(crate::error::Violation::Syntax))
    } else {
        Ok(())
    };
    let mut driver = driver(ended);
    let room = driver.room.clone();
    let share = Taken::share(1, PING.len());
    assert!(room.taken.enter(share + share) && room.taken.enter(share));
    room.close(false);
    driver.ending = true;
    let publisher = driver.publishers.clone();
    driver.mailbox.pending = Some(Mail::Command(command(0, false, 2)));
    let mut context = Context::from_waker(Waker::noop());
    assert!(Pin::new(&mut driver).poll(&mut context).is_pending());
    drop(driver);
    if protocol {
        assert!(
            matches!(
                room.outcome.get(),
                Some(Err(Kind::Protocol(crate::error::Violation::Syntax)))
            ),
            "interrupted cleanup lost protocol failure"
        );
        assert!(room.closed.load(Ordering::Acquire) == Room::PROTOCOL);
    } else {
        assert!(
            matches!(room.outcome.get(), Some(Err(Kind::Closed))),
            "incomplete cleanup reported success"
        );
    }
    assert!(room.notifications() == 1 && receipt(0) == 0);
    drop(publisher);
    assert!(receipt(0) == CLOSED && room.taken.enter(share));
    full(&room.taken);
    kani::cover!(protocol, "protocol failure survives a paused send");
    kani::cover!(!protocol, "interrupted success cannot be confirmed");
}
