// Poll Shared::run once. The channel refuses the parcel, loses its driver
// or returns Pending. All capacity checks are immediate.
use super::{Arc, AtomicU8, Context, Kind, Ordering, Poll, Room, Taken, Waker, room};
use crate::{
    error::{Error, Sent, Stage},
    reply::{Value, Values},
    request::Place,
    words::Gone,
};
use std::pin::pin;
use std::sync::atomic::AtomicBool;

type Instant = u8;
const PING: &[u8] = super::super::PING;

struct Parcel {
    bytes: &'static [u8],
    commands: usize,
    deadline: Instant,
    sent: Arc<Gone>,
    outcome: Result<(), Error>,
}
struct Receiver(Arc<AtomicBool>);
impl Drop for Receiver {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}
struct Caller {
    _receiver: Receiver,
    pending: bool,
    parcel: Option<Box<Parcel>>,
    sent: Arc<Gone>,
}
impl Caller {
    fn keep(self) {
        assert!(self.parcel.is_some(), "lost the rejected parcel");
    }
    async fn come_back(&mut self) -> Option<&mut Parcel> {
        if self.pending {
            std::future::pending::<()>().await;
        }
        None
    }
}
struct Request(Caller);
impl Request {
    fn place(&self) -> Place {
        Place::Shared
    }
    fn close(self) -> Option<Caller> {
        Some(self.0)
    }
}
struct Reply;
impl Reply {
    fn new(_: Caller) -> Self {
        panic!("success without a reply")
    }
}
impl Room {
    async fn wait_in_line(&self, _: u64, _: Instant) -> Result<(), Error> {
        panic!("one reservation still fits")
    }
}

struct Refused(Option<Box<Parcel>>);
struct Mailbox {
    room: Arc<Room>,
    accepts: bool,
    claimed: bool,
    pending: bool,
    closed: Arc<AtomicBool>,
    notifications: AtomicU8,
    publications: AtomicU8,
}
impl Mailbox {
    fn send(&self, mail: Option<Box<Parcel>>) -> Result<(), Refused> {
        let Some(parcel) = mail else {
            assert!(
                self.pending && self.closed.load(Ordering::Acquire),
                "notification before receiver close"
            );
            self.notifications.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        };
        assert!(
            self.publications.fetch_add(1, Ordering::Relaxed) == 0,
            "request replayed"
        );
        assert!(!parcel.sent.get() && parcel.deadline == 2);
        assert!(!self.room.taken.enter(Taken::share(1, PING.len())));
        if !self.accepts {
            self.room.close(false);
            return Err(Refused(Some(parcel)));
        }
        if self.claimed {
            assert!(parcel.sent.set());
        }
        if !self.pending {
            self.room.close(false);
        }
        Ok(())
    }
}

struct Shared {
    room: Arc<Room>,
    mailbox: Mailbox,
}
include!(concat!(env!("CARGO_MANIFEST_DIR"), "/proof-caller.rs"));

fn prepare(accepts: bool, claimed: bool, pending: bool) -> (Shared, Request, Arc<Gone>) {
    let room = room();
    let closed = Arc::new(AtomicBool::new(false));
    let share = Taken::share(1, PING.len());
    assert!(room.taken.enter(share)); // Unrelated caller.
    let shared = Shared {
        room: room.clone(),
        mailbox: Mailbox {
            room: room.clone(),
            accepts,
            claimed,
            pending,
            closed: closed.clone(),
            notifications: AtomicU8::new(0),
            publications: AtomicU8::new(0),
        },
    };
    let sent = Arc::new(Gone::new());
    assert!(sent.set()); // A previous completed submission.
    let request = Request(Caller {
        pending,
        _receiver: Receiver(closed),
        parcel: Some(Box::new(Parcel {
            bytes: PING,
            commands: 1,
            deadline: 0,
            sent: sent.clone(),
            outcome: Ok(()),
        })),
        sent: sent.clone(),
    });
    (shared, request, sent)
}

pub(crate) fn loss() {
    let (accepts, claimed): (bool, bool) = kani::any();
    kani::assume(accepts || !claimed);
    let (shared, request, sent) = prepare(accepts, claimed, false);
    let future = pin!(shared.run(request, 2));
    let Poll::Ready(Err(error)) = future.poll(&mut Context::from_waker(Waker::noop())) else {
        panic!("expected immediate loss")
    };
    assert!(shared.mailbox.publications.load(Ordering::Relaxed) == 1);
    assert!(sent.get() == claimed && matches!(error.kind(), Kind::Closed));
    let expected = if claimed {
        (Stage::Reply, Sent::Unknown)
    } else {
        (Stage::Queue, Sent::No)
    };
    assert!(
        (error.stage(), error.sent()) == expected,
        "caller lost dispatch ambiguity"
    );
    if !accepts {
        // Probe the bare balance after closure, without reopening Room.
        let room = &shared.room;
        let share = Taken::share(1, PING.len());
        assert!(
            room.taken.enter(share),
            "failed publication kept its reservation"
        );
        assert!(!room.taken.enter(share), "unrelated charge was lost");
    }
    kani::cover!(!accepts, "failed publication");
    kani::cover!(accepts && !claimed, "driver gone before claim");
    kani::cover!(claimed, "driver gone after claim before first write");
}

// Dropping a Pending future executes Waits::drop. A previous notification
// can absorb this one only after this caller's receiver has closed.
pub(crate) fn cancel() {
    let (claimed, earlier): (bool, bool) = kani::any();
    let (shared, request, sent) = prepare(true, claimed, true);
    if earlier {
        assert!(shared.room.left.tell());
    }
    {
        let future = pin!(shared.run(request, 2));
        assert!(
            future
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert!(!shared.mailbox.closed.load(Ordering::Acquire));
    }
    assert!(shared.mailbox.closed.load(Ordering::Acquire));
    assert!(shared.mailbox.publications.load(Ordering::Relaxed) == 1);
    assert!(sent.get() == claimed && !sent.set() && !sent.withdraw());
    let wakes = shared.mailbox.notifications.load(Ordering::Relaxed);
    assert!(
        wakes == u8::from(!claimed && !earlier),
        "incorrect cancellation wake count"
    );
    assert!(shared.room.left.tell() == (claimed && !earlier));
    kani::cover!(!claimed && !earlier, "new cancellation wake");
    kani::cover!(!claimed && earlier, "coalesced cancellation");
    kani::cover!(claimed && !earlier, "no wake after dispatch");
}
