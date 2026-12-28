// Poll Shared::run once with immediate capacity. Keep ownership of every
// accepted pending parcel until after the request future is cancelled.
use super::{Arc, AtomicU8, Context, Kind, Ordering, Poll, Room, Taken, Waker, room};
use crate::{
    error::{Error, Sent, Stage},
    reply::Value,
    request::Place,
    words::Gone,
};
use std::cell::Cell;
use std::marker::PhantomData;
use std::pin::pin;
use std::sync::atomic::AtomicBool;

type Instant = u8;
const PING: &[u8] = super::PING;

pub(crate) struct Parcel {
    bytes: &'static [u8],
    commands: usize,
    deadline: Instant,
    sent: Arc<Gone>,
    outcome: Result<(), Error>,
    back: Option<UnboundedSender<Answer>>,
}

include!(concat!(env!("CARGO_MANIFEST_DIR"), "/proof-parcel.rs"));
include!(concat!(env!("CARGO_MANIFEST_DIR"), "/proof-mail.rs"));

// One receiver per harness. A pending receive cannot return a lost parcel
// until the production destructor has actually signalled None.
static CLOSED: AtomicBool = AtomicBool::new(false);
static ATTEMPTS: AtomicU8 = AtomicU8::new(0);
static SIGNAL: AtomicBool = AtomicBool::new(false);

struct UnboundedSender<T>(PhantomData<T>);
impl<T> Clone for UnboundedSender<T> {
    fn clone(&self) -> Self {
        Self(PhantomData)
    }
}
impl UnboundedSender<Answer> {
    fn is_closed(&self) -> bool {
        CLOSED.load(Ordering::Acquire)
    }
    fn send(&self, answer: Answer) -> Result<(), ()> {
        assert!(answer.is_none(), "unexpected success during loss");
        assert!(
            ATTEMPTS.fetch_add(1, Ordering::Relaxed) == 0,
            "second loss signal"
        );
        if self.is_closed() {
            return Err(());
        }
        SIGNAL.store(true, Ordering::Release);
        Ok(())
    }
}

struct UnboundedReceiver<T>(PhantomData<T>);
impl UnboundedReceiver<Answer> {
    fn recv(&mut self) -> impl Future<Output = Option<Answer>> {
        std::future::poll_fn(|_| {
            if SIGNAL.swap(false, Ordering::Acquire) {
                Poll::Ready(Some(None))
            } else {
                Poll::Pending
            }
        })
    }
}
impl<T> Drop for UnboundedReceiver<T> {
    fn drop(&mut self) {
        CLOSED.store(true, Ordering::Release);
    }
}

impl Caller {
    fn keep(self) {
        assert!(self.parcel.is_some(), "lost the rejected parcel");
        assert!(
            self.parcel.as_ref().unwrap().back.is_none(),
            "refusal retained a sender"
        );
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
// No successful return is supplied by this channel. Even entering the
// parser would mean a lost parcel was mistaken for an answer.
struct Values;
impl Values {
    fn new(_: &[u8], _: usize) -> std::iter::Empty<Value<'static>> {
        panic!("reply decoding without a returned parcel")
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

struct Refused(Mail);
struct Mailbox {
    room: Arc<Room>,
    guard: Arc<()>,
    accepts: bool,
    claimed: bool,
    pending: bool,
    held: Cell<Option<Box<Parcel>>>,
    notifications: AtomicU8,
    publications: AtomicU8,
}
impl Mailbox {
    fn send(&self, mail: Mail) -> Result<(), Refused> {
        assert!(
            Arc::strong_count(&self.guard) == 2,
            "publication guard absent"
        );
        let parcel = match mail {
            Mail::Sweep => {
                assert!(
                    self.pending && CLOSED.load(Ordering::Acquire),
                    "notification before receiver close"
                );
                self.notifications.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }
            Mail::Command(parcel) => parcel,
            Mail::Drain => panic!("unexpected drain"),
        };
        assert!(
            self.publications.fetch_add(1, Ordering::Relaxed) == 0,
            "request replayed"
        );
        assert!(!parcel.abandoned() && !parcel.sent.get() && parcel.deadline == 2);
        assert!(!self.room.taken.enter(Taken::share(1, PING.len())));
        if !self.accepts {
            self.room.close(false);
            return Err(Refused(Mail::Command(parcel)));
        }
        if self.claimed {
            assert!(parcel.sent.set());
        }
        if self.pending {
            assert!(self.held.replace(Some(parcel)).is_none());
        } else {
            self.room.close(false);
            drop(parcel);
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
    let guard = Arc::new(());
    let room = room(2, Arc::downgrade(&guard));
    let share = Taken::share(1, PING.len());
    assert!(room.taken.enter(share)); // Unrelated caller.
    let shared = Shared {
        room: room.clone(),
        mailbox: Mailbox {
            room: room.clone(),
            guard,
            accepts,
            claimed,
            pending,
            held: Cell::new(None),
            notifications: AtomicU8::new(0),
            publications: AtomicU8::new(0),
        },
    };
    let sent = Arc::new(Gone::new());
    assert!(sent.set()); // A previous completed submission.
    let request = Request(Caller {
        answers: UnboundedReceiver(PhantomData),
        back: UnboundedSender(PhantomData),
        parcel: Some(Box::new(Parcel {
            bytes: PING,
            commands: 1,
            deadline: 0,
            sent: sent.clone(),
            outcome: Ok(()),
            back: None,
        })),
        sent: sent.clone(),
    });
    (shared, request, sent)
}

pub(crate) fn loss(accepts: bool) -> bool {
    let claimed = accepts && kani::any();
    let (shared, request, sent) = prepare(accepts, claimed, false);
    let future = pin!(shared.run(request, 2));
    let Poll::Ready(Err(error)) = future.poll(&mut Context::from_waker(Waker::noop())) else {
        panic!("missing explicit loss signal")
    };
    assert!(shared.mailbox.publications.load(Ordering::Relaxed) == 1);
    assert!(Arc::strong_count(&shared.mailbox.guard) == 1);
    assert!(ATTEMPTS.load(Ordering::Relaxed) == u8::from(accepts));
    assert!(!SIGNAL.load(Ordering::Acquire));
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
        // The unrelated reservation remains, even though admission is closed.
        let taken = &shared.room.taken;
        let share = Taken::share(1, PING.len());
        assert!(
            taken.enter(share),
            "failed publication kept its reservation"
        );
        assert!(!taken.enter(Taken::share(1, 0)), "excess command refund");
        assert!(!taken.enter(Taken::share(0, 1)), "excess byte refund");
        assert!(!taken.enter(share), "unrelated charge was lost");
    }
    claimed
}

pub(crate) fn cancel(claimed: bool) -> bool {
    let earlier: bool = kani::any();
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
        assert!(!CLOSED.load(Ordering::Acquire));
    }
    assert!(CLOSED.load(Ordering::Acquire));
    assert!(shared.mailbox.publications.load(Ordering::Relaxed) == 1);
    assert!(sent.get() == claimed && !sent.set() && !sent.withdraw());
    let wakes = shared.mailbox.notifications.load(Ordering::Relaxed);
    assert!(
        wakes == u8::from(!claimed && !earlier),
        "incorrect cancellation wake count"
    );
    assert!(shared.room.left.tell() == (claimed && !earlier));
    assert!(
        ATTEMPTS.load(Ordering::Relaxed) == 0,
        "premature parcel destruction"
    );
    let parcel = shared.mailbox.held.take().unwrap();
    assert!(parcel.back.is_some() && parcel.abandoned() && parcel.sent.get() == claimed);
    drop(parcel);
    assert!(ATTEMPTS.load(Ordering::Relaxed) == 1 && !SIGNAL.load(Ordering::Acquire));
    earlier
}
