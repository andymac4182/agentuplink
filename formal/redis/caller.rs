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
static SIGNAL: AtomicBool = AtomicBool::new(false);

// Record what actually happened at the two mutually exclusive callbacks.
// Each harness checks its own expected event, including the absence of
// either callback before a held parcel is dropped. Invalid is absorbing.
const PENDING: u8 = 0;
const LOSS: u8 = 1;
const KEPT: u8 = 2;
const INVALID: u8 = 3;
static RETURN: AtomicU8 = AtomicU8::new(PENDING);

fn observe(event: u8) {
    if RETURN
        .compare_exchange(PENDING, event, Ordering::Relaxed, Ordering::Relaxed)
        .is_err()
    {
        RETURN.store(INVALID, Ordering::Relaxed);
    }
}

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
        observe(if answer.is_none() { LOSS } else { INVALID });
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
        let clean = self
            .parcel
            .as_ref()
            .is_some_and(|parcel| parcel.back.is_none());
        observe(if clean { KEPT } else { INVALID });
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
    sweep: Cell<Option<bool>>,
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
                // A second sweep or one before receiver close stays invalid.
                let valid =
                    self.sweep.get().is_none() && self.pending && CLOSED.load(Ordering::Acquire);
                self.sweep.set(Some(valid));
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
        assert!(self.held.take().is_none());
        let won = self.accepts && self.claimed && parcel.sent.set();
        assert!(won == self.claimed && parcel.sent.get() == won);
        if !self.accepts {
            self.room.close(false);
            return Err(Refused(Mail::Command(parcel)));
        }
        if self.pending {
            self.held.set(Some(parcel));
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
            sweep: Cell::new(None),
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

fn loss(accepts: bool, claimed: bool) -> Arc<Room> {
    let (shared, request, sent) = prepare(accepts, claimed, false);
    let error = {
        let future = pin!(shared.run(request, 2));
        let Poll::Ready(Err(error)) = future.poll(&mut Context::from_waker(Waker::noop())) else {
            panic!("missing explicit loss signal")
        };
        error
    };
    assert!(shared.mailbox.publications.load(Ordering::Relaxed) == 1);
    assert!(Arc::strong_count(&shared.mailbox.guard) == 1);
    assert!(shared.mailbox.sweep.get().is_none());
    assert!(CLOSED.load(Ordering::Acquire));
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
    shared.room
}

pub(crate) fn accepted_loss() -> bool {
    let claimed = kani::any();
    loss(true, claimed);
    assert!(
        RETURN.load(Ordering::Relaxed) == LOSS,
        "expected one loss signal"
    );
    assert!(!SIGNAL.load(Ordering::Acquire));
    claimed
}

pub(crate) fn refusal() {
    let room = loss(false, false);
    let event = RETURN.load(Ordering::Relaxed);
    assert!(event != PENDING, "refused caller was not kept");
    assert!(event == KEPT, "refusal retained a sender");
    assert!(!SIGNAL.load(Ordering::Acquire));
    // The unrelated reservation remains, even though admission is closed.
    let taken = &room.taken;
    let share = Taken::share(1, PING.len());
    let refunded = taken.enter(share);
    assert!(refunded, "failed publication kept its reservation");
    assert!(!taken.enter(Taken::share(1, 0)), "excess command refund");
    assert!(!taken.enter(Taken::share(0, 1)), "excess byte refund");
    assert!(!taken.enter(share), "unrelated charge was lost");
    kani::cover!(event == KEPT && refunded, "failed publication");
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
    assert!(
        shared.mailbox.sweep.get() == (!claimed && !earlier).then_some(true),
        "incorrect cancellation wake count"
    );
    assert!(shared.room.left.tell() == (claimed && !earlier));
    assert!(
        RETURN.load(Ordering::Relaxed) == PENDING,
        "premature parcel destruction"
    );
    let parcel = shared.mailbox.held.take().unwrap();
    assert!(parcel.back.is_some() && parcel.abandoned() && parcel.sent.get() == claimed);
    drop(parcel);
    assert!(RETURN.load(Ordering::Relaxed) == LOSS && !SIGNAL.load(Ordering::Acquire));
    earlier
}
