// Ordered nanoseconds since origin 0. Clock samples return 1. Only the
// duration operations used by the copied Room methods are modeled.
use crate::words::Left;
use std::cell::{Cell, OnceCell};
use std::ops::Add;
use std::sync::atomic::AtomicU64;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Instant(pub(super) u64);

impl Instant {
    pub(super) fn now() -> Self {
        Self(1)
    }
    pub(super) fn saturating_duration_since(self, earlier: Self) -> Duration {
        Duration(self.0.saturating_sub(earlier.0))
    }
}

pub(super) struct Duration(u64);
impl Duration {
    fn as_nanos(&self) -> u128 {
        u128::from(self.0)
    }
    fn from_nanos(ticks: u64) -> Self {
        Self(ticks)
    }
}

impl Add<Duration> for Instant {
    type Output = Self;
    fn add(self, duration: Duration) -> Self {
        Self(self.0 + duration.0)
    }
}

#[derive(Default)]
struct Wake(Cell<u8>);
impl Wake {
    fn notify_waiters(&self) {
        self.0.set(self.0.get() + 1);
    }
}

pub(super) struct Room {
    refunded: u64,
    origin: Instant,
    drain: AtomicU64,
    pub(super) drain_notice: Left,
    pub(super) outcome: OnceCell<Result<(), Kind>>,
    finished: Wake,
}

impl Room {
    pub(super) fn new() -> Self {
        Self {
            refunded: 0,
            origin: Instant(0),
            drain: AtomicU64::new(u64::MAX),
            drain_notice: Left::new(),
            outcome: OnceCell::new(),
            finished: Wake::default(),
        }
    }

    pub(super) fn notifications(&self) -> u8 {
        self.finished.0.get()
    }
}

include!(concat!(env!("CARGO_MANIFEST_DIR"), "/proof-clock.rs"));

pub(super) fn limits() {
    let room = Room::new();
    let (a, b, c, request): (u64, u64, u64, u64) = kani::any();
    let cap = u64::MAX - 2;
    assert!(room.drain_deadline().is_none());
    assert!(room.until(Instant(request)) == Instant(request));
    assert!(room.shorten(Instant(a)));
    assert!(!room.shorten(Instant(b)), "duplicate pending drain notice");
    let first = a.min(b).min(cap);
    assert!(room.drain_deadline() == Some(Instant(first)));
    room.drain_notice.hear();
    let new_notice = room.shorten(Instant(c));
    assert!(new_notice == (c < first));
    let earliest = c.min(first);
    assert!(
        room.drain_deadline() == Some(Instant(earliest)),
        "lost earliest drain deadline"
    );
    assert!(room.until(Instant(request)) == Instant(request.min(earliest)));
    assert!(room.check_drain().is_ok() == (earliest > 1));
    room.finish(Ok(()));
    let outcome = room.outcome.get().unwrap();
    assert!(outcome.is_ok() == (earliest > 1), "confirmed a late drain");
    if earliest <= 1 {
        assert!(matches!(outcome, Err(Kind::TimedOut)));
    }
    assert!(!room.shorten(Instant(0)));
    room.finish(Err(Kind::Closed));
    assert!(room.drain_deadline().is_none() && room.notifications() == 1);
    assert!(matches!(room.outcome.get(), Some(Ok(()))) == (earliest > 1));
    assert!(matches!(room.outcome.get(), Some(Err(Kind::TimedOut))) == (earliest <= 1));
    kani::cover!(b < a && b == 1 && !new_notice, "coalesced equality");
    kani::cover!(new_notice && c == 0, "wake after collection");
    kani::cover!(earliest == cap, "never encode a deadline as absent");
    kani::cover!(earliest > 1 && request < earliest, "request limit first");
}
