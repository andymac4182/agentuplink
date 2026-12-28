// Staged Owed, Driver::answer, answer_in_place and settle use the production
// scanner. No clock, adaptive batching, receive loop or channel machinery.
use crate::error::Violation;
use crate::reply::{ReplyLimits, Scan, Scanner};
use std::collections::VecDeque;

#[derive(Clone, Copy)]
struct Instant;
impl Instant {
    fn now() -> Self {
        Instant
    }
    fn saturating_duration_since(self, _: Self) {}
}

struct Distance {
    batches: usize,
}
impl Distance {
    fn answered(&mut self, _: Instant, _: (), _: bool) {}
}

struct Parcel {
    bytes: Vec<u8>,
    expected: &'static [u8],
    id: u8,
    cancelled: bool,
}

struct Driver {
    scanner: Scanner,
    owed: VecDeque<Owed>,
    batches: usize,
    distance: Distance,
    waiting: Vec<()>,
    attempted: u8,
    received: u8,
}

// Buffers already have room for the entire thirteen-byte input.
fn make_room(_: &mut Vec<u8>, _: usize) {}

include!("driver.rs");

const EXACT: &[u8] = b":2\r\n:30\r\n";
const NEXT: &[u8] = b":7\r\n";

impl Driver {
    fn progress(&mut self, _: Option<Instant>) {}

    fn deliver(&mut self, parcel: Box<Parcel>) {
        assert!(
            parcel.bytes.as_slice() == parcel.expected,
            "wrong reply owner"
        );
        assert!(self.attempted & parcel.id == 0);
        self.attempted |= parcel.id;
        if !parcel.cancelled {
            self.received |= parcel.id;
        }
    }

    fn pair(cancelled: bool) -> Self {
        let parcel = |expected: &'static [u8], id, cancelled| {
            Some(Box::new(Parcel {
                bytes: Vec::with_capacity(13),
                expected,
                id,
                cancelled,
            }))
        };
        Self {
            scanner: Scanner::new(ReplyLimits {
                bytes: 9,
                ..ReplyLimits::default()
            }),
            owed: VecDeque::from([
                Owed {
                    parcel: parcel(EXACT, 1, cancelled),
                    left: 2,
                    ends_batch: None,
                },
                Owed {
                    parcel: parcel(NEXT, 2, false),
                    left: 1,
                    ends_batch: Some(Instant),
                },
            ]),
            batches: 1,
            distance: Distance { batches: 1 },
            waiting: Vec::new(),
            attempted: 0,
            received: 0,
        }
    }

    fn feed(&mut self, input: &[u8], in_place: bool) -> Result<(), Violation> {
        if in_place {
            let bytes = &mut self.owed[0].parcel.as_mut().unwrap().bytes;
            let at = bytes.len();
            bytes.extend_from_slice(input);
            self.answer_in_place(at)
        } else {
            self.answer(input)
        }
    }
}

// A dropped receiver can leave its parcel in the queue. Expiry can instead
// remove the parcel, leaving an outstanding wire position in either case.
#[kani::proof]
#[kani::unwind(11)]
fn silent() {
    let (in_place, detached, cancelled): (bool, bool, bool) = kani::any();
    kani::assume(!detached || !in_place);
    let mut d = Driver::pair(cancelled);
    if detached {
        d.owed[0].parcel = None;
    }
    let result = d.feed(b":123456\r\n", in_place);
    assert!(result == Err(Violation::Limit), "shared reply debt ignored");
    assert!(d.owed.len() == 2 && d.owed[0].left == 2 && d.owed[1].left == 1);
    assert!(d.attempted == 0);
    kani::cover!(in_place && cancelled, "in-place cancelled");
    kani::cover!(detached, "detached");
    kani::cover!(!in_place && !detached && !cancelled, "ordinary live read");
}

#[kani::proof]
#[kani::unwind(11)]
fn neighbour() {
    let (in_place, cancelled, detach): (bool, bool, bool) = kani::any();
    let mut d = Driver::pair(cancelled);
    assert!(d.feed(b":2", in_place).is_ok());
    assert!(d.owed[0].left == 2 && d.scanner.remaining() == 7);
    if detach {
        d.owed[0].parcel = None;
    }
    // The first reply is complete. Its requesting group is still active.
    let in_place = in_place && !detach;
    assert!(d.feed(b"\r\n:3", in_place).is_ok());
    assert!(
        d.owed[0].left == 1 && d.scanner.remaining() == 3,
        "renewed before the last reply"
    );
    assert!(d.attempted == 0 && d.owed.len() == 2);
    // The neighbour has its own limit even in the same read and batch.
    assert!(
        d.feed(b"0\r\n:7\r\n", in_place).is_ok(),
        "missing renewal at settlement"
    );
    assert!(d.owed.is_empty() && d.scanner.remaining() == 9);
    assert!(d.attempted == if detach { 2 } else { 3 });
    assert!(d.received == if detach || cancelled { 2 } else { 3 });
    kani::cover!(in_place && !cancelled, "in-place tail passed to neighbour");
    kani::cover!(!in_place && !detach && cancelled, "cancelled receiver");
    kani::cover!(detach, "expired after partial read");
}
