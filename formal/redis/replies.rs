// Verbatim answer, settle and progress with already delimited frames.
// The production scanner still charges and renews the actual byte budget.
use super::super::{AHEAD, ReplyLimits, Scan, Scanner, Violation};
use super::{Instant, VecDeque};
use std::sync::atomic::{AtomicU8, Ordering};

impl Instant {
    fn saturating_duration_since(self, earlier: Self) -> u8 {
        self.0.saturating_sub(earlier.0)
    }
}

struct Frames(Scanner);
impl Frames {
    fn scan(&mut self, bytes: &[u8]) -> Result<Scan, Violation> {
        assert!(bytes.len() >= 4);
        self.0.proof_frame()
    }
    fn likely_left(&self) -> usize {
        self.0.likely_left()
    }
    fn renew(&mut self) {
        self.0.renew();
    }
}

// Only one fixed-size frame can reach the live parcel. Record the payload
// tag and reject a second append instead of modelling buffer allocation.
struct Buffer(Option<u8>);
impl Buffer {
    fn extend_from_slice(&mut self, part: &[u8]) {
        assert!(part.len() == 4 && self.0.replace(part[1]).is_none());
    }
}
fn make_room(bytes: &mut Buffer, more: usize) {
    assert!(bytes.0.is_none() && more == 4);
}
struct Parcel {
    bytes: Buffer,
}

struct Distance {
    batches: usize,
    finished: usize,
}

impl Distance {
    fn answered(&mut self, _: Instant, _: u8, _: bool) {
        self.finished += 1;
    }
}

struct Driver {
    owed: VecDeque<Owed>,
    waiting: VecDeque<()>,
    batches: usize,
    scanner: Frames,
    distance: Distance,
    silent: Option<Instant>,
}

static DELIVERED: AtomicU8 = AtomicU8::new(0);

impl Driver {
    fn deliver(parcel: Box<Parcel>) {
        assert!(parcel.bytes.0 == Some(b'C'), "wrong reply owner");
        assert!(
            DELIVERED.fetch_add(1, Ordering::Relaxed) == 0,
            "second delivery"
        );
    }
    fn set_silent(&mut self, since: Option<Instant>) {
        self.silent = since;
    }
}
include!(concat!(env!("CARGO_MANIFEST_DIR"), "/proof-replies.rs"));

pub(super) fn debt() {
    let (two, separate): (bool, bool) = kani::any();
    let batches = 1 + usize::from(separate);
    // The first group already received one frame before expiring. Its
    // recipient is gone but its unconsumed frames precede C's reply.
    let mut driver = Driver {
        owed: VecDeque::from([
            Owed {
                parcel: None,
                left: 1 + usize::from(two),
                ends_batch: separate.then_some(Instant(0)),
            },
            Owed {
                parcel: Some(Box::new(Parcel {
                    bytes: Buffer(None),
                })),
                left: 1,
                ends_batch: Some(Instant(0)),
            },
        ]),
        waiting: VecDeque::new(),
        batches,
        scanner: Frames(Scanner::new(ReplyLimits {
            bytes: 12,
            ..ReplyLimits::default()
        })),
        distance: Distance {
            batches,
            finished: 0,
        },
        silent: Some(Instant(0)),
    };
    assert!(driver.scanner.0.proof_frame() == Ok(Scan::Whole(4)));
    assert!(driver.answer(b"+A\r\n").is_ok());
    assert!(driver.owed.len() == if two { 2 } else { 1 });
    assert!(driver.owed[0].left == 1 && driver.owed[0].parcel.is_none() == two);
    assert!(driver.silent == Some(Instant(1)) && DELIVERED.load(Ordering::Relaxed) == 0);
    assert!(driver.batches == if two { batches } else { 1 });
    assert!(
        driver.scanner.0.proof_left() == if two { 4 } else { 12 },
        "reply budget out of step with the queue"
    );
    let input: &[u8] = if two { b"+B\r\n+C\r\n" } else { b"+C\r\n" };
    assert!(driver.answer(input).is_ok());
    assert!(driver.batches == 0 && driver.distance.finished == batches);
    assert!(driver.owed.is_empty() && driver.silent.is_none());
    assert!(driver.scanner.0.proof_left() == 12);
    assert!(driver.answer(b"+D\r\n") == Err(Violation::Unasked));
    assert!(DELIVERED.load(Ordering::Relaxed) == 1);
    kani::cover!(two && separate, "drain and deliver across batches");
    kani::cover!(two && !separate, "drain and deliver within a batch");
    kani::cover!(!two, "last expired frame arrived alone");
}
