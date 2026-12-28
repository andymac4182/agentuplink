// Verbatim answer, settle and progress with already delimited frames.
// The production scanner still charges and renews the actual byte budget.
use super::super::{AHEAD, ReplyLimits, Scan, Scanner, Violation};
use super::{Duration, Error, Instant, Kind, Room, Sent, Stage, VecDeque};
use std::sync::atomic::{AtomicU8, Ordering};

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
    deadline: Instant,
}

impl Parcel {
    fn go_back(self: Box<Self>, outcome: Result<(), Error>) {
        assert!(self.bytes.0 == Some(b'C'), "wrong reply owner");
        let status = match outcome {
            Ok(()) => 1,
            Err(e) if e.timed_out() && e.sent() == Sent::Unknown && e.stage() == Stage::Reply => 2,
            _ => panic!("unexpected reply failure"),
        };
        assert!(
            DELIVERED.swap(status, Ordering::Relaxed) == 0,
            "second delivery"
        );
    }
}

struct Distance {
    batches: usize,
    finished: usize,
}

impl Distance {
    fn answered(&mut self, _: Instant, _: Duration, _: bool) {
        self.finished += 1;
    }
}

struct Driver {
    room: Room,
    owed: VecDeque<Owed>,
    waiting: VecDeque<()>,
    batches: usize,
    scanner: Frames,
    distance: Distance,
    silent: Option<Instant>,
}

static DELIVERED: AtomicU8 = AtomicU8::new(0);

impl Driver {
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
    let drain_due: bool = kani::any();
    let mut driver = Driver {
        room: Room::new(),
        owed: VecDeque::from([
            Owed {
                parcel: None,
                left: 1 + usize::from(two),
                ends_batch: separate.then_some(Instant(0)),
            },
            Owed {
                parcel: Some(Box::new(Parcel {
                    bytes: Buffer(None),
                    deadline: Instant(2),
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
    if drain_due {
        assert!(driver.room.shorten(Instant(1)));
    }
    let input: &[u8] = if two { b"+B\r\n+C\r\n" } else { b"+C\r\n" };
    assert!(driver.answer(input).is_ok());
    assert!(driver.batches == 0 && driver.distance.finished == batches);
    assert!(driver.owed.is_empty() && driver.silent.is_none());
    assert!(driver.scanner.0.proof_left() == 12);
    assert!(driver.answer(b"+D\r\n") == Err(Violation::Unasked));
    assert!(DELIVERED.load(Ordering::Relaxed) == if drain_due { 2 } else { 1 });
    kani::cover!(
        drain_due && two,
        "drain cutoff consumed the reply without success"
    );
    kani::cover!(two && separate, "drain and deliver across batches");
    kani::cover!(two && !separate, "drain and deliver within a batch");
    kani::cover!(!two, "last expired frame arrived alone");
}
