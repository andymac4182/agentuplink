// Turn and poll are production items. The stream supplies only a write
// decision. Each poll starts with the indicated read already buffered.
use crate::error::{Kind, Violation};
use crate::reply::{ReplyLimits, Scan, Scanner};
use std::task::{Context, Poll, Waker, ready};

struct Parcel {
    bytes: Vec<u8>,
}
trait AsyncRead {}
trait AsyncWrite {
    fn ready(&self) -> bool;
}
struct Stream(bool);
impl AsyncRead for Stream {}
impl AsyncWrite for Stream {
    fn ready(&self) -> bool {
        self.0
    }
}

fn make_room(_: &mut Vec<u8>, _: usize) {}
fn look<S: AsyncRead>(_: &mut S, _: &mut Vec<u8>, _: &mut Context<'_>) -> Poll<Result<(), Kind>> {
    Poll::Pending
}

include!("turn.rs");

impl Turn {
    fn write<S: AsyncWrite>(
        &mut self,
        stream: &mut S,
        bytes: &[u8],
        _: &mut Context<'_>,
    ) -> Poll<Result<(), Kind>> {
        if !stream.ready() {
            return Poll::Pending;
        }
        self.written = bytes.len();
        Poll::Ready(Ok(()))
    }
}

struct Lease {
    turn: Turn,
    scanner: Scanner,
    parcel: Parcel,
}

impl Lease {
    fn new(left: usize, cap: usize, values: usize, early: &[u8]) -> Self {
        let mut bytes = Vec::with_capacity(17);
        bytes.extend_from_slice(b"req");
        let mut buffered = Vec::with_capacity(17);
        buffered.extend_from_slice(early);
        Self {
            turn: Turn {
                written: 1,
                flushed: false,
                early: buffered,
                at: 0,
                left,
            },
            scanner: Scanner::new(ReplyLimits {
                bytes: cap,
                values,
                ..ReplyLimits::default()
            }),
            parcel: Parcel { bytes },
        }
    }

    fn poll(&mut self, flush: bool) -> Poll<Result<(), Kind>> {
        self.turn.poll(
            &mut Stream(flush),
            &mut self.scanner,
            &mut self.parcel,
            &mut Context::from_waker(Waker::noop()),
        )
    }
}

#[kani::proof]
#[kani::unwind(11)]
fn blocked() {
    let (which, third): (u8, bool) = kani::any();
    kani::assume(which < 3);
    let owed = 2 + usize::from(third);
    let mut l = match which {
        0 => Lease::new(owed, 9, owed, b":123456\r\n"),
        1 => Lease::new(owed, if third { 12 } else { 9 }, owed, b"+PONG\r\n"),
        _ => Lease::new(owed, 32, owed, b"*1\r\n$-1\r\n"),
    };
    let result = l.poll(false);
    assert!(
        result == Poll::Ready(Err(Kind::Protocol(Violation::Limit))),
        "write stall hid the reply limit"
    );
    assert!(!l.turn.flushed && l.turn.at == 0 && l.turn.left == owed);
    kani::cover!(which == 0 && !third, "no bytes left");
    kani::cover!(which == 1 && third, "five bytes for two replies");
    kani::cover!(which == 2 && !third, "silent with no slot left");
}

#[kani::proof]
#[kani::unwind(11)]
fn flush() {
    const WIRE: &[u8] = b":2\r\n:30\r\n";
    let cut: u8 = kani::any();
    kani::assume(cut <= 9);
    let cut = usize::from(cut);
    let mut l = Lease::new(2, 9, 2, &WIRE[..cut]);
    let left = 2 - usize::from(cut >= 4) - usize::from(cut == 9);
    let credit = (9 - cut, 2 - usize::from(cut > 0) - usize::from(cut > 4));
    assert!(l.poll(false).is_pending());
    assert!(l.turn.at == cut && l.turn.left == left && l.scanner.credit() == credit);
    let flushed = l.poll(true);
    let expected = if cut == 9 {
        Poll::Ready(Ok(()))
    } else {
        Poll::Pending
    };
    assert!(
        flushed == expected
            && l.turn.at == cut
            && l.turn.left == left
            && l.scanner.credit() == credit,
        "early bytes charged twice"
    );
    assert!(l.turn.flushed && l.turn.early.is_empty() && l.parcel.bytes.as_slice() == &WIRE[..cut]);
    if cut < 9 {
        l.parcel.bytes.extend_from_slice(&WIRE[cut..]);
        assert!(l.poll(true) == Poll::Ready(Ok(())));
    }
    assert!(l.turn.at == 9 && l.turn.left == 0 && l.scanner.credit() == (0, 0));
    assert!(l.parcel.bytes.as_slice() == WIRE);
    kani::cover!(cut == 0, "post-flush only");
    kani::cover!(cut == 3, "before first LF");
    kani::cover!(cut == 4, "between replies");
    kani::cover!(cut == 6, "inside second reply");
    kani::cover!(cut == 9, "all replies early");
}

// Both caps admit the two minimum replies after the array. A four-byte
// second reply leaves only two bytes for the third in the smaller case.
#[kani::proof]
#[kani::unwind(11)]
fn three() {
    let fits: bool = kani::any();
    let cap = if fits { 17 } else { 16 };
    let mut l = Lease::new(3, cap, 5, b"*2\r\n+\r\n");
    assert!(l.poll(false).is_pending());
    assert!(l.turn.left == 3 && l.turn.at == 7 && l.scanner.credit() == (cap - 7, 2));
    l.turn.early.extend_from_slice(b"+\r\n");
    assert!(l.poll(false).is_pending());
    assert!(l.turn.left == 2 && l.turn.at == 10 && l.scanner.credit() == (cap - 10, 2));
    l.turn.early.extend_from_slice(b"+X\r\n");
    let second = l.poll(false);
    if fits {
        assert!(second.is_pending());
        assert!(l.turn.left == 1 && l.turn.at == 14 && l.scanner.credit() == (3, 1));
        assert!(l.poll(true).is_pending());
        l.parcel.bytes.extend_from_slice(b"+\r\n");
        assert!(l.poll(true) == Poll::Ready(Ok(())));
        assert!(l.turn.left == 0 && l.turn.at == 17 && l.scanner.credit() == (0, 0));
    } else {
        assert!(second == Poll::Ready(Err(Kind::Protocol(Violation::Limit))));
        assert!(l.turn.at == 10 && l.turn.left == 2 && l.scanner.credit() == (2, 1));
    }
    kani::cover!(fits, "third reply exactly fits");
    kani::cover!(!fits, "second reply leaves too few bytes");
}
