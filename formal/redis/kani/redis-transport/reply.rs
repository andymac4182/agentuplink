use super::*;

// Compare the actual scanner's budget checks with wider mathematical sums.
// A frame includes its own header, and a pipeline only renews after its last
// frame. The framing rules themselves are outside this harness.
#[kani::proof]
fn transport_reply_budget() {
    let (bytes, first, second, count): (usize, usize, usize, u64) = kani::any();
    let mut scanner = Scanner::new(ReplyLimits {
        bytes,
        ..ReplyLimits::default()
    });
    let scale = if kani::any() { LEAST } else { 1 };
    let needed = first as u128 + u128::from(count) * scale as u128;
    let fits = scanner.fits(count, scale, first);
    assert!(
        fits.is_ok() == (needed <= bytes as u128),
        "header or body exceeds available bytes"
    );
    if let Ok(n) = fits {
        assert!(n as u64 == count);
    }

    let frame = scanner.whole(first);
    if first > bytes {
        assert!(frame == Err(Violation::Limit));
        return;
    }
    assert!(frame == Ok(Scan::Whole(first)));
    let next_request: bool = kani::any();
    if next_request {
        scanner.renew();
    }
    let next = scanner.whole(second);
    let total = if next_request { 0 } else { first as u128 } + second as u128;
    if total > bytes as u128 {
        assert!(
            next == Err(Violation::Limit),
            "pipeline byte budget exceeded"
        );
    } else {
        assert!(next == Ok(Scan::Whole(second)));
        assert!(scanner.bytes as u128 + total == bytes as u128);
    }
    kani::cover!(
        first > 0 && second > 0 && !next_request && total == bytes as u128,
        "exact fill"
    );
    kani::cover!(
        second == bytes && first > 0 && next_request,
        "renewed budget"
    );
    kani::cover!(
        second == bytes && first > 0 && !next_request,
        "same pipeline"
    );
    kani::cover!(
        count == u64::MAX && scale == 3,
        "unrepresentable length rejected"
    );
}

// The iterator receives a verified frame count, even when adjacent frames
// are already in memory. It cannot advance into the neighbour after zero.
#[kani::proof]
#[kani::unwind(2)]
fn transport_reply_cursor() {
    let live: bool = kani::any();
    let mut values = Values::new(b"+\r\n+b\r\n", usize::from(live));
    if live {
        assert!(matches!(values.next(), Some(Value::Status(b""))));
    }
    assert!(values.is_empty());
    assert!(values.next().is_none() && values.next().is_none());
    assert!(values.rest.len() == if live { 4 } else { 7 });
    kani::cover!(live, "one reply followed by a neighbour");
    kani::cover!(!live, "already empty");
}

// One complete scalar inside a nested array is not necessarily a reply.
// Each counter includes the element currently being decoded.
#[kani::proof]
#[kani::unwind(3)]
fn transport_nested_reply() {
    let (outer, inner): (u32, u32) = kani::any();
    kani::assume(outer > 0 && inner > 0);
    kani::assume(u64::from(outer) + u64::from(inner) <= u64::from(u32::MAX));
    let mut scanner = Scanner::new(ReplyLimits::default());
    scanner.depth = 2;
    scanner.open[0] = outer;
    scanner.open[1] = inner;
    let complete = scanner.value_ends();
    assert!(
        complete == (inner == 1 && outer == 1),
        "premature reply completion"
    );
    if inner > 1 {
        assert!(scanner.depth == 2 && scanner.open[1] == inner - 1);
        assert!(scanner.open[0] == outer);
    } else {
        assert!(scanner.depth == usize::from(outer > 1));
        assert!(scanner.open[0] == outer - 1);
    }
    kani::cover!(complete, "both arrays end");
    kani::cover!(scanner.depth == 1, "only inner array ended");
    kani::cover!(scanner.depth == 2, "inner array still open");
}

// Called by the driver proof with already delimited four-byte frames.
impl Scanner {
    pub(crate) fn proof_frame(&mut self) -> Result<Scan, Violation> {
        self.whole(4)
    }
    pub(crate) fn proof_left(&self) -> usize {
        self.bytes
    }
}
