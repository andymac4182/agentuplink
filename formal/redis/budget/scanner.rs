// Included inside the staged production reply module. The caller owns debt.
impl Scanner {
    pub(crate) fn remaining(&self) -> usize {
        self.bytes
    }
}

fn scanner(bytes: usize) -> Scanner {
    Scanner::new(ReplyLimits {
        bytes,
        ..ReplyLimits::default()
    })
}

// One edge between arbitrary cuts. The caller supplies the actual scanner at
// the start of this frame, its known extent and any following bytes in the
// read. Only the outer end is a reply boundary. A nonzero minimum is the
// header plus the space its length promises, checked at the fourth byte.
struct Frame<'a> {
    wire: &'a [u8],
    end: usize,
    minimum: usize,
    children: usize,
}

impl Frame<'_> {
    fn edge(&self, mut s: Scanner, owed: usize, from: usize, to: usize) -> Result<Scan, Violation> {
        let limit = s.bytes;
        let values = s.values;
        let limits = s.limits;
        assert!(s.depth == 0 && s.state == State::Marker);
        assert!(owed > 0 && owed <= 3 && from < self.end && from < to && to <= self.wire.len());
        // A previous read cannot have exhausted credit or failed fits().
        // Those terminal transitions are checked with a smaller 'from'.
        kani::assume(from < limit && (from < 4 || self.minimum <= limit));
        if from > 0 {
            assert!(s.scan(&self.wire[..from], owed) == Ok(Scan::More));
            assert!(s.bytes == limit - from, "wrong byte charge");
        }
        let result = s.scan(&self.wire[from..to], owed);
        let stop = to.min(self.end);
        let whole = stop == self.end;
        let final_reply = whole && owed == 1;
        if stop > limit || (stop == limit && !final_reply) || (stop >= 4 && self.minimum > limit) {
            assert!(result == Err(Violation::Limit), "late or missing limit");
            return result;
        }
        assert!(
            s.limits == limits && s.bytes == limit - stop,
            "wrong byte charge"
        );
        if whole {
            assert!(
                result == Ok(Scan::Whole(self.end - from)),
                "wrong outer boundary"
            );
            assert!(s.depth == 0 && s.state == State::Marker);
            assert!(s.values == values - 1 - self.children);
        } else {
            assert!(result == Ok(Scan::More) && s.bytes > 0, "partial frame");
            // Confluence: the next cut can use a single prefix again. Live
            // array slots, unlike unused slots, participate in this relation.
            // The reference starts at the same boundary, including the
            // original renewal limits and the charges for earlier replies.
            let mut direct = Scanner::new(limits);
            direct.bytes = limit;
            direct.values = values;
            assert!(direct.scan(&self.wire[..stop], owed) == Ok(Scan::More));
            assert!(s.limits == direct.limits);
            assert!(
                s.state == direct.state && s.bytes == direct.bytes && s.values == direct.values
            );
            assert!(s.depth == direct.depth && s.depth <= 1);
            assert!(s.depth == 0 || s.open[0] == direct.open[0]);
        }
        result
    }
}

// Any nonempty fragment of the one-, two- or three-reply request. Include
// bytes past the next boundary so charging the size of the read will fail.
#[kani::proof]
#[kani::unwind(6)]
fn pipeline() {
    const WIRE: &[u8] = b":2\r\n:30\r\n+\r\n";
    let (count, cap, start, stop): (u8, u8, u8, u8) = kani::any();
    kani::assume(count >= 1 && count <= 3);
    let total = [4, 9, 12][usize::from(count - 1)];
    let (from, to, limit) = (usize::from(start), usize::from(stop), usize::from(cap));
    kani::assume(from < to && to <= total && from < limit && limit <= total + 1);
    let mut s = scanner(limit);
    let mut owed = usize::from(count);
    let (base, end) = if from < 4 {
        (0, 4)
    } else {
        assert!(s.scan(&WIRE[..4], owed) == Ok(Scan::Whole(4)));
        owed -= 1;
        if from < 9 {
            (4, 9)
        } else {
            assert!(s.scan(&WIRE[4..9], owed) == Ok(Scan::Whole(5)));
            owed -= 1;
            (9, 12)
        }
    };
    assert!(s.bytes == limit - base);
    let frame = Frame {
        wire: &WIRE[base..total],
        end: end - base,
        minimum: 0,
        children: 0,
    };
    let result = frame.edge(s, owed, from - base, to - base);
    kani::cover!(owed == 3 && result == Ok(Scan::More), "three still owed");
    kani::cover!(
        from == 2 && to == 12 && result == Ok(Scan::Whole(2)),
        "coalesced tail"
    );
    kani::cover!(
        from == 4 && limit == 9 && result == Ok(Scan::Whole(5)),
        "exact pair"
    );
    kani::cover!(
        from == 8 && limit == 9 && result.is_err(),
        "third still owed"
    );
    kani::cover!(
        from == 11 && limit == 12 && result == Ok(Scan::Whole(1)),
        "last byte"
    );
}

// The first child ends at byte seven. Even with debt one this cannot end
// the outer reply. At the header the real scanner reserves two minimum values.
#[kani::proof]
#[kani::unwind(11)]
fn array() {
    let frame = Frame {
        wire: b"*2\r\n+\r\n+\r\n:7\r\n",
        end: 10,
        minimum: 10,
        children: 2,
    };
    let (owed, cap, start, stop): (u8, u8, u8, u8) = kani::any();
    kani::assume(owed >= 1 && owed <= 3 && cap >= 1 && cap <= 11);
    kani::assume(start < 10 && start < stop && stop <= 14);
    let result = frame.edge(scanner(cap.into()), owed.into(), start.into(), stop.into());
    kani::cover!(
        stop == 4 && cap == 9 && result.is_err(),
        "early array limit"
    );
    kani::cover!(stop == 7 && result == Ok(Scan::More), "first child only");
    kani::cover!(
        start == 7 && cap == 10 && result == Ok(Scan::Whole(3)),
        "outer end"
    );
    kani::cover!(
        stop == 14 && cap == 10 && owed > 1 && result.is_err(),
        "no next marker needed"
    );
}

// The old_whole control must fail on the exact 29662714 input alone.
// No second marker, timer, EOF or further scanner call is available.
#[kani::proof]
#[kani::unwind(10)]
fn held_open() {
    let single: bool = kani::any();
    let mut s = scanner(9);
    let result = s.scan(b":123456\r\n", if single { 1 } else { 2 });
    if single {
        assert!(result == Ok(Scan::Whole(9)) && s.bytes == 0);
    } else {
        assert!(result == Err(Violation::Limit), "waited for another marker");
    }
    kani::cover!(single && result.is_ok(), "same bytes, final reply");
    kani::cover!(!single && result.is_err(), "same bytes, second reply owed");
}

#[kani::proof]
#[kani::unwind(10)]
fn integer_cut() {
    let frame = Frame {
        wire: b":123456\r\n:",
        end: 9,
        minimum: 0,
        children: 0,
    };
    let (owed, start, stop): (u8, u8, u8) = kani::any();
    kani::assume(owed >= 1 && owed <= 3 && start < 9 && start < stop && stop <= 10);
    let result = frame.edge(scanner(9), owed.into(), start.into(), stop.into());
    kani::cover!(
        start == 1 && stop == 8 && result == Ok(Scan::More),
        "interior piece"
    );
    kani::cover!(
        start == 8 && stop == 9 && owed == 2 && result.is_err(),
        "split CRLF"
    );
    kani::cover!(
        stop == 10 && owed == 2 && result.is_err(),
        "marker already buffered"
    );
    kani::cover!(
        stop == 10 && result == Ok(Scan::Whole(9)),
        "neighbour marker untouched"
    );
}

#[kani::proof]
#[kani::unwind(6)]
fn pair() {
    let exact: bool = kani::any();
    let wire = if exact {
        b":2\r\n:30\r\n"
    } else {
        b":2\r\n:0000"
    };
    let mut s = scanner(9);
    assert!(s.scan(wire, 2) == Ok(Scan::Whole(4)) && s.bytes == 5);
    let result = s.scan(&wire[4..], 1);
    if exact {
        assert!(
            result == Ok(Scan::Whole(5)) && s.bytes == 0,
            "exact final reply refused"
        );
    } else {
        assert!(
            result == Err(Violation::Limit),
            "waited inside the last reply"
        );
    }
    kani::cover!(exact, "two complete replies");
    kani::cover!(!exact, "unterminated second integer");
}

// Other nine-byte first replies from wire::pipeline_at_cap. Each also
// has a same-input positive control, with no second reply outstanding.
#[kani::proof]
#[kani::unwind(10)]
fn shapes() {
    let (which, start, stop, owed): (u8, u8, u8, u8) = kani::any();
    kani::assume(which < 4 && start < stop && stop <= 9 && owed >= 1 && owed <= 3);
    let wire = match which {
        0 => b"+123456\r\n",
        1 => b"-ERR xx\r\n",
        2 => b"$3\r\nabc\r\n",
        _ => b"*1\r\n$-1\r\n",
    };
    let frame = Frame {
        wire,
        end: 9,
        minimum: if which >= 2 { 7 } else { 0 },
        children: usize::from(which == 3),
    };
    let result = frame.edge(scanner(9), owed.into(), start.into(), stop.into());
    kani::cover!(which == 0 && owed == 2 && result.is_err(), "status");
    kani::cover!(which == 1 && owed == 2 && result.is_err(), "server error");
    kani::cover!(
        which == 2 && start == 5 && result.is_err(),
        "split bulk body"
    );
    kani::cover!(
        which == 3 && owed == 3 && start == 4 && result.is_err(),
        "null child"
    );
    kani::cover!(owed == 1 && result == Ok(Scan::Whole(9)), "final exact fit");
}
