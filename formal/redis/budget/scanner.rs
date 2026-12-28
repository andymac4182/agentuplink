// Included inside the staged production reply module. The caller owns debt.
impl Scanner {
    pub(crate) fn credit(&self) -> (usize, usize) {
        (self.bytes, self.values)
    }
}

fn scanner(bytes: usize, values: usize) -> Scanner {
    Scanner::new(ReplyLimits {
        bytes,
        values,
        ..ReplyLimits::default()
    })
}

// One edge between arbitrary cuts. The caller supplies the actual scanner at
// the start of this frame, its known extent and any following bytes in the
// read. In these frames any length header ends at byte four. Its minimum
// includes the header, the declared payload or children, and any trailer.
struct Frame<'a> {
    wire: &'a [u8],
    end: usize,
    minimum: usize,
    children: usize,
}

impl Frame<'_> {
    // The marker spends one slot. A completed array header prepays children
    // even when none of them have arrived. A bulk trailer costs no slots.
    fn slots(&self, stop: usize) -> usize {
        1 + if stop >= 4 { self.children } else { 0 }
    }

    fn edge(&self, mut s: Scanner, owed: usize, from: usize, to: usize) -> Result<Scan, Violation> {
        let (limit, values) = s.credit();
        let limits = s.limits;
        assert!(s.depth == 0 && s.state == State::Marker);
        assert!(owed > 0 && owed <= 3 && from < self.end && from < to && to <= self.wire.len());
        // Exclude only starts following a terminal prefix. Reads reaching
        // those failures are checked from earlier cuts.
        kani::assume(
            from < limit && (from < 4 || (self.minimum <= limit && values > self.children)),
        );
        if from > 0 {
            assert!(s.scan(&self.wire[..from], owed) == Ok(Scan::More));
            assert!(s.bytes == limit - from, "wrong byte charge");
            assert!(s.values == values - self.slots(from), "wrong prefix slots");
        }
        // Pass the entire read to production. Only the oracle clips it.
        let result = s.scan(&self.wire[from..to], owed);
        let visible = (to - from).min(limit - from);
        let stop = (from + visible).min(self.end);
        let rejected = (stop >= 4 && limit < self.minimum)
            || values < self.slots(stop)
            || (stop < self.end && stop == limit);
        assert!(
            !rejected || result == Err(Violation::Limit),
            "late or missing limit"
        );
        if rejected {
            return result;
        }
        assert!(
            s.limits == limits && s.bytes == limit - stop,
            "wrong byte charge"
        );
        assert!(s.values == values - self.slots(stop), "wrong value charge");
        if stop == self.end {
            // Independent small sums, including equality. A nested More
            // with no spare slots is legal until the outer reply ends.
            let later = owed - 1;
            let fits = limit >= self.end + 3 * later && values >= 1 + self.children + later;
            let expected = if fits {
                Ok(Scan::Whole(self.end - from))
            } else {
                Err(Violation::Limit)
            };
            assert!(result == expected, "wrong outer boundary");
            assert!(s.depth == 0 && s.state == State::Marker);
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
    let slots: u8 = kani::any();
    kani::assume(count >= 1 && count <= 3 && slots >= 1 && slots <= count + 1);
    let total = [4, 9, 12][usize::from(count - 1)];
    let (from, to, limit) = (usize::from(start), usize::from(stop), usize::from(cap));
    kani::assume(from < to && to <= total && from < limit && limit <= total + 1);
    // A scan starting in a later frame is reachable only if each earlier
    // outer boundary admitted the outstanding suffix. Never assume a scan result.
    kani::assume(from < 4 || (slots >= count && cap >= 4 + 3 * (count - 1)));
    kani::assume(from < 9 || cap >= 12);
    let mut s = scanner(limit, slots.into());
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
    assert!(s.values == usize::from(slots) - (usize::from(count) - owed));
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
        count == 3 && from == 8 && limit == 11 && result.is_err(),
        "only two bytes left for the third reply"
    );
    kani::cover!(
        count == 3 && slots == 2 && limit == 12 && to == 4 && result.is_err(),
        "only one slot left for two replies"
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
        wire: b"*2\r\n+\r\n+\r\n+\r\n+\r\n",
        end: 10,
        minimum: 10,
        children: 2,
    };
    let (owed, cap, start, stop): (u8, u8, u8, u8) = kani::any();
    let slots: u8 = kani::any();
    kani::assume(owed >= 1 && owed <= 3 && cap >= 1 && cap <= 17);
    kani::assume(slots >= 1 && slots <= 6 && start < 10 && start < stop && stop <= 16);
    let result = frame.edge(
        scanner(cap.into(), slots.into()),
        owed.into(),
        start.into(),
        stop.into(),
    );
    kani::cover!(
        stop == 4 && cap == 9 && slots >= 3 && result.is_err(),
        "early array limit"
    );
    kani::cover!(
        stop == 4 && cap == 16 && slots == 2 && result.is_err(),
        "header exceeds slot limit"
    );
    kani::cover!(
        owed == 3 && slots == 3 && stop == 7 && result == Ok(Scan::More),
        "prepaid first child"
    );
    kani::cover!(
        start == 7 && cap == 10 && result == Ok(Scan::Whole(3)),
        "outer end"
    );
    kani::cover!(
        stop == 16 && cap == 16 && slots == 5 && owed == 3 && result == Ok(Scan::Whole(10)),
        "two minimum replies fit"
    );
    kani::cover!(
        stop == 10 && cap == 16 && slots == 4 && owed == 3 && result.is_err(),
        "one slot short after the outer end"
    );
}

// The old_whole control must fail on the exact 29662714 input alone.
// No second marker, timer, EOF or further scanner call is available.
#[kani::proof]
#[kani::unwind(10)]
fn held_open() {
    let single: bool = kani::any();
    let mut s = scanner(9, 2);
    let result = s.scan(b":123456\r\n", if single { 1 } else { 2 });
    if single {
        assert!(result == Ok(Scan::Whole(9)) && s.bytes == 0);
    } else {
        assert!(result == Err(Violation::Limit), "waited for another marker");
    }
    kani::cover!(single && result.is_ok(), "same bytes, final reply");
    kani::cover!(!single && result.is_err(), "same bytes, second reply owed");
}

// MGET of one missing key. The array and null child spend the two
// available slots. No input from a second response is available.
#[kani::proof]
#[kani::unwind(10)]
fn exhausted_values() {
    let single: bool = kani::any();
    let mut s = scanner(32, 2);
    let result = s.scan(b"*1\r\n$-1\r\n", if single { 1 } else { 2 });
    assert!(s.credit() == (23, 0));
    if single {
        assert!(result == Ok(Scan::Whole(9)));
    } else {
        assert!(
            result == Err(Violation::Limit),
            "waited after last value slot"
        );
    }
    kani::cover!(single && result.is_ok(), "final null child fits");
    kani::cover!(!single && result.is_err(), "silent with 23 bytes left");
}

// Vary the two balances independently. A successful boundary must leave
// the entire suffix available, including the exact line=0 minimum.
#[kani::proof]
#[kani::unwind(10)]
fn suffix() {
    const SHORTEST: &[u8] = b"+\r\n";
    let (which, cut, later, extra, spare): (u8, u8, u8, u8, u8) = kani::any();
    kani::assume(which < 3 && later <= 2 && spare <= 2);
    kani::assume(extra <= 6 || (which == 1 && extra == 23));
    let frame: &[u8] = match which {
        0 => b"+PONG\r\n",
        1 => b"*1\r\n$-1\r\n",
        _ => SHORTEST,
    };
    let at = usize::from(cut);
    kani::assume(at < frame.len());
    let (later, extra, spare) = (usize::from(later), usize::from(extra), usize::from(spare));
    let slots = 1 + usize::from(which == 1);
    let mut s = Scanner::new(ReplyLimits {
        bytes: frame.len() + extra,
        values: slots + spare,
        line: if which == 0 { 4 } else { 0 },
        ..ReplyLimits::default()
    });
    if at > 0 {
        assert!(
            s.scan(&frame[..at], later + 1) == Ok(Scan::More),
            "rejected prepaid prefix"
        );
        let pending = usize::from(which == 1 && at < 4);
        assert!(s.credit() == (frame.len() - at + extra, spare + pending));
    }
    let result = s.scan(&frame[at..], later + 1);
    assert!(s.credit() == (extra, spare), "suffix charged at admission");
    if extra < later * SHORTEST.len() || spare < later {
        assert!(
            result == Err(Violation::Limit),
            "impossible reply suffix admitted"
        );
    } else {
        assert!(
            result == Ok(Scan::Whole(frame.len() - at)),
            "possible reply suffix rejected"
        );
        if later == 2 {
            assert!(s.scan(SHORTEST, 2) == Ok(Scan::Whole(3)));
            assert!(s.credit() == (extra - 3, spare - 1));
        }
        if later > 0 {
            assert!(s.scan(SHORTEST, 1) == Ok(Scan::Whole(3)));
        }
        assert!(s.credit() == (extra - 3 * later, spare - later));
    }
    kani::cover!(
        which == 0 && extra == 2 && spare == 1 && later == 1 && result.is_err(),
        "short after PONG"
    );
    kani::cover!(
        which == 0 && extra == 5 && spare == 2 && later == 2 && result.is_err(),
        "two need six"
    );
    kani::cover!(
        which == 1 && at == 8 && extra == 23 && spare == 1 && later == 2 && result.is_err(),
        "split null with only one spare slot"
    );
    kani::cover!(
        which == 1 && at == 0 && extra == 23 && spare == 1 && later == 1 && result.is_ok(),
        "fast null and one more"
    );
    kani::cover!(
        which == 1 && at == 4 && later == 2 && result.is_ok() && s.credit() == (0, 0),
        "exact array suffix"
    );
    kani::cover!(
        which == 2 && later == 2 && result.is_ok() && s.credit() == (0, 0),
        "three minimum replies"
    );
}

// The previous integer and a possible header prefix have already been
// debited. Stop at the length LF, before the body or its trailer arrives.
#[kani::proof]
#[kani::unwind(9)]
fn bulk_header() {
    let (which, cut, spare): (u8, u8, u8) = kani::any();
    kani::assume(which < 4 && spare <= 2);
    let header: &[u8] = match which {
        0 => b"$0\r\n",
        1 => b"$3\r\n",
        2 => b"$003\r\n",
        _ => b"*1\r\n$3\r\n",
    };
    let at = usize::from(cut);
    kani::assume(at < header.len());
    let body: &[u8] = if which == 0 { b"\r\n" } else { b"abc\r\n" };
    let cap = header.len() + body.len() - 2 + usize::from(spare);
    let slots = 1 + usize::from(which == 3);
    let mut s = scanner(4 + cap, 1 + slots);
    assert!(s.scan(b":1\r\n", 2) == Ok(Scan::Whole(4)));
    assert!(s.credit() == (cap, slots));
    if at > 0 {
        assert!(s.scan(&header[..at], 1) == Ok(Scan::More));
        assert!(s.credit() == (cap - at, usize::from(which == 3 && at < 4)));
    }
    let result = s.scan(&header[at..], 1);
    if spare < 2 {
        assert!(
            result == Err(Violation::Limit),
            "waited for impossible bulk trailer"
        );
    } else {
        assert!(
            result == Ok(Scan::More) && s.credit() == (body.len(), 0),
            "bulk trailer charged early"
        );
        assert!(s.scan(body, 1) == Ok(Scan::Whole(body.len())));
        assert!(s.credit() == (0, 0));
    }
    kani::cover!(
        which == 0 && spare == 1 && result.is_err(),
        "empty bulk needs CRLF"
    );
    kani::cover!(
        which == 1 && spare == 0 && result.is_err(),
        "no room after payload"
    );
    kani::cover!(
        which == 2 && at == 5 && spare == 2 && result.is_ok(),
        "padded exact header"
    );
    kani::cover!(
        which == 3 && at == 4 && spare == 1 && result.is_err(),
        "nested short trailer"
    );
    kani::cover!(
        which == 3 && spare == 2 && result.is_ok(),
        "nested exact trailer"
    );
}

// A fifth byte can decide the result only if it belongs to this request's
// remaining allowance. The scan receives the entire coalesced tail.
#[kani::proof]
#[kani::unwind(6)]
fn read_cap() {
    let (which, cut, fits): (u8, u8, bool) = kani::any();
    let (at, cap) = (usize::from(cut), 4 + usize::from(fits));
    kani::assume(which < 4 && at < cap);
    let frame = match which {
        0 => b":123x",
        1 => b"+abc\n",
        2 => b":12\rx",
        _ => b":12\r\n",
    };
    let mut s = scanner(4 + cap, 2);
    assert!(s.scan(b":1\r\n", 2) == Ok(Scan::Whole(4)));
    if at > 0 {
        assert!(s.scan(&frame[..at], 1) == Ok(Scan::More));
        assert!(s.credit() == (cap - at, 0));
    }
    let result = s.scan(&frame[at..], 1);
    let expected = match (fits, which) {
        (false, _) => Err(Violation::Limit),
        (true, 0) => Err(Violation::Syntax),
        (true, 1 | 2) => Err(Violation::Framing),
        _ => Ok(Scan::Whole(5 - at)),
    };
    assert!(result == expected, "read beyond remaining cap");
    kani::cover!(
        !fits && which == 0 && at == 0 && result.is_err(),
        "syntax beyond cap"
    );
    kani::cover!(
        !fits && which == 1 && at == 2 && result.is_err(),
        "framing beyond cap"
    );
    kani::cover!(result == Err(Violation::Syntax), "syntax inside cap");
    kani::cover!(result == Err(Violation::Framing), "framing inside cap");
    kani::cover!(result == Ok(Scan::Whole(1)), "exact split integer");
}

// A late checked_sub can also report Limit. The live array count exposes
// whether the fast path actually saw the out-of-budget LF. No error reuse.
#[kani::proof]
#[kani::unwind(6)]
fn clipped_child() {
    let fits: bool = kani::any();
    let mut s = scanner(7 + usize::from(fits), 2);
    assert!(s.scan(b"*1\r\n", 1) == Ok(Scan::More));
    assert!(s.credit() == (3 + usize::from(fits), 0));
    let result = s.scan(b":1\r\n", 1);
    if fits {
        assert!(result == Ok(Scan::Whole(4)) && s.depth == 0 && s.credit() == (0, 0));
    } else {
        assert!(result == Err(Violation::Limit));
        assert!(
            s.depth == 1 && s.open[0] == 1,
            "fast path closed clipped child"
        );
    }
    kani::cover!(fits && result.is_ok(), "child at exact cap");
    kani::cover!(!fits && result.is_err(), "child LF beyond cap");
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
    let result = frame.edge(scanner(9, 3), owed.into(), start.into(), stop.into());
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
    let mut s = scanner(9, 2);
    assert!(s.scan(wire, 2) == Ok(Scan::Whole(4)) && s.credit() == (5, 1));
    let result = s.scan(&wire[4..], 1);
    if exact {
        assert!(
            result == Ok(Scan::Whole(5)) && s.credit() == (0, 0),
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
        minimum: match which {
            2 => 9, // four header, three body, two trailer
            3 => 7, // four header, one minimum child
            _ => 0,
        },
        children: usize::from(which == 3),
    };
    let result = frame.edge(scanner(9, 2), owed.into(), start.into(), stop.into());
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
