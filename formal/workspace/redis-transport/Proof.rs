#[path = "../../../crates/redis-transport/src/reply/allowance.rs"]
mod allowance;

mod error {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Violation {
        Syntax,
        Framing,
        Limit,
        Unasked,
    }

    #[derive(Clone, Copy)]
    pub struct ErrorLine<'a>(&'a [u8]);

    impl<'a> ErrorLine<'a> {
        pub fn new(text: &'a [u8]) -> Self {
            Self(text)
        }
    }

    impl std::fmt::Debug for ErrorLine<'_> {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(formatter, "Error({} bytes)", self.0.len())
        }
    }
}

#[path = "../../../crates/redis-transport/src/reply.rs"]
mod reply;

#[kani::proof]
fn declared_items_fit_only_with_overhead_and_minimum_wire_bytes() {
    let bytes: usize = kani::any();
    let count: u64 = kani::any();
    let overhead: usize = kani::any();
    let size = if kani::any() { 1 } else { 3 };
    let found = allowance::declared_items(bytes, count, size, overhead);
    let fits = u128::from(count) * size as u128 + overhead as u128 <= bytes as u128;

    assert_eq!(found.is_some(), fits);
    if let Some(found) = found {
        assert_eq!(found as u128, u128::from(count));
    }

    kani::cover!(size == 1 && bytes == 5 && count == 3 && overhead == 2 && fits);
    kani::cover!(size == 3 && bytes == 5 && count == 2 && overhead == 0 && !fits);
    kani::cover!(count == 0 && bytes == 1 && overhead == 2 && !fits);
    kani::cover!(count == u64::MAX && size == 3 && !fits);
}

#[kani::proof]
fn later_pipeline_replies_require_both_budgets() {
    let owed: usize = kani::any();
    let bytes: usize = kani::any();
    let values: usize = kani::any();
    let later = owed.saturating_sub(1);
    let minimum_bytes = 3 * later as u128;
    let fits = allowance::fits_later_replies(owed, bytes, values);

    assert_eq!(fits, minimum_bytes <= bytes as u128 && later <= values);
    kani::cover!(owed == 1 && bytes == 0 && values == 0 && fits);
    kani::cover!(owed == 2 && bytes == 3 && values == 1 && fits);
    kani::cover!(owed == 2 && bytes == 2 && values == 1 && !fits);
    kani::cover!(owed == 2 && bytes == 3 && values == 0 && !fits);
}

#[kani::proof]
// The longest fixture is 12 wire bytes. Kani checks the unwinding assertions.
#[kani::unwind(16)]
fn bounded_scanner_accepts_every_resp2_reply_shape() {
    use reply::{ReplyLimits, Scan, Scanner, Value, Values};

    let wires: [&[u8]; 7] = [
        b"+OK\r\n",
        b"-ERR bad\r\n",
        b":2\r\n",
        b"$3\r\nfoo\r\n",
        b"$-1\r\n",
        b"*-1\r\n",
        b"*1\r\n*1\r\n:2\r\n",
    ];
    let shape: u8 = kani::any();
    kani::assume(shape < wires.len() as u8);
    let wire = wires[usize::from(shape)];
    let mut scanner = Scanner::new(ReplyLimits::default());
    assert_eq!(scanner.scan(wire, 1), Ok(Scan::Whole(wire.len())));

    let value = Values::new(wire, 1)
        .next()
        .expect("one complete RESP2 reply");
    match shape {
        0 => assert!(matches!(value, Value::Status(b"OK"))),
        1 => assert!(matches!(value, Value::Error(_))),
        2 => assert!(matches!(value, Value::Integer(2))),
        3 => assert!(matches!(value, Value::Bulk(bytes) if bytes == b"foo")),
        4 => assert!(matches!(value, Value::Null)),
        5 => assert!(matches!(value, Value::NullArray)),
        6 => {
            let Value::Array(mut values) = value else {
                panic!("expected array")
            };
            let Some(Value::Array(mut nested)) = values.next() else {
                panic!("expected nested array")
            };
            assert!(matches!(nested.next(), Some(Value::Integer(2))));
            assert!(nested.next().is_none());
            assert!(values.next().is_none());
        }
        _ => unreachable!(),
    }

    kani::cover!(shape == 0);
    kani::cover!(shape == 1);
    kani::cover!(shape == 2);
    kani::cover!(shape == 3);
    kani::cover!(shape == 4);
    kani::cover!(shape == 5);
    kani::cover!(shape == 6);
}

#[kani::proof]
#[kani::unwind(4)]
fn bounded_scanner_refuses_resp3_top_level_markers() {
    use reply::{ReplyLimits, Scanner};

    let marker: u8 = kani::any();
    kani::assume(matches!(
        marker,
        b'_' | b'#' | b',' | b'(' | b'%' | b'~' | b'!' | b'=' | b'>' | b'|'
    ));
    let mut scanner = Scanner::new(ReplyLimits::default());
    assert_eq!(scanner.scan(&[marker], 1), Err(error::Violation::Syntax));

    kani::cover!(marker == b'_');
    kani::cover!(marker == b'#');
    kani::cover!(marker == b',');
    kani::cover!(marker == b'(');
    kani::cover!(marker == b'%');
    kani::cover!(marker == b'~');
    kani::cover!(marker == b'!');
    kani::cover!(marker == b'=');
    kani::cover!(marker == b'>');
    kani::cover!(marker == b'|');
}
