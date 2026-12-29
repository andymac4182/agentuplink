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

fn complete_reply(wire: &[u8]) -> reply::Value<'_> {
    let mut scanner = reply::Scanner::new(reply::ReplyLimits::default());
    assert_eq!(scanner.scan(wire, 1), Ok(reply::Scan::Whole(wire.len())));
    reply::Values::new(wire, 1)
        .next()
        .expect("one complete RESP2 reply")
}

macro_rules! reply_shape {
    ($harness:ident, $wire:literal, $matches:expr) => {
        #[kani::proof]
        #[kani::unwind(16)]
        fn $harness() {
            let value = complete_reply($wire);
            let matched = ($matches)(value);
            assert!(matched);
            kani::cover!(matched);
        }
    };
}

use reply::Value;

// Separate fixture types avoid sending a symbolic, varying-sized buffer
// through every scanner branch in one solver query.
reply_shape!(scanner_accepts_status, b"+OK\r\n", |value| matches!(
    value,
    Value::Status(b"OK")
));
reply_shape!(scanner_accepts_error, b"-ERR bad\r\n", |value| matches!(
    value,
    Value::Error(_)
));
reply_shape!(scanner_accepts_integer, b":2\r\n", |value| matches!(
    value,
    Value::Integer(2)
));
reply_shape!(scanner_accepts_bulk, b"$3\r\nfoo\r\n", |value| matches!(
    value,
    Value::Bulk(b"foo")
));
reply_shape!(scanner_accepts_null_bulk, b"$-1\r\n", |value| matches!(
    value,
    Value::Null
));
reply_shape!(scanner_accepts_null_array, b"*-1\r\n", |value| matches!(
    value,
    Value::NullArray
));
#[kani::proof]
#[kani::unwind(6)]
fn reply_reader_keeps_nested_arrays_separate() {
    let mut replies = reply::Values::new(b"*1\r\n*1\r\n:2\r\n", 1);
    let Some(Value::Array(mut outer)) = replies.next() else {
        panic!("expected outer array");
    };
    let Some(Value::Array(mut inner)) = outer.next() else {
        panic!("expected nested array");
    };
    let nested_integer = matches!(inner.next(), Some(Value::Integer(2)));
    assert!(nested_integer);
    assert!(inner.next().is_none());
    assert!(outer.next().is_none());
    assert!(replies.next().is_none());
    kani::cover!(nested_integer);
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
