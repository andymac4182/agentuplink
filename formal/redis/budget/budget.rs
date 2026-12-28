// Standalone Kani crate. verify.py stages the production items alongside it.
#![forbid(unsafe_code)]
#![allow(dead_code)]

mod error;
mod leased;
mod reply;
mod shared;

mod adapter {
    use crate::error as transport;
    include!("mapping.rs");
}

// Classification starts with a supplied cause. Scanner::scan has no way to
// decide if a command was dispatched. Exercise the owed-return loop from
// Driver::end and the written-byte branch from Line::run independently.
use error::{Error, Kind, Sent, Stage, Violation};
use std::cell::Cell;

struct Parcel<'a>(&'a Cell<Option<Error>>);
impl Parcel<'_> {
    fn go_back(self, result: Result<(), Error>) {
        assert!(self.0.replace(Some(result.unwrap_err())).is_none());
    }
}
struct Owed<'a> {
    parcel: Option<Parcel<'a>>,
}
struct Driver<'a> {
    owed: Vec<Owed<'a>>,
}
struct Turn {
    written: usize,
}

include!("classification.rs");

fn check(error: Error, dispatched: bool) {
    assert!(error.kind() == &Kind::Protocol(Violation::Limit));
    assert!(error.stage() == Stage::Reply);
    let expected = if dispatched { Sent::Unknown } else { Sent::No };
    assert!(error.sent() == expected, "lost dispatch classification");
    let mapped = adapter::failure(error);
    if dispatched {
        assert!(
            matches!(mapped, adapter::Error::OutcomeUnknown),
            "lost unknown outcome"
        );
    } else {
        assert!(matches!(mapped, adapter::Error::NotDispatched));
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn dispatch() {
    let cause = Kind::Protocol(Violation::Limit);
    let returned = Cell::new(None);
    let mut driver = Driver {
        owed: vec![Owed {
            parcel: Some(Parcel(&returned)),
        }],
    };
    driver.fail_owed(&Err(cause.clone()));
    check(returned.take().unwrap(), true);
    let written: usize = kani::any();
    let error = lease_failure(Turn { written }, Err(cause), Stage::Reply).unwrap_err();
    check(error, written != 0);
    kani::cover!(written == 0, "no lease bytes committed");
    kani::cover!(written == 1, "partial lease write");
}
