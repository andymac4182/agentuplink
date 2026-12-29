use core::cmp::Ordering;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Decision {
    Advance,
    Rollback { highest: u64, received: u64 },
    Conflict { version: u64 },
}

/// Compare a validated approval version with the caller's durable anchor.
pub(super) fn decision(highest: Option<u64>, received: u64) -> Decision {
    let Some(highest) = highest else {
        return Decision::Advance;
    };
    match received.cmp(&highest) {
        Ordering::Greater => Decision::Advance,
        Ordering::Less => Decision::Rollback { highest, received },
        Ordering::Equal => Decision::Conflict { version: received },
    }
}
