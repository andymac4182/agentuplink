//! A response can settle dispatch certainty only once. A failed read
//! without a typed refusal settles it just as a successful head does.

use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Refusal {
    Capacity,
    GoAway,
}

/// Owned by the two halves of a single request. The reader publishes
/// the first outcome. The writer never waits for the reader.
#[derive(Default)]
pub(super) struct RefusalEvidence(AtomicU8);

impl RefusalEvidence {
    const UNSEEN: u8 = 0;
    const CAPACITY: u8 = 1;
    const GO_AWAY: u8 = 2;
    const SETTLED: u8 = 3;

    pub(super) fn observe(&self, refusal: Option<Refusal>) {
        let value = match refusal {
            Some(Refusal::Capacity) => Self::CAPACITY,
            Some(Refusal::GoAway) => Self::GO_AWAY,
            None => Self::SETTLED,
        };
        let _ = self
            .0
            .compare_exchange(Self::UNSEEN, value, Ordering::Release, Ordering::Relaxed);
    }

    pub(super) fn after_failed_write(&self, locally_cancelled: bool) -> Option<Refusal> {
        if locally_cancelled {
            return None;
        }
        match self.0.load(Ordering::Acquire) {
            Self::CAPACITY => Some(Refusal::Capacity),
            Self::GO_AWAY => Some(Refusal::GoAway),
            _ => None,
        }
    }
}
