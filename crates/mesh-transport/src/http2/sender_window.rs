//! Pure sizing for the per-sender HTTP/2 DATA queue.
//!
//! `capacity` is the already validated queue capacity after applying
//! `Semaphore::MAX_PERMITS`. The caller keeps the returned `data_bytes` for
//! the exact `BodyBudget` reservation; only `permits` uses the weighted size.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct QueuePlan {
    pub(super) data_bytes: usize,
    pub(super) permits: Option<u32>,
}

pub(super) fn weight(data_bytes: usize, low_credit: bool) -> usize {
    if low_credit {
        data_bytes.saturating_mul(2)
    } else {
        data_bytes
    }
}

pub(super) fn plan(data_bytes: usize, capacity: usize, low_credit: bool) -> QueuePlan {
    let weight = weight(data_bytes, low_credit);

    QueuePlan {
        data_bytes,
        permits: u32::try_from(weight.min(capacity)).ok(),
    }
}
