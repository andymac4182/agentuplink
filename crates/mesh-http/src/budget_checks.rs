//! Common witnesses for the native trait object and the concrete Kani model.
//! The checked limiter and the assertions are identical in both executions.
use super::{
    Arc, AtomicBool, AtomicUsize, BodyBudget, LimitExceeded, Ordering, SharedByteBudget,
    SharedByteLimit, reserve_counter,
};

pub(super) fn check_local(
    stream_used: usize,
    connection_used: usize,
    length: usize,
    max_chunk: usize,
    max_stream: usize,
    max_connection: usize,
) -> (bool, bool, bool) {
    let budget = Arc::new(BodyBudget {
        direction_closed: AtomicBool::new(false),
        stream: AtomicUsize::new(stream_used),
        connection: Arc::new(AtomicUsize::new(connection_used)),
        max_stream,
        max_connection,
        max_chunk,
        shared: None,
    });
    let result = budget.reserve(length);
    let stream_fits = stream_used + length <= max_stream;
    let connection_fits = connection_used + length <= max_connection;
    let chunk_fits = length <= max_chunk;

    if !chunk_fits {
        assert!(matches!(
            &result,
            Err(LimitExceeded::Chunk { observed, maximum })
                if *observed == length && *maximum == max_chunk
        ));
    } else if !stream_fits {
        assert!(matches!(
            &result,
            Err(LimitExceeded::Body { observed, maximum })
                if *observed == stream_used + length && *maximum == max_stream
        ));
    } else if !connection_fits {
        assert!(matches!(
            &result,
            Err(LimitExceeded::Body { observed, maximum })
                if *observed == connection_used + length && *maximum == max_connection
        ));
    } else {
        let charge = result.unwrap();
        assert_eq!(budget.stream.load(Ordering::Acquire), stream_used + length);
        assert_eq!(
            budget.connection.load(Ordering::Acquire),
            connection_used + length
        );
        drop(charge);
    }

    assert_eq!(budget.stream.load(Ordering::Acquire), stream_used);
    assert_eq!(budget.connection.load(Ordering::Acquire), connection_used);
    (chunk_fits, stream_fits, connection_fits)
}

// A synchronous shared owner with checked counter semantics and observable
// callback counts. The implementation is a fixture, the calling code is pinned.
#[derive(Debug)]
pub(super) struct CheckedLimit {
    used: Arc<AtomicUsize>,
    releases: Arc<AtomicUsize>,
    maximum: usize,
}

impl SharedByteLimit for CheckedLimit {
    fn reserve(&self, bytes: usize) -> Result<(), LimitExceeded> {
        assert!(bytes > 0);
        reserve_counter(&self.used, bytes, self.maximum)
    }

    fn release(&self, bytes: usize) {
        assert!(bytes > 0);
        assert!(self.used.fetch_sub(bytes, Ordering::AcqRel) >= bytes);
        assert_eq!(self.releases.fetch_add(1, Ordering::AcqRel), 0);
    }
}

pub(super) fn check_shared(length: usize, previous: usize, maximum: usize) {
    let used = Arc::new(AtomicUsize::new(previous));
    let releases = Arc::new(AtomicUsize::new(0));
    let limit = SharedByteBudget::new(CheckedLimit {
        used: used.clone(),
        releases: releases.clone(),
        maximum,
    });
    let connection = Arc::new(AtomicUsize::new(3));
    let budget = BodyBudget::new_with_shared_bytes(connection.clone(), 9, 10, 7, Some(limit));
    budget.stream.store(2, Ordering::Release);
    let result = budget.reserve(length);
    if previous + length > maximum {
        assert!(matches!(result,
            Err(LimitExceeded::Body { observed, maximum: limit })
                if observed == previous + length && limit == maximum
        ));
        assert_eq!(releases.load(Ordering::Acquire), 0);
    } else {
        let charge = Arc::new(result.unwrap());
        let retained = charge.clone();
        drop(charge);
        assert_eq!(used.load(Ordering::Acquire), previous + length);
        assert_eq!(budget.stream.load(Ordering::Acquire), 2 + length);
        assert_eq!(connection.load(Ordering::Acquire), 3 + length);
        assert_eq!(releases.load(Ordering::Acquire), 0);
        drop(retained);
        assert_eq!(releases.load(Ordering::Acquire), usize::from(length > 0));
    }
    assert_eq!(used.load(Ordering::Acquire), previous);
    assert_eq!(budget.stream.load(Ordering::Acquire), 2);
    assert_eq!(connection.load(Ordering::Acquire), 3);
}

#[test]
fn production_local_limits_cover_the_entire_bounded_model() {
    // Six independent three-bit inputs, matching the Kani domains.
    for word in 0..8_usize.pow(6) {
        let [
            stream,
            connection,
            length,
            chunk_limit,
            stream_limit,
            connection_limit,
        ] = [0, 3, 6, 9, 12, 15].map(|shift| (word >> shift) & 7);
        check_local(
            stream,
            connection,
            length,
            chunk_limit,
            stream_limit,
            connection_limit,
        );
    }
}

#[test]
fn production_shared_trait_object_covers_the_entire_bounded_model() {
    for maximum in 0..=7 {
        for previous in 0..=maximum {
            for length in 0..=7 {
                check_shared(length, previous, maximum);
            }
        }
    }
}
