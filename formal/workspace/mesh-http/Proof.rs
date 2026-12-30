use std::fmt;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

#[path = "../../../crates/mesh-cache/src/budget.rs"]
pub mod mesh_cache_budget;

mod mesh_cache {
    pub mod budget {
        pub use crate::mesh_cache_budget::try_reserve_acq_rel;
    }
}

#[derive(Debug, PartialEq, Eq)]
// BEGIN SOURCE: limit_exceeded
pub enum LimitExceeded {
    Chunk { observed: usize, maximum: usize },
    Body { observed: usize, maximum: usize },
}
// END SOURCE: limit_exceeded

// BEGIN SOURCE: shared_limit
pub trait SharedByteLimit: fmt::Debug + Send + Sync {
    /// Admit a positive byte count, rolling back any partial reservation.
    fn reserve(&self, bytes: usize) -> Result<(), LimitExceeded>;
    /// Release a previously admitted count and notify waiting operations.
    fn release(&self, bytes: usize);
}
// END SOURCE: shared_limit

// The harness supplies one concrete implementation of the production
// SharedByteLimit trait. source.py pins the two type substitutions. The
// reservation and drop implementations below have no substitutions.
#[derive(Clone, Debug)]
// BEGIN SOURCE: shared_budget
pub struct SharedByteBudget(Arc<CheckedLimit>);
// END SOURCE: shared_budget

// BEGIN SOURCE: shared_constructor
impl SharedByteBudget {
    /// Attach a transport-owned limit without exposing its counters.
    fn new(limit: CheckedLimit) -> Self {
        Self(Arc::new(limit))
    }
}
// END SOURCE: shared_constructor

// BEGIN SOURCE: body_budget
pub struct BodyBudget {
    direction_closed: AtomicBool,
    stream: AtomicUsize,
    connection: Arc<AtomicUsize>,
    max_stream: usize,
    max_connection: usize,
    max_chunk: usize,
    shared: Option<SharedByteBudget>,
}
// END SOURCE: body_budget

impl BodyBudget {
    // BEGIN SOURCE: budget_constructor
    pub fn new_with_shared_bytes(
        connection: Arc<AtomicUsize>,
        max_stream: usize,
        max_connection: usize,
        max_chunk: usize,
        shared: Option<SharedByteBudget>,
    ) -> Arc<Self> {
        Arc::new(Self {
            direction_closed: AtomicBool::new(false),
            stream: AtomicUsize::new(0),
            connection,
            max_stream,
            max_connection,
            max_chunk,
            shared,
        })
    }
    // END SOURCE: budget_constructor

    // BEGIN SOURCE: reserve
    pub fn reserve(self: &Arc<Self>, length: usize) -> Result<BodyCharge, LimitExceeded> {
        if length > self.max_chunk {
            return Err(LimitExceeded::Chunk {
                observed: length,
                maximum: self.max_chunk,
            });
        }
        reserve_counter(&self.stream, length, self.max_stream)?;
        if let Err(error) = reserve_counter(&self.connection, length, self.max_connection) {
            self.stream.fetch_sub(length, Ordering::AcqRel);
            return Err(error);
        }
        if length != 0
            && let Some(shared) = &self.shared
            && let Err(error) = shared.0.reserve(length)
        {
            self.connection.fetch_sub(length, Ordering::AcqRel);
            self.stream.fetch_sub(length, Ordering::AcqRel);
            return Err(error);
        }
        Ok(BodyCharge {
            budget: self.clone(),
            length,
        })
    }
    // END SOURCE: reserve
}

// BEGIN SOURCE: body_charge
pub struct BodyCharge {
    budget: Arc<BodyBudget>,
    length: usize,
}
// END SOURCE: body_charge

// BEGIN SOURCE: body_charge_drop
impl Drop for BodyCharge {
    fn drop(&mut self) {
        self.budget.stream.fetch_sub(self.length, Ordering::AcqRel);
        self.budget
            .connection
            .fetch_sub(self.length, Ordering::AcqRel);
        if self.length != 0
            && let Some(shared) = &self.budget.shared
        {
            shared.0.release(self.length);
        }
    }
}
// END SOURCE: body_charge_drop

// BEGIN SOURCE: reserve_counter
fn reserve_counter(
    counter: &AtomicUsize,
    length: usize,
    maximum: usize,
) -> Result<(), LimitExceeded> {
    mesh_cache::budget::try_reserve_acq_rel(counter, length, maximum).map_err(|used| {
        LimitExceeded::Body {
            observed: used.saturating_add(length),
            maximum,
        }
    })
}
// END SOURCE: reserve_counter

#[kani::proof]
#[kani::unwind(5)]
fn body_reservation_bounds_both_counters_and_rolls_back_refusal() {
    let stream_used = kani::any::<u8>() as usize % 8;
    let connection_used = kani::any::<u8>() as usize % 8;
    let length = kani::any::<u8>() as usize % 8;
    let max_chunk = kani::any::<u8>() as usize % 8;
    let max_stream = kani::any::<u8>() as usize % 8;
    let max_connection = kani::any::<u8>() as usize % 8;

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
        assert_eq!(budget.connection.load(Ordering::Acquire), connection_used + length);
        drop(charge);
    }

    assert_eq!(budget.stream.load(Ordering::Acquire), stream_used);
    assert_eq!(budget.connection.load(Ordering::Acquire), connection_used);
    kani::cover!(!chunk_fits);
    kani::cover!(chunk_fits && !stream_fits);
    kani::cover!(chunk_fits && stream_fits && !connection_fits);
    kani::cover!(chunk_fits && stream_fits && connection_fits);
}

// A synchronous shared owner with checked counter semantics and observable
// callback counts. The implementation is a fixture, the calling code is pinned.
#[derive(Debug)]
struct CheckedLimit {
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

#[kani::proof]
#[kani::unwind(6)]
fn shared_refusal_or_final_release_restores_every_counter() {
    let length = usize::from(kani::any::<u8>() % 8);
    let previous = usize::from(kani::any::<u8>() % 8);
    let maximum = usize::from(kani::any::<u8>() % 8);
    kani::assume(previous <= maximum);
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
    kani::cover!(previous + length > maximum);
    kani::cover!(length != 0 && previous + length == maximum);
    kani::cover!(length != 0 && previous + length < maximum);
    kani::cover!(length == 0 && previous == maximum);
}
