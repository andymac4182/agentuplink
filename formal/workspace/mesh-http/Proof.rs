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

#[path = "../../../crates/mesh-http/src/budget_checks.rs"]
mod budget_checks;
use budget_checks::CheckedLimit;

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
// SharedByteLimit trait. source.py pins the type substitutions. The
// reservation and drop implementations below have no substitutions.
#[derive(Clone, Debug)]
// BEGIN SOURCE: shared_budget
pub struct SharedByteBudget(Arc<CheckedLimit>);
// END SOURCE: shared_budget

// BEGIN SOURCE: shared_constructor
impl SharedByteBudget {
    /// Attach a transport-owned limit without exposing its counters.
    fn new(limit: CheckedLimit) -> Self {
        Self::from_arc(Arc::new(limit))
    }

    /// Reuse an existing transport-owned limit across stream budgets.
    fn from_arc(limit: Arc<CheckedLimit>) -> Self {
        Self(limit)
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

    let (chunk_fits, stream_fits, connection_fits) = budget_checks::check_local(
        stream_used, connection_used, length, max_chunk, max_stream, max_connection,
    );
    kani::cover!(!chunk_fits);
    kani::cover!(chunk_fits && !stream_fits);
    kani::cover!(chunk_fits && stream_fits && !connection_fits);
    kani::cover!(chunk_fits && stream_fits && connection_fits);
}

#[kani::proof]
#[kani::unwind(6)]
fn shared_refusal_or_final_release_restores_every_counter() {
    let length = usize::from(kani::any::<u8>() % 8);
    let previous = usize::from(kani::any::<u8>() % 8);
    let maximum = usize::from(kani::any::<u8>() % 8);
    kani::assume(previous <= maximum);
    budget_checks::check_shared(length, previous, maximum);
    kani::cover!(previous + length > maximum);
    kani::cover!(length != 0 && previous + length == maximum);
    kani::cover!(length != 0 && previous + length < maximum);
    kani::cover!(length == 0 && previous == maximum);
}
