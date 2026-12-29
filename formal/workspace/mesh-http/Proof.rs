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

// BEGIN SOURCE: body_budget
pub struct BodyBudget {
    direction_closed: AtomicBool,
    stream: AtomicUsize,
    connection: Arc<AtomicUsize>,
    max_stream: usize,
    max_connection: usize,
    max_chunk: usize,
}
// END SOURCE: body_budget

impl BodyBudget {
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
