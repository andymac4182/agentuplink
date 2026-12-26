//! Deferred cache fills with separate byte and entry limits. Skipping
//! a fill never implies skipping an authoritative write or invalidation.
use crate::budget::try_reserve;
use crossbeam_queue::ArrayQueue;
use std::sync::atomic::{AtomicUsize, Ordering};

/// The caller supplies the retained size of each entry. Cloned owners
/// are charged independently. Queue publication synchronizes the payload,
/// while the atomic counter enforces only a numeric limit.
pub struct Pending<T> {
    entries: ArrayQueue<(T, usize)>,
    bytes: AtomicUsize,
    limit: usize,
}

struct Batch<'a> {
    counter: &'a AtomicUsize,
    consumed: usize,
}

impl Drop for Batch<'_> {
    fn drop(&mut self) {
        if self.consumed != 0 {
            self.counter.fetch_sub(self.consumed, Ordering::Relaxed);
        }
    }
}

impl<T> Pending<T> {
    /// Reserve space for up to `capacity` entries.
    ///
    /// # Panics
    /// Panics if `capacity` is zero.
    pub fn new(capacity: usize, limit: usize) -> Self {
        Self {
            entries: ArrayQueue::new(capacity),
            bytes: AtomicUsize::new(0),
            limit,
        }
    }

    /// Return ownership on either limit, releasing any partial reservation.
    pub fn try_push(&self, value: T, charge: usize) -> Result<(), T> {
        if try_reserve(&self.bytes, charge, self.limit).is_err() {
            return Err(value);
        }
        self.entries
            .push((value, charge))
            .map_err(|(value, charge)| {
                self.bytes.fetch_sub(charge, Ordering::Relaxed);
                value
            })
    }

    /// Take at most one queue's capacity so fresh arrivals cannot keep
    /// one index turn indefinitely. Hold the byte charges through the
    /// batch, even while the caller is still collecting evicted owners.
    pub fn drain(&self, limit: usize, mut consume: impl FnMut(T)) -> usize {
        let mut batch = Batch {
            counter: &self.bytes,
            consumed: 0,
        };
        let mut count = 0;
        while count < limit.min(self.entries.capacity()) {
            let Some((value, charge)) = self.entries.pop() else {
                break;
            };
            batch.consumed += charge;
            consume(value);
            count += 1;
        }
        count
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Includes charges for any batch currently being drained.
    pub fn reserved_bytes(&self) -> usize {
        self.bytes.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_limits_return_the_original_value_and_rollback_on_a_full_queue() {
        let pending = Pending::new(1, 10);
        pending.try_push("a", 4).unwrap();
        assert_eq!(pending.try_push("b", 5), Err("b"));
        assert_eq!(pending.try_push("c", usize::MAX), Err("c"));
        assert_eq!(pending.reserved_bytes(), 4);
        let count = pending.drain(1, |key| {
            assert_eq!(key, "a");
            assert_eq!(pending.try_push("d", 7), Err("d"));
            pending.try_push("e", 6).unwrap();
            assert_eq!(pending.reserved_bytes(), 10);
        });
        assert_eq!(count, 1);
        assert_eq!(pending.reserved_bytes(), 6);
        assert_eq!(pending.drain(usize::MAX, |key| assert_eq!(key, "e")), 1);
        assert!(pending.is_empty());
        assert_eq!(pending.reserved_bytes(), 0);
    }

    #[test]
    fn zero_charge_still_consumes_a_slot_and_cannot_extend_a_batch() {
        let pending = Pending::new(2, 0);
        pending.try_push(0, 0).unwrap();
        pending.try_push(1, 0).unwrap();
        assert_eq!(pending.try_push(2, 0), Err(2));
        let count = pending.drain(usize::MAX, |v| pending.try_push(v + 2, 0).unwrap());
        assert_eq!(count, 2);
        let mut rest = Vec::new();
        pending.drain(usize::MAX, |v| rest.push(v));
        assert_eq!(rest, [2, 3]);
    }

    #[test]
    fn unwinding_releases_only_the_items_taken() {
        let pending = Pending::new(2, 10);
        pending.try_push(1, 3).unwrap();
        pending.try_push(2, 7).unwrap();
        let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pending.drain(2, |_| panic!("aborted batch"));
        }));
        assert!(failed.is_err());
        assert_eq!(pending.len(), 1);
        assert_eq!(pending.reserved_bytes(), 7);
        pending.drain(1, |v| assert_eq!(v, 2));
        assert_eq!(pending.reserved_bytes(), 0);
    }

    #[test]
    fn concurrent_producers_cannot_exceed_the_byte_limit() {
        let pending = Pending::new(64, 35);
        std::thread::scope(|scope| {
            for producer in 0..8 {
                let queue = &pending;
                scope.spawn(move || {
                    for item in 0..16 {
                        let _ = queue.try_push((producer, item), 3);
                    }
                });
            }
        });
        assert_eq!(pending.len(), 11);
        assert_eq!(pending.reserved_bytes(), 33);
        pending.drain(64, drop);
        assert_eq!(pending.reserved_bytes(), 0);
    }
}
