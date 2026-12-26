//! Atomic admission for bounded queues and cache fills.
//!
//! Callers select the charge, including any minimum per-entry overhead.
//! A successful reservation must be returned exactly once on release.
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Reserve space when only the numeric bound depends on the counter.
/// The owning queue or snapshot must publish the actual data separately.
/// On failure, return the observed usage without changing it.
#[inline]
pub fn try_reserve(counter: &AtomicUsize, charge: usize, limit: usize) -> Result<(), usize> {
    reserve(counter, charge, limit, Ordering::Relaxed, Ordering::Relaxed)
}

/// Reserve using acquire/release ordering for callers synchronizing on
/// outstanding charges. Pair with a release or acquire/release decrement.
#[inline]
pub fn try_reserve_acq_rel(
    counter: &AtomicUsize,
    charge: usize,
    limit: usize,
) -> Result<(), usize> {
    reserve(counter, charge, limit, Ordering::AcqRel, Ordering::Acquire)
}

#[inline]
fn reserve(
    counter: &AtomicUsize,
    charge: usize,
    limit: usize,
    success: Ordering,
    failure: Ordering,
) -> Result<(), usize> {
    let mut used = counter.load(failure);
    loop {
        let Some(next) = used.checked_add(charge).filter(|next| *next <= limit) else {
            return Err(used);
        };
        match counter.compare_exchange_weak(used, next, success, failure) {
            Ok(_) => return Ok(()),
            Err(observed) => used = observed,
        }
    }
}

/// A fixed, non-waiting pool for byte or request admission.
///
/// Use this when callers can refuse work if the pool is full. There is no
/// wait list, hand-off order, close signal or pooling across processes.
#[derive(Debug)]
pub struct Capacity {
    used: AtomicUsize,
    limit: usize,
}

impl Capacity {
    pub const fn new(limit: usize) -> Self {
        Self {
            used: AtomicUsize::new(0),
            limit,
        }
    }

    /// A snapshot for diagnostics. Only a successful charge reserves space.
    #[inline]
    pub fn available(&self) -> usize {
        self.limit - self.used.load(Ordering::Acquire)
    }

    #[inline]
    pub fn try_charge(self: &Arc<Self>, amount: usize) -> Option<Charge> {
        try_reserve_acq_rel(&self.used, amount, self.limit).ok()?;
        Some(Charge {
            pool: Arc::clone(self),
            amount,
        })
    }
}

/// Owned admission. Move this guard with the work and release it by dropping
/// the guard, including on cancellation or early return. No per-charge allocation.
#[derive(Debug)]
#[must_use = "dropping the charge immediately releases the capacity"]
pub struct Charge {
    pool: Arc<Capacity>,
    amount: usize,
}

impl Charge {
    #[inline]
    pub const fn amount(&self) -> usize {
        self.amount
    }

    /// Return unused capacity now. Larger requests never grow the charge.
    #[inline]
    pub fn shrink_to(&mut self, amount: usize) {
        if amount < self.amount {
            self.pool
                .used
                .fetch_sub(self.amount - amount, Ordering::Release);
            self.amount = amount;
        }
    }
}

impl Drop for Charge {
    #[inline]
    fn drop(&mut self) {
        self.shrink_to(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn partial_releases_and_failed_reservations_preserve_the_limit() {
        let pool = Arc::new(Capacity::new(usize::MAX));
        let mut all = pool.try_charge(usize::MAX).unwrap();
        assert_eq!(pool.available(), 0);
        assert!(pool.try_charge(1).is_none());
        all.shrink_to(7);
        all.shrink_to(9);
        assert_eq!(all.amount(), 7);
        assert_eq!(pool.available(), usize::MAX - 7);
        let rest = pool.try_charge(usize::MAX - 7).unwrap();
        drop(all);
        assert_eq!(pool.available(), 7);
        drop(rest);
        assert_eq!(pool.available(), usize::MAX);
        let none = Arc::new(Capacity::new(0));
        let mut zero = none.try_charge(0).unwrap();
        zero.shrink_to(1);
        assert_eq!(zero.amount(), 0);
        assert!(none.try_charge(1).is_none());
    }

    #[test]
    fn concurrent_owners_cannot_spend_or_return_capacity_twice() {
        let pool = Arc::new(Capacity::new(127));
        let held = pool.try_charge(3).unwrap();
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for _ in 0..1024 {
                        if let Some(mut guard) = pool.try_charge(31) {
                            guard.shrink_to(19);
                            assert!(pool.available() <= 127 - 19);
                        }
                    }
                });
            }
            scope.spawn(move || drop(held));
        });
        assert_eq!(pool.available(), 127);
    }

    #[test]
    fn overflow_and_rejection_preserve_the_previous_charge() {
        for take in [try_reserve, try_reserve_acq_rel] {
            let used = AtomicUsize::new(5);
            assert_eq!(take(&used, 0, 4), Err(5));
            assert_eq!(take(&used, 3, 8), Ok(()));
            assert_eq!(take(&used, 1, 8), Err(8));
            assert_eq!(take(&used, usize::MAX, usize::MAX), Err(8));
            assert_eq!(used.load(Ordering::Relaxed), 8);
        }
    }

    #[test]
    fn racing_reservations_never_overbook() {
        let used = AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    for _ in 0..1024 {
                        if try_reserve(&used, 3, 10).is_ok() {
                            assert!(used.load(Ordering::Relaxed) <= 9);
                            assert!(used.fetch_sub(3, Ordering::Relaxed) >= 3);
                        }
                    }
                });
            }
        });
        assert_eq!(used.load(Ordering::Relaxed), 0);
    }
}
