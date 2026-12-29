//! Shared, non-waiting admission for bounded cache tiers.
//!
//! A tier budget accounts for bytes and entries independently. A successful
//! reservation owns both charges and releases them on drop, so cancellation
//! and early returns cannot leak capacity. Disk tiers can also account for
//! the free-space headroom required by the backing volume.

use crate::budget::{Capacity, Charge};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

type FreeSpaceProbe = dyn Fn() -> Option<usize> + Send + Sync + 'static;

struct Headroom {
    minimum_free: usize,
    pending: AtomicUsize,
    pending_reservations: AtomicUsize,
    free_space: Arc<FreeSpaceProbe>,
}

impl std::fmt::Debug for Headroom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Headroom")
            .field("minimum_free", &self.minimum_free)
            .field("pending", &self.pending.load(Ordering::Relaxed))
            .field(
                "pending_reservations",
                &self.pending_reservations.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

impl Headroom {
    fn try_charge(self: &Arc<Self>, bytes: usize) -> Option<HeadroomCharge> {
        // Reserve before observing free space. A probe taken before the
        // reservation can miss a write which commits in between those steps.
        let captured_total = reserve_total(&self.pending, bytes)?;
        if reserve_total(&self.pending_reservations, 1).is_none() {
            self.pending.fetch_sub(bytes, Ordering::Release);
            return None;
        }
        let charge = HeadroomCharge {
            headroom: Arc::clone(self),
            bytes,
        };
        let observed_free = (self.free_space)()?;
        let writable = observed_free.checked_sub(self.minimum_free)?;
        (captured_total <= writable).then_some(charge)
    }
}

fn reserve_total(counter: &AtomicUsize, amount: usize) -> Option<usize> {
    let mut used = counter.load(Ordering::Acquire);
    loop {
        let next = used.checked_add(amount)?;
        match counter.compare_exchange_weak(used, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(next),
            Err(observed) => used = observed,
        }
    }
}

#[derive(Debug)]
struct HeadroomCharge {
    headroom: Arc<Headroom>,
    bytes: usize,
}

impl HeadroomCharge {
    fn shrink_to(&mut self, bytes: usize) {
        if bytes < self.bytes {
            self.headroom
                .pending
                .fetch_sub(self.bytes - bytes, Ordering::Release);
            self.bytes = bytes;
        }
    }
}

impl Drop for HeadroomCharge {
    fn drop(&mut self) {
        self.shrink_to(0);
        self.headroom
            .pending_reservations
            .fetch_sub(1, Ordering::Release);
    }
}

/// A shared byte and entry budget for one cache tier.
///
/// Construct this once and clone its `Arc` into every store using the same
/// budget. `try_admit` never waits or queues work. It returns `None` when a
/// byte, entry, or configured disk-headroom limit would be exceeded.
#[derive(Debug)]
pub struct TierBudget {
    bytes: Arc<Capacity>,
    entries: Arc<Capacity>,
    byte_limit: usize,
    entry_limit: usize,
    headroom: Option<Arc<Headroom>>,
}

impl TierBudget {
    /// Create a fixed in-memory or disk budget with independent byte and
    /// entry limits. Zero limits are valid and reject positive charges.
    pub fn new(byte_limit: usize, entry_limit: usize) -> Self {
        Self {
            bytes: Arc::new(Capacity::new(byte_limit)),
            entries: Arc::new(Capacity::new(entry_limit)),
            byte_limit,
            entry_limit,
            headroom: None,
        }
    }

    /// Create a budget that also keeps `minimum_free_bytes` available on the
    /// filesystem observed by `free_space`. Each reservation joins an atomic
    /// pending total before the probe runs. The probe must return current free
    /// bytes available to this process, or `None` if observation failed.
    ///
    /// Existing files should be restored with [`Self::try_restore_existing`]
    /// because the filesystem observation already includes their bytes.
    pub fn with_headroom_probe(
        byte_limit: usize,
        entry_limit: usize,
        minimum_free_bytes: usize,
        free_space: impl Fn() -> Option<usize> + Send + Sync + 'static,
    ) -> Self {
        Self {
            bytes: Arc::new(Capacity::new(byte_limit)),
            entries: Arc::new(Capacity::new(entry_limit)),
            byte_limit,
            entry_limit,
            headroom: Some(Arc::new(Headroom {
                minimum_free: minimum_free_bytes,
                pending: AtomicUsize::new(0),
                pending_reservations: AtomicUsize::new(0),
                free_space: Arc::new(free_space),
            })),
        }
    }

    /// Build a budget whose headroom probe observes the filesystem containing
    /// `path` with Unix `statvfs`. Observation errors fail closed. The free
    /// space probe runs for each new reservation, and pending reservations are
    /// bounded atomically against the observation.
    #[cfg(all(feature = "disk", unix))]
    pub fn disk_with_headroom(
        byte_limit: usize,
        entry_limit: usize,
        path: impl AsRef<std::path::Path>,
        minimum_free_bytes: usize,
    ) -> Result<Self, HeadroomError> {
        let path = path.as_ref().to_path_buf();
        let probe_path = path.clone();
        let probe = move || {
            let stat = rustix::fs::statvfs(&probe_path).ok()?;
            let available = u128::from(stat.f_bavail).checked_mul(u128::from(stat.f_frsize))?;
            Some(usize::try_from(available).unwrap_or(usize::MAX))
        };
        if probe().is_none() {
            return Err(HeadroomError::CannotObserve(path));
        }
        Ok(Self::with_headroom_probe(
            byte_limit,
            entry_limit,
            minimum_free_bytes,
            probe,
        ))
    }

    /// Reserve `bytes` and one entry for a new write or fill. When headroom is
    /// enabled, the atomically captured pending byte total is checked against
    /// a fresh free-space observation. Call [`Reservation::commit`] only after
    /// the write has been materialized and published.
    pub fn try_admit(&self, bytes: usize) -> Option<Reservation> {
        self.try_admit_with_entries(bytes, 1)
    }

    /// Reserve bytes and a selected number of entries for a new write. A
    /// zero-entry reservation is useful while staging a replacement file.
    pub fn try_admit_with_entries(&self, bytes: usize, entries: usize) -> Option<Reservation> {
        self.try_admit_inner(bytes, entries, true)
    }

    /// Reserve bytes for a staged write without consuming an entry slot.
    pub fn try_admit_bytes(&self, bytes: usize) -> Option<Reservation> {
        self.try_admit_with_entries(bytes, 0)
    }

    /// Charge an entry that already exists on disk, such as during store
    /// reconciliation. Existing data is included in the filesystem's free
    /// space observation, so this reserves the configured byte and entry
    /// capacities without adding a second pending headroom charge.
    pub fn try_restore_existing(&self, bytes: usize) -> Option<Reservation> {
        self.try_admit_inner(bytes, 1, false)
    }

    fn try_admit_inner(
        &self,
        bytes: usize,
        entries: usize,
        check_headroom: bool,
    ) -> Option<Reservation> {
        let byte_charge = self.bytes.try_charge(bytes)?;
        let entry_charge = self.entries.try_charge(entries)?;
        let headroom_charge = if check_headroom {
            match &self.headroom {
                Some(headroom) => Some(headroom.try_charge(bytes)?),
                None => None,
            }
        } else {
            None
        };
        Some(Reservation {
            byte_charge,
            entry_charge,
            headroom_charge,
        })
    }

    /// Remaining configured byte capacity. This is a snapshot for
    /// diagnostics; only `try_admit` reserves space.
    pub fn available_bytes(&self) -> usize {
        self.bytes.available()
    }

    /// Bytes reserved against a configured filesystem headroom floor.
    ///
    /// `Some(0)` means the budget has a headroom probe and no write is
    /// currently pending. `None` means this budget does not track filesystem
    /// headroom. This is a diagnostic snapshot; only admission reserves space.
    pub fn pending_headroom_bytes(&self) -> Option<usize> {
        self.headroom
            .as_ref()
            .map(|headroom| headroom.pending.load(Ordering::Acquire))
    }

    /// Number of live reservations against a configured filesystem headroom
    /// floor. This is a diagnostic snapshot.
    pub fn pending_headroom_reservations(&self) -> Option<usize> {
        self.headroom
            .as_ref()
            .map(|headroom| headroom.pending_reservations.load(Ordering::Acquire))
    }

    /// Configured byte capacity. This does not include filesystem free-space
    /// headroom and does not change as charges are acquired or released.
    pub const fn byte_limit(&self) -> usize {
        self.byte_limit
    }

    /// Remaining configured entry capacity. This is a snapshot for
    /// diagnostics; only `try_admit` reserves space.
    pub fn available_entries(&self) -> usize {
        self.entries.available()
    }

    /// Configured entry capacity. This does not change as charges are
    /// acquired or released.
    pub const fn entry_limit(&self) -> usize {
        self.entry_limit
    }
}

/// An error while initially validating a disk headroom path.
#[cfg(all(feature = "disk", unix))]
#[derive(Debug)]
pub enum HeadroomError {
    /// `statvfs` could not obtain a free-space observation for this path.
    CannotObserve(std::path::PathBuf),
}

#[cfg(all(feature = "disk", unix))]
impl std::fmt::Display for HeadroomError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CannotObserve(path) => {
                write!(
                    f,
                    "cannot observe filesystem free space at {}",
                    path.display()
                )
            }
        }
    }
}

#[cfg(all(feature = "disk", unix))]
impl std::error::Error for HeadroomError {}

/// An owned reservation for one entry and a byte charge.
///
/// Move this with the data it covers and release it by dropping the guard.
/// The same drop behavior handles cancellation and early returns. This guard
/// performs no per-charge heap allocation.
#[derive(Debug)]
#[must_use = "dropping the reservation immediately releases its budget"]
pub struct Reservation {
    byte_charge: Charge,
    entry_charge: Charge,
    headroom_charge: Option<HeadroomCharge>,
}

impl Reservation {
    /// Bytes currently held by this reservation.
    pub fn bytes(&self) -> usize {
        self.byte_charge.amount()
    }

    /// Return unused bytes now. Reservations never grow through this method.
    pub fn shrink_to(&mut self, bytes: usize) {
        self.byte_charge.shrink_to(bytes);
        if let Some(headroom) = &mut self.headroom_charge {
            headroom.shrink_to(bytes);
        }
    }

    /// Mark bytes as materialized on disk and stop counting them as a pending
    /// reservation. Call this only after the write and publish succeed so the
    /// next free-space observation can account for the allocated bytes.
    pub fn commit(&mut self) {
        self.headroom_charge = None;
    }

    /// Entries held by this guard, as selected by the admission call.
    pub fn entries(&self) -> usize {
        self.entry_charge.amount()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paired_byte_and_entry_charges_roll_back_and_release() {
        let budget = TierBudget::new(10, 1);
        assert_eq!(budget.byte_limit(), 10);
        assert_eq!(budget.entry_limit(), 1);
        let held = budget.try_admit(7).unwrap();
        assert_eq!(held.bytes(), 7);
        assert_eq!(held.entries(), 1);
        assert!(budget.try_admit(1).is_none());
        drop(held);
        assert_eq!(budget.available_bytes(), 10);
        assert_eq!(budget.available_entries(), 1);
    }

    #[test]
    fn overflow_and_zero_limits_fail_without_leaking_a_partial_charge() {
        let budget = TierBudget::new(usize::MAX, 1);
        let all = budget.try_admit(usize::MAX).unwrap();
        assert!(budget.try_admit(1).is_none());
        assert!(budget.try_admit(0).is_none());
        drop(all);
        let zero = TierBudget::new(0, 0);
        assert!(zero.try_admit(0).is_none());
        assert_eq!(zero.available_bytes(), 0);
        assert_eq!(zero.available_entries(), 0);
    }

    #[test]
    fn headroom_uses_current_free_space_and_releases_on_drop() {
        let free = Arc::new(AtomicUsize::new(100));
        let source = Arc::clone(&free);
        let budget = TierBudget::with_headroom_probe(200, 3, 40, move || {
            Some(source.load(Ordering::Acquire))
        });
        let held = budget.try_admit(60).unwrap();
        assert_eq!(budget.pending_headroom_bytes(), Some(60));
        assert_eq!(budget.pending_headroom_reservations(), Some(1));
        assert!(budget.try_admit(1).is_none());
        free.store(120, Ordering::Release);
        let next = budget.try_admit(20).unwrap();
        assert_eq!(budget.available_bytes(), 120);
        assert_eq!(budget.pending_headroom_bytes(), Some(80));
        assert_eq!(budget.pending_headroom_reservations(), Some(2));
        drop(held);
        assert_eq!(budget.pending_headroom_bytes(), Some(20));
        assert_eq!(budget.pending_headroom_reservations(), Some(1));
        assert!(budget.try_admit(1).is_some());
        drop(next);
        assert_eq!(budget.pending_headroom_bytes(), Some(0));
        assert_eq!(budget.pending_headroom_reservations(), Some(0));
    }

    #[test]
    fn failed_probe_and_headroom_underflow_reject_without_leaking() {
        let budget = TierBudget::with_headroom_probe(10, 2, 11, || Some(10));
        assert!(budget.try_admit(1).is_none());
        assert_eq!(budget.available_bytes(), 10);
        let failed = TierBudget::with_headroom_probe(10, 2, 0, || None);
        assert!(failed.try_admit(1).is_none());
        assert_eq!(failed.available_entries(), 2);
        assert_eq!(failed.pending_headroom_bytes(), Some(0));
        assert_eq!(failed.pending_headroom_reservations(), Some(0));
        let plain = TierBudget::new(10, 2);
        assert_eq!(plain.pending_headroom_bytes(), None);
        assert_eq!(plain.pending_headroom_reservations(), None);
    }

    #[test]
    fn restore_charges_configured_budget_without_double_charging_headroom() {
        let budget = TierBudget::with_headroom_probe(100, 2, 40, || Some(50));
        let existing = budget.try_restore_existing(30).unwrap();
        assert!(budget.try_admit(20).is_none());
        let new = budget.try_admit(10).unwrap();
        assert_eq!(budget.available_bytes(), 60);
        assert_eq!(budget.pending_headroom_bytes(), Some(10));
        assert_eq!(budget.pending_headroom_reservations(), Some(1));
        drop(existing);
        drop(new);
        assert_eq!(budget.available_bytes(), 100);
        assert_eq!(budget.pending_headroom_bytes(), Some(0));
        assert_eq!(budget.pending_headroom_reservations(), Some(0));
    }

    #[test]
    fn concurrent_reservations_cannot_overbook_any_budget() {
        let free = Arc::new(AtomicUsize::new(1024));
        let source = Arc::clone(&free);
        let budget = Arc::new(TierBudget::with_headroom_probe(1024, 8, 256, move || {
            Some(source.load(Ordering::Acquire))
        }));
        std::thread::scope(|scope| {
            for _ in 0..16 {
                let budget = Arc::clone(&budget);
                scope.spawn(move || {
                    for _ in 0..256 {
                        if let Some(held) = budget.try_admit(64) {
                            assert!(budget.available_bytes() <= 1024 - 64);
                            assert!(budget.available_entries() < 8);
                            std::thread::yield_now();
                            drop(held);
                        }
                    }
                });
            }
        });
        assert_eq!(budget.available_bytes(), 1024);
        assert_eq!(budget.available_entries(), 8);
    }
}
