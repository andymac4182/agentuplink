//! Best-effort coalescing for concurrent cache misses.
//!
//! Hold a share while waiting for the caller-defined gate and while publishing
//! a result. Always recheck the cache after taking the gate. A full probe window
//! or a race with a departing holder can leave two workers for the same key.
//! Admission limits and cancellation of any asynchronous waits stay with the
//! caller. The table itself holds no tasks, wakers, or results after a flight.
use arc_swap::ArcSwapOption;
use std::{
    borrow::Borrow,
    hash::{DefaultHasher, Hash, Hasher},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

/// Maximum number of neighbouring slots per key.
pub const PROBES: usize = 8;

/// The same starting point used by [Flights::join] and [Flights::forget].
/// Useful for charging related requests to a stable admission counter.
#[inline]
pub fn start_index<Q: ?Sized + Hash>(key: &Q) -> usize {
    let mut hasher = DefaultHasher::new();
    key.hash(&mut hasher);
    hasher.finish() as usize
}

struct Entry<K, S> {
    key: K,
    state: S,
    sharers: AtomicUsize,
}

type Slot<K, S> = ArcSwapOption<Entry<K, S>>;

/// A fixed table with exact key comparison. State is constructed only when
/// trying to install a new flight, never for a hit or a full probe window.
pub struct Flights<K, S> {
    slots: Box<[Slot<K, S>]>,
}

/// A caller's interest in a flight. Dropping the last share frees its slot.
pub struct Share<'a, K, S> {
    slot: &'a Slot<K, S>,
    entry: Arc<Entry<K, S>>,
}

impl<K, S: Default> Flights<K, S> {
    /// Allocate a fixed number of slots.
    ///
    /// # Panics
    ///
    /// Panics if the slot count is not a power of two of at least [PROBES].
    pub fn new(slots: usize) -> Self {
        assert!(slots.is_power_of_two() && slots >= PROBES);
        Self {
            slots: (0..slots).map(|_| ArcSwapOption::empty()).collect(),
        }
    }

    /// The configured number of slots.
    pub fn capacity(&self) -> usize {
        self.slots.len()
    }

    /// Check whether every slot appears empty. Concurrent joins or departures
    /// can change this observation during the scan.
    pub fn is_empty(&self) -> bool {
        self.slots.iter().all(|slot| slot.load().is_none())
    }

    /// Join a flight by borrowed key. Returns None on saturation.
    pub fn join<Q>(&self, key: &Q) -> Option<Share<'_, K, S>>
    where
        Q: ?Sized + Eq + Hash + ToOwned<Owned = K>,
        K: Borrow<Q>,
    {
        self.join_at(key, start_index(key))
    }

    /// Retire active observations made through [Self::join]. Existing
    /// callers retain their own shares. A later join cannot receive the
    /// retired result, and its replacement survives the last old drop.
    pub fn forget<Q>(&self, key: &Q)
    where
        Q: ?Sized + Eq + Hash,
        K: Borrow<Q>,
    {
        let start = start_index(key);
        let mask = self.slots.len() - 1;
        for offset in 0..PROBES {
            let slot = &self.slots[start.wrapping_add(offset) & mask];
            let found = slot.load();
            if found
                .as_ref()
                .is_some_and(|entry| entry.key.borrow() == key)
            {
                slot.compare_and_swap(&*found, None);
            }
        }
    }

    /// Use a caller-provided starting index, e.g. the prefix of an existing
    /// digest. Equal keys should use the same index. Compare the full key
    /// before sharing even when several keys start at the same index.
    pub fn join_at<Q>(&self, key: &Q, start: usize) -> Option<Share<'_, K, S>>
    where
        Q: ?Sized + Eq + ToOwned<Owned = K>,
        K: Borrow<Q>,
    {
        self.join_by(key, start, || key.to_owned())
    }

    fn join_by<Q>(&self, key: &Q, start: usize, copy: impl FnOnce() -> K) -> Option<Share<'_, K, S>>
    where
        Q: ?Sized + Eq,
        K: Borrow<Q>,
    {
        let mask = self.slots.len() - 1;
        let slot_at = |offset| &self.slots[start.wrapping_add(offset) & mask];
        // A finished flight may have left a hole before an existing match.
        // Borrow during the scan so unrelated keys incur no Arc clone.
        let mut vacant = None;
        for offset in 0..PROBES {
            let slot = slot_at(offset);
            match &*slot.load() {
                Some(entry) if entry.key.borrow() == key => {
                    return Some(Share::join(slot, entry));
                }
                Some(_) => {}
                None => {
                    vacant.get_or_insert(offset);
                }
            }
        }

        let first = vacant?;
        let mine = Arc::new(Entry {
            key: copy(),
            state: S::default(),
            sharers: AtomicUsize::new(1),
        });
        // The first vacant slot usually wins. On contention, share the
        // winning entry if it matches, otherwise try the remaining slots.
        for offset in first..PROBES {
            let slot = slot_at(offset);
            let previous =
                slot.compare_and_swap(&None::<Arc<Entry<K, S>>>, Some(Arc::clone(&mine)));
            match &*previous {
                None => return Some(Share { slot, entry: mine }),
                Some(entry) if entry.key.borrow() == key => return Some(Share::join(slot, entry)),
                Some(_) => {}
            }
        }
        None
    }
}

#[cfg(feature = "store")]
impl<S: Default> Flights<crate::key::ByteKey, S> {
    /// Probe by borrowed bytes, retaining a compact key only on insertion.
    pub fn join_bytes_at(
        &self,
        key: &[u8],
        start: usize,
    ) -> Option<Share<'_, crate::key::ByteKey, S>> {
        self.join_by(key, start, || key.into())
    }
}

impl<'a, K, S> Share<'a, K, S> {
    fn join(slot: &'a Slot<K, S>, entry: &Arc<Entry<K, S>>) -> Self {
        entry.sharers.fetch_add(1, Ordering::AcqRel);
        Self {
            slot,
            entry: Arc::clone(entry),
        }
    }

    /// Stop accepting new callers for this observation. Existing holders
    /// can still consume it. A late completion cannot unlink a replacement.
    pub fn retire(&self) {
        self.slot.compare_and_swap(&self.entry, None);
    }

    /// After retirement, check for other references to the observation.
    /// A concurrent probe may also hold a reference. This is an optimization
    /// hint for managing retained resources, never proof of exclusive access.
    pub fn has_other_holders(&self) -> bool {
        Arc::strong_count(&self.entry) > 1
    }

    /// Borrow the state exclusively only once the table, all other shares
    /// and any late probe have released this entry. Retirement alone does
    /// not prove that a waiting caller is done with the state.
    pub fn try_state_mut(&mut self) -> Option<&mut S> {
        Arc::get_mut(&mut self.entry).map(|entry| &mut entry.state)
    }

    /// The gate or other shared state for this specific flight.
    pub fn state(&self) -> &S {
        &self.entry.state
    }
}

impl<K, S> Drop for Share<'_, K, S> {
    fn drop(&mut self) {
        if self.entry.sharers.fetch_sub(1, Ordering::AcqRel) == 1 {
            // A caller joining as we leave still owns its share. If it
            // outlives this slot, its eventual drop cannot evict a replacement.
            self.retire();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn holes_and_wraparound_do_not_hide_matches_or_widen_the_probe() {
        let table = Flights::<String, AtomicUsize>::new(16);
        let mut held = (0..PROBES)
            .map(|n| table.join_at(n.to_string().as_str(), usize::MAX).unwrap())
            .collect::<Vec<_>>();
        held[7].state().store(7, Ordering::Relaxed);
        assert!(table.join_at("other", usize::MAX).is_none());
        drop(held.remove(0));
        let last = table.join_at("7", usize::MAX).unwrap();
        assert_eq!(last.state().load(Ordering::Relaxed), 7);
        let replacement = table.join_at("other", usize::MAX).unwrap();
        drop(held);
        assert_eq!(last.state().load(Ordering::Relaxed), 7);
        drop((replacement, last));
        assert!(table.slots.iter().all(|slot| slot.load().is_none()));
    }

    #[test]
    fn losing_a_late_share_cannot_evict_a_replacement() {
        let table = Flights::<String, AtomicUsize>::new(PROBES);
        let first = table.join("block").unwrap();
        let slot = first.slot;
        // Pause another join after it observed the original slot.
        let observed = slot.load_full().unwrap();
        drop(first);
        let current = table.join("block").unwrap();
        current.state().store(1, Ordering::Relaxed);
        let late = Share::join(slot, &observed);
        assert_eq!(late.state().load(Ordering::Relaxed), 0);
        drop(late);
        assert_eq!(
            table.join("block").unwrap().state().load(Ordering::Relaxed),
            1
        );
        drop(current);
        assert!(table.slots.iter().all(|slot| slot.load().is_none()));
    }

    #[test]
    fn retired_state_is_exclusive_only_after_late_observers_leave() {
        let table = Flights::<String, Option<u32>>::new(PROBES);
        let mut first = table.join("key").unwrap();
        assert!(first.try_state_mut().is_none(), "still published");
        let slot = first.slot;
        // A probe can observe a generation before retiring it and join
        // after the replacement generation has already been installed.
        let seen = slot.load_full().unwrap();
        first.retire();
        let current = table.join("key").unwrap();
        assert!(first.try_state_mut().is_none(), "late probe still holds it");
        let late = Share::join(slot, &seen);
        drop(seen);
        assert!(first.try_state_mut().is_none(), "late share still holds it");
        drop(late);
        *first.try_state_mut().unwrap() = Some(42);
        assert_eq!(*first.state(), Some(42));
        drop(first);
        assert_eq!(*current.state(), None);
        assert!(std::ptr::eq(
            current.state(),
            table.join("key").unwrap().state()
        ));
    }

    #[test]
    fn hits_and_saturation_do_not_copy_keys() {
        #[derive(Eq, PartialEq)]
        struct Key(u8);
        static COPIES: AtomicUsize = AtomicUsize::new(0);
        impl Clone for Key {
            fn clone(&self) -> Self {
                COPIES.fetch_add(1, Ordering::Relaxed);
                Self(self.0)
            }
        }
        let table = Flights::<Key, ()>::new(PROBES);
        let held = (0..PROBES)
            .map(|i| table.join_at(&Key(i as u8), 0).unwrap())
            .collect::<Vec<_>>();
        assert!(table.join_at(&Key(0), 0).is_some());
        assert!(table.join_at(&Key(255), 0).is_none());
        assert_eq!(COPIES.load(Ordering::Relaxed), PROBES);
        drop(held);
        assert!(table.slots.iter().all(|slot| slot.load().is_none()));
    }
}
