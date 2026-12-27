//! Read-mostly front for an immutable cache. The caller owns the index,
//! budgets and eviction policy. Index writers serialize publish and retract.
//! Readers never take that turn or wait for the first allocation.
use arc_swap::ArcSwapOption;
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicU64, Ordering},
};

/// A lookup hint for digest or counter keys. Always compare the full key.
#[inline]
pub fn tail_hash(key: &str) -> u64 {
    let bytes = key.as_bytes();
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    let mix = |hash: u64, byte: u8| (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
    // Real block IDs supply all sixteen bytes. Give that loop a fixed
    // trip count while keeping the original byte order and short tails.
    let hash = match bytes.last_chunk::<16>() {
        Some(&tail) => tail.into_iter().fold(OFFSET, mix),
        None => bytes.iter().copied().fold(OFFSET, mix),
    };
    hash ^ (hash >> 29)
}

/// One immutable value. Share the key with the authoritative index.
pub struct Entry<T> {
    pub key: Arc<str>,
    pub value: T,
    used: AtomicU64,
}

impl<T> Entry<T> {
    pub fn new(key: Arc<str>, value: T, epoch: u64) -> Self {
        Self {
            key,
            value,
            used: AtomicU64::new(epoch),
        }
    }

    /// Repeated hits in one epoch need only a load. These stamps are
    /// eviction hints, never freshness or invalidation checks.
    #[inline]
    pub fn touch(&self, epoch: u64) {
        if self.last_used() != epoch {
            self.used.store(epoch, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn last_used(&self) -> u64 {
        self.used.load(Ordering::Relaxed)
    }
}

/// Writer-only lower bound for a lazy LRU ordered by (epoch, sequence).
/// Reset it whenever the cache resets its epochs.
#[derive(Default)]
pub struct RecencyFloor(u64);

impl RecencyFloor {
    /// Decide whether to refile the oldest entry after a hit. If *every*
    /// entry is linked before `used` and was touched at `used`, refiling
    /// them would recreate the existing order. Remember that epoch once
    /// instead. No future insertion may be filed at or before this floor.
    ///
    /// Let `tied` prove those conditions or return false to fall back to
    /// normal refiling. Check for a tie at most once per eviction.
    #[inline]
    pub fn needs_relink(&mut self, linked: u64, used: u64, tied: impl FnOnce() -> bool) -> bool {
        if used <= linked.max(self.0) {
            return false;
        }
        if !tied() {
            return true;
        }
        self.0 = used;
        false
    }
}

type Slot<T> = ArcSwapOption<Entry<T>>;

/// A bounded lookup table. A full window is a policy decision for the
/// caller. Missing entries may still be in its authoritative index.
pub struct HotFront<T, const PROBES: usize> {
    slots: OnceLock<Box<[Slot<T>]>>,
    count: usize,
}

impl<T, const PROBES: usize> HotFront<T, PROBES> {
    /// Four slots per configured entry, clamped to keep the lookup table
    /// bounded. Allocate them only on the first publication.
    pub fn new(max_entries: usize) -> Self {
        let count = max_entries
            .saturating_mul(4)
            .clamp(64, 1 << 20)
            .next_power_of_two();
        assert!((1..=count).contains(&PROBES));
        Self {
            slots: OnceLock::new(),
            count,
        }
    }

    #[inline]
    fn window<'a>(slots: &'a [Slot<T>], key: &str) -> impl Iterator<Item = &'a Slot<T>> {
        let start = tail_hash(key) as usize;
        let mask = slots.len() - 1;
        (0..PROBES).map(move |step| &slots[start.wrapping_add(step) & mask])
    }

    /// Inspect the exact publication without transferring a slot guard.
    /// A miss invokes the closure with no slot held, allowing an index
    /// fallback. The callback must finish before a pinned value is released.
    #[inline]
    pub fn visit<R>(&self, key: &str, read: impl FnOnce(Option<&Entry<T>>) -> R) -> R {
        if let Some(slots) = self.slots.get() {
            for slot in Self::window(slots, key) {
                let held = slot.load();
                if let Some(entry) = held.as_deref()
                    && entry.key.as_ref() == key
                {
                    return read(Some(entry));
                }
            }
        }
        read(None)
    }

    /// Publish once under the caller's index turn, after retracting any
    /// previous entry with this key. A full window is left intact. The
    /// caller may keep an index-only entry or evict the returned entry
    /// through its normal accounting path and try again.
    pub fn publish(&self, entry: &Arc<Entry<T>>) -> Result<(), Arc<Entry<T>>> {
        let slots = self
            .slots
            .get_or_init(|| (0..self.count).map(|_| Slot::empty()).collect());
        let mut oldest = None;
        for slot in Self::window(slots, &entry.key) {
            let held = slot.load();
            let Some(current) = held.as_deref() else {
                drop(held);
                slot.store(Some(Arc::clone(entry)));
                return Ok(());
            };
            let used = current.last_used();
            if oldest.as_ref().is_none_or(|(least, _)| used < *least) {
                oldest = Some((used, slot));
            }
        }
        Err(oldest
            .expect("nonempty probe window")
            .1
            .load_full()
            .expect("index writer owns membership"))
    }

    /// Remove only this exact publication, never a replacement.
    pub fn retract(&self, entry: &Arc<Entry<T>>) {
        let Some(slots) = self.slots.get() else {
            return;
        };
        for slot in Self::window(slots, &entry.key) {
            if slot
                .load()
                .as_ref()
                .is_some_and(|held| Arc::ptr_eq(held, entry))
            {
                slot.store(None);
                return;
            }
        }
    }

    /// Inspect the published entries. Take the caller's index turn to
    /// compare against a consistent index snapshot.
    pub fn published(&self) -> impl Iterator<Item = Arc<Entry<T>>> + '_ {
        self.slots
            .get()
            .into_iter()
            .flat_map(|slots| slots.iter().filter_map(|slot| slot.load_full()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tied_hits_advance_the_floor_only_after_proof() {
        let mut floor = RecencyFloor::default();
        assert!(!floor.needs_relink(2, 2, || unreachable!()));
        assert!(floor.needs_relink(2, 7, || false));
        assert!(!floor.needs_relink(2, 7, || true));
        assert!(!floor.needs_relink(4, 7, || unreachable!()));
        assert!(!floor.needs_relink(8, 8, || unreachable!()));
        assert!(floor.needs_relink(4, 9, || false));
        assert!(!floor.needs_relink(6, 9, || true));
        assert!(!floor.needs_relink(8, 9, || unreachable!()));
    }

    #[test]
    fn misses_do_not_allocate_the_front() {
        let front = HotFront::<(), 4>::new(4096);
        assert!(front.visit("absent", |hit| hit.is_none()));
        assert!(front.published().next().is_none());
        assert!(front.slots.get().is_none());
        assert_eq!(front.count, 16_384);
    }

    #[test]
    fn a_full_window_reports_the_coldest_entry_without_displacing_it() {
        let front = HotFront::<u8, 2>::new(4);
        let item = |n| {
            Arc::new(Entry::new(
                Arc::from(format!("{n}-0123456789abcdef")),
                n,
                u64::from(n),
            ))
        };
        let (first, second, next) = (item(1), item(2), item(3));
        assert!(front.publish(&first).is_ok());
        assert!(front.publish(&second).is_ok());
        front.visit(&first.key, |hit| hit.unwrap().touch(4));
        let victim = front.publish(&next).unwrap_err();
        assert!(Arc::ptr_eq(&victim, &second));
        assert_eq!(front.visit(&second.key, |hit| hit.unwrap().value), 2);
        assert!(front.visit(&next.key, |hit| hit.is_none()));
        front.retract(&victim);
        assert!(front.publish(&next).is_ok());
        assert!(front.visit(&second.key, |hit| hit.is_none()));
        assert_eq!(front.visit(&next.key, |hit| hit.unwrap().value), 3);
        assert_eq!(front.published().count(), 2);
    }

    #[test]
    fn pinned_reads_survive_replacement_and_late_retraction() {
        let front = HotFront::<u8, 4>::new(1);
        let old = Arc::new(Entry::new(Arc::from("key"), 1, 0));
        let new = Arc::new(Entry::new(Arc::clone(&old.key), 2, 2));
        assert!(front.publish(&old).is_ok());
        front.visit("key", |pinned| {
            front.retract(&old);
            assert!(front.publish(&new).is_ok());
            front.retract(&old);
            assert_eq!(pinned.unwrap().value, 1);
            assert_eq!(front.visit("key", |hit| hit.unwrap().value), 2);
        });
    }

    #[test]
    fn tail_hint_matches_the_original_for_short_long_and_split_unicode_tails() {
        let reference = |key: &str| {
            let bytes = key.as_bytes();
            let tail = &bytes[bytes.len().saturating_sub(16)..];
            let hash = tail.iter().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
                (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3)
            });
            hash ^ (hash >> 29)
        };
        for size in 0..=128 {
            let key = "0".repeat(size);
            for prefix in ["", "π", "A😃", "key/"] {
                let full = format!("{prefix}{key}");
                assert_eq!(tail_hash(&full), reference(&full));
            }
        }
        for i in 0..4096u64 {
            let id = format!("b{:064x}", i.wrapping_mul(0x9e37_79b9_7f4a_7c15));
            assert_eq!(tail_hash(&id), reference(&id));
        }
    }
}
