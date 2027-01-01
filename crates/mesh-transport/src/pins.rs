//! Immutable, ordered peer-key snapshots. Verification of a key and
//! authorization of the principal it identifies belong to each caller.

use std::sync::Arc;

use arc_swap::ArcSwap;
use tokio::sync::watch;

/// Maximum number of key slots in a dynamic snapshot, including rotations.
/// A caller can enforce a smaller verified membership limit.
pub const MAX_DYNAMIC_PEER_PINS: usize = 2_048;

/// Sorted and deduplicated keys for binary search.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PinSet<P>(Arc<[P]>);

impl<P> Default for PinSet<P> {
    fn default() -> Self {
        Self(Arc::default())
    }
}

impl<P: Ord> PinSet<P> {
    /// Build a static set. A probe rejects empty input, while a dynamic
    /// publisher uses an empty iterator to withdraw all keys.
    pub fn nonempty(pins: impl IntoIterator<Item = P>) -> Option<Self> {
        let mut keys: Vec<_> = pins.into_iter().collect();
        if keys.is_empty() {
            return None;
        }
        keys.sort_unstable();
        keys.dedup();
        Some(Self(keys.into()))
    }

    /// Check a key against this set.
    pub fn contains(&self, pin: P) -> bool {
        self.0.binary_search(&pin).is_ok()
    }

    /// Number of distinct keys.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether this set contains no keys.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// One immutable publication. A previously issued snapshot never changes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PinSnapshot<P> {
    pins: Option<PinSet<P>>,
    revision: u64,
}

impl<P: Ord> PinSnapshot<P> {
    /// Check a key against the set from this revision.
    pub fn contains(&self, pin: P) -> bool {
        self.pins.as_ref().is_some_and(|pins| pins.contains(pin))
    }

    /// Number of approved keys in this revision.
    pub fn len(&self) -> usize {
        self.pins.as_ref().map_or(0, PinSet::len)
    }

    /// Whether all approvals have been withdrawn.
    pub fn is_empty(&self) -> bool {
        self.pins.as_ref().is_none_or(PinSet::is_empty)
    }

    /// Monotonic revision local to this publisher.
    pub const fn revision(&self) -> u64 {
        self.revision
    }
}

/// A publication rejected before the previous set was changed.
#[derive(Debug, PartialEq, Eq)]
pub struct TooManyPins {
    /// First observed size above the bound.
    pub observed: usize,
}

fn check_count(observed: usize) -> Result<(), TooManyPins> {
    if observed > MAX_DYNAMIC_PEER_PINS {
        Err(TooManyPins { observed })
    } else {
        Ok(())
    }
}

/// Latest verified set with bounded fan-out through a single watch channel.
#[derive(Clone, Debug)]
pub struct PinUpdates<P> {
    updates: watch::Sender<PinSnapshot<P>>,
    latest: Arc<ArcSwap<PinSnapshot<P>>>,
}

impl<P: Ord + Clone> PinUpdates<P> {
    /// Start with an existing set, or no approvals.
    pub fn new(pins: Option<PinSet<P>>) -> Result<Self, TooManyPins> {
        check_count(pins.as_ref().map_or(0, PinSet::len))?;
        let initial = PinSnapshot { pins, revision: 0 };
        let (updates, _) = watch::channel(initial.clone());
        Ok(Self {
            updates,
            latest: Arc::new(ArcSwap::from(Arc::new(initial))),
        })
    }

    /// Retain the current set without copying its keys.
    pub fn snapshot(&self) -> PinSnapshot<P> {
        (**self.latest.load()).clone()
    }

    /// Watch future revisions.
    pub fn subscribe(&self) -> watch::Receiver<PinSnapshot<P>> {
        self.updates.subscribe()
    }

    /// Enforce the input limit before sorting, even for repeated keys.
    pub fn replace(&self, pins: impl IntoIterator<Item = P>) -> Result<(), TooManyPins> {
        // Exact-size refreshes can allocate once. Keep both the hint and
        // consumption bounded for unknown, sparse or infinite iterators.
        let mut pins = pins.into_iter();
        let mut keys = Vec::with_capacity(pins.size_hint().0.min(MAX_DYNAMIC_PEER_PINS));
        keys.extend(pins.by_ref().take(MAX_DYNAMIC_PEER_PINS));
        if keys.len() == MAX_DYNAMIC_PEER_PINS && pins.next().is_some() {
            return Err(TooManyPins {
                observed: MAX_DYNAMIC_PEER_PINS + 1,
            });
        }
        self.publish(PinSet::nonempty(keys));
        Ok(())
    }

    /// Install a previously sorted set without collecting it a second time.
    pub fn replace_set(&self, pins: PinSet<P>) -> Result<(), TooManyPins> {
        check_count(pins.len())?;
        self.publish(Some(pins));
        Ok(())
    }

    fn publish(&self, pins: Option<PinSet<P>>) {
        // Advance under the same write as the replacement. Concurrent
        // publishers must not both observe the same previous revision.
        self.updates.send_modify(|snapshot| {
            let next = PinSnapshot {
                pins,
                revision: snapshot.revision.saturating_add(1),
            };
            self.latest.store(Arc::new(next.clone()));
            *snapshot = next;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_sets_also_report_no_approvals() {
        let updates = PinUpdates::new(Some(PinSet::<u32>::default())).unwrap();
        let empty = updates.snapshot();
        assert_eq!(empty.len(), 0);
        assert!(empty.is_empty());
        updates.replace([7]).unwrap();
        updates.replace_set(PinSet::default()).unwrap();
        let withdrawn = updates.snapshot();
        assert!(withdrawn.is_empty());
        assert!(!withdrawn.contains(7));
        assert_eq!(withdrawn.revision(), 2);
    }

    #[test]
    fn rejected_publication_never_replaces_the_active_keys() {
        let watch = PinUpdates::new(None).unwrap();
        let mut receiver = watch.subscribe();
        let full = PinSet::nonempty((0..2048).rev().chain([0, 2047])).unwrap();
        watch.replace_set(full.clone()).unwrap();
        assert!(receiver.has_changed().unwrap());
        let current = receiver.borrow_and_update().clone();
        assert_eq!(current.len(), 2048);
        assert!(current.contains(2047));
        let oversized = PinSet::nonempty(0..=2048).unwrap();
        assert_eq!(
            PinUpdates::new(Some(oversized.clone()))
                .unwrap_err()
                .observed,
            2049
        );
        assert_eq!(watch.replace_set(oversized).unwrap_err().observed, 2049);
        assert_eq!(
            watch.replace(std::iter::repeat(0)).unwrap_err().observed,
            2049
        );
        assert!(!receiver.has_changed().unwrap());
        assert_eq!(watch.snapshot(), current);
        watch.replace([]).unwrap();
        assert!(watch.snapshot().is_empty());
        assert!(current.contains(0));
    }

    #[test]
    fn refresh_consumes_at_most_one_extra_pin_even_without_a_size_hint() {
        let updates = PinUpdates::new(None).unwrap();
        let mut observed = 0;
        let input = std::iter::from_fn(|| {
            observed += 1;
            Some(7u32)
        });
        assert!(updates.replace(input).is_err());
        assert_eq!(observed, MAX_DYNAMIC_PEER_PINS + 1);
        assert_eq!(updates.snapshot().revision(), 0);
        updates
            .replace((0..MAX_DYNAMIC_PEER_PINS as u32).rev())
            .unwrap();
        assert_eq!(updates.snapshot().len(), MAX_DYNAMIC_PEER_PINS);
        assert!(updates.snapshot().contains(0));
    }

    #[test]
    fn concurrent_publications_advance_revision_once_each() {
        let shared = PinUpdates::new(None).unwrap();
        let receiver = shared.subscribe();
        let original = shared.snapshot();
        std::thread::scope(|scope| {
            for value in 0..4 {
                let shared = &shared;
                scope.spawn(move || {
                    for _ in 0..128 {
                        shared.replace([value, value]).unwrap();
                    }
                });
            }
        });
        assert!(original.is_empty());
        assert_eq!(original.revision(), 0);
        assert_eq!(shared.snapshot().len(), 1);
        assert_eq!(shared.snapshot().revision(), 4 * 128);
        assert_eq!(shared.snapshot(), receiver.borrow().clone());
    }

    #[test]
    fn snapshots_match_subscribers_after_replace_and_clear() {
        let updates = PinUpdates::new(None).unwrap();
        let receiver = updates.subscribe();

        updates.replace([11, 7]).unwrap();
        assert_eq!(updates.snapshot(), receiver.borrow().clone());

        updates.replace([]).unwrap();
        assert_eq!(updates.snapshot(), receiver.borrow().clone());
        assert!(updates.snapshot().is_empty());
    }
}
