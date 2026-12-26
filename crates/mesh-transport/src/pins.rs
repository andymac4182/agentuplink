//! Immutable, ordered peer-key snapshots. Verification of a key and
//! authorization of the principal it identifies belong to each caller.

use std::sync::Arc;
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
pub struct PinUpdates<P>(watch::Sender<PinSnapshot<P>>);

impl<P: Ord + Clone> PinUpdates<P> {
    /// Start with an existing set, or no approvals.
    pub fn new(pins: Option<PinSet<P>>) -> Result<Self, TooManyPins> {
        check_count(pins.as_ref().map_or(0, PinSet::len))?;
        let (updates, _) = watch::channel(PinSnapshot { pins, revision: 0 });
        Ok(Self(updates))
    }

    /// Retain the current set without copying its keys.
    pub fn snapshot(&self) -> PinSnapshot<P> {
        self.0.borrow().clone()
    }

    /// Watch future revisions.
    pub fn subscribe(&self) -> watch::Receiver<PinSnapshot<P>> {
        self.0.subscribe()
    }

    /// Enforce the input limit before sorting, even for repeated keys.
    pub fn replace(&self, pins: impl IntoIterator<Item = P>) -> Result<(), TooManyPins> {
        let mut keys = Vec::with_capacity(8);
        for pin in pins {
            check_count(keys.len() + 1)?;
            keys.push(pin);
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
        self.0.send_modify(move |snapshot| {
            snapshot.revision = snapshot.revision.saturating_add(1);
            snapshot.pins = pins;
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
    fn concurrent_publications_advance_revision_once_each() {
        let shared = PinUpdates::new(None).unwrap();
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
    }
}
