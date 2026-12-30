//! One bounded set of per-binding generations, visible before body reads.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};

use arc_swap::ArcSwap;
use tokio::sync::Notify;

use super::MAX_SESSIONS;

// Leave one place for the request that can evict a dormant session.
const MAX_PUBLISHED: usize = MAX_SESSIONS + 1;

/// Only requests, sessions and their active operations keep generations
/// alive. A cancelled ingress needs no drop callback or owner queue turn.
pub(super) struct RevocationRegistry {
    published: ArcSwap<Vec<Weak<SessionRevocation>>>,
    prune: Arc<Notify>,
}

mod word;

use word::ENDED;

/// A gate for one relay-derived service/principal binding.
///
/// The high bit seals the session. The low bits count operations which
/// crossed the gate before sealing; those operations must finish before the
/// owner releases the device-side input exclusion.
pub(super) struct SessionRevocation {
    pub(super) binding: String,
    state: AtomicU64,
    prune: Arc<Notify>,
}

impl SessionRevocation {
    fn new(binding: String, prune: Arc<Notify>) -> Self {
        Self {
            binding,
            state: AtomicU64::new(0),
            prune,
        }
    }

    pub(super) fn start(self: &Arc<Self>) -> Option<SessionActivity> {
        let mut state = self.state.load(Ordering::Acquire);
        loop {
            let next = word::admission_successor(state)?;
            match self
                .state
                .compare_exchange_weak(state, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    return Some(SessionActivity {
                        revocation: Arc::clone(self),
                    });
                }
                Err(actual) => state = actual,
            }
        }
    }

    pub(super) fn end(&self) -> bool {
        let previous = self.state.fetch_or(ENDED, Ordering::AcqRel);
        if !word::newly_sealed(previous) {
            return false;
        }
        self.prune.notify_one();
        true
    }

    pub(super) fn is_ended(&self) -> bool {
        word::is_ended(self.state.load(Ordering::Acquire))
    }

    pub(super) fn in_flight(&self) -> u64 {
        word::in_flight(self.state.load(Ordering::Acquire))
    }
}

pub(super) struct SessionActivity {
    revocation: Arc<SessionRevocation>,
}

impl Drop for SessionActivity {
    fn drop(&mut self) {
        let previous = self.revocation.state.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(word::in_flight(previous) > 0);
        if word::activity_drop_notifies_prune(previous) {
            self.revocation.prune.notify_one();
        }
    }
}

impl RevocationRegistry {
    pub(super) fn new() -> Self {
        Self {
            published: ArcSwap::from_pointee(Vec::new()),
            prune: Arc::new(Notify::new()),
        }
    }

    /// Publish before the first await. A losing publisher must look up
    /// the winner's token again, including when both target one binding.
    pub(super) fn register(&self, binding: &str) -> Result<Arc<SessionRevocation>, ()> {
        loop {
            let current = self.published.load();
            if let Some(token) = current
                .iter()
                .filter_map(Weak::upgrade)
                .find(|token| token.binding == binding && !token.is_ended())
            {
                return Ok(token);
            }

            // Reclaim dead entries on insertion. An old generation still
            // draining the same binding stays sealed in its own owners.
            let mut next: Vec<_> = current
                .iter()
                .filter_map(Weak::upgrade)
                .filter(|token| token.binding != binding)
                .map(|token| Arc::downgrade(&token))
                .collect();
            if next.len() >= MAX_PUBLISHED {
                return Err(());
            }
            let token = Arc::new(SessionRevocation::new(
                binding.to_owned(),
                Arc::clone(&self.prune),
            ));
            next.push(Arc::downgrade(&token));
            let previous = self.published.compare_and_swap(&*current, Arc::new(next));
            if Arc::ptr_eq(&current, &previous) {
                return Ok(token);
            }
        }
    }

    /// Seal only this service's current generation for this binding.
    /// Never wait for the backend owner or its command queue.
    pub(super) fn end(&self, binding: &str) -> u64 {
        let ended = self
            .published
            .load()
            .iter()
            .filter_map(Weak::upgrade)
            .find(|token| token.binding == binding)
            .is_some_and(|token| token.end());
        u64::from(ended)
    }

    pub(super) fn prune(&self) -> &Notify {
        &self.prune
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.published
            .load()
            .iter()
            .filter_map(Weak::upgrade)
            .count()
    }
}
