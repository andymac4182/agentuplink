//! Earliest possible expiry of a set of independently timed values.

/// A conservative wake-up time for one writer's expiring entries.
///
/// Observe each inserted or changed deadline, including earlier replacements.
/// Removing a value does not require updating the hint. A stale deadline
/// causes an early scan at worst. Rebuild with a fresh hint while retaining
/// the live entries. Keep checking an individual entry on access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpiryHint<D>(Option<D>);

impl<D> Default for ExpiryHint<D> {
    fn default() -> Self {
        Self(None)
    }
}

impl<D: Ord + Copy> ExpiryHint<D> {
    /// Earliest observed deadline, if any.
    #[must_use]
    pub fn earliest(&self) -> Option<D> {
        self.0
    }

    /// Whether an observation can already have expired, including equality.
    #[must_use]
    pub fn due(&self, now: D) -> bool {
        self.0.is_some_and(|at| at <= now)
    }

    /// Track a deadline. Insertions need not arrive in timestamp order.
    pub fn observe(&mut self, until: D) {
        if self.0.is_none_or(|at| until < at) {
            self.0 = Some(until);
        }
    }

    /// Retain unexpired values that still pass the owner's eligibility check.
    /// Use a fresh hint for each full scan so forgotten values stop waking it.
    #[must_use]
    pub fn retain_if(&mut self, now: D, until: D, eligible: impl FnOnce() -> bool) -> bool {
        if until <= now || !eligible() {
            return false;
        }
        self.observe(until);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::ExpiryHint;

    #[test]
    fn earlier_inserts_win_and_a_retired_minimum_only_wakes_early() {
        let mut hint = ExpiryHint::default();
        assert!(!hint.due(100));
        for at in [50, 20, 70] {
            hint.observe(at);
        }
        assert_eq!(hint.earliest(), Some(20));
        assert!(!hint.due(19));
        hint.observe(30);
        assert!(hint.due(20));
        let mut fresh = ExpiryHint::default();
        let mut live = vec![50, 30, 70];
        live.retain(|&at| fresh.retain_if(20, at, || at != 30));
        assert_eq!(live, [50, 70]);
        assert_eq!(fresh.earliest(), Some(50));
    }

    #[test]
    fn expiry_is_inclusive_and_precedes_the_eligibility_check() {
        let mut hint = ExpiryHint::default();
        assert!(!hint.retain_if(42, 42, || panic!("already expired")));
        assert!(!hint.retain_if(42, 41, || panic!("already expired")));
        assert!(!hint.retain_if(42, 43, || false));
        assert_eq!(hint.earliest(), None);
        assert!(hint.retain_if(42, 44, || true));
        assert_eq!(hint.earliest(), Some(44));
    }
}
