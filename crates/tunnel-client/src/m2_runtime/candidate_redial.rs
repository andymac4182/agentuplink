//! Redialling a rotation candidate that a relay refused before the upgrade
//! (task row E1-34).
//!
//! A candidate dial can be answered `503` or `429` by whichever relay the
//! load balancer chose, before any ticket is read: a cluster relay that is
//! not ready (`CLUSTER_UNREADY`), a listener or device socket limit, an
//! ingress that cannot reach the owner yet.  Nothing attached and the
//! single-use ticket was not spent.  Treating that answer as the loss of the
//! candidate froze admission and old writes until the owner aborted, and the
//! owner, which never saw a candidate, decides at the candidate handshake
//! deadline.  Every OPEN in between was refused.
//!
//! So a refusal of that kind is retried inside the same attempt, with the
//! same ticket, until the attempt's own handshake budget.  Admission stays
//! open because nothing was lost: the old carrier is still the only one.
//! No wire message changes; a relay sees the same upgrade request again.
//!
//! Anything else -- a connect failure, a TLS failure, any other status, a
//! refusal after the upgrade -- is a candidate failure exactly as before.

use std::time::Duration;

/// The first wait after a refusal that names no delay.
pub(super) const INITIAL: Duration = Duration::from_millis(100);
/// The longest wait this module chooses for itself.
pub(super) const CEILING: Duration = Duration::from_secs(1);
/// Redials in one attempt, whatever the budget.  With the waits above this
/// is about nine seconds, inside the default ten-second handshake window.
pub(super) const MAX_REDIALS: u32 = 12;

/// A `429` or `503` answer to the upgrade request itself.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct UpgradeRefusal {
    /// The HTTP status, `429` or `503`.
    pub(crate) status: u16,
    /// The delay the answer named, already capped by the caller.
    pub(crate) retry_after_ms: Option<u64>,
}

/// What to do after one refused dial.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Decision {
    /// Wait this long and dial again with the same ticket.
    Redial(Duration),
    /// Report the candidate as failed now.
    GiveUp,
}

/// Decide the step after the `redials`-th redial was refused.
///
/// The wait is uniform over the upper half of a ceiling that doubles from
/// [`INITIAL`] to [`CEILING`], so connectors refused together do not redial
/// together, and is never shorter than a delay the relay named.  A wait that
/// would not leave time to dial before the budget ends gives up at once, so
/// a refusal late in the window is reported promptly and not slept on.
pub(super) fn decide(
    redials: u32,
    refusal: UpgradeRefusal,
    elapsed: Duration,
    budget: Duration,
    random: u64,
) -> Decision {
    if redials >= MAX_REDIALS {
        return Decision::GiveUp;
    }
    let ceiling = INITIAL
        .saturating_mul(1_u32.checked_shl(redials).unwrap_or(u32::MAX))
        .min(CEILING);
    let ceiling_ms = u64::try_from(ceiling.as_millis()).unwrap_or(u64::MAX);
    let floor_ms = ceiling_ms / 2;
    let jittered = floor_ms + random % (ceiling_ms - floor_ms + 1);
    let wait = Duration::from_millis(jittered.max(refusal.retry_after_ms.unwrap_or(0)));
    match elapsed.checked_add(wait) {
        Some(resume) if resume < budget => Decision::Redial(wait),
        _ => Decision::GiveUp,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REFUSED: UpgradeRefusal = UpgradeRefusal {
        status: 503,
        retry_after_ms: None,
    };

    #[test]
    fn the_wait_doubles_to_the_ceiling_and_stays_in_its_upper_half() {
        let budget = Duration::from_secs(60);
        for (redials, ceiling_ms) in [
            (0, 100),
            (1, 200),
            (2, 400),
            (3, 800),
            (4, 1_000),
            (9, 1_000),
        ] {
            for random in [0, 1, 7, u64::MAX] {
                let Decision::Redial(wait) =
                    decide(redials, REFUSED, Duration::ZERO, budget, random)
                else {
                    panic!("redial {redials} gave up inside the budget");
                };
                let wait = u64::try_from(wait.as_millis()).expect("small");
                assert!(
                    (ceiling_ms / 2..=ceiling_ms).contains(&wait),
                    "redial {redials} waited {wait} ms, outside [{}, {ceiling_ms}]",
                    ceiling_ms / 2
                );
            }
        }
    }

    #[test]
    fn a_named_delay_is_a_floor_on_the_wait() {
        let hinted = UpgradeRefusal {
            status: 429,
            retry_after_ms: Some(2_000),
        };
        assert_eq!(
            decide(0, hinted, Duration::ZERO, Duration::from_secs(10), 0),
            Decision::Redial(Duration::from_secs(2))
        );
    }

    #[test]
    fn a_wait_that_would_not_fit_the_budget_gives_up_at_once() {
        // 950 ms gone of a one-second window: the shortest wait is 50 ms and
        // would end exactly at the budget, leaving no time to dial.
        assert_eq!(
            decide(
                0,
                REFUSED,
                Duration::from_millis(950),
                Duration::from_secs(1),
                0
            ),
            Decision::GiveUp
        );
        let hinted = UpgradeRefusal {
            status: 503,
            retry_after_ms: Some(30_000),
        };
        assert_eq!(
            decide(0, hinted, Duration::ZERO, Duration::from_secs(10), 0),
            Decision::GiveUp
        );
    }

    #[test]
    fn the_redials_of_one_attempt_are_capped() {
        assert_eq!(
            decide(
                MAX_REDIALS,
                REFUSED,
                Duration::ZERO,
                Duration::from_secs(3_600),
                0
            ),
            Decision::GiveUp
        );
    }
}
