//! Redialling a candidate that a relay refused before the upgrade (task row
//! E1-34).
//!
//! A candidate dial can be answered `503` or `429` by whichever relay the
//! load balancer chose, before any ticket is read: a cluster relay that is
//! not ready (`CLUSTER_UNREADY`), a listener or device socket limit.  Nothing
//! attached and the single-use ticket was not spent.  Treating that answer
//! as the loss of the candidate froze admission and old writes until the
//! owner aborted, and the owner, which never saw a candidate, decides at the
//! candidate handshake deadline.  Every OPEN in between was refused.
//!
//! So a refusal of that kind is retried inside the same attempt, with the
//! same ticket.  Admission stays open because nothing was lost: the old
//! carrier is still the only one.  No wire message changes; a relay sees the
//! same upgrade request again.
//!
//! This applies to a scheduled-rotation candidate and to a recovery
//! candidate alike.  A recovery candidate is the one most likely to be
//! refused this way: when a relay stops, the survivors answer
//! `503 CLUSTER_UNREADY` until the absent peer is excused, which is exactly
//! when the recovery candidate lands on one of them.
//!
//! # What bounds a redial
//!
//! A redial is only worth making while the attempt it belongs to can still
//! succeed, and the connector knows two limits on that:
//!
//! * the attempt's dial budget, which the caller passes: for a recovery
//!   candidate the `remaining_ms` of its `ROTATE_PREPARE` bounded by the
//!   episode deadline, and for a rotation candidate the sooner of that
//!   `remaining_ms` (the overlap budget) and this connector's own candidate
//!   handshake deadline, past which both endpoints hold the attempt in
//!   `Aborting`; and
//! * the ticket's lifetime,
//!   [`tunnel_protocol::rotation::ATTACHMENT_TICKET_TTL_MS`], measured from
//!   that `ROTATE_PREPARE`.
//!
//! The redial budget is the sooner of the two.  The first dial may take the
//! whole dial budget; every later dial, and every wait, must end inside the
//! redial budget.  One attempt makes at most
//! `1 + MAX_REDIALS` dials, so a recovery episode of
//! [`tunnel_protocol::rotation::MAX_RECOVERY_ATTEMPTS`] attempts makes at
//! most `3 * 13 = 39`.
//!
//! The owner may give up first: it replaces a recovery candidate that never
//! attached after its own window and it may abort a rotation.  Its
//! `RECOVERY_BEGIN`, `ROTATE_ABORT` or the session's stop reaches the actor,
//! which aborts **and joins** this task before it does anything else, so a
//! superseded attempt is not dialling, sleeping or holding a socket when the
//! next one starts.  The owner withdraws the abandoned ticket, so a dial
//! already on the wire at that instant is refused where the ticket is
//! presented -- after the upgrade -- and that close is not redialled.
//!
//! # A relay that is not reached
//!
//! When a relay is lost, its load balancer still leads some dials to it for
//! some seconds.  Such a dial ends in the TCP connect or the TLS handshake
//! (`crate::reach`), before the request that carries the ticket.  Nothing
//! attached either, so it is dialled again under the same limits (task row
//! M7-C260).  Before that, one such dial cost the owner's whole window for
//! the attempt, 10 of the 30 seconds of a recovery, while other relays would
//! have taken the socket at once.  Only a recovery candidate is dialled again
//! for this.  A scheduled rotation still has its old carrier, and its failed
//! dial is reported to the owner at once.
//!
//! A lost relay had thousands of connectors, and they all lose it in the same
//! instant.  So this wait is spread from the shortest one after a refusal to
//! a ceiling that is several times as high.  A connect and a TLS handshake may take [`REACH`] in the first
//! dial and twice as long in each one after, so a relay that swallows packets
//! doesn't take the whole attempt and a slow way still gets its time.
//!
//! Anything else -- a TLS alert or a refused certificate, any other status, a
//! close after the upgrade -- is a candidate failure exactly as before.  A
//! device whose certificate was revoked is answered in one of those ways, or
//! gets no ticket at all, so it never dials faster for this.

use std::future::Future;
use std::time::Duration;

/// The first wait after a refusal that names no delay.
pub(super) const INITIAL: Duration = Duration::from_millis(100);
/// The longest wait this module chooses for itself.
pub(super) const CEILING: Duration = Duration::from_secs(1);
/// Redials in one attempt, whatever the budget.  With the waits above this
/// is about nine seconds, inside the default ten-second handshake window.
pub(super) const MAX_REDIALS: u32 = 12;
/// The least time a redial must have left to dial in.  A redial is a TCP
/// connect, an mTLS handshake and an upgrade round trip, then the ticket
/// and the owner's answer: granted with a millisecond left it cannot
/// complete, and only delays the report that the candidate failed.
pub(super) const MIN_DIAL: Duration = Duration::from_millis(250);
/// The first ceiling and the last of the waits after a relay that was not
/// reached.
pub(super) const UNREACHED_INITIAL: Duration = Duration::from_millis(500);
pub(super) const UNREACHED_CEILING: Duration = Duration::from_secs(2);
/// What the first dial may take to connect and finish TLS.
pub(super) const REACH: Duration = Duration::from_secs(2);

/// A `429` or `503` answer to the upgrade request itself.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct UpgradeRefusal {
    /// The HTTP status, `429` or `503`.
    pub(crate) status: u16,
    /// The delay the answer named, already capped by the caller.
    pub(crate) retry_after_ms: Option<u64>,
}

/// Why a dial opened nothing, when nothing can have attached.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NotOpened {
    /// The relay, or something before it, answered `429` or `503`.
    Refused(UpgradeRefusal),
    /// The relay was not reached: the request was never sent.
    Unreached,
}

impl From<UpgradeRefusal> for NotOpened {
    fn from(refusal: UpgradeRefusal) -> Self {
        Self::Refused(refusal)
    }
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
/// would not leave [`MIN_DIAL`] to dial in before the budget ends gives up
/// at once, so a refusal late in the window is reported promptly and not
/// slept on, and no redial is started that could not finish.  After a relay
/// that was not reached the wait is spread wider (see the module text).
pub(super) fn decide(
    redials: u32,
    reason: impl Into<NotOpened>,
    elapsed: Duration,
    budget: Duration,
    random: u64,
) -> Decision {
    if redials >= MAX_REDIALS {
        return Decision::GiveUp;
    }
    let doubled = |initial: Duration, most: Duration| {
        let factor = 1_u32.checked_shl(redials).unwrap_or(u32::MAX);
        let ceiling = initial.saturating_mul(factor).min(most);
        u64::try_from(ceiling.as_millis()).unwrap_or(u64::MAX)
    };
    let refused_ms = doubled(INITIAL, CEILING);
    // Never sooner than after a refusal, so `max_dials` holds for both.
    let floor_ms = refused_ms / 2;
    let (ceiling_ms, hint) = match reason.into() {
        NotOpened::Refused(refusal) => (refused_ms, refusal.retry_after_ms),
        NotOpened::Unreached => (doubled(UNREACHED_INITIAL, UNREACHED_CEILING), None),
    };
    let jittered = floor_ms + random % (ceiling_ms - floor_ms + 1);
    let wait = Duration::from_millis(jittered.max(hint.unwrap_or(0)));
    match elapsed
        .checked_add(wait)
        .and_then(|resume| resume.checked_add(MIN_DIAL))
    {
        Some(needed) if needed <= budget => Decision::Redial(wait),
        _ => Decision::GiveUp,
    }
}

/// The most dials one attempt can make with this deadline budget: the first
/// dial and every redial [`decide`] could grant if each dial were refused
/// at once and each wait were the shortest its jitter allows.  No run makes
/// more; most make fewer.  `1 + MAX_REDIALS` once the budget is long enough.
pub(crate) fn max_dials(attempt_budget: Duration) -> u32 {
    let budget = redial_budget(attempt_budget);
    let mut elapsed = Duration::ZERO;
    let mut redials = 0_u32;
    while let Decision::Redial(wait) = decide(
        redials,
        UpgradeRefusal {
            status: 503,
            retry_after_ms: None,
        },
        elapsed,
        budget,
        0,
    ) {
        elapsed += wait;
        redials += 1;
    }
    1 + redials
}

/// The longest any redial of one attempt may run, given the attempt's
/// deadline budget: the sooner of that and the ticket's lifetime.
pub(super) fn redial_budget(attempt_budget: Duration) -> Duration {
    attempt_budget.min(Duration::from_millis(
        tunnel_protocol::rotation::ATTACHMENT_TICKET_TTL_MS,
    ))
}

/// Why a candidate dial produced no socket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DialFailure {
    /// Every dial was answered `429` or `503` to the upgrade request itself,
    /// or ended before the request was sent ([`NotOpened`]), and there was no
    /// room for another.  A request that was sent carried the ticket
    /// (`Authorization: Bearer`), but a relay gives each of those answers
    /// before it reads or redeems one: the cluster-readiness gate, device
    /// authentication and the socket limit of its data route all answer
    /// first, and the ticket is redeemed only after the `101`
    /// (`tunnel-relay`, `http::data`).  So no relay attached a candidate,
    /// the owner cannot hold one for this attempt, and the old carrier is
    /// still the only one.
    ///
    /// That premise is about the relay's own data route.  A proxy between
    /// the connector and the relay that answers `429` or `503` itself is
    /// outside it: nothing here establishes that such an intermediary only
    /// answers before the relay has upgraded (open question for the Fly
    /// edge, docs/protocol.md "Scheduled handover").
    RefusedBeforeUpgrade,
    /// Anything else: a failure that is not such a refusal, a dial that
    /// outran its bound, or cancellation.  A relay may have upgraded the
    /// socket and redeemed the ticket.
    Lost,
}

/// Dial a candidate, redialling a `429` or `503` upgrade answer and a relay
/// that was not reached.
///
/// `started` is sampled when handling PREPARE, before spawning the dial.
/// `dial_once` makes one dial and answers `Err(Some(_))` only for one of the
/// two.  The first dial may take the whole `attempt_budget`; a redial
/// and the wait before it must end inside [`redial_budget`].  Returns the
/// socket, or why the candidate failed: [`DialFailure::RefusedBeforeUpgrade`]
/// for a refusal with no room left, [`DialFailure::Lost`] for a failure that
/// is not a refusal, a dial that outran its bound, or cancellation.  The
/// caller aborting this future is the other way it ends.
pub(super) async fn dial_outcome<S, D, F>(
    started: tokio::time::Instant,
    mut dial_once: D,
    attempt_budget: Duration,
    cancellation: &tokio_util::sync::CancellationToken,
    random: fn() -> u64,
) -> Result<S, DialFailure>
where
    D: FnMut() -> F,
    F: Future<Output = Result<S, Option<NotOpened>>>,
{
    let redial_budget = redial_budget(attempt_budget);
    let mut redials = 0_u32;
    loop {
        let bound = if redials == 0 {
            attempt_budget
        } else {
            redial_budget
        };
        // A queued task can first run after its deadline, or wake late
        // from a retry wait. Never start even one poll of a stale dial.
        if cancellation.is_cancelled() {
            return Err(DialFailure::Lost);
        }
        let remaining = bound.saturating_sub(started.elapsed());
        if redials != 0 && remaining < MIN_DIAL {
            return Err(DialFailure::RefusedBeforeUpgrade);
        }
        if remaining.is_zero() {
            return Err(DialFailure::Lost);
        }
        let result = tokio::select! {
            biased;
            () = cancellation.cancelled() => return Err(DialFailure::Lost),
            () = tokio::time::sleep_until(started + bound) => return Err(DialFailure::Lost),
            result = dial_once() => result,
        };
        // The final poll itself can run across the deadline.
        if cancellation.is_cancelled() || started.elapsed() >= bound {
            return Err(DialFailure::Lost);
        }
        let refusal = match result {
            Ok(socket) => return Ok(socket),
            Err(Some(refusal)) => refusal,
            Err(None) => return Err(DialFailure::Lost),
        };
        match decide(redials, refusal, started.elapsed(), redial_budget, random()) {
            Decision::Redial(wait) => {
                redials += 1;
                tokio::select! {
                    () = cancellation.cancelled() => return Err(DialFailure::Lost),
                    () = tokio::time::sleep(wait) => {}
                }
            }
            Decision::GiveUp => return Err(DialFailure::RefusedBeforeUpgrade),
        }
    }
}

/// [`dial_outcome`] without the reason, as the redial tests read it.
#[cfg(test)]
async fn dial<S, D, F>(
    dial_once: D,
    attempt_budget: Duration,
    cancellation: &tokio_util::sync::CancellationToken,
    random: fn() -> u64,
) -> Option<S>
where
    D: FnMut() -> F,
    F: Future<Output = Result<S, Option<NotOpened>>>,
{
    dial_outcome(
        tokio::time::Instant::now(),
        dial_once,
        attempt_budget,
        cancellation,
        random,
    )
    .await
    .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const REFUSED: UpgradeRefusal = UpgradeRefusal {
        status: 503,
        retry_after_ms: None,
    };

    /// The dial bound a deployment can rely on: thirteen once the budget
    /// covers twelve shortest waits, fewer under a short attempt deadline,
    /// and never fewer than the one dial every attempt makes.  With the
    /// production fixture's 2 s attempt deadline it is seven.
    #[test]
    fn the_dial_bound_follows_the_attempt_budget() {
        assert_eq!(max_dials(Duration::ZERO), 1);
        assert_eq!(max_dials(MIN_DIAL), 1);
        assert_eq!(max_dials(Duration::from_millis(300)), 2);
        assert_eq!(max_dials(Duration::from_secs(2)), 7);
        assert_eq!(max_dials(Duration::from_secs(1)), 5);
        assert_eq!(max_dials(Duration::from_millis(1_999)), 6);
        assert_eq!(max_dials(Duration::from_secs(10)), 1 + MAX_REDIALS);
        // The ticket's lifetime caps the budget, so a longer deadline adds none.
        assert_eq!(max_dials(Duration::from_secs(600)), 1 + MAX_REDIALS);
    }

    /// Task row E1-34 (third review, 6).  A redial is granted only if the
    /// wait leaves [`MIN_DIAL`] before the budget ends.  It was granted
    /// whenever the wait ended a millisecond inside the budget, a dial that
    /// could not complete and only delayed the candidate's failure.
    #[test]
    fn a_redial_is_not_granted_without_time_to_dial() {
        let budget = Duration::from_secs(10);
        // First refusal: the wait is 50..=100 ms; `random` 0 picks 50 ms.
        let wait = Duration::from_millis(50);
        let latest = budget - wait - MIN_DIAL;
        assert_eq!(
            decide(0, REFUSED, latest, budget, 0),
            Decision::Redial(wait),
            "exactly the minimum dial time left"
        );
        for elapsed in [
            latest + Duration::from_millis(1),
            budget - wait - Duration::from_millis(1),
            budget - wait,
            budget,
        ] {
            assert_eq!(
                decide(0, REFUSED, elapsed, budget, 0),
                Decision::GiveUp,
                "{:?} left after the wait is not enough to dial",
                budget.saturating_sub(elapsed + wait)
            );
        }
        // A named delay counts the same way.
        let hinted = UpgradeRefusal {
            status: 429,
            retry_after_ms: Some(2_000),
        };
        let hint = Duration::from_secs(2);
        assert_eq!(
            decide(0, hinted, budget - hint - MIN_DIAL, budget, 0),
            Decision::Redial(hint)
        );
        assert_eq!(
            decide(
                0,
                hinted,
                budget - hint - MIN_DIAL + Duration::from_millis(1),
                budget,
                0
            ),
            Decision::GiveUp
        );
        // A budget shorter than the minimum dial time grants nothing.
        assert_eq!(
            decide(0, REFUSED, Duration::ZERO, MIN_DIAL, 0),
            Decision::GiveUp
        );
    }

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

    /// Task row M7-C260.  Everyone who lost a relay lost it at once, so the
    /// waits reach from nearly nothing to the ceiling.
    #[test]
    fn the_wait_after_a_relay_that_was_not_reached_is_spread_wide() {
        let budget = Duration::from_secs(60);
        for (redials, least, most) in [
            (0, 50, 500),
            (1, 100, 1_000),
            (2, 200, 2_000),
            (3, 400, 2_000),
            (4, 500, 2_000),
            (11, 500, 2_000),
        ] {
            let wait = |random| match decide(
                redials,
                NotOpened::Unreached,
                Duration::ZERO,
                budget,
                random,
            ) {
                Decision::Redial(wait) => wait.as_millis(),
                Decision::GiveUp => panic!("redial {redials} gave up inside the budget"),
            };
            assert_eq!(wait(0), least);
            assert_eq!(wait(u64::try_from(most - least).expect("small")), most);
            assert!((least..=most).contains(&wait(u64::MAX)));
        }
        assert_eq!(
            decide(MAX_REDIALS, NotOpened::Unreached, Duration::ZERO, budget, 0),
            Decision::GiveUp
        );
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

    mod dialling {
        use super::super::*;
        use std::sync::atomic::{AtomicU32, Ordering};
        use tokio::time::Instant;
        use tokio_util::sync::CancellationToken;

        const REFUSED: NotOpened = refused(503, None);

        const fn refused(status: u16, retry_after_ms: Option<u64>) -> NotOpened {
            NotOpened::Refused(UpgradeRefusal {
                status,
                retry_after_ms,
            })
        }

        fn no_jitter() -> u64 {
            0
        }

        #[tokio::test(start_paused = true)]
        async fn a_late_start_or_a_pre_cancelled_attempt_never_dials() {
            for cancelled in [false, true] {
                let started = Instant::now();
                let cancellation = CancellationToken::new();
                let budget = Duration::from_secs(2);
                if cancelled {
                    cancellation.cancel();
                } else {
                    tokio::time::advance(budget).await;
                }
                let dials = AtomicU32::new(0);
                let result = dial_outcome(
                    started,
                    || {
                        dials.fetch_add(1, Ordering::SeqCst);
                        std::future::ready(Ok(()))
                    },
                    budget,
                    &cancellation,
                    no_jitter,
                )
                .await;
                assert_eq!(result, Err(DialFailure::Lost));
                assert_eq!(dials.load(Ordering::SeqCst), 0);
            }
        }

        #[tokio::test(start_paused = true)]
        async fn a_late_retry_wake_rechecks_the_original_ticket_budget() {
            let budget = Duration::from_secs(30);
            let ticket = redial_budget(budget);
            assert!(ticket < budget);
            for remaining in [
                Duration::ZERO,
                MIN_DIAL - Duration::from_millis(1),
                MIN_DIAL,
            ] {
                let started = Instant::now();
                let cancellation = CancellationToken::new();
                let dials = AtomicU32::new(0);
                // Some of the ticket lifetime passed before the task ran.
                tokio::time::advance(Duration::from_secs(1)).await;
                let attempt = dial_outcome(
                    started,
                    || async {
                        if dials.fetch_add(1, Ordering::SeqCst) == 0 {
                            Err(Some(REFUSED))
                        } else {
                            Ok(())
                        }
                    },
                    budget,
                    &cancellation,
                    no_jitter,
                );
                tokio::pin!(attempt);
                assert!(futures_util::poll!(&mut attempt).is_pending());
                assert_eq!(dials.load(Ordering::SeqCst), 1);
                tokio::time::advance(ticket - remaining - started.elapsed()).await;
                if remaining == MIN_DIAL {
                    assert_eq!(attempt.await, Ok(()));
                    assert_eq!(dials.load(Ordering::SeqCst), 2);
                } else {
                    assert_eq!(attempt.await, Err(DialFailure::RefusedBeforeUpgrade));
                    assert_eq!(dials.load(Ordering::SeqCst), 1);
                }
            }
        }

        #[tokio::test(start_paused = true)]
        async fn a_stopped_or_expired_dial_cannot_return_a_ready_socket() {
            for cancelled in [false, true] {
                let budget = Duration::from_secs(2);
                let cancellation = CancellationToken::new();
                let (send, receive) = tokio::sync::oneshot::channel();
                let mut receiver = Some(receive);
                let attempt = dial_outcome(
                    Instant::now(),
                    || {
                        let receive = receiver.take().expect("only one dial");
                        async move { Ok(receive.await.expect("socket")) }
                    },
                    budget,
                    &cancellation,
                    no_jitter,
                );
                tokio::pin!(attempt);
                assert!(futures_util::poll!(&mut attempt).is_pending());
                send.send("socket").expect("dial in flight");
                if cancelled {
                    cancellation.cancel();
                } else {
                    tokio::time::advance(budget).await;
                }
                assert_eq!(attempt.await, Err(DialFailure::Lost));
            }
        }

        #[tokio::test(start_paused = true)]
        async fn stopping_an_in_flight_dial_does_not_wait_for_its_deadline() {
            let cancellation = CancellationToken::new();
            let started = Instant::now();
            let attempt = dial_outcome::<(), _, _>(
                started,
                std::future::pending,
                Duration::from_secs(10),
                &cancellation,
                no_jitter,
            );
            tokio::pin!(attempt);
            assert!(futures_util::poll!(&mut attempt).is_pending());
            cancellation.cancel();
            assert_eq!(attempt.await, Err(DialFailure::Lost));
            assert_eq!(started.elapsed(), Duration::ZERO);
        }

        /// 503, then 429 naming one second, then the upgrade: one socket,
        /// three dials, and the named delay was waited out.
        #[tokio::test(start_paused = true)]
        async fn a_refused_candidate_is_redialled_until_it_opens() {
            let dials = AtomicU32::new(0);
            let started = Instant::now();
            let socket = dial(
                || async {
                    match dials.fetch_add(1, Ordering::SeqCst) {
                        0 => Err(Some(REFUSED)),
                        1 => Err(Some(refused(429, Some(1_000)))),
                        _ => Ok("socket"),
                    }
                },
                Duration::from_secs(10),
                &CancellationToken::new(),
                no_jitter,
            )
            .await;
            assert_eq!(socket, Some("socket"));
            assert_eq!(dials.load(Ordering::SeqCst), 3);
            assert!(started.elapsed() >= Duration::from_millis(1_050));
        }

        /// A lost relay that the load balancer still leads to costs a short
        /// wait and not the attempt, and with no room left nothing attached.
        #[tokio::test(start_paused = true)]
        async fn a_relay_that_was_not_reached_is_dialled_again() {
            let dials = AtomicU32::new(0);
            let started = Instant::now();
            let socket = dial(
                || async {
                    match dials.fetch_add(1, Ordering::SeqCst) {
                        0 | 1 => Err(Some(NotOpened::Unreached)),
                        _ => Ok("socket"),
                    }
                },
                Duration::from_secs(10),
                &CancellationToken::new(),
                || u64::MAX,
            )
            .await;
            assert_eq!(socket, Some("socket"));
            assert_eq!(dials.load(Ordering::SeqCst), 3);
            assert!(started.elapsed() <= Duration::from_millis(1_500));

            let never: Result<(), _> = dial_outcome(
                Instant::now(),
                || async { Err(Some(NotOpened::Unreached)) },
                Duration::from_secs(10),
                &CancellationToken::new(),
                no_jitter,
            )
            .await;
            assert_eq!(never, Err(DialFailure::RefusedBeforeUpgrade));
        }

        /// How the exits of a lost relay come back, all from the same instant:
        /// the dials that reach a living relay in each 100 ms.
        async fn come_back(exits: u32, dead_until: Duration, dead_in: u32) -> Vec<u32> {
            // Every exit draws from one row of numbers, so a run repeats.
            thread_local! {
                static SEED: std::cell::Cell<u64> = const { std::cell::Cell::new(1) };
            }
            fn random() -> u64 {
                let mut seed = SEED.get();
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                SEED.set(seed);
                seed
            }
            SEED.set(0x9e37_79b9_7f4a_7c15);
            let started = Instant::now();
            let arrived = std::cell::RefCell::new(vec![0; 101]);
            let stop = CancellationToken::new();
            let back = futures_util::future::join_all((0..exits).map(|_| {
                let (arrived, stop) = (&arrived, &stop);
                dial(
                    move || async move {
                        let now = started.elapsed();
                        // One in `dead_in` dials is led to the lost relay.
                        if now < dead_until && random().is_multiple_of(u64::from(dead_in)) {
                            return Err(Some(NotOpened::Unreached));
                        }
                        arrived.borrow_mut()[now.as_millis() as usize / 100] += 1;
                        Ok(())
                    },
                    Duration::from_secs(10),
                    stop,
                    random,
                )
            }))
            .await;
            assert!(back.iter().all(Option::is_some), "an exit gave up");
            arrived.into_inner()
        }

        /// A shard of 20,000 exits loses one of its three relays, and with it
        /// the data connections of a third of them. The load balancer needs 5 s
        /// to notice. Two thirds of the first dials reach a relay at once, as
        /// before there were redials. What the redials add is spread.
        #[tokio::test(start_paused = true)]
        async fn redials_after_a_lost_relay_come_spread() {
            const EXITS: u32 = 6_700;
            let arrived = come_back(EXITS, Duration::from_secs(5), 3).await;
            println!("one of three lost: {arrived:?}");
            assert_eq!(arrived.iter().sum::<u32>(), EXITS);
            let most = arrived[1..].iter().max().copied().unwrap_or(0);
            assert!(most <= 450, "{most} redials within 100 ms");
        }

        /// The worst case: no relay is reached for 5 s, and then one takes
        /// them all.
        #[tokio::test(start_paused = true)]
        async fn redials_do_not_storm_the_only_relay_that_comes_back() {
            const EXITS: u32 = 6_700;
            let arrived = come_back(EXITS, Duration::from_secs(5), 1).await;
            println!("none for 5 s: {:?}", &arrived[50..]);
            assert_eq!(arrived.iter().sum::<u32>(), EXITS);
            let most = arrived.iter().max().copied().unwrap_or(0);
            assert!(most <= EXITS / 10, "{most} redials within 100 ms");
        }

        /// A TLS refusal, another status or a close after the upgrade is one
        /// prompt failure and no second dial.
        #[tokio::test(start_paused = true)]
        async fn a_failure_that_is_not_a_refusal_is_never_redialled() {
            let dials = AtomicU32::new(0);
            let started = Instant::now();
            let socket: Option<()> = dial(
                || async {
                    dials.fetch_add(1, Ordering::SeqCst);
                    Err(None)
                },
                Duration::from_secs(10),
                &CancellationToken::new(),
                no_jitter,
            )
            .await;
            assert_eq!(socket, None);
            assert_eq!(dials.load(Ordering::SeqCst), 1);
            assert_eq!(started.elapsed(), Duration::ZERO);
        }

        /// The reason is `RefusedBeforeUpgrade` only when the last answer was
        /// a refusal with no room for another dial, so every dial was one.
        /// A refusal followed by any other failure, a dial cut at its bound
        /// and a cancelled wait are `Lost`: the ticket may have been
        /// presented.
        #[tokio::test(start_paused = true)]
        async fn only_refusals_throughout_report_refused_before_upgrade() {
            let refused: Result<(), _> = dial_outcome(
                Instant::now(),
                || async { Err(Some(REFUSED)) },
                Duration::from_secs(2),
                &CancellationToken::new(),
                no_jitter,
            )
            .await;
            assert_eq!(refused, Err(DialFailure::RefusedBeforeUpgrade));

            let dials = AtomicU32::new(0);
            let then_lost: Result<(), _> = dial_outcome(
                Instant::now(),
                || async {
                    match dials.fetch_add(1, Ordering::SeqCst) {
                        0 => Err(Some(REFUSED)),
                        _ => Err(None),
                    }
                },
                Duration::from_secs(10),
                &CancellationToken::new(),
                no_jitter,
            )
            .await;
            assert_eq!(then_lost, Err(DialFailure::Lost));
            assert_eq!(dials.load(Ordering::SeqCst), 2);

            let dials = AtomicU32::new(0);
            let then_hung: Result<(), _> = dial_outcome(
                Instant::now(),
                || async {
                    if dials.fetch_add(1, Ordering::SeqCst) == 0 {
                        return Err(Some(REFUSED));
                    }
                    std::future::pending().await
                },
                Duration::from_secs(3),
                &CancellationToken::new(),
                no_jitter,
            )
            .await;
            assert_eq!(then_hung, Err(DialFailure::Lost));

            let cancellation = CancellationToken::new();
            cancellation.cancel();
            let cancelled: Result<(), _> = dial_outcome(
                Instant::now(),
                || async { Err(Some(REFUSED)) },
                Duration::from_secs(10),
                &cancellation,
                no_jitter,
            )
            .await;
            assert_eq!(cancelled, Err(DialFailure::Lost));
        }

        /// A relay that names a delay longer than what is left is not slept
        /// on: the candidate fails at once.
        #[tokio::test(start_paused = true)]
        async fn a_hint_longer_than_the_remaining_budget_fails_promptly() {
            let dials = AtomicU32::new(0);
            let started = Instant::now();
            let socket: Option<()> = dial(
                || async {
                    dials.fetch_add(1, Ordering::SeqCst);
                    Err(Some(refused(503, Some(6_000))))
                },
                Duration::from_secs(5),
                &CancellationToken::new(),
                no_jitter,
            )
            .await;
            assert_eq!(socket, None);
            assert_eq!(dials.load(Ordering::SeqCst), 1);
            assert_eq!(started.elapsed(), Duration::ZERO);
        }

        /// No dial outlives the attempt: a first dial that hangs is cut at
        /// the deadline, and so is a redial that hangs.
        #[tokio::test(start_paused = true)]
        async fn no_dial_runs_past_the_attempt_deadline() {
            let budget = Duration::from_secs(3);
            let started = Instant::now();
            let socket: Option<()> = dial(
                std::future::pending,
                budget,
                &CancellationToken::new(),
                no_jitter,
            )
            .await;
            assert_eq!(socket, None);
            assert_eq!(started.elapsed(), budget);

            let dials = AtomicU32::new(0);
            let started = Instant::now();
            let socket: Option<()> = dial(
                || async {
                    if dials.fetch_add(1, Ordering::SeqCst) == 0 {
                        Err(Some(REFUSED))
                    } else {
                        std::future::pending().await
                    }
                },
                budget,
                &CancellationToken::new(),
                no_jitter,
            )
            .await;
            assert_eq!(socket, None);
            assert_eq!(dials.load(Ordering::SeqCst), 2);
            assert_eq!(started.elapsed(), budget);
        }

        /// A recovery candidate's deadline can be the 30 second episode.  Its
        /// ticket lives ten, so redialling stops there: every dial of a relay
        /// that always refuses starts inside the ticket's lifetime and there
        /// are at most `1 + MAX_REDIALS` of them.  The relay names a two
        /// second delay, so the redial cap alone would let the dials run for
        /// twenty-four seconds.
        #[tokio::test(start_paused = true)]
        async fn redialling_stops_at_the_tickets_lifetime_and_its_dials_are_bounded() {
            let ticket = Duration::from_millis(tunnel_protocol::rotation::ATTACHMENT_TICKET_TTL_MS);
            for (hint, random) in [
                (Some(2_000), no_jitter as fn() -> u64),
                (None, || 0_u64),
                (None, || u64::MAX),
                (None, || 7_u64),
            ] {
                let dials = AtomicU32::new(0);
                let started = Instant::now();
                let socket: Option<()> = dial(
                    || async {
                        dials.fetch_add(1, Ordering::SeqCst);
                        assert!(
                            started.elapsed() < ticket,
                            "a dial started after the ticket expired"
                        );
                        Err(Some(refused(503, hint)))
                    },
                    Duration::from_secs(30),
                    &CancellationToken::new(),
                    random,
                )
                .await;
                assert_eq!(socket, None);
                assert!(started.elapsed() < ticket);
                let dials = dials.load(Ordering::SeqCst);
                assert!(
                    (2..=MAX_REDIALS + 1).contains(&dials),
                    "{dials} dials in one attempt"
                );
            }
        }

        /// A redial that hangs is cut at the ticket's lifetime, not at the
        /// longer attempt deadline.
        #[tokio::test(start_paused = true)]
        async fn a_hung_redial_is_cut_at_the_tickets_lifetime() {
            let dials = AtomicU32::new(0);
            let started = Instant::now();
            let socket: Option<()> = dial(
                || async {
                    if dials.fetch_add(1, Ordering::SeqCst) == 0 {
                        Err(Some(REFUSED))
                    } else {
                        std::future::pending().await
                    }
                },
                Duration::from_secs(30),
                &CancellationToken::new(),
                no_jitter,
            )
            .await;
            assert_eq!(socket, None);
            assert_eq!(
                started.elapsed(),
                Duration::from_millis(tunnel_protocol::rotation::ATTACHMENT_TICKET_TTL_MS)
            );
        }

        /// The session stopping during the wait ends the attempt at once and
        /// makes no further dial.
        #[tokio::test(start_paused = true)]
        async fn cancellation_during_the_wait_makes_no_further_dial() {
            let dials = AtomicU32::new(0);
            let cancellation = CancellationToken::new();
            let started = Instant::now();
            let socket: Option<()> = dial(
                || async {
                    dials.fetch_add(1, Ordering::SeqCst);
                    cancellation.cancel();
                    Err(Some(refused(503, Some(2_000))))
                },
                Duration::from_secs(10),
                &cancellation,
                no_jitter,
            )
            .await;
            assert_eq!(socket, None);
            assert_eq!(dials.load(Ordering::SeqCst), 1);
            assert_eq!(started.elapsed(), Duration::ZERO);
        }
    }
}
