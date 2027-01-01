//! Letting the exits go before a planned stop (task row M7-C266).
//!
//! A relay that stops used to close all its exits at once, with whatever was
//! open through them. With `cluster.leave_seconds` it first has that long to
//! let them go one by one, each at a moment when nothing is open on it:
//!
//! 1. The first idle exit can go immediately. The rest go evenly over the
//!    first half so the relays that take them are not asked for all at once.
//! 2. In the third quarter an exit goes as soon as nothing is open on it.
//! 3. In the last quarter the others go too, spread evenly, and what is still
//!    open on them is cut. Those go first that have only something open from
//!    before the stop, a socket as a rule: nothing that is likely to end soon.
//!
//! However many calls stay open, the time is over when it is over: the actor
//! closes whatever is left, as it always did.

use super::*;
use crate::even_out::STAYED;

/// How often the actor updates its fleet-wide pacing and forced cuts.
/// A scoped command can release a newly idle exit between these steps.
const STEP: Duration = Duration::from_millis(100);

/// Leave room for the ingress to retry a proven pre-dispatch refusal
/// inside its existing 500 ms wait for an unchanged owner. A stuck stream
/// must not keep the exit closed to new work through successive retries.
const PAUSE: Duration = Duration::from_millis(crate::peer_runtime::OWNER_NOT_READY_RETRY_AFTER_MS);
const RESUME: Duration = Duration::from_millis(500);

/// A coherent, payload-free observation from the actor's most recent drain
/// step. An exit that disconnected independently can disappear from
/// `remaining` without incrementing either release counter.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ExitDrainProgress {
    /// Registered sessions when the actor began the drain.
    pub initial: usize,
    /// Registered sessions still held by this relay.
    pub remaining: usize,
    /// Exits released with no open work.
    pub idle: usize,
    /// Exits released with unfinished work in the last quarter.
    pub cut: usize,
}

/// What the relay observed before its leave deadline. A complete exit drain
/// is only the first part of an ordered stop. Ownership cleanup and departure
/// publication run in [`RunningRelay::shutdown`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExitDrainReport {
    /// All exits, tracked peer writers and forwarded device sockets finished before the cutoff.
    pub all_gone: bool,
    /// Exits released with no open work, as of the most recent actor step.
    pub idle: usize,
    /// Exits released with unfinished work, as of the most recent actor step.
    pub cut: usize,
    /// Time spent waiting, including queueing and peer responses.
    pub elapsed: Duration,
    /// Outstanding peer writers, when response tracking is enabled.
    pub peer_responses_pending: Option<usize>,
    /// Peer writer failures during this drain, when tracking is enabled.
    pub peer_writer_failures: Option<u64>,
}

/// Admission closes before the command can wait for mailbox capacity. The
/// actor is the sole publisher of progress, including after the host times out.
pub(crate) struct DrainState {
    requested: AtomicBool,
    // One receiver per live remote device pump, including upgraded sockets
    // that have outlived both their HTTP request and the routing decision.
    forwarding: watch::Sender<()>,
    progress: watch::Sender<Option<ExitDrainProgress>>,
}

impl Default for DrainState {
    fn default() -> Self {
        Self {
            requested: AtomicBool::new(false),
            forwarding: watch::channel(()).0,
            progress: watch::channel(None).0,
        }
    }
}

impl DrainState {
    pub(super) fn start(&self) -> bool {
        !self.requested.swap(true, Ordering::AcqRel)
    }

    pub(crate) fn requested(&self) -> bool {
        self.requested.load(Ordering::Acquire)
    }

    pub(crate) fn forward_device(&self) -> Option<watch::Receiver<()>> {
        // Register before checking the fence. Either the drain observes
        // this lease or the late upgrade cannot start forwarding.
        let lease = self.forwarding.subscribe();
        (!self.requested()).then_some(lease)
    }

    pub(super) async fn forwarded_devices_gone(&self) {
        self.forwarding.closed().await;
    }

    pub(super) fn progress(&self) -> Option<ExitDrainProgress> {
        *self.progress.borrow()
    }

    fn publish(&self, leaving: &Leaving, remaining: usize) {
        self.progress.send_replace(Some(ExitDrainProgress {
            initial: leaving.all,
            remaining,
            idle: leaving.idle,
            cut: leaving.cut,
        }));
    }
}

/// The reason in the last message to an exit whose relay stops.
pub(super) const RELAY_STOPS: &str = "SHUTDOWN";
/// The same to one that is let go before that. As the relay spreads these, an
/// exit that knows the code comes back at once (M7-C268).
const LETS_GO: &str = "LET_GO";

pub(super) struct Leaving {
    began: tokio::time::Instant,
    window: Duration,
    next: tokio::time::Instant,
    /// How many exits there were when it began.
    all: usize,
    /// How many went with nothing open, and with something open.
    idle: usize,
    cut: usize,
    /// How many were left when the last quarter began.
    late: Option<usize>,
    /// The first stream of each exit that was opened after the stop began.
    since: HashMap<DeviceScope, u64>,
    /// At most one exit at a time. No request or payload is held here.
    preparing: Option<(DeviceScope, tokio::time::Instant)>,
    done: oneshot::Sender<ExitsLetGo>,
}

/// What became of the exits of a relay that stops.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ExitsLetGo {
    /// Went with nothing open.
    pub idle: usize,
    /// Went in the last quarter, with something still open.
    pub cut: usize,
}

/// How many of `all` may have gone once `passed` of `whole` is over.
fn share(all: usize, passed: Duration, whole: Duration) -> usize {
    if passed >= whole {
        return all;
    }
    let share = all as u128 * passed.as_millis() / whole.as_millis().max(1);
    usize::try_from(share).unwrap_or(all)
}

/// Keep the `most` earliest, in any order.
fn keep_first<T>(all: &mut Vec<(Instant, T)>, most: usize) {
    if all.len() > most {
        all.select_nth_unstable_by_key(most, |(at, _)| *at);
        all.truncate(most);
    }
}

impl Leaving {
    fn new(
        now: tokio::time::Instant,
        window: Duration,
        since: HashMap<DeviceScope, u64>,
        done: oneshot::Sender<ExitsLetGo>,
    ) -> Self {
        Self {
            began: now,
            window,
            next: now,
            all: since.len(),
            idle: 0,
            cut: 0,
            late: None,
            since,
            preparing: None,
            done,
        }
    }

    pub(super) fn pauses(&self, scope: &DeviceScope, now: tokio::time::Instant) -> bool {
        self.preparing
            .as_ref()
            .is_some_and(|(selected, until)| selected == scope && now < *until)
            && self.idle_room(now, self.all) != 0
    }

    fn idle_room(&self, now: tokio::time::Instant, left: usize) -> usize {
        let passed = now.saturating_duration_since(self.began);
        let half = self.window / 2;
        if passed >= half || self.all == 0 {
            left
        } else {
            // A fractional first step rounds down to zero on small fleets.
            // Count one slot up front and pace the rest to the same midpoint.
            let due = 1 + share(self.all - 1, passed + STEP, half);
            due.saturating_sub(self.idle)
        }
    }

    /// How many exits may go now: with nothing open, and with something open.
    fn room(&mut self, now: tokio::time::Instant, left: usize) -> (usize, usize) {
        let idle = self.idle_room(now, left);
        let passed = now.saturating_duration_since(self.began);
        let late = self.window * 3 / 4;
        if passed < late {
            return (idle, 0);
        }
        let all = *self.late.get_or_insert(left);
        let gone = all.saturating_sub(left);
        let cut = share(all, passed + STEP - late, self.window - late).saturating_sub(gone);
        (idle, cut)
    }
}

/// When the actor looks next.
pub(super) fn next_step(leaving: &Option<Leaving>) -> Option<tokio::time::Instant> {
    leaving.as_ref().map(|leaving| leaving.next)
}

impl RunningRelay {
    /// Try to move one idle exit ahead of a full drain. The host supplies
    /// two redundant members of the same group. All hosts must nominate the
    /// same one to move. A fresh route to the other is a liveness hint only.
    /// This never admits a caller or overrides normal group authorization.
    ///
    /// Returns false on missing or stale evidence, busy or recent sessions
    /// and non-owners. Dropping the future cancels any still-queued release.
    pub async fn handoff_idle_exit(&self, tenant: Uuid, exit: Uuid, reserve: Uuid) -> bool {
        use crate::peer_runtime::peer_readiness::PeerRouteTarget;
        use crate::routing::{OwnerRoute, OwnerScope};
        let Some(peer) = self.peer_runtime() else {
            return false;
        };
        if exit == reserve || !peer.reports_ready() {
            return false;
        }
        let Ok(Some(OwnerRoute::Local { owner })) = peer
            .resolve_group_member(OwnerScope::new(tenant, exit), None)
            .await
        else {
            return false;
        };
        let Ok(Some(other)) = peer
            .resolve_group_member(OwnerScope::new(tenant, reserve), None)
            .await
        else {
            return false;
        };
        let expires = owner.lease_expires_at.min(other.owner().lease_expires_at);
        let available = match other {
            OwnerRoute::Local { owner } => matches!(
                self.handle.http_group_availability(owner.token).await,
                Ok(HttpGroupAvailability::Ready)
            ),
            OwnerRoute::Remote {
                peer: Some(binding),
                ..
            } => peer.peer_readiness().is_some_and(|ready| {
                ready
                    .route_refusal(&PeerRouteTarget::from_verified_binding(&binding))
                    .is_none()
            }),
            OwnerRoute::Remote { peer: None, .. } => false,
        };
        if !available {
            return false;
        }
        let valid = Box::new(move || Utc::now() < expires && peer.reports_ready());
        matches!(
            self.handle
                .release_idle(1, 0, Some(Box::new(owner.token)), valid)
                .await,
            Some((_, 1))
        )
    }
}

impl RelayActor {
    pub(super) fn begin_leaving(
        &mut self,
        began: tokio::time::Instant,
        window: Duration,
        done: oneshot::Sender<ExitsLetGo>,
    ) {
        // Every exit's owner entry waits for its release from here on, as in
        // `close_all`.
        self.owner_backlog.lift_cap();
        let since = (self.sessions.iter())
            .map(|(scope, session)| (scope.clone(), session.next_stream_id))
            .collect();
        let leaving = Leaving::new(began, window, since, done);
        self.drain.publish(&leaving, self.sessions.len());
        self.leaving = Some(leaving);
    }

    /// Whether an exit may no longer join this relay.
    pub(super) fn is_leaving(&self) -> bool {
        self.leaving.is_some() || self.drain.requested()
    }

    /// Whether `reason` lets what is queued for the exit out before its end.
    pub(super) fn lets_the_queue_out(&self, reason: &str) -> bool {
        // Only shutdown owns a bounded set of draining sockets. An idle
        // rebalancing release has no queued stream data and must not retain
        // a SessionEnd until the process eventually stops.
        self.stops_as_planned()
            || (reason == LETS_GO && self.is_leaving() && !self.has_met_a_fault())
    }

    /// Let up to `most` exits go on which nothing is open, those first that
    /// have been here longest, and none that has only just come.
    #[cfg(test)]
    async fn let_some_go(&mut self, most: usize, valid: impl Fn() -> bool) -> usize {
        self.release_idle(most, None, valid).await
    }

    pub(super) async fn release_idle(
        &mut self,
        most: usize,
        only: Option<&OwnerToken>,
        valid: impl Fn() -> bool,
    ) -> usize {
        if most == 0
            || self.is_leaving()
            || self.lifecycle != ActorLifecycle::Running
            || self.has_met_a_fault()
            || !self.owner_backlog.is_empty()
        {
            return 0;
        }
        let mut quiet: Vec<_> = self
            .sessions
            .iter()
            .filter(|(scope, session)| {
                only.is_none_or(|token| token == &session.owner)
                    && session.joined.elapsed() >= STAYED
                    && session.told_ready
                    && !session.control_tx.is_closed()
                    && !Self::owner_not_ready(session)
                    && session.only_authority_or_rotation_due()
                    && !self.freeze_hold.has_held_opens(scope)
            })
            .map(|(_, session)| (session.joined, session.key.clone()))
            .collect();
        keep_first(&mut quiet, most);
        let mut gone = 0;
        for (_, key) in &quiet {
            // Selection and earlier closes can outlive the evidence.
            if self.has_met_a_fault() || !self.owner_backlog.is_empty() || !valid() {
                break;
            }
            self.close_session(key, LETS_GO).await;
            gone += 1;
        }
        gone
    }

    /// Overlapping transfers can keep an exit busy even though each is
    /// short. After the older one finishes, give newer ones a chance to
    /// finish before more HTTP OPENs are sent. An unrelated long-lived
    /// socket by itself must not trigger this on every short call.
    pub(super) fn prepare_exit_after_transfer(&mut self, key: &SessionKey, finished: u64) {
        let Some(leaving) = self.leaving.as_mut() else {
            return;
        };
        let now = tokio::time::Instant::now();
        if leaving
            .preparing
            .as_ref()
            .is_some_and(|(_, until)| now < *until + RESUME)
            || leaving.idle_room(now, self.sessions.len()) == 0
        {
            return;
        }
        let scope = key.scope();
        if let Some(session) = self.sessions.get(&scope)
            && session.key == *key
            && !Self::rotation_frozen(session)
            && !self.freeze_hold.has_held_opens(&scope)
            && session.streams.iter().any(|(&id, stream)| {
                id > finished
                    && stream
                        .http
                        .as_ref()
                        .is_some_and(|http| http.is_http_forward())
            })
        {
            leaving.preparing = Some((scope, now + PAUSE));
        }
    }

    /// The last FORGET or ACK can leave a gap shorter than STEP. Observe
    /// it before the next command can admit another OPEN on this exit.
    pub(super) async fn let_idle_exit_go(&mut self, scope: &DeviceScope) {
        let Some(leaving) = self.leaving.as_mut() else {
            return;
        };
        let Some(session) = self.sessions.get(scope) else {
            return;
        };
        if !session.has_nothing_open()
            || self.freeze_hold.has_held_opens(scope)
            || leaving
                .room(tokio::time::Instant::now(), self.sessions.len())
                .0
                == 0
        {
            return;
        }
        let key = session.key.clone();
        self.close_session(&key, LETS_GO).await;
        self.count_departures(1, 0);
    }

    pub(super) async fn let_exits_go(&mut self, now: tokio::time::Instant) {
        let left = self.sessions.len();
        let Some(leaving) = self.leaving.as_mut() else {
            return;
        };
        let (idle, cut) = leaving.room(now, left);
        leaving.next = now + STEP;
        let (mut going, mut busy) = (Vec::new(), Vec::new());
        for (scope, session) in &self.sessions {
            if session.has_nothing_open() && !self.freeze_hold.has_held_opens(scope) {
                if going.len() < idle {
                    going.push(session.key.clone());
                }
            } else if cut > 0 {
                let since = leaving.since.get(scope).copied().unwrap_or(0);
                busy.push((session.opened_since(since), session.key.clone()));
            }
        }
        // The ones that lose least first.
        busy.sort_unstable_by_key(|(recent, _)| *recent);
        let mut busy: Vec<_> = busy.into_iter().map(|(_, key)| key).collect();
        // An exit that went by itself counts towards those that may go.
        busy.truncate(cut.saturating_sub(going.len()));
        for key in going.iter().chain(&busy) {
            self.close_session(key, LETS_GO).await;
        }
        self.count_departures(going.len(), busy.len());
    }

    fn count_departures(&mut self, idle: usize, cut: usize) {
        if let Some(leaving) = self.leaving.as_mut() {
            leaving.idle += idle;
            leaving.cut += cut;
            self.drain.publish(leaving, self.sessions.len());
            if let Some((scope, _)) = &leaving.preparing
                && !self.sessions.contains_key(scope)
            {
                leaving.preparing = None;
            }
        }
        if self.sessions.is_empty()
            && let Some(leaving) = self.leaving.as_mut()
            && !leaving.done.is_closed()
        {
            let went = ExitsLetGo {
                idle: leaving.idle,
                cut: leaving.cut,
            };
            // The sender is used up; the actor stays closed to new exits.
            let (used, _) = oneshot::channel();
            let _ = std::mem::replace(&mut leaving.done, used).send(went);
        }
    }
}

impl DeviceSession {
    /// How many calls are open that began with stream `since` or later.
    fn opened_since(&self, since: u64) -> usize {
        let recent = |stream: &&u64| **stream >= since;
        self.streams.keys().filter(recent).count() + self.pending.keys().filter(recent).count()
    }

    /// Whether no call, socket or queued answer goes through this exit.
    fn has_nothing_open(&self) -> bool {
        // A stream stays here until the exit is told to forget it, so the last
        // bytes of an answer have been read by then.
        self.streams.is_empty() && self.pending.is_empty() && self.owed_acks.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaving(seconds: u64, all: usize) -> (Leaving, tokio::time::Instant) {
        let now = tokio::time::Instant::now();
        let window = Duration::from_secs(seconds);
        let scope = |n| DeviceScope::new(Uuid::nil(), Uuid::from_u128(n as u128));
        let since = (0..all).map(|n| (scope(n), 1)).collect();
        (Leaving::new(now, window, since, oneshot::channel().0), now)
    }

    /// The first slot is immediate, without bringing the other two along.
    #[test]
    fn a_small_fleet_starts_immediately_and_stays_staggered() {
        let (mut leaving, began) = leaving(20, 3);
        let mut left = 3;
        for (ms, expected) in [(0, 1), (100, 0), (4_900, 1), (5_000, 0), (9_900, 1)] {
            let (idle, cut) = leaving.room(began + Duration::from_millis(ms), left);
            assert_eq!((idle, cut), (expected, 0), "at {ms} ms");
            leaving.idle += idle;
            left -= idle;
        }
        assert_eq!(left, 0);
    }

    /// 20,000 quiet exits go evenly over half the time, never many at once.
    #[test]
    fn quiet_exits_go_evenly() {
        let (mut leaving, began) = leaving(20, 20_000);
        let mut left = 20_000;
        for step in 0..100 {
            let (idle, cut) = leaving.room(began + STEP * step, left);
            assert!(idle <= 201 && cut == 0, "step {step}: {idle} and {cut}");
            leaving.idle += idle;
            left -= idle;
        }
        assert_eq!(left, 0);
    }

    /// Busy exits stay for three quarters of the time and then go evenly; at
    /// the end nothing holds the relay any more.
    #[test]
    fn busy_exits_go_evenly_at_the_end() {
        let (mut leaving, began) = leaving(20, 1_000);
        let mut left = 1_000;
        assert_eq!(
            leaving.room(began + Duration::from_millis(14_900), left).1,
            0
        );
        for step in 0..50 {
            let at = began + Duration::from_secs(15) + STEP * step;
            let (_, cut) = leaving.room(at, left);
            assert!(cut <= 21, "step {step}: {cut}");
            left -= cut;
        }
        assert_eq!(left, 0);
    }

    /// Late in the time an exit goes as soon as nothing is open on it, and one
    /// that went by itself is not made up for by cutting another.
    #[test]
    fn an_exit_that_falls_quiet_goes_at_once() {
        let (mut leaving, began) = leaving(20, 100);
        assert_eq!(leaving.room(began + Duration::from_secs(10), 60), (60, 0));
        assert_eq!(leaving.room(began + Duration::from_secs(15), 40).1, 0);
        assert_eq!(leaving.room(began + Duration::from_millis(17_400), 20).1, 0);
        assert_eq!(leaving.room(began + Duration::from_secs(20), 20).1, 20);
    }

    #[test]
    fn the_exits_that_came_first_go_first() {
        let now = Instant::now();
        let mut all: Vec<_> = [5, 1, 4, 2, 3]
            .map(|n| (now + Duration::from_secs(n), n))
            .into();
        keep_first(&mut all, 5);
        assert_eq!(all.len(), 5);
        keep_first(&mut all, 2);
        all.sort_unstable();
        assert_eq!(all.into_iter().map(|(_, n)| n).collect::<Vec<_>>(), [1, 2]);
    }

    /// A pending decision can lose its route while the actor deals with
    /// another command. Recovery before dispatch cannot revive it (M7-C269).
    #[cfg(feature = "http3")]
    #[tokio::test]
    async fn even_out_rechecks_a_queued_release_after_withdrawal() {
        use crate::even_out::{LOOK, RelayLoad};
        use crate::peer_runtime_probe_tests::peer_route_parts;

        let key = SessionKey::new(SessionIdentity {
            tenant_id: Uuid::from_u128(1),
            device_id: Uuid::from_u128(2),
            session_id: "queued".to_owned(),
            epoch: 1,
        });
        let identity = stream_identity_tests::ec061_identity(&key, Utc::now());
        let (mut actor, mut control) =
            stream_identity_tests::admitted_control_actor(identity, key.clone());
        let session = actor.session_mut(&key).expect("session");
        session.joined = Instant::now().checked_sub(STAYED).expect("a minute ago");
        let (tx, _rx) = mpsc::channel(1);
        session.attach_data_for_test(tx);

        let parts = peer_route_parts(2, LOOK, LOOK).await;
        let runtime = &parts.client_runtime;
        let sample = (
            RelayLoad {
                held: 0,
                ready_for: 60,
            },
            Instant::now(),
        );
        let check = |at| {
            let loads = runtime.peer_loads().expect("signed peers");
            runtime.release_check(loads, at, CancellationToken::new())
        };
        for recovered in [false, true] {
            parts.report_load(sample).await;
            let valid = check(Instant::now());
            assert!(valid(), "the decision starts current");
            let (response, gone) = oneshot::channel();
            actor
                .command_tx
                .try_send(Command::LetSomeGo {
                    only: None,
                    most: 1,
                    keep: 0,
                    check: valid,
                    response,
                })
                .expect("queue a release");

            assert!(
                parts
                    .client_readiness
                    .mark_route_unreachable(&parts.target)
                    .await
            );
            if recovered {
                parts.report_load(sample).await;
                assert!(runtime.reports_ready());
            }
            let queued = actor.rx.try_recv().expect("release still queued");
            actor.handle(queued).await;
            assert_eq!(gone.await.expect("deferred"), (1, 0));
            assert!(control.rx.try_recv().is_err(), "no LET_GO");
        }
        let expired = check(Instant::now().checked_sub(LOOK).expect("one tick ago"));
        assert!(!expired());
        let (response, gone) = oneshot::channel();
        actor
            .handle(Command::LetSomeGo {
                only: None,
                most: 1,
                keep: 0,
                check: check(Instant::now()),
                response,
            })
            .await;
        assert_eq!(gone.await.expect("fresh decision"), (0, 1));
        runtime.shutdown().await.expect("stop client");
        parts.server_runtime.shutdown().await.expect("stop server");
    }

    #[tokio::test]
    async fn early_release_is_fenced_and_only_moves_an_idle_nominated_exit() {
        let key = SessionKey::new(SessionIdentity {
            tenant_id: Uuid::from_u128(1),
            device_id: Uuid::from_u128(2),
            session_id: "handoff".to_owned(),
            epoch: 1,
        });
        let identity = stream_identity_tests::ec061_identity(&key, Utc::now());
        let (mut actor, mut control) =
            stream_identity_tests::admitted_control_actor(identity, key.clone());
        let session = actor.session_mut(&key).expect("session");
        session.joined = Instant::now().checked_sub(STAYED).expect("old enough");
        let (tx, _rx) = mpsc::channel(1);
        session.attach_data_for_test(tx);
        let owner = session.owner.clone();
        session.owed_acks.insert(
            1,
            OwedAck {
                tx: mpsc::channel(1).0,
                generation: 1,
                sequence: 1,
            },
        );
        assert_eq!(actor.release_idle(1, Some(&owner), || true).await, 0);
        actor.session_mut(&key).unwrap().owed_acks.clear();
        for wrong in [
            OwnerToken {
                epoch: owner.epoch + 1,
                ..owner.clone()
            },
            OwnerToken {
                tenant_id: Uuid::from_u128(9),
                ..owner.clone()
            },
            OwnerToken {
                device_id: Uuid::from_u128(9),
                ..owner.clone()
            },
        ] {
            assert_eq!(actor.release_idle(1, Some(&wrong), || true).await, 0);
        }
        assert_eq!(actor.release_idle(1, Some(&owner), || false).await, 0);
        assert!(control.rx.try_recv().is_err());
        assert_eq!(actor.release_idle(1, Some(&owner), || true).await, 1);
        assert_eq!(actor.release_idle(1, Some(&owner), || true).await, 0);
        assert!(!actor.is_leaving());
        let Ok(ControlOutbound::Text(mut text)) = control.rx.try_recv() else {
            panic!("expected one LET_GO");
        };
        text.release();
        assert!(String::from_utf8_lossy(text.as_bytes()).contains(LETS_GO));
    }

    /// To even out the relays only an exit goes that has been here a while and
    /// has nothing open. It is told to come back at once (M7-C269).
    #[tokio::test]
    async fn some_go_only_when_quiet_and_not_new() {
        let key = SessionKey::new(SessionIdentity {
            tenant_id: Uuid::from_u128(1),
            device_id: Uuid::from_u128(2),
            session_id: "even".to_owned(),
            epoch: 1,
        });
        let identity = stream_identity_tests::ec061_identity(&key, Utc::now());
        let (mut actor, mut control) =
            stream_identity_tests::admitted_control_actor(identity, key.clone());
        assert_eq!(actor.let_some_go(1, || true).await, 0, "it has just come");
        let owed = OwedAck {
            tx: mpsc::channel(1).0,
            generation: 1,
            sequence: 1,
        };
        let session = actor.session_mut(&key).expect("session");
        session.joined = Instant::now().checked_sub(STAYED).expect("a minute ago");
        assert_eq!(
            actor.let_some_go(1, || true).await,
            0,
            "no usable data carrier"
        );
        let session = actor.session_mut(&key).expect("session");
        let (tx, _rx) = mpsc::channel(1);
        session.attach_data_for_test(tx);
        let ended = session.end.ended.clone();
        session.owed_acks.insert(1, owed);
        assert_eq!(actor.let_some_go(1, || true).await, 0, "something is open");
        let session = actor.session_mut(&key).expect("session");
        session.owed_acks.clear();
        session.http_freeze_published = true;
        assert_eq!(
            actor.let_some_go(1, || true).await,
            0,
            "rotation holds the exit"
        );
        actor
            .session_mut(&key)
            .expect("session")
            .http_freeze_published = false;
        assert_eq!(actor.let_some_go(0, || true).await, 0);
        let (response, gone) = oneshot::channel();
        actor
            .handle(Command::LetSomeGo {
                only: None,
                check: Box::new(|| true),
                most: 1,
                keep: 1,
                response,
            })
            .await;
        assert_eq!(gone.await.expect("still at target"), (1, 0));
        let (response, gone) = oneshot::channel();
        drop(gone);
        actor
            .handle(Command::LetSomeGo {
                only: None,
                check: Box::new(|| true),
                most: 1,
                keep: 0,
                response,
            })
            .await;
        assert_eq!(actor.sessions.len(), 1, "cancelled tick");
        assert!(control.rx.try_recv().is_err(), "it was told nothing yet");
        assert_eq!(actor.let_some_go(1, || true).await, 1);
        assert!(actor.sessions.is_empty());
        assert!(
            actor.draining.is_empty(),
            "rebalancing must not accumulate sockets"
        );
        assert!(ended.is_cancelled());
        let Ok(ControlOutbound::Text(mut text)) = control.rx.try_recv() else {
            panic!("the exit is told");
        };
        text.release();
        assert!(String::from_utf8_lossy(text.as_bytes()).contains(LETS_GO));
    }

    /// An exit with nothing open goes at once, and is told why. A busy one
    /// stays until the last quarter. Then the relay is empty, says so, and has
    /// taken no new exit meanwhile.
    #[tokio::test]
    async fn an_exit_goes_when_nothing_is_open_on_it() {
        for busy in [false, true] {
            let key = SessionKey::new(SessionIdentity {
                tenant_id: Uuid::from_u128(1),
                device_id: Uuid::from_u128(2),
                session_id: "leaving".to_owned(),
                epoch: 1,
            });
            let identity = stream_identity_tests::ec061_identity(&key, Utc::now());
            let hello = stream_identity_tests::hello(key.device_id, "late");
            let (mut actor, mut control) =
                stream_identity_tests::admitted_control_actor(identity.clone(), key.clone());
            if busy {
                let owed = OwedAck {
                    tx: mpsc::channel(1).0,
                    generation: 1,
                    sequence: 1,
                };
                let session = actor.session_mut(&key).expect("session");
                session.owed_acks.insert(1, owed);
            }
            let (done, mut gone) = oneshot::channel();
            let began = tokio::time::Instant::now();
            actor.begin_leaving(began, Duration::from_secs(20), done);

            actor.let_exits_go(began).await;
            assert_eq!(actor.sessions.is_empty(), !busy, "first drain step");
            actor.let_exits_go(began + Duration::from_secs(14)).await;
            assert_eq!(actor.sessions.is_empty(), !busy);
            actor.let_exits_go(began + Duration::from_secs(20)).await;
            assert!(actor.sessions.is_empty());
            let went = gone.try_recv().expect("the relay is empty");
            assert_eq!((went.idle, went.cut), if busy { (0, 1) } else { (1, 0) });
            let last = actor.drain.progress().expect("final progress");
            assert_eq!((last.initial, last.remaining), (1, 0));
            assert_eq!((last.idle, last.cut), (went.idle, went.cut));

            let Ok(ControlOutbound::Text(mut text)) = control.rx.try_recv() else {
                panic!("the exit is told");
            };
            text.release();
            assert!(String::from_utf8_lossy(text.as_bytes()).contains(LETS_GO));

            let (response, mut refused) = oneshot::channel();
            let spki = identity.spki_fingerprint.clone();
            actor.begin_register_forwarded_control(identity, spki, hello, response);
            assert!(matches!(refused.try_recv(), Ok(Err(RelayError::Shutdown))));
        }
    }
}
