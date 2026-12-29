//! Calls that wait briefly for a slot on a full exit (task row M6-C824).
//!
//! The scoped admission task owns this queue, so finding a full exit, joining
//! its queue and taking a released slot are steps of one owner. A waiting
//! call has read no body, opened no stream and holds no relay-wide permit.
//! It therefore cannot use up capacity that another exit's calls need. The
//! caller must take a relay-wide permit and check the grant again afterwards.
//! Calls that waited may hold only part of those permits, see
//! [`ScopedAdmission::resume`].

use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use tokio::{
    sync::{Notify, OwnedSemaphorePermit, Semaphore, oneshot},
    time::Instant,
};
use uuid::Uuid;

use super::{
    NoPlace, OwnerScope, ScopedAdmission, ScopedAdmissionPermit, ScopedAdmissionRequest,
    exit_load::Behind,
    exit_node_group::{Scope, Selection, Turns},
};

/// What dropped permits and departed callers tell the admission task.
#[derive(Default)]
pub(super) struct Signal {
    /// Permits dropped since the last walk: some entry may have become idle.
    pub(super) released: AtomicUsize,
    /// Some waiting caller has left.
    pub(super) departed: AtomicBool,
    pub(super) wake: Notify,
}

/// How many calls may wait at once. A tenant gets twice the places of one
/// exit, so a full exit cannot use up the places of its other exits. The
/// relay gets twice a tenant's, which leaves room for other tenants.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct WaitLimits {
    pub(super) per_exit: usize,
    pub(super) per_tenant: usize,
    pub(super) relay: usize,
}

impl WaitLimits {
    /// Zero places for one exit turns waiting off.
    pub(super) const fn new(per_exit: usize) -> Self {
        Self {
            per_exit,
            per_tenant: per_exit.saturating_mul(2),
            relay: per_exit.saturating_mul(4),
        }
    }
}

/// Why a call got no slot. The caller gets one of these and nothing else.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum WaitRefusal {
    /// This relay is configured not to let calls wait.
    Off,
    /// Every permitted exit already has all its waiting calls.
    ExitQueueFull,
    TenantQueueFull,
    RelayQueueFull,
    TimedOut,
    /// It got a slot, but the relay ran as many calls as it may until the
    /// deadline.
    RelayFull,
    /// The admission task has gone, because the relay is stopping.
    Stopping,
}

impl WaitRefusal {
    /// What the caller reads: what happened, where, and what to do next.
    pub(super) const fn message(self) -> &'static str {
        match self {
            Self::Off => {
                "every request slot for this exit on this relay is in use; retry after the given delay, or send fewer calls at once"
            }
            Self::ExitQueueFull => {
                "this exit is full and so is its waiting queue on this relay; retry after the given delay, or use another exit"
            }
            Self::TenantQueueFull => {
                "too many of your calls already wait for full exits on this relay; let some finish, then retry"
            }
            Self::RelayQueueFull => {
                "too many calls already wait for full exits on this relay; retry after the given delay, or use another relay"
            }
            Self::TimedOut => {
                "no request slot came free on this relay within its waiting time; retry after the given delay, or add an exit"
            }
            Self::RelayFull => {
                "this exit has room, but this relay runs as many calls as it may; retry after the given delay, or use another relay"
            }
            Self::Stopping => "this relay is stopping; retry on another relay or after it restarts",
        }
    }
}

/// Who waits.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct Caller {
    pub(super) tenant: Uuid,
    pub(super) principal: Uuid,
}

impl From<&tunnel_catalog::AuthenticatedConsumer> for Caller {
    fn from(consumer: &tunnel_catalog::AuthenticatedConsumer) -> Self {
        Self {
            tenant: consumer.tenant_id,
            principal: consumer.principal_id,
        }
    }
}

/// The answer to one waiting call.
pub(super) type Answer = Result<Selection, WaitRefusal>;

/// One call asking to wait for the first free slot on any of `exits`.
pub(super) struct Wait {
    pub(super) caller: Caller,
    pub(super) exits: Vec<Uuid>,
    pub(super) service: Uuid,
    /// The group whose round-robin position the chosen exit advances.
    pub(super) group: Option<Scope>,
    pub(super) reply: oneshot::Sender<Answer>,
}

/// First come, first served for each exit. Every queued id has an entry in
/// `calls`, and an exit has a queue only while a call waits for it. Ids only
/// go up, so every queue is sorted.
#[derive(Default)]
pub(super) struct Waiters {
    next: u64,
    calls: HashMap<u64, Wait>,
    /// Ids with their callers.
    queues: HashMap<OwnerScope, VecDeque<(u64, Uuid)>>,
    /// Exits whose waiting calls are all from callers that hold their share, as
    /// of the last [`Self::serve`]. Free slots there are for others.
    passed_over: HashSet<OwnerScope>,
    /// Waiting calls of each tenant that has any.
    tenants: HashMap<Uuid, usize>,
    /// The same for each caller.
    callers: HashMap<Caller, usize>,
}

impl Waiters {
    /// A free slot on this exit belongs to a call that is already waiting.
    pub(super) fn waits_for(&self, exit: OwnerScope) -> bool {
        self.queues.contains_key(&exit) && !self.passed_over.contains(&exit)
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.calls.len()
    }

    /// Queue the call on each exit that has room, or refuse it at once.
    ///
    /// Where callers share an exit, they share its waiting places too, and
    /// those of their tenant, so the calls of one cannot fill either for the
    /// others.
    pub(super) fn join(&mut self, mut wait: Wait, limits: WaitLimits, shared: bool) {
        let Caller { tenant, principal } = wait.caller;
        // A caller that left before now may already have been counted out.
        // One that leaves later signals again.
        if wait.reply.is_closed() {
            return;
        }
        let waiting = self.tenants.get(&tenant).copied().unwrap_or_default();
        let refusal = if self.calls.len() >= limits.relay {
            Some(WaitRefusal::RelayQueueFull)
        } else if waiting >= limits.per_tenant
            || shared
                && !crate::config::caller_may_wait(
                    self.callers.get(&wait.caller).copied().unwrap_or_default(),
                    limits.per_tenant - waiting,
                )
        {
            Some(WaitRefusal::TenantQueueFull)
        } else {
            None
        };
        if let Some(refusal) = refusal {
            let _ = wait.reply.send(Err(refusal));
            return;
        }
        wait.exits.retain(|&exit| {
            self.queues
                .get(&OwnerScope::new(tenant, exit))
                .is_none_or(|queue| {
                    let free = limits.per_exit.saturating_sub(queue.len());
                    let mine = || queue.iter().filter(|(_, who)| *who == principal).count();
                    free > 0 && (!shared || crate::config::caller_may_wait(mine(), free))
                })
        });
        if wait.exits.is_empty() {
            let _ = wait.reply.send(Err(WaitRefusal::ExitQueueFull));
            return;
        }
        let id = self.next;
        self.next = self.next.wrapping_add(1);
        for &exit in &wait.exits {
            self.queues
                .entry(OwnerScope::new(tenant, exit))
                .or_default()
                .push_back((id, principal));
        }
        *self.callers.entry(wait.caller).or_default() += 1;
        self.calls.insert(id, wait);
        self.tenants.insert(tenant, waiting + 1);
    }

    /// Forget callers that timed out or disconnected.
    pub(super) fn prune(&mut self) {
        let gone: Vec<_> = self
            .calls
            .iter()
            .filter_map(|(&id, call)| call.reply.is_closed().then_some(id))
            .collect();
        for id in gone {
            self.remove(id);
        }
    }

    fn remove(&mut self, id: u64) -> Option<Wait> {
        let call = self.calls.remove(&id)?;
        if let Some(waiting) = self.tenants.get_mut(&call.caller.tenant) {
            *waiting = waiting.saturating_sub(1);
            if *waiting == 0 {
                self.tenants.remove(&call.caller.tenant);
            }
        }
        if let Some(waiting) = self.callers.get_mut(&call.caller) {
            *waiting = waiting.saturating_sub(1);
            if *waiting == 0 {
                self.callers.remove(&call.caller);
            }
        }
        for &exit in &call.exits {
            let exit = OwnerScope::new(call.caller.tenant, exit);
            if let Some(queue) = self.queues.get_mut(&exit) {
                if let Ok(place) = queue.binary_search_by_key(&id, |(id, _)| *id) {
                    queue.remove(place);
                }
                if queue.is_empty() {
                    self.queues.remove(&exit);
                }
            }
        }
        Some(call)
    }

    /// Hand every free slot to the call that has waited longest for it. Calls
    /// whose caller holds its share are passed over and keep their place.
    pub(super) fn serve(
        &mut self,
        turns: &mut Turns,
        mut acquire: impl FnMut(Behind, Uuid) -> Result<ScopedAdmissionPermit, NoPlace>,
    ) {
        self.passed_over.clear();
        let exits: Vec<_> = self.queues.keys().copied().collect();
        for exit in exits {
            // A slot handed out leaves fewer free ones, so a caller that has
            // its share still has it further back in the queue.
            let mut at_share: Vec<Uuid> = Vec::new();
            let mut place = 0;
            while let Some(&(id, caller)) =
                self.queues.get(&exit).and_then(|queue| queue.get(place))
            {
                if at_share.contains(&caller) {
                    place += 1;
                    continue;
                }
                let Some(service) = self.calls.get(&id).map(|call| call.service) else {
                    break;
                };
                let permit = match acquire(Behind { exit, service }, caller) {
                    Ok(permit) => permit,
                    Err(NoPlace::Caller) => {
                        at_share.push(caller);
                        continue;
                    }
                    Err(NoPlace::Exit) => break,
                };
                let Some(call) = self.remove(id) else { break };
                let device = exit.device_id;
                // A caller that has just left drops the permit with the
                // reply, and the next call in the queue takes the slot.
                if call
                    .reply
                    .send(Ok(Selection {
                        device,
                        permit,
                        read: None,
                    }))
                    .is_ok()
                    && let Some(group) = call.group
                {
                    turns.advance(group, device);
                }
            }
            if self
                .queues
                .get(&exit)
                .is_some_and(|queue| place == queue.len())
            {
                self.passed_over.insert(exit);
            }
        }
    }
}

/// The caller's side of one wait. Leaving early frees its place in the queue.
struct Place {
    answer: Option<oneshot::Receiver<Answer>>,
    signal: Arc<Signal>,
}

impl Drop for Place {
    fn drop(&mut self) {
        // Close the reply before the admission task looks for closed ones.
        if self.answer.take().is_some() {
            self.signal.departed.store(true, Ordering::Release);
            self.signal.wake.notify_one();
        }
    }
}

impl ScopedAdmission {
    /// Wait until `deadline` for a slot on any of `exits`.
    ///
    /// The deadline and a freed slot can meet. Closing the reply decides it:
    /// a slot sent before that is used, and one sent after goes to the next
    /// call in the queue. Either way the slot is not lost.
    pub(super) async fn wait(
        &self,
        caller: Caller,
        exits: Vec<Uuid>,
        service: Uuid,
        group: Option<Scope>,
        deadline: Instant,
    ) -> Answer {
        if self.waits.per_exit == 0 {
            return Err(WaitRefusal::Off);
        }
        let (reply, answer) = oneshot::channel();
        // From here on, leaving early frees the place in the queue.
        let mut place = Place {
            answer: Some(answer),
            signal: Arc::clone(&self.signal),
        };
        let wait = Wait {
            caller,
            exits,
            service,
            group,
            reply,
        };
        let request = self.requests().send(ScopedAdmissionRequest::Wait(wait));
        match tokio::time::timeout_at(deadline, request).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return Err(WaitRefusal::Stopping),
            Err(_) => return Err(WaitRefusal::TimedOut),
        }
        let Some(answer) = place.answer.as_mut() else {
            return Err(WaitRefusal::Stopping);
        };
        let result = match tokio::time::timeout_at(deadline, &mut *answer).await {
            Ok(result) => result.unwrap_or(Err(WaitRefusal::Stopping)),
            Err(_) => {
                answer.close();
                match answer.try_recv() {
                    Ok(result) => result,
                    // Dropping the place tells the admission task.
                    Err(_) => return Err(WaitRefusal::TimedOut),
                }
            }
        };
        place.answer = None;
        result
    }

    /// Take a relay-wide permit for a call that got its slot by waiting. It
    /// waits for this until `deadline` too, rather than losing its place.
    ///
    /// Such calls queue for permits, and a queue is always ahead of a new
    /// call. So they first share a smaller number of permits, which keeps
    /// their backlog from holding every permit of the relay.
    pub(super) async fn resume(
        &self,
        selection: &mut Selection,
        deadline: Instant,
    ) -> Result<OwnedSemaphorePermit, WaitRefusal> {
        let share = permit_by(&self.after_wait, deadline).await?;
        let permit = self.line.place_again(deadline).await;
        let permit = permit.ok_or(WaitRefusal::RelayFull)?;
        selection.permit.relay.after_wait = Some(share);
        Ok(permit)
    }
}

async fn permit_by(
    permits: &Arc<Semaphore>,
    deadline: Instant,
) -> Result<OwnedSemaphorePermit, WaitRefusal> {
    match tokio::time::timeout_at(deadline, Arc::clone(permits).acquire_owned()).await {
        Ok(Ok(permit)) => Ok(permit),
        Ok(Err(_)) => Err(WaitRefusal::Stopping),
        Err(_) => Err(WaitRefusal::RelayFull),
    }
}

#[cfg(test)]
mod tests {
    use std::{future::Future, time::Duration};

    use super::*;

    fn id(n: u128) -> Uuid {
        Uuid::from_u128(n)
    }

    const TENANT: u128 = 1;
    const MAX_WAIT: Duration = Duration::from_secs(1);

    /// `running` calls may run on each exit and half as many may wait.
    fn registry(running: usize) -> Arc<ScopedAdmission> {
        ScopedAdmission::with_waiting(running, 64, (running / 2).max(1))
    }

    fn exit(n: u128) -> OwnerScope {
        OwnerScope::new(id(TENANT), id(n))
    }

    fn caller(tenant: u128, principal: u128) -> Caller {
        Caller {
            tenant: id(tenant),
            principal: id(principal),
        }
    }

    /// Start a wait and return once the admission task has queued it.
    async fn queued(
        registry: &Arc<ScopedAdmission>,
        tenant: u128,
        exits: &[u128],
    ) -> tokio::task::JoinHandle<Answer> {
        let before = registry.waiting().await;
        let exits = exits.iter().copied().map(id).collect();
        let call = Arc::clone(registry);
        let deadline = Instant::now() + MAX_WAIT;
        let task = tokio::spawn(async move {
            call.wait(caller(tenant, 0), exits, id(9), None, deadline)
                .await
        });
        until(|| async { registry.waiting().await == before + 1 }).await;
        task
    }

    async fn until<F: Future<Output = bool>>(check: impl Fn() -> F) {
        for _ in 0..1_000 {
            if check().await {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("the expected state never arrived");
    }

    async fn wait(registry: &ScopedAdmission, tenant: u128, exit: u128) -> Answer {
        let deadline = Instant::now() + MAX_WAIT;
        registry
            .wait(caller(tenant, 0), vec![id(exit)], id(9), None, deadline)
            .await
    }

    async fn refused(registry: &ScopedAdmission, tenant: u128, exit: u128) -> WaitRefusal {
        match wait(registry, tenant, exit).await {
            Ok(_) => panic!("the call must be refused"),
            Err(refusal) => refusal,
        }
    }

    #[test]
    fn a_tenant_gets_two_exits_places_and_the_relay_two_tenants() {
        let limits = |per_exit| {
            let WaitLimits {
                per_exit,
                per_tenant,
                relay,
            } = WaitLimits::new(per_exit);
            (per_exit, per_tenant, relay)
        };
        assert_eq!(limits(1_024), (1_024, 2_048, 4_096));
        assert_eq!(limits(32), (32, 64, 128));
        assert_eq!(limits(0), (0, 0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn released_slots_go_to_waiting_calls_in_order() {
        let registry = registry(4);
        let mut held = Vec::new();
        for _ in 0..4 {
            held.push(registry.try_acquire(exit(1), Uuid::nil()).await.unwrap());
        }
        let first = queued(&registry, TENANT, &[1]).await;
        let second = queued(&registry, TENANT, &[1]).await;
        held.pop();
        let first = first.await.unwrap().expect("the first call is served");
        assert_eq!(first.device, id(1));
        assert!(!second.is_finished());
        // Neither a new call nor a full exit can overtake the second call.
        assert!(registry.try_acquire(exit(1), Uuid::nil()).await.is_none());
        held.pop();
        let second = second.await.unwrap().expect("the second call is served");
        assert_eq!(registry.in_flight(exit(1)).await, 4);
        drop((first, second, held));
        assert_eq!(registry.waiting().await, 0);
        assert_eq!(registry.tracked_scopes().await, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_wait_ends_at_its_deadline_and_frees_its_place() {
        let registry = registry(1);
        let held = registry.try_acquire(exit(1), Uuid::nil()).await.unwrap();
        let started = Instant::now();
        assert_eq!(refused(&registry, TENANT, 1).await, WaitRefusal::TimedOut);
        assert_eq!(started.elapsed(), MAX_WAIT);
        assert_eq!(registry.waiting().await, 0);
        drop(held);
        assert!(registry.try_acquire(exit(1), Uuid::nil()).await.is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn a_departed_caller_leaves_no_place_and_takes_no_slot() {
        let registry = registry(4);
        let mut held = Vec::new();
        for _ in 0..4 {
            held.push(registry.try_acquire(exit(1), Uuid::nil()).await.unwrap());
        }
        let gone = queued(&registry, TENANT, &[1]).await;
        let next = queued(&registry, TENANT, &[1]).await;
        gone.abort();
        assert!(gone.await.is_err());
        until(|| async { registry.waiting().await == 1 }).await;
        held.pop();
        let next = next.await.unwrap().expect("the next call takes the slot");
        drop((next, held));
        assert_eq!(registry.in_flight(exit(1)).await, 0);
        assert_eq!(registry.tracked_scopes().await, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_queue_refuses_at_once_and_leaves_other_exits_and_tenants_alone() {
        // Two may run on each exit, so one may wait there and two for a tenant.
        let registry = registry(2);
        let mut held = Vec::new();
        for n in [1, 1, 2, 2, 3, 3] {
            held.push(registry.try_acquire(exit(n), Uuid::nil()).await.unwrap());
        }
        let a = queued(&registry, TENANT, &[1]).await;
        let started = Instant::now();
        let refusal = refused(&registry, TENANT, 1).await;
        assert_eq!(refusal, WaitRefusal::ExitQueueFull);
        // A second full exit of the same tenant still has its own place.
        let b = queued(&registry, TENANT, &[2]).await;
        // The tenant now has both of its places.
        let refusal = refused(&registry, TENANT, 3).await;
        assert_eq!(refusal, WaitRefusal::TenantQueueFull);
        assert_eq!(started.elapsed(), Duration::ZERO);
        // Another tenant can run and wait, even on the same device id.
        let other = OwnerScope::new(id(9), id(1));
        let running = [
            registry.try_acquire(other, Uuid::nil()).await.unwrap(),
            registry.try_acquire(other, Uuid::nil()).await.unwrap(),
        ];
        let c = queued(&registry, 9, &[1]).await;
        drop((held, running));
        for call in [a, b, c] {
            assert!(call.await.unwrap().is_ok());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_relay_limit_covers_every_tenant() {
        // One place for each exit gives two for a tenant and four in all.
        let registry = ScopedAdmission::with_waiting(1, 64, 1);
        let mut held = Vec::new();
        for tenant in 1..=5 {
            let scope = OwnerScope::new(id(tenant), id(1));
            held.push(registry.try_acquire(scope, Uuid::nil()).await.unwrap());
        }
        let mut calls = Vec::new();
        for tenant in 1..=4 {
            calls.push(queued(&registry, tenant, &[1]).await);
        }
        let started = Instant::now();
        let refusal = refused(&registry, 5, 1).await;
        assert_eq!(refusal, WaitRefusal::RelayQueueFull);
        assert_eq!(started.elapsed(), Duration::ZERO);
        drop(held);
        for call in calls {
            assert!(call.await.unwrap().is_ok());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn no_places_means_a_refusal_at_once() {
        let registry = ScopedAdmission::with_waiting(1, 64, 0);
        let held = registry.try_acquire(exit(1), Uuid::nil()).await.unwrap();
        let started = Instant::now();
        assert_eq!(refused(&registry, TENANT, 1).await, WaitRefusal::Off);
        assert_eq!(started.elapsed(), Duration::ZERO);
        drop(held);
        assert!(registry.try_acquire(exit(1), Uuid::nil()).await.is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn a_thousand_places_fill_and_drain_in_order() {
        const PLACES: usize = 1_024;
        let registry = ScopedAdmission::with_waiting(1, 8_192, PLACES);
        let held = registry.try_acquire(exit(1), Uuid::nil()).await.unwrap();
        let other = registry.try_acquire(exit(2), Uuid::nil()).await.unwrap();
        let (served, mut order) = tokio::sync::mpsc::unbounded_channel();
        for n in 0..PLACES {
            let (call, served) = (Arc::clone(&registry), served.clone());
            tokio::spawn(async move {
                let slot = wait(&call, TENANT, 1).await.expect("a slot in turn");
                let _ = served.send(n);
                drop(slot);
            });
            until(|| async { registry.waiting().await == n + 1 }).await;
        }
        let refusal = refused(&registry, TENANT, 1).await;
        assert_eq!(refusal, WaitRefusal::ExitQueueFull);
        // Another full exit of the same tenant still has its places.
        let elsewhere = queued(&registry, TENANT, &[2]).await;
        drop(held);
        for n in 0..PLACES {
            assert_eq!(order.recv().await, Some(n));
        }
        drop(other);
        assert!(elsewhere.await.unwrap().is_ok());
        until(|| async { registry.tracked_scopes().await == 0 }).await;
        assert_eq!(registry.waiting().await, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_call_that_cannot_wait_gets_a_slot_no_waiting_call_needs() {
        let registry = registry(2);
        let held = [
            registry.try_acquire(exit(1), Uuid::nil()).await.unwrap(),
            registry.try_acquire(exit(1), Uuid::nil()).await.unwrap(),
        ];
        let call = queued(&registry, TENANT, &[1]).await;
        // Both slots free at once, before the admission task runs again.
        drop(held);
        assert!(registry.try_acquire(exit(1), Uuid::nil()).await.is_some());
        assert!(call.await.unwrap().is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn a_caller_that_leaves_before_it_is_queued_takes_no_place() {
        let registry = registry(1);
        let held = registry.try_acquire(exit(1), Uuid::nil()).await.unwrap();
        let (reply, answer) = oneshot::channel();
        drop(answer);
        registry
            .requests()
            .send(ScopedAdmissionRequest::Wait(Wait {
                caller: caller(TENANT, 0),
                service: id(9),
                exits: vec![id(1)],
                group: None,
                reply,
            }))
            .await
            .unwrap_or_else(|_| panic!("the admission task is gone"));
        assert_eq!(registry.waiting().await, 0);
        drop(held);
    }

    #[tokio::test(start_paused = true)]
    async fn a_slot_freed_at_the_deadline_has_one_outcome_and_is_not_lost() {
        let registry = registry(1);
        // Free the slot just before, at and just after the deadline.
        for (offset, certain) in [(999, Some(true)), (1_000, None), (1_001, Some(false))] {
            let held = registry.try_acquire(exit(1), Uuid::nil()).await.unwrap();
            let call = queued(&registry, TENANT, &[1]).await;
            tokio::time::sleep(Duration::from_millis(offset)).await;
            drop(held);
            let result = call.await.unwrap();
            if let Some(admitted) = certain {
                assert_eq!(result.is_ok(), admitted, "{offset} ms");
            }
            match result {
                Ok(slot) => {
                    assert_eq!(registry.in_flight(exit(1)).await, 1);
                    drop(slot);
                }
                Err(refusal) => assert_eq!(refusal, WaitRefusal::TimedOut),
            }
            until(|| async { registry.in_flight(exit(1)).await == 0 }).await;
            assert_eq!(registry.waiting().await, 0);
        }
    }

    /// The same race with real threads and time, many times over. The one
    /// slot must still be there at the end of every round.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn racing_deadlines_never_lose_the_slot() {
        let registry = ScopedAdmission::with_waiting(1, 64, 8);
        let (mut admitted, mut timed_out) = (0, 0);
        for round in 0..200_u64 {
            let held = registry
                .try_acquire(exit(1), Uuid::nil())
                .await
                .expect("the slot");
            let deadline = Instant::now() + Duration::from_millis(3);
            let calls: Vec<_> = (0..8)
                .map(|_| {
                    let registry = Arc::clone(&registry);
                    tokio::spawn(async move {
                        let call =
                            registry.wait(caller(TENANT, 0), vec![id(1)], id(9), None, deadline);
                        call.await.map(drop)
                    })
                })
                .collect();
            tokio::time::sleep_until(deadline - Duration::from_micros(round * 5)).await;
            drop(held);
            for call in calls {
                match call.await.unwrap() {
                    Ok(()) => admitted += 1,
                    Err(WaitRefusal::TimedOut) => timed_out += 1,
                    Err(other) => panic!("unexpected refusal {other:?}"),
                }
            }
            until(|| async { registry.in_flight(exit(1)).await == 0 }).await;
            assert_eq!(registry.waiting().await, 0);
        }
        assert_eq!(admitted + timed_out, 1_600);
    }

    #[tokio::test(start_paused = true)]
    async fn a_group_call_takes_the_first_exit_with_a_free_slot() {
        let registry = registry(1);
        let one = registry.try_acquire(exit(1), Uuid::nil()).await.unwrap();
        let two = registry.try_acquire(exit(2), Uuid::nil()).await.unwrap();
        let call = queued(&registry, TENANT, &[1, 2]).await;
        drop(two);
        let served = call.await.unwrap().expect("exit two is free");
        assert_eq!(served.device, id(2));
        // Its place on the first exit is gone too.
        drop(one);
        assert!(registry.try_acquire(exit(1), Uuid::nil()).await.is_some());
        assert_eq!(registry.waiting().await, 0);
    }

    #[test]
    fn a_caller_alone_gets_three_quarters_and_a_few_leave_places_free() {
        let fill = |callers: usize, places: usize| {
            let mut held = vec![0; callers];
            loop {
                let before = held.iter().sum::<usize>();
                for caller in 0..callers {
                    let free = places - held.iter().sum::<usize>();
                    held[caller] += usize::from(crate::config::caller_may_take(held[caller], free));
                }
                if held.iter().sum::<usize>() == before {
                    return (held, places - before);
                }
            }
        };
        assert_eq!(fill(1, 256), (vec![192], 64));
        assert_eq!(fill(1, 512), (vec![384], 128));
        assert_eq!(fill(2, 256), (vec![110, 110], 36));
        let (held, free) = fill(10, 256);
        assert!(held.iter().all(|held| (24..=25).contains(held)), "{held:?}");
        assert!(free >= 8, "{free}");
        // Many callers with few calls each may fill it.
        let (held, free) = fill(200, 256);
        assert!(held.iter().all(|held| (1..=2).contains(held)) && free == 0);
        assert!(!crate::config::caller_may_take(0, 0));
    }

    /// LOSS-08 beside M6-C915. One caller has calls that never end on as many
    /// exits as it can. A few calls to other exits then leave the relay nearly
    /// full. Another caller still gets places on each of the first exits.
    #[tokio::test(start_paused = true)]
    async fn stalled_calls_on_many_exits_leave_places_for_others_on_each() {
        let limits = crate::config::RelayLimits {
            max_pending_operations: 512,
            max_pending_operations_per_owner: 256,
            max_streams_per_device: 256,
            http_open_profile: crate::HttpOpenProfile::Small256,
            ..Default::default()
        };
        let relay = Arc::new(Semaphore::new(limits.max_pending_operations));
        let registry = ScopedAdmission::for_limits(&limits, Arc::clone(&relay));
        let take = |device: u128, principal: u128| {
            let (relay, registry) = (Arc::clone(&relay), &registry);
            async move {
                let permit = relay.try_acquire_owned().ok()?;
                let slot = registry.try_acquire(exit(device), id(principal)).await?;
                Some((permit, slot))
            }
        };
        let mut stalled = Vec::new();
        for device in 1..=8 {
            while let Some(call) = take(device, 100).await {
                stalled.push(call);
            }
        }
        let mut healthy = Vec::new();
        for device in 1..=8 {
            for call in 0..12 {
                let place = take(device, 200).await;
                let (held, free) = (stalled.len(), relay.available_permits());
                healthy.push(place.unwrap_or_else(|| {
                    panic!("exit {device}, call {call}: {held} stalled, {free} permits free")
                }));
            }
        }
    }

    /// The relay's own places are shared by what each caller holds of them now.
    #[tokio::test(start_paused = true)]
    async fn only_held_places_of_the_relay_count_for_a_caller_of_a_tenant() {
        let limits = crate::config::RelayLimits {
            max_pending_operations: 64,
            max_pending_operations_per_owner: 16,
            share_exit_between_callers: Some(true),
            ..Default::default()
        };
        let relay = Arc::new(Semaphore::new(limits.max_pending_operations));
        let registry = ScopedAdmission::for_limits(&limits, Arc::clone(&relay));
        let take = async |tenant: u128, device: u128, principal: u128| {
            let permit = Arc::clone(&relay).try_acquire_owned().ok()?;
            let exit = OwnerScope::new(id(tenant), id(device));
            Some((permit, registry.try_acquire(exit, id(principal)).await?))
        };
        // Calls whose client has left keep their slots and nothing else.
        let mut left = Vec::new();
        for call in 0..200 {
            let (_permit, mut slot) = take(TENANT, 100 + call, 1).await.expect("a place");
            drop(slot.take_share());
            left.push(slot);
        }
        // Alone, a caller gets three quarters of the relay's places.
        let mut held = Vec::new();
        for device in 1..=64 {
            held.extend(take(TENANT, device, 1).await);
        }
        assert_eq!(held.len(), 48);
        // The same id in another tenant is another caller.
        held.push(take(2, 1, 1).await.expect("a place"));
        // Callers without a call take the rest, the last place too.
        for other in 2..=16 {
            held.push(take(TENANT, 1_000 + other, other).await.expect("a place"));
        }
        assert_eq!(relay.available_permits(), 0);
        assert!(take(TENANT, 2_000, 99).await.is_none());
        held.truncate(10);
        assert!(take(TENANT, 1, 1).await.is_some());
    }

    /// One caller holds its share and fills its part of the queue. Another one
    /// still gets a slot at once, and the first gets one when its own ends.
    #[tokio::test(start_paused = true)]
    async fn one_caller_cannot_take_an_exit_from_the_others() {
        let registry = ScopedAdmission::shared(16, 16);
        let (busy, other) = (id(100), id(200));
        let mut held = Vec::new();
        while let Some(permit) = registry.try_acquire(exit(1), busy).await {
            held.push(permit);
        }
        assert_eq!(held.len(), 12);
        let mut waiting = Vec::new();
        let queue = |principal| {
            let call = Arc::clone(&registry);
            async move {
                let deadline = Instant::now() + MAX_WAIT;
                let who = caller(TENANT, principal);
                call.wait(who, vec![id(1)], id(9), None, deadline).await
            }
        };
        for place in 1..=15 {
            waiting.push(tokio::spawn(queue(100)));
            until(|| async { registry.waiting().await == place }).await;
        }
        assert!(matches!(queue(100).await, Err(WaitRefusal::ExitQueueFull)));

        // The queue does not stand in the way of a caller with few calls.
        let first = registry.try_acquire(exit(1), other).await.expect("a place");
        let mut others = vec![first];
        for _ in 0..2 {
            others.push(queue(200).await.expect("a place").permit);
        }
        assert_eq!(registry.waiting().await, 15);
        // Ending one of the busy caller's calls serves its longest waiting one
        // only once it holds less than its share of what is free.
        drop(others);
        held.truncate(11);
        let served = waiting.remove(0).await.unwrap().expect("its own place");
        assert_eq!(registry.waiting().await, 14);
        assert_eq!(registry.in_flight(exit(1)).await, 12);

        // Its share is per exit, and nothing stays behind.
        assert!(registry.try_acquire(exit(2), busy).await.is_some());
        drop((held, served));
        for call in waiting {
            drop(call.await.unwrap().expect("free places"));
        }
        until(|| async { registry.tracked_scopes().await <= 1 }).await;
        assert_eq!(registry.in_flight(exit(1)).await, 0);
    }

    /// A tenant has waiting places for two exits. One caller that waits for
    /// three full ones leaves some of them to the tenant's others.
    #[tokio::test(start_paused = true)]
    async fn one_caller_cannot_take_all_waiting_places_of_its_tenant() {
        let registry = ScopedAdmission::shared(16, 16);
        let mut held = Vec::new();
        for device in 1..=3 {
            for principal in 1..=16 {
                let permit = registry.try_acquire(exit(device), id(principal)).await;
                held.push(permit.expect("a place"));
            }
        }
        let queue = |principal, device| {
            let call = Arc::clone(&registry);
            async move {
                let deadline = Instant::now() + MAX_WAIT;
                let who = caller(TENANT, principal);
                call.wait(who, vec![id(device)], id(9), None, deadline)
                    .await
                    .err()
            }
        };
        let mut waiting = Vec::new();
        for place in 1..=30 {
            waiting.push(tokio::spawn(queue(100, 1 + place as u128 % 3)));
            until(|| async { registry.waiting().await == place }).await;
        }
        assert_eq!(queue(100, 1).await, Some(WaitRefusal::TenantQueueFull));
        waiting.push(tokio::spawn(queue(200, 1)));
        until(|| async { registry.waiting().await == 31 }).await;
        // A waiting call that ends gives its caller the place back.
        for call in waiting {
            assert_eq!(call.await.unwrap(), Some(WaitRefusal::TimedOut));
        }
        assert_eq!(queue(100, 1).await, Some(WaitRefusal::TimedOut));
    }
}
