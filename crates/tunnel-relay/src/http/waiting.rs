//! Calls that wait briefly for a slot on a full exit (task row M6-C824).
//!
//! The scoped admission task owns this queue, so finding a full exit, joining
//! its queue and taking a released slot are steps of one owner. A waiting
//! call has read no body, opened no stream and holds no relay-wide permit.
//! It therefore cannot use up capacity that another exit's calls need. The
//! caller must take a relay-wide permit and check the grant again afterwards.

use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use tokio::{
    sync::{Notify, oneshot},
    time::Instant,
};
use uuid::Uuid;

use super::{
    OwnerScope, ScopedAdmission, ScopedAdmissionPermit, ScopedAdmissionRequest,
    exit_node_group::{Scope, Selection, Turns},
};

/// The longest a call waits before the ordinary `ADMISSION_LIMIT` refusal.
pub(super) const MAX_WAIT: Duration = Duration::from_secs(1);

/// What dropped permits and departed callers tell the admission task.
#[derive(Default)]
pub(super) struct Signal {
    /// Some scope entry may have become idle.
    pub(super) released: AtomicBool,
    /// Some waiting caller has left.
    pub(super) departed: AtomicBool,
    pub(super) wake: Notify,
}

/// How many calls may wait at once. For one exit, half as many may wait as
/// may run. A tenant gets twice that, so a full exit cannot use up the places
/// of its other exits, and the relay limit leaves room for other tenants.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct WaitLimits {
    pub(super) per_exit: usize,
    pub(super) per_tenant: usize,
    pub(super) relay: usize,
}

impl WaitLimits {
    pub(super) fn new(per_owner: usize, global: usize) -> Self {
        let per_exit = (per_owner / 2).max(1);
        let per_tenant = per_exit * 2;
        Self {
            per_exit,
            per_tenant,
            relay: global.max(per_tenant),
        }
    }
}

/// One call asking to wait for the first free slot on any of `exits`.
pub(super) struct Wait {
    pub(super) tenant: Uuid,
    pub(super) exits: Vec<Uuid>,
    /// The group whose round-robin position the chosen exit advances.
    pub(super) group: Option<Scope>,
    pub(super) reply: oneshot::Sender<Selection>,
}

/// First come, first served for each exit. Every queued id has an entry in
/// `calls`, and an exit has a queue only while a call waits for it.
#[derive(Default)]
pub(super) struct Waiters {
    next: u64,
    calls: HashMap<u64, Wait>,
    queues: HashMap<OwnerScope, VecDeque<u64>>,
}

impl Waiters {
    /// A free slot on this exit belongs to a call that is already waiting.
    pub(super) fn waits_for(&self, exit: OwnerScope) -> bool {
        self.queues.contains_key(&exit)
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.calls.len()
    }

    /// Queue the call on each exit that has room. Dropping it refuses it.
    pub(super) fn join(&mut self, mut wait: Wait, limits: WaitLimits) {
        let tenant = wait.tenant;
        // A caller that left before now may already have been counted out.
        // One that leaves later signals again.
        if wait.reply.is_closed()
            || self.calls.len() >= limits.relay
            || self.calls.values().filter(|c| c.tenant == tenant).count() >= limits.per_tenant
        {
            return;
        }
        wait.exits.retain(|&exit| {
            self.queues
                .get(&OwnerScope::new(tenant, exit))
                .is_none_or(|queue| queue.len() < limits.per_exit)
        });
        if wait.exits.is_empty() {
            return;
        }
        let id = self.next;
        self.next = self.next.wrapping_add(1);
        for &exit in &wait.exits {
            self.queues
                .entry(OwnerScope::new(tenant, exit))
                .or_default()
                .push_back(id);
        }
        self.calls.insert(id, wait);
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
        for &exit in &call.exits {
            let exit = OwnerScope::new(call.tenant, exit);
            if let Some(queue) = self.queues.get_mut(&exit) {
                queue.retain(|&queued| queued != id);
                if queue.is_empty() {
                    self.queues.remove(&exit);
                }
            }
        }
        Some(call)
    }

    /// Hand every free slot to the call that has waited longest for it.
    pub(super) fn serve(
        &mut self,
        turns: &mut Turns,
        mut acquire: impl FnMut(OwnerScope) -> Option<ScopedAdmissionPermit>,
    ) {
        let exits: Vec<_> = self.queues.keys().copied().collect();
        for exit in exits {
            while let Some(&id) = self.queues.get(&exit).and_then(VecDeque::front) {
                let Some(permit) = acquire(exit) else { break };
                let Some(call) = self.remove(id) else { break };
                let device = exit.device_id;
                // A caller that has just left drops the permit with the
                // reply, and the next call in the queue takes the slot.
                if call.reply.send(Selection { device, permit }).is_ok()
                    && let Some(group) = call.group
                {
                    turns.advance(group, device);
                }
            }
        }
    }
}

/// The caller's side of one wait. Leaving early frees its place in the queue.
struct Place {
    answer: Option<oneshot::Receiver<Selection>>,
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
    /// Wait until `deadline` for a slot on any of `exits`. `None` means the
    /// queue was full or no slot came free in time.
    pub(super) async fn wait(
        &self,
        tenant: Uuid,
        exits: Vec<Uuid>,
        group: Option<Scope>,
        deadline: Instant,
    ) -> Option<Selection> {
        let (reply, answer) = oneshot::channel();
        let mut place = Place {
            answer: Some(answer),
            signal: Arc::clone(&self.signal),
        };
        let wait = Wait {
            tenant,
            exits,
            group,
            reply,
        };
        let selection = tokio::time::timeout_at(deadline, async {
            self.requests()
                .send(ScopedAdmissionRequest::Wait(wait))
                .await
                .ok()?;
            place.answer.as_mut()?.await.ok()
        })
        .await
        .ok()
        .flatten()?;
        place.answer = None;
        Some(selection)
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;

    use super::*;

    fn id(n: u128) -> Uuid {
        Uuid::from_u128(n)
    }

    const TENANT: u128 = 1;

    fn exit(n: u128) -> OwnerScope {
        OwnerScope::new(id(TENANT), id(n))
    }

    /// Start a wait and return once the admission task has queued it.
    async fn queued(
        registry: &Arc<ScopedAdmission>,
        tenant: u128,
        exits: &[u128],
    ) -> tokio::task::JoinHandle<Option<Selection>> {
        let before = registry.waiting().await;
        let exits = exits.iter().copied().map(id).collect();
        let call = Arc::clone(registry);
        let deadline = Instant::now() + MAX_WAIT;
        let task = tokio::spawn(async move { call.wait(id(tenant), exits, None, deadline).await });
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

    async fn wait(registry: &ScopedAdmission, tenant: u128, exit: u128) -> Option<Selection> {
        let deadline = Instant::now() + MAX_WAIT;
        registry
            .wait(id(tenant), vec![id(exit)], None, deadline)
            .await
    }

    #[test]
    fn half_as_many_calls_may_wait_as_may_run() {
        let limits = |a, b| {
            let WaitLimits {
                per_exit,
                per_tenant,
                relay,
            } = WaitLimits::new(a, b);
            (per_exit, per_tenant, relay)
        };
        assert_eq!(limits(256, 512), (128, 256, 512));
        assert_eq!(limits(64, 128), (32, 64, 128));
        assert_eq!(limits(1, 1), (1, 2, 2));
    }

    #[tokio::test(start_paused = true)]
    async fn released_slots_go_to_waiting_calls_in_order() {
        let registry = ScopedAdmission::new(4, 64);
        let mut held = Vec::new();
        for _ in 0..4 {
            held.push(registry.try_acquire(exit(1)).await.unwrap());
        }
        let first = queued(&registry, TENANT, &[1]).await;
        let second = queued(&registry, TENANT, &[1]).await;
        held.pop();
        let first = first.await.unwrap().expect("the first call is served");
        assert_eq!(first.device, id(1));
        assert!(!second.is_finished());
        // Neither a new call nor a full exit can overtake the second call.
        assert!(registry.try_acquire(exit(1)).await.is_none());
        held.pop();
        let second = second.await.unwrap().expect("the second call is served");
        assert_eq!(registry.in_flight(exit(1)).await, 4);
        drop((first, second, held));
        assert_eq!(registry.waiting().await, 0);
        assert_eq!(registry.tracked_scopes().await, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_wait_ends_after_one_second_and_frees_its_place() {
        let registry = ScopedAdmission::new(1, 64);
        let held = registry.try_acquire(exit(1)).await.unwrap();
        let started = Instant::now();
        assert!(wait(&registry, TENANT, 1).await.is_none());
        assert_eq!(started.elapsed(), MAX_WAIT);
        assert_eq!(registry.waiting().await, 0);
        drop(held);
        assert!(registry.try_acquire(exit(1)).await.is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn a_departed_caller_leaves_no_place_and_takes_no_slot() {
        let registry = ScopedAdmission::new(4, 64);
        let mut held = Vec::new();
        for _ in 0..4 {
            held.push(registry.try_acquire(exit(1)).await.unwrap());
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
        let registry = ScopedAdmission::new(2, 64);
        let mut held = Vec::new();
        for n in [1, 1, 2, 2, 3, 3] {
            held.push(registry.try_acquire(exit(n)).await.unwrap());
        }
        let a = queued(&registry, TENANT, &[1]).await;
        let started = Instant::now();
        assert!(wait(&registry, TENANT, 1).await.is_none());
        // A second full exit of the same tenant still has its own place.
        let b = queued(&registry, TENANT, &[2]).await;
        // The tenant now has both of its places.
        assert!(wait(&registry, TENANT, 3).await.is_none());
        assert_eq!(started.elapsed(), Duration::ZERO);
        // Another tenant can run and wait, even on the same device id.
        let other = OwnerScope::new(id(9), id(1));
        let running = [
            registry.try_acquire(other).await.unwrap(),
            registry.try_acquire(other).await.unwrap(),
        ];
        let c = queued(&registry, 9, &[1]).await;
        drop((held, running));
        for call in [a, b, c] {
            assert!(call.await.unwrap().is_some());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_relay_limit_covers_every_tenant() {
        let registry = ScopedAdmission::new(2, 2);
        let mut held = Vec::new();
        for tenant in 1..=3 {
            for _ in 0..2 {
                let scope = OwnerScope::new(id(tenant), id(1));
                held.push(registry.try_acquire(scope).await.unwrap());
            }
        }
        let a = queued(&registry, 1, &[1]).await;
        let b = queued(&registry, 2, &[1]).await;
        let started = Instant::now();
        assert!(wait(&registry, 3, 1).await.is_none());
        assert_eq!(started.elapsed(), Duration::ZERO);
        drop(held);
        assert!(a.await.unwrap().is_some() && b.await.unwrap().is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn a_call_that_cannot_wait_gets_a_slot_no_waiting_call_needs() {
        let registry = ScopedAdmission::new(2, 64);
        let held = [
            registry.try_acquire(exit(1)).await.unwrap(),
            registry.try_acquire(exit(1)).await.unwrap(),
        ];
        let call = queued(&registry, TENANT, &[1]).await;
        // Both slots free at once, before the admission task runs again.
        drop(held);
        assert!(registry.try_acquire(exit(1)).await.is_some());
        assert!(call.await.unwrap().is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn a_caller_that_leaves_before_it_is_queued_takes_no_place() {
        let registry = ScopedAdmission::new(1, 64);
        let held = registry.try_acquire(exit(1)).await.unwrap();
        let (reply, answer) = oneshot::channel();
        drop(answer);
        registry
            .requests()
            .send(ScopedAdmissionRequest::Wait(Wait {
                tenant: id(TENANT),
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
    async fn a_grant_that_races_the_deadline_returns_its_slot() {
        let registry = ScopedAdmission::new(1, 64);
        for early in [0, 1] {
            let held = registry.try_acquire(exit(1)).await.unwrap();
            let call = queued(&registry, TENANT, &[1]).await;
            tokio::time::sleep(MAX_WAIT - Duration::from_millis(early)).await;
            drop(held);
            drop(call.await.unwrap());
            until(|| async { registry.in_flight(exit(1)).await == 0 }).await;
            assert_eq!(registry.waiting().await, 0);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_group_call_takes_the_first_exit_with_a_free_slot() {
        let registry = ScopedAdmission::new(1, 64);
        let one = registry.try_acquire(exit(1)).await.unwrap();
        let two = registry.try_acquire(exit(2)).await.unwrap();
        let call = queued(&registry, TENANT, &[1, 2]).await;
        drop(two);
        let served = call.await.unwrap().expect("exit two is free");
        assert_eq!(served.device, id(2));
        // Its place on the first exit is gone too.
        drop(one);
        assert!(registry.try_acquire(exit(1)).await.is_some());
        assert_eq!(registry.waiting().await, 0);
    }
}
