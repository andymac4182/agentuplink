//! Active-active selection for the HTTP proxy. This is a pre-dispatch step.
//! Group membership is a property of a service on an enrolled device. Once
//! selected, the exact device takes the normal authorization and owner path.
//! No HTTP bytes are consumed here and no completed or uncertain admission
//! is ever repeated against another member.

use std::{
    collections::{HashMap, VecDeque},
    sync::OnceLock,
};

use axum::{http::StatusCode, response::Response};
use chrono::Utc;
use tokio::{
    sync::{mpsc, oneshot},
    time::timeout,
};
use tunnel_catalog::{AuthenticatedConsumer, DeviceListFilter, DeviceSummary};
use uuid::Uuid;

use super::{
    HttpState, OwnerRoute, OwnerScope, catalog_error, error_response, failure_outcome,
    forward::{forwards_workload, proxy_group_capability_matches},
    is_no_live_owner, peer_failure_response,
};
use crate::actor::HttpGroupAvailability;
use crate::peer_runtime::peer_readiness::PeerRouteTarget;

/// Limit the authority work any one admitted request can cause. Never choose
/// from a truncated group. The catalog also bounds its filtered list.
const MAX_MEMBERS: usize = 32;
const MAX_CURSORS: usize = 1024;
const TURN_QUEUE: usize = 64;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Scope {
    tenant: Uuid,
    principal: Uuid,
    group: Uuid,
    service: Uuid,
    workload: bool,
}

struct Turn {
    scope: Scope,
    ready: Vec<Uuid>,
    reply: oneshot::Sender<Uuid>,
}

/// Retain only the last choice for fairness, never a grant, owner lease,
/// cached list or session. Eviction only restarts the round-robin order.
#[derive(Default)]
pub(super) struct Turns(OnceLock<mpsc::Sender<Turn>>);

impl Turns {
    async fn choose(&self, scope: Scope, ready: Vec<Uuid>) -> Option<Uuid> {
        if ready.is_empty() {
            return None;
        }
        let queue = self.0.get_or_init(|| {
            let (tx, rx) = mpsc::channel(TURN_QUEUE);
            tokio::spawn(run(rx));
            tx
        });
        let (reply, answer) = oneshot::channel();
        queue
            .send(Turn {
                scope,
                ready,
                reply,
            })
            .await
            .ok()?;
        answer.await.ok()
    }
}

async fn run(mut queue: mpsc::Receiver<Turn>) {
    let mut last = HashMap::<Scope, Uuid>::new();
    let mut order = VecDeque::new();
    while let Some(Turn {
        scope,
        ready,
        reply,
    }) = queue.recv().await
    {
        // Members arrive sorted in UUID order. Start after the previous
        // winner even if it has since disconnected or lost its grant.
        let next = last
            .get(&scope)
            .map_or(0, |id| ready.partition_point(|candidate| candidate <= id));
        let chosen = ready[next % ready.len()];
        if reply.send(chosen).is_err() {
            continue;
        }
        if !last.contains_key(&scope) {
            if last.len() == MAX_CURSORS
                && let Some(old) = order.pop_front()
            {
                last.remove(&old);
            }
            order.push_back(scope);
        }
        last.insert(scope, chosen);
    }
}

fn is_member(device: &DeviceSummary, scope: Scope) -> bool {
    device.active
        && device.tenant_id == scope.tenant
        && device.services.iter().any(|service| {
            service.active
                && service.tenant_id == scope.tenant
                && service.device_id == device.device_id
                && service.service_id == scope.service
                && service.service_type == crate::HTTP_FORWARD_SERVICE_TYPE
                && proxy_group_capability_matches(&service.capabilities, scope.group)
                && (!scope.workload || forwards_workload(&service.capabilities))
        })
}

fn unavailable() -> Response {
    failure_outcome("AUTHORIZATION_UNAVAILABLE", "not_dispatched")
}

async fn availability(
    state: &HttpState,
    scope: Scope,
    device: Uuid,
) -> Result<HttpGroupAvailability, Response> {
    let owner = if let Some(peer) = &state.peer {
        // A cached route can survive a handover. A group request always
        // starts from a fresh owner read and the signed peer binding.
        match peer
            .resolve_fresh(OwnerScope::new(scope.tenant, device), Utc::now())
            .await
        {
            Err(error) if is_no_live_owner(&error) => return Ok(HttpGroupAvailability::Offline),
            Err(error) => return Err(peer_failure_response(error)),
            Ok(OwnerRoute::Remote {
                peer: Some(binding),
                ..
            }) => {
                let target = PeerRouteTarget::from_verified_binding(&binding);
                return Ok(
                    if peer
                        .peer_readiness()
                        .is_some_and(|r| r.route_excused(&target))
                    {
                        HttpGroupAvailability::Offline
                    } else {
                        // A remote lease gives no visibility into a short local
                        // freeze. Admission still goes to the exact owner.
                        HttpGroupAvailability::Ready
                    },
                );
            }
            Ok(OwnerRoute::Remote { peer: None, .. }) => return Err(unavailable()),
            Ok(OwnerRoute::Local { owner }) => owner,
        }
    } else {
        let catalog = state.catalog.as_ref().ok_or_else(unavailable)?;
        let Some(owner) = catalog
            .current_owner(scope.tenant, device, Utc::now())
            .await
            .map_err(catalog_error)?
        else {
            return Ok(HttpGroupAvailability::Offline);
        };
        owner
    };
    if owner.token.tenant_id != scope.tenant || owner.token.device_id != device {
        return Err(unavailable());
    }
    if owner.lease_expires_at <= Utc::now() {
        return Ok(HttpGroupAvailability::Offline);
    }
    state
        .handle
        .http_group_availability(owner.token)
        .await
        .map_err(|_| unavailable())
}

#[derive(Default)]
struct Candidates {
    ready: Vec<Uuid>,
    frozen: Vec<Uuid>,
}

impl Candidates {
    /// Inspect at most two members on the calling task. Preserve sorted
    /// member and error order regardless of completion order. A missing
    /// grant and an offline authorized exit have distinct caller outcomes.
    async fn inspect<F>(
        members: &[Uuid],
        check: impl Fn(Uuid) -> F,
    ) -> Result<Option<Self>, Response>
    where
        F: Future<Output = Result<Option<HttpGroupAvailability>, Response>>,
    {
        let mut authorized = None::<Self>;
        let mut observe = |device, status| {
            if let Some(status) = status {
                authorized.get_or_insert_default().observe(device, status);
            }
        };
        let (pairs, tail) = members.as_chunks::<2>();
        for &[a, b] in pairs {
            let (first, second) = tokio::join!(biased; check(a), check(b));
            observe(a, first?);
            observe(b, second?);
        }
        if let &[last] = tail {
            observe(last, check(last).await?);
        }
        Ok(authorized)
    }

    fn observe(&mut self, device: Uuid, state: HttpGroupAvailability) {
        match state {
            HttpGroupAvailability::Ready => self.ready.push(device),
            HttpGroupAvailability::ScheduledFreeze => self.frozen.push(device),
            HttpGroupAvailability::Offline => {}
        }
    }

    fn preferred(self) -> Vec<Uuid> {
        // Preserve the owner's ordinary bounded FIFO when every remaining
        // member is frozen. Never add a second wait queue at the ingress.
        if self.ready.is_empty() {
            self.frozen
        } else {
            self.ready
        }
    }
}

async fn select(
    state: &HttpState,
    consumer: &AuthenticatedConsumer,
    scope: Scope,
) -> Result<Uuid, Response> {
    let catalog = state.catalog.as_ref().ok_or_else(unavailable)?;
    let filter = DeviceListFilter {
        service_id: Some(scope.service),
        ..Default::default()
    };
    let visible = catalog
        .list_devices_filtered(consumer, &filter, Utc::now())
        .await
        .map_err(catalog_error)?;
    let mut members: Vec<_> = visible
        .iter()
        .filter(|device| is_member(device, scope))
        .map(|device| device.device_id)
        .collect();
    members.sort_unstable();
    members.dedup();
    if members.len() > MAX_MEMBERS {
        return Err(failure_outcome("RESOURCE_EXHAUSTED", "not_dispatched"));
    }

    let inspect = |device| async move {
        // List visibility alone is not a grant to invoke HTTP. Check before
        // consulting presence, then repeat the ordinary exact service check
        // on the selected device before any stream can be opened.
        let started = Utc::now();
        let Some(grant) = catalog
            .authorize(consumer, device, scope.service, started, Utc::now())
            .await
            .map_err(catalog_error)?
        else {
            return Ok(None);
        };
        if grant.tenant_id != scope.tenant
            || grant.principal_id != scope.principal
            || grant.device_id != device
            || grant.service_id != scope.service
            || !grant.permissions.allows(crate::HTTP_FORWARD_OPERATION)
            || grant.valid_until <= Utc::now()
        {
            return Ok(None);
        }
        availability(state, scope, device).await.map(Some)
    };
    let Some(candidates) = Candidates::inspect(&members, inspect).await? else {
        return Err(error_response(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "not found",
            "not_dispatched",
        ));
    };
    let ready = candidates.preferred();
    if ready.is_empty() {
        return Err(failure_outcome("DEVICE_OFFLINE", "not_dispatched"));
    }
    state
        .group_turns
        .choose(scope, ready)
        .await
        .ok_or_else(unavailable)
}

pub(super) async fn select_device(
    state: &HttpState,
    consumer: &AuthenticatedConsumer,
    group: Uuid,
    service: Uuid,
    workload: bool,
) -> Result<Uuid, Response> {
    let scope = Scope {
        tenant: consumer.tenant_id,
        principal: consumer.principal_id,
        group,
        service,
        workload,
    };
    timeout(
        state.limits.operation_timeout,
        select(state, consumer, scope),
    )
    .await
    .map_err(|_| unavailable())?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u128) -> Uuid {
        Uuid::from_u128(n)
    }

    fn scope() -> Scope {
        Scope {
            tenant: id(1),
            principal: id(2),
            group: id(3),
            service: id(4),
            workload: false,
        }
    }

    #[tokio::test]
    async fn candidate_checks_overlap_in_pairs_and_keep_selection_order() {
        use HttpGroupAvailability::Ready;
        let finished = &std::cell::Cell::new(0_u32);
        let members = [id(1), id(2), id(3), id(4), id(5)];
        let inspect = Candidates::inspect(&members, |device| async move {
            match device.as_u128() {
                1 => {
                    tokio::task::yield_now().await;
                    // The second lookup has returned. The next pair must
                    // still be waiting for the first lookup to settle.
                    assert_eq!(finished.get(), 1);
                }
                2 => assert_eq!(finished.get(), 0),
                3 | 4 => assert!((2..=3).contains(&finished.get())),
                5 => assert_eq!(finished.get(), 4),
                _ => unreachable!(),
            }
            finished.set(finished.get() + 1);
            Ok((device != id(4)).then_some(Ready))
        });
        let chosen = inspect
            .await
            .expect("reads")
            .expect("authorized")
            .preferred();
        assert_eq!(chosen, vec![id(1), id(2), id(3), id(5)]);
        assert_eq!(finished.get(), 5);
    }

    #[tokio::test]
    async fn candidate_errors_prevent_a_partial_selection() {
        let pair = [id(1), id(2)];
        for failed in pair {
            let result = Candidates::inspect(&pair, |device| async move {
                if device == failed {
                    Err(unavailable())
                } else {
                    Ok(Some(HttpGroupAvailability::Ready))
                }
            })
            .await;
            assert!(result.is_err());
        }
        let denied = Candidates::inspect(&pair, |_| async { Ok(None) })
            .await
            .unwrap();
        assert!(denied.is_none());
        let offline = Candidates::inspect(&pair, |_| async {
            Ok(Some(HttpGroupAvailability::Offline))
        })
        .await
        .unwrap();
        assert!(offline.expect("authorized").preferred().is_empty());
    }

    #[test]
    fn a_ready_sibling_wins_and_simultaneous_freezes_keep_the_normal_hold() {
        use HttpGroupAvailability::{Offline, Ready, ScheduledFreeze as Frozen};
        for (states, expected) in [
            ([Offline, Offline, Offline], vec![]),
            ([Offline, Frozen, Offline], vec![id(2)]),
            ([Frozen, Offline, Frozen], vec![id(1), id(3)]),
            ([Ready, Frozen, Ready], vec![id(1), id(3)]),
            ([Frozen, Ready, Offline], vec![id(2)]),
        ] {
            let mut candidates = Candidates::default();
            for (key, state) in [id(1), id(2), id(3)].into_iter().zip(states) {
                candidates.observe(key, state);
            }
            assert_eq!(candidates.preferred(), expected);
        }
    }

    #[tokio::test]
    async fn rotates_only_ready_members_even_as_the_set_changes() {
        let turns = Turns::default();
        let key = scope();
        for (members, expected) in [
            (vec![1, 2, 3], 1),
            (vec![2, 3], 2),
            (vec![1, 3], 3),
            (vec![1, 3], 1),
            (vec![3], 3),
            (vec![1, 2, 3], 1),
        ] {
            assert_eq!(
                turns
                    .choose(key, members.into_iter().map(id).collect())
                    .await,
                Some(id(expected))
            );
        }
        assert_eq!(turns.choose(key, vec![]).await, None);
        for key in [
            Scope {
                tenant: id(5),
                ..scope()
            },
            Scope {
                principal: id(5),
                ..scope()
            },
            Scope {
                group: id(5),
                ..scope()
            },
            Scope {
                workload: true,
                ..scope()
            },
            Scope {
                service: id(5),
                ..scope()
            },
        ] {
            assert_eq!(turns.choose(key, vec![id(1), id(2)]).await, Some(id(1)));
        }
        assert_eq!(turns.choose(key, vec![id(1), id(2)]).await, Some(id(2)));
    }

    #[tokio::test]
    async fn concurrent_requests_share_one_turn_order_and_history_is_bounded() {
        let turns = Turns::default();
        let choices = futures_util::future::join_all(
            (0..128).map(|_| turns.choose(scope(), vec![id(1), id(2)])),
        )
        .await;
        for device in [id(1), id(2)] {
            assert_eq!(choices.iter().filter(|v| **v == Some(device)).count(), 64);
        }
        assert_eq!(turns.choose(scope(), vec![id(1)]).await, Some(id(1)));
        for i in 0..MAX_CURSORS {
            let other = Scope {
                group: id(100 + i as u128),
                ..scope()
            };
            assert_eq!(turns.choose(other, vec![id(2)]).await, Some(id(2)));
        }
        assert_eq!(turns.choose(scope(), vec![id(1), id(2)]).await, Some(id(1)));
    }
}
