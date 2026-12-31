//! Active-active selection for the HTTP proxy. This is a pre-dispatch step.
//! Group membership is a property of a service on an enrolled device. Once
//! selected, the exact device takes the normal authorization and owner path.
//! No HTTP bytes are consumed here and no completed or uncertain admission
//! is ever repeated against another member. A call that waited for its slot may
//! move once, after a refusal that proves nothing was sent.

use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
};

use axum::{http::StatusCode, response::Response};
use chrono::Utc;
use tokio::sync::oneshot;
use tunnel_catalog::{
    AuthenticatedConsumer, CallerAuth, CallerAuthError, CallerRoute, Catalog, DeviceService,
    DeviceSummary, OwnerRead, ServiceCandidates, ServiceOwnerQuery, ServiceQuery, ServiceRead,
    ValidatedAccessToken, VerifiedCallerContext as VerifiedCaller,
};
use uuid::Uuid;

use super::{
    HttpState, NoPlace, OwnerRoute, OwnerScope, ScopedAdmission, ScopedAdmissionPermit,
    ScopedAdmissionRequest, catalog_error, error_response,
    exit_load::{self, Behind, Known, Loads, Member},
    failure_outcome,
    forward::{connects, forwards_workload, proxy_group_capability_matches},
    is_no_live_owner,
    kept_group::{GroupList, Key, ListCall},
    peer_failure_response,
};
use crate::actor::HttpGroupAvailability;
use crate::{
    peer_runtime::{
        PeerRuntimeError,
        peer_readiness::{PeerRouteTarget, RouteRefusal},
    },
    routing::AuthorityReadStart,
};

/// What a caller wants of a proxy service.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub(super) enum Ask {
    #[default]
    Http,
    /// An HTTP request with a credential for the origin.
    Workload,
    /// A connection (docs/connect.md).
    Connect,
}

impl Ask {
    /// The operation that the grant and the token have to name.
    pub(super) const fn operation(self) -> &'static str {
        match self {
            Self::Http | Self::Workload => crate::HTTP_FORWARD_OPERATION,
            Self::Connect => crate::HTTP_CONNECT_OPERATION,
        }
    }

    /// Whether a service with these capabilities does it.
    pub(super) fn is_served(self, capabilities: &serde_json::Value) -> bool {
        match self {
            Self::Http => true,
            Self::Workload => forwards_workload(capabilities),
            Self::Connect => connects(capabilities),
        }
    }
}

/// Limit the authority work any one admitted request can cause. Never choose
/// from a truncated group. The catalog also bounds its filtered list.
const MAX_MEMBERS: usize = tunnel_catalog::MAX_CHECKED_CANDIDATES;
const MAX_CURSORS: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct Scope {
    pub(super) tenant: Uuid,
    pub(super) principal: Uuid,
    pub(super) group: Uuid,
    pub(super) service: Uuid,
    pub(super) ask: Ask,
}

impl Scope {
    /// The group's exits among `visible`, sorted. `None` for a group with
    /// more than the relay takes.
    pub(super) fn members(self, visible: &[DeviceSummary]) -> Option<Vec<Uuid>> {
        let mut members: Vec<_> = visible
            .iter()
            .filter(|device| is_member(device, self))
            .map(|device| device.device_id)
            .collect();
        members.sort_unstable();
        members.dedup();
        (members.len() <= MAX_MEMBERS).then_some(members)
    }
}

/// A selected exit always comes with the single owner permit for this call.
/// It stays held through the final service check and the whole response.
pub(super) struct Selection {
    pub(super) device: Uuid,
    pub(super) permit: ScopedAdmissionPermit,
    /// The exit's service, grant and owner as the choice read them. `None`
    /// after a wait, or when they were not read together: the caller then
    /// reads them.
    pub(super) read: Option<Box<DeviceService>>,
}

pub(super) struct Turn {
    scope: Scope,
    tiers: [Vec<Uuid>; 2],
    /// Where the members are, with `local-first`.
    places: Vec<Member>,
    /// What is known of the members that are not good.
    doubts: Vec<(Uuid, Known)>,
    /// The only member was chosen for this call before, as one that is due.
    due: bool,
    reply: Reply,
}

/// What the call wants to know. Without a place it gets the exits to wait for.
enum Reply {
    /// The chosen exit and a place there.
    Place(oneshot::Sender<Result<Selection, Vec<Uuid>>>),
    /// The exit alone, and whether it is due. Its place is free again at once,
    /// so that a caller who is still to be checked never holds one.
    Exit(oneshot::Sender<Option<(Uuid, bool)>>),
}

impl Reply {
    fn is_closed(&self) -> bool {
        match self {
            Self::Place(reply) => reply.is_closed(),
            Self::Exit(reply) => reply.is_closed(),
        }
    }

    /// Whether somebody has heard it.
    fn send(self, selection: Result<(Selection, Known), Vec<Uuid>>) -> bool {
        match self {
            Self::Place(reply) => reply.send(selection.map(|(it, _)| it)).is_ok(),
            Self::Exit(reply) => {
                let exit = selection.map(|(it, known)| (it.device, known == Known::Due));
                reply.send(exit.ok()).is_ok()
            }
        }
    }
}

/// The outcome of one group selection.
pub(super) enum Choice {
    Selected(Selection),
    /// No permitted exit has a place for this caller. The call may wait for one
    /// of these.
    Full {
        scope: Scope,
        exits: Vec<Uuid>,
    },
}

/// The ingress's scoped admission task owns this history alongside its
/// semaphores. Only UUIDs survive a turn. Eviction restarts the order.
#[derive(Default)]
pub(super) struct Turns {
    last: HashMap<Scope, Uuid>,
    order: VecDeque<Scope>,
}

impl Turns {
    /// Put the members in the order of `local-first`, see [`Loads::order`].
    pub(super) fn arrange(&self, turn: &mut Turn, loads: &mut Loads) {
        let Turn {
            scope,
            tiers,
            places,
            doubts,
            due,
            ..
        } = turn;
        for tier in tiers {
            let members: Vec<_> = self
                .in_turn(scope, tier)
                .filter_map(|device| places.iter().find(|it| it.device == device).copied())
                .collect();
            tier.clear();
            for (device, known) in loads.order(scope.tenant, scope.service, &members) {
                tier.push(device);
                match known {
                    Known::Good => {}
                    Known::Silent if *due => doubts.push((device, Known::Due)),
                    known => doubts.push((device, known)),
                }
            }
        }
    }

    /// Members arrive sorted in UUID order. Start after the previous
    /// winner even if it has since disconnected or lost its grant.
    fn in_turn<'a>(
        &self,
        scope: &Scope,
        members: &'a [Uuid],
    ) -> impl Iterator<Item = Uuid> + use<'a> {
        let next = self
            .last
            .get(scope)
            .map_or(0, |id| members.partition_point(|candidate| candidate <= id));
        let (before, after) = members.split_at(next);
        after.iter().chain(before).copied()
    }

    /// No awaits between looking up the next member and reserving capacity.
    /// Visit each authorized member at most once (at most 32 total), and
    /// take at most one permit. A full group does not consume a turn.
    pub(super) fn reserve(
        &mut self,
        Turn {
            scope,
            tiers,
            reply,
            places: _,
            doubts,
            due: _,
        }: Turn,
        arranged: bool,
        mut acquire: impl FnMut(Behind, Uuid, bool) -> Result<ScopedAdmissionPermit, NoPlace>,
    ) {
        if reply.is_closed() {
            return;
        }
        // Rotate each tier separately. A ready exit with a permit wins
        // over one waiting for capacity or handover. Selection finishes before
        // any OPEN or request body, so this cannot retry a dispatched call.
        let known = |device: Uuid| {
            let doubt = doubts.iter().find(|(it, _)| *it == device);
            doubt.map_or(Known::Good, |(_, known)| *known)
        };
        // An exit that may answer has places, but the caller holds its share
        // there. It had better wait for one than ask an exit that is silent.
        let mut waits = false;
        let mut take = |device| {
            let known = known(device);
            if waits && matches!(known, Known::Silent | Known::Tried) {
                return None;
            }
            let call = Behind {
                exit: OwnerScope::new(scope.tenant, device),
                service: scope.service,
            };
            let permit = match acquire(call, scope.principal, known == Known::Due) {
                Ok(permit) => permit,
                Err(why) => {
                    waits |= why == NoPlace::Caller && known.may_answer();
                    return None;
                }
            };
            if known != Known::Good {
                exit_load::finds_out(permit.watch.as_ref());
            }
            let selection = Selection {
                device,
                permit,
                read: None,
            };
            Some((selection, known))
        };
        let selection = tiers.iter().find_map(|members| {
            if arranged {
                members.iter().copied().find_map(&mut take)
            } else {
                self.in_turn(&scope, members).find_map(&mut take)
            }
        });
        let Some(selected) = selection else {
            let mut exits = tiers.concat();
            exits.retain(|&exit| !waits || known(exit).may_answer());
            reply.send(Err(exits));
            return;
        };
        let chosen = selected.0.device;
        if !reply.send(Ok(selected)) {
            // The dropped selection returns the permit.
            return;
        }
        self.advance(scope, chosen);
    }

    /// Record the exit that took this turn.
    pub(super) fn advance(&mut self, scope: Scope, chosen: Uuid) {
        if !self.last.contains_key(&scope) {
            if self.last.len() == MAX_CURSORS
                && let Some(old) = self.order.pop_front()
            {
                self.last.remove(&old);
            }
            self.order.push_back(scope);
        }
        self.last.insert(scope, chosen);
    }
}

impl ScopedAdmission {
    async fn kept_group(&self, key: Key) -> Option<Arc<GroupList>> {
        let (reply, answer) = oneshot::channel();
        self.lists(ListCall::Get(key, reply)).await;
        answer.await.ok().flatten()
    }

    async fn lists(&self, call: ListCall) {
        // It fails only while the relay stops. The group is then read whole.
        let _ = self
            .requests()
            .send(ScopedAdmissionRequest::Lists(call))
            .await;
    }

    async fn reserve_member(
        &self,
        scope: Scope,
        tiers: [Vec<Uuid>; 2],
        places: Vec<Member>,
        due: bool,
    ) -> Result<Choice, Response> {
        if tiers[0].is_empty() {
            return Err(pending_owner(failure_outcome(
                "DEVICE_OFFLINE",
                "not_dispatched",
            )));
        }
        let (reply, answer) = oneshot::channel();
        self.requests()
            .send(ScopedAdmissionRequest::Group(Turn {
                scope,
                tiers,
                places,
                doubts: Vec::new(),
                due,
                reply: Reply::Place(reply),
            }))
            .await
            .map_err(|_| unavailable())?;
        Ok(match answer.await.map_err(|_| unavailable())? {
            Ok(selection) => Choice::Selected(selection),
            Err(exits) => Choice::Full { scope, exits },
        })
    }
}

pub(super) fn group_query(
    service_id: Uuid,
    group_id: Uuid,
    ask: Ask,
) -> ServiceOwnerQuery<'static> {
    ServiceOwnerQuery {
        service_id,
        group_id: Some(group_id),
        service_type: crate::HTTP_FORWARD_SERVICE_TYPE,
        operation: ask.operation(),
        // `is_member` judges them, so that a group whose service has more
        // options than a group needs is read together too.
        capabilities: &[],
    }
}

/// The usual records of members that serve `ask`, plainest first.
#[cfg(test)]
pub(super) fn group_capabilities(group: Uuid, ask: Ask) -> [serde_json::Value; 2] {
    let plain = serde_json::json!({
        "operations": [ask.operation()],
        (super::forward::HTTP_FORWARD_PROFILE_CAPABILITY): tunnel_http_forward::proxy::PROFILE_ID,
        (crate::service_capabilities::EXIT_NODE_GROUP_ID_CAPABILITY): group.to_string(),
    });
    let mut other = plain.clone();
    if ask == Ask::Connect {
        other[crate::service_capabilities::PROXY_OPTIONS_CAPABILITY] =
            serde_json::json!({ "connect": true });
    } else {
        other[crate::service_capabilities::FORWARD_AUTHORIZATION_CAPABILITY] = true.into();
    }
    [plain, other]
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
                && scope.ask.is_served(&service.capabilities)
        })
}

/// Private marker for pre-selection refusals only. Never infer this from a
/// response code, a remote reply, or an error after reserving an exit.
#[derive(Clone, Copy)]
pub(super) struct OwnerPending;

fn pending_owner(mut refusal: Response) -> Response {
    refusal.extensions_mut().insert(OwnerPending);
    refusal
}

fn unavailable() -> Response {
    failure_outcome("AUTHORIZATION_UNAVAILABLE", "not_dispatched")
}

/// Whether a member can take a call. With `local-first`, also whether it is
/// connected here, and its owner's epoch.
#[derive(Clone, Copy)]
enum Found {
    /// A live owner from a different peer directory during a cutover.
    OutsideDirectory,
    Member {
        state: HttpGroupAvailability,
        /// A probe showed that this relay would refuse the call here.
        relay_gone: bool,
        place: Option<(bool, u64)>,
    },
}

const OFFLINE: Found = Found::Member {
    state: HttpGroupAvailability::Offline,
    relay_gone: false,
    place: None,
};

async fn availability(
    state: &HttpState,
    scope: Scope,
    device: Uuid,
    read: Option<(Option<tunnel_catalog::OwnerClaim>, AuthorityReadStart)>,
) -> Result<Found, Response> {
    let counts = state.scoped_admission.local_first.is_some();
    let owner = if let Some(peer) = &state.peer {
        // A cached route can survive a handover. A group request always
        // starts from a fresh owner read and the signed peer binding.
        let exit = OwnerScope::new(scope.tenant, device);
        let read = read.map(|(owner, since)| (OwnerRead(owner), since));
        let route = match peer.resolve_group_member(exit, read).await {
            Ok(Some(route)) => route,
            Ok(None) => return Ok(Found::OutsideDirectory),
            Err(error) if is_no_live_owner(&error) => return Ok(OFFLINE),
            Err(error) => return Err(peer_failure_response(error)),
        };
        match route {
            OwnerRoute::Remote {
                peer: Some(binding),
                owner,
            } => {
                let target = PeerRouteTarget::from_verified_binding(&binding);
                let readiness = peer.peer_readiness();
                let state = if readiness.as_ref().is_some_and(|r| r.route_excused(&target)) {
                    HttpGroupAvailability::Offline
                } else {
                    // A remote lease gives no visibility into a short local
                    // freeze. Admission still goes to the exact owner.
                    HttpGroupAvailability::Ready
                };
                return Ok(Found::Member {
                    state,
                    relay_gone: readiness
                        .is_some_and(|r| r.route_refusal(&target) == Some(RouteRefusal::Gone)),
                    place: counts.then_some((false, owner.token.epoch)),
                });
            }
            OwnerRoute::Remote { peer: None, .. } => return Err(unavailable()),
            OwnerRoute::Local { owner } => owner,
        }
    } else {
        let Some(owner) = read.and_then(|(owner, _)| owner) else {
            return Ok(OFFLINE);
        };
        owner
    };
    if owner.token.tenant_id != scope.tenant || owner.token.device_id != device {
        return Err(unavailable());
    }
    if owner.lease_expires_at <= Utc::now() {
        return Ok(OFFLINE);
    }
    let epoch = owner.token.epoch;
    let state = state
        .handle
        .http_group_availability(owner.token)
        .await
        .map_err(|_| unavailable())?;
    Ok(Found::Member {
        state,
        relay_gone: false,
        place: counts.then_some((true, epoch)),
    })
}

/// Grants and owners read together with the member list.
pub(super) type AuthorizedMembers = std::collections::BTreeMap<
    Uuid,
    (
        tunnel_catalog::GrantSnapshot,
        Option<tunnel_catalog::OwnerClaim>,
    ),
>;

#[derive(Default)]
struct Candidates {
    /// Wait for discovery only if no independently verified sibling can serve.
    outside_directory: bool,
    ready: Vec<Uuid>,
    /// A member waiting for rotation or journal space. The flag allows
    /// the negotiated proxy to hold overflow when ready exits are full.
    deferred: Vec<(Uuid, bool)>,
    /// Members whose relay does not answer. They get a call only when there is
    /// no other member, so that its caller hears why it fails.
    unreachable: Vec<Uuid>,
    /// Where those are that can take a call.
    places: Vec<Member>,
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
        F: Future<Output = Result<Option<Found>, Response>>,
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
        Self::finish(authorized)
    }

    /// As [`Self::inspect`] for members that were read together, which leaves
    /// nothing to ask Redis.
    async fn inspect_read<F>(
        members: &[Uuid],
        check: impl Fn(Uuid) -> F,
    ) -> Result<Option<Self>, Response>
    where
        F: Future<Output = Result<Option<Found>, Response>>,
    {
        let checks = members.iter().map(|&device| check(device));
        let found = futures_util::future::join_all(checks).await;
        let mut authorized = None::<Self>;
        for (&device, status) in members.iter().zip(found) {
            if let Some(status) = status? {
                authorized.get_or_insert_default().observe(device, status);
            }
        }
        Self::finish(authorized)
    }

    fn finish(authorized: Option<Self>) -> Result<Option<Self>, Response> {
        if let Some(found) = &authorized
            && found.outside_directory
            && found.ready.is_empty()
            && found.deferred.is_empty()
        {
            return Err(pending_owner(peer_failure_response(
                PeerRuntimeError::Membership("owner outside the current peer directory".into()),
            )));
        }
        Ok(authorized)
    }

    fn observe(&mut self, device: Uuid, found: Found) {
        let Found::Member {
            state,
            relay_gone,
            place,
        } = found
        else {
            self.outside_directory = true;
            return;
        };
        if let Some((here, epoch)) = place
            && state != HttpGroupAvailability::Offline
        {
            self.places.push(Member {
                device,
                here,
                epoch,
            });
        }
        match state {
            HttpGroupAvailability::Ready if relay_gone => self.unreachable.push(device),
            HttpGroupAvailability::Ready => self.ready.push(device),
            HttpGroupAvailability::ScheduledFreeze => self.deferred.push((device, false)),
            HttpGroupAvailability::ProxyHold => self.deferred.push((device, true)),
            HttpGroupAvailability::Offline => {}
        }
    }

    fn tiers(self) -> [Vec<Uuid>; 2] {
        // Prefer ready siblings over a freeze or a full exit journal.
        // If ready siblings run out of permits, only matched proxy profiles
        // support bounded overflow. A call waits only when both tiers are full.
        if self.ready.is_empty() && self.deferred.is_empty() {
            return [self.unreachable, Vec::new()];
        }
        let no_ready = self.ready.is_empty();
        let held = self
            .deferred
            .into_iter()
            .filter_map(|(device, expanded)| (no_ready || expanded).then_some(device))
            .collect();
        if no_ready {
            [held, Vec::new()]
        } else {
            [self.ready, held]
        }
    }
}

async fn select(
    state: &HttpState,
    consumer: &AuthenticatedConsumer,
    scope: Scope,
    without: Option<Uuid>,
    prefetched: Option<(ServiceCandidates, AuthorityReadStart)>,
) -> Result<Choice, Response> {
    let catalog = state.catalog.as_ref().ok_or_else(unavailable)?;
    // Catalogs without a combined lookup retain their fresh candidate
    // lookup. Every record still passes is_member in Rust.
    let started = Utc::now();
    let (mut candidates, since) = if let Some((snapshot, since)) = prefetched {
        (snapshot, since)
    } else {
        let listed = ServiceCandidates::listed(
            catalog
                .exit_group_candidates(consumer, scope.service, scope.group, started)
                .await
                .map_err(catalog_error)?,
        );
        (listed, AuthorityReadStart::here())
    };
    let checked = candidates.authorized.as_ref();
    let Some(mut members) = scope.members(&candidates.visible) else {
        return Err(failure_outcome("RESOURCE_EXHAUSTED", "not_dispatched"));
    };
    members.retain(|&device| Some(device) != without);
    // Never choose among the others: this one might have been the better, and
    // nobody would hear that it cannot be read.
    if members
        .iter()
        .any(|device| candidates.unreadable.contains(device))
    {
        return Err(unavailable());
    }

    let inspect = |device| {
        inspect_member(
            state,
            consumer,
            scope,
            device,
            checked.map(|it| (it, since)),
        )
    };
    let found = if checked.is_some() {
        Candidates::inspect_read(&members, inspect).await?
    } else {
        Candidates::inspect(&members, inspect).await?
    };
    let Some(mut found) = found else {
        return Err(error_response(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "not found",
            "not_dispatched",
        ));
    };
    let places = std::mem::take(&mut found.places);
    let mut choice = state
        .scoped_admission
        .reserve_member(scope, found.tiers(), places, false)
        .await?;
    if let Choice::Selected(selection) = &mut choice {
        selection.read = take_read(&mut candidates, scope, selection.device);
    }
    Ok(choice)
}

/// The group that a call names.
#[derive(Clone, Copy)]
pub(super) struct Named {
    pub(super) group: Uuid,
    pub(super) service: Uuid,
    pub(super) ask: Ask,
}

/// What a group call's caller may use, read afresh for this call.
pub(super) enum GroupRead {
    /// The exit that was chosen from a kept list, with its place.
    Exit(Selection),
    /// The whole group. The choice comes next.
    All(Option<ServiceCandidates>),
}

pub(super) struct Admitted {
    pub(super) caller: ValidatedAccessToken,
    pub(super) read: GroupRead,
    pub(super) since: AuthorityReadStart,
}

/// Identify the caller of a group call together with what the call needs from
/// the catalog. With a kept list that is one exit, otherwise the whole group.
/// Either way the caller, its grant and the exit it gets are read here and
/// now: a kept list decides which exit to ask about, and nothing else.
pub(super) async fn identify(
    state: &HttpState,
    caller_auth: &CallerAuth,
    catalog: &dyn Catalog,
    verified: VerifiedCaller,
    named: Named,
) -> Result<Admitted, CallerAuthError> {
    let Named {
        group,
        service,
        ask,
    } = named;
    let admission = &state.scoped_admission;
    // A kept list belongs to the caller that these claims name.
    let key = if admission.keeps_groups
        && caller_auth.holds_permissions(&verified, CallerRoute::ExitGroup, Some(ask.operation()))
    {
        verified.catalog_principal().map(|principal| {
            Key::new(
                (
                    principal.issuer_namespace.as_str(),
                    principal.subject.as_str(),
                ),
                group,
                service,
                ask,
            )
        })
    } else {
        None
    };
    if let Some(key) = key
        && let Some(list) = admission.kept_group(key).await
        && let Some((device_id, places, due)) = pick(state, &list).await
    {
        let since = AuthorityReadStart::here();
        let query = ServiceQuery::Device {
            device_id,
            service_id: service,
            operation: ask.operation(),
            owner: true,
        };
        let answer = caller_auth.resolve_for_service(
            catalog,
            verified.clone(),
            None,
            CallerRoute::ExitGroup,
            query,
        );
        let (caller, read) = match answer.await {
            Ok(answer) => answer,
            Err(error) => {
                admission.lists(ListCall::Forget(key, list)).await;
                return Err(error);
            }
        };
        let read = match read {
            Some(ServiceRead::Device(read)) if still_holds(&list, &caller.consumer, &read) => {
                Some(read)
            }
            _ => None,
        };
        let holds = read.is_some();
        if let Some(read) = read
            && let Ok(Choice::Selected(mut selection)) = admission
                .reserve_member(list.scope, [vec![device_id], Vec::new()], places, due)
                .await
        {
            selection.read = Some(read);
            return Ok(Admitted {
                caller,
                read: GroupRead::Exit(selection),
                since,
            });
        }
        // Another call took its last place, or something has changed.
        if !holds {
            admission.lists(ListCall::Forget(key, list)).await;
        }
    }
    let (since, began) = (AuthorityReadStart::here(), tokio::time::Instant::now());
    let query = ServiceQuery::Group(group_query(service, group, ask));
    let (caller, read) = caller_auth
        .resolve_for_service(catalog, verified, None, CallerRoute::ExitGroup, query)
        .await?;
    let read = match read {
        Some(ServiceRead::Group(read)) => Some(read),
        Some(ServiceRead::Device(_)) | None => None,
    };
    if let (Some(key), Some(read)) = (key, &read) {
        let scope = Scope {
            tenant: caller.consumer.tenant_id,
            principal: caller.consumer.principal_id,
            group,
            service,
            ask,
        };
        if let Some(list) = GroupList::new(&caller.consumer, scope, read, since, began) {
            admission.lists(ListCall::Put(key, Arc::new(list))).await;
        }
    }
    Ok(Admitted {
        caller,
        read: GroupRead::All(read),
        since,
    })
}

/// Choose from a kept list, without taking a place: until it has been read
/// afresh, this caller may no longer be allowed any. `None` when no exit has a
/// free place; what the call is then told comes from a fresh read. With
/// `local-first` it also says where the exit is, and whether this call is the
/// one that finds out whether it answers again.
async fn pick(state: &HttpState, list: &GroupList) -> Option<(Uuid, Vec<Member>, bool)> {
    let checked = Some((&list.authorized, list.since));
    let inspect = |device| inspect_member(state, &list.consumer, list.scope, device, checked);
    let mut found = Candidates::inspect_read(&list.members, inspect)
        .await
        .ok()??;
    let mut places = std::mem::take(&mut found.places);
    let tiers = found.tiers();
    let (reply, answer) = oneshot::channel();
    let turn = Turn {
        scope: list.scope,
        tiers,
        places: places.clone(),
        doubts: Vec::new(),
        due: false,
        reply: Reply::Exit(reply),
    };
    state
        .scoped_admission
        .requests()
        .send(ScopedAdmissionRequest::Group(turn))
        .await
        .ok()?;
    let (device, due) = answer.await.ok().flatten()?;
    places.retain(|member| member.device == device);
    Some((device, places, due))
}

/// Whether the fresh read of the chosen exit agrees with the list: the same
/// caller, still allowed, an exit still in the group, on the same connection.
fn still_holds(list: &GroupList, consumer: &AuthenticatedConsumer, read: &DeviceService) -> bool {
    let (scope, device) = (list.scope, read.device_id);
    let owner = |claim: &Option<tunnel_catalog::OwnerClaim>| {
        claim.as_ref().map(|claim| claim.token.clone())
    };
    *consumer == list.consumer
        && read
            .device
            .as_ref()
            .is_some_and(|it| it.device_id == device && is_member(it, scope))
        && read.grant.as_ref().is_some_and(|grant| {
            grant.permits(
                consumer,
                device,
                scope.service,
                scope.ask.operation(),
                Utc::now(),
            )
        })
        && read.owner.as_ref().is_some_and(|OwnerRead(now)| {
            let before = list.authorized.get(&device).and_then(|(_, it)| owner(it));
            before.is_some() && before == owner(now)
        })
}

/// What the common read holds of the chosen member, in the form of a read of
/// that exit alone. The service and the grant are then judged as for a call
/// that names the exit, and need no second read: they are as old as such a
/// call's would be, since nothing but this choice came in between.
fn take_read(
    candidates: &mut ServiceCandidates,
    scope: Scope,
    device: Uuid,
) -> Option<Box<DeviceService>> {
    let (grant, owner) = candidates.authorized.as_mut()?.remove(&device)?;
    let place = candidates
        .visible
        .iter()
        .position(|it| it.device_id == device)?;
    Some(Box::new(DeviceService {
        device_id: device,
        service_id: scope.service,
        device: Some(candidates.visible.swap_remove(place)),
        grant: Some(grant),
        owner: Some(OwnerRead(owner)),
    }))
}

/// The member's availability, or `None` when this caller has no grant for it.
/// Without `checked` every value comes from a fresh catalog read.
async fn inspect_member(
    state: &HttpState,
    consumer: &AuthenticatedConsumer,
    scope: Scope,
    device: Uuid,
    checked: Option<(&AuthorizedMembers, AuthorityReadStart)>,
) -> Result<Option<Found>, Response> {
    let catalog = state.catalog.as_ref().ok_or_else(unavailable)?;
    // List visibility alone is not a grant to invoke HTTP. Check before
    // consulting presence, then repeat the ordinary exact service check
    // on the selected device before any stream can be opened.
    let since = AuthorityReadStart::here();
    let started = Utc::now();
    let permission = scope.ask.operation();
    if let Some((authorized, since)) = checked {
        let Some((grant, owner)) = authorized.get(&device) else {
            return Ok(None);
        };
        if !grant.permits(consumer, device, scope.service, permission, started) {
            return Ok(None);
        }
        return availability(state, scope, device, Some((owner.clone(), since)))
            .await
            .map(Some);
    }
    let candidate = if state.peer.is_some() {
        catalog
            .authorize(
                consumer,
                device,
                scope.service,
                started,
                tunnel_catalog::wall_clock_since(started),
            )
            .await
            .map_err(catalog_error)?
            .map(|grant| (grant, None))
    } else {
        catalog
            .authorized_owner(consumer, device, scope.service, permission, started)
            .await
            .map_err(catalog_error)?
    };
    let Some((grant, owner)) = candidate else {
        return Ok(None);
    };
    if !grant.permits(consumer, device, scope.service, permission, Utc::now()) {
        return Ok(None);
    }
    let read = state.peer.is_none().then_some((owner, since));
    availability(state, scope, device, read).await.map(Some)
}

/// Whether the exit that freed a slot for a waiting call can still take it.
/// An exit that disconnects frees all its slots at once.
pub(super) async fn still_available(
    state: &HttpState,
    consumer: &AuthenticatedConsumer,
    scope: Scope,
    device: Uuid,
) -> Result<bool, Response> {
    let found = inspect_member(state, consumer, scope, device, None).await?;
    Ok(matches!(
        found,
        Some(Found::Member { state, relay_gone: false, .. }) if state != HttpGroupAvailability::Offline
    ))
}

/// One deadline covers all group work, including a listing that Redis
/// supplies alongside the authenticated caller. Both lookups and
/// reservations can wait on bounded queues.
#[derive(Clone, Copy)]
pub(super) struct SelectionBudget(tokio::time::Instant);

impl SelectionBudget {
    pub(super) fn new(limit: std::time::Duration) -> Self {
        Self(tokio::time::Instant::now() + limit)
    }

    pub(super) async fn run<T>(self, work: impl Future<Output = T>) -> Result<T, Response> {
        // timeout_at can poll an immediately ready operation once even
        // after its deadline. Never start a late reservation.
        if tokio::time::Instant::now() >= self.0 {
            return Err(unavailable());
        }
        tokio::time::timeout_at(self.0, work)
            .await
            .map_err(|_| unavailable())
    }
}

/// What identifying the caller has used of the call's time, and the group if
/// the catalog read it as well.
pub(super) struct Prefetched {
    pub(super) budget: SelectionBudget,
    pub(super) read: Option<(ServiceCandidates, AuthorityReadStart)>,
}

/// Choose an exit of the group. `without` names an exit to leave out: one that
/// is recovering at another relay still looks ready from here.
pub(super) async fn select_device(
    state: &HttpState,
    consumer: &AuthenticatedConsumer,
    group: Uuid,
    service: Uuid,
    ask: Ask,
    without: Option<Uuid>,
    prefetched: Option<Prefetched>,
) -> Result<Choice, Response> {
    let (budget, candidates) = match prefetched {
        Some(Prefetched { budget, read }) => (budget, read),
        None => (SelectionBudget::new(state.limits.operation_timeout), None),
    };
    let scope = Scope {
        tenant: consumer.tenant_id,
        principal: consumer.principal_id,
        group,
        service,
        ask,
    };
    budget
        .run(select(state, consumer, scope, without, candidates))
        .await?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn combined_read_and_member_reservation_share_one_selection_deadline() {
        use std::time::Duration;
        use tokio::time::{Instant, sleep};
        let tick = Duration::from_millis(1);
        let started = Instant::now();
        let budget = SelectionBudget::new(10 * tick);
        budget.run(sleep(7 * tick)).await.unwrap();
        // The next step fits a new timeout but not the remaining three ms.
        let refused = budget.run(sleep(6 * tick)).await.unwrap_err();
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(Instant::now().duration_since(started) < 13 * tick);
        let mut polled = false;
        assert!(
            budget
                .run(async {
                    polled = true;
                })
                .await
                .is_err()
        );
        assert!(!polled);
        // An identity read can also exhaust the entire budget.
        let budget = SelectionBudget::new(10 * tick);
        assert!(budget.run(std::future::pending::<()>()).await.is_err());
        let next = SelectionBudget::new(10 * tick);
        next.run(sleep(2 * tick)).await.unwrap();
        next.run(sleep(2 * tick)).await.unwrap();
    }

    fn id(n: u128) -> Uuid {
        Uuid::from_u128(n)
    }

    fn at(state: HttpGroupAvailability) -> Found {
        Found::Member {
            state,
            relay_gone: false,
            place: None,
        }
    }

    fn scope() -> Scope {
        Scope {
            tenant: id(1),
            principal: id(2),
            group: id(3),
            service: id(4),
            ask: Ask::Http,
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
            Ok((device != id(4)).then_some(at(Ready)))
        });
        let [chosen, fallback] = inspect.await.expect("reads").expect("authorized").tiers();
        assert!(fallback.is_empty());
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
                    Ok(Some(at(HttpGroupAvailability::Ready)))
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
            Ok(Some(at(HttpGroupAvailability::Offline)))
        })
        .await
        .unwrap();
        assert!(
            offline
                .expect("authorized")
                .tiers()
                .iter()
                .all(Vec::is_empty)
        );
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
                candidates.observe(key, at(state));
            }
            assert_eq!(candidates.tiers(), [expected, vec![]]);
        }
    }

    #[test]
    fn a_member_at_a_lost_relay_is_chosen_only_when_there_is_no_other() {
        use HttpGroupAvailability::{Offline, ProxyHold, Ready, ScheduledFreeze as Frozen};
        let lost = Found::Member {
            state: Ready,
            relay_gone: true,
            place: None,
        };
        for (second, third, expected) in [
            (at(Ready), at(Offline), [vec![id(2)], vec![]]),
            (at(Ready), at(ProxyHold), [vec![id(2)], vec![id(3)]]),
            (at(Offline), at(Frozen), [vec![id(3)], vec![]]),
            (lost, at(Ready), [vec![id(3)], vec![]]),
            (lost, at(Offline), [vec![id(1), id(2)], vec![]]),
        ] {
            let mut candidates = Candidates::default();
            for (key, found) in [(1, lost), (2, second), (3, third)] {
                candidates.observe(id(key), found);
            }
            assert_eq!(candidates.tiers(), expected);
        }
    }

    impl ScopedAdmission {
        /// Select without waiting. A full group answers as it did when no
        /// call could wait.
        async fn reserve_now(
            &self,
            scope: Scope,
            tiers: [Vec<Uuid>; 2],
        ) -> Result<Selection, Response> {
            match self.reserve_member(scope, tiers, Vec::new(), false).await? {
                Choice::Selected(selection) => Ok(selection),
                Choice::Full { .. } => Err(super::super::admission_limit_response(1)),
            }
        }

        async fn choose(&self, scope: Scope, ready: Vec<Uuid>) -> Option<Uuid> {
            self.reserve_now(scope, [ready, vec![]])
                .await
                .ok()
                .map(|s| s.device)
        }
    }

    #[tokio::test]
    async fn only_expanded_peers_can_hold_overflow_from_full_ready_siblings() {
        use HttpGroupAvailability::{Offline, ProxyHold, Ready, ScheduledFreeze};
        let registry = ScopedAdmission::new(1, 128);
        let group = scope();
        let candidates = || {
            let mut peers = Candidates::default();
            for (n, state) in [
                (1, ScheduledFreeze),
                (2, ProxyHold),
                (3, ProxyHold),
                (4, Ready),
                (5, Offline),
                (6, Ready),
            ] {
                peers.observe(id(n), at(state));
            }
            peers.tiers()
        };
        assert_eq!(candidates(), [vec![id(4), id(6)], vec![id(2), id(3)]]);
        let reserve = || registry.reserve_now(group, candidates());
        let a = reserve().await.unwrap();
        let b = reserve().await.unwrap();
        assert_eq!((a.device, b.device), (id(4), id(6)));
        let held_a = reserve().await.unwrap();
        let held_b = reserve().await.unwrap();
        assert_eq!((held_a.device, held_b.device), (id(2), id(3)));
        let Err(full) = reserve().await else {
            panic!("a full group admitted another request");
        };
        assert_eq!(full.status(), StatusCode::TOO_MANY_REQUESTS);
        drop((a, held_b));
        // The earlier frozen slot has been freed too. Ready still wins.
        assert_eq!(reserve().await.unwrap().device, id(4));
        drop((b, held_a));
        assert_eq!(registry.tracked_scopes().await, 0);

        let mut frozen = Candidates::default();
        frozen.observe(id(1), at(ScheduledFreeze));
        frozen.observe(id(2), at(ProxyHold));
        frozen.observe(id(3), at(Offline));
        assert_eq!(frozen.tiers(), [vec![id(1), id(2)], vec![]]);
    }

    /// Both rules together: a busy caller leaves places on every exit of the
    /// group, and another one still gets the exit that is connected here.
    #[tokio::test]
    async fn local_first_leaves_each_caller_a_share_of_every_exit() {
        let limits = crate::RelayLimits {
            exit_groups: crate::config::ExitGroups::LocalFirst,
            share_exit_between_callers: Some(true),
            max_pending_operations: 1_024,
            max_pending_operations_per_owner: 16,
            ..crate::RelayLimits::default()
        };
        let relay = std::sync::Arc::new(tokio::sync::Semaphore::new(limits.max_pending_operations));
        let registry = ScopedAdmission::for_limits(&limits, relay);
        let [here, there] = [id(11), id(12)];
        let owner = |device| OwnerScope::new(scope().tenant, device);
        let choose = |principal| {
            let place = |device| Member {
                device,
                here: device == here,
                epoch: 1,
            };
            let group = Scope {
                principal,
                ..scope()
            };
            registry.reserve_member(
                group,
                [vec![here, there], vec![]],
                vec![place(here), place(there)],
                false,
            )
        };
        let mut busy = Vec::new();
        while let Choice::Selected(call) = choose(id(1)).await.unwrap() {
            busy.push(call);
            assert!(busy.len() <= 24, "one caller took the last places");
        }
        assert_eq!(registry.in_flight(owner(here)).await, 12);
        assert_eq!(registry.in_flight(owner(there)).await, 12);
        let Choice::Selected(other) = choose(id(2)).await.unwrap() else {
            panic!("another caller found no place");
        };
        assert_eq!(other.device, here);
        // The busy one goes on once a call of its own has ended.
        busy.pop();
        assert!(matches!(choose(id(1)).await.unwrap(), Choice::Selected(_)));
    }

    /// Where callers share exits (M6-C915), two exits are silent and one answers.
    /// A caller whose calls hang on the first exit has its share there. It still
    /// finds out whether that one answers again, one call at a time, and so it
    /// does for the second exit behind it. All its other calls go to the good one,
    /// and wait for that one when they hold its share.
    #[tokio::test(start_paused = true)]
    async fn a_caller_at_its_share_tries_silent_exits_and_waits_for_good_ones() {
        const SHARE: usize = 12;
        let limits = crate::RelayLimits {
            exit_groups: crate::config::ExitGroups::LocalFirst,
            share_exit_between_callers: Some(true),
            max_pending_operations: 1_024,
            max_pending_operations_per_owner: 16,
            ..crate::RelayLimits::default()
        };
        let relay = std::sync::Arc::new(tokio::sync::Semaphore::new(limits.max_pending_operations));
        let registry = ScopedAdmission::for_limits(&limits, relay);
        let [first, second, good] = [id(11), id(12), id(13)];
        let choose = async |exits: &[Uuid]| {
            let place = |&device| Member {
                device,
                here: true,
                epoch: 1,
            };
            let places = exits.iter().map(place).collect();
            let tiers = [exits.to_vec(), vec![]];
            let choice = registry.reserve_member(scope(), tiers, places, false);
            choice.await.unwrap()
        };
        let chosen = async |exits: &[Uuid]| match choose(exits).await {
            Choice::Selected(call) => call,
            Choice::Full { .. } => panic!("no exit has a place"),
        };
        let answer = |call: &Selection| call.permit.watch.as_ref().unwrap().answered(false);
        let mut hanging = Vec::new();
        for _ in 0..SHARE {
            hanging.push(chosen(&[first]).await);
        }
        assert!(matches!(choose(&[first]).await, Choice::Full { .. }));
        hanging.push(chosen(&[second]).await);
        tokio::time::advance(std::time::Duration::from_secs(3)).await;

        let all = [first, second, good];
        // The due exits come in turn. Each gets one try and no more.
        let tries = [chosen(&all).await, chosen(&all).await];
        let mut tried = tries.each_ref().map(|call| call.device);
        tried.sort_unstable();
        assert_eq!(tried, [first, second]);
        let mut busy = Vec::new();
        for _ in 0..SHARE {
            let call = chosen(&all).await;
            assert_eq!(call.device, good);
            answer(&call);
            busy.push(call);
        }
        // Silent exits have places, but the call waits for the good one.
        let Choice::Full { exits, .. } = choose(&all).await else {
            panic!("a call went to a silent exit or past its caller's share");
        };
        assert_eq!(exits, [good]);
        busy.pop();
        assert_eq!(chosen(&all).await.device, good);
        // Another second later it is no different, because the tries still hang.
        tokio::time::advance(std::time::Duration::from_secs(3)).await;
        busy.push(chosen(&all).await);
        assert!(matches!(choose(&all).await, Choice::Full { .. }));
        // The first exit answers again. The caller's share holds there too.
        for call in hanging.iter().chain(&tries) {
            if call.device == first {
                answer(call);
            }
        }
        assert!(matches!(choose(&[first]).await, Choice::Full { .. }));
        hanging.retain(|call| call.device != first);
        assert_eq!(chosen(&all).await.device, first);
    }

    /// A call that got its exit from a kept list asks for the place later. By
    /// then the exit counts as tried, and yet this is the call that tries it.
    #[tokio::test(start_paused = true)]
    async fn a_call_that_was_chosen_to_try_an_exit_does_so() {
        let limits = crate::RelayLimits {
            exit_groups: crate::config::ExitGroups::LocalFirst,
            share_exit_between_callers: Some(true),
            max_pending_operations: 1_024,
            max_pending_operations_per_owner: 16,
            ..crate::RelayLimits::default()
        };
        let relay = std::sync::Arc::new(tokio::sync::Semaphore::new(limits.max_pending_operations));
        let registry = ScopedAdmission::for_limits(&limits, relay);
        let exit = id(11);
        let member = Member {
            device: exit,
            here: true,
            epoch: 1,
        };
        let choose =
            |due| registry.reserve_member(scope(), [vec![exit], vec![]], vec![member], due);
        let mut hanging = Vec::new();
        while let Choice::Selected(call) = choose(false).await.unwrap() {
            hanging.push(call);
        }
        assert_eq!(hanging.len(), 12);
        // It was not chosen for a try, and the exit may still answer.
        assert!(matches!(choose(true).await.unwrap(), Choice::Full { .. }));
        tokio::time::advance(std::time::Duration::from_secs(3)).await;
        let mut picks = Vec::new();
        for _ in 0..2 {
            let (reply, answer) = oneshot::channel();
            let turn = Turn {
                scope: scope(),
                tiers: [vec![exit], vec![]],
                places: vec![member],
                doubts: Vec::new(),
                due: false,
                reply: Reply::Exit(reply),
            };
            let request = ScopedAdmissionRequest::Group(turn);
            registry.requests().send(request).await.ok().unwrap();
            picks.push(answer.await.unwrap());
        }
        assert_eq!(picks, [Some((exit, true)), None], "one call is chosen");
        assert!(matches!(choose(false).await.unwrap(), Choice::Full { .. }));
        assert!(matches!(choose(true).await.unwrap(), Choice::Selected(_)));
    }

    fn small() -> std::sync::Arc<ScopedAdmission> {
        let limits = crate::RelayLimits {
            exit_groups: crate::config::ExitGroups::LocalFirst,
            share_exit_between_callers: Some(true),
            max_pending_operations: 1_024,
            max_pending_operations_per_owner: 16,
            ..crate::RelayLimits::default()
        };
        let relay = std::sync::Arc::new(tokio::sync::Semaphore::new(limits.max_pending_operations));
        ScopedAdmission::for_limits(&limits, relay)
    }

    async fn picked(registry: &ScopedAdmission, member: Member) -> Option<(Uuid, bool)> {
        let (reply, answer) = oneshot::channel();
        let turn = Turn {
            scope: scope(),
            tiers: [vec![member.device], vec![]],
            places: vec![member],
            doubts: Vec::new(),
            due: false,
            reply: Reply::Exit(reply),
        };
        let request = ScopedAdmissionRequest::Group(turn);
        registry.requests().send(request).await.ok().unwrap();
        answer.await.unwrap()
    }

    /// Many calls pick a silent exit while one read of the catalog takes five
    /// seconds. One of them tries it.
    #[tokio::test(start_paused = true)]
    async fn a_slow_read_hands_out_one_try() {
        let registry = small();
        let member = Member {
            device: id(11),
            here: true,
            epoch: 1,
        };
        let choose =
            |due| registry.reserve_member(scope(), [vec![id(11)], vec![]], vec![member], due);
        let mut hanging = Vec::new();
        while let Choice::Selected(call) = choose(false).await.unwrap() {
            hanging.push(call);
        }
        tokio::time::advance(std::time::Duration::from_secs(3)).await;
        let mut picks = 0;
        for _ in 0..50 {
            picks += usize::from(picked(&registry, member).await == Some((id(11), true)));
            tokio::time::advance(std::time::Duration::from_millis(100)).await;
        }
        let mut tries = Vec::new();
        for _ in 0..picks {
            if let Choice::Selected(call) = choose(true).await.unwrap() {
                tries.push(call);
            }
        }
        assert_eq!(tries.len(), 1);
    }

    /// A caller picks a silent exit and leaves. Another call tries it soon.
    #[tokio::test(start_paused = true)]
    async fn a_try_whose_caller_left_comes_back() {
        let registry = small();
        let member = Member {
            device: id(11),
            here: true,
            epoch: 1,
        };
        let choose =
            |due| registry.reserve_member(scope(), [vec![id(11)], vec![]], vec![member], due);
        let mut hanging = Vec::new();
        while let Choice::Selected(call) = choose(false).await.unwrap() {
            hanging.push(call);
        }
        tokio::time::advance(std::time::Duration::from_secs(3)).await;
        assert!(picked(&registry, member).await.is_some());
        let mut waited = 0;
        while picked(&registry, member).await.is_none() {
            tokio::time::advance(std::time::Duration::from_millis(10)).await;
            waited += 10;
        }
        assert!(waited <= 1_260);
    }

    /// Calls to six services of one exit hang. Their tries leave a place for
    /// another caller of a service that works.
    #[tokio::test(start_paused = true)]
    async fn tries_of_many_services_leave_places_to_others() {
        let registry = small();
        let member = Member {
            device: id(11),
            here: true,
            epoch: 1,
        };
        let choose = |service: u128, principal: u128| {
            let mut scope = scope();
            scope.service = id(service);
            scope.principal = id(principal);
            registry.reserve_member(scope, [vec![id(11)], vec![]], vec![member], false)
        };
        let mut hanging = Vec::new();
        for call in 0..12 {
            match choose(100 + call % 6, 1).await.unwrap() {
                Choice::Selected(call) => hanging.push(call),
                Choice::Full { .. } => panic!("its share"),
            }
        }
        assert!(matches!(choose(200, 1).await.unwrap(), Choice::Full { .. }));
        tokio::time::advance(std::time::Duration::from_secs(3)).await;
        for service in 100..106 {
            if let Choice::Selected(call) = choose(service, 1).await.unwrap() {
                hanging.push(call);
            }
        }
        let other = matches!(choose(200, 2).await.unwrap(), Choice::Selected(_));
        assert!(other);
    }

    #[tokio::test]
    async fn turns_skip_a_full_scope_and_charge_only_the_winner() {
        let registry = ScopedAdmission::new(1, 128);
        let group = scope();
        let [a, b, c] = [id(11), id(12), id(13)];
        let owner = |device| OwnerScope::new(group.tenant, device);
        let pinned = registry.try_acquire(owner(a), Uuid::nil()).await.unwrap();
        for expected in [b, c, b, c] {
            let selected = registry
                .reserve_now(group, [vec![a, b, c], vec![]])
                .await
                .unwrap();
            assert_eq!(selected.device, expected);
            assert_eq!(registry.in_flight(owner(a)).await, 1);
            assert_eq!(
                registry.in_flight(owner(b)).await,
                usize::from(expected == b)
            );
            assert_eq!(
                registry.in_flight(owner(c)).await,
                usize::from(expected == c)
            );
            assert!(
                registry
                    .try_acquire(owner(expected), Uuid::nil())
                    .await
                    .is_none()
            );
        }
        // A different tenant can use the same UUID. A second principal in
        // this tenant cannot multiply the occupied owner's allowance.
        let other = Scope {
            tenant: id(21),
            ..group
        };
        assert_eq!(registry.choose(other, vec![a]).await, Some(a));
        let sibling = Scope {
            principal: id(22),
            ..group
        };
        let Err(refused) = registry.reserve_now(sibling, [vec![a], vec![]]).await else {
            panic!("busy owner admitted another principal");
        };
        assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
        drop(pinned);
        assert_eq!(registry.choose(group, vec![a, b, c]).await, Some(a));
        assert_eq!(registry.tracked_scopes().await, 0);
    }

    #[tokio::test]
    async fn cancelled_and_full_turns_do_not_leak_capacity_or_advance_the_cursor() {
        let registry = ScopedAdmission::new(1, 128);
        let group = scope();
        let devices = || vec![id(11), id(12)];
        let selected = registry
            .reserve_now(group, [devices(), vec![]])
            .await
            .unwrap();
        assert_eq!(selected.device, id(11));
        let pinned = registry
            .try_acquire(OwnerScope::new(group.tenant, id(12)), Uuid::nil())
            .await
            .unwrap();
        assert!(
            registry
                .reserve_now(group, [devices(), vec![]])
                .await
                .is_err()
        );
        drop((pinned, selected));
        let (reply, answer) = oneshot::channel();
        drop(answer);
        registry
            .requests()
            .send(ScopedAdmissionRequest::Group(Turn {
                scope: group,
                tiers: [devices(), vec![id(13)]],
                places: Vec::new(),
                doubts: Vec::new(),
                due: false,
                reply: Reply::Place(reply),
            }))
            .await
            .unwrap();
        assert_eq!(registry.tracked_scopes().await, 0);
        assert_eq!(registry.choose(group, devices()).await, Some(id(12)));
        assert_eq!(registry.tracked_scopes().await, 0);
    }

    #[tokio::test]
    async fn rotates_only_ready_members_even_as_the_set_changes() {
        let turns = ScopedAdmission::new(128, 128);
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
                ask: Ask::Workload,
                ..scope()
            },
            Scope {
                ask: Ask::Connect,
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
        let turns = ScopedAdmission::new(128, 128);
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

    /// Two exits of this relay are silent, and calls that hang fill the first.
    /// The second still gets its try, and is in use again once it answers.
    #[tokio::test(start_paused = true)]
    async fn a_full_silent_exit_does_not_keep_the_next_one_from_its_try() {
        const PLACES: usize = 16;
        let limits = crate::RelayLimits {
            exit_groups: crate::config::ExitGroups::LocalFirst,
            max_pending_operations_per_owner: PLACES,
            ..crate::RelayLimits::default()
        };
        let relay = std::sync::Arc::new(tokio::sync::Semaphore::new(limits.max_pending_operations));
        let registry = ScopedAdmission::for_limits(&limits, relay);
        let [full, silent, good] = [id(11), id(12), id(13)];
        let choose = async |exits: &[Uuid]| {
            let place = |&device| Member {
                device,
                here: true,
                epoch: 1,
            };
            let places = exits.iter().map(place).collect();
            let tiers = [exits.to_vec(), vec![]];
            match registry.reserve_member(scope(), tiers, places, false).await {
                Ok(Choice::Selected(call)) => call,
                _ => panic!("some exit has a place"),
            }
        };
        let answer = |call: &Selection| call.permit.watch.as_ref().unwrap().answered(false);
        let mut hanging = Vec::new();
        for _ in 0..PLACES {
            hanging.push(choose(&[full]).await);
        }
        hanging.push(choose(&[silent]).await);
        let second = std::time::Duration::from_secs(1);
        tokio::time::advance(3 * second).await;

        let all = [full, silent, good];
        let tries = choose(&all).await;
        assert_eq!(tries.device, silent, "the full one kept it from its try");
        // One try at a time. The other calls go where they are answered.
        for _ in 0..8 {
            let call = choose(&all).await;
            assert_eq!(call.device, good);
            answer(&call);
        }
        // It works again and answers both.
        answer(&tries);
        answer(hanging.last().unwrap());
        let mut used = false;
        for _ in 0..8 {
            let call = choose(&all).await;
            assert_ne!(call.device, full);
            used |= call.device == silent;
            answer(&call);
        }
        assert!(used, "the exit that answers again gets calls");
    }
}
