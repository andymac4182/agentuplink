//! Focused coverage for the continuous, bounded lease-maintenance pump.

use std::{collections::HashSet, sync::atomic::Ordering, time::Instant};

use chrono::{Duration, Utc};
use tunnel_catalog::{DeviceIdentity, OwnerClaim};
use uuid::Uuid;

use super::stream_identity_tests::admitted_control_actor;
use super::{
    DeviceScope, LeaseMaintenance, MAX_MAINTENANCE_AUTHORITY_IN_FLIGHT, MAX_RECHECKS_IN_FLIGHT,
    MaintenanceAuthorityCategory, MaintenanceAuthorityFailure, MaintenanceAuthorityOperation,
    MaintenanceBacklog, MaintenanceEpochKey, MaintenanceQueueOrigin, RelayActor, SessionIdentity,
    SessionKey, UnknownOwnerWrite, maintenance_recheck_order, maintenance_recheck_target,
    select_maintenance_rechecks,
};

pub(super) fn key(index: usize) -> SessionKey {
    SessionKey::new(SessionIdentity {
        tenant_id: Uuid::from_u128(0xF100),
        device_id: Uuid::from_u128(0xF200 + index as u128),
        session_id: format!("fleet-maintenance-{index}"),
        epoch: 1,
    })
}

fn epoch_key(index: usize) -> MaintenanceEpochKey {
    MaintenanceEpochKey {
        scope: key(index).scope(),
        last_lease_renewal: Instant::now(),
        owner_write_unknown: false,
        settled: false,
    }
}

#[test]
fn shared_keys_still_compare_the_complete_identity_in_both_indexes() {
    let current = key(3);
    let equivalent = key(3);
    assert!(!std::sync::Arc::ptr_eq(&current, &equivalent));
    let mut other = current.clone();
    std::sync::Arc::make_mut(&mut other).session_id.push('x');
    let mut queue = MaintenanceBacklog::default();
    assert!(queue.enqueue_recheck(current.clone(), 2));
    assert!(!queue.enqueue_recheck(equivalent.clone(), 2));
    assert!(queue.enqueue_recheck(other.clone(), 2));
    assert_eq!(queue.pop_next().unwrap().0, current);
    assert_eq!(queue.pop_next().unwrap().0, other);
    let now = tokio::time::Instant::now();
    let mut wakes = super::deadline_wake::DeadlineWakes::default();
    wakes.arm(now, &current);
    wakes.arm(now, &other);
    wakes.remove(&equivalent);
    assert_eq!(wakes.take_due(now), [other]);
}

#[test]
fn maintenance_partition_keeps_due_order_and_unsettled_rechecks() {
    let age = std::time::Duration::from_secs(5);
    let now = Instant::now() + age;
    for mask in 0..64 {
        let mut epoch: Vec<_> = (0..6).map(epoch_key).collect();
        let mut due = Vec::new();
        let mut rechecks = Vec::new();
        for (i, candidate) in epoch.iter_mut().enumerate() {
            candidate.last_lease_renewal = now;
            candidate.settled = i % 3 == 0;
            if mask & (1 << i) != 0 {
                if i % 2 == 0 {
                    candidate.owner_write_unknown = true;
                } else {
                    candidate.last_lease_renewal = now - age;
                }
                due.push(candidate.scope.clone());
            } else if !candidate.settled {
                rechecks.push(candidate.scope.clone());
            }
        }
        let first = super::partition_renewals(&mut epoch, now, age);
        assert!(epoch[first..].iter().map(|k| &k.scope).eq(&due));
        let mut actual: Vec<_> = epoch[..first]
            .iter()
            .filter(|k| !k.settled)
            .map(|k| k.scope.clone())
            .collect();
        actual.sort_unstable();
        rechecks.sort_unstable();
        assert_eq!(actual, rechecks);
    }
}

fn reference_recheck_selection(
    indexes: &[usize],
    cursor: Option<&DeviceScope>,
    target: usize,
) -> Vec<DeviceScope> {
    let mut rechecks: Vec<_> = indexes.iter().copied().map(epoch_key).collect();
    rechecks.sort_unstable_by(|left, right| left.scope.cmp(&right.scope));
    maintenance_recheck_order(&rechecks, cursor)
        .take(target)
        .map(|candidate| candidate.scope.clone())
        .collect()
}

fn reference_available_rechecks(
    actor: &RelayActor,
    indexes: &[usize],
    cursor: Option<&DeviceScope>,
    target: usize,
) -> Vec<SessionKey> {
    let mut rechecks: Vec<_> = indexes.iter().copied().map(epoch_key).collect();
    rechecks.sort_unstable_by(|left, right| left.scope.cmp(&right.scope));
    let mut selected = Vec::with_capacity(target);
    for candidate in maintenance_recheck_order(&rechecks, cursor) {
        let Some(session) = actor.sessions.get(&candidate.scope) else {
            continue;
        };
        if actor.maintenance_backlog.entries.contains_key(&session.key)
            || selected.contains(&session.key)
        {
            continue;
        }
        selected.push(session.key.clone());
        if selected.len() >= target {
            break;
        }
    }
    selected
}

pub(super) fn identity(key: &SessionKey, index: usize) -> DeviceIdentity {
    let now = Utc::now();
    DeviceIdentity {
        tenant_id: key.tenant_id,
        device_id: key.device_id,
        owner_user_id: Uuid::from_u128(0xF300 + (index % 7) as u128),
        credential_id: Uuid::from_u128(0xF400 + index as u128),
        spki_fingerprint: format!("fleet-maintenance-spki-{index}"),
        credential_not_before: now - Duration::minutes(1),
        expires_at: now + Duration::minutes(1),
        credential_revoked_at: None,
        device_active: true,
        credential_active: true,
        device_version: 1,
        owner_epoch: 1,
        last_seen_at: Some(now),
    }
}

fn actor_with_sessions(count: usize) -> RelayActor {
    let first_key = key(0);
    let (mut actor, _registration) =
        admitted_control_actor(identity(&first_key, 0), first_key.clone());
    drop(actor.sessions.remove(&first_key.scope()));
    for index in 0..count {
        let session_key = key(index);
        let (mut donor, _registration) =
            admitted_control_actor(identity(&session_key, index), session_key.clone());
        let session = donor
            .sessions
            .remove(&session_key.scope())
            .expect("donor has the synthetic session");
        assert!(
            actor
                .sessions
                .insert(session_key.scope(), session)
                .is_none()
        );
    }
    actor
}

#[test]
fn socket_counts_distinguish_initial_control_and_active_pair() {
    let key = key(0);
    let (mut actor, _registration) = admitted_control_actor(identity(&key, 0), key.clone());
    let control = actor.metrics_snapshot().sessions;
    assert_eq!((control.sockets, control.socket_slots), (1, 1));
    let (tx, _rx) = tokio::sync::mpsc::channel(1);
    actor
        .sessions
        .get_mut(&key.scope())
        .unwrap()
        .attach_data_for_test(tx);
    let active = actor.metrics_snapshot().sessions;
    assert_eq!((active.sockets, active.socket_slots), (2, 2));
}

#[test]
fn promotions_cannot_keep_unbounded_stale_rechecks_behind_a_busy_due_queue() {
    let mut backlog = MaintenanceBacklog::default();
    let early = key(1);
    let late = key(2);
    for _ in 0..1_000 {
        assert!(backlog.enqueue_recheck(early.clone(), 2));
        assert!(!backlog.enqueue_due(early.clone(), Instant::now(), 2));
        assert!(backlog.pop_next().is_some());
        assert!(backlog.rechecks.is_empty());
    }
    assert!(backlog.enqueue_recheck(late.clone(), 2));
    assert!(backlog.enqueue_recheck(early, 2));
    assert_eq!(backlog.pop_next().unwrap().0, late);
}

#[test]
fn http_open_and_dispatch_only_refresh_the_selected_tenant_and_exit() {
    use super::{Command, HttpMaintenanceScope};
    use tunnel_catalog::{AuthenticatedConsumer, GrantSnapshot, PermissionSet};
    let session = key(1);
    let tenant_id = session.tenant_id;
    let device_id = session.device_id;
    let service_id = Uuid::from_u128(8);
    let principal_id = Uuid::from_u128(7);
    let consumer = AuthenticatedConsumer {
        tenant_id,
        principal_id,
    };
    let now = Utc::now();
    let grant = GrantSnapshot {
        tenant_id,
        principal_id,
        device_id,
        service_id,
        revision: 1,
        permissions: PermissionSet {
            operations: ["http:invoke".to_owned()].into(),
        },
        constraints: serde_json::json!({}),
        read_started_at: now,
        valid_until: now + Duration::minutes(1),
    };
    for expected in [None, Some(Box::new(session.clone()))] {
        let open = Command::OpenHttpStream {
            consumer: consumer.clone(),
            device_id,
            service_id,
            context: Box::new(grant.clone().into()),
            consumer_expires_at: grant.valid_until,
            expected,
            opening: super::HttpOpening::Ordinary,
            request_id: None,
            allow_body_zstd: false,
            response: tokio::sync::oneshot::channel().0,
        };
        assert_eq!(
            open.http_maintenance_scope(),
            HttpMaintenanceScope::Session(session.scope())
        );
    }
    let dispatch = Command::DispatchEcho {
        consumer,
        device_id,
        service_id,
        body: vec![],
        consumer_expires_at: grant.valid_until,
        grant: Box::new(grant),
        response: tokio::sync::oneshot::channel().0,
    };
    assert_eq!(
        dispatch.http_maintenance_scope(),
        HttpMaintenanceScope::Session(session.scope())
    );
    assert_eq!(
        Command::Tick.http_maintenance_scope(),
        HttpMaintenanceScope::None
    );
}

#[test]
fn backlog_prioritizes_due_work_and_deduplicates_promoted_rechecks() {
    let mut backlog = MaintenanceBacklog::default();
    let first = key(1);
    let second = key(2);
    let third = key(3);

    assert!(backlog.enqueue_recheck(first.clone(), 8));
    assert!(backlog.enqueue_recheck(second.clone(), 8));
    assert!(!backlog.enqueue_recheck(first.clone(), 8));
    assert!(!backlog.enqueue_due(first.clone(), Instant::now(), 8));

    assert_eq!(
        backlog.pop_next(),
        Some((first, MaintenanceQueueOrigin::IdentityRecheck))
    );
    assert_eq!(
        backlog.pop_next(),
        Some((second, MaintenanceQueueOrigin::IdentityRecheck))
    );

    assert!(backlog.enqueue_due(third.clone(), Instant::now(), 8));
    assert_eq!(
        backlog.pop_next(),
        Some((third, MaintenanceQueueOrigin::Due))
    );
    assert_eq!(backlog.pop_next(), None);
}

#[test]
fn later_epoch_can_preempt_queued_newer_leases_and_promote_exactly_once() {
    let mut actor = actor_with_sessions(5);
    actor.maintenance_in_flight = MAX_MAINTENANCE_AUTHORITY_IN_FLIGHT;
    let base = Instant::now();
    let renewal = |index, age| MaintenanceEpochKey {
        last_lease_renewal: base - std::time::Duration::from_secs(age),
        ..epoch_key(index)
    };
    // Exhausted slots keep the first epoch queued. The oldest renewal
    // returns from an earlier in-flight check in the following epoch.
    actor.start_maintenance_epoch(vec![
        renewal(0, 12),
        renewal(1, 11),
        epoch_key(2),
        epoch_key(3),
    ]);
    let promoted = renewal(2, 14);
    actor.start_maintenance_epoch(vec![promoted, renewal(4, 17)]);
    actor.start_maintenance_epoch(vec![renewal(2, 14), renewal(4, 17)]);
    let queue = &mut actor.maintenance_backlog;
    assert_eq!(queue.len(), 5);
    assert_eq!(queue.due.len(), 4);
    for (index, origin) in [
        (4, MaintenanceQueueOrigin::Due),
        (2, MaintenanceQueueOrigin::IdentityRecheck),
        (0, MaintenanceQueueOrigin::Due),
        (1, MaintenanceQueueOrigin::Due),
        (3, MaintenanceQueueOrigin::IdentityRecheck),
    ] {
        assert_eq!(queue.pop_next(), Some((key(index), origin)));
    }
    assert_eq!(queue.pop_next(), None);
    assert!(queue.is_empty());
}

#[test]
fn optimized_recheck_selection_matches_reference_across_wrap_and_churn() {
    let base_indexes = [7, 1, 5, 0, 6, 2, 4, 3];
    let cursors = [
        None,
        Some(key(0).scope()),
        Some(key(3).scope()),
        Some(key(7).scope()),
        Some(key(99).scope()),
    ];

    for cursor in cursors.iter() {
        for target in [0, 1, 3, base_indexes.len(), base_indexes.len() + 4] {
            let mut rechecks: Vec<_> = base_indexes.iter().copied().map(epoch_key).collect();
            let expected = reference_recheck_selection(&base_indexes, cursor.as_ref(), target);
            let actual = select_maintenance_rechecks(&mut rechecks, cursor.as_ref(), target)
                .iter()
                .map(|candidate| candidate.scope.clone())
                .collect::<Vec<_>>();
            assert_eq!(actual, expected, "cursor={cursor:?}, target={target}");
        }
    }

    // Churn leaves missing candidates and changes the input order each round;
    // the selection must still equal the sorted circular reference.
    for round in 0..16 {
        let indexes: Vec<_> = (0..32)
            .filter(|index| (index + round) % 5 != 0)
            .map(|index| (index * 7 + round) % 32)
            .collect();
        let cursor = key((round * 11) % 40).scope();
        let target = round % 9;
        let mut rechecks: Vec<_> = indexes.iter().copied().map(epoch_key).collect();
        let expected = reference_recheck_selection(&indexes, Some(&cursor), target);
        let actual = select_maintenance_rechecks(&mut rechecks, Some(&cursor), target)
            .iter()
            .map(|candidate| candidate.scope.clone())
            .collect::<Vec<_>>();
        assert_eq!(actual, expected, "round={round}");
    }

    // Check the circular reference order after skipping a queued entry.
    let mut backlog = MaintenanceBacklog::default();
    assert!(backlog.enqueue_recheck(key(3), 16));
    assert!(!backlog.is_empty());
    let indexes = [7, 1, 5, 0, 6, 2, 4, 3];
    let mut rechecks: Vec<_> = indexes.iter().copied().map(epoch_key).collect();
    rechecks.sort_unstable_by(|left, right| left.scope.cmp(&right.scope));
    let cursor = key(2).scope();
    let expected = reference_recheck_selection(&indexes, Some(&cursor), indexes.len());
    let actual = maintenance_recheck_order(&rechecks, Some(&cursor))
        .filter(|candidate| candidate.scope != key(3).scope())
        .map(|candidate| candidate.scope.clone())
        .collect::<Vec<_>>();
    assert_eq!(
        actual,
        expected
            .into_iter()
            .filter(|scope| *scope != key(3).scope())
            .collect::<Vec<_>>()
    );
}

#[test]
fn start_maintenance_epoch_skips_stale_and_queued_keys_in_circular_order() {
    let mut actor = actor_with_sessions(8);
    actor.maintenance_in_flight = MAX_MAINTENANCE_AUTHORITY_IN_FLIGHT;
    actor.maintenance_cursor = Some(key(3).scope());
    actor.start_maintenance_epoch((0..8).rev().map(epoch_key).collect());
    let actual = actor
        .maintenance_backlog
        .rechecks
        .iter()
        .map(|key| key.scope())
        .collect::<Vec<_>>();
    let expected =
        reference_recheck_selection(&(0..8).collect::<Vec<_>>(), Some(&key(3).scope()), 8);
    assert_eq!(actual, expected);

    let mut actor = actor_with_sessions(8);
    actor.maintenance_in_flight = MAX_MAINTENANCE_AUTHORITY_IN_FLIGHT;
    actor.maintenance_cursor = Some(key(3).scope());
    let mut epoch: Vec<_> = (0..8).rev().map(epoch_key).collect();
    epoch.push(epoch_key(99));
    actor.start_maintenance_epoch(epoch);
    let actual = actor
        .maintenance_backlog
        .rechecks
        .iter()
        .map(|key| key.scope())
        .collect::<Vec<_>>();
    let expected = reference_recheck_selection(
        &(0..8).chain([99]).collect::<Vec<_>>(),
        Some(&key(3).scope()),
        9,
    )
    .into_iter()
    .filter(|scope| *scope != key(99).scope())
    .collect::<Vec<_>>();
    assert_eq!(actual, expected);

    let mut actor = actor_with_sessions(8);
    actor.maintenance_in_flight = MAX_MAINTENANCE_AUTHORITY_IN_FLIGHT;
    actor.maintenance_cursor = Some(key(3).scope());
    let capacity = actor.maintenance_backlog_capacity();
    assert!(actor.maintenance_backlog.enqueue_recheck(key(0), capacity));
    actor.start_maintenance_epoch((0..8).rev().map(epoch_key).collect());
    let actual = actor
        .maintenance_backlog
        .rechecks
        .iter()
        .map(|key| key.scope())
        .collect::<Vec<_>>();
    let expected = std::iter::once(key(0).scope())
        .chain(
            reference_recheck_selection(&(0..8).collect::<Vec<_>>(), Some(&key(3).scope()), 8)
                .into_iter()
                .filter(|scope| *scope != key(0).scope()),
        )
        .collect::<Vec<_>>();
    assert_eq!(actual, expected);
}

#[test]
fn recheck_prefix_fills_past_missing_and_duplicate_keys_and_preserves_due_priority() {
    let mut actor = actor_with_sessions(80);
    actor.maintenance_in_flight = MAX_MAINTENANCE_AUTHORITY_IN_FLIGHT;
    let mut due = epoch_key(2);
    due.owner_write_unknown = true;
    let mut epoch = (0..80)
        .rev()
        .filter(|i| *i != 2 && *i != 4)
        .map(epoch_key)
        .collect::<Vec<_>>();
    // Scope 4 disappeared, scope 0 occurs twice. Drop 4 from the actor
    // before selection so a sorted prefix of 64 cannot fill 64 slots.
    actor.sessions.remove(&key(4).scope());
    epoch.extend([due, epoch_key(0), epoch_key(4)]);
    actor.start_maintenance_epoch(epoch);
    assert_eq!(
        actor.maintenance_backlog.pop_next(),
        Some((key(2), MaintenanceQueueOrigin::Due))
    );
    assert_eq!(
        actor
            .maintenance_backlog
            .rechecks
            .iter()
            .map(|key| key.scope())
            .collect::<Vec<_>>(),
        (0..80)
            .filter(|i| *i != 2 && *i != 4)
            .take(64)
            .map(|i| key(i).scope())
            .collect::<Vec<_>>(),
    );
}

#[test]
fn dense_backlog_selection_matches_sorted_oracle_across_epochs() {
    const SESSIONS: usize = 256;
    const INITIAL_BACKLOG: usize = 128;
    let mut actor = actor_with_sessions(SESSIONS);
    actor.maintenance_in_flight = MAX_MAINTENANCE_AUTHORITY_IN_FLIGHT;
    let capacity = actor.maintenance_backlog_capacity();
    for index in 0..INITIAL_BACKLOG {
        assert!(
            actor
                .maintenance_backlog
                .enqueue_recheck(key(index), capacity)
        );
    }
    // Keep a promoted recheck in the dense queue; the due heap must retain
    // priority without changing the identity-recheck oracle.
    assert!(
        !actor
            .maintenance_backlog
            .enqueue_due(key(7), Instant::now(), capacity)
    );

    actor.maintenance_cursor = Some(key(31).scope());
    let mut first_indexes: Vec<_> = (0..SESSIONS).rev().collect();
    first_indexes.extend([64, 129]);
    let first_epoch: Vec<_> = first_indexes.iter().copied().map(epoch_key).collect();
    let first_target = maintenance_recheck_target(first_epoch.len(), first_epoch.len())
        .min(capacity.saturating_sub(actor.maintenance_backlog.len()));
    let before = actor
        .maintenance_backlog
        .rechecks
        .iter()
        .cloned()
        .collect::<Vec<_>>();
    let expected = reference_available_rechecks(
        &actor,
        &first_indexes,
        actor.maintenance_cursor.as_ref(),
        first_target,
    );
    actor.start_maintenance_epoch(first_epoch);
    let mut expected_queue = before;
    expected_queue.extend(expected);
    assert_eq!(
        actor
            .maintenance_backlog
            .rechecks
            .iter()
            .cloned()
            .collect::<Vec<_>>(),
        expected_queue
    );

    // A later epoch sees the accumulated queue, one superseded scope, and a
    // changed cursor. It must still match the full sorted circular oracle.
    actor.sessions.remove(&key(220).scope());
    actor.maintenance_cursor = Some(key(160).scope());
    let mut second_indexes: Vec<_> = (0..SESSIONS).rev().collect();
    second_indexes.extend([129, 220, 255]);
    let second_epoch: Vec<_> = second_indexes.iter().copied().map(epoch_key).collect();
    let second_target = maintenance_recheck_target(second_epoch.len(), second_epoch.len())
        .min(capacity.saturating_sub(actor.maintenance_backlog.len()));
    let before = actor
        .maintenance_backlog
        .rechecks
        .iter()
        .cloned()
        .collect::<Vec<_>>();
    let expected = reference_available_rechecks(
        &actor,
        &second_indexes,
        actor.maintenance_cursor.as_ref(),
        second_target,
    );
    actor.start_maintenance_epoch(second_epoch);
    let mut expected_queue = before;
    expected_queue.extend(expected);
    assert_eq!(
        actor
            .maintenance_backlog
            .rechecks
            .iter()
            .cloned()
            .collect::<Vec<_>>(),
        expected_queue
    );
}

#[test]
fn recheck_target_is_a_bounded_quarter_and_round_robin_covers_25k_keys() {
    const SESSIONS: usize = 25_000;
    let mut rechecks: Vec<_> = (0..SESSIONS).rev().map(epoch_key).collect();
    assert_eq!(maintenance_recheck_target(SESSIONS, SESSIONS), 6_250);
    assert_eq!(maintenance_recheck_target(100, 100), 64);
    assert_eq!(maintenance_recheck_target(257, 257), 65);
    assert_eq!(maintenance_recheck_target(63, 63), 63);

    let mut cursor = None;
    let mut visited = HashSet::with_capacity(SESSIONS);
    for _ in 0..4 {
        let target = maintenance_recheck_target(SESSIONS, rechecks.len());
        for candidate in select_maintenance_rechecks(&mut rechecks, cursor.as_ref(), target) {
            assert!(visited.insert(candidate.scope.clone()));
            cursor = Some(candidate.scope.clone());
        }
    }
    assert_eq!(visited.len(), SESSIONS);
}

#[tokio::test]
async fn idle_exits_still_check_authority_and_cannot_skip_pending_work() {
    let original = key(0);
    let (mut actor, _registration) =
        admitted_control_actor(identity(&original, 0), original.clone());
    let now = Instant::now();
    let session = actor.sessions.get_mut(&original.scope()).unwrap();
    assert!(session.only_authority_due(now));
    session.terminal_fin_failure_deadline.set(Some(now));
    assert!(!session.only_authority_due(now));
    session.terminal_fin_failure_deadline.clear();
    session.owner_forget_deadline.set(Some(now));
    assert!(!session.only_authority_due(now));
    session.owner_forget_deadline.clear();
    session.http_credit_waiting.push_back(1);
    assert!(!session.only_authority_due(now));
    session.http_credit_waiting.clear();
    session.late_resets.expect(1, 1, now);
    assert!(!session.only_authority_due(now));
    session.late_resets = Default::default();
    session.rotation_deferred_since = Some(now);
    assert!(!session.only_authority_due(now));
    session.rotation_deferred_since = None;
    session.http_freeze_published = true;
    assert!(!session.only_authority_due(now));
    actor.tick().await;
    assert!(!actor.sessions[&original.scope()].http_freeze_published);
    assert_eq!(actor.http_maintenance.freeze_stream_scans, 1);
    assert!(
        actor.sessions[&original.scope()]
            .lease_maintenance
            .is_in_flight()
    );
    let session = actor.sessions.get_mut(&original.scope()).unwrap();
    session.flow_control_owed_deadline.set(Some(now));
    assert!(!session.only_authority_due(now));
    actor.tick().await;
    // The slow path prunes a stale deadline when there are no owed ACKs.
    assert!(
        actor.sessions[&original.scope()]
            .flow_control_owed_deadline
            .is_idle()
    );
}

#[tokio::test]
async fn result_callbacks_refill_the_cap_without_waiting_for_a_tick() {
    let mut actor = actor_with_sessions(MAX_RECHECKS_IN_FLIGHT + 1);
    let keys: Vec<_> = actor
        .sessions
        .values()
        .map(|session| session.key.clone())
        .collect();
    let capacity = actor.maintenance_backlog_capacity();
    for session_key in keys {
        assert!(
            actor
                .maintenance_backlog
                .enqueue_recheck(session_key, capacity)
        );
    }

    actor.pump_maintenance();
    assert_eq!(actor.maintenance_in_flight, MAX_RECHECKS_IN_FLIGHT);
    assert_eq!(
        actor
            .sessions
            .values()
            .filter(|session| session.lease_maintenance.is_in_flight())
            .count(),
        MAX_RECHECKS_IN_FLIGHT
    );

    let completed_key = actor
        .sessions
        .values()
        .find(|session| session.lease_maintenance.is_in_flight())
        .expect("the pump dispatched one session")
        .key
        .clone();
    let completed_identity = actor
        .sessions
        .get(&completed_key.scope())
        .expect("completed session")
        .identity
        .clone();
    actor
        .finish_maintenance(completed_key, None, Ok(Some(completed_identity)))
        .await;

    assert_eq!(
        actor.maintenance_in_flight, MAX_RECHECKS_IN_FLIGHT,
        "a result immediately refills the freed authority slot"
    );
    assert_eq!(
        actor
            .sessions
            .values()
            .filter(|session| session.lease_maintenance.is_in_flight())
            .count(),
        MAX_RECHECKS_IN_FLIGHT
    );
    assert_eq!(actor.maintenance_backlog.len(), 0);
}

/// A change that names no device, as one by an older release, starts the read
/// of all devices with the answer, and the last is read three rounds later. No
/// round reads more than its quarter for it (M6-C900).
#[tokio::test]
async fn a_change_without_a_name_is_read_in_quarters_that_start_with_the_answer() {
    const DEVICES: usize = 300;
    let mut actor = actor_with_sessions(DEVICES);
    // Take each read that was queued or sent, as if it was answered at once.
    let answer = async |actor: &mut RelayActor| {
        let mut read = HashSet::new();
        while actor.maintenance_in_flight > 0 {
            let sent: Vec<_> = actor
                .sessions
                .values()
                .filter(|session| session.lease_maintenance.is_in_flight())
                .map(|session| (session.key.clone(), session.identity.clone()))
                .collect();
            for (key, identity) in sent {
                read.insert(key.device_id);
                actor
                    .finish_maintenance(key, None, Ok(Some(identity)))
                    .await;
            }
        }
        assert_eq!(actor.maintenance_backlog.len(), 0);
        read
    };
    let any = |number| {
        let mark = tunnel_catalog::DeviceChangeMark {
            redis_run: "run".into(),
            number,
        };
        Ok(Some(tunnel_catalog::DeviceChanges {
            mark,
            devices: None,
            more: false,
        }))
    };
    let mut seen = HashSet::new();
    for round in 0..4 {
        actor.tick().await;
        if round == 0 {
            // The tick took a quarter before the answer, so that is all.
            assert_eq!(answer(&mut actor).await.len(), DEVICES / 4);
            actor.finish_device_changes(Instant::now(), any(1));
            assert_eq!(answer(&mut actor).await.len(), 0);
        }
        answer(&mut actor).await;
    }
    actor.tick().await;
    answer(&mut actor).await;
    // All are settled but two, whose turn it is anyway. That round's quarter
    // is a whole one all the same, or two would be left for a fifth round.
    for index in [7, 250] {
        let session = actor.sessions.get_mut(&key(index).scope()).unwrap();
        session.settled = Default::default();
    }
    actor.tick().await;
    assert_eq!(answer(&mut actor).await.len(), 2);
    actor.finish_device_changes(Instant::now(), any(2));
    for round in 0..4 {
        if round > 0 {
            actor.tick().await;
        }
        let read = answer(&mut actor).await;
        assert_eq!(read.len(), DEVICES / 4, "round {round}");
        seen.extend(read);
    }
    assert_eq!(seen.len(), DEVICES);
}

/// As many idle devices as there are slots for them have a lookup that timed
/// out, and a renewal is due: it goes at once (M6-C894).
#[tokio::test]
async fn held_idle_devices_leave_every_slot_to_renewals() {
    let mut actor = actor_with_sessions(MAX_RECHECKS_IN_FLIGHT);
    let capacity = actor.maintenance_backlog_capacity();
    let (data, _data) = tokio::sync::mpsc::channel(1);
    let (control, _control) = tokio::sync::mpsc::channel(1);
    let mut keys = Vec::new();
    for session in actor.sessions.values_mut() {
        session.control_tx = control.clone();
        session.attach_data_for_test(data.clone());
        keys.push(session.key.clone());
    }
    for key in &keys {
        let backlog = &mut actor.maintenance_backlog;
        assert!(backlog.enqueue_recheck(key.clone(), capacity));
    }
    actor.pump_maintenance();
    let busy = key(MAX_RECHECKS_IN_FLIGHT);
    let mut other = actor_with_sessions(MAX_RECHECKS_IN_FLIGHT + 1);
    let mut session = other.sessions.remove(&busy.scope()).unwrap();
    session.last_lease_renewal -= actor.options.owner_lease / 2;
    let due = session.last_lease_renewal;
    actor.sessions.insert(busy.scope(), session);
    actor
        .maintenance_backlog
        .enqueue_due(busy.clone(), due, capacity);
    actor.pump_maintenance();
    let renewing = |actor: &RelayActor| {
        actor.sessions[&busy.scope()]
            .lease_maintenance
            .is_in_flight()
    };
    assert!(renewing(&actor), "a renewal needs none of the slots");

    for (held, key) in keys.iter().enumerate() {
        let timed_out = super::MaintenanceAuthorityFailure {
            operation: super::MaintenanceAuthorityOperation::ResolveDevice,
            category: super::MaintenanceAuthorityCategory::Timeout,
            elapsed_ms: 1,
            unknown_cause: None,
        };
        actor
            .finish_maintenance(key.clone(), None, Err(timed_out))
            .await;
        let session = &actor.sessions[&key.scope()];
        let until = session.lease_maintenance.identity_recheck_deadline();
        assert!(until.is_some(), "it is held");
        // The held ones and the renewal, each once.
        let left = MAX_RECHECKS_IN_FLIGHT - held;
        assert_eq!(actor.maintenance_in_flight, left);
    }
}

#[tokio::test]
async fn promoted_recheck_is_counted_by_operation_and_preserves_cursor_semantics() {
    let promoted_key = key(0);
    let ordinary_key = key(1);
    let mut actor = actor_with_sessions(2);
    let previous_cursor = key(99).scope();
    actor.maintenance_cursor = Some(previous_cursor.clone());

    let renewal_at = Instant::now()
        .checked_sub(actor.options.owner_lease / 2)
        .expect("test instant can represent half an owner lease ago");
    actor
        .sessions
        .get_mut(&promoted_key.scope())
        .expect("promoted session")
        .last_lease_renewal = renewal_at;
    let capacity = actor.maintenance_backlog_capacity();
    assert!(
        actor
            .maintenance_backlog
            .enqueue_recheck(promoted_key.clone(), capacity)
    );
    assert!(
        !actor
            .maintenance_backlog
            .enqueue_due(promoted_key.clone(), renewal_at, capacity,)
    );
    assert!(
        actor
            .maintenance_backlog
            .enqueue_recheck(ordinary_key.clone(), capacity)
    );

    // Leave one slot so the promoted due item is dispatched first. The
    // ordinary recheck remains queued for the result callback to refill.
    actor.maintenance_in_flight = MAX_RECHECKS_IN_FLIGHT - 1;
    actor.pump_maintenance();
    assert_eq!(
        actor
            .actor_load
            .maintenance_due_dispatches
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        actor
            .actor_load
            .maintenance_identity_rechecks
            .load(Ordering::Relaxed),
        0
    );
    assert_eq!(actor.maintenance_cursor, Some(promoted_key.scope()));

    let promoted_identity = actor
        .sessions
        .get(&promoted_key.scope())
        .expect("promoted session remains live")
        .identity
        .clone();
    actor
        .finish_maintenance(
            promoted_key,
            Some((Instant::now(), Ok(true))),
            Ok(Some(promoted_identity)),
        )
        .await;
    assert_eq!(
        actor
            .actor_load
            .maintenance_identity_rechecks
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(actor.maintenance_cursor, Some(ordinary_key.scope()));
}

#[tokio::test]
async fn stale_keys_are_discarded_without_dispatching_replaced_sessions() {
    let old_key = key(1);
    let (mut actor, _registration) = admitted_control_actor(identity(&old_key, 1), old_key.clone());
    let old_session = actor
        .sessions
        .remove(&old_key.scope())
        .expect("old synthetic session");
    let replacement_key = SessionKey::new(SessionIdentity {
        session_id: "fleet-maintenance-replacement".to_owned(),
        ..(*old_key).clone()
    });
    let (mut donor, _registration) =
        admitted_control_actor(identity(&replacement_key, 2), replacement_key.clone());
    let replacement = donor
        .sessions
        .remove(&replacement_key.scope())
        .expect("replacement synthetic session");
    drop(old_session);
    assert!(
        actor
            .sessions
            .insert(replacement_key.scope(), replacement)
            .is_none()
    );

    let capacity = actor.maintenance_backlog_capacity();
    assert!(actor.maintenance_backlog.enqueue_recheck(old_key, capacity));
    actor.pump_maintenance();
    assert_eq!(actor.maintenance_in_flight, 0);
    assert_eq!(actor.maintenance_backlog.len(), 0);
    assert!(matches!(
        actor
            .sessions
            .get(&replacement_key.scope())
            .expect("replacement remains")
            .lease_maintenance,
        LeaseMaintenance::Idle
    ));
}

#[tokio::test]
async fn maintenance_outcome_counters_require_a_live_exact_session() {
    let renew_key = key(1);
    let key = key(0);
    let (mut actor, _registration) = admitted_control_actor(identity(&key, 0), key.clone());
    let owner = actor
        .sessions
        .get(&key.scope())
        .expect("session")
        .owner
        .clone();
    actor
        .sessions
        .get_mut(&key.scope())
        .expect("session")
        .lease_maintenance = LeaseMaintenance::OutcomeUnknown(UnknownOwnerWrite {
        since: Instant::now(),
        cause: None,
    });
    actor
        .finish_owner_write_reconciliation(
            key.clone(),
            Ok(Some(OwnerClaim {
                token: owner,
                lease_expires_at: Utc::now() + Duration::seconds(10),
            })),
        )
        .await;
    assert_eq!(
        actor
            .actor_load
            .maintenance_unknown_owner_readbacks
            .load(Ordering::Relaxed),
        1
    );
    assert!(actor.sessions.contains_key(&key.scope()));

    let timeout = MaintenanceAuthorityFailure {
        operation: MaintenanceAuthorityOperation::ResolveDevice,
        category: MaintenanceAuthorityCategory::Timeout,
        elapsed_ms: 1,
        unknown_cause: None,
    };
    // With time left on its lease it would be asked again.
    let lease = actor.options.owner_lease;
    let session = actor.sessions.get_mut(&key.scope()).unwrap();
    session.last_lease_renewal = Instant::now().checked_sub(lease).unwrap();
    let unknown = MaintenanceAuthorityFailure {
        operation: MaintenanceAuthorityOperation::RenewOwner,
        category: MaintenanceAuthorityCategory::OutcomeUnknown,
        elapsed_ms: 1,
        unknown_cause: None,
    };
    actor
        .finish_maintenance(
            key.clone(),
            Some((Instant::now(), Err(unknown))),
            Err(timeout),
        )
        .await;
    assert_eq!(
        actor
            .actor_load
            .maintenance_identity_lookup_errors
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        actor
            .actor_load
            .maintenance_identity_timeouts
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        actor
            .actor_load
            .maintenance_unknown_owner_writes
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        actor
            .actor_load
            .maintenance_renew_errors
            .load(Ordering::Relaxed),
        0
    );
    assert_eq!(
        actor
            .actor_load
            .maintenance_authority_session_closures
            .load(Ordering::Relaxed),
        1
    );
    assert!(!actor.sessions.contains_key(&key.scope()));

    // A delayed result for the removed exact key is ignored by every outcome
    // counter, even when the replacement callback carries authority errors.
    let renew_error = MaintenanceAuthorityFailure {
        operation: MaintenanceAuthorityOperation::RenewOwner,
        category: MaintenanceAuthorityCategory::RedisBackend,
        elapsed_ms: 1,
        unknown_cause: None,
    };
    actor
        .finish_maintenance(
            key.clone(),
            Some((Instant::now(), Err(renew_error))),
            Err(timeout),
        )
        .await;
    assert_eq!(
        actor
            .actor_load
            .maintenance_identity_lookup_errors
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        actor
            .actor_load
            .maintenance_renew_errors
            .load(Ordering::Relaxed),
        0
    );
    assert_eq!(
        actor
            .actor_load
            .maintenance_authority_session_closures
            .load(Ordering::Relaxed),
        1
    );

    let renew_identity = identity(&renew_key, 1);
    let (mut renew_actor, _registration) =
        admitted_control_actor(renew_identity.clone(), renew_key.clone());
    renew_actor
        .finish_maintenance(
            renew_key.clone(),
            Some((Instant::now(), Err(renew_error))),
            Ok(Some(renew_identity)),
        )
        .await;
    assert_eq!(
        renew_actor
            .actor_load
            .maintenance_renew_errors
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        renew_actor
            .actor_load
            .maintenance_authority_session_closures
            .load(Ordering::Relaxed),
        1
    );
}

#[test]
fn twenty_five_thousand_synthetic_keys_remain_bounded_and_deduplicated() {
    const SESSIONS: usize = 25_000;
    let mut backlog = MaintenanceBacklog::default();
    let capacity = SESSIONS * 2;
    for index in 0..SESSIONS {
        assert!(backlog.enqueue_recheck(key(index), capacity));
    }
    assert_eq!(backlog.len(), SESSIONS);

    for index in 0..SESSIONS {
        assert!(!backlog.enqueue_recheck(key(index), capacity));
    }
    assert_eq!(backlog.len(), SESSIONS);

    let mut popped = 0;
    while backlog.pop_next().is_some() {
        popped += 1;
    }
    assert_eq!(popped, SESSIONS);
    assert_eq!(backlog.len(), 0);
}

/// The tick itself notices that it comes late (LOSS-12). Which clock says so
/// is in `a_pause_shows_on_either_clock`.
#[tokio::test]
async fn a_late_tick_counts_as_a_pause() {
    let mut actor = actor_with_sessions(3);
    let pauses = |actor: &RelayActor| {
        let load = &actor.actor_load;
        (
            load.pauses.load(Ordering::Relaxed),
            load.longest_pause_millis.load(Ordering::Relaxed),
        )
    };
    actor.tick().await;
    actor.tick().await;
    assert_eq!(pauses(&actor), (0, 0));
    for (stood_still, longest) in [(12, 12_000), (7, 12_000), (3, 12_000)] {
        let ago = std::time::Duration::from_millis(stood_still * 1_000 + 500);
        let before = (Instant::now() - ago, Utc::now() - ago);
        assert_eq!(actor.pause_watch.tick(before.0, before.1), None);
        actor.tick().await;
        let millis = pauses(&actor).1;
        assert!((longest..longest + 1_000).contains(&millis), "{millis}");
    }
    assert_eq!(pauses(&actor).0, 2, "3 s is no pause");
}

/// After the relay stood still, leases that ended must not hold up the ones
/// that still run (LOSS-12).
#[tokio::test]
async fn after_a_pause_the_leases_that_still_run_get_every_turn() {
    const ENDED: usize = 200;
    const RUNNING: usize = MAX_MAINTENANCE_AUTHORITY_IN_FLIGHT + 36;
    let mut actor = actor_with_sessions(ENDED + RUNNING);
    let (now, lease) = (Instant::now(), actor.options.owner_lease);
    let second = std::time::Duration::from_secs(1);
    let mut epoch = Vec::new();
    for index in 0..ENDED + RUNNING {
        let age = if index < ENDED {
            lease + second
        } else {
            lease - 2 * second
        };
        let session = actor.sessions.get_mut(&key(index).scope()).unwrap();
        session.last_lease_renewal = now - age;
        epoch.push(MaintenanceEpochKey {
            last_lease_renewal: now - age,
            ..epoch_key(index)
        });
    }
    actor.start_maintenance_epoch(epoch);
    let asked: Vec<_> = (0..ENDED + RUNNING)
        .filter(|index| {
            let session = &actor.sessions[&key(*index).scope()];
            session.lease_maintenance.is_in_flight()
        })
        .collect();
    assert_eq!(asked.len(), MAX_MAINTENANCE_AUTHORITY_IN_FLIGHT);
    assert!(asked.iter().all(|index| *index >= ENDED), "{asked:?}");
}
