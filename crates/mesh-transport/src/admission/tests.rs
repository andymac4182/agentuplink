use super::*;
use tokio::time::{Duration, advance};

fn directory(
    peer: AdmissionLimits,
    global: AdmissionLimits,
    max_peers: usize,
) -> AdmissionBudgetDirectory<String> {
    AdmissionBudgetDirectory::new(peer, global, max_peers).unwrap()
}

const fn limits(
    connections: usize,
    streams: usize,
    queued: usize,
    bytes: usize,
) -> AdmissionLimits {
    AdmissionLimits::new(connections, streams, queued, bytes)
}

#[test]
fn one_peer_can_replace_within_its_cap_while_another_stays_live_until_global_full() {
    let directory = directory(limits(2, 4, 4, 32), limits(3, 6, 6, 48), 4);
    let a = directory.budget_for("peer-a".to_owned()).unwrap();
    let b = directory.budget_for("peer-b".to_owned()).unwrap();
    let a0 = a.try_reserve(AdmissionResource::Connections, 1).unwrap();
    let a1 = a.try_reserve(AdmissionResource::Connections, 1).unwrap();
    let b0 = b.try_reserve(AdmissionResource::Connections, 1).unwrap();
    assert!(matches!(
        a.try_reserve(AdmissionResource::Connections, 1),
        Err(AdmissionError::BudgetExceeded {
            scope: AdmissionScope::Peer,
            ..
        })
    ));

    // A replacement cannot overlap a still-live predecessor when the
    // peer is at its cap. Once that predecessor has fully left (including
    // any drain), the replacement is admitted without disturbing peer B.
    drop(a0);
    let replacement = a.try_reserve(AdmissionResource::Connections, 1).unwrap();
    assert!(matches!(
        b.try_reserve(AdmissionResource::Connections, 1),
        Err(AdmissionError::BudgetExceeded {
            scope: AdmissionScope::Global,
            ..
        })
    ));
    let usage = b.usage();
    assert_eq!(usage.peer.connections.used, 1);
    // B held a provisional second slot until the global check refused.
    // Its current count rolls back, while its high-water mark records both.
    assert_eq!(usage.peer.connections.high_water, 2);
    assert_eq!(usage.peer.connections.limit_hits, 0);
    assert_eq!(usage.global.connections.limit_hits, 1);
    assert_eq!(a.usage().peer.connections.limit_hits, 1);
    assert_eq!(usage.global.connections.used, 3);
    assert_eq!(usage.global.connections.high_water, 3);
    drop((a1, replacement, b0));
    assert_eq!(directory.global_usage().connections.used, 0);
}

#[test]
fn global_handshake_reservation_binds_to_one_authenticated_peer_without_a_gap() {
    let directory = directory(limits(1, 2, 2, 8), limits(2, 4, 4, 16), 2);
    let a = directory.budget_for("peer-a".to_owned()).unwrap();
    let b = directory.budget_for("peer-b".to_owned()).unwrap();

    let handshake = directory
        .try_reserve_global(AdmissionResource::Connections, 1)
        .unwrap();
    assert_eq!(a.usage().peer.connections.used, 0);
    assert_eq!(directory.global_usage().connections.used, 1);
    let a_connection = a.bind_global_reservation(handshake).unwrap();

    assert_eq!(a.usage().peer.connections.used, 1);
    assert_eq!(a.usage().global.connections.used, 1);
    assert_eq!(a.usage().peer.connections.high_water, 1);
    assert_eq!(a.usage().global.connections.high_water, 1);
    let b_connection = directory
        .try_reserve_global(AdmissionResource::Connections, 1)
        .unwrap();
    let b_connection = b.bind_global_reservation(b_connection).unwrap();
    assert_eq!(b.usage().global.connections.used, 2);
    assert!(matches!(
        directory.try_reserve_global(AdmissionResource::Connections, 1),
        Err(AdmissionError::BudgetExceeded {
            resource: AdmissionResource::Connections,
            scope: AdmissionScope::Global,
            observed: 3,
            maximum: 2,
        })
    ));

    drop((a_connection, b_connection));
    assert_eq!(directory.global_usage().connections.used, 0);
}

#[test]
fn inbound_replacement_keeps_the_draining_connection_charged_until_it_ends() {
    let directory = directory(limits(2, 4, 4, 32), limits(3, 6, 6, 48), 3);
    let peer = directory.budget_for("relay-a".to_owned()).unwrap();
    let old_global = directory
        .try_reserve_global(AdmissionResource::Connections, 1)
        .unwrap();
    let old = peer.bind_global_reservation(old_global).unwrap();
    let replacement_global = directory
        .try_reserve_global(AdmissionResource::Connections, 1)
        .unwrap();
    let replacement = peer.bind_global_reservation(replacement_global).unwrap();

    assert_eq!(peer.usage().peer.connections.used, 2);
    assert_eq!(peer.usage().global.connections.used, 2);
    assert!(matches!(
        directory
            .try_reserve_global(AdmissionResource::Connections, 1)
            .and_then(|reservation| peer.bind_global_reservation(reservation)),
        Err(AdmissionError::BudgetExceeded {
            resource: AdmissionResource::Connections,
            scope: AdmissionScope::Peer,
            ..
        })
    ));
    drop(old);
    let next_global = directory
        .try_reserve_global(AdmissionResource::Connections, 1)
        .unwrap();
    let next = peer.bind_global_reservation(next_global).unwrap();
    assert_eq!(peer.usage().peer.connections.used, 2);
    assert_eq!(peer.usage().global.connections.used, 2);
    drop((replacement, next));
    assert_eq!(directory.global_usage().connections.used, 0);
}

#[test]
fn failed_peer_binding_releases_the_pre_auth_global_handshake_charge() {
    let directory = directory(limits(1, 2, 2, 8), limits(2, 4, 4, 16), 2);
    let a = directory.budget_for("peer-a".to_owned()).unwrap();
    let held = a.try_reserve(AdmissionResource::Connections, 1).unwrap();
    let handshake = directory
        .try_reserve_global(AdmissionResource::Connections, 1)
        .unwrap();

    assert!(matches!(
        a.bind_global_reservation(handshake),
        Err(AdmissionError::BudgetExceeded {
            resource: AdmissionResource::Connections,
            scope: AdmissionScope::Peer,
            observed: 2,
            maximum: 1,
        })
    ));
    assert_eq!(a.usage().peer.connections.used, 1);
    assert_eq!(directory.global_usage().connections.used, 1);
    drop(held);
    assert_eq!(directory.global_usage().connections.used, 0);
}

#[test]
fn a_global_handshake_cannot_be_bound_to_a_different_directory() {
    let first = directory(limits(1, 2, 2, 8), limits(2, 4, 4, 16), 2);
    let second = directory(limits(1, 2, 2, 8), limits(2, 4, 4, 16), 2);
    let budget = second.budget_for("peer-a".to_owned()).unwrap();
    let handshake = first
        .try_reserve_global(AdmissionResource::Connections, 1)
        .unwrap();

    assert!(matches!(
        budget.bind_global_reservation(handshake),
        Err(AdmissionError::ReservationMismatch {
            resource: AdmissionResource::Connections,
        })
    ));
    assert_eq!(first.global_usage().connections.used, 0);
    assert_eq!(second.global_usage().connections.used, 0);
}

#[tokio::test(start_paused = true)]
async fn fast_reservations_and_try_only_refusals_do_not_allocate_wait_lists() {
    let directory = directory(limits(1, 1, 1, 1), limits(1, 1, 1, 1), 1);
    let budget = directory.budget_for("peer".into()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let resource = AdmissionResource::Connections;
    let handshake = directory
        .reserve_global_until(resource, 1, deadline)
        .await
        .unwrap();
    assert!(directory.try_reserve_global(resource, 1).is_err());
    drop(handshake);
    let held = budget.reserve_until(resource, 1, deadline).await.unwrap();
    assert!(budget.try_reserve(resource, 1).is_err());
    drop(held);
    for scope in [&budget.scope.peer, budget.scope.global.as_ref()] {
        let counter = scope.counter(resource);
        assert!(counter.changed.get().is_none());
        assert_eq!(counter.usage().used, 0);
        assert_eq!(counter.usage().limit_hits, 1);
    }
}

#[tokio::test(start_paused = true)]
async fn release_before_first_registration_is_seen_without_a_second_release() {
    let counter = Counter::new(4);
    let resource = AdmissionResource::ChargedBytes;
    let scope = AdmissionScope::Peer;
    counter.reserve(4, resource, scope).unwrap();
    assert!(counter.reserve(3, resource, scope).is_err());
    // Force a release between the failed reservation and the first wait.
    counter.release(3);
    let start = Instant::now();
    counter
        .wait_for_capacity(3, resource, scope, start + Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(Instant::now(), start);
    counter.reserve(3, resource, scope).unwrap();
    assert_eq!(counter.usage().limit_hits, 1);
    counter.release(4);
}

#[tokio::test(start_paused = true)]
async fn one_release_wakes_all_waiters_whose_charges_fit() {
    let directory = directory(limits(1, 1, 1, 4), limits(1, 1, 1, 4), 1);
    let budget = directory.budget_for("peer".to_owned()).unwrap();
    let resource = AdmissionResource::ChargedBytes;
    let held = budget.try_reserve(resource, 4).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    // A biased first poll queues both waiters before releasing the four bytes.
    let (small, large, ()) = tokio::join!(
        biased;
        budget.reserve_until(resource, 1, deadline),
        budget.reserve_until(resource, 3, deadline),
        async {
            assert_eq!(budget.usage().peer.charged_bytes.limit_hits, 2);
            assert!(budget.scope.peer.counter(resource).changed.get().is_some());
            assert!(budget.scope.global.counter(resource).changed.get().is_none());
            drop(held);
        },
    );
    let permits = (small.unwrap(), large.unwrap());
    assert_eq!(budget.usage().global.charged_bytes.used, 4);
    drop(permits);
    assert_eq!(budget.usage().global.charged_bytes.used, 0);
}

#[tokio::test(start_paused = true)]
async fn switching_from_peer_to_global_wait_keeps_the_original_deadline() {
    let directory = directory(limits(1, 1, 1, 1), limits(1, 1, 1, 1), 2);
    let a = directory.budget_for("a".into()).unwrap();
    let b = directory.budget_for("b".into()).unwrap();
    let resource = AdmissionResource::ActiveStreams;
    let held = a.try_reserve(resource, 1).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut waiting = std::pin::pin!(a.reserve_until(resource, 1, deadline));
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(waiting.as_mut().poll(&mut cx).is_pending());
    assert_eq!(a.usage().peer.active_streams.limit_hits, 1);
    advance(Duration::from_secs(1)).await;
    drop(held);
    // Another peer takes the global place before a can retry.
    let other = b.try_reserve(resource, 1).unwrap();
    assert!(waiting.as_mut().poll(&mut cx).is_pending());
    assert_eq!(a.usage().global.active_streams.limit_hits, 1);
    assert_eq!(a.usage().peer.active_streams.used, 0);
    assert!(matches!(
        waiting.await,
        Err(AdmissionError::Deadline {
            scope: AdmissionScope::Global,
            ..
        })
    ));
    assert!(Instant::now() < deadline + Duration::from_millis(100));
    drop(other);
    assert_eq!(directory.global_usage().active_streams.used, 0);
}

#[tokio::test(start_paused = true)]
async fn global_handshake_wait_uses_the_absolute_deadline_and_wakes_on_reclamation() {
    let directory = Arc::new(directory(limits(1, 2, 2, 8), limits(1, 4, 4, 16), 1));
    let held = directory
        .try_reserve_global(AdmissionResource::Connections, 1)
        .unwrap();
    let waiting_directory = directory.clone();
    let waiting = tokio::spawn(async move {
        waiting_directory
            .reserve_global_until(
                AdmissionResource::Connections,
                1,
                Instant::now() + Duration::from_secs(2),
            )
            .await
    });
    tokio::task::yield_now().await;
    assert!(!waiting.is_finished());
    advance(Duration::from_secs(1)).await;
    drop(held);
    let admitted = waiting.await.unwrap().unwrap();
    assert_eq!(directory.global_usage().connections.used, 1);
    drop(admitted);

    let held = directory
        .try_reserve_global(AdmissionResource::Connections, 1)
        .unwrap();
    let waiting_directory = directory.clone();
    let waiting = tokio::spawn(async move {
        waiting_directory
            .reserve_global_until(
                AdmissionResource::Connections,
                1,
                Instant::now() + Duration::from_secs(2),
            )
            .await
    });
    tokio::task::yield_now().await;
    advance(Duration::from_secs(2)).await;
    assert!(matches!(
        waiting.await.unwrap(),
        Err(AdmissionError::Deadline {
            resource: AdmissionResource::Connections,
            scope: AdmissionScope::Global,
        })
    ));
    drop(held);
    assert_eq!(directory.global_usage().connections.used, 0);
}

#[tokio::test]
async fn aborting_a_connection_task_reclaims_its_admission_reservations() {
    let directory = Arc::new(directory(limits(1, 1, 1, 8), limits(1, 1, 1, 8), 1));
    let budget = directory.budget_for("peer-a".to_owned()).unwrap();
    let task_directory = Arc::clone(&directory);
    let task_budget = budget.clone();
    let task = tokio::spawn(async move {
        let handshake = task_directory
            .try_reserve_global(AdmissionResource::Connections, 1)
            .unwrap();
        let _connection = task_budget.bind_global_reservation(handshake).unwrap();
        let _stream = task_budget
            .try_reserve(AdmissionResource::ActiveStreams, 1)
            .unwrap();
        std::future::pending::<()>().await;
    });
    tokio::task::yield_now().await;
    assert_eq!(budget.usage().peer.connections.used, 1);
    assert_eq!(budget.usage().peer.active_streams.used, 1);
    assert_eq!(directory.global_usage().connections.used, 1);
    assert_eq!(directory.global_usage().active_streams.used, 1);

    task.abort();
    let _ = task.await;
    assert_eq!(budget.usage().peer.connections.used, 0);
    assert_eq!(budget.usage().peer.active_streams.used, 0);
    assert_eq!(directory.global_usage().connections.used, 0);
    assert_eq!(directory.global_usage().active_streams.used, 0);
}

#[tokio::test(start_paused = true)]
async fn reserve_wait_uses_one_deadline_and_returns_the_blocking_scope() {
    let directory = directory(limits(1, 1, 1, 1), limits(1, 1, 1, 1), 1);
    let budget = directory.budget_for("peer".to_owned()).unwrap();
    assert!(matches!(
        budget
            .reserve_until(
                AdmissionResource::Connections,
                2,
                Instant::now() + Duration::from_secs(2),
            )
            .await,
        Err(AdmissionError::BudgetExceeded {
            resource: AdmissionResource::Connections,
            scope: AdmissionScope::Peer,
            observed: 2,
            maximum: 1,
        })
    ));
    let held = budget
        .try_reserve(AdmissionResource::Connections, 1)
        .unwrap();
    let waiting_budget = budget.clone();
    let waiting = tokio::spawn(async move {
        waiting_budget
            .reserve_until(
                AdmissionResource::Connections,
                1,
                Instant::now() + Duration::from_secs(2),
            )
            .await
    });
    tokio::task::yield_now().await;
    assert!(!waiting.is_finished());
    advance(Duration::from_secs(1)).await;
    drop(held);
    assert!(waiting.await.unwrap().is_ok());

    let held = budget
        .try_reserve(AdmissionResource::Connections, 1)
        .unwrap();
    let waiting_budget = budget.clone();
    let waiting = tokio::spawn(async move {
        waiting_budget
            .reserve_until(
                AdmissionResource::Connections,
                1,
                Instant::now() + Duration::from_secs(2),
            )
            .await
    });
    tokio::task::yield_now().await;
    assert!(!waiting.is_finished());
    advance(Duration::from_secs(2)).await;
    assert!(matches!(
        waiting.await.unwrap(),
        Err(AdmissionError::Deadline {
            resource: AdmissionResource::Connections,
            scope: AdmissionScope::Peer,
        })
    ));
    drop(held);
}

#[tokio::test(start_paused = true)]
async fn cancellation_after_a_partial_pair_attempt_leaves_no_peer_reservation() {
    let directory = directory(limits(2, 2, 2, 2), limits(1, 2, 2, 2), 2);
    let a = directory.budget_for("peer-a".to_owned()).unwrap();
    let b = directory.budget_for("peer-b".to_owned()).unwrap();
    let global = b.try_reserve(AdmissionResource::Connections, 1).unwrap();
    assert!(matches!(
        a.try_reserve(AdmissionResource::Connections, 1),
        Err(AdmissionError::BudgetExceeded {
            scope: AdmissionScope::Global,
            ..
        })
    ));
    assert_eq!(a.usage().peer.connections.used, 0);
    let waiting_budget = a.clone();
    let waiting = tokio::spawn(async move {
        waiting_budget
            .reserve_until(
                AdmissionResource::Connections,
                1,
                Instant::now() + Duration::from_secs(30),
            )
            .await
    });
    tokio::task::yield_now().await;
    assert_eq!(a.usage().peer.connections.used, 0);
    waiting.abort();
    let _ = waiting.await;
    assert_eq!(a.usage().peer.connections.used, 0);
    assert_eq!(a.usage().global.connections.used, 1);
    drop(global);
}

#[tokio::test]
async fn cancelled_queued_work_returns_both_scope_slots() {
    let directory = directory(limits(1, 1, 1, 1), limits(1, 1, 1, 1), 1);
    let budget = directory.budget_for("peer".to_owned()).unwrap();
    let queued = budget
        .try_reserve(AdmissionResource::QueuedWork, 1)
        .unwrap();
    let task = tokio::spawn(async move {
        let _queued = queued;
        std::future::pending::<()>().await;
    });
    tokio::task::yield_now().await;
    assert_eq!(budget.usage().peer.queued_work.used, 1);
    assert_eq!(directory.global_usage().queued_work.used, 1);
    task.abort();
    let _ = task.await;
    assert_eq!(budget.usage().peer.queued_work.used, 0);
    assert_eq!(directory.global_usage().queued_work.used, 0);
}

#[test]
fn live_directory_entries_are_bounded_and_retained_work_keeps_its_peer_scope() {
    let directory = directory(limits(1, 1, 1, 4), limits(2, 2, 2, 8), 1);
    let first = directory.budget_for("peer-a".to_owned()).unwrap();
    let bytes = first.shared_byte_budget();
    drop(first);
    assert_eq!(directory.live_peer_count(), 1);
    assert!(matches!(
        directory.budget_for("peer-b".to_owned()),
        Err(AdmissionError::DirectoryFull { maximum: 1 })
    ));
    drop(bytes);
    assert!(directory.budget_for("peer-b".to_owned()).is_ok());
}

#[tokio::test(start_paused = true)]
async fn final_retained_body_release_wakes_both_byte_wait_scopes() {
    for same_peer in [true, false] {
        let directory = directory(limits(1, 1, 1, 4), limits(2, 2, 2, 4), 2);
        let first = directory.budget_for("first".to_owned()).unwrap();
        let waiting = if same_peer {
            first.clone()
        } else {
            directory.budget_for("other".to_owned()).unwrap()
        };
        let body = mesh_http::BodyBudget::new_with_shared_bytes(
            Arc::default(),
            8,
            8,
            8,
            Some(first.shared_byte_budget()),
        );
        let chunk = body.receive(bytes::Bytes::from_static(b"held")).unwrap();
        let retained = chunk.clone();
        drop((body, chunk));

        let queued = waiting.clone();
        let waiter = tokio::spawn(async move {
            queued
                .reserve_until(
                    AdmissionResource::ChargedBytes,
                    4,
                    Instant::now() + Duration::from_secs(60),
                )
                .await
        });
        tokio::task::yield_now().await;
        let usage = waiting.usage();
        assert_eq!(usage.peer.charged_bytes.limit_hits, usize::from(same_peer));
        assert_eq!(
            usage.global.charged_bytes.limit_hits,
            usize::from(!same_peer)
        );
        assert!(!waiter.is_finished());

        drop(retained);
        let permit = tokio::time::timeout(Duration::from_millis(1), waiter)
            .await
            .expect("the final byte release must wake a blocked reservation")
            .unwrap()
            .unwrap();
        assert_eq!(waiting.usage().global.charged_bytes.used, 4);
        drop(permit);
        assert_eq!(waiting.usage().global.charged_bytes.used, 0);
        assert_eq!(waiting.usage().peer.charged_bytes.used, 0);
    }
}

#[test]
fn concurrent_first_lookups_share_one_live_scope() {
    let directory = directory(limits(1, 1, 1, 4), limits(8, 8, 8, 32), 1);
    let ready = std::sync::Barrier::new(8);
    let admitted = std::thread::scope(|workers| {
        let attempts = (0..8)
            .map(|_| {
                workers.spawn(|| {
                    ready.wait();
                    directory
                        .budget_for("peer".to_owned())
                        .unwrap()
                        .try_reserve(AdmissionResource::Connections, 1)
                })
            })
            .collect::<Vec<_>>();
        attempts
            .into_iter()
            .map(|task| task.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(admitted.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(directory.live_peer_count(), 1);
    assert_eq!(directory.global_usage().connections.used, 1);
    drop(admitted);
    assert_eq!(directory.live_peer_count(), 0);
}

#[test]
fn filling_the_directory_shares_untouched_buckets_and_reclaims_across_buckets() {
    const COUNT: usize = 4096;
    let directory = directory(
        limits(1, 1, 1, 8),
        limits(COUNT, COUNT, COUNT, COUNT),
        COUNT,
    );
    let mut held: Vec<_> = (0..COUNT - 1)
        .map(|n| directory.budget_for(n.to_string()).unwrap())
        .collect();
    let before = directory.peers.load_full();
    let last = directory.budget_for("last".to_owned()).unwrap();
    let after = directory.peers.load_full();
    assert_eq!(after.entries, COUNT);
    assert_eq!(directory.live_peer_count(), COUNT);
    assert!(after.buckets.len() > 1);
    let changed = before
        .buckets
        .iter()
        .zip(&after.buckets)
        .filter(|(left, right)| !Arc::ptr_eq(left, right))
        .count();
    assert_eq!(changed, 1, "one admission must not copy unrelated buckets");
    let key = "replacement".to_owned();
    let bucket = directory.hash.hash_one(&key) as usize % after.buckets.len();
    let victim: usize = after
        .buckets
        .iter()
        .enumerate()
        .filter(|(n, _)| *n != bucket)
        .flat_map(|(_, entries)| entries.keys())
        .find_map(|key| key.parse().ok())
        .unwrap();
    assert!(matches!(
        directory.budget_for(key.clone()),
        Err(AdmissionError::DirectoryFull { maximum: COUNT })
    ));
    drop(held.swap_remove(victim));
    let replacement = directory.budget_for(key).unwrap();
    assert_eq!(directory.live_peer_count(), COUNT);
    assert_eq!(directory.peers.load().entries, COUNT);
    drop((held, last, replacement));
    assert_eq!(directory.live_peer_count(), 0);
}

#[test]
fn collisions_do_not_create_smaller_peer_quotas() {
    #[derive(Clone, PartialEq, Eq)]
    struct Colliding(usize);
    impl Hash for Colliding {
        fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
            0_u8.hash(state);
        }
    }
    let caps = limits(1, 1, 1, 4);
    let directory = AdmissionBudgetDirectory::new(caps, caps, 128).unwrap();
    let mut held: Vec<_> = (0..128)
        .map(|n| directory.budget_for(Colliding(n)).unwrap())
        .collect();
    assert!(matches!(
        directory.budget_for(Colliding(128)),
        Err(AdmissionError::DirectoryFull { maximum: 128 })
    ));
    drop(held.pop());
    let new = directory.budget_for(Colliding(128)).unwrap();
    assert!(Arc::ptr_eq(
        &new.scope,
        &directory.budget_for(Colliding(128)).unwrap().scope
    ));
    assert_eq!(directory.live_peer_count(), 128);
}

#[test]
fn simultaneous_distinct_peers_cannot_exceed_the_directory_limit() {
    let directory = directory(limits(1, 1, 1, 8), limits(66, 66, 66, 66), 66);
    let held: Vec<_> = (0..64)
        .map(|n| directory.budget_for(n.to_string()).unwrap())
        .collect();
    let ready = std::sync::Barrier::new(8);
    let attempts = std::thread::scope(|workers| {
        let jobs = (0..8)
            .map(|n| {
                let directory = &directory;
                let ready = &ready;
                workers.spawn(move || {
                    ready.wait();
                    directory.budget_for(format!("extra-{n}"))
                })
            })
            .collect::<Vec<_>>();
        jobs.into_iter()
            .map(|job| job.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(attempts.iter().filter(|r| r.is_ok()).count(), 2);
    assert_eq!(
        attempts
            .iter()
            .filter(|r| matches!(r, Err(AdmissionError::DirectoryFull { maximum: 66 })))
            .count(),
        6
    );
    assert_eq!(directory.live_peer_count(), 66);
    drop((attempts, held));
    assert_eq!(directory.live_peer_count(), 0);
}

#[test]
fn stream_byte_budgets_reuse_the_live_scope_allocation() {
    let directory = directory(limits(1, 1, 1, 8), limits(1, 1, 1, 8), 1);
    let peer = directory.budget_for("relay".into()).unwrap();
    let first = peer.shared_byte_budget();
    let second = peer.shared_byte_budget();
    assert_eq!(Arc::strong_count(&peer.scope), 3);
    drop((peer, first));
    let again = directory.budget_for("relay".into()).unwrap();
    assert_eq!(Arc::strong_count(&again.scope), 2);
    drop((second, again));
    assert_eq!(directory.live_peer_count(), 0);
}

#[test]
#[ignore = "release-mode host-scale peer registration and reservation timings"]
fn measure_twenty_thousand_live_peer_scopes() {
    const COUNT: usize = 20_000;
    let directory = directory(
        limits(2, 8, 8, 4096),
        limits(COUNT, COUNT, COUNT, COUNT),
        COUNT,
    );
    let started = std::time::Instant::now();
    let held: Vec<_> = (0..COUNT)
        .map(|n| directory.budget_for(format!("p{n}.bench.test")).unwrap())
        .collect();
    let setup = started.elapsed();
    assert_eq!(directory.live_peer_count(), COUNT);
    let started = std::time::Instant::now();
    for _ in 0..10 {
        for scope in &held {
            let stream = scope
                .try_reserve(AdmissionResource::ActiveStreams, 1)
                .unwrap();
            std::hint::black_box(stream.shared_byte_budget());
        }
    }
    let active = started.elapsed();
    assert_eq!(directory.global_usage().active_streams.used, 0);
    assert_eq!(directory.global_usage().active_streams.high_water, 1);
    let started = std::time::Instant::now();
    for _ in 0..10 {
        for budget in &held {
            let charge = budget
                .try_reserve(AdmissionResource::ChargedBytes, 1024)
                .unwrap();
            drop(std::hint::black_box(charge));
        }
    }
    let body = started.elapsed();
    assert_eq!(directory.global_usage().charged_bytes.used, 0);
    assert_eq!(directory.global_usage().charged_bytes.high_water, 1024);
    eprintln!(
        "live_peers={COUNT} setup_us={} reservations={} stream_and_bytes_us={} byte_charges_us={} peer_scope_bytes={}",
        setup.as_micros(),
        10 * COUNT,
        active.as_micros(),
        body.as_micros(),
        std::mem::size_of::<PeerScope>(),
    );
    drop(held);
    assert_eq!(directory.live_peer_count(), 0);
}
