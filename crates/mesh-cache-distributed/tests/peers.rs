use std::{
    future::pending,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use meshmallow_cache_distributed::{
    peers::{PeerScheduler, Placement, SchedulerConfig, SchedulerConfigError},
    read::{ReadError, ReadTimeout},
};
use tokio::time::Instant;

fn scheduler_config() -> SchedulerConfig {
    SchedulerConfig {
        max_attempts: 3,
        max_concurrency: 2,
        max_candidates: 16,
        hedge_min: Duration::from_millis(10),
        hedge_max: Duration::from_millis(100),
        backoff_base: Duration::from_millis(50),
        backoff_max: Duration::from_secs(1),
        health_slots: 16,
    }
}

fn id(name: &str) -> Vec<u8> {
    name.as_bytes().to_vec()
}

#[test]
fn placement_is_deterministic_distinct_and_replication_bounded() {
    let placement = Placement::new(4, 0x1234).unwrap();
    let mut peers: Vec<_> = (0..32)
        .map(|number| id(&format!("peer-{number}")))
        .collect();
    peers.push(id("peer-4"));
    let forward = placement.select(b"key-1", peers.iter().cloned());
    let reverse = placement.select(b"key-1", peers.iter().rev().cloned());
    assert_eq!(forward, reverse);
    assert_eq!(forward.len(), 4);
    for (index, peer) in forward.iter().enumerate() {
        assert!(!forward[..index].contains(peer));
    }
    let eight = placement.select_count(b"key-1", peers.iter().cloned(), 8);
    assert_eq!(eight.len(), 8);
    assert_eq!(&eight[..4], forward.as_slice());
    assert!(
        placement
            .select_count(b"key-1", peers.iter().cloned(), 0)
            .is_empty()
    );
    assert_eq!(placement.select(b"key-1", [id("only")]), [id("only")]);
    assert_eq!(
        Placement::new(0, 1).err().unwrap(),
        meshmallow_cache_distributed::peers::PlacementError::ReplicationOutOfRange
    );
    assert_eq!(
        Placement::new(65, 1).err().unwrap(),
        meshmallow_cache_distributed::peers::PlacementError::ReplicationOutOfRange
    );
}

#[tokio::test(start_paused = true)]
async fn one_attempt_rotates_reads_across_equivalent_holders() {
    let config = SchedulerConfig {
        max_attempts: 1,
        max_concurrency: 1,
        ..scheduler_config()
    };
    let scheduler = PeerScheduler::new(config).unwrap();
    let counts = Arc::new([
        AtomicUsize::new(0),
        AtomicUsize::new(0),
        AtomicUsize::new(0),
    ]);
    for _ in 0..9 {
        let counts = counts.clone();
        let hit = scheduler
            .read(
                [id("a"), id("b"), id("c")],
                Instant::now() + Duration::from_secs(1),
                move |peer| {
                    let counts = counts.clone();
                    async move {
                        counts[usize::from(peer[0] - b'a')].fetch_add(1, Ordering::SeqCst);
                        Ok::<_, ()>(Some(peer))
                    }
                },
                |_| true,
                |_, error| panic!("unexpected read error: {error:?}"),
            )
            .await
            .unwrap();
        assert!(hit.is_some());
    }
    assert_eq!(
        counts
            .iter()
            .map(|count| count.load(Ordering::SeqCst))
            .collect::<Vec<_>>(),
        [3, 3, 3]
    );
}

#[tokio::test(start_paused = true)]
async fn duplicate_slow_peer_does_not_hide_a_healthy_replica() {
    let scheduler = PeerScheduler::new(scheduler_config()).unwrap();
    let slow = id("slow");
    let healthy = id("healthy");
    let hit = scheduler
        .read(
            [slow.clone(), slow, healthy.clone()],
            Instant::now() + Duration::from_secs(1),
            move |peer| async move {
                if peer.as_slice() == b"slow" {
                    pending::<Result<Option<Vec<u8>>, ()>>().await
                } else {
                    Ok(Some(peer))
                }
            },
            |value| value.as_slice() == b"healthy",
            |_, error| panic!("unexpected read error: {error:?}"),
        )
        .await
        .unwrap();
    assert_eq!(hit, Some(healthy));
}

#[tokio::test(start_paused = true)]
async fn corrupt_replica_is_rejected_and_next_verified_replica_wins() {
    let scheduler = PeerScheduler::new(scheduler_config()).unwrap();
    let failures = Arc::new(AtomicUsize::new(0));
    let reported = failures.clone();
    let hit = scheduler
        .read(
            [id("corrupt"), id("good")],
            Instant::now() + Duration::from_secs(1),
            |peer| async move { Ok::<_, ()>(Some(peer)) },
            |value| value.as_slice() == b"good",
            move |_, error| {
                assert!(matches!(error, ReadError::Rejected));
                reported.fetch_add(1, Ordering::SeqCst);
            },
        )
        .await
        .unwrap();
    assert_eq!(hit, Some(id("good")));
    assert_eq!(failures.load(Ordering::SeqCst), 1);
    assert_eq!(scheduler.health_snapshot(b"corrupt").unwrap().failures, 1);
}

#[tokio::test(start_paused = true)]
async fn failure_backoff_skips_peer_until_expiry_then_allows_it_again() {
    let scheduler = PeerScheduler::new(SchedulerConfig {
        max_attempts: 1,
        max_concurrency: 1,
        ..scheduler_config()
    })
    .unwrap();
    let calls = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
    let first_calls = calls.clone();
    let result = scheduler
        .read(
            [id("bad"), id("good")],
            Instant::now() + Duration::from_secs(1),
            move |peer| {
                let calls = first_calls.clone();
                async move {
                    if peer.as_slice() == b"bad" {
                        calls[0].fetch_add(1, Ordering::SeqCst);
                        Err::<Option<Vec<u8>>, _>("offline")
                    } else {
                        calls[1].fetch_add(1, Ordering::SeqCst);
                        Ok(Some(peer))
                    }
                }
            },
            |_| true,
            |_, error| assert!(matches!(error, ReadError::Peer("offline"))),
        )
        .await
        .unwrap();
    assert_eq!(result, None);
    let health = scheduler.health_snapshot(b"bad").unwrap();
    assert_eq!(health.failures, 1);
    assert!(health.backoff_remaining >= Duration::from_millis(50));

    let skipped = scheduler
        .read(
            [id("bad"), id("good")],
            Instant::now() + Duration::from_secs(1),
            |peer| async move { Ok::<_, ()>(Some(peer)) },
            |_| true,
            |_, error| panic!("unexpected read error: {error:?}"),
        )
        .await
        .unwrap();
    assert_eq!(skipped, Some(id("good")));
    assert_eq!(calls[0].load(Ordering::SeqCst), 1);

    tokio::time::advance(Duration::from_secs(1)).await;
    let retried = scheduler
        .read(
            [id("bad")],
            Instant::now() + Duration::from_secs(1),
            |peer| async move { Ok::<_, ()>(Some(peer)) },
            |_| true,
            |_, error| panic!("unexpected read error: {error:?}"),
        )
        .await
        .unwrap();
    assert_eq!(retried, Some(id("bad")));
    assert_eq!(scheduler.health_snapshot(b"bad").unwrap().failures, 0);
}

#[tokio::test(start_paused = true)]
async fn retained_health_state_never_exceeds_configured_slots() {
    let scheduler = PeerScheduler::new(SchedulerConfig {
        max_attempts: 1,
        max_concurrency: 1,
        health_slots: 1,
        ..scheduler_config()
    })
    .unwrap();
    for peer in [id("first"), id("second"), id("third")] {
        let result = scheduler
            .read(
                [peer],
                Instant::now() + Duration::from_secs(1),
                |_| async { Err::<Option<u8>, _>("offline") },
                |_| true,
                |_, error| assert!(matches!(error, ReadError::Peer("offline"))),
            )
            .await;
        assert_eq!(result.unwrap(), None);
    }
    assert_eq!(scheduler.tracked_peers(), 1);
}

#[tokio::test(start_paused = true)]
async fn observed_latency_adjusts_hedge_within_configured_bounds() {
    let scheduler = PeerScheduler::new(SchedulerConfig {
        max_attempts: 1,
        max_concurrency: 1,
        hedge_min: Duration::from_millis(2),
        hedge_max: Duration::from_millis(100),
        ..scheduler_config()
    })
    .unwrap();
    assert_eq!(scheduler.hedge_after(), Duration::from_millis(2));
    let result = scheduler
        .read(
            [id("slow")],
            Instant::now() + Duration::from_secs(1),
            |_| async {
                tokio::time::sleep(Duration::from_millis(40)).await;
                Ok::<Option<u8>, ()>(None)
            },
            |_: &u8| true,
            |_, error| panic!("unexpected read error: {error:?}"),
        )
        .await
        .unwrap();
    assert_eq!(result, None);
    assert!(scheduler.hedge_after() >= Duration::from_millis(25));
    assert!(scheduler.hedge_after() <= Duration::from_millis(100));
}

struct Live(Arc<AtomicUsize>);

impl Live {
    fn new(live: &Arc<AtomicUsize>) -> Self {
        live.fetch_add(1, Ordering::SeqCst);
        Self(live.clone())
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[tokio::test(start_paused = true)]
async fn verified_hit_cancels_loser_and_releases_its_request_resource() {
    let scheduler = PeerScheduler::new(scheduler_config()).unwrap();
    let live = Arc::new(AtomicUsize::new(0));
    let request_live = live.clone();
    let hit = scheduler
        .read(
            [id("stall"), id("hit")],
            Instant::now() + Duration::from_secs(1),
            move |peer| {
                let live = request_live.clone();
                async move {
                    if peer.as_slice() == b"stall" {
                        let _resource = Live::new(&live);
                        pending::<Result<Option<u8>, ()>>().await
                    } else {
                        Ok(Some(7))
                    }
                }
            },
            |value| *value == 7,
            |_, error| panic!("unexpected read error: {error:?}"),
        )
        .await
        .unwrap();
    assert_eq!(hit, Some(7));
    assert_eq!(scheduler.health_snapshot(b"stall").unwrap().failures, 1);
    for _ in 0..8 {
        if live.load(Ordering::SeqCst) == 0 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(live.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn deadline_and_concurrency_bound_cancel_stalled_requests() {
    let scheduler = PeerScheduler::new(SchedulerConfig {
        max_attempts: 8,
        max_concurrency: 2,
        max_candidates: 8,
        ..scheduler_config()
    })
    .unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let started = calls.clone();
    let deadline = Instant::now() + Duration::from_millis(25);
    let result = scheduler
        .read(
            (0..8).map(|n| id(&format!("peer-{n}"))),
            deadline,
            move |_| {
                let started = started.clone();
                async move {
                    started.fetch_add(1, Ordering::SeqCst);
                    pending::<Result<Option<u8>, ()>>().await
                }
            },
            |_| true,
            |_, error| panic!("unexpected read error: {error:?}"),
        )
        .await;
    assert_eq!(result, Err(ReadTimeout));
    assert!(calls.load(Ordering::SeqCst) <= 2);
}

#[test]
fn scheduler_rejects_invalid_and_unbounded_configuration() {
    assert_eq!(
        PeerScheduler::new(SchedulerConfig {
            max_attempts: 0,
            ..scheduler_config()
        })
        .err()
        .unwrap(),
        SchedulerConfigError::AttemptsOutOfRange
    );
    assert_eq!(
        PeerScheduler::new(SchedulerConfig {
            max_concurrency: 3,
            max_attempts: 2,
            ..scheduler_config()
        })
        .err()
        .unwrap(),
        SchedulerConfigError::ConcurrencyOutOfRange
    );
    assert_eq!(
        PeerScheduler::new(SchedulerConfig {
            hedge_max: Duration::MAX,
            ..scheduler_config()
        })
        .err()
        .unwrap(),
        SchedulerConfigError::InvalidDurations
    );
}
