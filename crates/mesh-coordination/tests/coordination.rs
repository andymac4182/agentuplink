use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use meshmallow_coordination::{
    AcquireOutcome, AdvertisementAcquireOutcome, HolderAdvertisements, InMemoryBackend,
    LeaseBackend, LeaseKey, LeaseToken, MAX_VALUE_BYTES, MutationOutcome, PublishedOutcome,
    Singleflight, SingleflightConfig,
};
use tokio::sync::oneshot;
use tokio::time::{advance, sleep};

fn key(name: &str) -> LeaseKey {
    LeaseKey::new("tenant-a", name).expect("test key is valid")
}

#[tokio::test]
async fn one_origin_serves_one_hundred_callers_across_instances() {
    let backend = Arc::new(InMemoryBackend::new(256).expect("runtime is active"));
    let first = Arc::new(
        Singleflight::new(backend.clone(), SingleflightConfig::default())
            .expect("default config is valid"),
    );
    let second = Arc::new(
        Singleflight::new(backend, SingleflightConfig::default()).expect("default config is valid"),
    );
    let origin_calls = Arc::new(AtomicUsize::new(0));
    let key = key("shared-expensive-operation");
    let mut callers = Vec::with_capacity(100);

    for index in 0..100 {
        let coordinator = if index % 2 == 0 {
            first.clone()
        } else {
            second.clone()
        };
        let origin_calls = origin_calls.clone();
        let key = key.clone();
        callers.push(tokio::spawn(async move {
            coordinator
                .run(key, move || async move {
                    origin_calls.fetch_add(1, Ordering::SeqCst);
                    sleep(Duration::from_millis(40)).await;
                    PublishedOutcome::Success(Bytes::from_static(b"shared-result"))
                })
                .await
                .expect("singleflight succeeds")
        }));
    }

    for caller in callers {
        let result = caller.await.expect("caller task succeeds");
        assert_eq!(
            result.outcome,
            PublishedOutcome::Success(Bytes::from_static(b"shared-result"))
        );
        assert!(result.cleanup_error.is_none());
    }
    assert_eq!(origin_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn expired_owner_is_fenced_and_new_owner_recovers() {
    let backend = InMemoryBackend::new(8).expect("runtime is active");
    let key = key("crash-recovery");
    let first_token = LeaseToken::new();
    let first = match backend
        .acquire(&key, first_token, Duration::from_millis(10))
        .await
        .expect("acquire succeeds")
    {
        AcquireOutcome::Acquired(lease) => lease,
        AcquireOutcome::Busy(_) => panic!("first owner should acquire"),
    };

    advance(Duration::from_millis(11)).await;
    let second = match backend
        .acquire(&key, LeaseToken::new(), Duration::from_millis(20))
        .await
        .expect("recovery acquire succeeds")
    {
        AcquireOutcome::Acquired(lease) => lease,
        AcquireOutcome::Busy(_) => panic!("expired owner must not block recovery"),
    };
    assert!(second.generation > first.generation);
    assert_eq!(
        backend.renew(&first, Duration::from_secs(1)).await.unwrap(),
        MutationOutcome::NotOwner
    );
    assert_eq!(
        backend
            .publish(
                &first,
                PublishedOutcome::Success(Bytes::from_static(b"stale")),
                Duration::from_secs(1),
            )
            .await
            .unwrap(),
        MutationOutcome::NotOwner
    );
    assert_eq!(
        backend
            .complete(
                &first,
                PublishedOutcome::Success(Bytes::from_static(b"stale-complete")),
                Duration::from_secs(1),
            )
            .await
            .unwrap(),
        MutationOutcome::NotOwner
    );
    assert_eq!(
        backend.release(&first).await.unwrap(),
        MutationOutcome::NotOwner
    );
    let holder = backend
        .holder_advertisement(&key)
        .await
        .expect("holder read succeeds")
        .expect("new owner remains advertised");
    assert_eq!(holder.token, second.token);
    assert_eq!(holder.generation, second.generation);
}

#[tokio::test(start_paused = true)]
async fn holder_advertisements_expire_per_holder_and_old_withdrawal_is_safe() {
    let backend = Arc::new(InMemoryBackend::new(16).expect("runtime is active"));
    let advertisements = HolderAdvertisements::new(backend);
    let object = key("route-set");
    let first_holder = LeaseToken::new();
    let second_holder = LeaseToken::new();
    let first = match advertisements
        .advertise(&object, first_holder, Duration::from_millis(5))
        .await
        .unwrap()
    {
        AdvertisementAcquireOutcome::Created(lease) => lease,
        AdvertisementAcquireOutcome::AlreadyActive(_) => panic!("first ad should be new"),
    };
    let _second = match advertisements
        .advertise(&object, second_holder, Duration::from_millis(20))
        .await
        .unwrap()
    {
        AdvertisementAcquireOutcome::Created(lease) => lease,
        AdvertisementAcquireOutcome::AlreadyActive(_) => panic!("second holder is distinct"),
    };

    advance(Duration::from_millis(6)).await;
    let replacement = match advertisements
        .advertise(&object, first_holder, Duration::from_millis(20))
        .await
        .unwrap()
    {
        AdvertisementAcquireOutcome::Created(lease) => lease,
        AdvertisementAcquireOutcome::AlreadyActive(_) => panic!("expired ad should be replaced"),
    };
    assert!(replacement.generation > first.generation);
    assert!(replacement.key.is_internal());
    assert!(LeaseKey::new("__mesh_coordination_internal_v1/private", "x").is_err());
    assert_eq!(
        advertisements
            .read(replacement.key(), first_holder)
            .await
            .unwrap_err()
            .kind,
        meshmallow_coordination::BackendErrorKind::InvalidKey
    );
    assert_eq!(
        advertisements
            .renew(&first, Duration::from_millis(20))
            .await
            .unwrap(),
        MutationOutcome::NotOwner
    );
    assert_eq!(
        advertisements.withdraw(&first).await.unwrap(),
        MutationOutcome::NotOwner
    );
    assert_eq!(
        advertisements
            .renew(&replacement, Duration::from_millis(20))
            .await
            .unwrap(),
        MutationOutcome::Applied
    );
    assert_eq!(
        advertisements
            .read(&object, first_holder)
            .await
            .unwrap()
            .expect("replacement remains")
            .generation,
        replacement.generation
    );
    assert!(
        advertisements
            .read(&object, second_holder)
            .await
            .unwrap()
            .is_some()
    );

    advance(Duration::from_millis(21)).await;
    assert!(
        advertisements
            .read(&object, first_holder)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        advertisements
            .read(&object, second_holder)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn cancellation_of_pending_leader_releases_lease_and_origin_slot() {
    let backend = Arc::new(InMemoryBackend::new(8).expect("runtime is active"));
    let coordinator = Arc::new(
        Singleflight::new(
            backend.clone(),
            SingleflightConfig {
                max_active_origins: 1,
                ..SingleflightConfig::default()
            },
        )
        .expect("default config is valid"),
    );
    let key_value = key("cancelled-caller");
    let (started_tx, started_rx) = oneshot::channel();
    let (finish_tx, finish_rx) = oneshot::channel();
    let task_coordinator = coordinator.clone();
    let task_key = key_value.clone();
    let task = tokio::spawn(async move {
        task_coordinator
            .run(task_key, move || async move {
                let _ = started_tx.send(());
                let _ = finish_rx.await;
                PublishedOutcome::Success(Bytes::from_static(b"completed"))
            })
            .await
    });

    started_rx.await.expect("origin started");
    task.abort();
    assert!(
        task.await
            .expect_err("caller task was cancelled")
            .is_cancelled()
    );
    assert!(
        finish_tx.send(()).is_err(),
        "cancelled origin future was dropped"
    );

    for _ in 0..20 {
        if backend
            .holder_advertisement(&key_value)
            .await
            .unwrap()
            .is_none()
        {
            break;
        }
        sleep(Duration::from_millis(5)).await;
    }
    assert!(
        backend
            .holder_advertisement(&key_value)
            .await
            .unwrap()
            .is_none()
    );

    let origin_calls = Arc::new(AtomicUsize::new(0));
    let count = origin_calls.clone();
    let result = coordinator
        .run(key_value.clone(), move || async move {
            count.fetch_add(1, Ordering::SeqCst);
            PublishedOutcome::Success(Bytes::from_static(b"recovered"))
        })
        .await
        .expect("a replacement origin runs after cancellation");
    assert_eq!(origin_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        result.outcome,
        PublishedOutcome::Success(Bytes::from_static(b"recovered"))
    );
    assert!(backend.read_published(&key_value).await.unwrap().is_some());
}

#[tokio::test]
async fn bounded_publication_compacts_slices_and_rejects_oversized_values() {
    let backend = InMemoryBackend::new(8).expect("runtime is active");
    let key = key("bounded-payload");
    let lease = match backend
        .acquire(&key, LeaseToken::new(), Duration::from_secs(2))
        .await
        .unwrap()
    {
        AcquireOutcome::Acquired(lease) => lease,
        AcquireOutcome::Busy(_) => panic!("first owner should acquire"),
    };
    let error = backend
        .complete(
            &lease,
            PublishedOutcome::Success(Bytes::from(vec![b'x'; MAX_VALUE_BYTES + 1])),
            Duration::from_secs(1),
        )
        .await
        .unwrap_err();
    assert_eq!(
        error.kind,
        meshmallow_coordination::BackendErrorKind::OversizedValue
    );
    assert_eq!(
        error.certainty,
        meshmallow_coordination::OperationCertainty::NotApplied
    );
    assert_eq!(
        backend
            .holder_advertisement(&key)
            .await
            .unwrap()
            .unwrap()
            .token,
        lease.token
    );

    let large_backing = Bytes::from(vec![b'y'; MAX_VALUE_BYTES * 4]);
    let slice = large_backing.slice(100..100 + MAX_VALUE_BYTES);
    let original_pointer = slice.as_ptr();
    assert_eq!(
        backend
            .complete(
                &lease,
                PublishedOutcome::Success(slice),
                Duration::from_secs(1),
            )
            .await
            .unwrap(),
        MutationOutcome::Applied
    );
    let published = backend.read_published(&key).await.unwrap().unwrap();
    assert_eq!(published.outcome.payload().len(), MAX_VALUE_BYTES);
    assert_ne!(published.outcome.payload().as_ptr(), original_pointer);
}

#[tokio::test(start_paused = true)]
async fn bounded_memory_capacity_recovers_without_reusing_generation() {
    let backend = InMemoryBackend::new(1).expect("runtime is active");
    let first_key = key("first-key");
    let second_key = key("second-key");
    let first = match backend
        .acquire(&first_key, LeaseToken::new(), Duration::from_millis(5))
        .await
        .unwrap()
    {
        AcquireOutcome::Acquired(lease) => lease,
        AcquireOutcome::Busy(_) => panic!("first owner should acquire"),
    };
    assert_eq!(
        backend
            .acquire(&second_key, LeaseToken::new(), Duration::from_millis(5))
            .await
            .unwrap_err()
            .kind,
        meshmallow_coordination::BackendErrorKind::Capacity
    );

    advance(Duration::from_millis(6)).await;
    let recovered = match backend
        .acquire(&second_key, LeaseToken::new(), Duration::from_millis(5))
        .await
        .unwrap()
    {
        AcquireOutcome::Acquired(lease) => lease,
        AcquireOutcome::Busy(_) => panic!("expired record should free capacity"),
    };
    assert!(recovered.generation > first.generation);
}

#[tokio::test]
async fn singleflight_renews_a_slow_origin_before_another_caller_arrives() {
    let backend = Arc::new(InMemoryBackend::new(8).expect("runtime is active"));
    let config = SingleflightConfig {
        lease_ttl: Duration::from_millis(120),
        publication_ttl: Duration::from_secs(1),
        renew_interval: Duration::from_millis(20),
        poll_interval: Duration::from_millis(5),
        backend_timeout: Duration::from_millis(10),
        origin_timeout: Duration::from_secs(1),
        max_active_origins: 2,
    };
    let coordinator = Arc::new(Singleflight::new(backend, config).unwrap());
    let key = key("long-origin");
    let calls = Arc::new(AtomicUsize::new(0));
    let first_coordinator = coordinator.clone();
    let first_calls = calls.clone();
    let first_key = key.clone();
    let first = tokio::spawn(async move {
        first_coordinator
            .run(first_key, move || async move {
                first_calls.fetch_add(1, Ordering::SeqCst);
                sleep(Duration::from_millis(300)).await;
                PublishedOutcome::Success(Bytes::from_static(b"renewed"))
            })
            .await
    });

    sleep(Duration::from_millis(180)).await;
    let second_calls = calls.clone();
    let second = coordinator
        .run(key, move || async move {
            second_calls.fetch_add(1, Ordering::SeqCst);
            PublishedOutcome::Success(Bytes::from_static(b"wrong"))
        })
        .await
        .unwrap();
    let first = first.await.unwrap().unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        second.outcome,
        PublishedOutcome::Success(Bytes::from_static(b"renewed"))
    );
    assert_eq!(first.outcome, second.outcome);
}

#[tokio::test]
async fn successful_acquire_rechecks_publication_before_starting_origin() {
    let backend = Arc::new(InMemoryBackend::new(8).expect("runtime is active"));
    let key = key("recheck-after-acquire");
    let old = match backend
        .acquire(&key, LeaseToken::new(), Duration::from_secs(1))
        .await
        .unwrap()
    {
        AcquireOutcome::Acquired(lease) => lease,
        AcquireOutcome::Busy(_) => panic!("test owner should acquire"),
    };
    backend
        .complete(
            &old,
            PublishedOutcome::Success(Bytes::from_static(b"prior-result")),
            Duration::from_secs(2),
        )
        .await
        .unwrap();

    let coordinator = Singleflight::new(backend.clone(), SingleflightConfig::default()).unwrap();
    let origin_calls = Arc::new(AtomicUsize::new(0));
    let count = origin_calls.clone();
    let result = coordinator
        .run(key, move || async move {
            count.fetch_add(1, Ordering::SeqCst);
            PublishedOutcome::Success(Bytes::from_static(b"wrong"))
        })
        .await
        .unwrap();
    assert_eq!(
        result.outcome,
        PublishedOutcome::Success(Bytes::from_static(b"prior-result"))
    );
    assert_eq!(origin_calls.load(Ordering::SeqCst), 0);
}
