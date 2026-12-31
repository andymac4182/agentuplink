#![cfg(feature = "redis")]

use bytes::Bytes;
use mesh_test_support::redis_process::RedisProcess;
use meshmallow_coordination::{
    AcquireOutcome, BackendErrorKind, BackendOperation, HolderAdvertisements, LeaseBackend,
    LeaseKey, LeaseToken, MAX_TTL, MAX_VALUE_BYTES, MutationOutcome, OperationCertainty,
    PublishedOutcome, redis::RedisBackend,
};
use redis_transport::{Request, SharedConfig, Value, share_verified};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::{sleep, timeout},
};

async fn backend(address: SocketAddr) -> RedisBackend {
    let stream = TcpStream::connect(address).await.unwrap();
    let shared = share_verified(stream, SharedConfig::default());
    RedisBackend::new(shared)
}

fn key(name: &str) -> LeaseKey {
    LeaseKey::new("redis-coordination-test", name).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local redis-server binary"]
async fn one_hundred_independent_clients_choose_one_singleflight_origin() {
    let redis = RedisProcess::start_ephemeral().expect("start disposable loopback Redis");
    let key = key("one-origin");
    let origin_count = Arc::new(AtomicUsize::new(0));
    let mut callers = JoinSet::new();

    for _ in 0..100 {
        let client = backend(redis.address()).await;
        let key = key.clone();
        let origin_count = origin_count.clone();
        callers.spawn(async move {
            let token = LeaseToken::new();
            let result = client.acquire(&key, token, Duration::from_secs(10)).await;
            if matches!(result, Ok(AcquireOutcome::Acquired(_))) {
                origin_count.fetch_add(1, Ordering::SeqCst);
            }
            result
        });
    }

    let mut acquired = 0;
    let mut busy = 0;
    let mut winner = None;
    let mut observed = Vec::new();
    while let Some(result) = callers.join_next().await {
        match result.unwrap().unwrap() {
            AcquireOutcome::Acquired(lease) => {
                acquired += 1;
                winner = Some(lease);
            }
            AcquireOutcome::Busy(holder) => {
                busy += 1;
                assert!(holder.expires_in <= Duration::from_secs(10));
                observed.push(holder);
            }
        }
    }

    assert_eq!(acquired, 1);
    assert_eq!(busy, 99);
    assert_eq!(origin_count.load(Ordering::SeqCst), 1);
    let winner = winner.expect("one caller acquired the lease");
    for holder in observed {
        assert_eq!(holder.token, winner.token);
        assert_eq!(holder.generation, winner.generation);
    }
    let observer = backend(redis.address()).await;
    let holder = observer.holder_advertisement(&key).await.unwrap().unwrap();
    assert_eq!(holder.token, winner.token);
    assert_eq!(holder.generation, winner.generation);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a local redis-server binary"]
async fn expired_and_replaced_owners_are_fenced_and_completion_is_atomic() {
    let redis = RedisProcess::start_ephemeral().expect("start disposable loopback Redis");
    let key = key("replacement");
    let first_client = backend(redis.address()).await;
    let second_client = backend(redis.address()).await;
    let first = match first_client
        .acquire(&key, LeaseToken::new(), Duration::from_millis(80))
        .await
        .unwrap()
    {
        AcquireOutcome::Acquired(lease) => lease,
        AcquireOutcome::Busy(_) => panic!("first owner should acquire an empty key"),
    };
    assert_eq!(
        first_client
            .holder_advertisement(&key)
            .await
            .unwrap()
            .unwrap()
            .generation,
        first.generation
    );

    sleep(Duration::from_millis(110)).await;
    assert!(
        first_client
            .holder_advertisement(&key)
            .await
            .unwrap()
            .is_none()
    );
    let second = match second_client
        .acquire(&key, LeaseToken::new(), Duration::from_secs(2))
        .await
        .unwrap()
    {
        AcquireOutcome::Acquired(lease) => lease,
        AcquireOutcome::Busy(_) => panic!("expired owner must not block replacement"),
    };
    assert_eq!(second.generation, first.generation + 1);

    assert_eq!(
        first_client
            .renew(&first, Duration::from_secs(2))
            .await
            .unwrap(),
        MutationOutcome::NotOwner
    );
    assert_eq!(
        first_client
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
        first_client.release(&first).await.unwrap(),
        MutationOutcome::NotOwner
    );
    let holder = first_client
        .holder_advertisement(&key)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(holder.token, second.token);
    assert_eq!(holder.generation, second.generation);

    assert_eq!(
        second_client
            .publish(
                &second,
                PublishedOutcome::Failure(Bytes::from_static(b"origin failed")),
                Duration::from_millis(160),
            )
            .await
            .unwrap(),
        MutationOutcome::Applied
    );
    assert!(second_client.read_published(&key).await.unwrap().is_some());
    assert_eq!(
        second_client.release(&second).await.unwrap(),
        MutationOutcome::Applied
    );
    assert!(
        second_client
            .holder_advertisement(&key)
            .await
            .unwrap()
            .is_none()
    );
    let published = second_client.read_published(&key).await.unwrap().unwrap();
    assert_eq!(published.token, second.token);
    assert_eq!(published.generation, second.generation);
    assert_eq!(
        published.outcome,
        PublishedOutcome::Failure(Bytes::from_static(b"origin failed"))
    );
    assert!(published.expires_in <= Duration::from_millis(160));

    sleep(Duration::from_millis(180)).await;
    assert!(second_client.read_published(&key).await.unwrap().is_none());
    let third = match first_client
        .acquire(&key, LeaseToken::new(), Duration::from_secs(2))
        .await
        .unwrap()
    {
        AcquireOutcome::Acquired(lease) => lease,
        AcquireOutcome::Busy(_) => panic!("released owner must permit a new lease"),
    };
    assert_eq!(third.generation, second.generation + 1);

    assert_eq!(
        second_client
            .complete(
                &second,
                PublishedOutcome::Failure(Bytes::from_static(b"stale completion")),
                Duration::from_secs(1),
            )
            .await
            .unwrap(),
        MutationOutcome::NotOwner
    );
    assert_eq!(
        first_client
            .complete(
                &third,
                PublishedOutcome::Success(Bytes::from_static(b"completed")),
                Duration::from_secs(1),
            )
            .await
            .unwrap(),
        MutationOutcome::Applied
    );
    assert!(
        first_client
            .holder_advertisement(&key)
            .await
            .unwrap()
            .is_none()
    );
    let published = first_client.read_published(&key).await.unwrap().unwrap();
    assert_eq!(published.token, third.token);
    assert_eq!(published.generation, third.generation);
    assert_eq!(
        published.outcome,
        PublishedOutcome::Success(Bytes::from_static(b"completed"))
    );

    let other_key = LeaseKey::new("redis-coordination-test", "different-object").unwrap();
    let fourth = match first_client
        .acquire(&other_key, LeaseToken::new(), Duration::from_secs(1))
        .await
        .unwrap()
    {
        AcquireOutcome::Acquired(lease) => lease,
        AcquireOutcome::Busy(_) => panic!("separate object should have its own owner"),
    };
    assert_eq!(fourth.generation, third.generation + 1);
    assert_eq!(
        first_client
            .renew(&fourth, Duration::from_millis(500))
            .await
            .unwrap(),
        MutationOutcome::Applied
    );
    sleep(Duration::from_millis(100)).await;
    assert_eq!(
        first_client
            .holder_advertisement(&other_key)
            .await
            .unwrap()
            .unwrap()
            .token,
        fourth.token
    );
    assert_eq!(
        first_client.release(&fourth).await.unwrap(),
        MutationOutcome::Applied
    );
}

#[tokio::test]
#[ignore = "requires a local redis-server binary"]
async fn input_and_expiry_limits_fail_before_dispatch() {
    let redis = RedisProcess::start_ephemeral().expect("start disposable loopback Redis");
    let client = backend(redis.address()).await;
    let key = key("limits");
    for ttl in [
        Duration::ZERO,
        Duration::from_micros(999),
        MAX_TTL + Duration::from_millis(1),
    ] {
        let error = client
            .acquire(&key, LeaseToken::new(), ttl)
            .await
            .unwrap_err();
        assert_eq!(error.operation, BackendOperation::Acquire);
        assert_eq!(error.certainty, OperationCertainty::NotApplied);
        assert_eq!(error.kind, BackendErrorKind::InvalidTtl);
    }

    let lease = match client
        .acquire(&key, LeaseToken::new(), Duration::from_secs(1))
        .await
        .unwrap()
    {
        AcquireOutcome::Acquired(lease) => lease,
        AcquireOutcome::Busy(_) => panic!("limits key should be clear"),
    };
    let oversized = Bytes::from(vec![0x7f; MAX_VALUE_BYTES + 1]);
    let error = client
        .publish(
            &lease,
            PublishedOutcome::Success(oversized),
            Duration::from_secs(1),
        )
        .await
        .unwrap_err();
    assert_eq!(error.operation, BackendOperation::Publish);
    assert_eq!(error.certainty, OperationCertainty::NotApplied);
    assert_eq!(error.kind, BackendErrorKind::OversizedValue);
}

#[tokio::test]
#[ignore = "requires a local redis-server binary"]
async fn long_scoped_holder_advertisements_expire_and_withdraw_conditionally() {
    let redis = RedisProcess::start_ephemeral().expect("start disposable loopback Redis");
    let backend = Arc::new(backend(redis.address()).await);
    let advertisements = HolderAdvertisements::new(backend.clone());
    let object = LeaseKey::new("s".repeat(128), "n".repeat(512)).unwrap();
    let holder = LeaseToken::new();

    let lease = match advertisements
        .advertise(&object, holder, Duration::from_millis(150))
        .await
        .unwrap()
    {
        meshmallow_coordination::AdvertisementAcquireOutcome::Created(lease) => lease,
        meshmallow_coordination::AdvertisementAcquireOutcome::AlreadyActive(_) => {
            panic!("first holder advertisement should be created")
        }
    };
    let current = advertisements.read(&object, holder).await.unwrap().unwrap();
    assert_eq!(current.token, lease.token);
    assert_eq!(current.generation, lease.generation);
    assert!(current.expires_in <= Duration::from_millis(150));
    assert!(matches!(
        advertisements
            .advertise(&object, holder, Duration::from_millis(150))
            .await
            .unwrap(),
        meshmallow_coordination::AdvertisementAcquireOutcome::AlreadyActive(_)
    ));

    assert_eq!(
        advertisements.withdraw(&lease).await.unwrap(),
        MutationOutcome::Applied
    );
    assert!(
        advertisements
            .read(&object, holder)
            .await
            .unwrap()
            .is_none()
    );
    sleep(Duration::from_millis(170)).await;
    assert!(
        advertisements
            .read(&object, holder)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
#[ignore = "requires a local redis-server binary"]
async fn stale_holder_renewal_and_withdrawal_leave_redis_replacement_intact() {
    let redis = RedisProcess::start_ephemeral().expect("start disposable loopback Redis");
    let backend = Arc::new(backend(redis.address()).await);
    let advertisements = HolderAdvertisements::new(backend);
    let object = key("stale-holder-replacement");
    let holder = LeaseToken::new();

    let stale = match advertisements
        .advertise(&object, holder, Duration::from_millis(80))
        .await
        .unwrap()
    {
        meshmallow_coordination::AdvertisementAcquireOutcome::Created(lease) => lease,
        meshmallow_coordination::AdvertisementAcquireOutcome::AlreadyActive(_) => {
            panic!("first Redis holder advertisement should be created")
        }
    };
    sleep(Duration::from_millis(110)).await;
    let replacement = match advertisements
        .advertise(&object, holder, Duration::from_millis(500))
        .await
        .unwrap()
    {
        meshmallow_coordination::AdvertisementAcquireOutcome::Created(lease) => lease,
        meshmallow_coordination::AdvertisementAcquireOutcome::AlreadyActive(_) => {
            panic!("expired Redis holder should be replaced")
        }
    };
    assert!(replacement.generation > stale.generation);
    assert_eq!(
        advertisements
            .renew(&stale, Duration::from_millis(500))
            .await
            .unwrap(),
        MutationOutcome::NotOwner
    );
    assert_eq!(
        advertisements.withdraw(&stale).await.unwrap(),
        MutationOutcome::NotOwner
    );
    let current = advertisements
        .read(&object, holder)
        .await
        .unwrap()
        .expect("replacement remains current");
    assert_eq!(current.generation, replacement.generation);
    assert_eq!(
        advertisements
            .renew(&replacement, Duration::from_millis(500))
            .await
            .unwrap(),
        MutationOutcome::Applied
    );
    assert!(
        advertisements
            .read(&object, holder)
            .await
            .unwrap()
            .expect("current owner remains advertised")
            .expires_in
            <= Duration::from_millis(500)
    );
}

#[tokio::test]
#[ignore = "requires a local redis-server binary"]
async fn namespace_generation_counter_stays_durable_and_exact_above_two_to_the_53() {
    let redis = RedisProcess::start_ephemeral().expect("start disposable loopback Redis");
    let namespace = b"redis-coordination-test";
    let mut counter = b"mesh-coordination\x01G".to_vec();
    counter.extend_from_slice(&(namespace.len() as u16).to_be_bytes());
    counter.extend_from_slice(namespace);
    let stream = TcpStream::connect(redis.address()).await.unwrap();
    let shared = share_verified(stream, SharedConfig::default());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    assert!(matches!(
        shared
            .run(
                Request::new("SET")
                    .arg(counter.as_slice())
                    .arg("9007199254740992"),
                deadline,
            )
            .await
            .unwrap()
            .value(),
        Value::Status(b"OK")
    ));

    let client = backend(redis.address()).await;
    let key = key("large-generation");
    let lease = match client
        .acquire(&key, LeaseToken::new(), Duration::from_secs(1))
        .await
        .unwrap()
    {
        AcquireOutcome::Acquired(lease) => lease,
        AcquireOutcome::Busy(_) => panic!("large-generation key should be empty"),
    };
    assert_eq!(lease.generation, 9_007_199_254_740_993);
    assert!(matches!(
        shared
            .run(Request::new("PTTL").arg(counter.as_slice()), deadline)
            .await
            .unwrap()
            .value(),
        Value::Integer(-1)
    ));
    assert_eq!(
        client.release(&lease).await.unwrap(),
        MutationOutcome::Applied
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a local redis-server binary"]
async fn dropped_redis_reply_reports_unknown_without_replaying_the_acquire() {
    let redis = RedisProcess::start_ephemeral().expect("start disposable loopback Redis");
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_address = proxy_listener.local_addr().unwrap();
    let redis_address = redis.address();
    let proxy = tokio::spawn(async move {
        let (client, _) = proxy_listener.accept().await.unwrap();
        timeout(
            Duration::from_secs(3),
            discard_one_reply(client, redis_address),
        )
        .await
        .expect("proxy finished the Redis command");
    });

    let client = backend(proxy_address).await;
    let key = key("lost-reply");
    let token = LeaseToken::new();
    let error = client
        .acquire(&key, token, Duration::from_secs(2))
        .await
        .unwrap_err();
    assert_eq!(error.operation, BackendOperation::Acquire);
    assert_eq!(error.certainty, OperationCertainty::Unknown);
    assert_eq!(error.kind, BackendErrorKind::Unavailable);
    proxy.await.unwrap();

    let observer = backend(redis.address()).await;
    let holder = observer.holder_advertisement(&key).await.unwrap().unwrap();
    assert_eq!(holder.token, token);
    assert_eq!(holder.generation, 1);
}

async fn discard_one_reply(mut client: TcpStream, redis_address: SocketAddr) {
    let mut reader = BufReader::new(&mut client);
    let mut request = Vec::new();
    let count = std::str::from_utf8(
        read_resp_line(&mut reader, &mut request)
            .await
            .strip_prefix(b"*")
            .unwrap(),
    )
    .unwrap()
    .parse::<usize>()
    .unwrap();
    for _ in 0..count {
        let length = std::str::from_utf8(
            read_resp_line(&mut reader, &mut request)
                .await
                .strip_prefix(b"$")
                .unwrap(),
        )
        .unwrap()
        .parse::<usize>()
        .unwrap();
        let mut body = vec![0; length + 2];
        reader.read_exact(&mut body).await.unwrap();
        request.extend_from_slice(&body);
    }
    drop(reader);

    let mut redis = TcpStream::connect(redis_address).await.unwrap();
    redis.write_all(&request).await.unwrap();
    let mut response = [0; 25];
    redis.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"*2\r\n$8\r\nACQUIRED\r\n$1\r\n1\r\n");
}

async fn read_resp_line<R>(reader: &mut R, request: &mut Vec<u8>) -> Vec<u8>
where
    R: tokio::io::AsyncBufRead + Unpin,
{
    let mut line = Vec::new();
    reader.read_until(b'\n', &mut line).await.unwrap();
    assert!(line.ends_with(b"\r\n"));
    request.extend_from_slice(&line);
    line.truncate(line.len() - 2);
    line
}
