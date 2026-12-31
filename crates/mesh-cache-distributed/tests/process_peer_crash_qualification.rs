//! Opt-in process qualification for an abruptly lost mesh cache peer.
//!
//! Run from the repository root with the pinned toolchain and `redis-server`
//! on `PATH`:
//!
//! ```text
//! cargo +1.100.1 test --locked -p mesh-cache-distributed \
//!   --features coordination,redis --test process_peer_crash_qualification -- \
//!   --ignored --exact abrupt_peer_process_crash_recovers_bounded_work --nocapture
//! ```
//!
//! The test starts a private loopback Redis, two disposable peer processes,
//! and one in-process healthy control peer. It holds a real Redis-backed
//! `Singleflight` lease during a partial verified transfer, kills that process
//! without a shutdown request, and checks lease and advertisement expiry before
//! starting a fresh process identity. It reports detection, stale-owner removal,
//! replacement checkout and successful recovery times. The replacement commits
//! once while its completion reply is deliberately lost; callers reconcile the
//! publication without repeating that mutation.
//!
//! Acceptance requires the forced child exit to be non-successful; a staged
//! prefix must be discarded and absent from the cache; the dead pooled link
//! must fail admission and a new checkout must reach the replacement; its lease
//! token and fencing generation must be fresh; both waiting callers must observe
//! the full verified object within their budgets without running a second
//! origin; the uncertain completion call count must stay at one; healthy peer
//! traffic must succeed before and after replacement; and child processes,
//! listeners, pooled permits and the private Redis port must be reaped.

use bytes::Bytes;
use mesh_coordination::{
    AcquireOutcome, AdvertisementAcquireOutcome, BackendError, BackendErrorKind, BackendFuture,
    BackendOperation, HolderAdvertisements, Lease, LeaseBackend, LeaseKey, LeaseToken,
    MutationOutcome, OperationCertainty, PublishedOutcome, Singleflight, SingleflightConfig,
    SingleflightError, redis::RedisBackend,
};
use mesh_test_support::redis_process::RedisProcess;
use mesh_transport::pool::{
    Admission, Checkout, Dial, Handle, IdleEviction, LinkKey, LinkUsage, Pool, PoolAdapter,
    PoolError, PoolLimits, PoolLink, Request,
};
use meshmallow_cache_distributed::{
    MemoryStore, Store,
    stream::{Verifier, VerifyError, verify_to_stage},
};
use redis_transport::{SharedConfig, share_verified};
use sha2::{Digest, Sha256};
use std::{
    error::Error,
    io::{self, BufRead, BufReader, Write},
    net::SocketAddr,
    pin::Pin,
    process::{Child, ChildStdout, Command, ExitStatus, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant as StdInstant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore, oneshot, watch},
    task::JoinHandle,
    time::{Instant, sleep, timeout, timeout_at},
};
use tokio_util::sync::CancellationToken;

const CHILD_MODE_ENV: &str = "AGENT_UPLINK_MESH_PEER_CHILD_MODE";
const REDIS_ADDRESS_ENV: &str = "AGENT_UPLINK_MESH_PEER_REDIS_ADDRESS";
const NAMESPACE: &str = "issue-357-process-crash";
const OBJECT_NAME: &str = "object-v1";
const OBJECT: &[u8] = b"issue-357-complete-object";
const PARTIAL: &[u8] = b"issue-357-";
const LEASE_TTL: Duration = Duration::from_millis(800);
const ADVERTISEMENT_TTL: Duration = Duration::from_millis(800);
const RENEW_INTERVAL: Duration = Duration::from_millis(150);
const BACKEND_TIMEOUT: Duration = Duration::from_millis(100);
const PUBLICATION_TTL: Duration = Duration::from_secs(5);
const ORIGIN_TIMEOUT: Duration = Duration::from_secs(8);
const CALLER_BUDGET: Duration = Duration::from_secs(4);
const CLEANUP_BUDGET: Duration = Duration::from_secs(3);

type TestError = Box<dyn Error + Send + Sync>;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "opt-in process qualification; requires redis-server on PATH"]
async fn abrupt_peer_process_crash_recovers_bounded_work() {
    timeout(Duration::from_secs(30), qualify_abrupt_crash())
        .await
        .expect("abrupt peer scenario exceeded the overall deadline");
}

async fn qualify_abrupt_crash() {
    let mut redis = RedisProcess::start_ephemeral().expect("start private loopback Redis");
    let backend = redis_backend(redis.address())
        .await
        .expect("connect to fixture Redis");
    let key = fixture_key().expect("valid fixture key");
    let advertisements = HolderAdvertisements::new(backend.clone());
    let mut healthy = HealthyPeer::start()
        .await
        .expect("start healthy control peer");
    let (stop_traffic, traffic) = healthy.start_traffic();
    let before_traffic = healthy.successes();

    let mut abandoned = PeerProcess::spawn("held", redis.address())
        .await
        .expect("start disposable lease owner");
    let old_address = abandoned.address;
    let active = abandoned
        .read_marker("MESH_OWNER_ACTIVE")
        .await
        .expect("old owner must publish its advertisement");
    let old_holder = wait_for_holder(&backend, &key, CLEANUP_BUDGET)
        .await
        .expect("old process must hold the fill lease");
    assert_eq!(
        active.trim(),
        format!(
            "MESH_OWNER_ACTIVE pid={} generation={}",
            abandoned.pid, old_holder.generation
        )
    );
    let old_advertisement =
        wait_for_advertisement(&advertisements, &key, old_holder.token, CLEANUP_BUDGET)
            .await
            .expect("old peer must advertise while its process is live");

    let route = Arc::new(AtomicUsize::new(old_address.port() as usize));
    let pool_permits = Arc::new(Semaphore::new(4));
    let pool = Pool::start(
        pool_limits(),
        Arc::clone(&pool_permits),
        CancellationToken::new(),
        ProcessPoolAdapter,
    )
    .expect("start the production mesh peer pool");
    let old_checkout = pool_checkout(&pool, Arc::clone(&route))
        .await
        .expect("checkout a pooled link to the old peer");
    let old_link = Arc::clone(old_checkout.handle.link());
    let old_stream_permit = Arc::clone(old_link.usage().streams())
        .acquire_owned()
        .await
        .expect("reserve one admitted peer stream");
    assert!(old_link.usage().try_admit_open());

    let cache = MemoryStore::new(8, 4, 64 * 1024).expect("create isolated cache");
    let stage_counts = Arc::new(StageCounts::default());
    let stage = TrackingStage::new(Arc::clone(&stage_counts));
    let transfer_address = old_address;
    let transfer_task = tokio::spawn(async move {
        let _handle: Handle<ProcessPoolLink> = old_checkout.handle;
        let _stream_permit = old_stream_permit;
        let mut transfer = TcpStream::connect(transfer_address).await?;
        transfer.write_all(b"G").await?;
        Ok::<_, io::Error>(
            verify_to_stage(
                transfer,
                stage,
                ObjectVerifier::new(OBJECT),
                OBJECT.len() as u64,
                OBJECT.len() as u64,
                Instant::now() + CALLER_BUDGET,
            )
            .await,
        )
    });
    wait_for_stage_bytes(&stage_counts, PARTIAL.len(), Duration::from_secs(1))
        .await
        .expect("partial transfer must reach its private stage before termination");
    let partial_stage_bytes = stage_counts.bytes_written.load(Ordering::SeqCst);
    assert_eq!(partial_stage_bytes, PARTIAL.len());

    let waiting_backend = backend.clone();
    let waiting_key = key.clone();
    let (waiting_started_tx, waiting_started_rx) = oneshot::channel();
    let waiting_caller = tokio::spawn(async move {
        wait_for_publication(
            waiting_backend,
            waiting_key,
            Instant::now() + CALLER_BUDGET,
            waiting_started_tx,
        )
        .await
    });
    timeout(Duration::from_millis(500), waiting_started_rx)
        .await
        .expect("awaiting caller must start its first authority read")
        .expect("awaiting caller dropped its barrier");
    assert!(
        backend
            .read_published(&key)
            .await
            .expect("read current publication")
            .is_none(),
        "a held or partial fill must not be published"
    );

    wait_for_counter(&healthy.successes, before_traffic + 1, CALLER_BUDGET)
        .await
        .expect("the independent control must complete a request before the crash");
    let traffic_before_crash = healthy.successes();
    let owner_at_crash = backend
        .holder_advertisement(&key)
        .await
        .expect("read live lease")
        .expect("lease must still be held at crash");
    assert_eq!(owner_at_crash.token, old_holder.token);
    let ad_at_crash = advertisements
        .read(&key, old_holder.token)
        .await
        .expect("read live holder")
        .expect("advertisement must still be live at crash");
    assert_eq!(ad_at_crash.token, old_advertisement.token);
    assert!(!waiting_caller.is_finished() && !transfer_task.is_finished());
    let killed_at = StdInstant::now();
    let (kill_elapsed, old_status) = abandoned
        .terminate_without_handshake()
        .expect("force-kill and reap old peer without a shutdown request");
    assert!(
        !old_status.success(),
        "abandoned peer must not exit cleanly"
    );
    let partial_result = timeout(CALLER_BUDGET, transfer_task)
        .await
        .expect("active transfer must return within its caller budget")
        .expect("active transfer task must join");
    wait_for_link_closed(&old_link, CALLER_BUDGET)
        .await
        .expect("pool link must observe the abrupt process exit");
    let detection = killed_at.elapsed();
    assert_eq!(
        old_link.usage().streams().available_permits(),
        pool_limits().max_streams_per_link
    );
    // Test actual checkout before changing the route or waiting for the
    // Redis lease to expire. Inspecting the link flag alone misses stale reuse.
    let rejected = pool_checkout(&pool, Arc::clone(&route)).await;
    assert!(
        matches!(rejected, Err(PoolError::LinkClosed)),
        "dead link was eligible for checkout"
    );
    let removal_from_checkout = killed_at.elapsed();
    assert!(removal_from_checkout < CALLER_BUDGET);
    assert!(
        matches!(
            partial_result,
            Ok(Err(VerifyError::Truncated | VerifyError::Io(_)))
        ),
        "the killed peer's transfer must fail with a truncated or interrupted read"
    );
    assert_eq!(stage_counts.discarded.load(Ordering::SeqCst), 1);
    assert_eq!(stage_counts.committed.load(Ordering::SeqCst), 0);
    assert!(
        cache
            .get(OBJECT_NAME.as_bytes())
            .await
            .expect("inspect cache after interrupted stage")
            .is_none(),
        "a partial stage must not be accepted into cache"
    );
    healthy
        .probe()
        .await
        .expect("unrelated peer must still answer after the crash");

    wait_until_owner_and_advertisement_expire(
        &backend,
        &advertisements,
        &key,
        old_holder.token,
        CLEANUP_BUDGET,
    )
    .await
    .expect("dead owner and its advertisement must expire");
    let removal = killed_at.elapsed();
    let healthy_during_expiry = healthy.successes().saturating_sub(traffic_before_crash);
    // Exclude the one explicit probe after the crash.
    assert!(
        healthy_during_expiry > 1,
        "background control traffic did not advance"
    );
    assert!(
        backend
            .read_published(&key)
            .await
            .expect("recheck publication after owner expiry")
            .is_none(),
        "the abandoned fill must not leave a stale publication"
    );

    let mut replacement = PeerProcess::spawn("replacement", redis.address())
        .await
        .expect("start replacement under a fresh process identity");
    assert_ne!(
        abandoned.pid, replacement.pid,
        "replacement must be a fresh process"
    );
    let active = replacement
        .read_marker("MESH_OWNER_ACTIVE")
        .await
        .expect("replacement must publish its advertisement");
    let new_holder = wait_for_holder(&backend, &key, CLEANUP_BUDGET)
        .await
        .expect("replacement must check out the expired fill lease");
    assert_ne!(
        new_holder.token, old_holder.token,
        "replacement token must be fresh"
    );
    assert!(
        new_holder.generation > old_holder.generation,
        "replacement must advance the fencing generation"
    );
    assert_eq!(
        active.trim(),
        format!(
            "MESH_OWNER_ACTIVE pid={} generation={}",
            replacement.pid, new_holder.generation
        )
    );
    let new_advertisement =
        wait_for_advertisement(&advertisements, &key, new_holder.token, CLEANUP_BUDGET)
            .await
            .expect("replacement advertisement must match the current owner");
    assert_ne!(new_advertisement.token, old_advertisement.token);
    route.store(replacement.address.port() as usize, Ordering::SeqCst);
    let replacement_checkout_result = pool_checkout(&pool, Arc::clone(&route))
        .await
        .expect("new checkout must remove the dead link and dial the replacement");
    assert!(
        !replacement_checkout_result.handle.link().is_closed(),
        "replacement checkout must return a live link"
    );
    assert!(
        !Arc::ptr_eq(&old_link, replacement_checkout_result.handle.link()),
        "new checkout must not return the dead pooled link"
    );
    let replacement_checkout = killed_at.elapsed();
    healthy
        .probe()
        .await
        .expect("unrelated peer must remain live during replacement checkout");

    let counted = Arc::new(CountedBackend::new(
        redis_backend(redis.address())
            .await
            .expect("open independent caller Redis connection"),
    ));
    let acquire_count = Arc::clone(&counted.acquire_calls);
    let caller_origin_calls = Arc::new(AtomicUsize::new(0));
    let caller_origin_count = Arc::clone(&caller_origin_calls);
    let caller = Singleflight::new(counted, singleflight_config())
        .expect("valid waiting caller configuration");
    let caller_key = key.clone();
    let follower = tokio::spawn(async move {
        caller
            .run(caller_key, move || async move {
                caller_origin_count.fetch_add(1, Ordering::SeqCst);
                PublishedOutcome::Failure(Bytes::from_static(b"unexpected caller origin"))
            })
            .await
    });
    wait_for_counter(&acquire_count, 1, Duration::from_secs(1))
        .await
        .expect("production Singleflight caller must attempt checkout");
    assert!(
        !follower.is_finished(),
        "caller should wait behind replacement lease"
    );

    let before_recovery_traffic = healthy.successes();
    let new_link = Arc::clone(replacement_checkout_result.handle.link());
    let new_stream_permit = Arc::clone(new_link.usage().streams())
        .acquire_owned()
        .await
        .expect("reserve one admitted replacement stream");
    assert!(new_link.usage().try_admit_open());
    let mut replacement_stream = TcpStream::connect(replacement.address)
        .await
        .expect("connect to fresh process");
    replacement_stream
        .write_all(b"G")
        .await
        .expect("request replacement transfer");
    let successful_stage = TrackingStage::new(Arc::clone(&stage_counts));
    let verified = timeout(
        CALLER_BUDGET,
        verify_to_stage(
            replacement_stream,
            successful_stage,
            ObjectVerifier::new(OBJECT),
            OBJECT.len() as u64,
            OBJECT.len() as u64,
            Instant::now() + CALLER_BUDGET,
        ),
    )
    .await
    .expect("replacement transfer must finish within the caller budget")
    .expect("replacement bytes must verify");
    commit_stage(&cache, OBJECT_NAME.as_bytes(), verified)
        .await
        .expect("commit only the complete verified stage");
    drop(new_stream_permit);
    drop(replacement_checkout_result);
    healthy
        .probe()
        .await
        .expect("unrelated peer must still answer after cache recovery");

    let waiting_result = timeout(CALLER_BUDGET, waiting_caller)
        .await
        .expect("pre-existing waiting caller must have a bounded result")
        .expect("waiting caller task must join")
        .expect("waiting caller must observe publication");
    assert!(matches!(
        waiting_result.outcome,
        PublishedOutcome::Success(ref value) if value.as_ref() == OBJECT
    ));
    let follower_result = timeout(CALLER_BUDGET, follower)
        .await
        .expect("Singleflight follower must have a bounded result")
        .expect("Singleflight follower task must join")
        .expect("Singleflight follower must observe publication");
    assert!(matches!(
        follower_result.outcome,
        PublishedOutcome::Success(ref value) if value.as_ref() == OBJECT
    ));
    assert_eq!(caller_origin_calls.load(Ordering::SeqCst), 0);
    let recovery = killed_at.elapsed();

    let completed = replacement
        .read_marker("MESH_COMPLETE_UNKNOWN")
        .await
        .expect("replacement must report the uncertain completion");
    assert_eq!(
        completed.trim(),
        format!("MESH_COMPLETE_UNKNOWN calls=1 pid={}", replacement.pid),
        "completion must stay ambiguous after exactly one attempt"
    );
    let replacement_status = replacement
        .wait_for_exit(CALLER_BUDGET)
        .await
        .expect("replacement child must exit and be reaped");
    assert!(replacement_status.success(), "replacement fixture failed");

    for token in [old_holder.token, new_holder.token] {
        assert!(
            advertisements
                .read(&key, token)
                .await
                .expect("recheck withdrawn advertisements")
                .is_none()
        );
    }
    assert_eq!(
        new_link.usage().streams().available_permits(),
        pool_limits().max_streams_per_link
    );
    let cached = cache
        .get(OBJECT_NAME.as_bytes())
        .await
        .expect("read complete cached object")
        .expect("verified replacement stage must be present");
    assert_eq!(cached.value.as_ref(), OBJECT);
    assert_eq!(stage_counts.committed.load(Ordering::SeqCst), 1);
    assert_eq!(stage_counts.discarded.load(Ordering::SeqCst), 1);

    wait_for_counter(
        &healthy.successes,
        before_recovery_traffic + 2,
        CALLER_BUDGET,
    )
    .await
    .expect("the independent control must advance after recovery");
    let _ = stop_traffic.send(());
    traffic.await.expect("healthy traffic task must join");
    let traffic_after_recovery = healthy.successes();
    assert!(traffic_before_crash > before_traffic);
    assert!(traffic_after_recovery > before_recovery_traffic);
    assert_eq!(
        healthy.failures(),
        0,
        "control peer traffic must stay healthy"
    );
    assert!(
        healthy.server_requests() >= traffic_after_recovery,
        "control peer server must account for completed requests"
    );

    let old_listener_reusable = TcpListener::bind(old_address).await.is_ok();
    assert!(
        old_listener_reusable,
        "killed peer's listener must release its port"
    );
    let new_listener_reusable = TcpListener::bind(replacement.address).await.is_ok();
    assert!(
        new_listener_reusable,
        "replacement listener must release its port"
    );

    healthy
        .shutdown()
        .await
        .expect("healthy peer must stop and join");
    let healthy_listener_reusable = TcpListener::bind(healthy.address).await.is_ok();
    assert!(
        healthy_listener_reusable,
        "healthy control listener must release its port"
    );
    drop(old_link);
    drop(new_link);
    pool.shutdown()
        .await
        .expect("close and join every pooled link");
    assert_eq!(pool_permits.available_permits(), 4);
    drop(advertisements);
    drop(backend);
    redis.stop().expect("stop and reap private Redis process");
    let redis_listener_reusable = TcpListener::bind(redis.address()).await.is_ok();
    assert!(
        redis_listener_reusable,
        "private Redis listener must release its port"
    );

    println!(
        concat!(
            "MESH_PROCESS_CRASH_QUALIFICATION ",
            "{{\"old_pid\":{},\"new_pid\":{},\"old_generation\":{},",
            "\"new_generation\":{},\"kill_reap_ms\":{},\"detection_ms\":{},",
            "\"checkout_refusal_ms\":{},\"lease_and_ad_removal_ms\":{},\"replacement_checkout_ms\":{},",
            "\"recovery_ms\":{},\"staged_partial_bytes\":{},",
            "\"stages_discarded\":{},\"stages_committed\":{},",
            "\"uncertain_complete_calls\":1,\"caller_origin_calls\":0,",
            "\"healthy_requests\":{},\"healthy_failures\":0,",
            "\"old_peer_forced_exit\":true,\"pool_replaced_on_checkout\":true,",
            "\"published_value_verified\":true,",
            "\"old_listener_reusable\":true,\"new_listener_reusable\":true,",
            "\"healthy_listener_reusable\":true,\"redis_listener_reusable\":true}}"
        ),
        abandoned.pid,
        replacement.pid,
        old_holder.generation,
        new_holder.generation,
        kill_elapsed.as_millis(),
        detection.as_millis(),
        removal_from_checkout.as_millis(),
        removal.as_millis(),
        replacement_checkout.as_millis(),
        recovery.as_millis(),
        partial_stage_bytes,
        stage_counts.discarded.load(Ordering::SeqCst),
        stage_counts.committed.load(Ordering::SeqCst),
        traffic_after_recovery,
    );
}

#[test]
#[ignore = "spawned by the parent process qualification only"]
fn peer_process_child_entrypoint() {
    let Ok(mode) = std::env::var(CHILD_MODE_ENV) else {
        return;
    };
    let address: SocketAddr = std::env::var(REDIS_ADDRESS_ENV)
        .expect("child Redis address")
        .parse()
        .expect("valid child Redis address");
    assert!(address.ip().is_loopback() && address.port() != 0);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build peer child runtime");
    if let Err(error) = runtime.block_on(run_peer_process(&mode, address)) {
        eprintln!("peer child failed: {error}");
        panic!("peer child failed");
    }
}

async fn run_peer_process(mode: &str, redis_address: SocketAddr) -> Result<(), TestError> {
    let backend = redis_backend(redis_address).await?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    // Start a line after libtest's un-terminated test name.
    println!("\nMESH_PEER_READY {address} {}", std::process::id());
    io::stdout().flush()?;

    let (lease_backend, lost_complete) = if mode == "held" {
        (backend.clone() as Arc<dyn LeaseBackend>, None)
    } else if mode == "replacement" {
        let lost = Arc::new(LoseFirstCompleteReply::new((*backend).clone()));
        (Arc::clone(&lost) as Arc<dyn LeaseBackend>, Some(lost))
    } else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "unknown peer child mode").into());
    };
    let singleflight = Singleflight::new(lease_backend.clone(), singleflight_config())?;
    let key = fixture_key()?;
    let closure_key = key.clone();
    let origin_mode = mode.to_owned();
    let holder_backend = Arc::clone(&lease_backend);
    let (ad_ready_tx, ad_ready_rx) = oneshot::channel();
    let origin = move || async move {
        let Some(owner) = holder_backend
            .holder_advertisement(&closure_key)
            .await
            .ok()
            .flatten()
        else {
            return PublishedOutcome::Failure(Bytes::from_static(b"owner lease missing"));
        };
        let advertisements = HolderAdvertisements::new(Arc::clone(&holder_backend));
        let ad_lease = match advertisements
            .advertise(&closure_key, owner.token, ADVERTISEMENT_TTL)
            .await
        {
            Ok(AdvertisementAcquireOutcome::Created(lease)) => lease,
            _ => return PublishedOutcome::Failure(Bytes::from_static(b"advertisement missing")),
        };
        let (stop_renewal, renewal_task) =
            renew_advertisement(advertisements.clone(), ad_lease.clone(), ADVERTISEMENT_TTL);
        let _ = ad_ready_tx.send((advertisements, ad_lease, stop_renewal, renewal_task));
        println!(
            "MESH_OWNER_ACTIVE pid={} generation={}",
            std::process::id(),
            owner.generation
        );
        let _ = io::stdout().flush();

        match serve_transfer(listener, &origin_mode).await {
            Ok(Some(value)) => PublishedOutcome::Success(Bytes::from_static(value)),
            Ok(None) => std::future::pending().await,
            Err(_) => PublishedOutcome::Failure(Bytes::from_static(b"loopback transfer failed")),
        }
    };

    let result = singleflight.run(key, origin).await;
    if mode == "held" {
        return match result {
            Err(error) => Err(error.into()),
            Ok(_) => Err(io::Error::other("held process unexpectedly completed its fill").into()),
        };
    }
    let (advertisements, ad_lease, stop_renewal, renewal_task) = ad_ready_rx.await?;
    let _ = stop_renewal.send(());
    renewal_task.await?;
    if advertisements.withdraw(&ad_lease).await? != MutationOutcome::Applied {
        return Err(io::Error::other("replacement failed to withdraw its advertisement").into());
    }

    let lost = lost_complete.expect("replacement has an uncertain-complete backend");
    let complete_calls = lost.complete_calls.load(Ordering::SeqCst);
    match result {
        Err(SingleflightError::Backend(error))
            if error.operation == BackendOperation::Complete
                && error.certainty == OperationCertainty::Unknown
                && complete_calls == 1 =>
        {
            println!(
                "MESH_COMPLETE_UNKNOWN calls={complete_calls} pid={}",
                std::process::id()
            );
            io::stdout().flush()?;
            Ok(())
        }
        other => Err(io::Error::other(format!(
            "replacement expected one uncertain completion, got {other:?} calls={complete_calls}"
        ))
        .into()),
    }
}

async fn serve_transfer(listener: TcpListener, mode: &str) -> io::Result<Option<&'static [u8]>> {
    let (mut control, _) = listener.accept().await?;
    let control_task = tokio::spawn(async move {
        let mut byte = [0; 1];
        loop {
            if control.read(&mut byte).await? == 0 {
                return Ok::<(), io::Error>(());
            }
        }
    });
    let (mut stream, _) = listener.accept().await?;
    let mut request = [0; 1];
    stream.read_exact(&mut request).await?;
    if request != *b"G" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid fixture request",
        ));
    }
    if mode == "held" {
        stream.write_all(PARTIAL).await?;
        stream.flush().await?;
        std::future::pending::<()>().await;
        return Ok(None);
    }
    stream.write_all(OBJECT).await?;
    stream.flush().await?;
    stream.shutdown().await?;
    control_task.abort();
    let _ = control_task.await;
    Ok(Some(OBJECT))
}

fn singleflight_config() -> SingleflightConfig {
    SingleflightConfig {
        lease_ttl: LEASE_TTL,
        publication_ttl: PUBLICATION_TTL,
        renew_interval: RENEW_INTERVAL,
        poll_interval: Duration::from_millis(10),
        backend_timeout: BACKEND_TIMEOUT,
        origin_timeout: ORIGIN_TIMEOUT,
        max_active_origins: 2,
    }
}

fn fixture_key() -> Result<LeaseKey, mesh_coordination::LeaseKeyError> {
    LeaseKey::new(NAMESPACE, OBJECT_NAME)
}

fn pool_limits() -> PoolLimits {
    PoolLimits {
        max_destinations: 8,
        max_links: 4,
        reserved_links: 0,
        max_streams_per_link: 4,
        max_waiters: 8,
        max_draining: 2,
        spread: false,
        permit_grace: Duration::from_millis(50),
        drain_timeout: Duration::from_secs(1),
    }
}

async fn pool_checkout(
    pool: &Pool<ProcessPoolAdapter>,
    route_port: Arc<AtomicUsize>,
) -> Result<Checkout<ProcessPoolLink>, PoolError> {
    let request = Request {
        key: LinkKey::first("issue-357-peer".to_owned(), 0),
        any_link: false,
        admission: LiveAdmission,
        deadline: Instant::now() + CALLER_BUDGET,
    };
    pool.checkout(request, move |dial| async move {
        let port = route_port.load(Ordering::SeqCst) as u16;
        let address = SocketAddr::from(([127, 0, 0, 1], port));
        let stream = timeout_at(dial.deadline, TcpStream::connect(address))
            .await
            .map_err(|_| PoolError::Timeout)?
            .map_err(|_| PoolError::LinkClosed)?;
        Ok(ProcessPoolLink::new(dial, stream))
    })
    .await
}

async fn wait_for_link_closed(
    link: &ProcessPoolLink,
    budget: Duration,
) -> Result<(), &'static str> {
    timeout(budget, link.cancelled().cancelled())
        .await
        .map_err(|_| "peer pool did not detect remote process closure")?;
    if !link.is_closed() {
        return Err("peer closed without retiring the link");
    }
    Ok(())
}

struct ProcessPoolAdapter;

struct LiveAdmission;

impl Admission<ProcessPoolLink> for LiveAdmission {
    fn admits(&self, link: &ProcessPoolLink) -> bool {
        !link.is_closed()
    }
}

impl PoolAdapter for ProcessPoolAdapter {
    type Destination = String;
    type Policy = u8;
    type Link = ProcessPoolLink;
    type Admission = LiveAdmission;
}

struct ProcessPoolLink {
    usage: LinkUsage,
    cancel: CancellationToken,
    closed: Arc<AtomicBool>,
    ended: watch::Receiver<bool>,
    epoch: u64,
    _permit: OwnedSemaphorePermit,
}

impl ProcessPoolLink {
    fn new(dial: Dial<ProcessPoolAdapter>, stream: TcpStream) -> Arc<Self> {
        let usage = LinkUsage::new(pool_limits().max_streams_per_link);
        let unused = IdleEviction::new(usage.clone(), Duration::from_secs(60)).claimed();
        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        let closed = Arc::new(AtomicBool::new(false));
        let task_closed = Arc::clone(&closed);
        let (ended_tx, ended) = watch::channel(false);
        let _monitor = tokio::spawn(async move {
            let mut stream = stream;
            let mut byte = [0; 1];
            tokio::select! {
                _ = task_cancel.cancelled() => {},
                _ = unused => {},
                _ = stream.read(&mut byte) => {},
            }
            task_closed.store(true, Ordering::SeqCst);
            task_cancel.cancel();
            ended_tx.send_replace(true);
        });
        Arc::new(Self {
            usage,
            cancel,
            closed,
            ended,
            epoch: dial.epoch,
            _permit: dial.permit,
        })
    }
}

impl Drop for ProcessPoolLink {
    fn drop(&mut self) {
        self.close();
    }
}

impl PoolLink for ProcessPoolLink {
    type Error = PoolError;

    fn usage(&self) -> &LinkUsage {
        &self.usage
    }

    fn cancelled(&self) -> &CancellationToken {
        &self.cancel
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.cancel.cancel();
    }

    async fn shutdown(&self, deadline: Instant) -> Result<(), Self::Error> {
        self.close();
        let mut ended = self.ended.clone();
        timeout_at(deadline, ended.wait_for(|is_ended| *is_ended))
            .await
            .map_err(|_| PoolError::Timeout)?
            .map(|_| ())
            .map_err(|_| PoolError::LinkClosed)
    }

    fn epoch(&self) -> u64 {
        self.epoch
    }
}

async fn redis_backend(address: SocketAddr) -> Result<Arc<RedisBackend>, TestError> {
    let stream = TcpStream::connect(address).await?;
    stream.set_nodelay(true)?;
    Ok(Arc::new(RedisBackend::new(share_verified(
        stream,
        SharedConfig::default(),
    ))))
}

async fn wait_for_holder(
    backend: &RedisBackend,
    key: &LeaseKey,
    budget: Duration,
) -> Result<mesh_coordination::HolderAdvertisement, String> {
    timeout(budget, async {
        loop {
            if let Some(holder) = backend
                .holder_advertisement(key)
                .await
                .map_err(|error| error.to_string())?
            {
                return Ok(holder);
            }
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .map_err(|_| "lease owner was not visible before deadline".to_owned())?
}

async fn wait_for_advertisement(
    advertisements: &HolderAdvertisements<RedisBackend>,
    key: &LeaseKey,
    holder: LeaseToken,
    budget: Duration,
) -> Result<mesh_coordination::HolderAdvertisement, String> {
    timeout(budget, async {
        loop {
            if let Some(advertisement) = advertisements
                .read(key, holder)
                .await
                .map_err(|error| error.to_string())?
            {
                return Ok(advertisement);
            }
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .map_err(|_| "holder advertisement was not visible before deadline".to_owned())?
}

async fn wait_until_owner_and_advertisement_expire(
    backend: &RedisBackend,
    advertisements: &HolderAdvertisements<RedisBackend>,
    key: &LeaseKey,
    holder: LeaseToken,
    budget: Duration,
) -> Result<(), String> {
    timeout(budget, async {
        loop {
            let owner = backend
                .holder_advertisement(key)
                .await
                .map_err(|error| error.to_string())?;
            let advertisement = advertisements
                .read(key, holder)
                .await
                .map_err(|error| error.to_string())?;
            if owner.is_none() && advertisement.is_none() {
                return Ok(());
            }
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .map_err(|_| "dead owner or stale advertisement did not expire".to_owned())?
}

async fn wait_for_publication(
    backend: Arc<RedisBackend>,
    key: LeaseKey,
    deadline: Instant,
    started: oneshot::Sender<()>,
) -> Result<mesh_coordination::PublishedValue, String> {
    let mut started = Some(started);
    loop {
        if Instant::now() >= deadline {
            return Err("waiting caller deadline elapsed".to_owned());
        }
        let published = timeout_at(deadline, backend.read_published(&key))
            .await
            .map_err(|_| "waiting caller authority read timed out".to_owned())?
            .map_err(|error| error.to_string())?;
        if let Some(published) = published.filter(|published| !published.expires_in.is_zero()) {
            return Ok(published);
        }
        if let Some(started) = started.take() {
            let _ = started.send(());
        }
        sleep(Duration::from_millis(10)).await;
    }
}

async fn wait_for_stage_bytes(
    counts: &StageCounts,
    minimum: usize,
    budget: Duration,
) -> Result<(), &'static str> {
    timeout(budget, async {
        while counts.bytes_written.load(Ordering::SeqCst) < minimum {
            tokio::task::yield_now().await;
        }
    })
    .await
    .map_err(|_| "private stage did not receive the expected prefix")
}

async fn wait_for_counter(
    count: &AtomicUsize,
    minimum: usize,
    budget: Duration,
) -> Result<(), &'static str> {
    timeout(budget, async {
        while count.load(Ordering::SeqCst) < minimum {
            tokio::task::yield_now().await;
        }
    })
    .await
    .map_err(|_| "counter did not reach the expected barrier")
}

struct ObjectVerifier(Sha256, [u8; 32]);

impl ObjectVerifier {
    fn new(expected: &[u8]) -> Self {
        Self(Sha256::new(), Sha256::digest(expected).into())
    }
}

impl Verifier for ObjectVerifier {
    fn update(&mut self, chunk: &[u8]) {
        self.0.update(chunk);
    }

    fn finish(self) -> bool {
        self.0.finalize()[..] == self.1
    }
}

#[derive(Default)]
struct StageCounts {
    bytes_written: AtomicUsize,
    discarded: AtomicUsize,
    committed: AtomicUsize,
}

struct TrackingStage {
    bytes: Vec<u8>,
    counts: Arc<StageCounts>,
    committed: bool,
}

impl TrackingStage {
    fn new(counts: Arc<StageCounts>) -> Self {
        Self {
            bytes: Vec::new(),
            counts,
            committed: false,
        }
    }
}

impl AsyncWrite for TrackingStage {
    fn poll_write(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.bytes.extend_from_slice(buffer);
        this.counts
            .bytes_written
            .fetch_add(buffer.len(), Ordering::SeqCst);
        Poll::Ready(Ok(buffer.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Drop for TrackingStage {
    fn drop(&mut self) {
        if !self.committed && !self.bytes.is_empty() {
            self.counts.discarded.fetch_add(1, Ordering::SeqCst);
        }
    }
}

async fn commit_stage(
    cache: &MemoryStore,
    key: &[u8],
    verified: meshmallow_cache_distributed::stream::Verified<TrackingStage>,
) -> Result<(), TestError> {
    let mut stage = verified.into_inner();
    cache.put(key, &stage.bytes, PUBLICATION_TTL).await?;
    stage.committed = true;
    stage.counts.committed.fetch_add(1, Ordering::SeqCst);
    Ok(())
}

struct LoseFirstCompleteReply {
    inner: RedisBackend,
    complete_calls: AtomicUsize,
}

impl LoseFirstCompleteReply {
    fn new(inner: RedisBackend) -> Self {
        Self {
            inner,
            complete_calls: AtomicUsize::new(0),
        }
    }
}

impl LeaseBackend for LoseFirstCompleteReply {
    fn acquire<'a>(
        &'a self,
        key: &'a LeaseKey,
        token: LeaseToken,
        ttl: Duration,
    ) -> BackendFuture<'a, AcquireOutcome> {
        self.inner.acquire(key, token, ttl)
    }

    fn renew<'a>(&'a self, lease: &'a Lease, ttl: Duration) -> BackendFuture<'a, MutationOutcome> {
        self.inner.renew(lease, ttl)
    }

    fn publish<'a>(
        &'a self,
        lease: &'a Lease,
        outcome: PublishedOutcome,
        ttl: Duration,
    ) -> BackendFuture<'a, MutationOutcome> {
        self.inner.publish(lease, outcome, ttl)
    }

    fn complete<'a>(
        &'a self,
        lease: &'a Lease,
        outcome: PublishedOutcome,
        ttl: Duration,
    ) -> BackendFuture<'a, MutationOutcome> {
        let inner = &self.inner;
        let calls = &self.complete_calls;
        Box::pin(async move {
            let call = calls.fetch_add(1, Ordering::SeqCst) + 1;
            let result = inner.complete(lease, outcome, ttl).await?;
            if call == 1 && result == MutationOutcome::Applied {
                Err(BackendError::new(
                    BackendOperation::Complete,
                    OperationCertainty::Unknown,
                    BackendErrorKind::Unavailable,
                ))
            } else {
                Ok(result)
            }
        })
    }

    fn holder_advertisement<'a>(
        &'a self,
        key: &'a LeaseKey,
    ) -> BackendFuture<'a, Option<mesh_coordination::HolderAdvertisement>> {
        self.inner.holder_advertisement(key)
    }

    fn read_published<'a>(
        &'a self,
        key: &'a LeaseKey,
    ) -> BackendFuture<'a, Option<mesh_coordination::PublishedValue>> {
        self.inner.read_published(key)
    }

    fn release<'a>(&'a self, lease: &'a Lease) -> BackendFuture<'a, MutationOutcome> {
        self.inner.release(lease)
    }
}

struct CountedBackend {
    inner: RedisBackend,
    acquire_calls: Arc<AtomicUsize>,
}

impl CountedBackend {
    fn new(inner: Arc<RedisBackend>) -> Self {
        Self {
            inner: (*inner).clone(),
            acquire_calls: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl LeaseBackend for CountedBackend {
    fn acquire<'a>(
        &'a self,
        key: &'a LeaseKey,
        token: LeaseToken,
        ttl: Duration,
    ) -> BackendFuture<'a, AcquireOutcome> {
        self.acquire_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.acquire(key, token, ttl)
    }

    fn renew<'a>(&'a self, lease: &'a Lease, ttl: Duration) -> BackendFuture<'a, MutationOutcome> {
        self.inner.renew(lease, ttl)
    }

    fn publish<'a>(
        &'a self,
        lease: &'a Lease,
        outcome: PublishedOutcome,
        ttl: Duration,
    ) -> BackendFuture<'a, MutationOutcome> {
        self.inner.publish(lease, outcome, ttl)
    }

    fn complete<'a>(
        &'a self,
        lease: &'a Lease,
        outcome: PublishedOutcome,
        ttl: Duration,
    ) -> BackendFuture<'a, MutationOutcome> {
        self.inner.complete(lease, outcome, ttl)
    }

    fn holder_advertisement<'a>(
        &'a self,
        key: &'a LeaseKey,
    ) -> BackendFuture<'a, Option<mesh_coordination::HolderAdvertisement>> {
        self.inner.holder_advertisement(key)
    }

    fn read_published<'a>(
        &'a self,
        key: &'a LeaseKey,
    ) -> BackendFuture<'a, Option<mesh_coordination::PublishedValue>> {
        self.inner.read_published(key)
    }

    fn release<'a>(&'a self, lease: &'a Lease) -> BackendFuture<'a, MutationOutcome> {
        self.inner.release(lease)
    }
}

fn renew_advertisement<B: LeaseBackend + ?Sized + 'static>(
    advertisements: HolderAdvertisements<B>,
    lease: Lease,
    ttl: Duration,
) -> (oneshot::Sender<()>, JoinHandle<()>) {
    let (stop, mut stopped) = oneshot::channel();
    let task = tokio::spawn(async move {
        let mut renewals =
            tokio::time::interval_at(Instant::now() + RENEW_INTERVAL, RENEW_INTERVAL);
        loop {
            tokio::select! {
                _ = &mut stopped => break,
                _ = renewals.tick() => {
                    if !matches!(advertisements.renew(&lease, ttl).await, Ok(MutationOutcome::Applied)) {
                        break;
                    }
                }
            }
        }
    });
    (stop, task)
}

struct PeerProcess {
    child: Option<Child>,
    stdout: Option<BufReader<ChildStdout>>,
    address: SocketAddr,
    pid: u32,
}

impl PeerProcess {
    async fn spawn(mode: &str, redis: SocketAddr) -> io::Result<Self> {
        let mut child = Command::new(std::env::current_exe()?)
            .arg("--exact")
            .arg("peer_process_child_entrypoint")
            .arg("--ignored")
            .arg("--nocapture")
            .arg("--test-threads=1")
            .env(CHILD_MODE_ENV, mode)
            .env(REDIS_ADDRESS_ENV, redis.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()?;
        let pid = child.id();
        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::other("peer child stdout was not piped"));
        };
        let mut peer = Self {
            child: Some(child),
            stdout: Some(BufReader::new(stdout)),
            address: "127.0.0.1:0".parse().expect("static loopback address"),
            pid,
        };
        let ready = peer.read_marker("MESH_PEER_READY").await?;
        let mut fields = ready.split_whitespace();
        let _marker = fields.next();
        peer.address = fields
            .next()
            .ok_or_else(|| io::Error::other("peer child omitted its loopback address"))?
            .parse()
            .map_err(|error| io::Error::other(format!("invalid peer address: {error}")))?;
        let reported_pid: u32 = fields
            .next()
            .ok_or_else(|| io::Error::other("peer child omitted its process id"))?
            .parse()
            .map_err(|error| io::Error::other(format!("invalid peer pid: {error}")))?;
        if !peer.address.ip().is_loopback() || peer.address.port() == 0 {
            return Err(io::Error::other(
                "peer child omitted its bound loopback endpoint",
            ));
        }
        if reported_pid != pid {
            return Err(io::Error::other(
                "peer child reported a different process id",
            ));
        }
        Ok(peer)
    }

    async fn read_marker(&mut self, marker: &'static str) -> io::Result<String> {
        let reader = self
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("peer stdout reader already moved"))?;
        // A failed handoff drops PeerProcess and closes its child's pipe. Do
        // not leave the parent waiting for a marker after its deadline.
        let read = tokio::task::spawn_blocking(move || read_marker_blocking(reader, marker));
        let (reader, line) = timeout(CALLER_BUDGET, read)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("waiting for {marker}")))?
            .map_err(|error| io::Error::other(format!("join marker read: {error}")))??;
        self.stdout = Some(reader);
        Ok(line)
    }

    fn terminate_without_handshake(&mut self) -> io::Result<(Duration, ExitStatus)> {
        let child = self
            .child
            .as_mut()
            .ok_or_else(|| io::Error::other("peer child already reaped"))?;
        let started = StdInstant::now();
        child.kill()?;
        let status = child.wait()?;
        self.child.take();
        Ok((started.elapsed(), status))
    }

    async fn wait_for_exit(&mut self, budget: Duration) -> io::Result<ExitStatus> {
        timeout(budget, async {
            loop {
                let child = self
                    .child
                    .as_mut()
                    .ok_or_else(|| io::Error::other("peer child already reaped"))?;
                if child.try_wait()?.is_some() {
                    let status = child.wait()?;
                    self.child.take();
                    return Ok(status);
                }
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "peer child did not exit"))?
    }
}

impl Drop for PeerProcess {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            if child.try_wait().ok().flatten().is_none() {
                let _ = child.kill();
            }
            let _ = child.wait();
        }
    }
}

fn read_marker_blocking(
    mut reader: BufReader<ChildStdout>,
    marker: &str,
) -> io::Result<(BufReader<ChildStdout>, String)> {
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("peer child exited before marker {marker}"),
            ));
        }
        if line.starts_with(marker) {
            return Ok((reader, line));
        }
    }
}

struct HealthyPeer {
    address: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    server: Option<JoinHandle<io::Result<()>>>,
    successes: Arc<AtomicUsize>,
    failures: Arc<AtomicUsize>,
    requests: Arc<AtomicUsize>,
}

impl HealthyPeer {
    async fn start() -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let successes = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(AtomicUsize::new(0));
        let server_requests = Arc::clone(&requests);
        let (stop, mut stopped) = oneshot::channel();
        let server = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut stopped => return Ok(()),
                    accepted = listener.accept() => {
                        let (mut stream, _) = accepted?;
                        let mut request = [0; 1];
                        stream.read_exact(&mut request).await?;
                        if request == *b"P" {
                            server_requests.fetch_add(1, Ordering::SeqCst);
                            stream.write_all(b"ok").await?;
                            stream.shutdown().await?;
                        }
                    }
                }
            }
        });
        Ok(Self {
            address,
            stop: Some(stop),
            server: Some(server),
            successes,
            failures: Arc::new(AtomicUsize::new(0)),
            requests,
        })
    }

    fn start_traffic(&self) -> (oneshot::Sender<()>, JoinHandle<()>) {
        let (stop, mut stopped) = oneshot::channel();
        let address = self.address;
        let successes = Arc::clone(&self.successes);
        let failures = Arc::clone(&self.failures);
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut stopped => break,
                    _ = sleep(Duration::from_millis(5)) => {}
                }
                let request = async {
                    let mut stream = TcpStream::connect(address).await?;
                    stream.write_all(b"P").await?;
                    let mut response = [0; 2];
                    stream.read_exact(&mut response).await?;
                    if response != *b"ok" {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "bad control response",
                        ));
                    }
                    Ok::<(), io::Error>(())
                };
                match timeout(Duration::from_millis(200), request).await {
                    Ok(Ok(())) => {
                        successes.fetch_add(1, Ordering::SeqCst);
                    }
                    _ => {
                        failures.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
        });
        (stop, task)
    }

    fn successes(&self) -> usize {
        self.successes.load(Ordering::SeqCst)
    }

    fn failures(&self) -> usize {
        self.failures.load(Ordering::SeqCst)
    }

    fn server_requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }

    async fn probe(&self) -> io::Result<()> {
        let mut stream = TcpStream::connect(self.address).await?;
        stream.write_all(b"P").await?;
        let mut response = [0; 2];
        stream.read_exact(&mut response).await?;
        if response != *b"ok" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bad healthy control response",
            ));
        }
        self.successes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(server) = self.server.take() {
            server
                .await
                .map_err(|error| io::Error::other(format!("join healthy peer: {error}")))??;
        }
        Ok(())
    }
}

impl Drop for HealthyPeer {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(server) = self.server.take() {
            server.abort();
        }
    }
}
