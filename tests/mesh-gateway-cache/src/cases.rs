//! Synthetic checks composed from the same gateway boundary with different stores.
use crate::{
    Args,
    engine::{
        MemoryPeers, PEER_A, PEER_B, PEER_CORRUPT, PEER_STALE, PeerFabric, coordinated_engine,
        memory_store, plain_engine,
    },
    gateway::{
        GatewayAuthority, GatewayError, OBJECT_TTL, ObjectRef, OptInGatewayRoute, object, reader_a,
        reader_b, value_for,
    },
    observations::{CaseFailure, CaseResult, Counters, Outcomes, emit_case, nanos, sample},
};
use bytes::Bytes;
use mesh_cache_distributed::{
    Store,
    layers::{Layered, Limits},
};
use mesh_coordination::InMemoryBackend;
use std::{
    process::ExitCode,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::Barrier,
    time::{Instant, sleep, timeout},
};

pub(super) async fn run(args: Args) -> ExitCode {
    let results = [
        ("direct-baseline", direct_case(args).await),
        ("local-cache", local_case(args).await),
        ("peer-read", peer_case(args).await),
        ("coordinated-cold-fill", coordinated_case(args).await),
        ("stale-owner", stale_owner_case(args).await),
        ("corrupt-peer-reply", corrupt_peer_case(args).await),
        ("cancelled-follower", cancellation_case(args).await),
        ("origin-outage", outage_case(args).await),
        ("cache-pressure", pressure_case(args).await),
        ("tenant-isolation", tenant_case(args).await),
        ("authoritative-write", write_case(args).await),
        ("rollback-to-direct", rollback_case(args).await),
    ];

    let mut failed = false;
    for (name, result) in results {
        emit_case(name, args.seed, result, &mut failed);
    }

    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

async fn wait_for_counter(counter: &AtomicU64, expected: u64) -> Result<(), ()> {
    timeout(Duration::from_secs(1), async {
        while counter.load(Ordering::Acquire) < expected {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .map_err(|_| ())
}

async fn direct_case(args: Args) -> CaseResult {
    let counters = Arc::new(Counters::default());
    let authority =
        GatewayAuthority::synthetic(args.seed, args.operations.max(2), Arc::clone(&counters))
            .await?;
    let identity = reader_a();
    let object = object("tenant-a", 0);
    let expected = value_for(args.seed, "tenant-a", 0);
    let started = Instant::now();
    let mut latencies = Vec::with_capacity(args.operations as usize);
    let mut successes = 0;
    for _ in 0..args.operations {
        let op_started = Instant::now();
        let hit = authority.read_direct(&identity, &object).await?;
        if hit != expected {
            return Err(CaseFailure::WrongValue);
        }
        successes += 1;
        sample(op_started, &mut latencies);
    }
    Ok(Outcomes {
        successes,
        ..Outcomes::default()
    }
    .finish(started, &mut latencies, &counters, true))
}

async fn local_case(args: Args) -> CaseResult {
    let counters = Arc::new(Counters::default());
    let authority = GatewayAuthority::synthetic(args.seed, 2, Arc::clone(&counters)).await?;
    let limits = Limits {
        slots: 64,
        max_key_bytes: 1024,
        max_readers: 32,
        max_per_key: 16,
        max_age: Duration::from_secs(30),
        timeout: Duration::from_secs(2),
    };
    let cache = Layered::new(
        memory_store(64, 8, 1 << 16)?,
        Arc::clone(&authority.origin),
        limits,
    )
    .map_err(|_| ())?;
    let route = OptInGatewayRoute::enabled(cache);
    let identity = reader_a();
    let object = object("tenant-a", 0);
    let expected = value_for(args.seed, "tenant-a", 0);
    let started = Instant::now();
    let mut latencies = Vec::with_capacity(args.operations as usize);
    let mut successes = 0;
    for _ in 0..args.operations {
        let op_started = Instant::now();
        if route.read(&authority, &identity, &object).await? != expected {
            return Err(CaseFailure::WrongValue);
        }
        successes += 1;
        sample(op_started, &mut latencies);
    }
    let correct =
        successes == args.operations && counters.origin_reads.load(Ordering::Relaxed) == 1;
    Ok(Outcomes {
        successes,
        ..Outcomes::default()
    }
    .finish(started, &mut latencies, &counters, correct))
}

async fn peer_case(args: Args) -> CaseResult {
    let counters = Arc::new(Counters::default());
    let authority = GatewayAuthority::synthetic(args.seed, 2, Arc::clone(&counters)).await?;
    let fabric = PeerFabric::two_stores(Arc::clone(&counters))?;
    let peer_a = fabric.stores.get(&Bytes::from_static(PEER_A)).ok_or(())?;
    let object = object("tenant-a", 0);
    let expected = value_for(args.seed, "tenant-a", 0);
    peer_a
        .put(&object.key(), &expected, OBJECT_TTL)
        .await
        .map_err(|_| ())?;
    let mut engines = Vec::with_capacity(args.operations as usize);
    for _ in 0..args.operations {
        engines.push(plain_engine(
            &authority,
            MemoryPeers::new(PEER_B, Arc::clone(&fabric)),
            2,
            2,
            512,
        )?);
    }
    let identity = reader_a();
    let started = Instant::now();
    let mut latencies = Vec::with_capacity(args.operations as usize);
    let mut successes = 0;
    for engine in &engines {
        let op_started = Instant::now();
        if authority.read_engine(&identity, &object, engine).await? != expected {
            return Err(CaseFailure::WrongValue);
        }
        successes += 1;
        sample(op_started, &mut latencies);
    }
    let correct = successes == args.operations
        && counters.peer_hits.load(Ordering::Relaxed) == args.operations
        && counters.origin_reads.load(Ordering::Relaxed) == 0;
    Ok(Outcomes {
        successes,
        ..Outcomes::default()
    }
    .finish(started, &mut latencies, &counters, correct))
}

async fn coordinated_case(args: Args) -> CaseResult {
    let counters = Arc::new(Counters::default());
    let authority = GatewayAuthority::synthetic(args.seed, 2, Arc::clone(&counters)).await?;
    let pause = (args.operations > 1).then(|| authority.origin.pause_reads());
    let backend = Arc::new(InMemoryBackend::new(128).map_err(|_| ())?);
    let followers = Arc::new(AtomicU64::new(0));
    let fabric = PeerFabric::empty(Arc::clone(&counters));
    let engine_a = Arc::new(coordinated_engine(
        &authority,
        MemoryPeers::new(PEER_A, Arc::clone(&fabric)),
        Arc::clone(&backend),
        Arc::clone(&followers),
    )?);
    let engine_b = Arc::new(coordinated_engine(
        &authority,
        MemoryPeers::new(PEER_B, fabric),
        backend,
        Arc::clone(&followers),
    )?);
    let identity = reader_a();
    let object = object("tenant-a", 0);
    let expected = value_for(args.seed, "tenant-a", 0);
    let started = Instant::now();
    let barrier = Arc::new(Barrier::new(args.operations as usize));
    let mut tasks = Vec::with_capacity(args.operations as usize);
    for index in 0..args.operations {
        let authority = Arc::clone(&authority);
        let engine = if index % 2 == 0 {
            Arc::clone(&engine_a)
        } else {
            Arc::clone(&engine_b)
        };
        let identity = identity.clone();
        let object = object.clone();
        let expected = expected.clone();
        let barrier = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            let op_started = Instant::now();
            barrier.wait().await;
            let correct = authority.read_engine(&identity, &object, &engine).await == Ok(expected);
            (correct, nanos(op_started.elapsed()))
        }));
    }
    if let Some(guard) = pause {
        wait_for_counter(&followers, 1).await?;
        drop(guard);
    }
    let mut latencies = Vec::with_capacity(tasks.len());
    let mut successes = 0;
    for task in tasks {
        let (correct, elapsed) = task.await.map_err(|_| ())?;
        if !correct {
            return Err(CaseFailure::WrongValue);
        }
        successes += 1;
        latencies.push(elapsed);
    }
    let follower_count = followers.load(Ordering::Relaxed);
    let correct = successes == args.operations
        && counters.origin_reads.load(Ordering::Relaxed) == 1
        && (args.operations == 1 || follower_count > 0);
    Ok(Outcomes {
        successes,
        coordination_followers: follower_count,
        coordination_capacity: 128,
        ..Outcomes::default()
    }
    .finish(started, &mut latencies, &counters, correct))
}

async fn stale_owner_case(args: Args) -> CaseResult {
    let counters = Arc::new(Counters::default());
    let authority = GatewayAuthority::synthetic(args.seed, 2, Arc::clone(&counters)).await?;
    let fabric = PeerFabric::two_stores(Arc::clone(&counters))?;
    fabric.fault.store(PEER_STALE, Ordering::Release);
    let engine = plain_engine(&authority, MemoryPeers::new(PEER_B, fabric), 8, 16, 1 << 15)?;
    let identity = reader_a();
    let object = object("tenant-a", 0);
    let expected = value_for(args.seed, "tenant-a", 0);
    let started = Instant::now();
    let op_started = Instant::now();
    let hit = authority.read_engine(&identity, &object, &engine).await?;
    let mut latencies = [nanos(op_started.elapsed())];
    let correct = hit == expected
        && counters.peer_errors.load(Ordering::Relaxed) == 1
        && counters.origin_reads.load(Ordering::Relaxed) == 1;
    Ok(Outcomes {
        successes: u64::from(hit == expected),
        ..Outcomes::default()
    }
    .finish(started, &mut latencies, &counters, correct))
}

async fn corrupt_peer_case(args: Args) -> CaseResult {
    let counters = Arc::new(Counters::default());
    let authority = GatewayAuthority::synthetic(args.seed, 2, Arc::clone(&counters)).await?;
    let fabric = PeerFabric::two_stores(Arc::clone(&counters))?;
    let peer_a = fabric.stores.get(&Bytes::from_static(PEER_A)).ok_or(())?;
    let object = object("tenant-a", 0);
    let expected = value_for(args.seed, "tenant-a", 0);
    peer_a
        .put(&object.key(), &expected, OBJECT_TTL)
        .await
        .map_err(|_| ())?;
    fabric.fault.store(PEER_CORRUPT, Ordering::Release);
    let engine = plain_engine(&authority, MemoryPeers::new(PEER_B, fabric), 8, 16, 1 << 15)?;
    let started = Instant::now();
    let op_started = Instant::now();
    let hit = authority.read_engine(&reader_a(), &object, &engine).await?;
    let mut latencies = [nanos(op_started.elapsed())];
    let correct = hit == expected
        && counters.corrupt_peer_replies.load(Ordering::Relaxed) == 1
        && counters.origin_reads.load(Ordering::Relaxed) == 1;
    Ok(Outcomes {
        successes: u64::from(hit == expected),
        ..Outcomes::default()
    }
    .finish(started, &mut latencies, &counters, correct))
}

async fn cancellation_case(args: Args) -> CaseResult {
    let counters = Arc::new(Counters::default());
    let authority = GatewayAuthority::synthetic(args.seed, 2, Arc::clone(&counters)).await?;
    let pause = authority.origin.pause_reads();
    let backend = Arc::new(InMemoryBackend::new(32).map_err(|_| ())?);
    let followers = Arc::new(AtomicU64::new(0));
    let fabric = PeerFabric::empty(Arc::clone(&counters));
    let owner_engine = Arc::new(coordinated_engine(
        &authority,
        MemoryPeers::new(PEER_A, Arc::clone(&fabric)),
        Arc::clone(&backend),
        Arc::clone(&followers),
    )?);
    let follower_engine = Arc::new(coordinated_engine(
        &authority,
        MemoryPeers::new(PEER_B, fabric),
        backend,
        Arc::clone(&followers),
    )?);
    let identity = reader_a();
    let object = object("tenant-a", 0);
    let expected = value_for(args.seed, "tenant-a", 0);
    let started = Instant::now();
    let owner_authority = Arc::clone(&authority);
    let owner_identity = identity.clone();
    let owner_object = object.clone();
    let owner_expected = expected.clone();
    let owner_started = Instant::now();
    let owner = tokio::spawn(async move {
        let result = owner_authority
            .read_engine(&owner_identity, &owner_object, &owner_engine)
            .await;
        (result == Ok(owner_expected), nanos(owner_started.elapsed()))
    });
    wait_for_counter(&counters.origin_reads, 1).await?;

    let follower_authority = Arc::clone(&authority);
    let follower_identity = identity.clone();
    let follower_object = object.clone();
    let follower_engine_for_task = Arc::clone(&follower_engine);
    let follower_started = Instant::now();
    let follower = tokio::spawn(async move {
        follower_authority
            .read_engine(
                &follower_identity,
                &follower_object,
                &follower_engine_for_task,
            )
            .await
    });
    wait_for_counter(&followers, 1).await?;
    follower.abort();
    let cancelled = match follower.await {
        Err(error) if error.is_cancelled() => 1,
        _ => 0,
    };
    let follower_latency = nanos(follower_started.elapsed());
    drop(pause);

    let (owner_correct, owner_latency) = owner.await.map_err(|_| ())?;
    if !owner_correct {
        return Err(CaseFailure::WrongValue);
    }
    let final_started = Instant::now();
    let final_hit = authority
        .read_engine(&identity, &object, &follower_engine)
        .await?;
    let final_latency = nanos(final_started.elapsed());
    let mut latencies = vec![owner_latency, follower_latency, final_latency];
    let correct = final_hit == expected
        && cancelled == 1
        && followers.load(Ordering::Relaxed) >= 1
        && counters.origin_reads.load(Ordering::Relaxed) == 1;
    Ok(Outcomes {
        successes: 2,
        cancelled,
        coordination_followers: followers.load(Ordering::Relaxed),
        coordination_capacity: 32,
        ..Outcomes::default()
    }
    .finish(started, &mut latencies, &counters, correct))
}

async fn outage_case(args: Args) -> CaseResult {
    let counters = Arc::new(Counters::default());
    let authority = GatewayAuthority::synthetic(args.seed, 2, Arc::clone(&counters)).await?;
    let fabric = PeerFabric::empty(Arc::clone(&counters));
    let engine = plain_engine(&authority, MemoryPeers::new(PEER_A, fabric), 8, 16, 1 << 15)?;
    let identity = reader_a();
    let warm_object = object("tenant-a", 0);
    let cold_object = object("tenant-a", 1);
    let expected = value_for(args.seed, "tenant-a", 0);
    if authority
        .read_engine(&identity, &warm_object, &engine)
        .await?
        != expected
    {
        return Err(CaseFailure::WrongValue);
    }
    counters.reset();
    authority.origin.online.store(false, Ordering::Release);
    let started = Instant::now();
    let mut latencies = Vec::with_capacity(2);
    let warm_started = Instant::now();
    let warm_ok = authority
        .read_engine(&identity, &warm_object, &engine)
        .await
        == Ok(expected);
    sample(warm_started, &mut latencies);
    let cold_started = Instant::now();
    let cold_failed_closed = authority
        .read_engine(&identity, &cold_object, &engine)
        .await
        == Err(GatewayError::Unavailable);
    sample(cold_started, &mut latencies);
    let correct =
        warm_ok && cold_failed_closed && counters.origin_failures.load(Ordering::Relaxed) == 1;
    Ok(Outcomes {
        successes: u64::from(warm_ok),
        expected_rejections: u64::from(cold_failed_closed),
        ..Outcomes::default()
    }
    .finish(started, &mut latencies, &counters, correct))
}

async fn pressure_case(args: Args) -> CaseResult {
    let counters = Arc::new(Counters::default());
    let authority = GatewayAuthority::synthetic(args.seed, 2, Arc::clone(&counters)).await?;
    let fabric = PeerFabric::empty(Arc::clone(&counters));
    let engine = plain_engine(&authority, MemoryPeers::new(PEER_A, fabric), 1, 1, 512)?;
    let identity = reader_a();
    let started = Instant::now();
    let mut latencies = Vec::with_capacity(3);
    let mut successes = 0;
    for index in [0, 1, 0] {
        let op_started = Instant::now();
        let object = object("tenant-a", index);
        let hit = authority.read_engine(&identity, &object, &engine).await?;
        if hit != value_for(args.seed, "tenant-a", index) {
            return Err(CaseFailure::WrongValue);
        }
        successes += 1;
        sample(op_started, &mut latencies);
    }
    let correct = successes == 3 && counters.origin_reads.load(Ordering::Relaxed) == 3;
    Ok(Outcomes {
        successes,
        ..Outcomes::default()
    }
    .finish(started, &mut latencies, &counters, correct))
}

async fn tenant_case(args: Args) -> CaseResult {
    let counters = Arc::new(Counters::default());
    let authority = GatewayAuthority::synthetic(args.seed, 2, Arc::clone(&counters)).await?;
    let fabric = PeerFabric::empty(Arc::clone(&counters));
    let engine = plain_engine(&authority, MemoryPeers::new(PEER_A, fabric), 8, 16, 1 << 15)?;
    let started = Instant::now();
    let mut latencies = Vec::with_capacity(3);
    let mut successes = 0;
    for (identity, object, expected) in [
        (
            reader_a(),
            object("tenant-a", 0),
            value_for(args.seed, "tenant-a", 0),
        ),
        (
            reader_b(),
            object("tenant-b", 0),
            value_for(args.seed, "tenant-b", 0),
        ),
    ] {
        let op_started = Instant::now();
        if authority.read_engine(&identity, &object, &engine).await? != expected {
            return Err(CaseFailure::WrongValue);
        }
        successes += 1;
        sample(op_started, &mut latencies);
    }
    let denied_started = Instant::now();
    let denied = authority
        .read_engine(&reader_a(), &object("tenant-b", 0), &engine)
        .await
        == Err(GatewayError::Denied);
    sample(denied_started, &mut latencies);
    let correct = denied
        && counters.authorization_denials.load(Ordering::Relaxed) == 1
        && counters.origin_reads.load(Ordering::Relaxed) == 2;
    Ok(Outcomes {
        successes,
        expected_rejections: u64::from(denied),
        ..Outcomes::default()
    }
    .finish(started, &mut latencies, &counters, correct))
}

async fn write_case(args: Args) -> CaseResult {
    let counters = Arc::new(Counters::default());
    let authority = GatewayAuthority::synthetic(args.seed, 1, Arc::clone(&counters)).await?;
    let identity = reader_a();
    let object = ObjectRef::new("tenant-a", "written-object", 7);
    let expected: Bytes = format!("synthetic-write/v1/{}", args.seed).into();
    let started = Instant::now();
    let write_started = Instant::now();
    let manifest = authority
        .write_authorized(&identity, &object, expected.clone())
        .await?;
    let mut latencies = vec![nanos(write_started.elapsed())];
    let read_started = Instant::now();
    let read = authority
        .read_written(&identity, &object, &manifest)
        .await?;
    sample(read_started, &mut latencies);
    let correct = read == expected
        && counters.origin_writes.load(Ordering::Relaxed) == 1
        && counters.origin_reads.load(Ordering::Relaxed) == 1;
    Ok(Outcomes {
        successes: 2,
        ..Outcomes::default()
    }
    .finish(started, &mut latencies, &counters, correct))
}

async fn rollback_case(args: Args) -> CaseResult {
    let counters = Arc::new(Counters::default());
    let authority = GatewayAuthority::synthetic(args.seed, 1, Arc::clone(&counters)).await?;
    let limits = Limits {
        slots: 64,
        max_key_bytes: 1024,
        max_readers: 8,
        max_per_key: 4,
        max_age: Duration::from_secs(30),
        timeout: Duration::from_secs(2),
    };
    let cache = Layered::new(
        memory_store(64, 8, 1 << 16)?,
        Arc::clone(&authority.origin),
        limits,
    )
    .map_err(|_| ())?;
    let mut route = OptInGatewayRoute::enabled(cache);
    let identity = reader_a();
    let object = object("tenant-a", 0);
    let expected = value_for(args.seed, "tenant-a", 0);
    let started = Instant::now();
    let first_started = Instant::now();
    let first = route.read(&authority, &identity, &object).await?;
    let mut latencies = vec![nanos(first_started.elapsed())];
    route.disable();
    let fallback_started = Instant::now();
    let fallback = route.read(&authority, &identity, &object).await?;
    sample(fallback_started, &mut latencies);
    let correct = first == expected
        && fallback == expected
        && counters.origin_reads.load(Ordering::Relaxed) == 2;
    Ok(Outcomes {
        successes: 2,
        ..Outcomes::default()
    }
    .finish(started, &mut latencies, &counters, correct))
}
