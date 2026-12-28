use super::*;

/// Task row M7-C224. The way to a link with room is looked for on every
/// request, so it may grow with the number of links and no faster.
#[test]
fn finding_a_link_with_room_takes_a_few_steps_for_each_link() {
    const STREAMS: usize = 8;
    let limits = PeerTransportLimits {
        max_connections: 512,
        max_destinations: 512,
        max_streams_per_connection: STREAMS,
        ..PeerTransportLimits::default()
    };
    let choices = || choice::Choices::new(&[], &limits);
    for links in [32_usize, 128, 448] {
        let (view, _) = watch::channel(Vec::new());
        let stop = CancellationToken::new();
        let permits = Arc::new(Semaphore::new(links));
        let mut pool = PeerPool::new(limits.clone(), stop, view, permits, choices());
        let to = PeerDestination::new("127.0.0.1:1".parse().unwrap(), "peer.test");
        for link in 0..links {
            // Its dial is out, and as many wait for it as it can carry.
            let (_, outcome) = oneshot::channel();
            let waiters = (0..STREAMS)
                .map(|_| CheckoutWaiter {
                    pins: SharedPeerPins::empty().snapshot(),
                    local_identity: None,
                    reply: oneshot::channel().0,
                })
                .collect();
            let to = PeerDestination { link, ..to.clone() };
            pool.start_turn(to, outcome, waiters);
        }
        steps::take();
        let found = pool.link_with_room(&to);
        // The last eighth is not for a further link.
        assert_eq!(found, (links < 448).then_some(links));
        let (compared, looked_at) = steps::take();
        assert!(looked_at <= links, "{looked_at} looks at {links} links");
        assert!(
            compared <= 4 * links,
            "{compared} comparisons for {links} links"
        );
    }
}

#[tokio::test]
async fn dialling_with_no_published_pins_is_its_own_typed_refusal() {
    // M7-C83.  An empty pin snapshot means the caller's membership
    // coordinator currently publishes no trust evidence at all.  The dial
    // is refused before a socket is opened or a certificate examined, so
    // it must not share a variant with a peer that *was* dialled and
    // failed its SPKI check: a caller that cannot tell them apart has to
    // report the first as `unknown` too, and deny a safe request the
    // retry it is entitled to.
    let endpoint =
        quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).expect("bind a client endpoint");
    let client = PeerClient::new_with_pin_provider(
        endpoint,
        SharedPeerPins::empty(),
        PeerTransportLimits::default(),
    )
    .expect("client with fail-closed pins");
    let destination = PeerDestination::new("127.0.0.1:1".parse().unwrap(), "peer.test");
    assert!(matches!(
        client.connect(destination).await,
        Err(PeerTransportError::PinsUnavailable)
    ));
}

#[test]
fn spreading_needs_room_for_both_requests_and_the_probe() {
    let one = PeerTransportLimits {
        max_streams_per_connection: 1,
        ..PeerTransportLimits::default()
    };
    assert!(one.validate().is_ok());
    for links in [1, 8] {
        let mut spread = one.clone().spreading_over(links);
        assert!(matches!(
            spread.validate(),
            Err(PeerTransportError::InvalidLimits)
        ));
        spread.max_streams_per_connection = 2;
        assert!(spread.validate().is_ok());
    }
}

#[test]
fn limits_are_explicit_and_bounded() {
    let defaults = PeerTransportLimits::default();
    assert!(defaults.validate().is_ok());
    assert_eq!(defaults.idle_timeout, DEFAULT_PEER_IDLE_TIMEOUT);
    assert_eq!(defaults.drain_timeout, DEFAULT_PEER_DRAIN_TIMEOUT);
    assert_eq!(
        defaults
            .clone()
            .with_timeouts(Duration::from_secs(7), Duration::from_secs(3))
            .unwrap()
            .idle_timeout,
        Duration::from_secs(7)
    );
    assert!(matches!(
        defaults.with_timeouts(Duration::ZERO, Duration::from_secs(3)),
        Err(PeerTransportError::InvalidLimits)
    ));
    assert!(matches!(
        PeerTransportLimits::new(
            0,
            1,
            1,
            1,
            1,
            1,
            1,
            Duration::from_secs(1),
            Duration::from_secs(1)
        ),
        Err(PeerTransportError::InvalidLimits)
    ));
    assert!(matches!(
        PeerBodyChunk::new(Bytes::from(vec![0; DEFAULT_PEER_BODY_CHUNK_BYTES + 1])),
        Err(PeerTransportError::ChunkTooLarge { .. })
    ));
}

#[test]
fn body_budget_rejects_stream_and_connection_limits() {
    let budget = BodyBudget::new(Arc::new(AtomicUsize::new(0)), 4, 8, 4);
    let held = budget.reserve(4).unwrap();
    assert!(matches!(
        budget.reserve(1).map_err(PeerTransportError::from),
        Err(PeerTransportError::BodyTooLarge { maximum: 4, .. })
    ));
    drop(held);
    assert_eq!(budget.stream_bytes(), 0);
    assert_eq!(budget.connection_bytes(), 0);
}

#[test]
fn body_budget_retained_chunks_saturate_and_connection_failure_rolls_back() {
    let connection_bytes = Arc::new(AtomicUsize::new(0));
    let budget = BodyBudget::new(connection_bytes.clone(), 8, 8, 8);
    let retained = PeerBodyChunk(budget.receive(Bytes::from_static(b"1234")).unwrap());
    let retained_clone = retained.clone();
    assert_eq!(budget.stream_bytes(), 4);
    assert_eq!(connection_bytes.load(Ordering::Acquire), 4);
    assert!(matches!(
        budget.reserve(5).map_err(PeerTransportError::from),
        Err(PeerTransportError::BodyTooLarge { maximum: 8, .. })
    ));
    drop(retained);
    assert_eq!(budget.stream_bytes(), 4);
    drop(retained_clone);
    assert_eq!(budget.stream_bytes(), 0);
    assert_eq!(connection_bytes.load(Ordering::Acquire), 0);

    let budget = BodyBudget::new(Arc::new(AtomicUsize::new(0)), 8, 4, 8);
    let held = budget.reserve(4).unwrap();
    assert!(matches!(
        budget.reserve(4).map_err(PeerTransportError::from),
        Err(PeerTransportError::BodyTooLarge { maximum: 4, .. })
    ));
    assert_eq!(budget.stream_bytes(), 4);
    assert_eq!(budget.connection_bytes(), 4);
    drop(held);
    assert_eq!(budget.stream_bytes(), 0);
    assert_eq!(budget.connection_bytes(), 0);
}

#[test]
fn body_budget_allows_repeated_transfers_after_each_write_releases() {
    let budget = BodyBudget::new(Arc::new(AtomicUsize::new(0)), 4, 4, 4);
    // The byte ceilings are in-flight bounds, not a lifetime transfer
    // quota: completed writes release their charge and a long-lived H3
    // stream can keep transferring bounded chunks.
    for _ in 0..256 {
        let charge = budget.reserve(4).unwrap();
        drop(charge);
    }
    assert_eq!(budget.stream_bytes(), 0);
    assert_eq!(budget.connection_bytes(), 0);
}

#[test]
fn full_rotation_sets_fit_and_oversize_updates_preserve_the_previous_set() {
    let pin = |n: u32| {
        let mut bytes = [0; 32];
        bytes[..4].copy_from_slice(&n.to_be_bytes());
        crate::SpkiSha256::from_bytes(bytes)
    };
    let shared = SharedPeerPins::empty();
    shared.replace((0..2048).rev().map(pin)).unwrap();
    let active = shared.snapshot();
    assert_eq!(active.len(), 2048);
    assert!(active.contains(pin(0)) && active.contains(pin(2047)));
    assert!(!active.contains(pin(2048)));
    let excessive = ApprovedPeerPins::new((0..2049).map(pin)).unwrap();
    for result in [
        shared.replace((0..2049).map(pin)),
        shared.replace_approved(excessive.clone()),
        SharedPeerPins::new(excessive).map(drop),
    ] {
        assert!(matches!(
            result,
            Err(PeerTransportError::TooManyPeerPins {
                observed: 2049,
                maximum: 2048
            })
        ));
        assert_eq!(shared.snapshot(), active);
    }
}

#[test]
fn dynamic_pin_snapshots_are_bounded_and_fail_closed() {
    let first = crate::SpkiSha256::from_bytes([1; 32]);
    let second = crate::SpkiSha256::from_bytes([2; 32]);
    let approved = ApprovedPeerPins::new([first, second]).unwrap();
    let shared = SharedPeerPins::new(approved).unwrap();
    let initial = shared.snapshot();
    assert_eq!(initial.len(), 2);
    assert!(initial.contains(first));
    assert_eq!(initial.revision(), 0);

    shared.replace(std::iter::empty()).unwrap();
    let revoked = shared.snapshot();
    assert!(revoked.is_empty());
    assert!(!revoked.contains(first));
    assert_eq!(revoked.revision(), 1);

    shared
        .replace_approved(ApprovedPeerPins::default())
        .unwrap();
    assert!(shared.snapshot().is_empty());
    assert_eq!(shared.snapshot().len(), 0);

    let too_many =
        (0..=MAX_DYNAMIC_PEER_PINS).map(|value| crate::SpkiSha256::from_bytes([value as u8; 32]));
    assert!(matches!(
        shared.replace(too_many),
        Err(PeerTransportError::TooManyPeerPins { .. })
    ));
    assert!(shared.snapshot().is_empty());
}

fn dial_pool(max_destinations: usize) -> PeerPool {
    PeerPool::new(
        PeerTransportLimits {
            max_destinations,
            ..PeerTransportLimits::default()
        },
        CancellationToken::new(),
        watch::Sender::new(Vec::new()),
        Arc::new(Semaphore::new(4)),
        choice::Choices::new(&[choice::Dialer::Quic], &PeerTransportLimits::default()),
    )
}

fn checkout(
    pool: &mut PeerPool,
    destination: &PeerDestination,
) -> oneshot::Receiver<Result<Checkout, PeerTransportError>> {
    let (reply, answer) = oneshot::channel();
    pool.handle(PoolCommand::Checkout {
        destination: destination.clone(),
        spread: false,
        pins: SharedPeerPins::empty().snapshot(),
        local_identity: None,
        reply,
    });
    answer
}

/// The dial turn a checkout was answered with, when it was.
fn granted_turn(
    answer: &mut oneshot::Receiver<Result<Checkout, PeerTransportError>>,
) -> Option<DialTurn> {
    match answer.try_recv() {
        Ok(Ok(Checkout::Dial { previous, turn, .. })) => {
            assert!(previous.is_none());
            Some(turn)
        }
        Ok(Ok(Checkout::Reuse { .. })) => panic!("nothing is pooled in this fixture"),
        Ok(Err(error)) => panic!("checkout refused: {error:?}"),
        Err(_) => None,
    }
}

/// Let the pool observe one ended dial turn, as its task does.
async fn observe_ended_turn(pool: &mut PeerPool) {
    let (destination, outcome) = timeout(Duration::from_secs(5), pool.turn_ended())
        .await
        .expect("a dial turn ended");
    pool.finish_turn(destination, outcome);
}

fn assert_active_dials(pool: &PeerPool, expected: usize) {
    assert_eq!(pool.active_dials, expected);
    assert_eq!(
        pool.dials
            .values()
            .filter(|s| matches!(s, DialSlot::Dialing { .. }))
            .count(),
        expected
    );
}

#[tokio::test]
async fn dial_pool_reuses_cancelled_holes_beyond_an_inline_bitmap() {
    const GAPS: &[usize] = &[
        0, 1, 31, 63, 64, 65, 127, 447, 448, 511, 512, 513, 1023, 1024, 1025, 2047, 2048, 2049,
    ];
    let mut pool = dial_pool(4096);
    pool.limits.max_connections = 4096;
    pool.limits.max_streams_per_connection = 2;
    let base = PeerDestination::new("127.0.0.1:32".parse().unwrap(), "peer.test");
    let mut requested = base.clone().on_link(usize::MAX);
    let original = requested.clone();
    let name = requested.server_name.as_ptr();
    let mut owners = Vec::new();
    for index in 0..=2050 {
        if GAPS.contains(&index) {
            assert_eq!(pool.choose_link(&mut requested), Some(index));
        }
        let key = base.clone().on_link(index);
        owners.push(granted_turn(&mut checkout(&mut pool, &key)));
        assert!(owners[index].is_some());
    }
    // Very high link numbers must not choose the size of a temporary table.
    let _sparse = granted_turn(&mut checkout(&mut pool, &requested)).unwrap();
    // Other peers may be using exactly the link numbers we retire.
    let same_address = PeerDestination::new(base.address, "other.test").on_link(2048);
    let same_name =
        PeerDestination::new("127.0.0.1:33".parse().unwrap(), "peer.test").on_link(2049);
    let _other_name = granted_turn(&mut checkout(&mut pool, &same_address)).unwrap();
    let _other_address = granted_turn(&mut checkout(&mut pool, &same_name)).unwrap();
    for &gap in GAPS {
        drop(owners[gap].take().unwrap());
        observe_ended_turn(&mut pool).await;
        assert_eq!(pool.choose_link(&mut requested), Some(gap));
        assert_eq!(requested, original);
        assert_eq!(requested.server_name.as_ptr(), name);
        pool.limits.max_connections = pool.dials.len();
        assert_eq!(pool.choose_link(&mut requested), (gap == 0).then_some(0));
        pool.limits.max_connections = 4096;
        let key = base.clone().on_link(gap);
        owners[gap] = Some(granted_turn(&mut checkout(&mut pool, &key)).unwrap());
        assert_active_dials(&pool, owners.len() + 3);
    }
}

#[tokio::test]
async fn dial_pool_ready_primary_and_secondary_regrants_take_turns() {
    const DEPTH: usize = 12;
    let mut pool = dial_pool(2);
    let dst = PeerDestination::new("127.0.0.1:25".parse().unwrap(), "peer.test");
    let mut owners = Vec::new();
    let mut lines = [
        std::collections::VecDeque::new(),
        std::collections::VecDeque::new(),
    ];
    for (index, line) in lines.iter_mut().enumerate() {
        let to = dst.clone().on_link(index);
        owners.push(granted_turn(&mut checkout(&mut pool, &to)).unwrap());
        for _ in 0..DEPTH {
            line.push_back(checkout(&mut pool, &to));
        }
    }
    // Every regrant is abandoned immediately, so both classes always
    // have a ready completion until the final pair is processed.
    drop(owners);
    let mut last = None;
    for _ in 0..2 * (DEPTH + 1) {
        let (to, outcome) = timeout(Duration::from_secs(5), pool.turn_ended())
            .await
            .unwrap();
        assert!(outcome.is_none());
        let link = to.link;
        assert_ne!(last, Some(link), "another ready link class was skipped");
        last = Some(link);
        pool.finish_turn(to, outcome);
        if let Some(mut follower) = lines[link].pop_front() {
            drop(granted_turn(&mut follower).expect("wrong waiter advanced"));
        }
    }
    assert!(lines.iter().all(|line| line.is_empty()));
    assert!(pool.dials.is_empty());
    assert_active_dials(&pool, 0);
}

#[tokio::test]
async fn dial_pool_nonzero_uses_the_refreshed_primary_count() {
    let mut pool = dial_pool(8);
    pool.limits.max_connections = 8;
    pool.limits.max_streams_per_connection = 8;
    let key = PeerDestination::new("127.0.0.1:31".parse().unwrap(), "peer.test");
    let mut secondary = key.clone().on_link(1);
    let owner = granted_turn(&mut checkout(&mut pool, &key)).unwrap();
    let mut line = (0..6)
        .map(|_| checkout(&mut pool, &key))
        .collect::<Vec<_>>();
    assert_eq!(pool.choose_link(&mut secondary), Some(1));
    drop(line.remove(2));
    assert_eq!(pool.choose_link(&mut secondary), Some(0));
    assert_eq!(secondary.link, 1);
    drop(line);
    drop(owner);
    observe_ended_turn(&mut pool).await;
    assert!(pool.dials.is_empty());
}

#[tokio::test]
async fn dial_pool_nonzero_lookup_preserves_input_and_skips_other_primaries() {
    let mut pool = dial_pool(256);
    for port in 1..=128 {
        let key = PeerDestination::new(
            std::net::SocketAddr::from(([127, 0, 0, 1], port)),
            "peer.test",
        );
        pool.dials.insert(key, DialSlot::Idle);
    }
    for port in [1, 127, 129] {
        let mut requested = PeerDestination::new(
            std::net::SocketAddr::from(([127, 0, 0, 1], port)),
            "peer.test",
        )
        .on_link(13);
        let original = requested.clone();
        let name = requested.server_name.as_ptr();
        steps::take();
        assert_eq!(pool.choose_link(&mut requested), Some(0));
        let (comparisons, _) = steps::take();
        assert_eq!(comparisons, 0);
        assert_eq!(requested, original);
        assert_eq!(requested.server_name.as_ptr(), name);
    }
}

#[tokio::test]
async fn dial_pool_scans_secondary_links_without_losing_pending_turns() {
    let mut pool = dial_pool(16);
    pool.limits.max_streams_per_connection = 8;
    pool.limits.max_connections = 16;
    let mut primary = PeerDestination::new("127.0.0.1:14".parse().unwrap(), "peer.test");
    let mut extra = primary.clone().on_link(1);
    let mut unrelated = PeerDestination::new("127.0.0.1:15".parse().unwrap(), "other.test");
    let stale = unrelated.clone().on_link(2);
    let active = unrelated.clone().on_link(3);
    pool.dials.insert(primary.clone(), DialSlot::Idle);
    pool.dials.insert(extra.clone(), DialSlot::Idle);
    pool.dials.insert(stale.clone(), DialSlot::Idle);
    let owner = granted_turn(&mut checkout(&mut pool, &active)).unwrap();
    let mut follower = checkout(&mut pool, &active);
    assert_eq!(pool.dials.len(), 4);
    assert_eq!(pool.choose_link(&mut primary), Some(0));
    assert!(pool.dials.get(&extra).is_none());
    assert!(pool.dials.get(&stale).is_none());
    assert_eq!(pool.dials.len(), 2);
    assert_eq!(pool.used(&active), 2);
    // A nonzero requested link must still see the actual primary,
    // and a missing primary must leave its surviving sibling usable.
    assert_eq!(pool.choose_link(&mut extra), Some(0));
    assert_eq!(pool.choose_link(&mut unrelated), Some(3));
    drop(owner);
    observe_ended_turn(&mut pool).await;
    assert_eq!(pool.dials.secondary.len(), 1);
    assert_eq!(pool.used(&active), 1);
    let turn = granted_turn(&mut follower).expect("secondary waiter");
    drop(turn);
    observe_ended_turn(&mut pool).await;
    assert!(pool.dials.secondary.is_empty());
    assert_eq!(pool.dials.len(), 1);
    assert_eq!(pool.choose_link(&mut unrelated), Some(0));
    assert_active_dials(&pool, 0);
}

#[tokio::test]
async fn dial_pool_counts_regrants_beside_other_destinations() {
    let mut pool = dial_pool(4);
    let a = PeerDestination::new("127.0.0.1:1".parse().unwrap(), "peer.test");
    let b = PeerDestination::new("127.0.0.1:2".parse().unwrap(), "peer.test");
    let idle = PeerDestination::new("127.0.0.1:3".parse().unwrap(), "peer.test");
    pool.dials.insert(idle, DialSlot::Idle);
    assert_active_dials(&pool, 0);
    let turn = granted_turn(&mut checkout(&mut pool, &a)).unwrap();
    let other = granted_turn(&mut checkout(&mut pool, &b)).unwrap();
    drop(checkout(&mut pool, &a));
    let mut replacement = checkout(&mut pool, &a);
    assert_active_dials(&pool, 2);
    drop(turn);
    observe_ended_turn(&mut pool).await;
    let successor = granted_turn(&mut replacement).unwrap();
    assert_active_dials(&pool, 2);
    drop(other);
    observe_ended_turn(&mut pool).await;
    assert_active_dials(&pool, 1);
    drop(successor);
    observe_ended_turn(&mut pool).await;
    assert_active_dials(&pool, 0);
    assert_eq!(pool.dials.len(), 1);
}

#[tokio::test]
async fn dial_pool_shutdown_keeps_outstanding_turns_observable() {
    let mut pool = dial_pool(2);
    let to = PeerDestination::new("127.0.0.1:1".parse().unwrap(), "peer.test");
    let turn = granted_turn(&mut checkout(&mut pool, &to)).unwrap();
    drop(checkout(&mut pool, &to));
    let (reply, mut ack) = oneshot::channel();
    pool.handle(PoolCommand::BeginShutdown { reply });
    assert!(ack.try_recv().unwrap().is_empty());
    assert!(pool.cancel.is_cancelled());
    let (reply, mut ack) = oneshot::channel();
    pool.handle(PoolCommand::Clear { reply });
    ack.try_recv().unwrap();
    assert_active_dials(&pool, 1);
    drop(turn);
    observe_ended_turn(&mut pool).await;
    assert_active_dials(&pool, 0);
    assert!(pool.dials.is_empty());
}

#[tokio::test]
async fn dial_pool_actor_rearms_when_an_idle_command_grants_a_turn() {
    timeout(Duration::from_secs(5), async {
        let (tx, rx) = mpsc::channel(4);
        let actor = tokio::spawn(run_peer_pool(rx, dial_pool(1)));
        for port in 1..=16 {
            let (reply, answer) = oneshot::channel();
            assert!(
                tx.send(PoolCommand::Checkout {
                    destination: PeerDestination::new(
                        std::net::SocketAddr::from(([127, 0, 0, 1], port)),
                        "peer.test"
                    ),
                    spread: false,
                    pins: SharedPeerPins::empty().snapshot(),
                    local_identity: None,
                    reply,
                })
                .await
                .is_ok()
            );
            let Ok(Ok(Checkout::Dial { turn, .. })) = answer.await else {
                panic!("ended turn must be processed before the next checkout");
            };
            drop(turn);
        }
        drop(tx);
        actor.await.unwrap();
    })
    .await
    .expect("actor stranded a turn after an idle poll");
}

#[tokio::test]
async fn dial_pool_releases_an_abandoned_turn_before_enforcing_saturation() {
    let destination = PeerDestination::new("127.0.0.1:1".parse().unwrap(), "peer.test");
    let other = PeerDestination::new("127.0.0.1:2".parse().unwrap(), "peer.test");
    let mut pool = dial_pool(1);
    let mut first = checkout(&mut pool, &destination);
    let abandoned = granted_turn(&mut first).expect("the first checkout dials");
    // The destination being dialed is accounted against the pool bound.
    assert!(matches!(
        checkout(&mut pool, &other).try_recv(),
        Ok(Err(PeerTransportError::Capacity))
    ));

    // A creator that is cancelled mid-dial drops its turn.  The pool
    // retires that slot, so the same destination dials afresh ...
    drop(abandoned);
    observe_ended_turn(&mut pool).await;
    assert!(pool.dials.is_empty());
    let mut replacement = checkout(&mut pool, &destination);
    let replacement_turn = granted_turn(&mut replacement).expect("a fresh dial turn");
    // ... while other destinations remain bounded by the live one.
    assert!(matches!(
        checkout(&mut pool, &other).try_recv(),
        Ok(Err(PeerTransportError::Capacity))
    ));
    drop(replacement_turn);
    observe_ended_turn(&mut pool).await;
    let mut admitted = checkout(&mut pool, &other);
    assert!(granted_turn(&mut admitted).is_some());
}

#[tokio::test]
async fn dial_pool_bounds_cancelled_retries_and_keeps_live_callers_in_order() {
    let destination = PeerDestination::new("127.0.0.1:1".parse().unwrap(), "peer.test");
    let mut pool = dial_pool(4);
    let mut first = checkout(&mut pool, &destination);
    let held = granted_turn(&mut first).unwrap();
    let mut second = checkout(&mut pool, &destination);
    // Retain one live member on either side of each cancelled burst.
    // This defeats pruning from just the front or just the back.
    let mut newest = None;
    for _ in 0..256 {
        let stale = (0..128)
            .map(|_| checkout(&mut pool, &destination))
            .collect::<Vec<_>>();
        let tail = checkout(&mut pool, &destination);
        drop(stale);
        newest = Some(tail);
    }
    let mut third = newest.unwrap();
    let Some(DialSlot::Dialing { waiters, .. }) = pool.dials.get(&destination) else {
        panic!("one dial should still be in progress")
    };
    assert!(
        waiters.len() <= 256,
        "{} entries retained for two callers",
        waiters.len()
    );
    assert!(
        waiters.capacity() <= 512,
        "unbounded queue capacity {}",
        waiters.capacity()
    );
    drop(held);
    observe_ended_turn(&mut pool).await;
    let active = granted_turn(&mut second).expect("first live checkout gets the next turn");
    assert!(granted_turn(&mut third).is_none());
    drop(active);
    observe_ended_turn(&mut pool).await;
    let tail = granted_turn(&mut third).unwrap();
    drop(tail);
    observe_ended_turn(&mut pool).await;
    assert!(pool.dials.is_empty());
}

#[tokio::test]
async fn dial_pool_ignores_cancelled_middle_waiters_before_spreading() {
    let destination = PeerDestination::new("127.0.0.1:1".parse().unwrap(), "peer.test");
    let mut pool = dial_pool(4);
    pool.limits.max_streams_per_connection = 8;
    pool.limits.max_connections = 4;
    let mut lead = checkout(&mut pool, &destination);
    let owner = granted_turn(&mut lead).unwrap();
    let mut first = checkout(&mut pool, &destination);
    let gone = (0..4)
        .map(|_| checkout(&mut pool, &destination))
        .collect::<Vec<_>>();
    let mut last = checkout(&mut pool, &destination);
    drop(gone);
    assert_eq!(pool.dials.len(), 1);
    let (reply, mut spread) = oneshot::channel();
    pool.handle(PoolCommand::Checkout {
        destination: destination.clone(),
        spread: true,
        pins: SharedPeerPins::empty().snapshot(),
        local_identity: None,
        reply,
    });
    assert_eq!(
        pool.dials.len(),
        1,
        "closed checkouts triggered a needless new dial"
    );
    assert!(matches!(
        spread.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert!(matches!(
        pool.dials.get(&destination),
        Some(DialSlot::Dialing { changed: None, .. })
    ));
    drop(owner);
    for receiver in [&mut first, &mut last, &mut spread] {
        observe_ended_turn(&mut pool).await;
        drop(granted_turn(receiver).expect("live callers must retain their order"));
    }
    observe_ended_turn(&mut pool).await;
    assert!(pool.dials.is_empty());
}

#[tokio::test]
async fn dial_pool_first_caller_skips_the_wait_queue() {
    let to = PeerDestination::new("127.0.0.1:1".parse().unwrap(), "peer.test");
    let mut pool = dial_pool(4);
    let mut first = checkout(&mut pool, &to);
    let turn = granted_turn(&mut first).unwrap();
    let Some(DialSlot::Dialing { waiters, .. }) = pool.dials.get(&to) else {
        panic!("missing dial")
    };
    assert_eq!(
        waiters.capacity(),
        0,
        "a lone caller reserved waiting positions"
    );
    let mut next = checkout(&mut pool, &to);
    drop(turn);
    observe_ended_turn(&mut pool).await;
    drop(granted_turn(&mut next).unwrap());
    observe_ended_turn(&mut pool).await;
    assert!(pool.dials.is_empty());
}

#[tokio::test]
async fn dial_pool_cancelled_checkout_preserves_an_existing_idle_slot() {
    let to = PeerDestination::new("127.0.0.1:1".parse().unwrap(), "peer.test");
    let mut pool = dial_pool(1);
    pool.dials.insert(to.clone(), DialSlot::Idle);
    let (reply, answer) = oneshot::channel();
    drop(answer);
    pool.handle(PoolCommand::Checkout {
        destination: to.clone(),
        spread: false,
        pins: SharedPeerPins::empty().snapshot(),
        local_identity: None,
        reply,
    });
    assert!(matches!(pool.dials.get(&to), Some(DialSlot::Idle)));
    assert_eq!(pool.permits_taken(), 1);
}

#[test]
fn dial_pool_moves_the_destination_name_when_spreading() {
    let to = PeerDestination::new("127.0.0.1:1".parse().unwrap(), "peer.test");
    let bytes = to.server_name.as_ptr();
    let chosen = to.on_link(2);
    assert_eq!(chosen.server_name.as_ptr(), bytes);
    assert_eq!(chosen.link, 2);
}

#[tokio::test]
async fn dial_pool_rechecks_a_full_line_after_a_middle_waiter_cancels() {
    let to = PeerDestination::new("127.0.0.1:1".parse().unwrap(), "peer.test");
    let mut pool = dial_pool(4);
    pool.limits.max_streams_per_connection = 8;
    let mut first = checkout(&mut pool, &to);
    let owner = granted_turn(&mut first).unwrap();
    let mut pending = (0..6).map(|_| checkout(&mut pool, &to)).collect::<Vec<_>>();
    pool.prepare_links(&to);
    let Some(DialSlot::Dialing {
        changed: Some(flag),
        ..
    }) = pool.dials.get(&to)
    else {
        panic!("full row was not watched")
    };
    let signal = Arc::clone(flag);
    assert!(!signal.dirty.load(Ordering::Acquire));
    let references = Arc::strong_count(&signal);
    for _ in 0..64 {
        pool.prepare_links(&to);
        assert_eq!(pool.used(&to), 7);
    }
    assert_eq!(references, Arc::strong_count(&signal));
    drop(pending.remove(3));
    assert!(signal.dirty.load(Ordering::Acquire));
    pool.prepare_links(&to);
    assert_eq!(pool.used(&to), 6);
    assert_eq!(pool.link_with_room(&to), Some(0));
    assert!(signal.dirty.load(Ordering::Acquire));

    // Plain checkouts that enter after monitoring began must also
    // invalidate the cached occupancy, even before they are polled.
    let more = checkout(&mut pool, &to);
    assert!(signal.dirty.load(Ordering::Acquire));
    pool.prepare_links(&to);
    assert!(!signal.dirty.load(Ordering::Acquire));
    drop(more);
    assert!(signal.dirty.load(Ordering::Acquire));
    pool.prepare_links(&to);
    assert_eq!(pool.used(&to), 6);
    drop(pending);
    drop(owner);
    observe_ended_turn(&mut pool).await;
    assert!(pool.dials.is_empty());
}

#[tokio::test]
async fn full_dial_recycles_cancelled_positions_and_preserves_grant_order() {
    let to = PeerDestination::new("127.0.0.1:1".parse().unwrap(), "peer.test");
    let mut pool = dial_pool(1);
    pool.limits.max_connections = 1;
    pool.limits.max_streams_per_connection = 8;
    let mut first = checkout(&mut pool, &to);
    let owner = granted_turn(&mut first).unwrap();
    let mut line = (0..6)
        .map(|_| checkout(&mut pool, &to))
        .collect::<std::collections::VecDeque<_>>();
    let spread = |pool: &mut PeerPool| {
        let (reply, answer) = oneshot::channel();
        pool.handle(PoolCommand::Checkout {
            destination: to.clone(),
            spread: true,
            pins: SharedPeerPins::empty().snapshot(),
            local_identity: None,
            reply,
        });
        answer
    };
    // Exercise both a cached full line and queues with a freshly
    // inserted, as yet unobserved caller. Rotate past the ring end.
    for (i, pos) in [0, 0, 0, 5, 5, 5, 3, 3, 3, 1, 1, 4, 4, 2, 5, 1, 0]
        .into_iter()
        .cycle()
        .take(4096)
        .enumerate()
    {
        if i % 11 == 0 {
            assert!(matches!(
                spread(&mut pool).try_recv(),
                Ok(Err(PeerTransportError::Capacity))
            ));
        }
        drop(line.remove(pos).unwrap());
        let mut answer = spread(&mut pool);
        assert!(matches!(
            answer.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        line.push_back(answer);
        assert_eq!(pool.used(&to), 7);
        assert_eq!(pool.dials.len(), 1);
    }
    // Plain checkouts can exceed the spreading threshold. A single
    // cancelled position must not accidentally admit an eighth call.
    line.push_back(checkout(&mut pool, &to));
    drop(line.remove(3).unwrap());
    assert!(matches!(
        spread(&mut pool).try_recv(),
        Ok(Err(PeerTransportError::Capacity))
    ));
    drop(line.remove(0).unwrap());
    let mut answer = spread(&mut pool);
    assert!(matches!(
        answer.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    line.push_back(answer);
    drop(owner);
    for mut answer in line {
        observe_ended_turn(&mut pool).await;
        drop(granted_turn(&mut answer).expect("surviving calls retain arrival order"));
    }
    observe_ended_turn(&mut pool).await;
    assert!(pool.dials.is_empty());
}

#[tokio::test]
async fn a_late_close_is_observed_when_registration_used_the_last_task_budget() {
    async fn exhaust_budget() {
        for _ in 0..4096 {
            if !tokio::task::coop::has_budget_remaining() {
                return;
            }
            tokio::task::consume_budget().await;
        }
        panic!("a spawned task should have a finite cooperative budget");
    }
    // A spawned task has a real scheduler budget even if the test
    // itself is driven by an unconstrained block_on.
    tokio::spawn(async {
        let to = PeerDestination::new("127.0.0.1:1".parse().unwrap(), "peer.test");
        let mut pool = dial_pool(1);
        pool.limits.max_connections = 1;
        pool.limits.max_streams_per_connection = 8;
        let mut first = checkout(&mut pool, &to);
        let owner = granted_turn(&mut first).unwrap();
        let mut line = (0..6).map(|_| checkout(&mut pool, &to)).collect::<Vec<_>>();
        exhaust_budget().await;
        pool.prepare_links(&to);
        // Flush any deferred wake caused by an exhausted budget. The
        // next clean observation must still hear a later cancellation.
        tokio::task::yield_now().await;
        pool.prepare_links(&to);
        let Some(DialSlot::Dialing {
            changed: Some(changed),
            ..
        }) = pool.dials.get(&to)
        else {
            panic!("the full line needs a close watcher");
        };
        let observed = Arc::clone(changed);
        assert!(!observed.dirty.load(Ordering::Acquire));
        drop(line.remove(3));
        assert!(observed.dirty.load(Ordering::Acquire));
        pool.prepare_links(&to);
        assert_eq!(pool.link_with_room(&to), Some(0));
        // Repeat for an arrival after the first observation, rather
        // than a caller in the initial group.
        exhaust_budget().await;
        let addition = checkout(&mut pool, &to);
        tokio::task::yield_now().await;
        pool.prepare_links(&to);
        assert!(!observed.dirty.load(Ordering::Acquire));
        assert_eq!(pool.link_with_room(&to), None);
        drop(addition);
        assert!(observed.dirty.load(Ordering::Acquire));
        pool.prepare_links(&to);
        assert_eq!(pool.link_with_room(&to), Some(0));
        drop(owner);
        for mut receiver in line {
            observe_ended_turn(&mut pool).await;
            drop(granted_turn(&mut receiver).expect("live callers must retain FIFO order"));
        }
        observe_ended_turn(&mut pool).await;
        assert!(pool.dials.is_empty());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_full_dial_watches_every_new_arrival_after_compaction() {
    let to = PeerDestination::new("127.0.0.1:1".parse().unwrap(), "peer.test");
    for cancelled in 0..3 {
        let mut pool = dial_pool(1);
        pool.limits.max_connections = 1;
        pool.limits.max_streams_per_connection = 8;
        let mut first = checkout(&mut pool, &to);
        let owner = granted_turn(&mut first).unwrap();
        let mut old = (0..6).map(|_| checkout(&mut pool, &to)).collect::<Vec<_>>();
        pool.prepare_links(&to);
        assert_eq!(pool.link_with_room(&to), None);
        // Internal holes survive trimming at the ends. Three arrivals
        // then force a stable compaction before the next full check.
        for i in [4, 2, 1] {
            drop(old.remove(i));
        }
        let mut added = (0..3).map(|_| checkout(&mut pool, &to)).collect::<Vec<_>>();
        pool.prepare_links(&to);
        assert_eq!(pool.link_with_room(&to), None);
        // A watcher installed only on the last addition misses this
        // cancellation for either of the two earlier arrivals.
        drop(added.remove(cancelled));
        pool.prepare_links(&to);
        assert_eq!(pool.link_with_room(&to), Some(0));
        drop(owner);
        for mut receiver in old.into_iter().chain(added) {
            observe_ended_turn(&mut pool).await;
            drop(granted_turn(&mut receiver).unwrap());
        }
        observe_ended_turn(&mut pool).await;
        assert!(pool.dials.is_empty());
    }
}

#[tokio::test]
async fn dial_pool_grants_one_turn_per_destination_in_arrival_order() {
    let destination = PeerDestination::new("127.0.0.1:1".parse().unwrap(), "peer.test");
    let mut pool = dial_pool(4);
    let mut first = checkout(&mut pool, &destination);
    let mut second = checkout(&mut pool, &destination);
    let third = checkout(&mut pool, &destination);
    let mut fourth = checkout(&mut pool, &destination);
    let first_turn = granted_turn(&mut first).expect("the first checkout dials");
    // At most one dial per destination: the others wait for it.
    assert!(granted_turn(&mut second).is_none());
    assert!(granted_turn(&mut fourth).is_none());
    assert_eq!(pool.dials.len(), 1);

    // The first dial fails: the next waiter, and only it, dials.
    drop(first_turn);
    observe_ended_turn(&mut pool).await;
    let second_turn = granted_turn(&mut second).expect("the second checkout dials next");
    assert!(granted_turn(&mut fourth).is_none());

    // A waiter that stopped waiting is passed over.
    drop(third);
    drop(second_turn);
    observe_ended_turn(&mut pool).await;
    let fourth_turn = granted_turn(&mut fourth).expect("the fourth checkout dials last");

    // The last turn fails with nobody waiting: the slot is released.
    drop(fourth_turn);
    observe_ended_turn(&mut pool).await;
    assert!(pool.dials.is_empty());
}

/// The counters of one pooled connection and its idle eviction, with no
/// stream out, for the E1-23 claim/checkout races.
fn idle_eviction_fixture(idle_timeout: Duration) -> ConnectionIdleEviction {
    ConnectionIdleEviction {
        uses: Arc::new(AtomicU64::new(0)),
        handles: Arc::new(AtomicUsize::new(0)),
        stream_permits: Arc::new(Semaphore::new(4)),
        max_streams: 4,
        idle_timeout,
        phase: Arc::new(ClientConnectionEvents::default()),
    }
}

/// A use made early in an idle period is noticed at the next sample,
/// not at the end of the period: the connection is evicted between one
/// and one and a quarter idle timeouts after its last use, wherever in
/// the sampling schedule that use fell.
#[tokio::test]
async fn idle_eviction_follows_the_last_use_by_at_most_a_quarter_more() {
    let idle = Duration::from_secs(60);
    for tenths in 0..=30_u32 {
        let eviction = idle_eviction_fixture(idle);
        let start = Instant::now();
        let last_use = start + idle * tenths / 10 + Duration::from_millis(1);
        let mut used = false;
        let mut mark = None;
        let mut now = start;
        let claimed_at = loop {
            if !used && now >= last_use {
                assert!(record_connection_use(&eviction.uses));
                used = true;
            }
            if eviction.claim_if_idle(&mut mark, now) {
                break now;
            }
            let next = eviction.next_sample(mark, now);
            assert!(next > now, "the sampling schedule stalled");
            // A use between two samples happens before the later one.
            now = next;
            assert!(now < start + idle * 10, "never evicted");
        };
        if used {
            let after = claimed_at.duration_since(last_use);
            assert!(
                after >= idle - Duration::from_millis(1) && after <= idle * 5 / 4,
                "use at {tenths}/10 idle: evicted {after:?} after the last use"
            );
        }
    }
}

/// A checkout served after idle eviction has claimed the connection --
/// between the claim and the close that follows it -- is told the
/// connection is unusable, so the pool dials a replacement instead of
/// handing out a connection that is about to close.
#[tokio::test]
async fn checkout_after_an_idle_claim_finds_the_connection_unusable() {
    let idle = Duration::from_secs(60);
    let eviction = idle_eviction_fixture(idle);
    let start = Instant::now();
    let mut mark = None;
    assert!(!eviction.claim_if_idle(&mut mark, start));
    assert!(!eviction.claim_if_idle(&mut mark, start + idle / 2));
    assert!(eviction.claim_if_idle(&mut mark, start + idle));
    assert!(
        ConnectionHandleLease::checkout(&eviction.uses, &eviction.handles).is_none(),
        "a claimed connection was handed out"
    );
    assert_eq!(eviction.handles.load(Ordering::Acquire), 0);
}

#[test]
fn a_single_handle_only_shares_its_lease_on_clone() {
    let handles = Arc::new(AtomicUsize::new(0));
    let first = ConnectionHandleLease::hold(&handles);
    let second = ConnectionHandleLease::hold(&handles);
    assert!(first.shared.get().is_none());
    assert_eq!(handles.load(Ordering::Acquire), 2);
    let alias = first.clone();
    let another = alias.clone();
    assert_eq!(handles.load(Ordering::Acquire), 2);
    drop((alias, first));
    assert_eq!(handles.load(Ordering::Acquire), 2);
    drop(second);
    assert_eq!(handles.load(Ordering::Acquire), 1);
    drop(another);
    assert_eq!(handles.load(Ordering::Acquire), 0);
}

#[test]
fn simultaneous_first_clones_and_final_drops_release_one_checkout() {
    let handles = Arc::new(AtomicUsize::new(0));
    let lease = ConnectionHandleLease::hold(&handles);
    let together = std::sync::Barrier::new(4);
    let readers = &lease;
    let copies = std::thread::scope(|threads| {
        let mut clones = Vec::new();
        for _ in 0..4 {
            clones.push(threads.spawn(|| {
                together.wait();
                readers.clone()
            }));
        }
        clones
            .into_iter()
            .map(|t| t.join().unwrap())
            .collect::<Vec<_>>()
    });
    drop(lease);
    assert_eq!(handles.load(Ordering::Acquire), 1);
    std::thread::scope(|threads| {
        for copy in copies {
            let together = &together;
            threads.spawn(move || {
                together.wait();
                drop(copy);
            });
        }
    });
    assert_eq!(handles.load(Ordering::Acquire), 0);
}

/// A checkout served just before the idle period ends counts as a use:
/// the pending claim loses, and the connection is not claimed again
/// before a whole new idle period has passed since it was seen unused.
#[tokio::test]
async fn checkout_before_an_idle_claim_restarts_the_idle_period() {
    let idle = Duration::from_secs(60);
    let eviction = idle_eviction_fixture(idle);
    let start = Instant::now();
    let mut mark = None;
    assert!(!eviction.claim_if_idle(&mut mark, start));
    let lease = ConnectionHandleLease::checkout(&eviction.uses, &eviction.handles)
        .expect("an unclaimed connection is handed out");
    // The handle is dropped at once, without an open: the checkout
    // alone must have restarted the idle period.
    drop(lease);
    assert!(
        !eviction.claim_if_idle(&mut mark, start + idle),
        "a connection checked out during the idle period was claimed"
    );
    assert!(!eviction.claim_if_idle(&mut mark, start + idle + idle / 2));
    assert!(eviction.claim_if_idle(&mut mark, start + idle * 2));
}

/// A handle held for many idle periods without an open keeps its
/// connection: it is never claimed under its holder, and an open on it
/// is still admitted.  Once the last clone is dropped the idle period
/// starts over.
#[tokio::test]
async fn held_handle_is_never_claimed_however_long_it_is_held() {
    let idle = Duration::from_secs(60);
    let eviction = idle_eviction_fixture(idle);
    let start = Instant::now();
    let mut mark = None;
    assert!(!eviction.claim_if_idle(&mut mark, start));
    let lease = ConnectionHandleLease::checkout(&eviction.uses, &eviction.handles)
        .expect("an unclaimed connection is handed out");
    let clone = lease.clone();
    for periods in 1..=5 {
        assert!(
            !eviction.claim_if_idle(&mut mark, start + idle * periods),
            "a held connection was claimed after {periods} idle periods"
        );
    }
    drop(lease);
    assert!(!eviction.claim_if_idle(&mut mark, start + idle * 6));
    assert!(
        record_connection_use(&eviction.uses),
        "open on a held handle"
    );
    drop(clone);
    assert_eq!(eviction.handles.load(Ordering::Acquire), 0);
    assert!(!eviction.claim_if_idle(&mut mark, start + idle * 7));
    assert!(!eviction.claim_if_idle(&mut mark, start + idle * 7 + idle / 2));
    assert!(eviction.claim_if_idle(&mut mark, start + idle * 8));
}

#[tokio::test]
async fn checkout_deadline_is_absolute_and_cancellation_wakes_waiters() {
    let cancel = CancellationToken::new();
    let deadline = Instant::now() + Duration::from_millis(35);
    with_checkout_deadline(
        &cancel,
        deadline,
        tokio::time::sleep(Duration::from_millis(10)),
    )
    .await
    .unwrap();
    assert!(matches!(
        with_checkout_deadline(
            &cancel,
            deadline,
            tokio::time::sleep(Duration::from_millis(50)),
        )
        .await,
        Err(PeerTransportError::Timeout)
    ));

    cancel.cancel();
    assert!(matches!(
        with_checkout_deadline(
            &cancel,
            Instant::now() + Duration::from_secs(1),
            tokio::time::sleep(Duration::from_secs(1)),
        )
        .await,
        Err(PeerTransportError::Cancelled)
    ));
}

#[tokio::test]
async fn cancelled_dial_creator_releases_its_pool_marker() {
    let mut pool = dial_pool(4);
    let destination = PeerDestination::new("127.0.0.1:1".parse().unwrap(), "peer.test");
    // A creator whose dial fails releases its turn by dropping it.
    let mut failed = checkout(&mut pool, &destination);
    drop(granted_turn(&mut failed).expect("a dial turn"));
    observe_ended_turn(&mut pool).await;
    assert!(pool.dials.is_empty());

    // A creator that is cancelled while it holds the turn never takes
    // its answer: the turn inside the unread answer is dropped with it.
    let dropped_destination = PeerDestination::new("127.0.0.1:2".parse().unwrap(), "peer.test");
    drop(checkout(&mut pool, &dropped_destination));
    assert_eq!(pool.dials.len(), 1);
    observe_ended_turn(&mut pool).await;
    assert!(pool.dials.is_empty());

    // A creator cancelled before the pool answered is never given one.
    let (reply, answer) = oneshot::channel();
    drop(answer);
    pool.handle(PoolCommand::Checkout {
        destination: dropped_destination,
        spread: false,
        pins: SharedPeerPins::empty().snapshot(),
        local_identity: None,
        reply,
    });
    assert!(pool.dials.is_empty());
}

#[tokio::test]
async fn connection_supervisor_joins_once_and_answers_later_requests_at_once() {
    let (joins, requests) = mpsc::channel(CONNECTION_JOIN_QUEUE);
    let (finish_driver, driver_may_finish) = oneshot::channel::<()>();
    let driver = tokio::spawn(async move {
        let _ = driver_may_finish.await;
        Err(PeerTransportError::PolicyRejected)
    });
    let pin_watcher = tokio::spawn(async {});
    tokio::spawn(supervise_client_connection(requests, driver, pin_watcher));
    let deadline = Instant::now() + Duration::from_secs(5);
    let (reply, mut first) = oneshot::channel();
    assert!(joins.send(JoinRequest { deadline, reply }).await.is_ok());
    // A second caller is answered while the first is still joining.
    let (reply, second) = oneshot::channel();
    assert!(joins.send(JoinRequest { deadline, reply }).await.is_ok());
    assert!(matches!(
        timeout(Duration::from_secs(5), second).await,
        Ok(Ok(Ok(())))
    ));
    assert!(first.try_recv().is_err());

    // The first caller, and only it, gets the driver's own result.
    finish_driver.send(()).unwrap();
    assert!(matches!(
        timeout(Duration::from_secs(5), first).await,
        Ok(Ok(Err(PeerTransportError::PolicyRejected)))
    ));
    let (reply, third) = oneshot::channel();
    assert!(joins.send(JoinRequest { deadline, reply }).await.is_ok());
    assert!(matches!(
        timeout(Duration::from_secs(5), third).await,
        Ok(Ok(Ok(())))
    ));
}

#[tokio::test]
async fn connection_supervisor_aborts_unjoined_tasks_when_the_connection_is_dropped() {
    let (joins, requests) = mpsc::channel::<JoinRequest>(CONNECTION_JOIN_QUEUE);
    let (driver_alive, driver_gone) = oneshot::channel::<()>();
    let (watcher_alive, watcher_gone) = oneshot::channel::<()>();
    let driver = tokio::spawn(async move {
        let _alive = driver_alive;
        std::future::pending::<Result<(), PeerTransportError>>().await
    });
    let pin_watcher = tokio::spawn(async move {
        let _alive = watcher_alive;
        std::future::pending::<()>().await
    });
    tokio::spawn(supervise_client_connection(requests, driver, pin_watcher));

    drop(joins);
    assert!(matches!(
        timeout(Duration::from_secs(5), driver_gone).await,
        Ok(Err(_))
    ));
    assert!(matches!(
        timeout(Duration::from_secs(5), watcher_gone).await,
        Ok(Err(_))
    ));
}

#[tokio::test]
async fn peer_shutdown_uses_one_shared_drain_deadline() {
    let mut tasks = JoinSet::new();
    tasks.spawn(async {
        tokio::time::sleep(Duration::from_secs(60)).await;
        Ok(())
    });
    let started = Instant::now();
    let mut first_error = None;
    let _ = drain_peer_tasks(
        &mut tasks,
        started + Duration::from_millis(25),
        true,
        &mut first_error,
        "test-drain",
    )
    .await;
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(tasks.is_empty());
    assert!(first_error.is_none());
}

#[test]
fn planned_admission_gate_preserves_preboundary_and_rejects_postboundary() {
    let planned = PlannedDrainSignal::new();
    let preadmitted = planned.begin_admission();
    planned.close_admission();

    assert!(preadmitted);
    assert!(!planned.begin_admission());
}

#[test]
fn planned_drain_phase_transition_table() {
    use PlannedDrainEvent::{BeginDrain, CloseAdmission};
    use PlannedDrainPhase::{AdmissionClosed, Draining, Serving};
    let deadline = Instant::now() + Duration::from_secs(30);
    let later = deadline + Duration::from_secs(1);
    assert_eq!(Serving.on_event(CloseAdmission), Ok(AdmissionClosed));
    assert_eq!(
        AdmissionClosed.on_event(BeginDrain(deadline)),
        Ok(Draining(deadline))
    );
    // The drain cannot begin before admission is closed, admission
    // cannot close twice, and a begun drain keeps its deadline.
    for (phase, event) in [
        (Serving, BeginDrain(deadline)),
        (AdmissionClosed, CloseAdmission),
        (Draining(deadline), CloseAdmission),
        (Draining(deadline), BeginDrain(later)),
    ] {
        assert_eq!(phase.on_event(event), Err(IllegalPlannedDrainEvent));
    }
}

#[tokio::test]
async fn planned_drain_signal_publishes_the_deadline_with_the_drain() {
    let planned = PlannedDrainSignal::new();
    let deadline = Instant::now() + Duration::from_secs(30);
    assert_eq!(planned.draining_deadline(), None);
    assert_eq!(
        planned.on_event(PlannedDrainEvent::BeginDrain(deadline)),
        Err(IllegalPlannedDrainEvent)
    );
    assert!(planned.begin_admission() && !planned.is_draining());

    let observer = planned.clone();
    let observed = tokio::spawn(async move {
        observer.draining().await;
        observer.draining_deadline()
    });
    planned.close_admission();
    assert!(planned.admission_closed() && !planned.is_draining());
    planned.begin_drain(deadline);
    // Whoever observes the drain reads its deadline with it.
    assert_eq!(observed.await.unwrap(), Some(deadline));
    planned.begin_drain(deadline + Duration::from_secs(1));
    assert_eq!(planned.draining_deadline(), Some(deadline));
}

#[tokio::test(start_paused = true)]
async fn checkout_race_deadline_returns_a_queued_grant_to_the_next_waiter() {
    let places = Arc::new(Semaphore::new(1));
    let held = places.clone().try_acquire_owned().unwrap();
    let end = Instant::now() + Duration::from_secs(1);
    let checkout = |deadline| {
        mesh_transport::flow::acquire_stream_before(&places, deadline, std::future::pending, || {
            PeerTransportError::Capacity
        })
    };
    let mut first = std::pin::pin!(checkout(end));
    let mut next = std::pin::pin!(checkout(end + Duration::from_secs(1)));
    assert!(futures_util::poll!(&mut first).is_pending());
    assert!(futures_util::poll!(&mut next).is_pending());
    // The semaphore assigns the place before the first task runs again.
    // The deadline is absolute, even if a timer and a grant are both ready.
    tokio::time::advance(Duration::from_secs(1)).await;
    drop(held);
    assert!(matches!(first.await, Err(PeerTransportError::Capacity)));
    let next = next.await.unwrap();
    assert_eq!(places.available_permits(), 0);
    drop(next);
    assert_eq!(places.available_permits(), 1);
}

#[tokio::test(start_paused = true)]
async fn checkout_race_expired_dispatch_does_not_poll_the_sender_again() {
    let cancel = CancellationToken::new();
    let end = Instant::now() + Duration::from_secs(1);
    let polls = std::cell::Cell::new(0);
    let dispatch = std::future::poll_fn(|_| {
        polls.set(polls.get() + 1);
        if polls.get() == 1 {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(())
        }
    });
    let mut task = std::pin::pin!(with_checkout_deadline(&cancel, end, dispatch));
    assert!(futures_util::poll!(&mut task).is_pending());
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(matches!(task.await, Err(PeerTransportError::Timeout)));
    assert_eq!(polls.get(), 1);
    let expired = with_checkout_deadline(&cancel, end, async {
        panic!("dispatched after expiration");
    });
    assert!(matches!(expired.await, Err(PeerTransportError::Timeout)));
}

#[tokio::test]
async fn checkout_race_terminal_close_between_stop_and_grant_returns_one_place() {
    let places = Arc::new(Semaphore::new(2));
    let live = places.clone().try_acquire_owned().unwrap();
    let returning = places.clone().try_acquire_owned().unwrap();
    let local = CancellationToken::new();
    let ended = CancellationToken::new();
    let grant = mesh_transport::flow::acquire_stream_before(
        &places,
        Instant::now() + Duration::from_secs(5),
        || async {
            // The TCP driver signals its own end independently of local
            // cancellation. Inject that end just after the pending poll.
            let mut stopped = std::pin::pin!(ended.cancelled());
            assert!(futures_util::poll!(&mut stopped).is_pending());
            ended.cancel();
            drop(returning);
            std::future::pending::<PeerTransportError>().await
        },
        || PeerTransportError::Capacity,
    )
    .await;
    assert!(grant.is_ok());
    assert_eq!(places.available_permits(), 0);
    assert!(ended.is_cancelled() && !local.is_cancelled());
    assert!(matches!(
        after_stream_wait(
            ClientConnectionPhase::Live,
            &local,
            || ended.is_cancelled(),
            grant
        ),
        Err(PeerTransportError::Quic(_))
    ));
    assert_eq!(places.available_permits(), 1);
    drop(live);
    assert_eq!(places.available_permits(), 2);
}

#[tokio::test]
async fn a_goaway_between_stop_and_grant_returns_only_the_queued_permit() {
    let permits = Arc::new(Semaphore::new(2));
    let held = permits.clone().try_acquire_owned().unwrap();
    let returning = permits.clone().try_acquire_owned().unwrap();
    let local = CancellationToken::new();
    let published = Arc::new(ClientConnectionEvents::default());
    let grant = mesh_transport::flow::acquire_stream_before(
        &permits,
        Instant::now() + Duration::from_secs(5),
        || async {
            // A different thread can deliver this announcement after
            // the stop check but before the next acquisition poll.
            drop(returning);
            publish_client_connection_event(&published, ClientConnectionEvent::RemoteGoAway);
            std::future::pending::<PeerTransportError>().await
        },
        || PeerTransportError::Capacity,
    )
    .await;
    assert!(grant.is_ok());
    assert_eq!(permits.available_permits(), 0);
    let phase = published.current();
    assert!(matches!(
        after_stream_wait(phase, &local, || true, grant),
        Err(PeerTransportError::GoAway)
    ));
    assert_eq!(permits.available_permits(), 1);
    assert!(matches!(
        after_stream_wait(phase, &local, || true, Err(PeerTransportError::Capacity)),
        Err(PeerTransportError::GoAway)
    ));
    local.cancel();
    assert!(matches!(
        after_stream_wait(phase, &local, || true, Err(PeerTransportError::Capacity)),
        Err(PeerTransportError::Cancelled)
    ));
    drop(held);
    assert_eq!(permits.available_permits(), 2);
}

#[tokio::test]
async fn queued_cancellation_racing_a_grant_wins_with_or_without_goaway() {
    for concurrent_goaway in [false, true] {
        let permits = Arc::new(Semaphore::new(2));
        let held = permits.clone().try_acquire_owned().unwrap();
        let returning = permits.clone().try_acquire_owned().unwrap();
        let local = CancellationToken::new();
        let published = ClientConnectionEvents::default();
        let grant = mesh_transport::flow::acquire_stream_before(
            &permits,
            Instant::now() + Duration::from_secs(5),
            || async {
                // Both stop branches went pending. Inject a cancellation
                // and a returned permit before polling the checkout.
                let mut stop = std::pin::pin!(local.cancelled());
                let mut remote = std::pin::pin!(remote_goaway_observed(&published));
                assert!(futures_util::poll!(&mut stop).is_pending());
                assert!(futures_util::poll!(&mut remote).is_pending());
                local.cancel();
                if concurrent_goaway {
                    publish_client_connection_event(
                        &published,
                        ClientConnectionEvent::RemoteGoAway,
                    );
                }
                drop(returning);
                std::future::pending::<PeerTransportError>().await
            },
            || PeerTransportError::Capacity,
        )
        .await;
        assert!(grant.is_ok());
        assert_eq!(permits.available_permits(), 0);
        let phase = published.current();
        assert_eq!(phase.remote_goaway(), concurrent_goaway);
        assert!(matches!(
            after_stream_wait(phase, &local, || true, grant),
            Err(PeerTransportError::Cancelled)
        ));
        assert_eq!(permits.available_permits(), 1);
        assert!(matches!(
            after_stream_wait(phase, &local, || true, Err(PeerTransportError::Capacity)),
            Err(PeerTransportError::Cancelled)
        ));
        drop(held);
        assert_eq!(permits.available_permits(), 2);
    }
}

#[test]
fn published_close_beats_a_queued_deadline_before_token_cancellation() {
    let local = CancellationToken::new();
    for cause in [LocalCloseCause::Shutdown, LocalCloseCause::IdentityRetired] {
        for remote_goaway in [false, true] {
            let phase = ClientConnectionPhase::Closed {
                cause,
                remote_goaway,
            };
            assert!(matches!(
                after_stream_wait(phase, &local, || true, Err(PeerTransportError::Capacity)),
                Err(PeerTransportError::Cancelled)
            ));
        }
    }
}

#[tokio::test]
async fn goaway_registration_survives_cancellation_and_late_waiters() {
    let state = ClientConnectionEvents::default();
    let wait = || async {
        let _waiting = state.register_h2_wait();
        remote_goaway_observed(&state).await;
    };
    let mut active = std::pin::pin!(wait());
    assert!(futures_util::poll!(&mut active).is_pending());
    {
        let mut cancelled = std::pin::pin!(wait());
        assert!(futures_util::poll!(&mut cancelled).is_pending());
        assert_eq!(state.waiting_h2.load(Ordering::Relaxed), 2);
    }
    assert_eq!(state.waiting_h2.load(Ordering::Relaxed), 1);
    assert!(publish_client_connection_event(
        &state,
        ClientConnectionEvent::RemoteGoAway
    ));
    assert!(futures_util::poll!(&mut active).is_ready());
    let mut late = std::pin::pin!(wait());
    assert!(futures_util::poll!(&mut late).is_ready());
    assert_eq!(state.waiting_h2.load(Ordering::Relaxed), 0);
}

#[test]
fn client_connection_phase_transition_table() {
    use ClientConnectionEvent::{IdentityRetired, RemoteGoAway, Shutdown};
    use ClientConnectionPhase::{Closed, Live};
    let closed = |cause, remote_goaway| Closed {
        cause,
        remote_goaway,
    };
    let goaway = ClientConnectionPhase::RemoteGoAway;
    let shutdown = LocalCloseCause::Shutdown;
    let retired = LocalCloseCause::IdentityRetired;
    for (phase, event, next) in [
        (Live, RemoteGoAway, Some(goaway)),
        (Live, Shutdown, Some(closed(shutdown, false))),
        (Live, IdentityRetired, Some(closed(retired, false))),
        (goaway, RemoteGoAway, None),
        (goaway, Shutdown, Some(closed(shutdown, true))),
        (goaway, IdentityRetired, Some(closed(retired, true))),
        (
            closed(shutdown, false),
            RemoteGoAway,
            Some(closed(shutdown, true)),
        ),
        (closed(shutdown, true), RemoteGoAway, None),
        (closed(shutdown, false), Shutdown, None),
        (
            closed(shutdown, true),
            IdentityRetired,
            Some(closed(retired, true)),
        ),
        (
            closed(retired, false),
            RemoteGoAway,
            Some(closed(retired, true)),
        ),
        // A shutdown never demotes a retirement, and nothing reopens.
        (closed(retired, false), Shutdown, None),
        (closed(retired, true), IdentityRetired, None),
    ] {
        let state = ClientConnectionEvents::default();
        if phase.remote_goaway() {
            assert!(publish_client_connection_event(&state, RemoteGoAway));
        }
        if let Closed { cause, .. } = phase {
            let close = match cause {
                LocalCloseCause::Shutdown => Shutdown,
                LocalCloseCause::IdentityRetired => IdentityRetired,
            };
            assert!(publish_client_connection_event(&state, close));
        }
        assert_eq!(state.current(), phase);
        assert_eq!(
            publish_client_connection_event(&state, event),
            next.is_some()
        );
        assert_eq!(
            state.current(),
            next.unwrap_or(phase),
            "{phase:?} + {event:?}"
        );
    }
    assert!(!Live.remote_goaway() && !Live.identity_retired());
    assert!(goaway.remote_goaway() && !goaway.identity_retired());
    assert!(closed(shutdown, true).remote_goaway());
    assert!(!closed(shutdown, true).identity_retired());
    assert!(closed(retired, false).identity_retired());
    assert!(!closed(retired, false).remote_goaway());

    let published = ClientConnectionEvents::default();
    assert!(publish_client_connection_event(&published, RemoteGoAway));
    assert!(!publish_client_connection_event(&published, RemoteGoAway));
    assert!(publish_client_connection_event(&published, IdentityRetired));
    assert_eq!(published.current(), closed(retired, true));
}

fn drained(events: &[DrainEvent]) -> PeerConnectionDrain {
    events
        .iter()
        .fold(PeerConnectionDrain::Serving, |state, event| {
            state
                .on_event(*event)
                .unwrap_or_else(|_| panic!("{state:?} refused {event:?}"))
        })
}

fn report(goaway: bool, streams: bool, close: bool, incomplete: bool) -> DrainReport {
    DrainReport {
        planned_goaway_sent: goaway,
        forced_stream_cancellation: streams,
        forced_connection_close: close,
        drain_join_incomplete: incomplete,
    }
}

#[test]
fn peer_connection_drain_reports_each_route() {
    use DrainEvent as Event;
    use DrainOutcome::{Forced, Incomplete, Joined};
    let planned = [Event::PlannedRequested, Event::GoAwaySent];
    // The planned drain in order: GOAWAY is reported as soon as it is
    // written, and nothing is forced.
    assert_eq!(
        drained(&[Event::PlannedRequested]).report(),
        DrainReport::default()
    );
    assert_eq!(
        drained(&planned).report(),
        report(true, false, false, false)
    );
    let clean = [
        Event::PlannedRequested,
        Event::GoAwaySent,
        Event::H3Complete,
        Event::StreamsReturned,
        Event::TasksJoined(Joined),
    ];
    assert_eq!(drained(&clean).report(), report(true, false, false, false));
    assert_eq!(
        drained(&clean)
            .on_event(Event::PinWatcherAbandoned)
            .unwrap()
            .report(),
        report(true, false, false, true)
    );

    // Cut short: what was forced is reported once the tasks are joined.
    for (cut, joined, expected) in [
        (
            Event::GoAwayFailed,
            Joined,
            report(false, false, false, false),
        ),
        (
            Event::GoAwayFailed,
            Forced,
            report(false, true, true, false),
        ),
        (
            Event::GoAwayDeadline,
            Joined,
            report(false, false, true, false),
        ),
        (
            Event::GoAwayDeadline,
            Incomplete,
            report(false, true, true, true),
        ),
    ] {
        let aborted = drained(&[Event::PlannedRequested, cut]);
        assert_eq!(aborted.report(), DrainReport::default());
        assert_eq!(
            aborted
                .on_event(Event::TasksJoined(joined))
                .unwrap()
                .report(),
            expected,
            "{cut:?} then {joined:?}"
        );
    }
    for (cut, joined, expected) in [
        (Event::H3Failed, Joined, report(true, false, false, false)),
        (Event::Emergency, Joined, report(true, false, false, false)),
        (Event::Emergency, Forced, report(true, true, true, false)),
        (
            Event::Deadline {
                streams_outstanding: false,
            },
            Joined,
            report(true, false, true, false),
        ),
        (
            Event::Deadline {
                streams_outstanding: true,
            },
            Joined,
            report(true, true, true, false),
        ),
    ] {
        let aborted = drained(&[Event::PlannedRequested, Event::GoAwaySent, cut]);
        assert_eq!(aborted.report(), report(true, false, false, false));
        assert_eq!(
            aborted
                .on_event(Event::TasksJoined(joined))
                .unwrap()
                .report(),
            expected,
            "{cut:?} then {joined:?}"
        );
    }
    for cut in [
        Event::Emergency,
        Event::Deadline {
            streams_outstanding: false,
        },
    ] {
        let aborted = drained(&[
            Event::PlannedRequested,
            Event::GoAwaySent,
            Event::H3Complete,
            cut,
            Event::TasksJoined(Joined),
        ]);
        assert_eq!(aborted.report(), report(true, true, true, false), "{cut:?}");
    }

    // The emergency ordering reports its cleanup only when the listener
    // had begun a planned drain.
    for (published, joined, abandoned, expected) in [
        (false, Incomplete, true, DrainReport::default()),
        (true, Joined, false, DrainReport::default()),
        (true, Forced, false, report(false, true, true, false)),
        (true, Incomplete, false, report(false, true, true, true)),
        (true, Joined, true, report(false, false, false, true)),
    ] {
        let mut state = drained(&[
            Event::EmergencyRequested {
                planned_deadline_published: published,
            },
            Event::TasksJoined(joined),
        ]);
        if abandoned {
            state = state.on_event(Event::PinWatcherAbandoned).unwrap();
        }
        assert_eq!(
            state.report(),
            expected,
            "{published} {joined:?} {abandoned}"
        );
    }
}

#[test]
fn peer_connection_drain_refuses_out_of_order_events() {
    use DrainEvent as Event;
    use DrainOutcome::Joined;
    let serving = PeerConnectionDrain::Serving;
    let requested = drained(&[Event::PlannedRequested]);
    let goaway_sent = drained(&[Event::PlannedRequested, Event::GoAwaySent]);
    let h3_complete = drained(&[
        Event::PlannedRequested,
        Event::GoAwaySent,
        Event::H3Complete,
    ]);
    let emergency = drained(&[Event::EmergencyRequested {
        planned_deadline_published: true,
    }]);
    let finished = drained(&[
        Event::EmergencyRequested {
            planned_deadline_published: true,
        },
        Event::TasksJoined(Joined),
    ]);
    for (state, event) in [
        // Nothing drains before serving ends, and serving ends once.
        (serving, Event::GoAwaySent),
        (serving, Event::TasksJoined(Joined)),
        (requested, Event::PlannedRequested),
        // GOAWAY comes before the HTTP/3 boundary, which comes before
        // the streams are joined.
        (requested, Event::H3Complete),
        (requested, Event::StreamsReturned),
        (requested, Event::TasksJoined(Joined)),
        (goaway_sent, Event::GoAwaySent),
        (goaway_sent, Event::StreamsReturned),
        (goaway_sent, Event::TasksJoined(Joined)),
        (h3_complete, Event::H3Complete),
        (h3_complete, Event::H3Failed),
        (h3_complete, Event::TasksJoined(Joined)),
        // The emergency ordering has no planned steps.
        (emergency, Event::GoAwaySent),
        (emergency, Event::PlannedRequested),
        (emergency, Event::PinWatcherAbandoned),
        // A finished connection only records an abandoned pin watcher,
        // and only once.
        (finished, Event::TasksJoined(Joined)),
        (finished, Event::Emergency),
        (
            finished.on_event(Event::PinWatcherAbandoned).unwrap(),
            Event::PinWatcherAbandoned,
        ),
    ] {
        assert_eq!(
            state.on_event(event),
            Err(IllegalDrainEvent),
            "{state:?} + {event:?}"
        );
    }
    assert!(!DrainOutcome::Joined.forced() && !DrainOutcome::Joined.incomplete());
    assert!(DrainOutcome::Forced.forced() && !DrainOutcome::Forced.incomplete());
    assert!(DrainOutcome::Incomplete.forced() && DrainOutcome::Incomplete.incomplete());
}
