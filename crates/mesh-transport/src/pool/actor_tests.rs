//! Dial turns, the line behind each of them and the choice between several
//! links, one step of the pool's task at a time.

use tokio::time::timeout;

use super::*;
use crate::pool::tests::{Fake, FakeAdapter, Key, key, limits};

type Task = PoolTask<FakeAdapter>;

fn on_link(key: &Key, link: usize) -> Key {
    Key {
        link,
        ..key.clone()
    }
}

fn waiter(reply: oneshot::Sender<Result<Decision<FakeAdapter>, PoolError>>) -> Waiter<FakeAdapter> {
    Waiter {
        admission: Fake::default(),
        reply,
    }
}

/// Task row M7-C224. The way to a link with room is looked for on every
/// request, so it may grow with the number of links and no faster.
#[test]
fn finding_a_link_with_room_takes_a_few_steps_for_each_link() {
    const STREAMS: usize = 8;
    let limits = PoolLimits {
        max_links: 512,
        reserved_links: 64,
        max_destinations: 512,
        max_streams_per_link: STREAMS,
        ..limits()
    };
    for links in [32_usize, 128, 448] {
        let view = Arc::new(ArcSwap::from_pointee(Vec::new()));
        let stop = CancellationToken::new();
        let permits = Arc::new(Semaphore::new(links));
        let mut pool = Task::new(limits.clone(), stop, view, permits, FakeAdapter::default());
        let to = key(1, "peer.test");
        for link in 0..links {
            // Its dial is out, and as many wait for it as it can carry.
            let (_, outcome) = oneshot::channel();
            let waiters = (0..STREAMS).map(|_| waiter(oneshot::channel().0)).collect();
            let to = on_link(&to, link);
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

fn dial_pool(max_destinations: usize) -> Task {
    Task::new(
        PoolLimits {
            max_destinations,
            max_waiters: usize::MAX,
            ..limits()
        },
        CancellationToken::new(),
        Arc::new(ArcSwap::from_pointee(Vec::new())),
        Arc::new(Semaphore::new(4)),
        FakeAdapter::default(),
    )
}

fn checkout(
    pool: &mut Task,
    destination: &Key,
) -> oneshot::Receiver<Result<Decision<FakeAdapter>, PoolError>> {
    let (reply, answer) = oneshot::channel();
    pool.handle(Command::Checkout {
        key: destination.clone(),
        any_link: false,
        waiter: waiter(reply),
    });
    answer
}

/// The dial turn a checkout was answered with, when it was.
fn granted_turn(
    answer: &mut oneshot::Receiver<Result<Decision<FakeAdapter>, PoolError>>,
) -> Option<DialTurn<FakeAdapter>> {
    match answer.try_recv() {
        Ok(Ok(Decision::Dial(turn, Granted { previous, .. }))) => {
            assert!(previous.is_none());
            Some(turn)
        }
        Ok(Ok(Decision::Reuse(_))) => panic!("nothing is pooled in this fixture"),
        Ok(Err(error)) => panic!("checkout refused: {error:?}"),
        Err(_) => None,
    }
}

/// Let the pool observe one ended dial turn, as its task does.
async fn observe_ended_turn(pool: &mut Task) {
    let (destination, outcome) = timeout(Duration::from_secs(5), pool.turn_ended())
        .await
        .expect("a dial turn ended");
    pool.finish_turn(destination, outcome);
}

fn assert_active_dials(pool: &Task, expected: usize) {
    let dials = &pool.dials;
    assert_eq!(
        dials.primary_turns.len() + dials.secondary_turns.len(),
        expected
    );
    for (key, _) in dials.primary_turns.iter().chain(&dials.secondary_turns) {
        assert!(matches!(dials.get(key), Some(DialSlot::Dialing { .. })));
    }
    assert_eq!(
        pool.dials
            .values()
            .filter(|s| matches!(s, DialSlot::Dialing { .. }))
            .count(),
        expected
    );
}

/// A poll while one dial is outstanding used to walk both entire maps.
#[tokio::test]
async fn dial_pool_polls_only_active_turns_among_twenty_thousand_idle_slots() {
    fn pending(pool: &mut Task, count: usize) {
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        steps::take();
        assert!(std::pin::pin!(pool.turn_ended()).poll(&mut cx).is_pending());
        assert_eq!(steps::take(), (0, count));
    }

    let mut pool = dial_pool(20_003);
    for port in 1..=10_000 {
        let to = key(port, "idle.test");
        pool.dials.insert(on_link(&to, 1), DialSlot::Idle);
        pool.dials.insert(to, DialSlot::Idle);
    }
    pending(&mut pool, 0);
    let a = key(1, "busy.test");
    let b = key(2, "busy.test");
    let extra = on_link(&a, 1);
    let owner = granted_turn(&mut checkout(&mut pool, &a)).unwrap();
    let second = granted_turn(&mut checkout(&mut pool, &b)).unwrap();
    let sibling = granted_turn(&mut checkout(&mut pool, &extra)).unwrap();
    let mut queued = checkout(&mut pool, &b);
    pending(&mut pool, 3);

    // The first dial is still pending. Completing another one in its
    // class must remove the right receiver and rearm its successor.
    drop(second);
    observe_ended_turn(&mut pool).await;
    let replacement = granted_turn(&mut queued).unwrap();
    assert_active_dials(&pool, 3);
    pending(&mut pool, 3);
    drop(sibling);
    observe_ended_turn(&mut pool).await;
    pending(&mut pool, 2);
    drop(replacement);
    observe_ended_turn(&mut pool).await;
    pending(&mut pool, 1);
    drop(owner);
    observe_ended_turn(&mut pool).await;
    pending(&mut pool, 0);
    assert_active_dials(&pool, 0);
    assert_eq!(pool.dials.len(), 20_000);
}

#[tokio::test]
async fn dial_pool_regrant_does_not_overtake_an_older_ready_turn_in_its_class() {
    let mut pool = dial_pool(3);
    let peers = [1, 2, 3].map(|port| key(port, "peer.test"));
    let owners = peers
        .each_ref()
        .map(|to| granted_turn(&mut checkout(&mut pool, to)).unwrap());
    let mut follower = checkout(&mut pool, &peers[0]);
    drop(owners);
    observe_ended_turn(&mut pool).await;
    drop(granted_turn(&mut follower).unwrap());
    for expected in [&peers[1], &peers[2], &peers[0]] {
        let (to, result) = timeout(Duration::from_secs(5), pool.turn_ended())
            .await
            .unwrap();
        assert_eq!(&to, expected);
        pool.finish_turn(to, result);
    }
    assert_active_dials(&pool, 0);
    assert!(pool.dials.is_empty());
}

#[tokio::test]
async fn dial_pool_reuses_cancelled_holes_beyond_an_inline_bitmap() {
    const GAPS: &[usize] = &[
        0, 1, 31, 63, 64, 65, 127, 447, 448, 511, 512, 513, 1023, 1024, 1025, 2047, 2048, 2049,
    ];
    let mut pool = dial_pool(4096);
    pool.limits.max_links = 4096;
    pool.limits.max_streams_per_link = 2;
    let base = key(32, "peer.test");
    let mut requested = on_link(&base, usize::MAX);
    let original = requested.clone();
    let name = requested.destination.1.as_ptr();
    let mut owners = Vec::new();
    for index in 0..=2050 {
        if GAPS.contains(&index) {
            assert_eq!(pool.choose_link(&mut requested), Some(index));
        }
        let key = on_link(&base, index);
        owners.push(granted_turn(&mut checkout(&mut pool, &key)));
        assert!(owners[index].is_some());
    }
    // Very high link numbers must not choose the size of a temporary table.
    let _sparse = granted_turn(&mut checkout(&mut pool, &requested)).unwrap();
    // Other peers may be using exactly the link numbers we retire.
    let same_address = on_link(&key(32, "other.test"), 2048);
    let same_name = on_link(&key(33, "peer.test"), 2049);
    let _other_name = granted_turn(&mut checkout(&mut pool, &same_address)).unwrap();
    let _other_address = granted_turn(&mut checkout(&mut pool, &same_name)).unwrap();
    for &gap in GAPS {
        drop(owners[gap].take().unwrap());
        observe_ended_turn(&mut pool).await;
        assert_eq!(pool.choose_link(&mut requested), Some(gap));
        assert_eq!(requested, original);
        assert_eq!(requested.destination.1.as_ptr(), name);
        pool.limits.max_links = pool.dials.len();
        assert_eq!(pool.choose_link(&mut requested), (gap == 0).then_some(0));
        pool.limits.max_links = 4096;
        let key = on_link(&base, gap);
        owners[gap] = Some(granted_turn(&mut checkout(&mut pool, &key)).unwrap());
        assert_active_dials(&pool, owners.len() + 3);
    }
}

#[tokio::test]
async fn dial_pool_ready_primary_and_secondary_regrants_take_turns() {
    const DEPTH: usize = 12;
    let mut pool = dial_pool(2);
    let dst = key(25, "peer.test");
    let mut owners = Vec::new();
    let mut lines = [VecDeque::new(), VecDeque::new()];
    for (index, line) in lines.iter_mut().enumerate() {
        let to = on_link(&dst, index);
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
    pool.limits.max_links = 8;
    pool.limits.max_streams_per_link = 8;
    let key = key(31, "peer.test");
    let mut secondary = on_link(&key, 1);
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
        let key = key(port, "peer.test");
        pool.dials.insert(key, DialSlot::Idle);
    }
    for port in [1, 127, 129] {
        let mut requested = on_link(&key(port, "peer.test"), 13);
        let original = requested.clone();
        let name = requested.destination.1.as_ptr();
        steps::take();
        assert_eq!(pool.choose_link(&mut requested), Some(0));
        let (comparisons, _) = steps::take();
        assert_eq!(comparisons, 0);
        assert_eq!(requested, original);
        assert_eq!(requested.destination.1.as_ptr(), name);
    }
}

#[tokio::test]
async fn dial_pool_scans_secondary_links_without_losing_pending_turns() {
    let mut pool = dial_pool(16);
    pool.limits.max_streams_per_link = 8;
    pool.limits.max_links = 16;
    let mut primary = key(14, "peer.test");
    let mut extra = on_link(&primary, 1);
    let mut unrelated = key(15, "other.test");
    let stale = on_link(&unrelated, 2);
    let active = on_link(&unrelated, 3);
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
    let a = key(1, "peer.test");
    let b = key(2, "peer.test");
    let idle = key(3, "peer.test");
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
    let to = key(1, "peer.test");
    let turn = granted_turn(&mut checkout(&mut pool, &to)).unwrap();
    drop(checkout(&mut pool, &to));
    let (reply, mut ack) = oneshot::channel();
    pool.handle(Command::BeginShutdown { reply });
    assert!(ack.try_recv().unwrap().is_empty());
    assert!(pool.cancel.is_cancelled());
    let (reply, mut ack) = oneshot::channel();
    pool.handle(Command::Clear { reply });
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
        let actor = tokio::spawn(run(rx, dial_pool(1)));
        for port in 1..=16 {
            let (reply, answer) = oneshot::channel();
            assert!(
                tx.send(Command::Checkout {
                    key: key(port, "peer.test"),
                    any_link: false,
                    waiter: waiter(reply)
                })
                .await
                .is_ok()
            );
            let Ok(Ok(Decision::Dial(turn, _))) = answer.await else {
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
    let destination = key(1, "peer.test");
    let other = key(2, "peer.test");
    let mut pool = dial_pool(1);
    let mut first = checkout(&mut pool, &destination);
    let abandoned = granted_turn(&mut first).expect("the first checkout dials");
    // The destination being dialed is accounted against the pool bound.
    assert!(matches!(
        checkout(&mut pool, &other).try_recv(),
        Ok(Err(PoolError::Capacity))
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
        Ok(Err(PoolError::Capacity))
    ));
    drop(replacement_turn);
    observe_ended_turn(&mut pool).await;
    let mut admitted = checkout(&mut pool, &other);
    assert!(granted_turn(&mut admitted).is_some());
}

#[tokio::test]
async fn dial_pool_bounds_cancelled_retries_and_keeps_live_callers_in_order() {
    let destination = key(1, "peer.test");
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
    let destination = key(1, "peer.test");
    let mut pool = dial_pool(4);
    pool.limits.max_streams_per_link = 8;
    pool.limits.max_links = 4;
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
    pool.handle(Command::Checkout {
        key: destination.clone(),
        any_link: true,
        waiter: waiter(reply),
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
    let to = key(1, "peer.test");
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
    let to = key(1, "peer.test");
    let mut pool = dial_pool(1);
    pool.dials.insert(to.clone(), DialSlot::Idle);
    let (reply, answer) = oneshot::channel();
    drop(answer);
    pool.handle(Command::Checkout {
        key: to.clone(),
        any_link: false,
        waiter: waiter(reply),
    });
    assert!(matches!(pool.dials.get(&to), Some(DialSlot::Idle)));
    assert_eq!(pool.permits_taken(), 1);
}

#[tokio::test]
async fn dial_pool_rechecks_a_full_line_after_a_middle_waiter_cancels() {
    let to = key(1, "peer.test");
    let mut pool = dial_pool(4);
    pool.limits.max_streams_per_link = 8;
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
    let to = key(1, "peer.test");
    let mut pool = dial_pool(1);
    pool.limits.max_links = 1;
    pool.limits.max_streams_per_link = 8;
    let mut first = checkout(&mut pool, &to);
    let owner = granted_turn(&mut first).unwrap();
    let mut line = (0..6)
        .map(|_| checkout(&mut pool, &to))
        .collect::<VecDeque<_>>();
    let spread = |pool: &mut Task| {
        let (reply, answer) = oneshot::channel();
        pool.handle(Command::Checkout {
            key: to.clone(),
            any_link: true,
            waiter: waiter(reply),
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
                Ok(Err(PoolError::Capacity))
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
        Ok(Err(PoolError::Capacity))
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
        let to = key(1, "peer.test");
        let mut pool = dial_pool(1);
        pool.limits.max_links = 1;
        pool.limits.max_streams_per_link = 8;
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
    let to = key(1, "peer.test");
    for cancelled in 0..3 {
        let mut pool = dial_pool(1);
        pool.limits.max_links = 1;
        pool.limits.max_streams_per_link = 8;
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
    let destination = key(1, "peer.test");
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

#[tokio::test]
async fn cancelled_dial_creator_releases_its_pool_marker() {
    let mut pool = dial_pool(4);
    let destination = key(1, "peer.test");
    // A creator whose dial fails releases its turn by dropping it.
    let mut failed = checkout(&mut pool, &destination);
    drop(granted_turn(&mut failed).expect("a dial turn"));
    observe_ended_turn(&mut pool).await;
    assert!(pool.dials.is_empty());

    // A creator that is cancelled while it holds the turn never takes
    // its answer: the turn inside the unread answer is dropped with it.
    let dropped_destination = key(2, "peer.test");
    drop(checkout(&mut pool, &dropped_destination));
    assert_eq!(pool.dials.len(), 1);
    observe_ended_turn(&mut pool).await;
    assert!(pool.dials.is_empty());

    // A creator cancelled before the pool answered is never given one.
    let (reply, answer) = oneshot::channel();
    drop(answer);
    pool.handle(Command::Checkout {
        key: dropped_destination,
        any_link: false,
        waiter: waiter(reply),
    });
    assert!(pool.dials.is_empty());
}
