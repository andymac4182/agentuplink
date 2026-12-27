//! Ordered peer reads with a shared deadline and one delayed hedge.

use std::{collections::BTreeSet, fmt, time::Duration};
use tokio::{
    task::{JoinError, JoinHandle},
    time::{self, Instant},
};

/// Time and request budget for one lookup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReadLimits {
    /// Absolute cutoff. Set this before discovery to include its cost.
    pub deadline: Instant,
    /// How long to wait before allowing a second concurrent request.
    pub hedge_after: Duration,
    /// Maximum candidates to try, including the initial request and hedge.
    pub max_attempts: usize,
}

impl ReadLimits {
    fn check(self) -> Result<(), ReadTimeout> {
        if Instant::now() >= self.deadline {
            Err(ReadTimeout)
        } else {
            Ok(())
        }
    }
}

/// One observed failure. Clean misses and cancelled losers are silent.
#[derive(Debug)]
pub enum ReadError<E> {
    /// The peer request failed.
    Peer(E),
    /// The caller's verification rejected a value.
    Rejected,
    /// The task failed, for example because a transport panicked.
    Task(JoinError),
}

/// The shared deadline elapsed before a verified hit or an exhaustive miss.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReadTimeout;

impl fmt::Display for ReadTimeout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("peer read deadline elapsed")
    }
}

impl std::error::Error for ReadTimeout {}

/// Select the two distinct cache peers with the lowest scores.
///
/// A peer's score must be stable for a given key. Equal scores break ties
/// by peer ID, independent of iteration order. Use `core::cmp::Reverse`
/// for highest-weight-first ranking. The caller controls placement policy
/// and filters ineligible peers. Selection visits each candidate once,
/// borrows its ID and needs no allocation or clone.
///
/// Pass `preferred_pair(...).into_iter().flatten()` to [`get_from_peers`]
/// for a lookup limited to the two replicas. Wrap each selected peer in an
/// owned fetch when required by the spawned task.
pub fn preferred_pair<'a, P: Ord + ?Sized, S: Ord>(
    peers: impl IntoIterator<Item = &'a P>,
    mut score: impl FnMut(&P) -> S,
) -> [Option<&'a P>; 2] {
    let mut best: [Option<(S, &'a P)>; 2] = [None, None];
    for peer in peers {
        let candidate = (score(peer), peer);
        if best[1].as_ref().is_some_and(|second| &candidate >= second) {
            continue;
        }
        if best[0].as_ref().is_some_and(|first| first.1 == peer) {
            continue;
        }
        if best[0].as_ref().is_none_or(|first| &candidate < first) {
            let previous = best[0].replace(candidate);
            best[1] = previous;
        } else {
            best[1] = Some(candidate);
        }
    }
    best.map(|item| item.map(|(_, id)| id))
}

/// Keep the first `max` distinct remote peers in discovery order.
///
/// Allocations for up to eight peers are reused without cloning IDs.
/// Larger buffers with up to eight requested or available peers move IDs
/// into a compact result. A prefiltered list may still own a large buffer.
/// Callers with an already filtered iterator can pass it directly to
/// [`get_from_peers`].
pub fn unique<P: Ord>(mut peers: Vec<P>, local: &P, max: usize) -> Vec<P> {
    let max = max.min(peers.len());
    if peers.capacity() <= 8 {
        let mut kept = 0;
        for i in 0..peers.len() {
            if kept == max {
                break;
            }
            if &peers[i] != local && !peers[..kept].contains(&peers[i]) {
                peers.swap(i, kept);
                kept += 1;
            }
        }
        peers.truncate(kept);
        return peers;
    }
    if max <= 8 {
        let mut selected = Vec::with_capacity(max);
        for peer in peers {
            if selected.len() == max {
                break;
            }
            if &peer != local && !selected.contains(&peer) {
                selected.push(peer);
            }
        }
        return selected;
    }
    // Filtering an IntoIter can reuse the original allocation. Select
    // borrowed IDs first, then move only winners out in discovery order.
    let mut seen = BTreeSet::new();
    let mut indices = Vec::new();
    for (index, peer) in peers.iter().enumerate() {
        if peer != local && seen.insert(peer) {
            indices.push(index);
            if indices.len() == max {
                break;
            }
        }
    }
    drop(seen);
    for (slot, &source) in indices.iter().enumerate() {
        peers.swap(slot, source);
    }
    peers.truncate(indices.len());
    // Keep the input buffer on an ordinary small reduction. Empty or
    // substantially overprovisioned buffers should not cross network I/O.
    if peers.capacity() > peers.len().saturating_mul(2) {
        peers.shrink_to_fit();
    }
    peers
}

/// The hedge adds at most one concurrent request. Keep the two task
/// handles inline. Poll the survivor before a replacement so a stream of
/// quick misses on one slot cannot hide a completed hit on its sibling.
struct Reads<T> {
    first: Option<JoinHandle<T>>,
    second: Option<JoinHandle<T>>,
}

impl<T: Send + 'static> Reads<T> {
    fn new() -> Self {
        Self {
            first: None,
            second: None,
        }
    }

    fn spawn(&mut self, request: impl Future<Output = T> + Send + 'static) {
        let next = if self.first.is_none() {
            &mut self.first
        } else {
            &mut self.second
        };
        assert!(next.is_none(), "at most one hedge");
        *next = Some(tokio::spawn(request));
    }

    async fn join_next(&mut self) -> Result<T, JoinError> {
        use std::{future::poll_fn, pin::Pin, task::Poll};
        poll_fn(|cx| {
            let first = self.first.as_mut().expect("at least one active read");
            if let Poll::Ready(result) = Pin::new(first).poll(cx) {
                self.first = self.second.take();
                return Poll::Ready(result);
            }
            if let Some(second) = self.second.as_mut()
                && let Poll::Ready(result) = Pin::new(second).poll(cx)
            {
                self.second = None;
                return Poll::Ready(result);
            }
            Poll::Pending
        })
        .await
    }
}

impl<T> Drop for Reads<T> {
    fn drop(&mut self) {
        if let Some(task) = &self.first {
            task.abort();
        }
        if let Some(task) = &self.second {
            task.abort();
        }
    }
}

/// Fetch the sole candidate in the caller's task. The transport must be
/// cooperative when creating, polling and dropping the request. Unlike a
/// spawned attempt, it can borrow the peer, block and transport. Boxed async
/// trait methods already return an unpinned handle to their pinned future.
///
/// There is no hedge. Check the original deadline again after verification.
/// A miss or cancellation is silent. A transport error, rejected value or
/// panicking request reports one fault. The verifier and fault callback are
/// synchronous, just as in [`get_from_peers`].
pub async fn get_one_inline<F, V, E>(
    limits: ReadLimits,
    fetch: impl FnOnce() -> F,
    verify: impl FnOnce(&V) -> bool,
    on_error: impl FnOnce(),
) -> Result<Option<V>, ReadTimeout>
where
    F: Future<Output = Result<Option<V>, E>> + Unpin,
{
    use std::{
        future::poll_fn,
        panic::{AssertUnwindSafe, catch_unwind},
        pin::Pin,
        task::Poll,
    };
    // Match task isolation even if cancellation drops a pending transport.
    struct Pending<T>(Option<T>);
    impl<T> Drop for Pending<T> {
        fn drop(&mut self) {
            if let Some(request) = self.0.take() {
                let _ = catch_unwind(AssertUnwindSafe(|| drop(request)));
            }
        }
    }

    limits.check()?;
    if limits.max_attempts == 0 {
        return Ok(None);
    }
    let mut pending = Pending(catch_unwind(AssertUnwindSafe(fetch)).ok());
    limits.check()?;
    let read = poll_fn(|cx| {
        catch_unwind(AssertUnwindSafe(|| {
            let Some(request) = pending.0.as_mut() else {
                return Poll::Ready(None);
            };
            let result = Pin::new(request).poll(cx);
            if result.is_ready() {
                // A panicking destructor must not publish a successful read.
                drop(pending.0.take());
            }
            result.map(Some)
        }))
        .unwrap_or(Poll::Ready(None))
    });
    let result = time::timeout_at(limits.deadline, read)
        .await
        .map_err(|_| ReadTimeout)?;
    drop(pending);
    limits.check()?;
    match result {
        Some(Ok(Some(value))) => {
            let valid = verify(&value);
            limits.check()?;
            if valid {
                return Ok(Some(value));
            }
        }
        Some(Ok(None)) => return Ok(None),
        _ => {}
    }
    on_error();
    limits.check()?;
    Ok(None)
}

/// Return the first verified value, or `Ok(None)` when candidates run out.
///
/// Starts one request and allows a second after the hedge delay. Each miss
/// or failure frees one slot for an immediate replacement. The timer never
/// resets. Candidates are consumed lazily, in order, without deduplication.
///
/// The iterator, future factory, verifier and error hook run synchronously
/// on the caller and should be short. Put all I/O in the future produced by
/// `fetch`. It runs in a Tokio task and must tolerate cancellation. A hit,
/// timeout or caller cancellation aborts the remaining tasks at their next
/// yield. No peer value is returned before `verify` accepts it.
pub async fn get_from_peers<I, F, V, E>(
    peers: I,
    limits: ReadLimits,
    mut fetch: impl FnMut(I::Item) -> F,
    mut verify: impl FnMut(&V) -> bool,
    mut on_error: impl FnMut(ReadError<E>),
) -> Result<Option<V>, ReadTimeout>
where
    I: IntoIterator,
    F: Future<Output = Result<Option<V>, E>> + Send + 'static,
    V: Send + 'static,
    E: Send + 'static,
{
    limits.check()?;
    let mut peers = peers.into_iter().take(limits.max_attempts).fuse();
    // With at most one candidate there is no second connection to start.
    let mut can_hedge = peers.size_hint().1.is_none_or(|n| n > 1);
    let mut active = Reads::new();
    let mut launch = |active: &mut Reads<_>| -> Result<(), ReadTimeout> {
        limits.check()?;
        let peer = peers.next();
        limits.check()?;
        if let Some(peer) = peer {
            let request = fetch(peer);
            active.spawn(async move {
                // An executor backlog can delay a spawned task's first poll.
                if Instant::now() >= limits.deadline {
                    return Ok(None);
                }
                request.await
            });
        }
        Ok(())
    };

    launch(&mut active)?;
    let expiry = time::sleep_until(limits.deadline);
    let hedge = time::sleep(limits.hedge_after);
    tokio::pin!(expiry, hedge);
    while active.first.is_some() {
        // Only the one-shot hedge can increase the number of active tasks.
        let result = tokio::select! {
            _ = &mut expiry => return Err(ReadTimeout),
            _ = &mut hedge, if can_hedge => {
                can_hedge = false;
                launch(&mut active)?;
                continue;
            }
            result = active.join_next() => result,
        };
        // Tokio can deliver the timer and a completed task in the same poll.
        limits.check()?;
        match result {
            Ok(Ok(Some(value))) => {
                let valid = verify(&value);
                limits.check()?;
                if valid {
                    return Ok(Some(value));
                }
                on_error(ReadError::Rejected);
            }
            Ok(Ok(None)) => {}
            Ok(Err(error)) => on_error(ReadError::Peer(error)),
            Err(error) => on_error(ReadError::Task(error)),
        }
        launch(&mut active)?;
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        future::pending,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering::SeqCst},
        },
        task::{Context, Waker},
    };
    use tokio::task::yield_now;

    fn limits() -> ReadLimits {
        ReadLimits {
            deadline: Instant::now() + Duration::from_millis(100),
            hedge_after: Duration::from_millis(10),
            max_attempts: 7,
        }
    }

    struct Live(Arc<AtomicUsize>);

    impl Live {
        fn enter(count: &Arc<AtomicUsize>) -> Self {
            count.fetch_add(1, SeqCst);
            Self(count.clone())
        }
    }

    impl Drop for Live {
        fn drop(&mut self) {
            self.0.fetch_sub(1, SeqCst);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn inline_attempt_accepts_borrowed_values_and_honors_the_original_budget() {
        use std::future::ready;
        let name = String::from("member");
        let value = || ready(Ok::<_, ()>(Some(&name)));
        let fault = || panic!("unexpected fault");
        let hit = get_one_inline(limits(), value, |v| std::ptr::eq(*v, &name), fault).await;
        assert_eq!(hit, Ok(Some(&name)));

        let mut budget = limits();
        budget.max_attempts = 0;
        let never = || -> std::future::Ready<Result<Option<u8>, ()>> { panic!("out of budget") };
        assert_eq!(
            get_one_inline(budget, never, |_| true, fault).await,
            Ok(None)
        );
        budget.deadline = Instant::now();
        assert_eq!(
            get_one_inline(budget, never, |_| true, fault).await,
            Err(ReadTimeout)
        );
        let budget = limits();
        let late = || {
            Box::pin(async {
                time::sleep_until(budget.deadline).await;
                Ok::<_, ()>(Some(&name))
            })
        };
        assert_eq!(
            get_one_inline(budget, late, |_| panic!("late value"), fault).await,
            Err(ReadTimeout)
        );
    }

    #[cfg(panic = "unwind")]
    #[tokio::test(start_paused = true)]
    async fn inline_attempt_isolates_faults_and_releases_a_cancelled_request_once() {
        use std::{cell::Cell, pin::Pin, task::Poll};
        struct Request<'a>(&'static str, &'a Cell<usize>);
        impl Future for Request<'_> {
            type Output = Result<Option<u8>, ()>;
            fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
                match self.0 {
                    "panic" => panic!("poll"),
                    "cancel" | "timeout" => Poll::Pending,
                    "miss" => Poll::Ready(Ok(None)),
                    "error" => Poll::Ready(Err(())),
                    _ => Poll::Ready(Ok(Some(7))),
                }
            }
        }
        impl Drop for Request<'_> {
            fn drop(&mut self) {
                self.1.set(self.1.get() + 1);
                if matches!(self.0, "drop" | "cancel" | "timeout") {
                    panic!("drop");
                }
            }
        }
        for mode in [
            "new", "panic", "drop", "miss", "error", "reject", "cancel", "timeout",
        ] {
            let drops = Cell::new(0);
            let faults = Cell::new(0);
            let read = get_one_inline(
                limits(),
                || {
                    assert_ne!(mode, "new");
                    Request(mode, &drops)
                },
                |_| mode != "reject",
                || faults.set(faults.get() + 1),
            );
            if mode == "cancel" {
                tokio::select! {
                    biased;
                    _=read => panic!("blocked request finished"),
                    ()=std::future::ready(()) => {}
                }
            } else if mode == "timeout" {
                assert_eq!(read.await, Err(ReadTimeout));
            } else {
                assert_eq!(read.await, Ok(None));
            }
            assert_eq!(drops.get(), usize::from(mode != "new"));
            assert_eq!(
                faults.get(),
                usize::from(!matches!(mode, "miss" | "cancel" | "timeout"))
            );
        }
    }

    #[test]
    fn placement_matches_sort_and_dedup_for_every_short_list() {
        // All ordered lists of up to six peers chosen from four IDs, with
        // deliberate ties, duplicates and no Copy/Clone bound on the score.
        #[derive(PartialEq, Eq, PartialOrd, Ord)]
        struct Score(u32);
        for len in 0..=6 {
            for mut bits in 0..4u32.pow(len) {
                let ids: Vec<_> = (0..len)
                    .map(|_| {
                        let id = bits % 4;
                        bits /= 4;
                        id
                    })
                    .collect();
                let mut expected = ids.clone();
                expected.sort_unstable_by_key(|id| (*id % 2, *id));
                expected.dedup();
                let got = preferred_pair(&ids, |id| Score(*id % 2));
                assert_eq!(got, [expected.first(), expected.get(1)]);
            }
        }
        let peers = ["c", "b", "a", "c"];
        assert_eq!(preferred_pair(peers, |_| 0), [Some("a"), Some("b")]);
        assert_eq!(
            preferred_pair(peers, |id| core::cmp::Reverse(id.as_bytes()[0])),
            [Some("c"), Some("b")]
        );
    }

    #[test]
    fn small_attempt_limit_moves_ids_out_of_a_large_discovery() {
        let peers: Vec<_> = (0..1_024).map(|i| format!("peer-{}", i / 2)).collect();
        let first_name = peers[2].as_ptr();
        let next_name = peers[4].as_ptr();
        let selected = unique(peers, &"peer-0".to_string(), 2);
        assert_eq!(selected, ["peer-1", "peer-2"]);
        assert_eq!(selected[0].as_ptr(), first_name);
        assert_eq!(selected[1].as_ptr(), next_name);
        assert_eq!(selected.capacity(), 2);
    }

    #[test]
    fn filtered_discovery_does_not_pin_an_oversized_buffer() {
        let mut peers = Vec::with_capacity(65_536);
        peers.extend(["self", "p1", "p1", "p2"].map(str::to_owned));
        let first = peers[1].as_ptr();
        let selected = unique(peers, &"self".to_owned(), usize::MAX);
        assert_eq!(selected, ["p1", "p2"]);
        assert_eq!(selected[0].as_ptr(), first);
        assert!(selected.capacity() <= 4);
    }

    #[test]
    fn selecting_more_than_eight_moves_non_clone_ids_and_releases_slack() {
        #[derive(Debug, Eq, Ord, PartialEq, PartialOrd)]
        struct Id(usize);
        let mut peers = Vec::with_capacity(65_536);
        peers.extend((0..64).map(|n| Id(n % 16)));
        let selected = unique(peers, &Id(4), 14);
        let expected: Vec<_> = (0..15).filter(|&n| n != 4).map(Id).collect();
        assert_eq!(selected, expected);
        assert!(selected.capacity() <= 28);
    }

    #[test]
    fn remote_order_and_short_list_storage_are_preserved() {
        let ids = [0, 7, 7, 4, 0, 8, 5, 2, 6];
        for len in 0..=ids.len() {
            for cap in 0..=len + 1 {
                let peers = ids[..len].to_vec();
                let allocation = peers.as_ptr();
                let mut expected = Vec::new();
                for id in &peers {
                    if *id != 0 && !expected.contains(id) {
                        expected.push(*id);
                    }
                }
                expected.truncate(cap);
                let got = unique(peers, &0, cap);
                assert_eq!(got, expected);
                if len <= 8 {
                    assert_eq!(got.as_ptr(), allocation);
                }
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn expired_or_empty_budgets_never_consume_candidates() {
        let expired = ReadLimits {
            deadline: Instant::now(),
            ..limits()
        };
        let disabled = ReadLimits {
            max_attempts: 0,
            ..limits()
        };
        for (n, budget, expected) in [
            (1, expired, Err(ReadTimeout)),
            (1, disabled, Ok(None)),
            (0, limits(), Ok(None)),
        ] {
            let result = get_from_peers(
                (0..n).inspect(|_| panic!("unexpected candidate")),
                budget,
                |_| async { Ok::<_, ()>(Some(1)) },
                |_| true,
                |_| panic!("unexpected failure"),
            )
            .await;
            assert_eq!(result, expected);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn immediate_replacements_report_failures_and_ignore_clean_misses() {
        let start = Instant::now();
        let mut events = Vec::new();
        let mut verified = Vec::new();
        let result = get_from_peers(
            ["miss", "broken", "bad", "good", "unused"],
            limits(),
            |peer| async move {
                match peer {
                    "miss" => Ok(None),
                    "broken" => Err("transport"),
                    value => Ok(Some(value)),
                }
            },
            |value| {
                verified.push(*value);
                *value == "good"
            },
            |error| {
                events.push(match error {
                    ReadError::Peer(error) => error,
                    ReadError::Rejected => "rejected",
                    ReadError::Task(_) => panic!("unexpected task failure"),
                })
            },
        )
        .await;
        assert_eq!(result, Ok(Some("good")));
        assert_eq!(events, ["transport", "rejected"]);
        assert_eq!(verified, ["bad", "good"]);
        assert_eq!(Instant::now(), start);
    }

    #[cfg(panic = "unwind")]
    #[tokio::test(start_paused = true)]
    async fn panicking_transport_does_not_prevent_a_later_hit() {
        let mut errors = 0;
        let result = get_from_peers(
            [0, 1],
            limits(),
            |id| async move {
                assert_ne!(id, 0, "transport failed");
                Ok::<_, ()>(Some(id))
            },
            |_| true,
            |error| {
                assert!(matches!(error, ReadError::Task(e) if e.is_panic()));
                errors += 1;
            },
        )
        .await;
        assert_eq!(result, Ok(Some(1)));
        assert_eq!(errors, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn delayed_hedge_wins_and_releases_the_slow_request() {
        let live = Arc::new(AtomicUsize::new(0));
        let mut starts = Vec::new();
        let budget = limits();
        let result = get_from_peers(
            0..,
            budget,
            |id| {
                starts.push(Instant::now());
                let guard = Live::enter(&live);
                async move {
                    let _guard = guard;
                    if id == 0 {
                        pending::<()>().await;
                    }
                    Ok::<_, ()>(Some(id))
                }
            },
            |id| *id == 1,
            |_| panic!("loser cancellation reported as failure"),
        )
        .await;
        assert_eq!(result, Ok(Some(1)));
        assert_eq!(starts.len(), 2);
        assert!(starts[1] >= starts[0] + budget.hedge_after);
        yield_now().await;
        assert_eq!(live.load(SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn lazy_infinite_source_never_exceeds_two_requests_or_the_attempt_cap() {
        let live = Arc::new(AtomicUsize::new(0));
        let mut peak = 0;
        let mut consumed = 0;
        let budget = limits();
        let result = get_from_peers(
            (0..).inspect(|_| consumed += 1),
            budget,
            |_| {
                let guard = Live::enter(&live);
                peak = peak.max(live.load(SeqCst));
                async move {
                    let _guard = guard;
                    time::sleep(Duration::from_millis(15)).await;
                    Ok::<Option<()>, ()>(None)
                }
            },
            |_| panic!("verified a miss"),
            |_| panic!("counted a miss as failure"),
        )
        .await;
        assert_eq!(result, Ok(None));
        assert_eq!(consumed, budget.max_attempts);
        assert_eq!(peak, 2);
        assert_eq!(live.load(SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn timeout_and_caller_drop_abort_both_requests() {
        for caller_drops in [false, true] {
            let live = Arc::new(AtomicUsize::new(0));
            let mut attempts = 0;
            let lookup = get_from_peers(
                0..,
                limits(),
                |_| {
                    attempts += 1;
                    let guard = Live::enter(&live);
                    async move {
                        let _guard = guard;
                        pending::<Result<Option<()>, ()>>().await
                    }
                },
                |_| panic!("no response"),
                |_| panic!("unexpected error"),
            );
            if caller_drops {
                assert!(
                    time::timeout(Duration::from_millis(25), lookup)
                        .await
                        .is_err()
                );
            } else {
                assert_eq!(lookup.await, Err(ReadTimeout));
            }
            yield_now().await;
            assert_eq!(attempts, 2);
            assert_eq!(live.load(SeqCst), 0);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn delayed_first_poll_or_completed_task_cannot_escape_deadline() {
        for completed in [false, true] {
            let mut starts = 0;
            let polled = Arc::new(AtomicUsize::new(0));
            let budget = limits();
            {
                let lookup = get_from_peers(
                    0..,
                    budget,
                    |_| {
                        starts += 1;
                        let polled = polled.clone();
                        async move {
                            polled.fetch_add(1, SeqCst);
                            Ok::<Option<()>, ()>(None)
                        }
                    },
                    |_| panic!("verified a miss"),
                    |_| panic!("unexpected error"),
                );
                tokio::pin!(lookup);
                // Simulate an idle caller whose executor cannot poll it
                // again until the exact cutoff, even if a miss is ready.
                assert!(
                    lookup
                        .as_mut()
                        .poll(&mut Context::from_waker(Waker::noop()))
                        .is_pending()
                );
                if completed {
                    yield_now().await;
                }
                time::advance(budget.deadline - Instant::now()).await;
                assert_eq!(lookup.await, Err(ReadTimeout));
            }
            assert_eq!(starts, 1);
            assert_eq!(polled.load(SeqCst), usize::from(completed));
        }
    }

    #[tokio::test]
    async fn a_ready_survivor_goes_before_its_replacement() {
        let mut slots = Reads::new();
        slots.spawn(async { 1 });
        slots.spawn(async { 2 });
        while !slots.first.as_ref().unwrap().is_finished()
            || !slots.second.as_ref().unwrap().is_finished()
        {
            yield_now().await;
        }
        assert_eq!(slots.join_next().await.unwrap(), 1);
        slots.spawn(async { 3 });
        while !slots.second.as_ref().unwrap().is_finished() {
            yield_now().await;
        }
        assert_eq!(slots.join_next().await.unwrap(), 2);
        assert_eq!(slots.join_next().await.unwrap(), 3);
        assert!(slots.first.is_none() && slots.second.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn a_pending_handle_can_be_polled_again_after_another_branch_wins() {
        let mut slots = Reads::new();
        let (send, receive) = tokio::sync::oneshot::channel::<u8>();
        slots.spawn(async move { receive.await.unwrap() });
        tokio::select! {
            biased;
            result = slots.join_next() => panic!("early result: {result:?}"),
            () = std::future::ready(()) => {}
        }
        slots.spawn(async { 2 });
        assert_eq!(slots.join_next().await.unwrap(), 2);
        send.send(1).unwrap();
        assert_eq!(slots.join_next().await.unwrap(), 1);
        assert!(slots.first.is_none() && slots.second.is_none());
    }
}
