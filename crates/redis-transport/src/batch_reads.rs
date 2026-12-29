//! Drain a contiguous run of explicitly marked compatible reads.
//!
//! Writes, connection-affine operations and unclassified commands are
//! barriers.  A later read never moves across one of them.  Each original
//! request keeps its own result, including a Redis error.

use std::collections::VecDeque;

use tokio::time::Instant;

/// How the caller classified one queued operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpKind {
    /// Eligible to share a read batch with adjacent compatible reads.
    Read,
    /// A mutation.  Nothing after it joins a batch that started before it.
    Write,
    /// Needs this connection to itself, or changes connection state.
    Affine,
    /// Semantics are not known, so it is treated as a barrier.
    Unknown,
}

/// One already-queued operation.
#[derive(Clone, Debug)]
pub struct QueuedOp<T> {
    pub kind: OpKind,
    pub ready: bool,
    pub cancelled: bool,
    pub commands: usize,
    pub request_bytes: usize,
    pub expected_reply_bytes: usize,
    pub deadline: Instant,
    pub payload: T,
}

/// Command, request-byte and expected-reply limits for one read batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchLimits {
    pub commands: usize,
    pub request_bytes: usize,
    pub reply_bytes: usize,
    /// Hard ceiling for one request that is allowed to run alone.
    pub request_limit: usize,
}

impl Default for BatchLimits {
    fn default() -> Self {
        Self {
            commands: 64,
            request_bytes: 16 * 1024,
            reply_bytes: 64 * 1024,
            request_limit: 4 * 1024 * 1024,
        }
    }
}

/// Why a drain stopped, for tests and diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrainStop {
    Empty,
    Barrier,
    NotReady,
    Limit,
    LoneOversized,
}

/// Drop cancelled or expired heads, then take a contiguous run of ready
/// compatible reads.  A lone read is returned immediately.  A valid read
/// larger than the batch window is returned alone. An empty batch with
/// [`DrainStop::Limit`] leaves an invalid head for the caller to reject.
pub fn drain_reads<T>(
    queue: &mut VecDeque<QueuedOp<T>>,
    limits: BatchLimits,
    now: Instant,
) -> (Vec<QueuedOp<T>>, DrainStop) {
    let limits = BatchLimits {
        commands: limits.commands.max(1),
        request_bytes: limits.request_bytes.max(1),
        reply_bytes: limits.reply_bytes.max(1),
        request_limit: limits.request_limit.max(1),
    };
    discard_dead(queue, now);
    let Some(front) = queue.front() else {
        return (Vec::new(), DrainStop::Empty);
    };
    if !front.ready {
        return (Vec::new(), DrainStop::NotReady);
    }
    if front.kind != OpKind::Read {
        return (Vec::new(), DrainStop::Barrier);
    }
    if front.request_bytes > limits.request_limit || front.commands == 0 {
        return (Vec::new(), DrainStop::Limit);
    }
    if front.request_bytes > limits.request_bytes
        || front.commands > limits.commands
        || front.expected_reply_bytes > limits.reply_bytes
    {
        let one = queue.pop_front().expect("front");
        return (vec![one], DrainStop::LoneOversized);
    }

    let mut taken = Vec::new();
    let mut commands = 0usize;
    let mut request_bytes = 0usize;
    let mut reply_bytes = 0usize;
    while let Some(next) = queue.front() {
        if next.cancelled || next.deadline <= now {
            let _ = queue.pop_front();
            continue;
        }
        if !next.ready {
            return (taken, DrainStop::NotReady);
        }
        if next.kind != OpKind::Read {
            return (taken, DrainStop::Barrier);
        }
        let next_commands = commands.saturating_add(next.commands);
        let next_bytes = request_bytes.saturating_add(next.request_bytes);
        let next_reply = reply_bytes.saturating_add(next.expected_reply_bytes);
        if !taken.is_empty()
            && (next.commands == 0
                || next.request_bytes > limits.request_limit
                || next_commands > limits.commands
                || next_bytes > limits.request_bytes
                || next_reply > limits.reply_bytes)
        {
            return (taken, DrainStop::Limit);
        }
        if taken.is_empty()
            && (next.request_bytes > limits.request_bytes
                || next.commands > limits.commands
                || next.expected_reply_bytes > limits.reply_bytes)
        {
            let one = queue.pop_front().expect("front");
            return (vec![one], DrainStop::LoneOversized);
        }
        commands = next_commands;
        request_bytes = next_bytes;
        reply_bytes = next_reply;
        taken.push(queue.pop_front().expect("front"));
    }
    (taken, DrainStop::Empty)
}

fn discard_dead<T>(queue: &mut VecDeque<QueuedOp<T>>, now: Instant) {
    while queue
        .front()
        .is_some_and(|op| op.cancelled || op.deadline <= now)
    {
        let _ = queue.pop_front();
    }
}

/// Remove a cancelled operation wherever it sits, without moving later
/// reads across a remaining barrier.
pub fn cancel_at<T>(queue: &mut VecDeque<QueuedOp<T>>, index: usize) {
    if let Some(op) = queue.get_mut(index) {
        op.cancelled = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt, duplex},
        time::Instant,
    };

    use crate::{Request, SharedConfig, Value, share_verified};

    fn read(
        name: &'static str,
        bytes: usize,
        reply: usize,
        deadline: Instant,
    ) -> QueuedOp<&'static str> {
        QueuedOp {
            kind: OpKind::Read,
            ready: true,
            cancelled: false,
            commands: 1,
            request_bytes: bytes,
            expected_reply_bytes: reply,
            deadline,
            payload: name,
        }
    }

    fn write(name: &'static str, deadline: Instant) -> QueuedOp<&'static str> {
        QueuedOp {
            kind: OpKind::Write,
            ready: true,
            cancelled: false,
            commands: 1,
            request_bytes: 16,
            expected_reply_bytes: 5,
            deadline,
            payload: name,
        }
    }

    #[test]
    fn reads_group_until_a_write_and_c_stays_behind_it() {
        let now = Instant::now();
        let later = now + Duration::from_secs(5);
        let mut queue = VecDeque::from([
            read("A", 20, 8, later),
            read("B", 20, 8, later),
            write("W", later),
            read("C", 20, 8, later),
        ]);
        let (batch, stop) = drain_reads(&mut queue, BatchLimits::default(), now);
        assert_eq!(
            batch.iter().map(|op| op.payload).collect::<Vec<_>>(),
            ["A", "B"]
        );
        assert_eq!(stop, DrainStop::Barrier);
        assert_eq!(queue.front().unwrap().payload, "W");
        let (none, stop) = drain_reads(&mut queue, BatchLimits::default(), now);
        assert!(none.is_empty());
        assert_eq!(stop, DrainStop::Barrier);
        let _ = queue.pop_front();
        let (batch, _) = drain_reads(&mut queue, BatchLimits::default(), now);
        assert_eq!(batch[0].payload, "C");
    }

    #[test]
    fn mixed_deadlines_keep_fifo_and_drop_only_the_expired_head() {
        let now = Instant::now();
        let mut queue = VecDeque::from([
            read("late-head", 20, 8, now),
            read("A", 20, 8, now + Duration::from_secs(1)),
            read("B", 20, 8, now + Duration::from_millis(1)),
        ]);
        let (batch, _) = drain_reads(&mut queue, BatchLimits::default(), now);
        assert_eq!(
            batch.iter().map(|op| op.payload).collect::<Vec<_>>(),
            ["A", "B"]
        );
    }

    #[test]
    fn cancellation_in_the_middle_does_not_cross_a_write() {
        let now = Instant::now();
        let later = now + Duration::from_secs(5);
        let mut queue = VecDeque::from([
            read("A", 20, 8, later),
            read("B", 20, 8, later),
            write("W", later),
            read("C", 20, 8, later),
        ]);
        cancel_at(&mut queue, 1);
        let (batch, stop) = drain_reads(&mut queue, BatchLimits::default(), now);
        assert_eq!(batch.iter().map(|op| op.payload).collect::<Vec<_>>(), ["A"]);
        assert_eq!(stop, DrainStop::Barrier);
        assert_eq!(queue[0].payload, "W");
        assert_eq!(queue[1].payload, "C");
    }

    #[test]
    fn a_lone_read_is_taken_at_once_and_an_oversized_valid_read_runs_alone() {
        let now = Instant::now();
        let later = now + Duration::from_secs(5);
        let mut one = VecDeque::from([read("A", 20, 8, later)]);
        let (batch, _) = drain_reads(&mut one, BatchLimits::default(), now);
        assert_eq!(batch.len(), 1);

        let limits = BatchLimits {
            commands: 4,
            request_bytes: 32,
            reply_bytes: 32,
            request_limit: 128,
        };
        let mut queue = VecDeque::from([read("big", 64, 8, later), read("small", 16, 8, later)]);
        let (batch, stop) = drain_reads(&mut queue, limits, now);
        assert_eq!(stop, DrainStop::LoneOversized);
        assert_eq!(batch[0].payload, "big");
        let (next, _) = drain_reads(&mut queue, limits, now);
        assert_eq!(next[0].payload, "small");
    }

    #[test]
    fn a_hard_limit_leaves_the_head_for_the_owner_to_reject() {
        let now = Instant::now();
        let later = now + Duration::from_secs(5);
        let limits = BatchLimits {
            request_bytes: 256,
            request_limit: 64,
            ..BatchLimits::default()
        };
        // A GET with a 64-byte key occupies 84 bytes with RESP framing.
        let mut queue = VecDeque::from([read("large", 84, 0, later), read("ok", 20, 0, later)]);
        // Model exactly two selections with the dispatch clock held fixed.
        // Repeating this step cannot consume the head or reach its deadline.
        for _ in 0..2 {
            let (taken, stop) = drain_reads(&mut queue, limits, now);
            assert!(taken.is_empty());
            assert_eq!(stop, DrainStop::Limit);
            assert_eq!(queue.len(), 2);
            assert_eq!(queue[0].payload, "large");
        }
        queue.pop_front();
        let (taken, _) = drain_reads(&mut queue, limits, now);
        assert_eq!(taken[0].payload, "ok");
        assert!(queue.is_empty());
    }

    #[test]
    fn an_invalid_follower_stops_a_read_prefix_even_with_a_wide_batch() {
        let now = Instant::now();
        let later = now + Duration::from_secs(5);
        let limits = BatchLimits {
            request_bytes: 256,
            request_limit: 64,
            ..BatchLimits::default()
        };
        for (bytes, commands) in [(65, 1), (20, 0)] {
            let mut bad = read("bad", bytes, 0, later);
            bad.commands = commands;
            let mut queue = VecDeque::from([
                read("A", 20, 0, later),
                bad,
                read("B", 20, 0, later),
                write("W", later),
                read("C", 20, 0, later),
            ]);
            let (taken, stop) = drain_reads(&mut queue, limits, now);
            assert_eq!(stop, DrainStop::Limit);
            assert_eq!(taken.len(), 1);
            assert_eq!(taken[0].payload, "A");
            assert_eq!(queue.pop_front().unwrap().payload, "bad");
            let (taken, stop) = drain_reads(&mut queue, limits, now);
            assert_eq!(stop, DrainStop::Barrier);
            assert_eq!(taken.len(), 1);
            assert_eq!(taken[0].payload, "B");
            assert_eq!(queue[0].payload, "W");
            assert_eq!(queue[1].payload, "C");
        }
    }

    #[test]
    fn unclassified_and_affine_commands_are_barriers() {
        let now = Instant::now();
        let later = now + Duration::from_secs(5);
        for kind in [OpKind::Unknown, OpKind::Affine] {
            let mut queue = VecDeque::from([
                read("A", 20, 8, later),
                QueuedOp {
                    kind,
                    ready: true,
                    cancelled: false,
                    commands: 1,
                    request_bytes: 16,
                    expected_reply_bytes: 5,
                    deadline: later,
                    payload: "X",
                },
                read("C", 20, 8, later),
            ]);
            let (batch, stop) = drain_reads(&mut queue, BatchLimits::default(), now);
            assert_eq!(batch[0].payload, "A");
            assert_eq!(stop, DrainStop::Barrier);
            assert_eq!(queue.front().unwrap().payload, "X");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn grouped_reads_keep_one_result_each_and_c_observes_the_write() {
        let (io, mut peer) = duplex(4096);
        let shared = share_verified(io, SharedConfig::default());
        let deadline = Instant::now() + Duration::from_secs(2);

        let a = shared.clone();
        let b = shared.clone();
        let read_a =
            tokio::spawn(async move { a.run(Request::new("GET").arg("A"), deadline).await });
        let read_b =
            tokio::spawn(async move { b.run(Request::new("GET").arg("B"), deadline).await });
        let mut wire = vec![0; 256];
        let n = peer.read(&mut wire).await.unwrap();
        assert!(wire[..n].windows(1).any(|w| w == b"A"));
        peer.write_all(b"$1\r\na\r\n$1\r\nb\r\n").await.unwrap();
        assert!(matches!(
            read_a.await.unwrap().unwrap().value(),
            Value::Bulk(b"a")
        ));
        assert!(matches!(
            read_b.await.unwrap().unwrap().value(),
            Value::Bulk(b"b")
        ));

        let writer = shared.clone();
        let wrote = tokio::spawn(async move {
            writer
                .run(Request::new("SET").arg("C").arg("new"), deadline)
                .await
        });
        let mut set = vec![0; 64];
        let n = peer.read(&mut set).await.unwrap();
        assert!(set[..n].windows(3).any(|w| w == b"SET"));
        peer.write_all(b"+OK\r\n").await.unwrap();
        assert!(matches!(
            wrote.await.unwrap().unwrap().value(),
            Value::Status(b"OK")
        ));

        let reader = shared.clone();
        let read_c =
            tokio::spawn(async move { reader.run(Request::new("GET").arg("C"), deadline).await });
        let mut get = vec![0; 64];
        let n = peer.read(&mut get).await.unwrap();
        assert!(get[..n].windows(1).any(|w| w == b"C"));
        peer.write_all(b"$3\r\nnew\r\n").await.unwrap();
        assert!(matches!(
            read_c.await.unwrap().unwrap().value(),
            Value::Bulk(b"new")
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn reconnect_keeps_a_queued_write_ahead_of_later_reads() {
        let now = Instant::now();
        let later = now + Duration::from_secs(5);
        let mut queue = VecDeque::from([write("W", later), read("C", 20, 8, later)]);
        // A reconnect does not reorder the queue: the write is still first.
        let (batch, stop) = drain_reads(&mut queue, BatchLimits::default(), now);
        assert!(batch.is_empty());
        assert_eq!(stop, DrainStop::Barrier);
        assert_eq!(queue.front().unwrap().kind, OpKind::Write);
        let _ = queue.pop_front();
        let (batch, _) = drain_reads(&mut queue, BatchLimits::default(), now);
        assert_eq!(batch[0].payload, "C");
    }

    #[tokio::test(start_paused = true)]
    async fn batching_ready_reads_uses_fewer_flushes_than_the_unbatched_path() {
        async fn count_flushes(batch: bool) -> usize {
            let (io, mut peer) = duplex(4096);
            let shared = share_verified(
                io,
                SharedConfig {
                    batches: 1,
                    far_batches: 1,
                    ..SharedConfig::default()
                },
            );
            let deadline = Instant::now() + Duration::from_secs(2);
            let mut flushes = 0usize;
            if batch {
                let first = shared.clone();
                let second = shared.clone();
                let third = shared.clone();
                // Stall the first so the next two queue and leave together.
                let a =
                    tokio::spawn(
                        async move { first.run(Request::new("GET").arg("a"), deadline).await },
                    );
                let mut buf = vec![0; 64];
                let _ = peer.read(&mut buf).await.unwrap();
                flushes += 1;
                let b = tokio::spawn(async move {
                    second.run(Request::new("GET").arg("b"), deadline).await
                });
                let c =
                    tokio::spawn(
                        async move { third.run(Request::new("GET").arg("c"), deadline).await },
                    );
                tokio::task::yield_now().await;
                peer.write_all(b"$1\r\n1\r\n").await.unwrap();
                let n = peer.read(&mut buf).await.unwrap();
                if n > 0 {
                    flushes += 1;
                }
                peer.write_all(b"$1\r\n2\r\n$1\r\n3\r\n").await.unwrap();
                let _ = a.await.unwrap();
                let _ = b.await.unwrap();
                let _ = c.await.unwrap();
            } else {
                for key in ["a", "b", "c"] {
                    let shared = shared.clone();
                    let task = tokio::spawn(async move {
                        shared.run(Request::new("GET").arg(key), deadline).await
                    });
                    let mut buf = vec![0; 64];
                    let _ = peer.read(&mut buf).await.unwrap();
                    flushes += 1;
                    peer.write_all(b"$1\r\n1\r\n").await.unwrap();
                    let _ = task.await.unwrap();
                }
            }
            flushes
        }

        let unbatched = count_flushes(false).await;
        let batched = count_flushes(true).await;
        assert_eq!(unbatched, 3);
        assert!(
            batched < unbatched,
            "batched {batched} unbatched {unbatched}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_redis_error_stays_with_its_own_read() {
        let (io, mut peer) = duplex(4096);
        let shared = share_verified(io, SharedConfig::default());
        let deadline = Instant::now() + Duration::from_secs(2);
        let first = shared.clone();
        let second = shared.clone();
        let a =
            tokio::spawn(async move { first.run(Request::new("GET").arg("a"), deadline).await });
        let b =
            tokio::spawn(async move { second.run(Request::new("GET").arg("b"), deadline).await });
        let mut buf = vec![0; 128];
        let _ = peer.read(&mut buf).await.unwrap();
        peer.write_all(b"$1\r\na\r\n-WRONGTYPE b\r\n")
            .await
            .unwrap();
        assert!(matches!(
            a.await.unwrap().unwrap().value(),
            Value::Bulk(b"a")
        ));
        let error = b.await.unwrap().unwrap_err();
        assert_eq!(error.server().unwrap().code(), Some("WRONGTYPE"));
    }
}
