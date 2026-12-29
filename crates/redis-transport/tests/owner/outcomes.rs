//! Hold the dial until the owner has all three calls. The peer sees one
//! merged request and the public callers observe only their own outcomes.

use super::*;
use redis_transport::{Reply, Stage};
use std::{
    future::Future,
    pin::Pin,
    task::{Context, Waker},
};

type Read = Pin<Box<dyn Future<Output = Result<Reply, Error>>>>;

struct Batch {
    owner: Owner,
    peer: DuplexStream,
    dials: Arc<AtomicUsize>,
    calls: [Read; 3],
}

async fn merged(keys: [&str; 3], first: Instant, policy: RetryPolicy) -> Batch {
    let gate = Arc::new(Notify::new());
    let (owner, mut peers, dials, _) = owner_with(Ready, Duration::ZERO, Some(gate.clone()));
    let mut context = Context::from_waker(Waker::noop());
    let mut deadlines = [
        (first, policy),
        (far(), RetryPolicy::Never),
        (far(), RetryPolicy::Never),
    ]
    .into_iter();
    let calls = keys.map(|group| {
        let mut keys = group.as_bytes().iter();
        let mut request = Request::new("GET").arg([*keys.next().unwrap()]);
        for &key in keys {
            request = request.and("GET").arg([key]);
        }
        let (deadline, policy) = deadlines.next().unwrap();
        let client = owner.clone();
        let mut read: Read =
            Box::pin(async move { client.run_op(request, OpKind::Read, deadline, policy).await });
        // Publish in order without yielding to the owner.
        assert!(read.as_mut().poll(&mut context).is_pending());
        read
    });
    for _ in 0..32 {
        if owner.diagnostics().snapshot().queued_commands.current == keys.len() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(
        owner.diagnostics().snapshot().queued_commands.current,
        keys.len()
    );
    gate.notify_one();
    let mut peer = peers.recv().await.unwrap();
    expect(&mut peer, "*1\r\n$4\r\nPING\r\n").await;
    peer.write_all(b"+PONG\r\n").await.unwrap();
    for key in keys.concat().chars() {
        expect(&mut peer, &format!("*2\r\n$3\r\nGET\r\n$1\r\n{key}\r\n")).await;
    }
    assert_eq!(owner.diagnostics().snapshot().in_flight_batches.current, 1);
    Batch {
        owner,
        peer,
        dials,
        calls,
    }
}

impl Batch {
    async fn finish(mut self) -> [Result<Reply, Error>; 3] {
        let [first, next, last] = self.calls;
        let (a, b, c) = tokio::time::timeout(SECOND, async { tokio::join!(first, next, last) })
            .await
            .expect("a caller was stranded or retried");
        self.owner.shutdown(far()).await.unwrap();
        assert_eq!(self.dials.load(Ordering::SeqCst), 1, "unexpected reconnect");
        assert_eq!(
            self.peer.read(&mut [0; 1]).await.unwrap(),
            0,
            "unexpected retry"
        );
        [a, b, c]
    }
}

fn failed(result: Result<Reply, Error>, kind: Kind, completed: usize) {
    let error = result.unwrap_err();
    assert_eq!(error.kind(), &kind);
    assert_eq!(error.stage(), Stage::Reply);
    assert_eq!(error.sent(), Sent::Unknown);
    assert_eq!(error.completed(), completed);
    assert!(error.server().is_none());
}

#[tokio::test(start_paused = true)]
async fn merged_reply_ready_at_an_individual_deadline_keeps_the_original_offsets() {
    // A sub-millisecond deadline lets the clock reach equality before the
    // timer wheel wakes the short sleeper. The reply branch must check too.
    let short = Duration::from_micros(500);
    let tick = Duration::from_nanos(1);
    let responses = &b":11\r\n:21\r\n:22\r\n-ERR last\r\n"[..];
    for (elapsed, wire) in [
        (short - tick, responses),
        (short, responses),
        (short + tick, responses),
        (Duration::from_millis(1), responses),
        (short, &b"-ERR stale\r\n:21\r\n:22\r\n-ERR last\r\n"[..]),
    ] {
        let start = Instant::now();
        let mut batch = merged(["a", "bc", "d"], start + short, RetryPolicy::SafeRead).await;
        assert_eq!(Instant::now(), start);
        // Make every reply readable without giving the driver an earlier poll.
        {
            let mut send = std::pin::pin!(batch.peer.write_all(wire));
            assert!(matches!(
                send.as_mut().poll(&mut Context::from_waker(Waker::noop())),
                std::task::Poll::Ready(Ok(()))
            ));
        }
        tokio::time::advance(elapsed).await;
        let [a, bc, d] = batch.finish().await;
        if elapsed < short {
            assert!(matches!(a.unwrap().value(), Value::Integer(11)));
        } else {
            failed(a, Kind::TimedOut, 0);
        }
        let bc = bc.unwrap();
        let mut values = bc.values();
        assert!(matches!(values.next(), Some(Value::Integer(21))));
        assert!(matches!(values.next(), Some(Value::Integer(22))));
        assert!(values.next().is_none());
        let error = d.unwrap_err();
        assert_eq!(error.sent(), Sent::Answered);
        assert_eq!(error.stage(), Stage::Reply);
        assert_eq!(error.server().unwrap().code(), Some("ERR"));
    }
}

#[tokio::test(start_paused = true)]
async fn merged_eof_projects_only_the_complete_prefix_of_each_request() {
    for (keys, prefix, counts) in [
        (["a", "b", "c"], &b":1\r\n:2\r\n"[..], [1, 1, 0]),
        // Two whole replies of the first pipeline, then one nested
        // top-level reply and a truncated bulk string of the second.
        (
            ["ab", "cde", "f"],
            &b":1\r\n-ERR x\r\n*2\r\n:2\r\n:3\r\n$6\r\npar"[..],
            [2, 1, 0],
        ),
    ] {
        let mut batch = merged(keys, far(), RetryPolicy::Never).await;
        batch.peer.write_all(prefix).await.unwrap();
        batch.peer.shutdown().await.unwrap();
        for (result, count) in batch.finish().await.into_iter().zip(counts) {
            failed(result, Kind::Closed, count);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn merged_eof_after_an_earlier_pipeline_expires_does_not_reassign_its_frames() {
    let short = Duration::from_millis(20);
    let mut batch = merged(
        ["ab", "cd", "e"],
        Instant::now() + short,
        RetryPolicy::Never,
    )
    .await;
    tokio::time::advance(short + Duration::from_millis(1)).await;
    // Observe the short timeout before any wire reply, then leave its
    // frames in the prefix used to position the surviving callers.
    let a = tokio::time::timeout(SECOND, &mut batch.calls[0])
        .await
        .unwrap();
    failed(a, Kind::TimedOut, 0);
    batch.peer.write_all(b":1\r\n:2\r\n:3\r\n:4").await.unwrap();
    batch.peer.shutdown().await.unwrap();
    let [_, cd, e] = batch.calls;
    let (cd, e) = tokio::time::timeout(SECOND, async { tokio::join!(cd, e) })
        .await
        .unwrap();
    failed(cd, Kind::Closed, 1);
    failed(e, Kind::Closed, 0);
    batch.owner.shutdown(far()).await.unwrap();
    assert_eq!(batch.dials.load(Ordering::SeqCst), 1);
    assert_eq!(batch.peer.read(&mut [0; 1]).await.unwrap(), 0);
}
