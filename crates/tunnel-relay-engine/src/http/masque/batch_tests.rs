//! Queued frames for one exit are written together (M6-C947).
use std::{
    convert::Infallible,
    pin::Pin,
    task::{Context, Poll},
};

use axum::extract::ws::Message;
use futures_util::{FutureExt, Sink};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use super::{WRITE_BATCH_BYTES, write_batch};
use crate::actor::{DataOutbound, QueueBudget, QueuedBytes};

/// What the socket was asked to do. It ends the session when it is fed the
/// frame number `ends_at`.
#[derive(Default)]
struct Socket {
    fed: Vec<Vec<u8>>,
    flushed: Vec<usize>,
    blocked: bool,
    ends_at: Option<(usize, CancellationToken)>,
}

impl Sink<Message> for Socket {
    type Error = Infallible;

    fn poll_ready(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn start_send(mut self: Pin<&mut Self>, message: Message) -> Result<(), Infallible> {
        let Message::Binary(bytes) = message else {
            panic!("only frames are written in a batch");
        };
        self.fed.push(bytes.to_vec());
        if let Some((at, ended)) = &self.ends_at
            && self.fed.len() == *at
        {
            ended.cancel();
        }
        Ok(())
    }

    fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        if self.blocked {
            return Poll::Pending;
        }
        let fed = self.fed.len();
        self.flushed.push(fed);
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }
}

struct Queue {
    budget: QueueBudget,
    tx: mpsc::Sender<DataOutbound>,
    rx: mpsc::Receiver<DataOutbound>,
}

impl Queue {
    fn new() -> Self {
        let (tx, rx) = mpsc::channel(512);
        Self {
            budget: QueueBudget::for_test(1024 * 1024),
            tx,
            rx,
        }
    }

    fn frame(&self, bytes: Vec<u8>) -> QueuedBytes {
        QueuedBytes::for_test(bytes, &self.budget)
    }

    fn put(&self, bytes: Vec<u8>) {
        let frame = self.frame(bytes);
        self.tx
            .try_send(DataOutbound::Binary(frame))
            .expect("room in the queue");
    }
}

#[test]
fn a_lone_frame_is_written_at_once() {
    let mut queue = Queue::new();
    let mut socket = Socket::default();
    let first = queue.frame(vec![7; 60]);
    // One poll: it waits for no second frame.
    let after = write_batch(&mut socket, first, &mut queue.rx, &CancellationToken::new())
        .now_or_never()
        .expect("a lone frame does not wait")
        .expect("written");
    assert!(after.is_none());
    assert_eq!(socket.fed, [vec![7; 60]]);
    assert_eq!(socket.flushed, [1]);
    assert_eq!(queue.budget.current(), 0);
}

#[test]
fn queued_frames_go_in_order_in_one_write_and_a_barrier_follows_them() {
    let mut queue = Queue::new();
    let mut socket = Socket::default();
    for number in 1..100_u8 {
        queue.put(vec![number; 60]);
    }
    let (done, _barrier) = oneshot::channel();
    queue
        .tx
        .try_send(DataOutbound::Barrier(done))
        .expect("room in the queue");
    queue.put(vec![100; 60]);
    let first = queue.frame(vec![0; 60]);
    let after = write_batch(&mut socket, first, &mut queue.rx, &CancellationToken::new())
        .now_or_never()
        .expect("nothing blocks")
        .expect("written");
    // The barrier comes back once everything before it is written, and what
    // is behind it stays in the queue.
    assert!(matches!(after, Some(DataOutbound::Barrier(_))));
    let expected: Vec<_> = (0..100_u8).map(|number| vec![number; 60]).collect();
    assert_eq!(socket.fed, expected);
    assert_eq!(socket.flushed, [100]);
    assert_eq!(queue.budget.current(), 60);
}

#[test]
fn a_batch_is_about_one_record() {
    let mut queue = Queue::new();
    let ended = CancellationToken::new();
    let mut socket = Socket::default();
    for _ in 0..200 {
        queue.put(vec![1; 1024]);
    }
    let first = queue.frame(vec![1; 1024]);
    let write = write_batch(&mut socket, first, &mut queue.rx, &ended);
    assert!(write.now_or_never().expect("nothing blocks").is_ok());
    assert_eq!(socket.fed.len() * 1024, WRITE_BATCH_BYTES);
    // A frame that fills it goes alone.
    let mut socket = Socket::default();
    let first = queue.frame(vec![2; WRITE_BATCH_BYTES]);
    let write = write_batch(&mut socket, first, &mut queue.rx, &ended);
    assert!(write.now_or_never().expect("nothing blocks").is_ok());
    assert_eq!(socket.fed.len(), 1);
}

/// A revoked exit must not get a batch that was being put together.
#[test]
fn a_session_that_ends_within_a_batch_gets_none_of_it() {
    let mut queue = Queue::new();
    for _ in 0..20 {
        queue.put(vec![1; 60]);
    }
    let ended = CancellationToken::new();
    let mut socket = Socket {
        ends_at: Some((3, ended.clone())),
        ..Socket::default()
    };
    let first = queue.frame(vec![1; 60]);
    let write = write_batch(&mut socket, first, &mut queue.rx, &ended);
    assert!(write.now_or_never().is_none(), "the write is given up");
    assert_eq!(socket.fed.len(), 3, "nothing more is taken");
    assert!(socket.flushed.is_empty(), "and nothing is written");
    // What was taken no longer counts, what is queued still does.
    assert_eq!(queue.budget.current(), 18 * 60);
}

#[test]
fn a_blocked_batch_counts_as_queued_until_it_is_written() {
    // Exercise the inline pair, the first spill and a longer batch.
    for frames in [2, 3, 10] {
        let mut queue = Queue::new();
        let mut socket = Socket {
            blocked: true,
            ..Socket::default()
        };
        for _ in 1..frames {
            queue.put(vec![1; 60]);
        }
        let first = queue.frame(vec![1; 60]);
        let budget = queue.budget.clone();
        let ended = CancellationToken::new();
        let mut write = Box::pin(write_batch(&mut socket, first, &mut queue.rx, &ended));
        assert!(write.as_mut().now_or_never().is_none());
        assert_eq!(budget.current(), frames * 60);
        drop(write);
        assert_eq!(socket.fed.len(), frames);
        assert!(socket.flushed.is_empty());
        assert_eq!(budget.current(), 0);
    }
}

#[test]
fn charges_from_other_queues_stay_with_their_frames() {
    let mut queue = Queue::new();
    let other = Queue::new();
    let mut socket = Socket::default();
    let first = queue.frame(vec![1; 70]);
    queue.put(vec![2; 60]);
    queue
        .tx
        .try_send(DataOutbound::Binary(other.frame(vec![3; 50])))
        .unwrap();
    queue.put(vec![4; 40]);
    let after = write_batch(&mut socket, first, &mut queue.rx, &CancellationToken::new())
        .now_or_never()
        .unwrap()
        .unwrap();
    assert_eq!(socket.fed, [vec![1; 70], vec![2; 60]]);
    assert_eq!(queue.budget.current(), 40);
    assert_eq!(other.budget.current(), 50);
    let Some(DataOutbound::Binary(frame)) = after else {
        panic!("the next frame must follow the batch");
    };
    assert_eq!(frame.as_slice(), [3; 50]);
    drop(frame);
    assert_eq!(other.budget.current(), 0);
    assert_eq!(queue.budget.current(), 40);
}
