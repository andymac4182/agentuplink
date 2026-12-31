//! Queued frames for the relay are written together (M6-C947).
use super::*;
use futures_util::{FutureExt, Sink};
use std::{
    pin::Pin,
    task::{Context, Poll},
};

/// What the socket was asked to do.
#[derive(Default)]
struct Socket {
    fed: Vec<Vec<u8>>,
    flushed: Vec<usize>,
    blocked: bool,
}

impl Sink<Message> for Socket {
    type Error = std::convert::Infallible;

    fn poll_ready(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn start_send(mut self: Pin<&mut Self>, message: Message) -> Result<(), Self::Error> {
        let Message::Binary(bytes) = message else {
            panic!("only frames are written in a batch");
        };
        self.fed.push(bytes.to_vec());
        Ok(())
    }

    fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        if self.blocked {
            return Poll::Pending;
        }
        let fed = self.fed.len();
        self.flushed.push(fed);
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
}

fn frame(budget: &Arc<QueueBudget>, bytes: Vec<u8>) -> QueuedCarrierFrame {
    budget.reserve(bytes.len()).expect("room in the budget");
    QueuedCarrierFrame {
        bytes_len: bytes.len(),
        bytes,
        budget: Arc::clone(budget),
    }
}

#[test]
fn a_lone_frame_is_written_at_once() {
    let budget = Arc::new(QueueBudget::new(1024));
    let (_tx, mut queue) = mpsc::channel(8);
    let mut socket = Socket::default();
    // One poll: it waits for no second frame.
    let after = send_queued(&mut socket, frame(&budget, vec![7; 60]), &mut queue)
        .now_or_never()
        .expect("a lone frame does not wait")
        .expect("written");
    assert!(after.is_none());
    assert_eq!(socket.fed, [vec![7; 60]]);
    assert_eq!(socket.flushed, [1]);
    assert_eq!(budget.current(), 0);
}

#[test]
fn queued_frames_go_in_order_in_one_write_and_a_barrier_follows_them() {
    let budget = Arc::new(QueueBudget::new(1024 * 1024));
    let (tx, mut queue) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
    let put = |bytes| {
        tx.try_send(CarrierCommand::Frame(frame(&budget, bytes)))
            .expect("room in the queue");
    };
    for number in 1..100_u8 {
        put(vec![number; 60]);
    }
    tx.try_send(CarrierCommand::Barrier)
        .expect("room in the queue");
    put(vec![100; 60]);
    let mut socket = Socket::default();
    let after = send_queued(&mut socket, frame(&budget, vec![0; 60]), &mut queue)
        .now_or_never()
        .expect("nothing blocks")
        .expect("written");
    // The barrier comes back once everything before it is written, and what
    // is behind it stays in the queue.
    assert!(matches!(after, Some(CarrierCommand::Barrier)));
    let expected: Vec<_> = (0..100_u8).map(|number| vec![number; 60]).collect();
    assert_eq!(socket.fed, expected);
    assert_eq!(socket.flushed, [100]);
    assert_eq!(budget.current(), 60);
}

#[test]
fn a_blocked_batch_counts_as_queued_until_it_is_written() {
    let budget = Arc::new(QueueBudget::new(1024 * 1024));
    let (tx, mut queue) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
    for _ in 0..100 {
        tx.try_send(CarrierCommand::Frame(frame(&budget, vec![1; 1024])))
            .expect("room in the queue");
    }
    let mut socket = Socket {
        blocked: true,
        ..Socket::default()
    };
    let first = frame(&budget, vec![1; 1024]);
    let mut write = Box::pin(send_queued(&mut socket, first, &mut queue));
    assert!(write.as_mut().now_or_never().is_none());
    assert_eq!(budget.current(), 101 * 1024);
    assert!(budget.carrier_drained.notified().now_or_never().is_none());
    drop(write);
    assert!(budget.carrier_drained.notified().now_or_never().is_some());
    // About one record was taken, and no more.
    assert_eq!(socket.fed.len() * 1024, crate::WRITE_BATCH_BYTES);
    assert_eq!(budget.current(), 85 * 1024);
}

#[test]
fn a_frame_using_another_budget_stays_charged_until_its_own_write() {
    let first = Arc::new(QueueBudget::new(1024));
    let other = Arc::new(QueueBudget::new(1024));
    let (tx, mut queue) = mpsc::channel(2);
    tx.try_send(CarrierCommand::Frame(frame(&other, vec![1; 58])))
        .unwrap();
    let mut socket = Socket::default();
    let after = send_queued(&mut socket, frame(&first, vec![0; 60]), &mut queue)
        .now_or_never()
        .unwrap()
        .unwrap();
    assert_eq!(socket.fed, [vec![0; 60]]);
    assert_eq!(first.current(), 0);
    assert_eq!(other.current(), 58);
    let Some(CarrierCommand::Frame(next)) = after else {
        panic!("the next frame must follow the batch");
    };
    send_queued(&mut socket, next, &mut queue)
        .now_or_never()
        .unwrap()
        .unwrap();
    assert_eq!(socket.flushed, [1, 2]);
    assert_eq!(other.current(), 0);
}
