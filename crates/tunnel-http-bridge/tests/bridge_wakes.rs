//! Public sender contracts across byte-credit wakeups and ordered terminals.
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::task::{Context, Poll, Wake, Waker};

use bytes::Bytes;
use tunnel_http_bridge::{
    Execution, Frame, FrameSender, HttpErrorCode, ResetDetail, SendError, channel,
};

const RESET: ResetDetail = ResetDetail {
    code: HttpErrorCode::Cancelled,
    execution: Execution::Unknown,
};

// Observe an actual wake before manually polling again. One callback can
// synchronously request RESET on another clone as FIN wakes a blocked writer.
#[derive(Default)]
struct Wakeup {
    fired: AtomicBool,
    reset_on_first: Option<FrameSender>,
    reset_accepted: AtomicBool,
}

impl Wake for Wakeup {
    fn wake(self: Arc<Self>) {
        if !self.fired.swap(true, Ordering::AcqRel)
            && let Some(tx) = &self.reset_on_first
        {
            let accepted = tx.reset(RESET);
            self.reset_accepted.store(accepted, Ordering::Release);
        }
    }
}

fn ready<F: Future>(future: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    match std::pin::pin!(future).as_mut().poll(&mut cx) {
        Poll::Ready(done) => done,
        Poll::Pending => panic!("an already published result did not arrive"),
    }
}

#[tokio::test]
async fn finish_wakes_a_blocked_clone_that_requests_reset_before_any_dequeue() {
    let (tx, mut rx, stats) = channel(1);
    let first = Bytes::from_static(b"x");
    tx.send_data(first.clone()).await.unwrap();
    let blocked_tx = tx.clone();
    let mut blocked = std::pin::pin!(blocked_tx.send_data(Bytes::from_static(b"y")));
    let wake = Arc::new(Wakeup {
        reset_on_first: Some(tx.clone()),
        ..Wakeup::default()
    });
    let waker = Waker::from(Arc::clone(&wake));
    let mut cx = Context::from_waker(&waker);
    assert!(blocked.as_mut().poll(&mut cx).is_pending());
    assert!(!wake.fired.load(Ordering::Acquire));

    tx.finish().unwrap();
    assert!(
        wake.fired.load(Ordering::Acquire),
        "FIN never woke the blocked writer"
    );
    assert!(wake.reset_accepted.load(Ordering::Acquire));
    assert!(ready(rx.reset_signal().wait()).after_fin);
    assert_eq!(
        blocked.as_mut().poll(&mut cx),
        Poll::Ready(Err(SendError::Terminated))
    );
    assert_eq!(stats.queued(), 1);
    assert_eq!(ready(rx.recv()), Some(Frame::Data(first)));
    assert_eq!(ready(rx.recv()), Some(Frame::Fin));
    assert_eq!(ready(rx.recv()), Some(Frame::Reset(RESET)));
    assert_eq!(ready(rx.recv()), None);
    assert_eq!((stats.queued(), tx.available_credit()), (0, 1));
}

#[tokio::test]
async fn closing_wakes_the_next_writer_even_if_the_previous_grant_has_not_been_polled() {
    for drop_receiver in [false, true] {
        let (tx, mut rx, stats) = channel(4);
        let first = Bytes::from_static(b"abc");
        tx.send_data(first.clone()).await.unwrap();
        let a = tx.clone();
        let b = tx.clone();
        let mut large = Box::pin(a.send_data(Bytes::from_static(b"wxyz")));
        let mut small = std::pin::pin!(b.send_data(Bytes::from_static(b"!")));
        let front = Arc::new(Wakeup::default());
        let next = Arc::new(Wakeup::default());
        let front_waker = Waker::from(Arc::clone(&front));
        let next_waker = Waker::from(Arc::clone(&next));
        let mut front_cx = Context::from_waker(&front_waker);
        let mut next_cx = Context::from_waker(&next_waker);
        assert!(large.as_mut().poll(&mut front_cx).is_pending());
        assert!(small.as_mut().poll(&mut next_cx).is_pending());

        // The head waiter now owns the whole grant but has not resumed.
        assert_eq!(ready(rx.recv()), Some(Frame::Data(first)));
        assert!(front.fired.load(Ordering::Acquire));
        assert!(!next.fired.load(Ordering::Acquire));
        assert_eq!((stats.queued(), tx.available_credit()), (0, 0));
        let expected = if drop_receiver {
            drop(rx);
            SendError::Closed
        } else {
            assert!(tx.reset(RESET));
            assert_eq!(ready(rx.recv()), Some(Frame::Reset(RESET)));
            assert_eq!(ready(rx.recv()), None);
            SendError::Terminated
        };
        assert!(
            next.fired.load(Ordering::Acquire),
            "a later waiter was stranded"
        );
        assert_eq!(
            small.as_mut().poll(&mut next_cx),
            Poll::Ready(Err(expected))
        );
        drop(large);
        assert_eq!((stats.queued(), tx.available_credit()), (0, 4));
    }
}
