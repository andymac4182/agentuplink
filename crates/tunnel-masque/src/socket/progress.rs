//! A split socket can drive the same CONNECT write from two tasks.
//!
//! The carrier is allowed to retain only its most recent waker. When a
//! Ping overlaps a blocked send, either task can finish the write or be
//! cancelled before the next poll. Keep one waiter per half until Ready.

use crate::Error;
use std::{
    sync::Arc,
    task::{Context, Poll, Wake, Waker},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Half {
    Sink,
    Stream,
}

#[derive(Default)]
pub(super) enum Progress {
    #[default]
    Idle,
    Pending {
        last: Half,
        task: Waker,
        peer: Option<Waker>,
    },
    Failed,
}

struct WakeBoth(Waker, Waker);

impl Wake for WakeBoth {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.wake_by_ref();
        self.1.wake_by_ref();
    }
}

impl Progress {
    pub(super) fn poll(
        &mut self,
        half: Half,
        cx: &mut Context<'_>,
        poll: impl FnOnce(&mut Context<'_>) -> Poll<Result<(), Error>>,
    ) -> Poll<Result<(), Error>> {
        let peer = match &*self {
            Self::Idle => None,
            Self::Pending { last, task, peer } => {
                if *last == half {
                    peer.as_ref()
                } else {
                    Some(task)
                }
            }
            Self::Failed => return Poll::Ready(Err(Error::Closed)),
        };

        // Only allocate a joint waker for actual contention. A cancelled
        // poll must not take the other task's notification with it.
        let result = match peer {
            Some(other) if !other.will_wake(cx.waker()) => {
                let joint = Waker::from(Arc::new(WakeBoth(cx.waker().clone(), other.clone())));
                poll(&mut Context::from_waker(&joint))
            }
            _ => poll(cx),
        };
        *self = match &result {
            Poll::Pending => Self::Pending {
                last: half,
                task: cx.waker().clone(),
                peer: peer.cloned(),
            },
            Poll::Ready(outcome) => {
                // A poll can complete synchronously. There need not be
                // another carrier notification to wake the other half.
                if let Some(other) = peer {
                    other.wake_by_ref();
                }
                if outcome.is_ok() {
                    Self::Idle
                } else {
                    Self::Failed
                }
            }
        };
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct Calls(AtomicUsize);

    impl Wake for Calls {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn pending(progress: &mut Progress, half: Half, calls: &Arc<Calls>) -> Waker {
        let waker = Waker::from(calls.clone());
        let mut waiting = None;
        assert!(
            progress
                .poll(half, &mut Context::from_waker(&waker), |cx| {
                    waiting = Some(cx.waker().clone());
                    Poll::Pending
                })
                .is_pending()
        );
        waiting.unwrap()
    }

    const ORDERS: [(Half, Half); 2] = [(Half::Stream, Half::Sink), (Half::Sink, Half::Stream)];

    #[test]
    fn replacing_a_cancelled_waiter_preserves_only_the_latest_task_per_half() {
        for (first, second) in ORDERS {
            let [stale, current, peer] = std::array::from_fn(|_| Arc::new(Calls::default()));
            let mut progress = Progress::default();
            pending(&mut progress, first, &stale);
            pending(&mut progress, second, &peer);
            let joint = pending(&mut progress, first, &current);
            assert_eq!(current.0.load(Ordering::Relaxed), 0);
            assert_eq!(peer.0.load(Ordering::Relaxed), 0);
            joint.wake();
            assert_eq!(current.0.load(Ordering::Relaxed), 1);
            assert_eq!(peer.0.load(Ordering::Relaxed), 1);
            assert_eq!(stale.0.load(Ordering::Relaxed), 0);
        }
    }

    #[test]
    fn synchronous_completions_wake_a_peer_and_failures_are_terminal() {
        for (first, second) in ORDERS {
            for success in [true, false] {
                let wait = Arc::new(Calls::default());
                let mut progress = Progress::default();
                pending(&mut progress, first, &wait);
                let cx = &mut Context::from_waker(Waker::noop());
                let result = progress.poll(second, cx, |_| {
                    Poll::Ready(if success { Ok(()) } else { Err(Error::Limit) })
                });
                assert_eq!(wait.0.load(Ordering::Relaxed), 1);
                if success {
                    assert!(matches!(result, Poll::Ready(Ok(()))));
                    assert!(matches!(progress, Progress::Idle));
                } else {
                    assert!(matches!(result, Poll::Ready(Err(Error::Limit))));
                    for side in [first, second] {
                        assert!(matches!(
                            progress.poll(side, cx, |_| panic!("polled failed writer")),
                            Poll::Ready(Err(Error::Closed))
                        ));
                    }
                }
            }
        }
    }
}
