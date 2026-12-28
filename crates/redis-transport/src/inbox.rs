//! Lease requests must release their answer senders even when the owner
//! stops during publication. Only active senders can inherit cleanup.

use std::{
    pin::pin,
    sync::{Arc, OnceLock, Weak},
    task::{Context, Poll, Waker},
};

use tokio::{
    sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel},
    task::unconstrained,
};

type Remaining<T> = OnceLock<UnboundedReceiver<T>>;

pub(crate) struct Outbox<T> {
    sender: UnboundedSender<T>,
    active: Weak<Remaining<T>>,
}

pub(crate) struct Inbox<T> {
    receiver: Option<UnboundedReceiver<T>>,
    active: Arc<Remaining<T>>,
}

pub(crate) fn channel<T>() -> (Outbox<T>, Inbox<T>) {
    let (sender, receiver) = unbounded_channel();
    let active = Arc::new(OnceLock::new());
    let outbox = Outbox {
        sender,
        active: Arc::downgrade(&active),
    };
    let inbox = Inbox {
        receiver: Some(receiver),
        active,
    };
    (outbox, inbox)
}

impl<T> Clone for Outbox<T> {
    fn clone(&self) -> Self {
        Self {
            sender: self.sender.clone(),
            active: self.active.clone(),
        }
    }
}

impl<T> Outbox<T> {
    pub(crate) fn send(&self, message: T) -> Result<(), T> {
        if self.sender.is_closed() {
            return Err(message);
        }
        let Some(_publishing) = self.active.upgrade() else {
            return Err(message);
        };
        self.sender.send(message).map_err(|error| error.0)
    }
}

impl<T> Inbox<T> {
    pub(crate) async fn recv(&mut self) -> Option<T> {
        self.receiver.as_mut()?.recv().await
    }
}

impl<T> Drop for Inbox<T> {
    fn drop(&mut self) {
        let Some(mut receiver) = self.receiver.take() else {
            return;
        };
        receiver.close();
        // Release ready waiters now, even with no task budget. A sender
        // paused between permission and publication keeps the receiver
        // alive until the last such send returns, then Tokio drains it.
        discard_ready(receiver, &self.active, |receiver, cx| {
            pin!(unconstrained(receiver.recv())).poll(cx)
        });
    }
}

fn discard_ready<R, T>(
    mut receiver: R,
    active: &OnceLock<R>,
    mut receive: impl FnMut(&mut R, &mut Context<'_>) -> Poll<Option<T>>,
) {
    let mut context = Context::from_waker(Waker::noop());
    loop {
        match receive(&mut receiver, &mut context) {
            Poll::Ready(Some(_)) => {}
            Poll::Ready(None) => return,
            Poll::Pending => {
                let _ = active.set(receiver);
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::Barrier, thread};

    use tokio::sync::oneshot;

    use super::*;

    #[test]
    fn only_a_sender_inside_send_keeps_cleanup_alive() {
        use std::{
            sync::atomic::{AtomicUsize, Ordering},
            task::Wake,
        };

        struct Observe(Weak<Remaining<()>>, AtomicUsize);
        impl Wake for Observe {
            fn wake(self: Arc<Self>) {
                // Tokio wakes the receiver inside the real unbounded send.
                self.1.store(self.0.strong_count(), Ordering::Relaxed);
            }
        }

        let (sender, mut inbox) = channel();
        let other = sender.clone();
        let guard = Arc::new(Observe(sender.active.clone(), AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&guard));
        assert!(
            pin!(inbox.recv())
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        other.send(()).unwrap();
        assert_eq!(guard.1.load(Ordering::Relaxed), 2);
        assert_eq!(guard.0.strong_count(), 1);
        drop(inbox);
        assert_eq!(guard.0.strong_count(), 0);
        assert!(sender.send(()).is_err());
    }

    #[test]
    fn drop_stops_at_the_first_pending_publication() {
        // Tokio exposes permits on bounded channels. Hold one to obtain
        // the same Pending from a closed receiver without pausing a thread.
        let (sender, mut inbox) = tokio::sync::mpsc::channel(2);
        let active = Arc::new(OnceLock::new());
        let first = Arc::clone(&active);
        let last = Arc::clone(&active);
        let (ready, mut before) = oneshot::channel::<()>();
        let (late, mut after) = oneshot::channel::<()>();
        sender.try_send(ready).unwrap();
        let mut permit = Some(sender.clone().try_reserve_owned().unwrap());
        inbox.close();
        let mut pending = 0;
        discard_ready(inbox, &active, |inbox, cx| {
            let result = inbox.poll_recv(cx);
            if result.is_pending() {
                pending += 1;
            }
            // Bound even the old spin and yield loop, outside a runtime.
            if pending == 66 {
                drop(permit.take());
            }
            result
        });
        assert_eq!(pending, 1);
        assert_eq!(before.try_recv(), Err(oneshot::error::TryRecvError::Closed));
        drop(active);
        permit.unwrap().send(late);
        drop(first);
        assert_eq!(after.try_recv(), Err(oneshot::error::TryRecvError::Empty));
        drop(last);
        assert_eq!(after.try_recv(), Err(oneshot::error::TryRecvError::Closed));
        assert!(sender.is_closed());
    }

    /// Threads send while the receiver is dropped.  With Tokio's own drop a
    /// message stays in some of these rounds.
    #[test]
    fn nothing_stays_behind() {
        const SENDERS: usize = 6;
        for round in 0..200 {
            let (sender, inbox) = channel();
            let (message, gate) = (Arc::new(()), Barrier::new(SENDERS + 1));
            thread::scope(|scope| {
                for _ in 0..SENDERS {
                    scope.spawn(|| {
                        gate.wait();
                        while sender.send(Arc::clone(&message)).is_ok() {}
                    });
                }
                gate.wait();
                for _ in 0..round % 40 * 50 {
                    std::hint::spin_loop();
                }
                drop(inbox);
            });
            assert_eq!(Arc::strong_count(&message), 1, "round {round}");
        }
    }
}
