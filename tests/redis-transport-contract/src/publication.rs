// Keep the receiving half alive until synchronous sends already in progress
// return. Tokio can admit a send before its value is visible in the FIFO.
// A receiver dropped by a stopped runtime may otherwise drain only up to
// that gap. A waiting caller itself retains the sender, so the last sender
// cannot be relied on to drop the abandoned producer and wake the caller.
use std::sync::{Arc, OnceLock, Weak};
use tokio::sync::mpsc;

type Handoff<T> = OnceLock<mpsc::UnboundedReceiver<T>>;

pub(crate) struct Sender<T> {
    tx: mpsc::UnboundedSender<T>,
    owner: Weak<Handoff<T>>,
}

pub(crate) struct Receiver<T> {
    rx: Option<mpsc::UnboundedReceiver<T>>,
    owner: Arc<Handoff<T>>,
}

pub(crate) fn channel<T>() -> (Sender<T>, Receiver<T>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let owner = Arc::new(OnceLock::new());
    let sender = Sender {
        tx,
        owner: Arc::downgrade(&owner),
    };
    (
        sender,
        Receiver {
            rx: Some(rx),
            owner,
        },
    )
}

impl<T> Sender<T> {
    #[inline]
    pub fn send(&self, value: T) -> Result<(), mpsc::error::SendError<T>> {
        // No suspension or allocation for the guard. Never hold it while
        // awaiting a response. The lane itself only owns a weak reference.
        let Some(_publishing) = self.owner.upgrade() else {
            return Err(mpsc::error::SendError(value));
        };
        self.tx.send(value)
    }

    #[cfg(test)]
    pub(crate) fn hold_publication(&self) -> Arc<Handoff<T>> {
        self.owner.upgrade().expect("owner still alive")
    }

    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }

    pub async fn closed(&self) {
        self.tx.closed().await;
    }
}

impl<T> Receiver<T> {
    pub fn get_mut(&mut self) -> &mut mpsc::UnboundedReceiver<T> {
        self.rx.as_mut().expect("receiver still owned")
    }
}

impl<T> Drop for Receiver<T> {
    fn drop(&mut self) {
        let mut rx = self.rx.take().expect("only dropped once");
        // Close immediately so no later send is admitted. The final strong
        // reference drops the receiver after every admitted send has filled
        // its position. This also covers abort before the first driver poll.
        rx.close();
        let _ = self.owner.set(rx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::oneshot::{self, error::TryRecvError};

    #[tokio::test]
    async fn closing_waits_for_publication_but_not_for_a_retained_sender() {
        let (tx, rx) = channel();
        let (first, mut a) = oneshot::channel::<()>();
        let (second, mut b) = oneshot::channel::<()>();
        let publishing = tx.owner.upgrade().unwrap();
        assert!(tx.send(first).is_ok());
        assert!(tx.send(second).is_ok());
        drop(rx);
        assert!(tx.is_closed());
        tx.closed().await;
        assert!(tx.send(oneshot::channel().0).is_err());
        // An interrupted publication still owns the receiver. Even its
        // queued neighbours cannot be left behind when it finally returns.
        assert_eq!(a.try_recv(), Err(TryRecvError::Empty));
        assert_eq!(b.try_recv(), Err(TryRecvError::Empty));
        drop(publishing);
        assert_eq!(a.try_recv(), Err(TryRecvError::Closed));
        assert_eq!(b.try_recv(), Err(TryRecvError::Closed));
        assert!(tx.send(oneshot::channel().0).is_err());
    }
}
