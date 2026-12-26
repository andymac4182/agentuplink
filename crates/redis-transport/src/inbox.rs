//! The end of a channel that takes, and that leaves nothing behind.

use std::{
    ops::{Deref, DerefMut},
    pin::pin,
    task::{Context, Poll, Waker},
    thread,
};

use tokio::{sync::mpsc::UnboundedReceiver, task::unconstrained};

/// A receiver that waits, when it is dropped, for those who are just putting
/// something in.
///
/// Tokio's own takes out what is there by then.  A sender that got its
/// permission before and has not written its message yet writes it into a
/// channel that nobody reads, and there it stays for as long as anybody has a
/// sender.  Here such a message holds the only way to tell a caller that no
/// answer comes, or even the sender of its own channel.
pub(crate) struct Inbox<T>(pub(crate) UnboundedReceiver<T>);

impl<T> Drop for Inbox<T> {
    fn drop(&mut self) {
        self.0.close();
        let mut context = Context::from_waker(Waker::noop());
        for tries in 0_u32.. {
            // `None` says that nobody has a permission left.
            match pin!(unconstrained(self.0.recv())).poll(&mut context) {
                Poll::Ready(Some(_)) => {}
                Poll::Ready(None) => return,
                // Between permission and message are only a few instructions,
                // but the other thread may have been stopped there.
                Poll::Pending if tries < 64 => std::hint::spin_loop(),
                Poll::Pending => thread::yield_now(),
            }
        }
    }
}

impl<T> Deref for Inbox<T> {
    type Target = UnboundedReceiver<T>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> DerefMut for Inbox<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Barrier};

    use tokio::sync::mpsc::unbounded_channel;

    use super::*;

    /// Threads send while the receiver is dropped.  With Tokio's own drop a
    /// message stays in some of these rounds.
    #[test]
    fn nothing_stays_behind() {
        const SENDERS: usize = 6;
        for round in 0..200 {
            let (sender, inbox) = unbounded_channel();
            let inbox = Inbox(inbox);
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
