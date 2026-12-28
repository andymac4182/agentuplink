//! Model the production words across the mailbox and dispatch boundaries.
//! Ordinary atomics below count witnesses across executions only.
use std::sync::atomic::{AtomicUsize as Witness, Ordering::Relaxed};

use loom::{model, sync::Arc, thread::spawn};

#[allow(dead_code)]
#[path = "../../src/words.rs"]
mod words;

mod atomics {
    pub(crate) use loom::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering, fence};
}

use atomics::{AtomicBool, Ordering};
use words::{Gone, Left, Taken};

#[test]
fn one_claim_before_loss_and_reuse() {
    static WINNERS: Witness = Witness::new(0);
    model(|| {
        let sent = Arc::new(Gone::new());
        let lost = Arc::new(AtomicBool::new(false));
        let driver = {
            let sent = sent.clone();
            let lost = lost.clone();
            spawn(move || {
                let claimed = sent.set();
                // The connection can fail before the first write.
                lost.store(true, Ordering::Release);
                claimed
            })
        };
        let withdrawn = sent.withdraw();
        if lost.load(Ordering::Acquire) {
            assert_eq!(sent.get(), !withdrawn);
        }
        let claimed = driver.join().unwrap();
        assert_ne!(claimed, withdrawn);
        assert_eq!(sent.get(), claimed);
        assert!(!sent.set() && !sent.withdraw());
        WINNERS.fetch_or(if claimed { 1 } else { 2 }, Relaxed);

        // Caller::hand_over requires the returned parcel. No previous
        // driver reference may survive a reset. Exercise the opposite outcome.
        let returned = Arc::try_unwrap(sent).ok().unwrap();
        returned.reset();
        assert!(!returned.get());
        if claimed {
            assert!(returned.withdraw() && !returned.set());
        } else {
            assert!(returned.set() && !returned.withdraw());
        }
        assert_eq!(returned.get(), !claimed);
    });
    assert_eq!(WINNERS.load(Relaxed), 3);
}

#[test]
fn cancellation_can_cross_the_mailbox_cut() {
    static CUTS: Witness = Witness::new(0);
    model(|| {
        // The dispatch window is full. B is waiting and has already sent a
        // notification. C has reserved space and has yet to publish.
        let taken = Taken::new(3, 11);
        let b = Taken::share(1, 4);
        let c = Taken::share(2, 7);
        assert!(taken.enter(b) && taken.enter(c));
        let left = Arc::new(Left::new());
        assert!(left.tell());
        let published = Arc::new(AtomicBool::new(false));
        let closed = Arc::new(AtomicBool::new(false));
        let caller = {
            let published = published.clone();
            let closed = closed.clone();
            let left = left.clone();
            spawn(move || {
                let sent = Gone::new();
                published.store(true, Ordering::Release);
                assert!(sent.withdraw());
                closed.store(true, Ordering::Release);
                left.tell()
            })
        };
        // One mailbox position. A false observation represents Poll::Pending.
        // Collection checks abandonment before waiting, then sweeps on B's
        // notification. Only a new notification permits another sweep.
        let visible = published.load(Ordering::Acquire);
        let mut waiting = visible && !closed.load(Ordering::Acquire);
        let mut refund = if visible && !waiting { c } else { 0 };
        left.hear();
        refund += b;
        if waiting && closed.load(Ordering::Acquire) {
            waiting = false;
            refund += c;
        }
        assert!(!taken.leave(refund));
        let another_word = caller.join().unwrap();
        if !visible {
            // Eventual publication and a later collection are assumed.
            assert!(published.load(Ordering::Acquire));
            waiting = !closed.load(Ordering::Acquire);
            if !waiting {
                assert!(!taken.leave(c));
            }
        }
        if another_word {
            left.hear();
            if waiting && closed.load(Ordering::Acquire) {
                waiting = false;
                assert!(!taken.leave(c));
            }
        }
        assert!(!waiting, "missed cancelled C");
        assert!(taken.enter(b + c), "lost queue credit");
        assert!(!taken.enter(Taken::share(1, 0)), "excess command refund");
        assert!(!taken.enter(Taken::share(0, 1)), "excess byte refund");
        assert!(!taken.enter(b), "refunded too much");
        // Without the check on arrival C would stay queued in case 1.
        let case = match (visible, another_word) {
            (false, false) => 1,
            (true, false) => 2,
            (_, true) => 4,
        };
        CUTS.fetch_or(case, Relaxed);
    });
    assert_eq!(CUTS.load(Relaxed), 7);
}
