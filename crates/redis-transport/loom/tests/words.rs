//! `cargo test` here.  Each test runs its steps in every order, unless it
//! says otherwise.

use std::sync::atomic::{AtomicUsize as Plain, Ordering::Relaxed as Any};

use loom::{
    model,
    sync::{Arc, Notify, mpsc::channel},
    thread::spawn,
};

#[allow(dead_code)]
#[path = "../../src/words.rs"]
mod words;

mod atomics {
    pub(crate) use loom::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering, fence};
}

use atomics::{AtomicBool, AtomicUsize, Ordering};
use words::{Gone, Left, Retained, Taken};

/// The bound holds, in commands and in bytes, and all that was taken is given
/// back.
fn stays_within_the_limit(sizes: &'static [(usize, usize)]) {
    let taken = Arc::new(Taken::new(2, 10));
    let inside = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
    let callers: Vec<_> = sizes
        .iter()
        .map(|&(commands, bytes)| {
            let (taken, inside) = (Arc::clone(&taken), Arc::clone(&inside));
            spawn(move || {
                let share = Taken::share(commands, bytes);
                if !taken.enter(share) {
                    return;
                }
                assert!(inside[0].fetch_add(commands, Ordering::Relaxed) + commands <= 2);
                assert!(inside[1].fetch_add(bytes, Ordering::Relaxed) + bytes <= 10);
                inside[0].fetch_sub(commands, Ordering::Relaxed);
                inside[1].fetch_sub(bytes, Ordering::Relaxed);
                let _ = taken.leave(share);
            })
        })
        .collect();
    for caller in callers {
        caller.join().unwrap();
    }
    assert!(taken.enter(Taken::share(2, 10)), "something was kept");
}

#[test]
fn two_callers_stay_within_the_limit() {
    // Too many bytes together, then too many commands.
    model(|| stays_within_the_limit(&[(1, 6), (1, 5)]));
    model(|| stays_within_the_limit(&[(1, 1), (2, 1)]));
}

/// Every order of three takes too long, so only those in which a thread is
/// interrupted at most twice.
#[test]
fn three_callers_stay_within_the_limit() {
    let mut some = loom::model::Builder::new();
    some.preemption_bound = Some(2);
    some.check(|| stays_within_the_limit(&[(1, 6), (1, 4), (2, 1)]));
}

/// The first in line sees the room or is told of it.  If neither, Loom finds
/// it asleep with nobody left to wake it.
#[test]
fn nobody_in_line_sleeps_through_room() {
    model(|| {
        let taken = Arc::new(Taken::new(2, 2));
        let freed = Arc::new(Notify::new());
        assert!(taken.enter(Taken::share(1, 1)) && taken.enter(Taken::share(1, 1)));
        let leaves = {
            let (taken, freed) = (Arc::clone(&taken), Arc::clone(&freed));
            spawn(move || {
                for _ in 0..2 {
                    if taken.leave(Taken::share(1, 1)) {
                        freed.notify();
                    }
                }
            })
        };
        taken.line_up();
        while !taken.enter_from_line(Taken::share(2, 2)) {
            freed.wait();
        }
        taken.step_out();
        leaves.join().unwrap();
    });
}

#[test]
fn retained_slots_and_bytes_obey_their_limits_and_return_to_zero() {
    model(|| {
        let retained = Retained::new(4, 10);
        assert_eq!(retained.enter(), Some((1, 0)));
        retained.charge(0, 6);
        assert_eq!(retained.enter(), Some((2, 6)));
        retained.charge(0, 5);
        assert_eq!(retained.enter(), None, "bytes over the limit must block");

        assert!(!retained.leave(5));
        assert_eq!(retained.occupancy(), (1, 6));
        assert_eq!(retained.enter(), Some((2, 6)));
        assert!(!retained.leave(6));
        assert!(!retained.leave(0));
        assert_eq!(retained.occupancy(), (0, 0));
    });
}

#[test]
fn oversized_retained_charge_cannot_carry_into_the_reply_count() {
    model(|| {
        let retained = Retained::new(3, 8);
        assert_eq!(retained.enter(), Some((1, 0)));
        retained.charge(0, usize::MAX);
        assert_eq!(retained.occupancy().0, 1);
        assert!(retained.enter().is_none());
        assert!(!retained.leave(usize::MAX));
        assert_eq!(retained.occupancy(), (0, 0));
        assert_eq!(retained.enter(), Some((1, 0)));
        assert!(!retained.leave(0));
    });
}

#[test]
fn custom_limits_outside_the_packed_width_use_the_wide_fallback() {
    model(|| {
        let retained = Retained::new(1 << 20, (1_usize << 44) + 32);
        assert_eq!(retained.enter(), Some((1, 0)));
        retained.charge(0, (1_usize << 44) + 17);
        assert_eq!(retained.occupancy(), (1, (1_usize << 44) + 17));
        assert!(!retained.leave((1_usize << 44) + 17));
        assert_eq!(retained.occupancy(), (0, 0));
    });
}

/// The same `in_line` plus SeqCst-fence handshake as `Taken`: a release either
/// sees the waiter and wakes it, or the waiter sees the released slot itself.
#[test]
fn retained_waiter_does_not_sleep_through_a_released_slot() {
    model(|| {
        let retained = Arc::new(Retained::new(1, 1));
        assert_eq!(retained.enter(), Some((1, 0)));
        let freed = Arc::new(Notify::new());
        let leaving = {
            let (retained, freed) = (Arc::clone(&retained), Arc::clone(&freed));
            spawn(move || {
                if retained.leave(0) {
                    freed.notify();
                }
            })
        };
        retained.line_up();
        while retained.enter_from_line().is_none() {
            freed.wait();
        }
        retained.step_out();
        assert!(!retained.leave(0));
        leaving.join().unwrap();
        assert_eq!(retained.occupancy(), (0, 0));
    });
}

/// Every caller that left is found by a look that the task takes after it
/// left, also if only one of them sends word.
#[test]
fn every_caller_that_left_is_found() {
    static FOUND: Plain = Plain::new(0);
    model(|| {
        let left = Arc::new(Left::new());
        let gone = Arc::new([AtomicBool::new(false), AtomicBool::new(false)]);
        let (word, words) = channel();
        let callers: Vec<_> = (0..2)
            .map(|caller| {
                let (left, gone, word) = (Arc::clone(&left), Arc::clone(&gone), word.clone());
                spawn(move || {
                    gone[caller].store(true, Ordering::Release);
                    if left.tell() {
                        word.send(()).unwrap();
                    }
                })
            })
            .collect();
        // The first word surely comes, and a second one may.
        let mut found = [false; 2];
        let mut look = || {
            left.hear();
            for (gone, found) in gone.iter().zip(&mut found) {
                *found |= gone.load(Ordering::Acquire);
            }
        };
        words.recv().unwrap();
        look();
        for caller in callers {
            caller.join().unwrap();
        }
        while words.try_recv().is_ok() {
            FOUND.fetch_add(1, Any);
            look();
        }
        assert_eq!(found, [true; 2]);
    });
    assert!(FOUND.load(Any) > 0, "no order had a second word");
}

/// Whoever learns that the task is gone sees whether it had handed the
/// request over before.
#[test]
fn what_was_handed_over_is_never_called_unsent() {
    model(|| {
        let handed = Arc::new(Gone::new());
        let ended = Arc::new(AtomicBool::new(false));
        handed.reset();
        let task = {
            let (handed, ended) = (Arc::clone(&handed), Arc::clone(&ended));
            spawn(move || {
                handed.set();
                ended.store(true, Ordering::Release);
            })
        };
        if ended.load(Ordering::Acquire) {
            assert!(handed.get());
        }
        task.join().unwrap();
        assert!(handed.get());
    });
}
