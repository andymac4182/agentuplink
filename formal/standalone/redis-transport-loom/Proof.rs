mod atomics {
    pub(crate) use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering, fence};
}

#[path = "../../../crates/redis-transport/src/words.rs"]
mod words;

use words::{Gone, Left, Taken};

#[kani::proof]
#[kani::unwind(2)]
fn taken_word_enforces_joint_limits_and_releases_capacity() {
    let command_limit: u32 = kani::any();
    kani::assume(command_limit > 0 && command_limit <= Taken::COMMANDS as u32);
    let byte_limit: u64 = kani::any();
    kani::assume(byte_limit > 0 && byte_limit <= Taken::BYTES as u64);
    let first_commands: u32 = kani::any();
    let first_bytes: u64 = kani::any();
    let second_commands: u32 = kani::any();
    let second_bytes: u64 = kani::any();
    kani::assume(first_commands > 0 && first_commands <= command_limit);
    kani::assume(first_bytes > 0 && first_bytes <= byte_limit);
    kani::assume(second_commands > 0 && second_commands <= command_limit);
    kani::assume(second_bytes > 0 && second_bytes <= byte_limit);

    let taken = Taken::new(command_limit as usize, byte_limit as usize);
    let first = Taken::share(first_commands as usize, first_bytes as usize);
    let second = Taken::share(second_commands as usize, second_bytes as usize);
    assert!(taken.fits(first_commands as usize, first_bytes as usize));
    assert!(taken.enter(first));
    assert_eq!(
        taken.occupancy(),
        (first_commands as usize, first_bytes as usize)
    );

    assert!(taken.fits(second_commands as usize, second_bytes as usize));
    let both_fit = first_commands + second_commands <= command_limit
        && first_bytes + second_bytes <= byte_limit;
    let second_entered = taken.enter(second);
    assert_eq!(second_entered, both_fit);
    assert_eq!(
        taken.occupancy(),
        if both_fit {
            (
                (first_commands + second_commands) as usize,
                (first_bytes + second_bytes) as usize,
            )
        } else {
            (first_commands as usize, first_bytes as usize)
        }
    );

    if second_entered {
        assert!(!taken.leave(second));
    }
    assert!(!taken.leave(first));
    assert_eq!(taken.occupancy(), (0, 0));

    let full = Taken::share(command_limit as usize, byte_limit as usize);
    assert!(taken.enter(full));
    assert_eq!(
        taken.occupancy(),
        (command_limit as usize, byte_limit as usize)
    );
    assert!(!taken.leave(full));
    assert_eq!(taken.occupancy(), (0, 0));
    let full_reentered = taken.enter(Taken::share(command_limit as usize, byte_limit as usize));
    assert!(full_reentered);

    kani::cover!(second_entered);
    kani::cover!(
        first_commands + second_commands > command_limit
            && first_bytes + second_bytes <= byte_limit
    );
    kani::cover!(
        first_commands + second_commands <= command_limit
            && first_bytes + second_bytes > byte_limit
    );
    kani::cover!(full_reentered);
}

#[kani::proof]
fn the_fifo_head_is_not_bypassed_and_hears_returned_room() {
    let taken = Taken::new(2, 2);
    let one = Taken::share(1, 1);
    let full = Taken::share(2, 2);
    assert!(taken.enter(one));
    assert!(taken.enter(one));

    taken.line_up();
    assert!(!taken.enter(one));
    let early_head = taken.enter_from_line(full);
    assert!(!early_head);
    assert!(taken.leave(one));
    let partial_head = taken.enter_from_line(full);
    assert!(!partial_head);
    assert!(taken.leave(one));
    let released_head = taken.enter_from_line(full);
    assert!(released_head);
    assert_eq!(taken.occupancy(), (2, 2));
    taken.step_out();
    assert!(!taken.leave(full));
    assert_eq!(taken.occupancy(), (0, 0));

    kani::cover!(!early_head);
    kani::cover!(!partial_head);
    kani::cover!(released_head);
}

#[kani::proof]
fn left_notice_coalesces_until_the_driver_hears_it() {
    let left = Left::new();
    let first = left.tell();
    let coalesced = left.tell();
    left.hear();
    let rearmed = left.tell();

    assert!(first);
    assert!(!coalesced);
    assert!(rearmed);
    kani::cover!(first && !coalesced && rearmed);
}

#[kani::proof]
fn dispatch_and_withdraw_are_one_shot_winners() {
    let withdraw_first: bool = kani::any();
    let handed = Gone::new();
    handed.reset();
    assert!(!handed.get());
    assert!(!handed.is_withdrawn());

    let (withdraw_won, send_won) = if withdraw_first {
        let withdrew = handed.withdraw();
        let sent = handed.set();
        (withdrew, sent)
    } else {
        let sent = handed.set();
        let withdrew = handed.withdraw();
        (withdrew, sent)
    };
    assert_ne!(withdraw_won, send_won);
    assert_eq!(handed.is_withdrawn(), withdraw_first);
    assert_eq!(handed.get(), !withdraw_first);

    kani::cover!(handed.is_withdrawn());
    kani::cover!(handed.get());
}
