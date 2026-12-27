// Loaded as a child of redis_transport::words in the proof build only.
use super::*;

// The bounds and the arithmetic oracle are independent of Taken's bit layout.
#[kani::proof]
#[kani::unwind(3)]
fn transport_reservation() {
    let (commands, bytes): (usize, usize) = kani::any();
    kani::assume((1..=1 << 20).contains(&commands));
    kani::assume((1..=0x7f_ffff_ffff).contains(&bytes));
    let gate = Taken::new(commands, bytes);
    let (count, size): (usize, usize) = kani::any();
    kani::assume(count <= commands && size <= bytes);
    let held = Taken::share(count, size);
    assert!(gate.enter(held));

    let (add, n): (usize, usize) = kani::any();
    let fits = add <= commands && n <= bytes;
    assert!(gate.fits(add, n) == fits);
    if !fits {
        // Just as Room::enter does, refuse before encoding an oversized share.
        return;
    }
    let share = Taken::share(add, n);
    let queued: bool = kani::any();
    if queued {
        gate.line_up();
        assert!(!gate.enter(share));
    }
    let accepted = if queued {
        gate.enter_from_line(share)
    } else {
        gate.enter(share)
    };
    let room = count + add <= commands && size + n <= bytes;
    assert!(
        accepted == room,
        "transport admission differs from component limits"
    );
    let total = if accepted { held + share } else { held };
    assert!(gate.word.load(Ordering::Relaxed) == total);
    if accepted {
        assert!(total == Taken::share(count + add, size + n));
    }
    // A driver may return several requests' charges in one operation.
    assert!(gate.leave(total) == queued);
    if queued {
        gate.step_out();
    }
    assert!(gate.word.load(Ordering::Relaxed) == 0);
    assert!(gate.enter(Taken::share(commands, bytes)));
    kani::cover!(
        accepted && count + add == commands && size + n == bytes,
        "exact fill"
    );
    kani::cover!(
        !accepted && count + add <= commands && size + n > bytes,
        "bytes alone"
    );
    kani::cover!(
        !accepted && count + add > commands && size + n <= bytes,
        "count alone"
    );
    kani::cover!(
        queued && accepted && bytes == Taken::BYTES && commands == Taken::COMMANDS,
        "maximum limits through waiter path"
    );
}

// Check four sequential notification or consumption steps against the
// caller's obligation to wake the driver once per pending burst.
#[kani::proof]
#[kani::unwind(5)]
fn transport_withdrawals() {
    let events: [bool; 4] = kani::any();
    let word = Left::new();
    let mut pending = false;
    let mut wakes = 0;
    for tell in events {
        if tell {
            let wake = word.tell();
            assert!(wake != pending);
            wakes += usize::from(wake);
            pending = true;
        } else {
            word.hear();
            pending = false;
        }
    }
    assert!(wakes <= 2 && word.tell() != pending);
    kani::cover!(wakes == 2, "another wake after a drain");
    kani::cover!(events == [true; 4] && wakes == 1, "coalesced burst");
}
