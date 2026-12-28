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
        queued
            && accepted
            && bytes == Taken::BYTES
            && commands == Taken::COMMANDS
            && add > 0
            && n > 0
            && count + add == commands
            && size + n == bytes,
        "maximum limits through waiter path"
    );
}

// Releasing one reservation must leave the other live, even for equal-sized
// reservations. Owned.lean tracks individual logical tickets. Mapping an actual
// refund to the selected ticket remains a separate obligation.
#[kani::proof]
#[kani::unwind(3)]
fn transport_partial_refund() {
    let (a, b, x, y): (usize, usize, usize, usize) = kani::any();
    kani::assume((1..=Taken::COMMANDS).contains(&a) && (1..=Taken::COMMANDS).contains(&b));
    kani::assume((1..=Taken::BYTES).contains(&x) && (1..=Taken::BYTES).contains(&y));
    kani::assume(a + b <= Taken::COMMANDS && x + y <= Taken::BYTES);
    let gate = Taken::new(a + b, x + y);
    let first = Taken::share(a, x);
    let second = Taken::share(b, y);
    assert!(gate.enter(first) && gate.enter(second));
    assert!(!gate.leave(first));
    assert!(
        gate.word.load(Ordering::Acquire) == second,
        "refund cleared a live charge"
    );
    assert!(!gate.enter(Taken::share(a + b, x + y)));
    assert!(gate.enter(first));
    assert!(!gate.leave(second));
    assert!(gate.word.load(Ordering::Acquire) == first);
    assert!(!gate.leave(first));
    assert!(gate.word.load(Ordering::Acquire) == 0);
    kani::cover!(a == b && x == y, "equal charges");
    kani::cover!(a != b && x != y && x + y == Taken::BYTES, "full byte field");
}

// Each round starts with exclusive ownership of the returned parcel.
// Loom checks concurrent races. Here we check both serial orders and retries.
#[kani::proof]
#[kani::unwind(3)]
fn transport_claim() {
    let decision = Gone::new();
    let order: [bool; 2] = kani::any();
    for dispatch_first in order {
        assert!(!decision.get());
        let granted = if dispatch_first {
            decision.set()
        } else {
            decision.withdraw()
        };
        assert!(granted, "old decision blocked fresh owner");
        assert!(
            !decision.set() && !decision.withdraw(),
            "second decision succeeded"
        );
        assert!(
            decision.get() == dispatch_first,
            "claim changed after arbitration"
        );
        decision.reset();
    }
    kani::cover!(order == [false, true], "withdraw before next handoff");
    kani::cover!(order == [true, false], "sent marker cleared on reuse");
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
