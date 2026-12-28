// Loaded as a child of redis_twin::capacity in the proof build only.
use super::*;

// Range over the full packed representation, including a nonempty queue with
// no attached callers (a caller can withdraw while still in the mailbox).
#[kani::proof]
#[kani::unwind(3)]
fn twin_claim() {
    let (queue, limit, slots): (usize, usize, usize) = kani::any();
    kani::assume((1..=65_536).contains(&queue));
    kani::assume((1..=u32::MAX as usize).contains(&limit));
    kani::assume((1..=67_585).contains(&slots));
    let (items, bytes, held, n): (u64, u64, u64, u64) = kani::any();
    kani::assume(items <= queue as u64 && bytes <= limit as u64 && held <= slots as u64);
    kani::assume((items == 0) == (bytes == 0) && items <= bytes);
    kani::assume(n > 0 && n <= limit as u64);
    let (head, closed, wait_queue, wait_slot): (bool, bool, bool, bool) = kani::any();
    let flags =
        (u64::from(closed) << 63) | (u64::from(wait_slot) << 62) | (u64::from(wait_queue) << 61);
    let inline = slots < 4096;
    let word = |count: u64, size: u64, callers: u64| {
        flags | (if inline { callers << 49 } else { 0 }) | (count << 32) | size
    };
    let gate = Capacity::lane(queue, limit, slots);
    let before = word(items, bytes, held);
    gate.used.store(before, Ordering::Relaxed);
    if !inline {
        gate.spare.store(slots as u64 - held, Ordering::Relaxed);
    }
    let spare = gate.spare.load(Ordering::Relaxed);
    let result = gate.claim(n, head);
    let room = (head || !(wait_queue || wait_slot))
        && items < queue as u64
        && bytes + n <= limit as u64
        && held < slots as u64;
    assert!(result.is_err() == closed);
    if closed {
        assert!(result == Err(Error::NotDispatched));
    }
    let accepted = result == Ok(0);
    assert!(
        accepted == (!closed && room),
        "twin admission differs from component limits"
    );
    if accepted {
        assert!(gate.used.load(Ordering::Relaxed) == word(items + 1, bytes + n, held + 1));
        assert!(gate.spare.load(Ordering::Relaxed) == spare - u64::from(!inline));
        let (ticket, queued) = gate.grant(n);
        drop(queued);
        assert!(gate.used.load(Ordering::Relaxed) == word(items, bytes, held + 1));
        drop(ticket);
    } else if !closed {
        // Wide claims try the separate slot first. Inline claims check
        // queue pressure and older waiters before the packed caller field.
        let queue_blocked = (!head && (wait_queue || wait_slot))
            || items == queue as u64
            || bytes + n > limit as u64;
        let slot_first = held == slots as u64 && (!inline || !queue_blocked);
        let reason = if slot_first { SLOT_WAIT } else { QUEUE_WAIT };
        assert!(result == Ok(reason), "wrong admission wake condition");
    }
    assert!(gate.used.load(Ordering::Relaxed) == before);
    assert!(
        gate.spare.load(Ordering::Relaxed) == spare,
        "wide claim must roll back"
    );
    if head && (wait_slot || wait_queue) {
        drop(Waiting(&gate));
        assert!(gate.used.load(Ordering::Relaxed) == before & !(3 << 61));
    }
    kani::cover!(accepted && inline && held == 4094, "last inline slot");
    kani::cover!(
        accepted && slots == 4096 && held == 4095,
        "first wide configuration"
    );
    kani::cover!(
        accepted && items == 65_535 && bytes + n == u32::MAX as u64,
        "exact fill"
    );
    kani::cover!(
        !inline && spare > 0 && !closed && bytes + n > limit as u64,
        "wide rollback"
    );
    kani::cover!(closed && room && !inline, "closed with spare capacity");
    kani::cover!(!closed && held == slots as u64 && !inline, "wide exhausted");
    kani::cover!(
        head && accepted && wait_queue && wait_slot,
        "head may enter"
    );
}

// Two staged requests return one joint queue reservation. A retained view
// still owns its ticket and blocks a fresh admission until it is released.
#[kani::proof]
#[kani::unwind(3)]
fn twin_batch_refund() {
    let a: u64 = kani::any();
    let b: u64 = kani::any();
    kani::assume(a > 0 && a < u32::MAX as u64);
    kani::assume(b > 0 && b <= u32::MAX as u64 - a);
    // Two queued items plus three older responses fill this five-slot lane.
    let gate = Capacity::lane(2, (a + b) as usize, 5);
    let earlier = 3 * SLOT;
    gate.used.store(earlier, Ordering::Relaxed);
    assert!(gate.claim(a, false) == Ok(0));
    let (first, one) = gate.grant(a);
    assert!(gate.claim(b, false) == Ok(0));
    let (second, two) = gate.grant(b);
    let mut group = None;
    one.accumulate(&mut group);
    two.accumulate(&mut group);
    assert!(gate.used.load(Ordering::Acquire) == 5 * SLOT + 2 * ITEM + a + b);
    drop(group);
    assert!(gate.used.load(Ordering::Acquire) == 5 * SLOT);
    assert!(gate.claim(a, false) == Ok(SLOT_WAIT));
    drop(first);
    assert!(gate.claim(a + b, false) == Ok(0));
    let next = gate.grant(a + b);
    drop(second);
    drop(next);
    assert!(
        gate.used.load(Ordering::Acquire) == earlier,
        "credits retained after final drop"
    );
    kani::cover!(a + b == u32::MAX as u64, "maximum byte refund");
}

// The reuse proof isolates caller slots just like Capacity::try_slot in
// the ordinary tests. A zero-byte claim has no queue reservation.
impl Capacity {
    pub(crate) fn proof_permit(&self) -> Permit<'_> {
        assert!(self.claim(0, false) == Ok(0));
        Permit(Some(self))
    }

    pub(crate) fn proof_usage(&self) -> u64 {
        self.used.load(Ordering::Acquire)
    }
}
