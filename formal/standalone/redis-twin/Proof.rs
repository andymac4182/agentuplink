#[path = "../../../tests/redis-transport-contract/src/capacity_word.rs"]
mod capacity_word;

use capacity_word::{
    BYTES, CLOSED, COUNT, Decision, INLINE, ITEM, QUEUE_WAIT, SLOT, SLOT_WAIT, SLOTS,
};

fn packed_word(
    items: u32,
    bytes: u32,
    callers: u32,
    queue_wait: bool,
    slot_wait: bool,
    closed: bool,
) -> u64 {
    u64::from(items) * ITEM
        | u64::from(bytes)
        | u64::from(callers) * SLOT
        | (if queue_wait { QUEUE_WAIT } else { 0 })
        | (if slot_wait { SLOT_WAIT } else { 0 })
        | (if closed { CLOSED } else { 0 })
}

#[kani::proof]
fn packed_commit_checks_joint_limits_and_priority() {
    let item_limit: u32 = kani::any();
    kani::assume(item_limit > 0 && item_limit <= 65_536);
    let items_used: u32 = kani::any();
    kani::assume(items_used <= item_limit);

    let byte_limit: u32 = kani::any();
    kani::assume(byte_limit > 0);
    let bytes_used: u32 = kani::any();
    kani::assume(bytes_used <= byte_limit);
    let request_bytes: u32 = kani::any();

    // Capacity uses a packed caller field through 4,095 slots and an exact
    // side counter above that boundary. The wide path passes slot == 0.
    let wide: bool = kani::any();
    let callers_limit: u32 = kani::any();
    kani::assume(callers_limit > 0 && callers_limit <= 67_585);
    kani::assume(if wide {
        callers_limit > INLINE as u32
    } else {
        callers_limit <= INLINE as u32
    });
    let callers_used: u32 = kani::any();
    kani::assume(if wide {
        callers_used == 0
    } else {
        callers_used <= callers_limit
    });
    let slot = if wide { 0 } else { SLOT };

    let head: bool = kani::any();
    let queue_wait: bool = kani::any();
    let slot_wait: bool = kani::any();
    let closed: bool = kani::any();
    let seen = packed_word(
        items_used,
        bytes_used,
        callers_used,
        queue_wait,
        slot_wait,
        closed,
    );
    let actual = capacity_word::commit_word(
        seen,
        u64::from(request_bytes),
        u64::from(byte_limit),
        u64::from(item_limit) * ITEM,
        u64::from(callers_limit),
        head,
        slot,
    );

    let queued_behind_older = !head && (queue_wait || slot_wait);
    let request_exceeds_queue = request_bytes != 0
        && (items_used >= item_limit
            || u64::from(bytes_used) + u64::from(request_bytes) > u64::from(byte_limit));
    let expected = if closed {
        Decision::Closed
    } else if queued_behind_older || request_exceeds_queue {
        Decision::Wait(QUEUE_WAIT)
    } else if !wide && callers_used >= callers_limit {
        Decision::Wait(SLOT_WAIT)
    } else {
        let amount = if request_bytes == 0 {
            0
        } else {
            ITEM + u64::from(request_bytes)
        };
        Decision::Grant(seen + amount + slot)
    };
    assert_eq!(actual, expected);

    if let Decision::Grant(next) = actual {
        let next_items = (next & COUNT) / ITEM;
        let next_bytes = next & BYTES;
        let next_callers = (next & SLOTS) / SLOT;
        assert_eq!(
            next_items,
            u64::from(items_used) + (if request_bytes != 0 { 1 } else { 0 })
        );
        assert_eq!(next_bytes, u64::from(bytes_used) + u64::from(request_bytes));
        assert_eq!(
            next_callers,
            u64::from(callers_used) + (if wide { 0 } else { 1 })
        );
        assert!(next_items <= u64::from(item_limit));
        assert!(next_bytes <= u64::from(byte_limit));
        assert!(wide || next_callers <= u64::from(callers_limit));
        assert_eq!(
            next & (QUEUE_WAIT | SLOT_WAIT),
            seen & (QUEUE_WAIT | SLOT_WAIT)
        );
        assert_eq!(next & CLOSED, 0);
    }

    kani::cover!(closed);
    kani::cover!(
        !closed
            && !head
            && (queue_wait || slot_wait)
            && request_bytes > 0
            && items_used < item_limit
            && u64::from(bytes_used) + u64::from(request_bytes) <= u64::from(byte_limit)
            && (wide || callers_used < callers_limit)
    );
    kani::cover!(
        !closed
            && (head || !(queue_wait || slot_wait))
            && request_bytes > 0
            && items_used == item_limit
            && u64::from(bytes_used) + u64::from(request_bytes) <= u64::from(byte_limit)
            && (wide || callers_used < callers_limit)
    );
    kani::cover!(
        !closed
            && (head || !(queue_wait || slot_wait))
            && request_bytes > 0
            && items_used < item_limit
            && u64::from(bytes_used) + u64::from(request_bytes) > u64::from(byte_limit)
            && (wide || callers_used < callers_limit)
    );
    kani::cover!(
        !closed
            && (head || !(queue_wait || slot_wait))
            && request_bytes > 0
            && items_used < item_limit
            && u64::from(bytes_used) + u64::from(request_bytes) <= u64::from(byte_limit)
            && !wide
            && callers_used == callers_limit
    );
    kani::cover!(
        !closed
            && (head || !(queue_wait || slot_wait))
            && request_bytes > 0
            && items_used < item_limit
            && u64::from(bytes_used) + u64::from(request_bytes) <= u64::from(byte_limit)
            && !wide
            && callers_used < callers_limit
    );
    kani::cover!(
        !closed
            && (head || !(queue_wait || slot_wait))
            && request_bytes > 0
            && items_used < item_limit
            && u64::from(bytes_used) + u64::from(request_bytes) <= u64::from(byte_limit)
            && wide
    );
    kani::cover!(
        !closed
            && head
            && (queue_wait || slot_wait)
            && request_bytes > 0
            && items_used < item_limit
            && u64::from(bytes_used) + u64::from(request_bytes) <= u64::from(byte_limit)
            && (wide || callers_used < callers_limit)
    );
    kani::cover!(!closed && head && request_bytes == 0 && (wide || callers_used < callers_limit));
}
