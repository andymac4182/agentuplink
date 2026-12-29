#[path = "../../../crates/client-napi/src/event_queue.rs"]
mod event_queue;

use event_queue::{BACKLOG_EVENTS, EVENT_QUEUE_CAPACITY, OverflowAction, backlog_action};

#[kani::proof]
fn backlog_action_respects_capacity_and_status_priority() {
    assert_eq!(EVENT_QUEUE_CAPACITY, 128);

    let len: usize = kani::any();
    let oldest_status: Option<usize> = kani::any();
    let incoming_status: bool = kani::any();
    if let Some(index) = oldest_status {
        kani::assume(index < len);
    }

    let action = backlog_action(len, BACKLOG_EVENTS, oldest_status, incoming_status);
    if len < BACKLOG_EVENTS {
        assert_eq!(action, OverflowAction::Enqueue);
        kani::cover!(len == BACKLOG_EVENTS - 1);
    } else {
        match (oldest_status, incoming_status) {
            (Some(index), _) => {
                assert_eq!(action, OverflowAction::ReplaceStatus(index));
                kani::cover!(len == BACKLOG_EVENTS && index == 0);
            }
            (None, true) => {
                assert_eq!(action, OverflowAction::DropIncoming);
                kani::cover!(len == BACKLOG_EVENTS && incoming_status);
            }
            (None, false) => {
                assert_eq!(action, OverflowAction::ReplaceOldest);
                kani::cover!(len == BACKLOG_EVENTS && !incoming_status);
            }
        }
    }
}
