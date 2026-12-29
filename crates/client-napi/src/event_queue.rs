//! Pure capacity and overflow policy for the bounded JavaScript event queue.

pub(super) const INBOX_EVENTS: usize = 32;
pub(super) const BACKLOG_EVENTS: usize = 64;
pub(super) const JS_QUEUE_EVENTS: usize = 32;
pub(super) const EVENT_QUEUE_CAPACITY: u32 =
    (INBOX_EVENTS + BACKLOG_EVENTS + JS_QUEUE_EVENTS) as u32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum OverflowAction {
    Enqueue,
    ReplaceStatus(usize),
    DropIncoming,
    ReplaceOldest,
}

/// Choose the one-item action for a full backlog. `oldest_status` is the
/// first rate-limited event's index, as returned by `VecDeque::position`.
pub(super) fn backlog_action(
    len: usize,
    capacity: usize,
    oldest_status: Option<usize>,
    incoming_status: bool,
) -> OverflowAction {
    if len < capacity {
        OverflowAction::Enqueue
    } else {
        match (oldest_status, incoming_status) {
            (Some(index), _) => OverflowAction::ReplaceStatus(index),
            (None, true) => OverflowAction::DropIncoming,
            (None, false) => OverflowAction::ReplaceOldest,
        }
    }
}
