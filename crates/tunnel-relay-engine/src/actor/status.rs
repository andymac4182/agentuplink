//! Helpers for the bounded, actor-owned local status projection.

use std::cmp::Ordering;

use super::*;

/// Keep the smallest `limit` items in sorted order without collecting the
/// input first. Equal keys retain their encounter order; callers use a total
/// key so hash-map traversal order cannot decide which rows survive.
pub(super) fn insert_bounded_sorted_by<T>(
    rows: &mut Vec<T>,
    candidate: T,
    limit: usize,
    mut compare: impl FnMut(&T, &T) -> Ordering,
) {
    if limit == 0 {
        return;
    }

    let mut low = 0;
    let mut high = rows.len();
    while low < high {
        let middle = low + (high - low) / 2;
        if compare(&rows[middle], &candidate) == Ordering::Greater {
            high = middle;
        } else {
            low = middle + 1;
        }
    }
    if low >= limit {
        return;
    }

    rows.insert(low, candidate);
    if rows.len() > limit {
        rows.pop();
    }
}

/// Order cursor keys by stream ID, preferring a pending unary echo only if an
/// ID is unexpectedly present in both retained tables.
pub(super) fn cursor_selection_order(left: &(u64, bool), right: &(u64, bool)) -> Ordering {
    left.0.cmp(&right.0).then_with(|| right.1.cmp(&left.1))
}

/// Project an in-flight unary echo's connector direction. Its DATA records
/// are buffered until FIN, so received progress is not consumer delivery.
pub(super) fn pending_echo_cursor(
    stream_id: u64,
    relay_to_connector_emitted: u64,
    relay_to_connector_acked: u64,
    connector_to_relay_received: u64,
) -> RelayStatusStreamCursorSnapshot {
    RelayStatusStreamCursorSnapshot {
        stream_id,
        relay_to_connector_emitted,
        relay_to_connector_acked,
        connector_to_relay_received,
        connector_to_relay_delivered: 0,
    }
}

/// Sender slots unavailable to new writes. Tokio's available capacity also
/// excludes permits that were reserved but not sent, so `in_use` includes
/// both queued records and live reservations.
pub(super) fn data_channel_usage(
    sender: Option<&mpsc::Sender<session::DataOutbound>>,
) -> Option<ChannelOccupancy> {
    sender.map(data_occupancy)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_selection_is_deterministic_and_keeps_only_the_smallest_rows() {
        fn select(values: &[u64]) -> Vec<u64> {
            let mut selected = Vec::with_capacity(3);
            for value in values {
                insert_bounded_sorted_by(&mut selected, *value, 3, u64::cmp);
                assert!(selected.len() <= 3);
            }
            selected
        }

        assert_eq!(select(&[9, 2, 7, 3, 1, 8, 4]), vec![1, 2, 3]);
        assert_eq!(select(&[4, 8, 1, 3, 7, 2, 9]), vec![1, 2, 3]);
        assert_eq!(select(&[9, 8, 7]), vec![7, 8, 9]);
    }

    #[test]
    fn bounded_selection_is_stable_for_equal_keys_and_handles_zero_limit() {
        let mut rows = Vec::new();
        for row in [(1, 'a'), (1, 'b'), (0, 'c')] {
            insert_bounded_sorted_by(&mut rows, row, 2, |left, right| left.0.cmp(&right.0));
        }
        assert_eq!(rows, vec![(0, 'c'), (1, 'a')]);
        assert_eq!(
            cursor_selection_order(&(11, true), &(11, false)),
            Ordering::Less
        );

        let mut none = Vec::new();
        insert_bounded_sorted_by(&mut none, 1, 0, usize::cmp);
        assert!(none.is_empty());
    }

    #[test]
    fn pending_echo_reports_buffered_response_as_received_but_not_delivered() {
        let cursor = pending_echo_cursor(11, 2, 1, 1);
        assert_eq!(cursor.connector_to_relay_received, 1);
        assert_eq!(cursor.connector_to_relay_delivered, 0);
    }

    #[test]
    fn active_and_candidate_usage_are_separate_and_include_reserved_permits() {
        let (active_tx, _active_rx) = mpsc::channel::<session::DataOutbound>(4);
        let (candidate_tx, _candidate_rx) = mpsc::channel::<session::DataOutbound>(7);
        let _active_first = active_tx.try_reserve().expect("active slot");
        let _active_second = active_tx.try_reserve().expect("active slot");
        let _candidate_slot = candidate_tx.try_reserve().expect("candidate slot");

        let active = data_channel_usage(Some(&active_tx)).expect("active channel");
        let candidate = data_channel_usage(Some(&candidate_tx)).expect("candidate channel");
        assert_eq!(active.in_use, 2);
        assert_eq!(active.capacity, 4);
        assert_eq!(candidate.in_use, 1);
        assert_eq!(candidate.capacity, 7);
        assert_eq!(data_channel_usage(None), None);
    }
}
