/// Maximum stream IDs copied into one connector status snapshot.
///
/// The connector publishes aggregate status as part of its normal actor
/// turns. Keep this inline, small, and in the `BTreeMap`'s existing order so
/// status publication does not allocate or sort per frame.
pub const STREAM_CURSOR_ENTRIES_REPORTED: usize = 8;

/// A status has exactly one legal prefix length for any given roster size.
/// Derive both counts from the total so untrusted IPC fields can never
/// cause an overflow in the validation itself.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct CursorCounts {
    pub(super) total: usize,
}

impl CursorCounts {
    pub(super) fn reported(self) -> usize {
        self.total.min(STREAM_CURSOR_ENTRIES_REPORTED)
    }

    pub(super) fn omitted(self) -> usize {
        self.total - self.reported()
    }

    pub(super) fn matches(self, reported: usize, omitted: usize, entries: usize) -> bool {
        self.reported() == reported && self.omitted() == omitted && reported == entries
    }
}

/// Accepted proofs cover every entry exactly. A regular stream ACK does
/// not participate, even if its value happens to equal a stored fence.
pub(crate) fn confirmed_cursor(fence: Option<u64>, accepted: bool) -> Option<u64> {
    fence.filter(|_| accepted)
}

/// Reject wire reports with an acknowledgement beyond, below, or without
/// the associated immutable fence.
pub(super) fn valid_drain(fence: Option<u64>, ack: Option<u64>) -> bool {
    ack.is_none() || ack == fence
}
