//! Bounded, canonical identifiers for synthetic soak receipts.

pub(crate) const MAX_SOAK_RECEIPT_SEQUENCE: u32 = 1_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SoakReceipt {
    pub(crate) worker_index: u8,
    pub(crate) sequence: u32,
}

#[must_use]
pub(crate) const fn sequence_is_valid(sequence: u32) -> bool {
    sequence > 0 && sequence <= MAX_SOAK_RECEIPT_SEQUENCE
}

#[must_use]
pub(crate) fn receipt_for(worker_index: u8, sequence: u32) -> Option<SoakReceipt> {
    if worker_index > 2 || !sequence_is_valid(sequence) {
        return None;
    }
    Some(SoakReceipt {
        worker_index,
        sequence,
    })
}

#[must_use]
pub(crate) fn parse_soak_receipt_marker(marker: &str) -> Option<SoakReceipt> {
    let (worker_index, sequence_text) = if let Some(sequence) = marker.strip_prefix("warm-a-mcp-") {
        (0, sequence)
    } else if let Some(sequence) = marker.strip_prefix("probe-m0-") {
        (1, sequence)
    } else if let Some(sequence) = marker.strip_prefix("probe-m1-") {
        (2, sequence)
    } else {
        return None;
    };
    if sequence_text.is_empty()
        || (sequence_text.len() > 1 && sequence_text.starts_with('0'))
        || !sequence_text.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let sequence = sequence_text.parse::<u32>().ok()?;
    receipt_for(worker_index, sequence)
}
