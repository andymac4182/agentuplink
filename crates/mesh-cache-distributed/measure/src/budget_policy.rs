//! Cache-specific byte ceiling selection used by the allocation meter.

/// Keep zero-allocation cache operations at a strict zero-byte ceiling.
/// Calibrated byte limits apply only to operations with an allowed allocation.
pub(crate) fn byte_ceiling(allocations: u64, calibrated_bytes: Option<u64>) -> u64 {
    if allocations == 0 {
        0
    } else {
        calibrated_bytes.unwrap_or(u64::MAX)
    }
}
