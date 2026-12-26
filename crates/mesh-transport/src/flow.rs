//! Aggregate QUIC credit for HTTP/3 streams.

/// The initial and live connection credit must agree. MAX_DATA already
/// advertised in a handshake cannot be retracted. Keep room for the three
/// unidirectional HTTP/3 streams even with a tiny application quota (RFC
/// 9114 section 6.2). Application body limits remain independent.
pub fn connection_window(body_bytes: usize) -> Result<quinn::VarInt, quinn::VarIntBoundsExceeded> {
    quinn::VarInt::from_u64(body_bytes.max(3 * 1024) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credit_has_a_control_floor_and_does_not_truncate_large_values() {
        assert_eq!(connection_window(1).unwrap().into_inner(), 3072);
        assert_eq!(connection_window(65536).unwrap().into_inner(), 65536);
        #[cfg(target_pointer_width = "64")]
        assert!(connection_window(usize::MAX).is_err());
    }
}
