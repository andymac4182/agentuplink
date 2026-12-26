//! Aggregate QUIC credit for HTTP/3 streams.

/// The initial and live connection credit must agree. MAX_DATA already
/// advertised in a handshake cannot be retracted. Keep room for the three
/// unidirectional HTTP/3 streams even with a tiny application quota (RFC
/// 9114 section 6.2). Application body limits remain independent.
pub fn connection_window(body_bytes: usize) -> Result<quinn::VarInt, quinn::VarIntBoundsExceeded> {
    quinn::VarInt::from_u64((body_bytes as u64).saturating_add(3 * 1024))
}

/// Bound the credit one idle stream can consume. Quinn applies this to both
/// stream types. HTTP/3 needs at least 1 KiB for each control or QPACK stream,
/// including when the application has a smaller body limit.
pub fn stream_window(body_bytes: usize) -> Result<quinn::VarInt, quinn::VarIntBoundsExceeded> {
    quinn::VarInt::from_u64(body_bytes.max(1024) as u64)
}

/// Advertise room for framing on a default 256 KiB burst. Larger header
/// sections still flow under ordinary QUIC credit updates. Leave custom
/// per-stream limits, low connection budgets and denser profiles unchanged.
pub fn peer_stream_window(
    stream_bytes: usize,
    connection_bytes: usize,
    streams: usize,
) -> Result<quinn::VarInt, quinn::VarIntBoundsExceeded> {
    if stream_bytes == 256 * 1024 && connection_bytes >= 8 * 1024 * 1024 && streams <= 128 {
        stream_window(stream_bytes + 2 * 1024)
    } else {
        stream_window(stream_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_flight_framing_preserves_explicit_limits() {
        const MIB: usize = 1024 * 1024;
        assert_eq!(
            peer_stream_window(MIB / 4, 8 * MIB, 128)
                .unwrap()
                .into_inner(),
            258 * 1024
        );
        for (bytes, connection, streams) in [
            (1, 1, 128),
            (65536, 65536, 128),
            (MIB / 4, MIB / 4, 128),
            (MIB, 8 * MIB, 128),
            (MIB / 4, 8 * MIB, 256),
        ] {
            assert_eq!(
                peer_stream_window(bytes, connection, streams).unwrap(),
                stream_window(bytes).unwrap()
            );
        }
    }

    #[test]
    fn credit_adds_control_headroom_and_does_not_truncate_large_values() {
        assert_eq!(connection_window(1).unwrap().into_inner(), 3073);
        assert_eq!(connection_window(65536).unwrap().into_inner(), 65536 + 3072);
        assert_eq!(stream_window(1).unwrap().into_inner(), 1024);
        assert_eq!(stream_window(4096).unwrap().into_inner(), 4096);
        #[cfg(target_pointer_width = "64")]
        assert!(connection_window(usize::MAX).is_err());
    }
}
