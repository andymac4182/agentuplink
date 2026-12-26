//! Aggregate QUIC credit for HTTP/3 streams.

/// The default maximum body bytes counted for one request direction.
pub const DEFAULT_PEER_STREAM_BODY_BYTES: usize = 256 * 1024;

/// The default maximum body bytes counted across one HTTP/3 connection.
pub const DEFAULT_PEER_CONNECTION_BODY_BYTES: usize = 8 * 1024 * 1024;

/// The default number of simultaneously admitted request streams per peer
/// connection.
pub const DEFAULT_PEER_STREAMS_PER_CONNECTION: usize = 128;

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
    PeerWindows {
        stream_bytes,
        connection_bytes,
        streams,
    }
    .stream_credit()
    .map(|(window, _)| window)
}

/// QUIC credit derived from the peer's validated application limits.
/// Use the same profile before and after the handshake, since reducing
/// a live window cannot retract credit the peer has already seen.
#[derive(Clone, Copy, Debug)]
pub struct PeerWindows {
    /// Application bytes per direction on a stream.
    pub stream_bytes: usize,
    /// Application bytes across the connection.
    pub connection_bytes: usize,
    /// Maximum simultaneous bidirectional streams.
    pub streams: usize,
}

impl PeerWindows {
    // HTTP/3 control and QPACK streams, with room for extensions.
    const UNI_STREAMS: quinn::VarInt = quinn::VarInt::from_u32(16);

    #[inline]
    fn stream_credit(self) -> Result<(quinn::VarInt, bool), quinn::VarIntBoundsExceeded> {
        // Share only the profile that has room for first-flight framing.
        // Custom limits must keep their full initial allowance.
        let shared = self.streams <= DEFAULT_PEER_STREAMS_PER_CONNECTION
            && self.stream_bytes == DEFAULT_PEER_STREAM_BODY_BYTES
            && self.connection_bytes >= DEFAULT_PEER_CONNECTION_BODY_BYTES;
        let extra = if shared { 2 * 1024 } else { 0 };
        Ok((stream_window(self.stream_bytes + extra)?, shared))
    }

    #[inline]
    fn connection_credit(
        self,
    ) -> Result<(quinn::VarInt, quinn::VarInt), quinn::VarIntBoundsExceeded> {
        Ok((
            connection_window(self.connection_bytes)?,
            quinn::VarInt::from_u64(self.streams as u64)?,
        ))
    }

    /// Set initial windows and stream counts without changing liveness policy.
    /// Returns whether the caller should enable its Quinn shared-window
    /// extension. Enable it last, since setting explicit windows clears it.
    #[inline]
    pub fn apply_initial(
        self,
        transport: &mut quinn::TransportConfig,
    ) -> Result<bool, quinn::VarIntBoundsExceeded> {
        let (window, streams) = self.connection_credit()?;
        let (stream, shared) = self.stream_credit()?;
        transport
            .max_concurrent_bidi_streams(streams)
            .max_concurrent_uni_streams(Self::UNI_STREAMS)
            .stream_receive_window(stream)
            .receive_window(window)
            .send_window(window.into_inner());
        Ok(shared)
    }

    /// Apply the same connection credit and stream counts to a live connection.
    #[inline]
    pub fn apply_live(
        self,
        connection: &quinn::Connection,
    ) -> Result<(), quinn::VarIntBoundsExceeded> {
        let (window, streams) = self.connection_credit()?;
        connection.set_receive_window(window);
        connection.set_send_window(window.into_inner());
        connection.set_max_concurrent_bi_streams(streams);
        connection.set_max_concurrent_uni_streams(Self::UNI_STREAMS);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sharing_and_framing_use_the_same_boundaries() {
        const S: usize = 256 * 1024;
        const C: usize = 8 * 1024 * 1024;
        for (stream_bytes, connection_bytes, streams, shared) in [
            (S, C, 128, true),
            (S, C + 1, 127, true),
            (S, C, 129, false),
            (S, C - 1, 128, false),
            (S - 1, C, 128, false),
            (S + 1, C, 128, false),
            (1, 1, 1, false),
        ] {
            let limits = PeerWindows {
                stream_bytes,
                connection_bytes,
                streams,
            };
            let mut transport = quinn::TransportConfig::default();
            assert_eq!(limits.apply_initial(&mut transport).unwrap(), shared);
            let expected = if shared {
                S + 2048
            } else {
                stream_bytes.max(1024)
            };
            assert_eq!(
                limits.stream_credit().unwrap().0.into_inner(),
                expected as u64
            );
            let (window, count) = limits.connection_credit().unwrap();
            assert_eq!(window.into_inner(), connection_bytes as u64 + 3072);
            assert_eq!(count.into_inner(), streams as u64);
        }
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn oversized_credit_is_rejected_before_configuring_quinn() {
        let mut transport = quinn::TransportConfig::default();
        let ok = PeerWindows {
            stream_bytes: 1,
            connection_bytes: 1,
            streams: 1,
        };
        for limits in [
            PeerWindows {
                connection_bytes: usize::MAX,
                ..ok
            },
            PeerWindows {
                stream_bytes: usize::MAX,
                ..ok
            },
            PeerWindows {
                streams: usize::MAX,
                ..ok
            },
        ] {
            assert!(limits.apply_initial(&mut transport).is_err());
        }
    }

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
