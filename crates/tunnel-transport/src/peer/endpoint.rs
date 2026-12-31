//! Optional QUIC endpoint held by the shared peer client and server.

/// A peer supervisor can also be constructed for TCP-only HTTP transports.
///
/// The HTTP/3 variant disappears from no-H3 builds, so the default dependency
/// graph does not need to name Quinn at all.
#[derive(Clone)]
pub(super) enum PeerEndpoint {
    #[cfg(feature = "http3")]
    Quic(quinn::Endpoint),
    TcpOnly {
        source_ip: Option<std::net::IpAddr>,
    },
}

impl PeerEndpoint {
    pub(super) fn has_quic(&self) -> bool {
        match self {
            #[cfg(feature = "http3")]
            Self::Quic(_) => true,
            Self::TcpOnly { .. } => false,
        }
    }

    pub(super) fn source_ip(&self) -> Option<std::net::IpAddr> {
        match self {
            #[cfg(feature = "http3")]
            Self::Quic(endpoint) => endpoint.local_addr().ok().map(|local| local.ip()),
            Self::TcpOnly { source_ip } => *source_ip,
        }
    }

    pub(super) fn close(&self, reason: &'static [u8]) {
        #[cfg(feature = "http3")]
        if let Self::Quic(endpoint) = self {
            endpoint.close(quinn::VarInt::from_u32(0), reason);
        }
        #[cfg(not(feature = "http3"))]
        let _ = reason;
    }

    pub(super) fn stop_accepting(&self) {
        #[cfg(feature = "http3")]
        if let Self::Quic(endpoint) = self {
            endpoint.set_server_config(None);
        }
    }
}
