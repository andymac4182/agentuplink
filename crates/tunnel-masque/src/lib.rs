//! Agent Uplink's device-only MASQUE profile.
//!
//! One mTLS HTTP/3 or HTTP/2 connection carries one RFC 9298 CONNECT-UDP association.
//! The relay allocates the UDP service locally. The client cannot name another
//! destination. RFC 9297 DATAGRAM capsules on the reliable request stream keep
//! application order and apply transport flow control even for large DATA records.
#![forbid(unsafe_code)]

#[cfg(feature = "http3")]
mod client;
mod codec;
#[cfg(all(test, feature = "http3"))]
mod h3_frames_tests;
mod handshake;
#[cfg(feature = "http3")]
mod quic_io;
mod server;
mod socket;
mod target;
mod tcp;
#[cfg(feature = "http3")]
mod tls;
#[cfg(feature = "http3")]
mod udp;
#[cfg(feature = "http3")]
pub use udp::grow_udp_buffers;

#[cfg(feature = "http3")]
pub use quic_io::quic_runtime;

#[cfg(feature = "http3")]
pub use client::{connect, connect_with_profile};
#[cfg(feature = "http3")]
pub use server::Server;
pub use server::{Handler, Incoming, Place};
pub use socket::Socket;
pub use tcp::{H2Profile, connect_h2, connect_h2_with_profile, serve_h2};
#[cfg(feature = "http3")]
pub use udp::RestartSecret;

use bytes::Bytes;
#[cfg(feature = "http3")]
use std::sync::Arc;
use std::time::Duration;
#[cfg(feature = "http3")]
use tunnel_protocol::congestion::MasqueCongestion;

/// A device keeps independent connections for control and data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Control,
    Data,
}

impl Role {
    fn protocol(self) -> &'static str {
        match self {
            Self::Control => tunnel_protocol::CONTROL_SUBPROTOCOL,
            Self::Data => tunnel_protocol::DATA_SUBPROTOCOL,
        }
    }

    fn check_limit(self, max: usize) -> Result<(), Error> {
        let bound = match self {
            Self::Control => tunnel_protocol::MAX_CONTROL_MESSAGE_BYTES,
            Self::Data => tunnel_protocol::MAX_FRAME_LEN,
        };
        if max == 0 || max > bound {
            Err(Error::Limit)
        } else {
            Ok(())
        }
    }
}

/// The bounded HTTP flow-control profile requested for a MASQUE carrier.
///
/// `Standard` is the compatibility profile used by the existing public
/// entry points. `Large` is only active when both peers exchange the exact
/// `agent-tunnel-flow: large-v1` acknowledgement on the CONNECT response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WindowProfile {
    /// The historical 256 KiB stream and 512 KiB connection limits.
    Standard,
    /// The opt-in profile with a 1 MiB control or 32 MiB data connection
    /// window in each direction.
    Large,
}

impl WindowProfile {
    /// Returns the post-admission connection window in bytes for `role`.
    ///
    /// `Standard` preserves the historical 512 KiB connection budget. The
    /// opt-in `Large` profile uses 1 MiB for control and 32 MiB for data.
    /// Callers should use this value for admission/semaphore sizing only after
    /// the exact `large-v1` CONNECT negotiation succeeds.
    pub const fn connection_window(self, role: Role) -> u64 {
        match self {
            Self::Standard => 512 * 1024,
            Self::Large => match role {
                Role::Control => 1024 * 1024,
                Role::Data => 32 * 1024 * 1024,
            },
        }
    }

    fn stream_window(self, role: Role) -> u32 {
        match self {
            Self::Standard => 256 * 1024,
            Self::Large => match role {
                Role::Control => 1024 * 1024,
                Role::Data => 32 * 1024 * 1024,
            },
        }
    }

    // QUIC transport setup has no authenticated role yet. A Large endpoint
    // advertises the maximum role-specific stream ceiling, while aggregate
    // connection credit stays at `initial_connection_window` until the CONNECT
    // response has been acknowledged.
    #[cfg(feature = "http3")]
    fn quic_stream_window(self) -> u32 {
        match self {
            Self::Standard => 256 * 1024,
            Self::Large => 32 * 1024 * 1024,
        }
    }

    #[cfg(feature = "http3")]
    fn initial_connection_window(self) -> u32 {
        match self {
            Self::Standard => 512 * 1024,
            Self::Large => 256 * 1024,
        }
    }

    pub(crate) fn is_large(self) -> bool {
        matches!(self, Self::Large)
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct WindowSettings {
    pub(crate) connection: u32,
    pub(crate) stream: u32,
}

impl WindowSettings {
    pub(crate) fn for_profile(profile: WindowProfile, role: Role) -> Self {
        let connection = profile.connection_window(role) as u32;
        Self {
            connection,
            stream: profile.stream_window(role),
        }
    }
}

/// Message boundaries seen by the existing control and data state machines.
/// Keep diagnostics independent of the contents of a message.
#[derive(Clone, Eq, PartialEq)]
pub enum Message {
    Text(String),
    Binary(Bytes),
    Ping(Bytes),
    Pong(Bytes),
    Close(Option<(u16, String)>),
}

impl std::fmt::Debug for Message {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Text(_) => "Text",
            Self::Binary(_) => "Binary",
            Self::Ping(_) => "Ping",
            Self::Pong(_) => "Pong",
            Self::Close(_) => "Close",
        })
    }
}

/// Bounded failure categories. Only an explicit admission refusal proves
/// that a ticket could not have been redeemed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid device capsule or negotiation")]
    Protocol,
    #[error("device transport bound exceeded")]
    Limit,
    #[error("device association closed")]
    Closed,
    #[error("device carrier unavailable before admission")]
    Unavailable,
    /// The network ended the TLS handshake, or it took too long. Nothing of a
    /// request was sent. Not [`Self::Unavailable`], because the relay may well
    /// speak this transport.
    #[error("device transport broke off before the request")]
    BrokenOff,
    #[error("device transport failed")]
    Transport,
    #[error("device admission refused (HTTP {status})")]
    Refused {
        status: u16,
        retry_after_ms: Option<u64>,
    },
    #[error("device transport TLS failed")]
    Tls(rustls::Error),
}

const SETUP: Duration = Duration::from_secs(10);
const HEADER_LIMIT: u64 = 40 * 1024;
const PROFILE: &str = "agent-tunnel-protocol";
const CAPSULE: &str = "capsule-protocol";
const OFFER: &str = "/v1/tunnel/masque";
const TARGET_PORT: &str = "agent-tunnel-udp-port";
pub(crate) const FLOW_HEADER: &str = "agent-tunnel-flow";
pub(crate) const FLOW_LARGE: &str = "large-v1";

fn target(port: u16) -> String {
    format!("/.well-known/masque/udp/127.0.0.1/{port}/")
}

/// How one HTTP/3 endpoint sends and receives. A plain [`WindowProfile`]
/// keeps the default congestion controller.
#[cfg(feature = "http3")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QuicProfile {
    pub windows: WindowProfile,
    pub congestion: MasqueCongestion,
    /// On a client, move the connection when this host changes network. On a
    /// server, let a client move its connection. Both ends have to agree.
    pub follow_network: bool,
}

#[cfg(feature = "http3")]
impl From<WindowProfile> for QuicProfile {
    fn from(windows: WindowProfile) -> Self {
        Self {
            windows,
            congestion: MasqueCongestion::default(),
            follow_network: false,
        }
    }
}

#[cfg(feature = "http3")]
const KEEP_ALIVE: Duration =
    Duration::from_millis(tunnel_protocol::DEVICE_CONTROL_PING_INTERVAL.as_secs() * 1_100);

#[cfg(feature = "http3")]
fn quic_config(quic: QuicProfile) -> Arc<quinn::TransportConfig> {
    let profile = quic.windows;
    let mut config = quinn::TransportConfig::default();
    if quic.congestion == MasqueCongestion::Bbr {
        config.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    }
    let initial_connection_window = profile.initial_connection_window();
    config
        .max_concurrent_bidi_streams(2u32.into())
        .max_concurrent_uni_streams(4u32.into())
        // A Large endpoint may advertise the larger per-stream ceiling during
        // QUIC transport setup. Connection credit remains standard until the
        // authenticated CONNECT is accepted and acknowledged.
        .stream_receive_window(profile.quic_stream_window().into())
        .receive_window(initial_connection_window.into())
        .send_window(u64::from(initial_connection_window))
        .datagram_receive_buffer_size(None)
        .datagram_send_buffer_size(0)
        .max_idle_timeout(Some(quinn::IdleTimeout::from(quinn::VarInt::from_u32(
            60_000,
        ))))
        // The relay pings every device socket more often than this, so it is
        // for one that has gone quiet.  A relay that has restarted answers
        // that it does not know the connection.
        .keep_alive_interval(Some(KEEP_ALIVE));
    Arc::new(config)
}

#[cfg(feature = "http3")]
pub(crate) fn apply_quic_window(
    connection: &quinn::Connection,
    profile: WindowProfile,
    role: Role,
) {
    let settings = WindowSettings::for_profile(profile, role);
    let receive = quinn::VarInt::from_u32(settings.connection);
    connection.set_receive_window(receive);
    connection.set_send_window(u64::from(settings.connection));
}

fn single<'a>(headers: &'a http::HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

fn is_capsule(headers: &http::HeaderMap) -> bool {
    single(headers, CAPSULE) == Some("?1")
        && !headers.contains_key(http::header::CONTENT_LENGTH)
        && !headers.contains_key(http::header::CONTENT_TYPE)
        && !headers.contains_key(http::header::TRANSFER_ENCODING)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "http3")]
    pub(super) fn layout<T>() {
        let name = std::any::type_name::<T>();
        let size = std::mem::size_of::<T>();
        let align = std::mem::align_of::<T>();
        println!("layout {name} size_bytes={size} align_bytes={align}");
    }

    // Infer the concrete return type without constructing a socket or polling a future.
    #[cfg(feature = "http3")]
    pub(super) fn output_layout<A, T>(_: impl FnOnce(A) -> T) {
        layout::<T>();
    }

    #[test]
    fn standard_profile_keeps_historical_windows() {
        let control = WindowSettings::for_profile(WindowProfile::Standard, Role::Control);
        let data = WindowSettings::for_profile(WindowProfile::Standard, Role::Data);
        assert_eq!(control.connection, 512 * 1024);
        assert_eq!(control.stream, 256 * 1024);
        assert_eq!(data.connection, control.connection);
        assert_eq!(data.stream, control.stream);
    }

    #[test]
    fn large_profile_scales_connection_by_role() {
        let control = WindowSettings::for_profile(WindowProfile::Large, Role::Control);
        let data = WindowSettings::for_profile(WindowProfile::Large, Role::Data);
        assert_eq!(
            WindowProfile::Large.connection_window(Role::Control),
            1024 * 1024
        );
        assert_eq!(
            WindowProfile::Large.connection_window(Role::Data),
            32 * 1024 * 1024
        );
        assert_eq!(control.connection, 1024 * 1024);
        assert_eq!(data.connection, 32 * 1024 * 1024);
        assert_eq!(control.stream, 1024 * 1024);
        assert_eq!(data.stream, 32 * 1024 * 1024);
    }

    #[test]
    #[cfg(feature = "http3")]
    fn large_quic_setup_caps_aggregate_credit_before_admission() {
        assert_eq!(WindowProfile::Large.initial_connection_window(), 256 * 1024);
        assert_eq!(WindowProfile::Large.quic_stream_window(), 32 * 1024 * 1024);
    }
}
