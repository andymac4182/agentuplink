//! Optional, caller-owned routing for outbound peer connections.
//!
//! A connector is asked once for each new physical connection. Returning
//! [`PeerTunnelRoute::Tunnel`] supplies an already-connected byte stream; the
//! peer transport then performs its usual inner mTLS and HTTP/2 handshake on
//! that stream. An error is terminal for that dial and never falls back to a
//! direct route.

use std::{future::Future, pin::Pin};

use tokio::io::{AsyncRead, AsyncWrite};

use super::{PeerDestination, PeerTransportError};

/// A byte stream on which the normal peer mTLS and HTTP/2 protocol can run.
pub trait PeerTunnelIo: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T> PeerTunnelIo for T where T: AsyncRead + AsyncWrite + Send + Unpin {}

/// An owned, boxed stream returned by a peer tunnel connector.
pub type PeerTunnelStream = Box<dyn PeerTunnelIo>;

/// The route selected for one peer connection attempt.
pub enum PeerTunnelRoute {
    /// Use the configured peer transport carrier directly.
    Direct,
    /// Run the normal peer transport over this already-connected stream.
    Tunnel(PeerTunnelStream),
}

/// The boxed future returned by [`PeerTunnelConnector::connect`].
pub type PeerTunnelConnectFuture<'a> =
    Pin<Box<dyn Future<Output = Result<PeerTunnelRoute, PeerTransportError>> + Send + 'a>>;

/// Chooses whether a peer connection goes directly or through a caller-owned
/// byte-stream tunnel.
pub trait PeerTunnelConnector: Send + Sync {
    /// Select a route using the destination's canonical peer ID and TLS name.
    ///
    /// The caller applies the peer handshake deadline to this future. If this
    /// returns an error, the connection attempt fails without a direct retry.
    fn connect<'a>(&'a self, destination: &'a PeerDestination) -> PeerTunnelConnectFuture<'a>;
}
