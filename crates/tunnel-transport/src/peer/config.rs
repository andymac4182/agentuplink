//! Configuration, limits, identity pins, policy traits, and errors for the
//! peer transport.

use std::{
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU8, AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http::Request;
use mesh_http::{Chunk, LimitExceeded};
use mesh_transport::admission::{
    AdmissionBudgetDirectory, AdmissionError, AdmissionLimits, AdmissionReservation,
};
use mesh_transport::flow::StreamLease;
pub use mesh_transport::flow::{
    DEFAULT_PEER_CONNECTION_BODY_BYTES, DEFAULT_PEER_STREAM_BODY_BYTES,
    DEFAULT_PEER_STREAMS_PER_CONNECTION,
};
use mesh_transport::pins::{PinUpdates, TooManyPins};
use mesh_transport::pool::within_deadline;
use thiserror::Error;
use tokio::{
    sync::{OwnedSemaphorePermit, watch},
    time::Instant,
};
use tokio_util::sync::CancellationToken;

use super::{PeerCarrier, PeerServerStream};
use crate::peer_silence::PeerSilence;
use crate::{
    peer_probe::{ApprovedPeerPins, PeerProbeError},
    tls::TlsIdentity,
};

/// A bounded peer identity index whose global budget can be shared by peer
/// clients and servers in one caller-selected trust domain. Outbound
/// destinations with an explicit peer ID use that canonical ID; inbound
/// connections use the authenticated peer identity's canonical node ID.
pub type PeerAdmissionDirectory = AdmissionBudgetDirectory<String>;

/// The default maximum size of one body chunk exposed by this transport.
pub const DEFAULT_PEER_BODY_CHUNK_BYTES: usize = 64 * 1024;

/// The default receive window of one stream over TCP: how much a peer may send
/// on it before this side has read any. A forwarded request has at most
/// 192 KiB on the way, and HTTP/2 may hold back credit for half of this one.
/// HTTP/3 has credit of its own ([`mesh_transport::flow`]).
pub const DEFAULT_PEER_STREAM_WINDOW_BYTES: usize = 384 * 1024;
/// How long a client stays with a less preferred carrier before it tries a
/// preferred one again.
pub const DEFAULT_PREFERRED_CARRIER_RETRY: Duration = Duration::from_secs(30);

/// The default number of simultaneously admitted peer connections.
pub const DEFAULT_PEER_CONNECTIONS: usize = 16;
/// The round trip a QUIC connection assumes until it has measured one.
#[cfg(feature = "http3")]
pub(super) const PEER_INITIAL_RTT: Duration = Duration::from_millis(100);

/// The default number of distinct destinations retained by a client pool.
pub const DEFAULT_PEER_DESTINATIONS: usize = 32;

/// The default HTTP/3 header section bound.
pub const DEFAULT_PEER_HEADER_BYTES: usize = 16 * 1024;

/// The default deadline for a QUIC/TLS handshake and HTTP/3 setup.
pub const DEFAULT_PEER_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a connection checkout waits for a permit that is about to be
/// released before it reports typed capacity exhaustion.
///
/// Replacing an unusable pooled connection releases its permit when the last
/// handle drops, which is ordinarily immediate; this grace covers that handoff
/// without letting a caller sit on an exhausted pool. It is far below any
/// probe or request budget, so exhaustion stays observable as capacity rather
/// than surfacing as that caller's own timeout.
pub(super) const CAPACITY_RELEASE_GRACE: Duration = Duration::from_millis(250);

/// The default absolute checkout/setup deadline for one request stream.
pub const DEFAULT_PEER_STREAM_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// The default per-operation peer inactivity timeout, and how long an unused
/// pooled connection is kept.
pub const DEFAULT_PEER_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// How long a private peer connection may receive nothing at all before QUIC
/// declares the peer gone (E1-23).
///
/// This is connection liveness, not stream quietness.  Both ends send a
/// keep-alive every [`PEER_KEEP_ALIVE_INTERVAL`], so a healthy connection
/// always has traffic and a stream may stay quiet for as long as its own
/// per-operation bound ([`PeerTransportLimits::idle_timeout`]) or its
/// caller's deadline allows.  A peer that vanished without a
/// `CONNECTION_CLOSE` (killed process, lost host, dropped path) answers no
/// keep-alive, and every stream on the connection fails once this much time
/// has passed since the last packet it sent was received -- instead of after
/// the configured stream allowance, which was 60 s by default.
///
/// 15 s matches the relay liveness beacon's lifetime, so a request already in
/// flight toward a relay that has just stopped is answered in about the time
/// the rest of the cluster takes to excuse it.  It is three keep-alive
/// intervals: a ping and two more intervals of QUIC's own loss-probe
/// retransmissions must all go unanswered before a connection is given up,
/// which a healthy path with ordinary loss does not produce.
///
/// The value advertised is never above the configured idle timeout, so a
/// deployment that configured a shorter one keeps that shorter detection.
pub const PEER_LIVENESS_TIMEOUT: Duration = Duration::from_secs(15);

/// How often each end of a private peer connection sends a QUIC keep-alive
/// (a PING frame) when it has received nothing else (E1-23).
///
/// Both the dialling and the accepting side send them, so either end notices
/// the other vanishing whether or not it has anything to send.  One small
/// packet each way every 5 s per peer connection; it also keeps a NAT or
/// stateful-firewall mapping on the private path from expiring.
pub const PEER_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(5);

/// The default bounded budget for a peer connection drain and joined shutdown.
pub const DEFAULT_PEER_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

pub use mesh_transport::pins::MAX_DYNAMIC_PEER_PINS;

/// Bounds applied independently to peer connections, streams, and body
/// chunks.
///
/// `max_stream_body_bytes` and `max_connection_body_bytes` bound bytes that
/// are currently in flight through the transport in either direction.  A
/// returned receive chunk carries its reservation until the caller drops it;
/// queued DATA keeps its send reservation until the last transport
/// buffer drops. An application forwarding queue must apply its own charged
/// reservation before retaining a copy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerTransportLimits {
    /// Maximum body chunk accepted or returned by one API call.
    pub max_chunk_bytes: usize,
    /// Maximum in-flight body bytes across one request stream's directions.
    pub max_stream_body_bytes: usize,
    /// Maximum in-flight body bytes across one connection.
    pub max_connection_body_bytes: usize,
    /// Maximum active connections supervised by one server or client pool.
    pub max_connections: usize,
    /// Maximum active request streams on one connection.
    pub max_streams_per_connection: usize,
    /// Maximum distinct destinations retained by one client pool.
    pub max_destinations: usize,
    /// Maximum encoded HTTP/3 header section accepted from a peer.
    pub max_header_bytes: usize,
    /// Deadline for QUIC/TLS connection establishment and HTTP/3 setup.
    pub handshake_timeout: Duration,
    /// Absolute checkout/setup deadline for each admitted request stream.
    ///
    /// This is deliberately not a total lifetime for an admitted request.
    /// Long-lived streams are governed by [`Self::idle_timeout`] between
    /// transport operations.
    pub stream_timeout: Duration,
    /// Maximum allowed inactivity between HTTP/3 operations on a stream, and
    /// how long a pooled client connection with no stream is kept before it
    /// is closed.
    ///
    /// It is not the connection liveness bound: a peer that stopped
    /// answering is detected by QUIC keep-alive within
    /// [`Self::effective_liveness_timeout`], which is never above this value.
    pub idle_timeout: Duration,
    /// Absolute budget used while closing a peer connection and joining its
    /// child tasks.
    pub drain_timeout: Duration,
    /// How long a peer connection may receive nothing before QUIC declares
    /// the peer gone; [`PEER_LIVENESS_TIMEOUT`] by default.  The value in
    /// force is [`Self::effective_liveness_timeout`].
    pub liveness_timeout: Duration,
    /// How often each end sends a QUIC keep-alive;
    /// [`PEER_KEEP_ALIVE_INTERVAL`] by default.  The value in force is
    /// [`Self::effective_keep_alive_interval`].
    pub keep_alive_interval: Duration,
    /// Receive window of one stream over TCP. Streams do not share a smaller
    /// one: a few that nobody reads would then hold back all the others.
    pub stream_window_bytes: usize,
    /// How this side's sending reacts to loss.
    pub congestion: PeerCongestion,
    /// How long a client stays with a carrier that is not the first of its
    /// list before it tries the ones before it again
    /// ([`PeerClient::with_carriers`](crate::PeerClient::with_carriers)). Each further try waits twice as long,
    /// up to twenty times this.
    pub preferred_carrier_retry: Duration,
    /// Give a peer that acknowledges nothing up long before the liveness
    /// timeout ([`PeerSilence`]).  `None`, the default, leaves it to QUIC.
    pub silence: Option<PeerSilence>,
    /// Whether requests to one destination are spread over several
    /// connections, as [`Self::spreading_over`] says.
    pub spread: bool,
}

/// How a relay decides how fast to send to a peer.
///
/// Only the sender's choice matters, so two relays need not agree.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PeerCongestion {
    /// Slow down on every loss, as most of the internet does. Over a long
    /// distance, a little random loss then costs most of the speed.
    #[default]
    Cubic,
    /// Follow the measured bandwidth and delay instead. TCP carriers use the
    /// operating system's, where it has one.
    Bbr,
}

impl Default for PeerTransportLimits {
    fn default() -> Self {
        Self {
            max_chunk_bytes: DEFAULT_PEER_BODY_CHUNK_BYTES,
            max_stream_body_bytes: DEFAULT_PEER_STREAM_BODY_BYTES,
            max_connection_body_bytes: DEFAULT_PEER_CONNECTION_BODY_BYTES,
            max_connections: DEFAULT_PEER_CONNECTIONS,
            max_streams_per_connection: DEFAULT_PEER_STREAMS_PER_CONNECTION,
            max_destinations: DEFAULT_PEER_DESTINATIONS,
            max_header_bytes: DEFAULT_PEER_HEADER_BYTES,
            handshake_timeout: DEFAULT_PEER_HANDSHAKE_TIMEOUT,
            stream_timeout: DEFAULT_PEER_STREAM_TIMEOUT,
            idle_timeout: DEFAULT_PEER_IDLE_TIMEOUT,
            drain_timeout: DEFAULT_PEER_DRAIN_TIMEOUT,
            liveness_timeout: PEER_LIVENESS_TIMEOUT,
            keep_alive_interval: PEER_KEEP_ALIVE_INTERVAL,
            stream_window_bytes: DEFAULT_PEER_STREAM_WINDOW_BYTES,
            congestion: PeerCongestion::default(),
            preferred_carrier_retry: DEFAULT_PREFERRED_CARRIER_RETRY,
            silence: None,
            spread: false,
        }
    }
}

impl PeerTransportLimits {
    /// Validate all configured bounds before creating a supervisor or pool.
    pub fn validate(&self) -> Result<(), PeerTransportError> {
        if self.max_chunk_bytes == 0
            || self.max_stream_body_bytes == 0
            || self.max_connection_body_bytes == 0
            || self.max_connections == 0
            || self.max_streams_per_connection == 0
            || (self.spread && self.max_streams_per_connection == 1)
            || self.max_destinations == 0
            || self.max_header_bytes == 0
            || self.stream_window_bytes == 0
            || self.handshake_timeout.is_zero()
            || self.stream_timeout.is_zero()
            || self.idle_timeout.is_zero()
            || self.drain_timeout.is_zero()
            || self.preferred_carrier_retry.is_zero()
            || self.effective_keep_alive_interval().is_zero()
            || self.silence.is_some_and(|silence| !silence.is_valid())
            || self.max_chunk_bytes > self.max_stream_body_bytes
            || self.max_stream_body_bytes > self.max_connection_body_bytes
        {
            return Err(PeerTransportError::InvalidLimits);
        }
        Ok(())
    }

    /// Construct and validate transport limits.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        max_chunk_bytes: usize,
        max_stream_body_bytes: usize,
        max_connection_body_bytes: usize,
        max_connections: usize,
        max_streams_per_connection: usize,
        max_destinations: usize,
        max_header_bytes: usize,
        handshake_timeout: Duration,
        stream_timeout: Duration,
    ) -> Result<Self, PeerTransportError> {
        let limits = Self {
            max_chunk_bytes,
            max_stream_body_bytes,
            max_connection_body_bytes,
            max_connections,
            max_streams_per_connection,
            max_destinations,
            max_header_bytes,
            handshake_timeout,
            stream_timeout,
            idle_timeout: DEFAULT_PEER_IDLE_TIMEOUT,
            drain_timeout: DEFAULT_PEER_DRAIN_TIMEOUT,
            liveness_timeout: PEER_LIVENESS_TIMEOUT,
            keep_alive_interval: PEER_KEEP_ALIVE_INTERVAL,
            stream_window_bytes: DEFAULT_PEER_STREAM_WINDOW_BYTES,
            congestion: PeerCongestion::default(),
            preferred_carrier_retry: DEFAULT_PREFERRED_CARRIER_RETRY,
            silence: None,
            spread: false,
        };
        limits.validate()?;
        Ok(limits)
    }

    /// Construct and validate transport limits with explicit idle and drain
    /// policy values.
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_timeouts(
        max_chunk_bytes: usize,
        max_stream_body_bytes: usize,
        max_connection_body_bytes: usize,
        max_connections: usize,
        max_streams_per_connection: usize,
        max_destinations: usize,
        max_header_bytes: usize,
        handshake_timeout: Duration,
        stream_timeout: Duration,
        idle_timeout: Duration,
        drain_timeout: Duration,
    ) -> Result<Self, PeerTransportError> {
        Self::new(
            max_chunk_bytes,
            max_stream_body_bytes,
            max_connection_body_bytes,
            max_connections,
            max_streams_per_connection,
            max_destinations,
            max_header_bytes,
            handshake_timeout,
            stream_timeout,
        )?
        .with_timeouts(idle_timeout, drain_timeout)
    }

    /// Return these limits with the deployment's peer idle and drain policy.
    ///
    /// The idle timeout is refreshed by each successful transport operation,
    /// so an active stream is not killed merely because it has been open for a
    /// long time.
    pub fn with_timeouts(
        mut self,
        idle_timeout: Duration,
        drain_timeout: Duration,
    ) -> Result<Self, PeerTransportError> {
        self.idle_timeout = idle_timeout;
        self.drain_timeout = drain_timeout;
        self.validate()?;
        Ok(self)
    }

    /// Return these limits with up to `links` connections each way, and
    /// requests to one relay spread over several of them.
    ///
    /// A device's data socket often arrives at another relay than the one
    /// that owns its session, and then holds one request stream between the
    /// two for as long as it is open.  One connection has too few for the
    /// devices of a large relay.  Every connection keeps the bounds it was
    /// agreed with, so `links` bounds what all of them can hold.
    ///
    /// Spreading requires at least two streams per connection. One
    /// stays available for a probe even when requests fill the others.
    #[must_use]
    pub fn spreading_over(mut self, links: usize) -> Self {
        self.max_connections = links;
        self.max_destinations = self.max_destinations.max(links);
        self.spread = true;
        self
    }

    /// With several links to a peer, how many connections are kept back: on
    /// the side that opens them for first links and for those that replace a
    /// draining one, and on the side that accepts them for the first link of
    /// every other peer.
    pub(super) const fn kept_back(&self) -> usize {
        self.max_connections / 8
    }

    /// Of the connections kept back, those that may replace draining ones at
    /// a time.  The accepting side can't tell such a one from any further
    /// link, so it lets each peer have these and keeps the others.
    pub(super) const fn for_successors(&self) -> usize {
        self.kept_back() / 2
    }

    /// Return these limits with a peer given up once it is silent.
    #[must_use]
    pub fn noticing_silence(mut self, silence: PeerSilence) -> Self {
        self.handshake_timeout = self.handshake_timeout.min(silence.connect);
        self.silence = Some(silence);
        self
    }

    /// Apply this peer policy to a QUIC server configuration before creating
    /// its endpoint. QUIC idle timeout and stream ceilings are negotiated
    /// during the handshake and cannot be added after a connection is
    /// established.
    #[cfg(feature = "http3")]
    pub fn apply_to_server_config(
        &self,
        config: &mut quinn::ServerConfig,
    ) -> Result<(), PeerTransportError> {
        config.transport_config(self.quic_transport_config()?);
        Ok(())
    }

    /// Apply this peer policy to a QUIC client configuration before it is
    /// installed on an endpoint.
    #[cfg(feature = "http3")]
    pub fn apply_to_client_config(
        &self,
        config: &mut quinn::ClientConfig,
    ) -> Result<(), PeerTransportError> {
        config.transport_config(self.quic_transport_config()?);
        Ok(())
    }

    /// How long a peer connection may receive nothing before QUIC declares
    /// the peer gone: [`Self::liveness_timeout`], or the idle timeout when
    /// that is shorter, so a dead peer is never detected later than the
    /// configured idle timeout.
    #[must_use]
    pub fn effective_liveness_timeout(&self) -> Duration {
        std::cmp::min(self.idle_timeout, self.liveness_timeout)
    }

    /// How often each end sends a QUIC keep-alive:
    /// [`Self::keep_alive_interval`], or a third of
    /// [`Self::effective_liveness_timeout`] when that is shorter, so three
    /// intervals always fit inside the liveness timeout.
    #[must_use]
    pub fn effective_keep_alive_interval(&self) -> Duration {
        std::cmp::min(
            self.keep_alive_interval,
            self.effective_liveness_timeout() / 3,
        )
    }

    #[cfg(feature = "http3")]
    pub(super) fn windows(&self) -> mesh_transport::flow::PeerWindows {
        mesh_transport::flow::PeerWindows {
            stream_bytes: self.max_stream_body_bytes,
            connection_bytes: self.max_connection_body_bytes,
            streams: self.max_streams_per_connection,
        }
    }

    /// Build the intentionally bounded default admission profile. A client
    /// without spread uses one steady link and, when the pool ceiling allows,
    /// one handoff connection per peer. A spread client may use its full
    /// connection ceiling for one peer, including replacement or carrier
    /// failback. Callers that need different
    /// limits can install an explicit directory. Global defaults equal the
    /// old per-client pool's full theoretical concurrency and byte capacity.
    pub fn default_admission_directory(&self) -> Result<PeerAdmissionDirectory, AdmissionError> {
        self.admission_for_directions(1)
    }

    fn admission_limits(&self, connections: usize, queue_floor: usize) -> AdmissionLimits {
        let streams = connections.saturating_mul(self.max_streams_per_connection);
        AdmissionLimits::new(
            connections,
            streams,
            streams.saturating_mul(2).max(queue_floor),
            connections.saturating_mul(self.max_connection_body_bytes),
        )
    }

    fn admission_for_directions(
        &self,
        directions: usize,
    ) -> Result<PeerAdmissionDirectory, AdmissionError> {
        let per_peer = if self.spread {
            self.max_connections
        } else {
            self.max_connections.min(2)
        };
        AdmissionBudgetDirectory::new(
            self.admission_limits(per_peer.saturating_mul(directions), 64),
            self.admission_limits(self.max_connections.saturating_mul(directions), 128),
            self.max_destinations,
        )
    }

    /// Build the default directory for one relay's inbound and outbound peer
    /// transports. Each direction keeps its existing global connection
    /// ceiling. Without spreading, each peer gets one steady connection plus
    /// one handoff slot per direction when the ceiling allows it; with
    /// spreading, one peer may use the entire directional ceiling, including
    /// replacement or failback. Streams, queued work and bytes scale with
    /// those combined connection ceilings.
    pub fn default_bidirectional_admission_directory(
        &self,
    ) -> Result<PeerAdmissionDirectory, AdmissionError> {
        self.admission_for_directions(2)
    }

    /// Build a shareable default directory for inbound peer connections.
    ///
    /// Both scopes use the listener's existing theoretical ceiling, so a
    /// server created with its existing constructors keeps the same maximum
    /// connections, streams, and bytes. The directory can also be supplied to
    /// a client or another server to compose those limits across transports.
    pub fn default_inbound_admission_directory(
        &self,
    ) -> Result<PeerAdmissionDirectory, AdmissionError> {
        let limits = self.admission_limits(self.max_connections, 64);
        AdmissionBudgetDirectory::new(limits, limits, self.max_connections)
    }

    #[cfg(feature = "http3")]
    pub(super) fn quic_transport_config(
        &self,
    ) -> Result<Arc<quinn::TransportConfig>, PeerTransportError> {
        self.validate()?;
        let idle_timeout = quinn::IdleTimeout::try_from(self.effective_liveness_timeout())
            .map_err(|_| PeerTransportError::InvalidLimits)?;
        let keep_alive = self.effective_keep_alive_interval();
        let mut transport = quinn::TransportConfig::default();
        if self.congestion == PeerCongestion::Bbr {
            transport
                .congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        }
        // Advertise the same limits before and after the handshake.
        // Credit already seen by a peer cannot be retracted.
        let share = self
            .windows()
            .apply_initial(&mut transport)
            .map_err(|_| PeerTransportError::InvalidLimits)?;
        transport
            // Liveness, not stream quietness: with keep-alive on both ends a
            // healthy connection never reaches this, however quiet its
            // streams are.  An unused pooled connection is closed by the
            // client's own idle eviction instead (`ConnectionIdleEviction`).
            .max_idle_timeout(Some(idle_timeout))
            .keep_alive_interval(Some(keep_alive))
            // Relays are near each other. QUIC's guess of a third of a second
            // makes a handshake that loses a packet wait a full second.
            .initial_rtt(PEER_INITIAL_RTT)
            // A path that was cut answers within a second of its mend, instead
            // of after as long again as it was cut.
            .max_probe_wait(self.silence.map(|silence| silence.notice));
        if share {
            transport.share_stream_receive_window();
        }
        Ok(Arc::new(transport))
    }
}

/// A bounded body chunk returned by or supplied to the peer transport.
///
/// Chunks returned by a receive operation retain their in-flight transport
/// reservation for as long as any clone of the chunk is retained.  Consuming
/// a chunk with [`Self::into_bytes`] transfers ownership to the caller and
/// releases that transport reservation; caller-owned copies are governed by
/// the caller's own budget.  Zero-length chunks carry no reservation metadata.
#[derive(Clone, PartialEq, Eq)]
pub struct PeerBodyChunk(pub(super) Chunk);

impl std::fmt::Debug for PeerBodyChunk {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(formatter)
    }
}

impl PeerBodyChunk {
    /// Construct a chunk using the default 64 KiB chunk bound.
    pub fn new(bytes: Bytes) -> Result<Self, PeerTransportError> {
        Self::with_limit(bytes, DEFAULT_PEER_BODY_CHUNK_BYTES)
    }

    /// Construct a chunk with an explicit caller-selected bound.
    pub fn with_limit(bytes: Bytes, maximum: usize) -> Result<Self, PeerTransportError> {
        Ok(Self(Chunk::outbound(bytes, maximum)?))
    }

    /// Return the chunk length.
    #[must_use]
    pub fn len(&self) -> usize {
        self.as_bytes().len()
    }

    /// Return whether the chunk is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.as_bytes().is_empty()
    }

    /// Borrow the chunk bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_ref()
    }

    /// Consume the wrapper and return the owned bytes.
    #[must_use]
    pub fn into_bytes(self) -> Bytes {
        self.0.into_bytes()
    }
}

/// A peer destination selected by the caller's membership snapshot.
///
/// The address must come from an already-authorized membership record.
/// `server_name` is the TLS certificate name. Without [`Self::with_peer_id`],
/// it is also the admission key, so all addresses with that name share
/// one peer budget. Supply distinct canonical IDs for separate relays
/// behind the same TLS name. Production routing uses the verified node ID.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct PeerDestination {
    /// Private QUIC endpoint address.
    pub address: SocketAddr,
    /// TLS server name expected for the peer certificate.
    pub server_name: String,
    /// Canonical relay ID for pooling and resource accounting, when the
    /// caller has one from authenticated membership.
    pub(super) peer_id: Option<String>,
    /// Which of the connections to the destination.  The first carries the
    /// readiness probe as well.
    pub(super) link: usize,
}

impl PeerDestination {
    /// Construct a destination from an approved address and TLS name.
    #[must_use]
    pub fn new(address: SocketAddr, server_name: impl Into<String>) -> Self {
        Self {
            address,
            server_name: server_name.into(),
            peer_id: None,
            link: 0,
        }
    }

    /// Scope this destination by its canonical relay identity for pooling and
    /// peer-wide admission. Production routing passes the `node_id` from its
    /// `tunnel_cluster::membership::VerifiedPeerBinding`. This value is a
    /// resource identity only; it does not establish or change authorization,
    /// TLS verification, or pin checks.
    #[must_use]
    pub fn with_peer_id(mut self, peer_id: impl Into<String>) -> Self {
        self.peer_id = Some(peer_id.into());
        self
    }

    /// The canonical relay ID used for pooling and admission, when the caller
    /// supplied one from authenticated membership.
    #[must_use]
    pub fn peer_id(&self) -> Option<&str> {
        self.peer_id.as_deref()
    }

    pub(super) fn admission_key(&self) -> &str {
        self.peer_id.as_deref().unwrap_or(&self.server_name)
    }

    pub(super) fn on_link(self, link: usize) -> Self {
        Self { link, ..self }
    }
}

/// A redacted snapshot of one pooled peer connection's admission state.
///
/// This is intentionally observational: it does not expose certificates,
/// payloads, or endpoint names, and it cannot alter pool admission.  The
/// capacity fixtures use it to distinguish a full stream semaphore from a
/// closed pooled connection whose connection permit is still retained by a
/// long-lived stream handle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerPoolConnectionStats {
    /// Number of stream permits currently available on this connection.
    pub available_stream_permits: usize,
    /// Configured stream permit ceiling for this connection.
    pub max_stream_permits: usize,
    /// Whether QUIC has reported a terminal close reason.
    pub closed: bool,
    /// What the connection runs over.
    pub carrier: PeerCarrier,
}

/// A bounded, redacted snapshot of the client pool.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerPoolStats {
    /// Number of connection permits not currently owned by a connection.
    pub available_connection_permits: usize,
    /// Configured connection permit ceiling.
    pub max_connection_permits: usize,
    /// Connections currently retained in the destination map.
    pub pooled_connections: Vec<PeerPoolConnectionStats>,
}

/// The transport stage currently executing for one request-stream open.
///
/// This observer is optional and read-only.  It exists for bounded fixtures
/// that need to distinguish stream-permit checkout, taking a sender, and
/// HTTP/3 dispatch when their outer deadline cancels an open attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum PeerTransportOpenStage {
    /// Waiting for the configured per-connection stream permit.
    StreamPermitCheckout = 0,
    /// Waiting for an HTTP/3 sender.  Each request dispatches on its own
    /// sender, so no attempt waits here and the stage is never recorded; the
    /// variant is kept so stage vocabularies stay stable.
    SenderLock = 1,
    /// Dispatching the HTTP/3 request, including QUIC bidi-stream checkout.
    H3Dispatch = 2,
    /// The request stream was returned to the caller.
    Complete = 3,
}

/// A bounded stage observer for one transport request-stream attempt.
#[derive(Clone, Debug)]
pub struct PeerOpenProgress {
    stage: Arc<AtomicU8>,
}

impl PeerOpenProgress {
    /// Create an observer whose initial stage is stream-permit checkout.
    #[must_use]
    pub fn new() -> Self {
        Self {
            stage: Arc::new(AtomicU8::new(
                PeerTransportOpenStage::StreamPermitCheckout as u8,
            )),
        }
    }

    /// Return the last stage recorded by this request attempt.
    #[must_use]
    pub fn stage(&self) -> PeerTransportOpenStage {
        match self.stage.load(Ordering::Acquire) {
            1 => PeerTransportOpenStage::SenderLock,
            2 => PeerTransportOpenStage::H3Dispatch,
            3 => PeerTransportOpenStage::Complete,
            _ => PeerTransportOpenStage::StreamPermitCheckout,
        }
    }

    pub(super) fn set_stage(&self, stage: PeerTransportOpenStage) {
        self.stage.store(stage as u8, Ordering::Release);
    }
}

impl Default for PeerOpenProgress {
    fn default() -> Self {
        Self::new()
    }
}

/// A bounded, immutable view of the relay SPKI pins currently approved by a
/// caller-owned membership coordinator.
///
/// An empty snapshot is fail-closed: it rejects every peer and causes active
/// connections whose pin is absent to close.  Transport does not mint or
/// validate membership records; callers must update [`SharedPeerPins`] only
/// from an already verified membership snapshot.
pub type PeerPinSnapshot = mesh_transport::pins::PinSnapshot<crate::SpkiSha256>;

pub(super) trait VerifyPinSnapshot {
    fn verify(&self, identity: &TlsIdentity) -> Result<(), PeerProbeError>;
}

impl VerifyPinSnapshot for PeerPinSnapshot {
    fn verify(&self, identity: &TlsIdentity) -> Result<(), PeerProbeError> {
        if !identity.role().is_peer() {
            return Err(PeerProbeError::WrongPeerRole);
        }
        if !self.contains(identity.spki_sha256()) {
            return Err(PeerProbeError::UnapprovedPeer(identity.spki_sha256()));
        }
        Ok(())
    }
}

/// Shared dynamic relay pin state for peer clients and servers.
///
/// Updates publish a bounded watch revision.  Existing connections observe
/// revocation and close themselves; callers can invoke
/// [`PeerClient::refresh_pins`](crate::PeerClient::refresh_pins) or [`PeerClient::close_peer`](crate::PeerClient::close_peer) when they need a
/// joined cleanup point.  Replacing with an empty iterator is supported and
/// deliberately fails closed.  Certificate expiry is also a caller concern:
/// the membership coordinator must remove expired keys (or publish an empty
/// snapshot) so the watcher can close the corresponding connection.
#[derive(Clone, Debug)]
pub struct SharedPeerPins {
    updates: PinUpdates<crate::SpkiSha256>,
}

impl From<TooManyPins> for PeerTransportError {
    fn from(error: TooManyPins) -> Self {
        Self::TooManyPeerPins {
            observed: error.observed,
            maximum: MAX_DYNAMIC_PEER_PINS,
        }
    }
}

impl SharedPeerPins {
    /// Create dynamic pin state from the static pin set.
    pub fn new(pins: ApprovedPeerPins) -> Result<Self, PeerTransportError> {
        Ok(Self {
            updates: PinUpdates::new(Some(pins.pins))?,
        })
    }

    /// Create fail-closed dynamic pin state with no approved keys.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            updates: PinUpdates::new(None).expect("empty pin set fits"),
        }
    }

    /// Return the current immutable pin snapshot.
    #[must_use]
    pub fn snapshot(&self) -> PeerPinSnapshot {
        self.updates.snapshot()
    }

    /// Replace the caller-verified membership. Empty input revokes every key.
    pub fn replace<I>(&self, pins: I) -> Result<(), PeerTransportError>
    where
        I: IntoIterator<Item = crate::SpkiSha256>,
    {
        Ok(self.updates.replace(pins)?)
    }

    /// Install a previously validated and deduplicated set without copying.
    pub fn replace_approved(&self, pins: ApprovedPeerPins) -> Result<(), PeerTransportError> {
        Ok(self.updates.replace_set(pins.pins)?)
    }

    pub(super) fn subscribe(&self) -> watch::Receiver<PeerPinSnapshot> {
        self.updates.subscribe()
    }
}

/// Policy callback error returned when a caller rejects a request.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
#[error("peer request rejected by caller policy")]
pub struct PeerPolicyRejected;

/// Routing/membership policy consulted after TLS peer authentication and
/// before request body admission.
pub trait PeerRequestPolicy: Send + Sync + 'static {
    /// Return `true` only when this authenticated peer and request are
    /// allowed by the caller's current membership snapshot.
    fn authorize(&self, identity: &TlsIdentity, request: &Request<()>) -> bool;

    /// Return the stable caller-authenticated node ID used for inbound peer
    /// accounting after TLS verification. The default uses the peer role ID
    /// from the verified URI SAN; membership-backed policies can override it
    /// with their canonical node ID. Certificate rotation for one node must
    /// keep the same result. Server names, certificate serials and SPKI pins
    /// are not peer accounting identities.
    fn admission_peer_id(&self, identity: &TlsIdentity) -> Option<String> {
        identity
            .role()
            .is_peer()
            .then(|| identity.role_id().to_owned())
    }
}

impl<F> PeerRequestPolicy for F
where
    F: Fn(&TlsIdentity, &Request<()>) -> bool + Send + Sync + 'static,
{
    fn authorize(&self, identity: &TlsIdentity, request: &Request<()>) -> bool {
        self(identity, request)
    }
}

/// A boxed asynchronous server request handler.
pub type PeerHandlerFuture = Pin<Box<dyn Future<Output = Result<(), PeerTransportError>> + Send>>;

/// Application callback for admitted peer requests.
pub trait PeerRequestHandler: Send + Sync + 'static {
    /// Handle one request after its headers and authenticated peer identity
    /// have been admitted.
    fn handle(
        &self,
        identity: TlsIdentity,
        request: Request<()>,
        stream: PeerServerStream,
    ) -> PeerHandlerFuture;
}

impl<F, Fut> PeerRequestHandler for F
where
    F: Fn(TlsIdentity, Request<()>, PeerServerStream) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), PeerTransportError>> + Send + 'static,
{
    fn handle(
        &self,
        identity: TlsIdentity,
        request: Request<()>,
        stream: PeerServerStream,
    ) -> PeerHandlerFuture {
        Box::pin(self(identity, request, stream))
    }
}

/// Errors from peer transport setup, admission, body bounds, or supervision.
#[derive(Debug, Error)]
pub enum PeerTransportError {
    /// One or more limits were zero, inconsistent, or otherwise unusable.
    #[error("peer transport limits are invalid")]
    InvalidLimits,
    /// The caller must configure one or more TCP carriers before opening a
    /// request on an HTTP/2-only client.
    #[error("peer client carriers have not been configured")]
    CarriersNotConfigured,
    /// HTTP/3 was requested from a build or supervisor without a QUIC endpoint.
    #[error("HTTP/3 is unavailable for this peer transport configuration")]
    Http3Unavailable,
    /// A connection, destination pool, or configured shared admission budget is full or expired.
    #[error("peer transport capacity is exhausted")]
    Capacity,
    /// A dynamic pin snapshot exceeded its configured key bound.
    #[error("peer pin snapshot exceeds bound: observed {observed} keys, maximum {maximum}")]
    TooManyPeerPins {
        /// Number of keys observed before rejecting the snapshot.
        observed: usize,
        /// Maximum number of keys retained by one dynamic snapshot.
        maximum: usize,
    },
    /// The authenticated peer failed the role or SPKI check.
    #[error("peer authentication failed: {0}")]
    Authentication(String),
    /// No approved peer SPKI pins are published, so no peer can be dialled.
    ///
    /// This is a pre-dispatch outcome and is deliberately distinct from
    /// [`Self::Authentication`]: no peer certificate was examined, no socket
    /// was opened and nothing was written, because the caller's own
    /// membership coordinator currently publishes no trust evidence at all.
    /// A caller can therefore report it as `not_dispatched` and, since the
    /// coordinator republishes on its own bounded schedule, as retryable.
    #[error("no approved peer SPKI pins are published")]
    PinsUnavailable,
    /// A request was rejected by the caller-supplied policy.
    #[error("peer request rejected by caller policy")]
    PolicyRejected,
    /// A body chunk exceeded the explicit per-call bound.
    #[error("peer body chunk exceeds bound: observed {observed} bytes, maximum {maximum} bytes")]
    ChunkTooLarge {
        /// Bytes in the rejected chunk.
        observed: usize,
        /// Maximum permitted chunk bytes.
        maximum: usize,
    },
    /// A stream, connection, peer, or global body budget would be exceeded.
    #[error("peer body exceeds bound: observed {observed} bytes, maximum {maximum} bytes")]
    BodyTooLarge {
        /// Bytes observed after the rejected chunk.
        observed: usize,
        /// Maximum permitted bytes.
        maximum: usize,
    },
    /// A connection failed: QUIC, or TCP and what runs on it.
    #[error("peer connection failed: {0}")]
    Quic(String),
    /// A request stream failed: HTTP/3, or HTTP/2 on a TCP carrier.
    #[error("peer HTTP operation failed: {0}")]
    H3(String),
    /// The peer is gracefully closing and did not process this request.
    ///
    /// This is a pre-dispatch outcome: either the request never reached the
    /// peer's request-stream admission boundary (HTTP/3 GOAWAY observed before
    /// the stream was created), or a raced stream was refused with
    /// `H3_REQUEST_REJECTED`, which per RFC 9114 means the peer did not process
    /// it.  Both are safe to report as `not_dispatched`.  A stream the peer
    /// reset for any other reason after it may have been dispatched still
    /// reports [`Self::H3`] or [`Self::Quic`], preserving `unknown` certainty.
    #[error("peer connection is gracefully closing")]
    GoAway,
    /// A bounded operation exceeded its deadline.
    #[error("peer transport operation timed out")]
    Timeout,
    /// The peer acknowledged nothing for [`PeerSilence::notice`] while this
    /// request waited for its response head, or for [`PeerSilence::close`],
    /// which ended every request on the connection.  Like a timeout it
    /// leaves open whether the peer received the request.
    #[error("peer stopped answering")]
    Silent,
    /// This relay retired the local peer identity the connection was
    /// established under (a completed key rotation, task row M8-C45), and
    /// closed it.  Nothing further is sent on the stream; whether the peer
    /// had already acted on an earlier request body is the caller's
    /// ordinary unknown-outcome question.  The peer sees an application
    /// close with reason [`LOCAL_IDENTITY_RETIRED_REASON`](crate::LOCAL_IDENTITY_RETIRED_REASON).
    #[error(
        "peer connection closed: this relay retired the local identity it was established under"
    )]
    LocalIdentityRetired,
    /// The caller cancelled a transport operation.
    #[error("peer transport operation cancelled")]
    Cancelled,
    /// A supervised task could not be joined.
    #[error("peer transport task failed: {0}")]
    Task(#[source] tokio::task::JoinError),
}

impl From<LimitExceeded> for PeerTransportError {
    fn from(error: LimitExceeded) -> Self {
        match error {
            LimitExceeded::Chunk { observed, maximum } => Self::ChunkTooLarge { observed, maximum },
            LimitExceeded::Body { observed, maximum } => Self::BodyTooLarge { observed, maximum },
        }
    }
}

impl From<AdmissionError> for PeerTransportError {
    fn from(_: AdmissionError) -> Self {
        // Preserve the existing public error surface. Callers that need the
        // exact peer/global refusal can sample AdmissionBudget usage directly.
        Self::Capacity
    }
}

pub(super) fn stream_budgets(
    limits: &PeerTransportLimits,
    connection_bytes: Arc<AtomicUsize>,
    permit: OwnedSemaphorePermit,
    admission: AdmissionReservation,
) -> (StreamLease, StreamLease) {
    StreamLease::pair_with_admission(
        permit,
        connection_bytes,
        limits.max_stream_body_bytes,
        limits.max_connection_body_bytes,
        limits.max_chunk_bytes,
        admission,
    )
}

pub(super) fn map_probe_error(error: PeerProbeError) -> PeerTransportError {
    PeerTransportError::Authentication(error.to_string())
}

/// Await one checkout step without resetting the caller's absolute deadline.
/// Pool turn, capacity, handshake, and H3 setup waits all use the same
/// deadline so a slow or cancelled creator cannot strand later waiters behind
/// a sequence of fresh per-phase timers.
pub(super) async fn with_checkout_deadline<F, T>(
    cancel: &CancellationToken,
    deadline: Instant,
    future: F,
) -> Result<T, PeerTransportError>
where
    F: Future<Output = T>,
{
    Ok(within_deadline(cancel, deadline, future).await?)
}

#[cfg(feature = "http3")]
pub(super) fn configure_quic_connection(
    connection: &quinn::Connection,
    limits: &PeerTransportLimits,
) -> Result<(), PeerTransportError> {
    limits
        .windows()
        .apply_live(connection)
        .map_err(|_| PeerTransportError::InvalidLimits)
}
