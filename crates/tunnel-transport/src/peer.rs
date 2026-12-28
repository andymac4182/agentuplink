//! Reusable, bounded HTTP transport for authenticated relay peers.
//!
//! This module owns the connection lifecycle and body chunk accounting.
//! Peers use HTTP/3 over QUIC unless a deployment chose one of the TCP
//! carriers in [`tcp`], which share the pool, limits, identity rotation, pin
//! revocation and drain here.  It deliberately does not know about relay ownership,
//! tenants, Redis, or application routing.  A caller supplies a policy which
//! is evaluated after the peer certificate has been verified and before a
//! request body is admitted.

use std::{
    collections::HashMap,
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http::{Request, Response};
use mesh_http::{Body, BodyBudget, Chunk, LimitExceeded, ReceivedChunk};
use mesh_transport::flow::StreamLease;
use mesh_transport::requests::{RequestCounters, RequestGuard, RequestOutcome};
use thiserror::Error;
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch},
    task::{JoinHandle, JoinSet},
    time::{Instant, sleep_until, timeout, timeout_at},
};
use tokio_util::sync::CancellationToken;

use crate::{
    peer_probe::{ApprovedPeerPins, PeerProbeError, verified_peer_identity},
    peer_silence::{self, LastLook, PeerSilence},
    tls::TlsIdentity,
};

mod choice;
mod nearby;
mod path;
mod tcp;
mod wire;

pub use mesh_transport::flow::{
    DEFAULT_PEER_CONNECTION_BODY_BYTES, DEFAULT_PEER_STREAM_BODY_BYTES,
    DEFAULT_PEER_STREAMS_PER_CONNECTION,
};
pub use path::PeerPath;
pub use tcp::{PeerCarrier, PeerTcpListener, UnknownPeerCarrier};
use wire::{ClientRx, ClientTx, H2Response, H3Tx, ServerRx, ServerTx};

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
const PEER_INITIAL_RTT: Duration = Duration::from_millis(100);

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
const CAPACITY_RELEASE_GRACE: Duration = Duration::from_millis(250);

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
use mesh_transport::pins::{PinUpdates, TooManyPins};

/// Bounds applied independently to peer connections, streams, and body
/// chunks.
///
/// `max_stream_body_bytes` and `max_connection_body_bytes` bound bytes that
/// are currently in flight through the transport in either direction.  A
/// returned receive chunk carries its reservation until the caller drops it;
/// a send reservation lasts until the write completes, is cancelled, or
/// fails.  An application forwarding queue must apply its own charged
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
    /// ([`PeerClient::with_carriers`]). Each further try waits twice as long,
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
    const fn kept_back(&self) -> usize {
        self.max_connections / 8
    }

    /// Keep the same probe capacity on both kinds of busy links.
    fn probe_reserve(&self) -> usize {
        (self.max_streams_per_connection / 16).max(1)
    }

    /// Of the connections kept back, those that may replace draining ones at
    /// a time.  The accepting side can't tell such a one from any further
    /// link, so it lets each peer have these and keeps the others.
    const fn for_successors(&self) -> usize {
        self.kept_back() / 2
    }

    fn rotation_budget_size(&self) -> usize {
        if self.spread {
            self.for_successors().min(MAX_ROTATION_DRAINING_CONNECTIONS)
        } else {
            MAX_ROTATION_DRAINING_CONNECTIONS
        }
    }

    /// Budget all configured links, including first links that might have
    /// used the reserve. First allow a full drain for calls already in
    /// flight at the switch. Divide what remains over the waves plus one
    /// spare, reserving a tick and a driver join for each. The coordinator
    /// still enforces withdrawal and the absolute end of the overlap.
    fn rotation_wave_timeout(&self, overlap: Duration, tick: Duration) -> Duration {
        let width = self.rotation_budget_size().max(1);
        let waves = self.max_connections.div_ceil(width).saturating_add(1);
        let share =
            overlap.saturating_sub(self.drain_timeout) / u32::try_from(waves).unwrap_or(u32::MAX);
        let overhead = tick.saturating_add(Duration::from_secs(1));
        self.drain_timeout.min(share - overhead.min(share / 2))
    }

    /// A replacement may spend its half of the reserve. Leave room
    /// for other peers' first links even with simultaneous promotions.
    fn secondary_permit(
        &self,
        permits: &Arc<Semaphore>,
        replaces_draining: bool,
    ) -> Result<OwnedSemaphorePermit, PeerTransportError> {
        let mut keep = self.kept_back();
        if replaces_draining && self.spread {
            keep -= self.for_successors();
        }
        let required = u32::try_from(keep.max(1) + 1).map_err(|_| PeerTransportError::Capacity)?;
        let mut available = permits
            .clone()
            .try_acquire_many_owned(required)
            .map_err(|_| PeerTransportError::Capacity)?;
        available.split(1).ok_or(PeerTransportError::Capacity)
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
    pub fn apply_to_server_config(
        &self,
        config: &mut quinn::ServerConfig,
    ) -> Result<(), PeerTransportError> {
        config.transport_config(self.quic_transport_config()?);
        Ok(())
    }

    /// Apply this peer policy to a QUIC client configuration before it is
    /// installed on an endpoint.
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

    fn windows(&self) -> mesh_transport::flow::PeerWindows {
        mesh_transport::flow::PeerWindows {
            stream_bytes: self.max_stream_body_bytes,
            connection_bytes: self.max_connection_body_bytes,
            streams: self.max_streams_per_connection,
        }
    }

    fn quic_transport_config(&self) -> Result<Arc<quinn::TransportConfig>, PeerTransportError> {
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
pub struct PeerBodyChunk(Chunk);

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
/// The transport never resolves or chooses a destination.  The `server_name`
/// is used only for TLS certificate-name verification; the address must come
/// from an already-authorized membership record.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct PeerDestination {
    /// Private QUIC endpoint address.
    pub address: SocketAddr,
    /// TLS server name expected for the peer certificate.
    pub server_name: String,
    /// Which of the connections to the destination.  The first carries the
    /// readiness probe as well.
    link: usize,
}

impl PeerDestination {
    /// Construct a destination from an approved address and TLS name.
    #[must_use]
    pub fn new(address: SocketAddr, server_name: impl Into<String>) -> Self {
        Self {
            address,
            server_name: server_name.into(),
            link: 0,
        }
    }

    fn on_link(self, link: usize) -> Self {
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

    fn set_stage(&self, stage: PeerTransportOpenStage) {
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

trait VerifyPinSnapshot {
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
/// [`PeerClient::refresh_pins`] or [`PeerClient::close_peer`] when they need a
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

    fn subscribe(&self) -> watch::Receiver<PeerPinSnapshot> {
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
    /// The connection or destination pool is at capacity.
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
    /// A stream or connection body budget would be exceeded.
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
    /// close with reason [`LOCAL_IDENTITY_RETIRED_REASON`].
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

type ClientSender = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;
type ClientSendStream = h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
type ClientRecvStream = h3::client::RequestStream<h3_quinn::RecvStream, Bytes>;
type ServerSendStream = h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
type ServerRecvStream = h3::server::RequestStream<h3_quinn::RecvStream, Bytes>;

/// Classify how a connection ended while its client driver was in a planned
/// GOAWAY drain.
///
/// Every local close of a pooled client connection -- `shutdown_until`, the
/// handle's `Drop` and the pin watcher -- cancels the connection's token
/// before it closes the connection.  So once that token is cancelled, the
/// close this driver observed may be the local one, which quinn reports as
/// `LocallyClosed` and h3 as `Remote error: Error undefined by h3: closed`.
/// That is the end the local side asked for, not a transport failure.  The
/// driver's cancellation arms are polled first, but on a multi-threaded
/// runtime the cancellation can land after the driver polled that arm and
/// before it polled the idle one, so the race has to be settled here (task
/// row M7-C105).  Without a local cancellation the peer's close is classified
/// by [`planned_idle_result`].
fn planned_drain_result(
    connection_result: h3::error::ConnectionError,
    cancel: &CancellationToken,
) -> Result<(), PeerTransportError> {
    if cancel.is_cancelled() {
        return Ok(());
    }
    planned_idle_result(connection_result)
}

fn planned_idle_result(
    connection_result: h3::error::ConnectionError,
) -> Result<(), PeerTransportError> {
    if connection_result.is_h3_no_error()
        || connection_result.is_remote_no_error_application_close()
    {
        Ok(())
    } else {
        Err(PeerTransportError::H3(connection_result.to_string()))
    }
}

/// Classify an HTTP/3 client stream error raised after a request stream was
/// created.  A peer that is gracefully closing refuses the stream with
/// `RemoteClosing`.  A `H3_REQUEST_REJECTED` terminate code means that the
/// owner did not process the request
/// ([RFC 9114 §8.1](https://www.rfc-editor.org/rfc/rfc9114.html#section-8.1)):
/// it had no place for it, or it was closing.  It says nothing about the
/// connection, so [`ClientConnection::observe_stream_result`] calls it a
/// closing one only if the peer's GOAWAY is there already.  Both are typed pre-dispatch outcomes
/// (`not_dispatched`).  An already admitted stream that the owner reset for any
/// other reason keeps its generic HTTP/3 classification, preserving the
/// `unknown`-certainty contract for work that may have been dispatched.
fn classify_client_stream_error(error: h3::error::StreamError) -> PeerTransportError {
    match &error {
        // Downstream transport-only builds see a non-exhaustive variant.
        // Cargo unifies the H3 backend feature when MASQUE is linked.
        #[allow(clippy::unneeded_struct_pattern)]
        h3::error::StreamError::RemoteClosing { .. } => PeerTransportError::GoAway,
        h3::error::StreamError::RemoteTerminate { code, .. }
            if *code == h3::error::Code::H3_REQUEST_REJECTED =>
        {
            PeerTransportError::Capacity
        }
        _ => PeerTransportError::H3(error.to_string()),
    }
}

/// One peer connection, whatever carries it: what closes it and says whether
/// it has ended.
#[derive(Clone)]
enum PeerLink {
    Quic(quinn::Connection),
    Tcp(tcp::TcpLink),
}

impl PeerLink {
    /// Close the connection. Only QUIC can tell the peer why.
    fn close(&self, code: u32, reason: &[u8]) {
        match self {
            Self::Quic(connection) => connection.close(quinn::VarInt::from_u32(code), reason),
            Self::Tcp(link) => link.close(),
        }
    }

    fn is_closed(&self) -> bool {
        match self {
            Self::Quic(connection) => connection.close_reason().is_some(),
            Self::Tcp(link) => link.is_closed(),
        }
    }

    /// The transport itself has ended. A caller also observes local cancellation.
    async fn closed(&self) {
        match self {
            Self::Quic(connection) => {
                connection.closed().await;
            }
            Self::Tcp(link) => link.closed().await,
        }
    }

    /// The QUIC connection itself, for tests that speak QUIC directly.
    #[cfg(test)]
    fn quic(&self) -> &quinn::Connection {
        match self {
            Self::Quic(connection) => connection,
            Self::Tcp(_) => panic!("this peer connection is not QUIC"),
        }
    }

    /// QUIC's own frame counters; a TCP carrier has none.
    fn stats(&self) -> Option<quinn::ConnectionStats> {
        match self {
            Self::Quic(connection) => Some(connection.stats()),
            Self::Tcp(_) => None,
        }
    }
}

impl From<LimitExceeded> for PeerTransportError {
    fn from(error: LimitExceeded) -> Self {
        match error {
            LimitExceeded::Chunk { observed, maximum } => Self::ChunkTooLarge { observed, maximum },
            LimitExceeded::Body { observed, maximum } => Self::BodyTooLarge { observed, maximum },
        }
    }
}

fn stream_budgets(
    limits: &PeerTransportLimits,
    connection_bytes: Arc<AtomicUsize>,
    permit: OwnedSemaphorePermit,
) -> (StreamLease, StreamLease) {
    StreamLease::pair(
        permit,
        connection_bytes,
        limits.max_stream_body_bytes,
        limits.max_connection_body_bytes,
        limits.max_chunk_bytes,
    )
}

fn map_probe_error(error: PeerProbeError) -> PeerTransportError {
    PeerTransportError::Authentication(error.to_string())
}

/// Await one checkout step without resetting the caller's absolute deadline.
/// Pool turn, capacity, handshake, and H3 setup waits all use the same
/// deadline so a slow or cancelled creator cannot strand later waiters behind
/// a sequence of fresh per-phase timers.
async fn with_checkout_deadline<F, T>(
    cancel: &CancellationToken,
    deadline: Instant,
    future: F,
) -> Result<T, PeerTransportError>
where
    F: Future<Output = T>,
{
    // A timer may become ready alongside the sender, or only on the
    // next timer tick. Check the absolute cutoff before every poll that
    // could dispatch a request. A completed send must keep its result.
    let mut future = std::pin::pin!(future);
    let guarded = std::future::poll_fn(|cx| {
        if Instant::now() >= deadline {
            std::task::Poll::Ready(Err(PeerTransportError::Timeout))
        } else {
            future.as_mut().poll(cx).map(Ok)
        }
    });
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(PeerTransportError::Cancelled),
        result = guarded => result,
        _ = sleep_until(deadline) => Err(PeerTransportError::Timeout),
    }
}

/// The value of a pooled connection's use counter once its idle eviction has
/// claimed it.  No open is admitted after that.
const CONNECTION_EVICTED: u64 = u64::MAX;

/// Count one request open against a pooled connection's use counter.
/// Returns `false` when idle eviction has already claimed the connection.
fn record_connection_use(uses: &AtomicU64) -> bool {
    uses.try_update(Ordering::AcqRel, Ordering::Acquire, |uses| {
        (uses != CONNECTION_EVICTED).then(|| uses.saturating_add(1).min(CONNECTION_EVICTED - 1))
    })
    .is_ok()
}

/// What the watcher of a pooled client connection needs to close it once it
/// has gone unused for the configured idle timeout (E1-23).
///
/// Before QUIC keep-alive, an unused pooled connection was closed by the
/// QUIC idle timeout.  Keep-alive holds a healthy connection open
/// indefinitely, so the pool's idle eviction is explicit: a connection with
/// no request stream, on which no request has been opened for
/// `idle_timeout`, is closed by this side.
struct ConnectionIdleEviction {
    /// Automatic pools share one semaphore. A terminal link might
    /// never be checked out again. The companion can be attached after
    /// this watcher starts, so check the mode at closure.
    rotation_budget: RotationBudget,
    reap: Arc<tokio::sync::Notify>,
    /// Checkouts and opens counted on the connection;
    /// [`CONNECTION_EVICTED`] once claimed.
    uses: Arc<AtomicU64>,
    /// Handles to the connection that callers currently hold.
    handles: Arc<AtomicUsize>,
    stream_permits: Arc<Semaphore>,
    max_streams: usize,
    idle_timeout: Duration,
    phase: Arc<ClientConnectionEvents>,
}

/// One observation of an unused connection: its use counter and when it was
/// first seen with that value and no stream.
#[derive(Clone, Copy)]
struct IdleMark {
    uses: u64,
    since: Instant,
}

impl ConnectionIdleEviction {
    fn automatic_reaper(&self) -> Option<&tokio::sync::Notify> {
        self.rotation_budget.get().map(|_| self.reap.as_ref())
    }

    /// How often the connection is sampled.  A use is therefore noticed
    /// within one interval, and eviction happens between one and one and a
    /// quarter idle timeouts after the last use, never earlier.
    fn sample_interval(&self) -> Duration {
        std::cmp::max(self.idle_timeout / 4, Duration::from_millis(1))
    }

    /// When to look at the connection next: one sample interval on, or the
    /// instant an unused connection's idle timeout ends if that is sooner.
    ///
    /// It keeps sampling while a connection is marked unused.  Sleeping
    /// straight through to the end of the idle timeout would notice a use
    /// made in between only then, and restart the idle period from that
    /// late sample: eviction up to two idle timeouts after the last use.
    fn next_sample(&self, mark: Option<IdleMark>, now: Instant) -> Instant {
        let periodic = now + self.sample_interval();
        match mark {
            Some(mark) => {
                std::cmp::max(std::cmp::min(mark.since + self.idle_timeout, periodic), now)
            }
            None => periodic,
        }
    }

    /// Sample the connection.  Returns `true` once it has been claimed for
    /// eviction; the caller then closes it.
    ///
    /// The claim is one compare-and-swap on the use counter against the
    /// value first seen `idle_timeout` ago with no stream and no handle out.
    /// The pool counts a checkout on that counter before it hands the
    /// connection out ([`ConnectionHandleLease::checkout`]), so a checkout
    /// either lands first (the claim fails and the connection stays) or
    /// finds the connection claimed, and the pool dials a replacement.  A
    /// handle that was handed out is counted in `handles` until its last
    /// clone is dropped, so it is never claimed under its holder.
    fn claim_if_idle(&self, mark: &mut Option<IdleMark>, now: Instant) -> bool {
        // A caller holding a handle may open on it at any moment, however
        // long ago it was checked out: the connection is in use.
        if self.stream_permits.available_permits() != self.max_streams
            || self.handles.load(Ordering::Acquire) != 0
        {
            *mark = None;
            return false;
        }
        let uses = self.uses.load(Ordering::Acquire);
        match *mark {
            Some(seen) if seen.uses == uses => {
                if now.saturating_duration_since(seen.since) < self.idle_timeout {
                    return false;
                }
                if self
                    .uses
                    .compare_exchange(
                        uses,
                        CONNECTION_EVICTED,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    return true;
                }
                *mark = None;
                false
            }
            _ => {
                *mark = Some(IdleMark { uses, since: now });
                false
            }
        }
    }
}

/// Watch one peer connection for the reasons this side closes it without
/// being asked: its peer's pin is withdrawn, its peer went silent, or (pooled
/// client connections only) it has gone unused for the configured idle timeout.
fn spawn_pin_watcher(
    identity: &TlsIdentity,
    pins: &SharedPeerPins,
    connection: &PeerLink,
    cancel: CancellationToken,
    idle: Option<ConnectionIdleEviction>,
    silence: Option<PeerSilence>,
    last_look: LastLook,
) -> JoinHandle<()> {
    let pin = identity.spki_sha256();
    let mut updates = pins.subscribe();
    let connection = connection.clone();
    tokio::spawn(async move {
        // An absolute instant, kept across loop iterations: pin updates
        // must not be able to postpone the idle sample.
        let mut mark = None;
        let mut next_sample = idle.as_ref().map(|_| Instant::now());
        let gone = async {
            match &connection {
                PeerLink::Quic(connection) => {
                    peer_silence::until_gone(connection, silence, &last_look).await;
                }
                // Its driver asks, because it holds the only way to.
                PeerLink::Tcp(_) => std::future::pending().await,
            }
        };
        tokio::pin!(gone);
        let automatic_reaper = || {
            idle.as_ref()
                .and_then(ConnectionIdleEviction::automatic_reaper)
        };
        // The companion can be attached while this task is asleep.
        // Check the mode when the transport ends, so a pre-existing
        // watcher never has to wait until its next idle sample to learn it.
        let closed = async {
            connection.closed().await;
            if automatic_reaper().is_none() {
                std::future::pending::<()>().await;
            }
        };
        tokio::pin!(closed);
        loop {
            if !updates.borrow().contains(pin) {
                cancel.cancel();
                connection.close(0, b"peer pin revoked");
                break;
            }
            tokio::select! {
                _ = cancel.cancelled() => break,
                // A driver can end independently, including on a TCP
                // silence timeout. A GOAWAY alone leaves the link open.
                () = &mut closed, if idle.is_some() => break,
                changed = updates.changed() => {
                    if changed.is_err() {
                        break;
                    }
                }
                () = &mut gone => {
                    if let Some(idle) = &idle {
                        publish_client_connection_event(
                            &idle.phase,
                            ClientConnectionEvent::Shutdown,
                        );
                    }
                    cancel.cancel();
                    connection.close(0, b"peer silent");
                    tracing::warn!("closed a connection to a peer that stopped answering");
                    break;
                }
                _ = idle_sample_due(next_sample) => {
                    let Some(idle) = &idle else { continue };
                    let now = Instant::now();
                    if !idle.claim_if_idle(&mut mark, now) {
                        next_sample = Some(idle.next_sample(mark, now));
                    } else {
                        // The same order as every local close: publish the
                        // phase, cancel, then close QUIC, without yielding.
                        publish_client_connection_event(
                            &idle.phase,
                            ClientConnectionEvent::Shutdown,
                        );
                        cancel.cancel();
                        connection.close(0, b"peer connection idle");
                        tracing::debug!("closed an unused pooled peer connection");
                        break;
                    }
                }
            }
        }
        // Coalesce terminal events. The actor verifies the link has
        // actually ended before removing it and returning its permit.
        if let Some(reap) = automatic_reaper() {
            reap.notify_one();
        }
    })
}

/// Resolve when the next idle sample is due, or never for a connection that
/// has no idle eviction.
async fn idle_sample_due(next_sample: Option<Instant>) {
    match next_sample {
        Some(next_sample) => tokio::time::sleep_until(next_sample).await,
        None => std::future::pending().await,
    }
}

fn configure_quic_connection(
    connection: &quinn::Connection,
    limits: &PeerTransportLimits,
) -> Result<(), PeerTransportError> {
    limits
        .windows()
        .apply_live(connection)
        .map_err(|_| PeerTransportError::InvalidLimits)
}

/// Server-side stream with a request body and response body on the same
/// long-lived request stream.
pub struct PeerServerStream {
    send: PeerServerSend,
    recv: PeerServerRecv,
}

impl PeerServerStream {
    fn new(
        send: ServerTx,
        recv: ServerRx,
        budgets: (StreamLease, StreamLease),
        idle_timeout: Duration,
    ) -> Self {
        Self {
            send: PeerServerSend {
                inner: send,
                budget: budgets.0,
                idle_timeout,
            },
            recv: PeerServerRecv {
                inner: recv,
                budget: budgets.1,
                idle_timeout,
            },
        }
    }

    /// Split request receive and response send directions so they can make
    /// progress concurrently.  This is required for response headers/body to
    /// be sent before the request body reaches request-end.
    pub fn split(self) -> (PeerServerSend, PeerServerRecv) {
        (self.send, self.recv)
    }

    /// Send response headers before reading or finishing the request body.
    pub async fn send_response(
        &mut self,
        response: Response<()>,
    ) -> Result<(), PeerTransportError> {
        self.send.send_response(response).await
    }

    /// Send one bounded response body chunk.
    pub async fn send_chunk(&mut self, chunk: Bytes) -> Result<(), PeerTransportError> {
        self.send.send_chunk(chunk).await
    }

    /// Send one logical body as bounded body chunks.
    ///
    /// This preserves the supplied byte sequence as one application payload
    /// while allowing the transport to fragment it at its configured body
    /// chunk limit.  The peer record decoder reassembles records across these
    /// arbitrary chunk boundaries.
    pub async fn send_chunked(&mut self, bytes: &[u8]) -> Result<(), PeerTransportError> {
        self.send.send_chunked(bytes).await
    }

    /// Send one already bounded response body chunk.
    pub async fn send_body_chunk(
        &mut self,
        chunk: PeerBodyChunk,
    ) -> Result<(), PeerTransportError> {
        self.send.send_body_chunk(chunk).await
    }

    /// Finish the response body.
    pub async fn finish(&mut self) -> Result<(), PeerTransportError> {
        self.send.finish().await
    }

    /// Receive one bounded request body chunk.
    pub async fn recv_chunk(&mut self) -> Result<Option<PeerBodyChunk>, PeerTransportError> {
        self.recv.recv_chunk().await
    }

    /// Cancel both directions of this stream.
    pub fn cancel(&mut self) {
        self.recv.cancel();
        self.send.cancel();
    }

    /// Refuse a request that was never dispatched, so the caller may safely
    /// send it elsewhere.
    fn refuse(&mut self) {
        self.recv.inner.refuse();
        self.send.inner.refuse();
    }
}

/// Server-side response sender returned by [`PeerServerStream::split`].
pub struct PeerServerSend {
    inner: ServerTx,
    budget: StreamLease,
    idle_timeout: Duration,
}

impl PeerServerSend {
    /// Send response headers before request-end.
    pub async fn send_response(
        &mut self,
        response: Response<()>,
    ) -> Result<(), PeerTransportError> {
        match timeout(self.idle_timeout, self.inner.send_response(response)).await {
            Ok(result) => result,
            Err(_) => {
                self.inner.cancel();
                Err(PeerTransportError::Timeout)
            }
        }
    }

    /// Send one bounded response body chunk.
    pub async fn send_chunk(&mut self, chunk: Bytes) -> Result<(), PeerTransportError> {
        send_server_chunk(&mut self.inner, &self.budget, self.idle_timeout, chunk).await
    }

    /// Send one logical body as bounded HTTP/3 body chunks.
    ///
    /// The bytes remain one application payload; only the HTTP/3 body
    /// representation is fragmented at the configured transport limit.
    pub async fn send_chunked(&mut self, bytes: &[u8]) -> Result<(), PeerTransportError> {
        self.send_chunked_until(bytes, Instant::now() + self.idle_timeout)
            .await
    }

    /// Send one logical response body under an absolute deadline supplied by
    /// the caller's operation.  See
    /// [`PeerClientSend::send_chunked_until`] for the shared contract.
    pub async fn send_chunked_until(
        &mut self,
        bytes: &[u8],
        deadline: Instant,
    ) -> Result<(), PeerTransportError> {
        self.send_body_until(Body::Borrowed(bytes), deadline).await
    }

    /// Send owned or borrowed bytes under one absolute deadline. Owned
    /// frames retain their backing allocation through backpressure. After
    /// cancellation H3 can retain a pending write until the sender drops.
    /// Bound and charge the full allocation behind owned input until its
    /// last slice drops. For unbounded input use the borrowed form. Drop
    /// this send half after cancelling a pending write.
    pub async fn send_body_until(
        &mut self,
        body: Body<'_>,
        deadline: Instant,
    ) -> Result<(), PeerTransportError> {
        send_server_chunks_until(&mut self.inner, &self.budget, deadline, body).await
    }

    /// Send one already bounded response body chunk.
    pub async fn send_body_chunk(
        &mut self,
        chunk: PeerBodyChunk,
    ) -> Result<(), PeerTransportError> {
        self.send_chunk(chunk.into_bytes()).await
    }

    /// Finish the response body.
    pub async fn finish(&mut self) -> Result<(), PeerTransportError> {
        match timeout(self.idle_timeout, self.inner.finish()).await {
            Ok(result) => result,
            Err(_) => {
                self.inner.cancel();
                Err(PeerTransportError::Timeout)
            }
        }
    }

    /// Cancel the response direction.
    pub fn cancel(&mut self) {
        self.inner.cancel();
    }
}

/// Server-side request body receiver returned by [`PeerServerStream::split`].
pub struct PeerServerRecv {
    inner: ServerRx,
    budget: StreamLease,
    idle_timeout: Duration,
}

impl PeerServerRecv {
    /// Configured idle bound for this peer's request body.
    #[must_use]
    pub fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    /// Receive one bounded request body chunk.
    pub async fn recv_chunk(&mut self) -> Result<Option<PeerBodyChunk>, PeerTransportError> {
        self.recv_chunk_until(Instant::now() + self.idle_timeout)
            .await
    }

    /// Receive one request body chunk without allocating a shared reservation.
    /// The inline charge lasts until the chunk is dropped or handed off.
    /// Use [`ReceivedChunk::into_shared`] to keep the charge across clones.
    pub async fn recv_owned_chunk(&mut self) -> Result<Option<ReceivedChunk>, PeerTransportError> {
        self.recv_owned_chunk_until(Instant::now() + self.idle_timeout)
            .await
    }

    /// Receive one bounded request body chunk under an absolute deadline
    /// supplied by the caller's operation instead of the idle timeout.
    ///
    /// A peer that is legitimately silent because it waits on this side's
    /// parked response is not idle-faulted; the caller's own bound (the
    /// consumer's absolute authorization deadline) applies.  Resets, request
    /// end and malformed chunks are still surfaced immediately.
    pub async fn recv_chunk_until(
        &mut self,
        deadline: Instant,
    ) -> Result<Option<PeerBodyChunk>, PeerTransportError> {
        self.recv_owned_chunk_until(deadline)
            .await
            .map(|chunk| chunk.map(|owned| PeerBodyChunk(owned.into_shared())))
    }

    /// Like [`Self::recv_chunk_until`], with a single-owner charge.
    pub async fn recv_owned_chunk_until(
        &mut self,
        deadline: Instant,
    ) -> Result<Option<ReceivedChunk>, PeerTransportError> {
        recv_server_chunk_until(&mut self.inner, &self.budget, deadline).await
    }

    /// Ask the peer to stop sending the request body.
    pub fn cancel(&mut self) {
        self.inner.cancel();
    }
}

async fn send_server_chunk(
    stream: &mut ServerTx,
    budget: &Arc<BodyBudget>,
    idle_timeout: Duration,
    chunk: Bytes,
) -> Result<(), PeerTransportError> {
    send_server_chunk_until(stream, budget, Instant::now() + idle_timeout, chunk).await
}

/// The half of a request that can reset its send direction.
trait ResetSend {
    fn reset_send(&mut self);
}

impl ResetSend for wire::ClientTx {
    fn reset_send(&mut self) {
        self.cancel();
    }
}

impl ResetSend for wire::ServerTx {
    fn reset_send(&mut self) {
        self.cancel();
    }
}

/// Resets the stream when a write is dropped before it ends, as when the
/// task that sends is aborted. Quinn finishes a dropped stream. After half a
/// DATA frame the peer reads that as `H3_FRAME_ERROR` and closes the whole
/// connection, with every other call on it. HTTP/2 would tell the peer
/// nothing until the receive half goes as well.
struct UnfinishedWrite<'a, T: ResetSend>(Option<&'a mut T>);

impl<T: ResetSend> Drop for UnfinishedWrite<'_, T> {
    fn drop(&mut self) {
        if let Some(stream) = self.0.take() {
            stream.reset_send();
        }
    }
}

/// Write one bounded body chunk against an already-created absolute deadline.
///
/// The deadline belongs to the caller's operation.  It is never recomputed
/// here, so a multi-chunk body cannot renew its own bound one physical write
/// at a time.  An elapsed deadline cancels the stream before returning.
async fn send_server_chunk_until(
    stream: &mut ServerTx,
    budget: &Arc<BodyBudget>,
    deadline: Instant,
    chunk: Bytes,
) -> Result<(), PeerTransportError> {
    if chunk.len() > budget.max_chunk_bytes() {
        stream.cancel();
        return Err(PeerTransportError::ChunkTooLarge {
            observed: chunk.len(),
            maximum: budget.max_chunk_bytes(),
        });
    }
    let charge = budget.reserve(chunk.len())?;
    let mut write = UnfinishedWrite(Some(stream));
    let sent = match write.0.as_mut() {
        Some(stream) => timeout_at(deadline, stream.send_data(chunk)).await,
        None => unreachable!("the write was just armed"),
    };
    let Some(stream) = write.0.take() else {
        unreachable!("only a dropped write disarms itself");
    };
    let result = match sent {
        Ok(result) => result,
        Err(_) => {
            stream.cancel();
            Err(PeerTransportError::Timeout)
        }
    };
    drop(charge);
    result
}

/// Write one logical body as bounded chunks that all share one absolute
/// deadline.  The deadline is created once by the caller, so the total wall
/// clock cost of the body cannot grow with its chunk count.
async fn send_server_chunks_until(
    stream: &mut ServerTx,
    budget: &Arc<BodyBudget>,
    deadline: Instant,
    bytes: Body<'_>,
) -> Result<(), PeerTransportError> {
    for chunk in bytes.chunks(budget.outbound_chunk_bytes()) {
        send_server_chunk_until(stream, budget, deadline, chunk).await?;
    }
    Ok(())
}

/// Read one bounded request body chunk against an absolute deadline.
async fn recv_server_chunk_until(
    stream: &mut ServerRx,
    budget: &Arc<BodyBudget>,
    deadline: Instant,
) -> Result<Option<ReceivedChunk>, PeerTransportError> {
    let chunk = match timeout_at(deadline, stream.recv_data()).await {
        Ok(result) => result?,
        Err(_) => {
            stream.cancel();
            return Err(PeerTransportError::Timeout);
        }
    };
    let Some(chunk) = chunk else {
        return Ok(None);
    };
    let received = budget.receive_owned(chunk).inspect_err(|error| {
        if matches!(error, LimitExceeded::Chunk { .. }) {
            stream.cancel();
        }
    })?;
    Ok(Some(received))
}

/// Client-side request/response stream before splitting its directions.
pub struct PeerClientStream {
    send: PeerClientSend,
    recv: PeerClientRecv,
}

impl PeerClientStream {
    fn new(
        send: ClientTx,
        recv: ClientRx,
        budgets: (StreamLease, StreamLease),
        connection: Arc<ClientConnection>,
        idle_timeout: Duration,
    ) -> Self {
        Self {
            send: PeerClientSend {
                inner: send,
                budget: budgets.0,
                _connection: connection.clone(),
                idle_timeout,
            },
            recv: PeerClientRecv {
                inner: recv,
                budget: budgets.1,
                _connection: connection,
                idle_timeout,
            },
        }
    }

    /// Split request sending and response receiving so both directions can
    /// make progress concurrently.
    pub fn split(self) -> (PeerClientSend, PeerClientRecv) {
        (self.send, self.recv)
    }

    /// Send one bounded request body chunk.
    pub async fn send_chunk(&mut self, chunk: Bytes) -> Result<(), PeerTransportError> {
        self.send.send_chunk(chunk).await
    }

    /// Send one logical body as bounded body chunks.
    ///
    /// This preserves the supplied byte sequence as one application payload
    /// while allowing the transport to fragment it at its configured body
    /// chunk limit.  The peer record decoder reassembles records across these
    /// arbitrary chunk boundaries.
    pub async fn send_chunked(&mut self, bytes: &[u8]) -> Result<(), PeerTransportError> {
        self.send.send_chunked(bytes).await
    }

    /// Send one already bounded request body chunk.
    pub async fn send_body_chunk(
        &mut self,
        chunk: PeerBodyChunk,
    ) -> Result<(), PeerTransportError> {
        self.send.send_body_chunk(chunk).await
    }

    /// Finish the request body.
    pub async fn finish(&mut self) -> Result<(), PeerTransportError> {
        self.send.finish().await
    }

    /// Receive response headers.  This may complete before the request body
    /// has been finished.
    pub async fn recv_response(&mut self) -> Result<Response<()>, PeerTransportError> {
        let result = self.recv.recv_response().await;
        if matches!(
            result,
            Err(PeerTransportError::Timeout | PeerTransportError::Silent)
        ) {
            self.send.cancel();
        }
        result
    }

    /// Receive one bounded response body chunk.
    pub async fn recv_chunk(&mut self) -> Result<Option<PeerBodyChunk>, PeerTransportError> {
        self.recv.recv_chunk().await
    }

    /// Cancel this stream.
    pub fn cancel(&mut self) {
        self.send.cancel();
    }
}

/// Client-side request sender returned by [`PeerClientStream::split`].
pub struct PeerClientSend {
    inner: ClientTx,
    budget: StreamLease,
    _connection: Arc<ClientConnection>,
    idle_timeout: Duration,
}

impl PeerClientSend {
    /// Send one bounded request body chunk.
    pub async fn send_chunk(&mut self, chunk: Bytes) -> Result<(), PeerTransportError> {
        let result =
            send_client_chunk(&mut self.inner, &self.budget, self.idle_timeout, chunk).await;
        self._connection.observe_stream_result(result)
    }

    /// Send one logical body as bounded HTTP/3 body chunks.
    ///
    /// The bytes remain one application payload; only the HTTP/3 body
    /// representation is fragmented at the configured transport limit.
    pub async fn send_chunked(&mut self, bytes: &[u8]) -> Result<(), PeerTransportError> {
        self.send_chunked_until(bytes, Instant::now() + self.idle_timeout)
            .await
    }

    /// Send one logical body under an absolute deadline supplied by the
    /// caller's operation.
    ///
    /// Every physical write of this body is bounded by the same instant, so a
    /// blackholed peer cannot hold the writer past the operation's budget by
    /// accepting one chunk at a time.  An elapsed deadline cancels the send
    /// stream and returns [`PeerTransportError::Timeout`].
    pub async fn send_chunked_until(
        &mut self,
        bytes: &[u8],
        deadline: Instant,
    ) -> Result<(), PeerTransportError> {
        self.send_body_until(Body::Borrowed(bytes), deadline).await
    }

    /// Send owned or borrowed bytes under one absolute deadline. Owned
    /// frames retain their backing allocation through backpressure. After
    /// cancellation H3 can retain a pending write until the sender drops.
    /// Bound and charge the full allocation behind owned input until its
    /// last slice drops. For unbounded input use the borrowed form. Drop
    /// this send half after cancelling a pending write.
    pub async fn send_body_until(
        &mut self,
        body: Body<'_>,
        deadline: Instant,
    ) -> Result<(), PeerTransportError> {
        let result = send_client_chunks_until(&mut self.inner, &self.budget, deadline, body).await;
        self._connection.observe_stream_result(result)
    }

    /// Send one already bounded request body chunk.
    pub async fn send_body_chunk(
        &mut self,
        chunk: PeerBodyChunk,
    ) -> Result<(), PeerTransportError> {
        self.send_chunk(chunk.into_bytes()).await
    }

    /// Finish the request body.
    pub async fn finish(&mut self) -> Result<(), PeerTransportError> {
        let result = match timeout(self.idle_timeout, self.inner.finish()).await {
            Ok(result) => result,
            Err(_) => {
                self.inner.cancel();
                Err(PeerTransportError::Timeout)
            }
        };
        self._connection.observe_stream_result(result)
    }

    /// Cancel the request direction.
    pub fn cancel(&mut self) {
        self.inner.cancel();
    }
}

/// Client-side response receiver returned by [`PeerClientStream::split`].
pub struct PeerClientRecv {
    inner: ClientRx,
    budget: StreamLease,
    _connection: Arc<ClientConnection>,
    idle_timeout: Duration,
}

impl PeerClientRecv {
    /// The configured peer idle bound applied to each read of this stream.
    #[must_use]
    pub fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    /// Receive response headers before request-end.
    pub async fn recv_response(&mut self) -> Result<Response<()>, PeerTransportError> {
        let waiting = timeout(self.idle_timeout, self.inner.recv_response());
        let result = match self._connection.unless_silent(waiting).await {
            Some(Ok(result)) => result,
            ended => {
                self.inner.cancel();
                Err(ended.map_or(PeerTransportError::Silent, |_| PeerTransportError::Timeout))
            }
        };
        self._connection.observe_stream_result(result)
    }

    /// Receive one bounded response body chunk.
    pub async fn recv_chunk(&mut self) -> Result<Option<PeerBodyChunk>, PeerTransportError> {
        self.recv_chunk_until(Instant::now() + self.idle_timeout)
            .await
    }

    /// Receive one response body chunk without allocating a shared reservation.
    /// The inline charge lasts until the chunk is dropped or handed off.
    /// Use [`ReceivedChunk::into_shared`] to keep the charge across clones.
    pub async fn recv_owned_chunk(&mut self) -> Result<Option<ReceivedChunk>, PeerTransportError> {
        self.recv_owned_chunk_until(Instant::now() + self.idle_timeout)
            .await
    }

    /// Receive one bounded response body chunk under an absolute deadline
    /// supplied by the caller's operation instead of the idle timeout.
    ///
    /// The mirror of [`PeerServerRecv::recv_chunk_until`] on the ingress
    /// side.  A saturated-but-healthy owner is legitimately silent while it
    /// queues this response, so it is not idle-faulted; the caller's own
    /// bound (the consumer's absolute authorization deadline) applies.
    /// Resets, response end and malformed chunks are still surfaced
    /// immediately, and the QUIC connection idle timeout remains the
    /// transport-level liveness check for a peer that has actually gone
    /// away.
    pub async fn recv_chunk_until(
        &mut self,
        deadline: Instant,
    ) -> Result<Option<PeerBodyChunk>, PeerTransportError> {
        self.recv_owned_chunk_until(deadline)
            .await
            .map(|chunk| chunk.map(|owned| PeerBodyChunk(owned.into_shared())))
    }

    /// Like [`Self::recv_chunk_until`], with a single-owner charge.
    pub async fn recv_owned_chunk_until(
        &mut self,
        deadline: Instant,
    ) -> Result<Option<ReceivedChunk>, PeerTransportError> {
        let result = recv_client_chunk_until(&mut self.inner, &self.budget, deadline).await;
        self._connection.observe_stream_result(result)
    }

    /// Ask the peer to stop sending the response body.
    pub fn cancel(&mut self) {
        self.inner.cancel();
    }
}

async fn send_client_chunk(
    stream: &mut ClientTx,
    budget: &Arc<BodyBudget>,
    idle_timeout: Duration,
    chunk: Bytes,
) -> Result<(), PeerTransportError> {
    send_client_chunk_until(stream, budget, Instant::now() + idle_timeout, chunk).await
}

/// Write one bounded request body chunk against an already-created absolute
/// deadline.  See [`send_server_chunk_until`] for the shared contract.
async fn send_client_chunk_until(
    stream: &mut ClientTx,
    budget: &Arc<BodyBudget>,
    deadline: Instant,
    chunk: Bytes,
) -> Result<(), PeerTransportError> {
    if chunk.len() > budget.max_chunk_bytes() {
        stream.cancel();
        return Err(PeerTransportError::ChunkTooLarge {
            observed: chunk.len(),
            maximum: budget.max_chunk_bytes(),
        });
    }
    let charge = budget.reserve(chunk.len())?;
    let mut write = UnfinishedWrite(Some(stream));
    let sent = match write.0.as_mut() {
        Some(stream) => timeout_at(deadline, stream.send_data(chunk)).await,
        None => unreachable!("the write was just armed"),
    };
    let Some(stream) = write.0.take() else {
        unreachable!("only a dropped write disarms itself");
    };
    let result = match sent {
        Ok(result) => result,
        Err(_) => {
            stream.cancel();
            Err(PeerTransportError::Timeout)
        }
    };
    drop(charge);
    result
}

/// Write one logical request body as bounded chunks that all share one
/// absolute deadline created by the caller.
async fn send_client_chunks_until(
    stream: &mut ClientTx,
    budget: &Arc<BodyBudget>,
    deadline: Instant,
    bytes: Body<'_>,
) -> Result<(), PeerTransportError> {
    for chunk in bytes.chunks(budget.outbound_chunk_bytes()) {
        send_client_chunk_until(stream, budget, deadline, chunk).await?;
    }
    Ok(())
}

/// Read one bounded response body chunk against an absolute deadline.
async fn recv_client_chunk_until(
    stream: &mut ClientRx,
    budget: &Arc<BodyBudget>,
    deadline: Instant,
) -> Result<Option<ReceivedChunk>, PeerTransportError> {
    let chunk = match timeout_at(deadline, stream.recv_data()).await {
        Ok(result) => result?,
        Err(_) => {
            stream.cancel();
            return Err(PeerTransportError::Timeout);
        }
    };
    let Some(chunk) = chunk else {
        return Ok(None);
    };
    let received = budget.receive_owned(chunk).inspect_err(|error| {
        if matches!(error, LimitExceeded::Chunk { .. }) {
            stream.cancel();
        }
    })?;
    Ok(Some(received))
}

struct ClientConnection {
    /// See [`PeerConnectionHandle::incarnation`].
    incarnation: u64,
    destination: PeerDestination,
    identity: TlsIdentity,
    pin_provider: SharedPeerPins,
    connection: PeerLink,
    sender: RequestSender,
    /// Join requests to the one task that owns the handles of this
    /// connection's driver and pin watcher
    /// ([`supervise_client_connection`]).
    joins: mpsc::Sender<JoinRequest>,
    stream_permits: Arc<Semaphore>,
    /// Checkouts and request opens counted on this connection, shared with
    /// its watcher's idle eviction ([`ConnectionIdleEviction`]).
    uses: Arc<AtomicU64>,
    /// Handles to this connection currently held by callers
    /// ([`ConnectionHandleLease`]).
    handles: Arc<AtomicUsize>,
    connection_bytes: Arc<AtomicUsize>,
    limits: PeerTransportLimits,
    /// Emergency and local close.  Also cancelled from outside this
    /// connection: by the owning client's shutdown (it is a child of the
    /// client's token) and by the pin watcher on revocation.
    cancel: CancellationToken,
    /// Where this connection is in its life; see [`ClientConnectionPhase`].
    /// A peer-observed GOAWAY is kept apart from `cancel` so existing
    /// streams stay alive until their leases are returned.
    phase: Arc<ClientConnectionEvents>,
    /// Whether the peer acknowledges nothing at the moment
    /// ([`crate::peer_silence`]).
    last_look: LastLook,
    /// The local peer identity generation read immediately before this
    /// connection's handshake began (0 when the client has no rotating
    /// identity).  Read *before* the dial, so a rotation racing the handshake
    /// can only make a connection look older than it is -- which retires it
    /// early -- and never newer.
    local_generation: u64,
    /// Which of the client's carriers it runs over, by its place in the list.
    carrier: usize,
    runs_over: PeerCarrier,
    connection_permit: ConnectionPermit,
}

/// Ordinary connections own one permit directly. A reserved successor
/// shares its one permit with the pool only until the pool accepts it.
/// There is at most one outstanding dial turn for any particular link.
enum ConnectionPermit {
    Direct { _permit: OwnedSemaphorePermit },
    Successor(Arc<OwnedSemaphorePermit>),
}

impl From<OwnedSemaphorePermit> for ConnectionPermit {
    fn from(permit: OwnedSemaphorePermit) -> Self {
        Self::Direct { _permit: permit }
    }
}

/// How a client connection opens a request stream.
enum RequestSender {
    Http3 {
        /// The connection's HTTP/3 request sender as it was built.  It is
        /// never used in place: every open dispatches on its own clone,
        /// which is how HTTP/3 shares one connection between concurrent
        /// requests.
        ///
        /// As built it still carries the connection's one GREASE frame, and
        /// so does every clone of it: a clone's first dispatched request
        /// stream writes that frame when it finishes.  Only opens that find
        /// `dispatched` empty clone this one.
        built: ClientSender,
        /// A sender that has dispatched a request, set once by the first
        /// open that succeeds.  Its GREASE frame is spent, so the clones
        /// every later open dispatches on write none: the frame goes out
        /// once per connection, as it did when all opens shared one sender.
        /// Opens that race the connection's very first dispatch each still
        /// carry one.
        dispatched: OnceLock<ClientSender>,
    },
    Http2 {
        sender: h2::client::SendRequest<Bytes>,
        /// The largest body chunk to hand to a caller.
        largest: usize,
    },
}

impl RequestSender {
    async fn open(&self, request: Request<()>) -> Result<(ClientTx, ClientRx), PeerTransportError> {
        match self {
            Self::Http3 { built, dispatched } => {
                let (mut sender, first_dispatch) = match dispatched.get() {
                    Some(sender) => (sender.clone(), false),
                    None => (built.clone(), true),
                };
                let stream = sender
                    .send_request(request)
                    .await
                    .map_err(classify_client_stream_error)?;
                if first_dispatch {
                    // This sender's GREASE frame went to the stream just
                    // opened.  Losing the race to another first dispatch
                    // drops it instead.
                    let _ = dispatched.set(sender);
                }
                let (send, recv) = stream.split();
                Ok((ClientTx::H3(H3Tx::new(send)), ClientRx::H3(recv)))
            }
            Self::Http2 { sender, largest } => {
                let classify = |error| wire::classify_h2_error(&error);
                let mut sender = sender.clone().ready().await.map_err(classify)?;
                let (response, send) = sender.send_request(request, false).map_err(classify)?;
                Ok((
                    ClientTx::H2(send),
                    ClientRx::H2(H2Response::Head(response, *largest)),
                ))
            }
        }
    }
}

/// Why this side closed a pooled client connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LocalCloseCause {
    /// An ordinary shutdown, replacement or drop.
    Shutdown,
    /// [`PeerClient::retire_local_generations_before`] closed it; its streams
    /// report [`PeerTransportError::LocalIdentityRetired`].
    IdentityRetired,
}

/// The life of one pooled client connection.
///
/// `Live -> RemoteGoAway -> Closed`, or `Live -> Closed` directly.  The
/// tasks behind a closed connection are joined by its supervisor
/// ([`supervise_client_connection`]), whose own `Serving -> Joining ->
/// Joined` progress is that task's control flow.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ClientConnectionPhase {
    /// Usable for new request streams.
    Live,
    /// The peer sent (or implied) GOAWAY. Open no more streams. On HTTP/3
    /// the driver acknowledges it once every stream lease is returned.
    RemoteGoAway,
    /// This side closed the connection.  `remote_goaway` records whether a
    /// peer GOAWAY had also been observed, so a later open is still refused
    /// as the pre-dispatch [`PeerTransportError::GoAway`].
    Closed {
        cause: LocalCloseCause,
        remote_goaway: bool,
    },
}

/// What can move a [`ClientConnectionPhase`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ClientConnectionEvent {
    /// A peer GOAWAY was observed, at request open, on an open stream, or by
    /// the driver.
    RemoteGoAway,
    /// This side is shutting the connection down.
    Shutdown,
    /// This side is closing the connection because its local identity was
    /// retired.
    IdentityRetired,
}

impl ClientConnectionPhase {
    /// Whether a peer GOAWAY has been observed on this connection.
    fn remote_goaway(self) -> bool {
        matches!(
            self,
            Self::RemoteGoAway
                | Self::Closed {
                    remote_goaway: true,
                    ..
                }
        )
    }

    /// Whether this connection was closed because its identity was retired.
    fn identity_retired(self) -> bool {
        matches!(
            self,
            Self::Closed {
                cause: LocalCloseCause::IdentityRetired,
                ..
            }
        )
    }
}

/// Events only accumulate. Retirement includes local shutdown, so a
/// later ordinary shutdown cannot erase it. Remote GOAWAY is independent.
#[derive(Default)]
struct ClientConnectionEvents {
    flags: AtomicU8,
    goaway: tokio::sync::Notify,
    waiting_h2: AtomicUsize,
}

impl ClientConnectionEvents {
    const GOAWAY: u8 = 1;
    const SHUTDOWN: u8 = 2;
    const RETIRED: u8 = 4;

    fn current(&self) -> ClientConnectionPhase {
        let flags = self.flags.load(Ordering::Acquire);
        let remote_goaway = flags & Self::GOAWAY != 0;
        if flags & Self::SHUTDOWN != 0 {
            let cause = if flags & Self::RETIRED != 0 {
                LocalCloseCause::IdentityRetired
            } else {
                LocalCloseCause::Shutdown
            };
            ClientConnectionPhase::Closed {
                cause,
                remote_goaway,
            }
        } else if remote_goaway {
            ClientConnectionPhase::RemoteGoAway
        } else {
            ClientConnectionPhase::Live
        }
    }

    fn register_h2_wait(&self) -> WaitingH2<'_> {
        self.waiting_h2.fetch_add(1, Ordering::Relaxed);
        WaitingH2(&self.waiting_h2)
    }
}

/// The H2 driver only needs to inspect its sender while checkouts wait.
struct WaitingH2<'a>(&'a AtomicUsize);

impl Drop for WaitingH2<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn publish_client_connection_event(
    phase: &ClientConnectionEvents,
    event: ClientConnectionEvent,
) -> bool {
    use ClientConnectionEvents as Events;
    let mask = match event {
        ClientConnectionEvent::RemoteGoAway => Events::GOAWAY,
        ClientConnectionEvent::Shutdown => Events::SHUTDOWN,
        ClientConnectionEvent::IdentityRetired => Events::SHUTDOWN | Events::RETIRED,
    };
    let old = phase.flags.fetch_or(mask, Ordering::AcqRel);
    if old & mask == mask {
        return false;
    }
    if event == ClientConnectionEvent::RemoteGoAway {
        phase.goaway.notify_waiters();
    }
    true
}

/// A stop can arrive between polling the stop future and the checkout
/// in one poll. Local close publishes the phase before cancelling the
/// token. A token can also be cancelled independently of the phase.
fn after_stream_wait(
    phase: ClientConnectionPhase,
    cancel: &CancellationToken,
    transport_closed: impl FnOnce() -> bool,
    result: Result<OwnedSemaphorePermit, PeerTransportError>,
) -> Result<OwnedSemaphorePermit, PeerTransportError> {
    if matches!(phase, ClientConnectionPhase::Closed { .. }) || cancel.is_cancelled() {
        Err(PeerTransportError::Cancelled)
    } else if phase.remote_goaway() && matches!(result, Ok(_) | Err(PeerTransportError::Capacity)) {
        Err(PeerTransportError::GoAway)
    } else if result.is_ok() && transport_closed() {
        // TCP driver exit and QUIC connection loss are independent of
        // local cancellation. Dropping the grant returns just this place.
        Err(PeerTransportError::Quic(
            "peer connection is closed".to_owned(),
        ))
    } else {
        result
    }
}

/// Inspect a dedicated HTTP/2 sender that never dispatches requests. It
/// has no pending stream, so poll_ready reports the connection state but
/// does not register a waker for subsequent GOAWAY frames.
fn h2_open_error(sender: &mut h2::client::SendRequest<Bytes>) -> Option<h2::Error> {
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    match sender.poll_ready(&mut context) {
        std::task::Poll::Ready(Err(error)) => Some(error),
        _ => None,
    }
}

fn observe_h2_goaway(sender: &mut h2::client::SendRequest<Bytes>, phase: &ClientConnectionEvents) {
    if let Some(error) = h2_open_error(sender)
        && error.is_go_away()
        && matches!(wire::classify_h2_error(&error), PeerTransportError::GoAway)
    {
        publish_client_connection_event(phase, ClientConnectionEvent::RemoteGoAway);
    }
}

/// Resolve once a peer GOAWAY has been observed on the connection.
async fn remote_goaway_observed(phase: &ClientConnectionEvents) {
    // An announcement after this creation wakes the Notified even if
    // it has not yet been polled. Earlier announcements set the bit.
    let announced = phase.goaway.notified();
    if !phase.current().remote_goaway() {
        announced.await;
    }
}

/// A request to join one client connection's driver and pin watcher.  The
/// first one joins them under its deadline; every later one is answered `Ok`
/// at once, whether or not that join has finished.
struct JoinRequest {
    deadline: Instant,
    reply: oneshot::Sender<Result<(), PeerTransportError>>,
}

/// Join requests buffered for one client connection's supervisor.
///
/// One: a caller whose request does not fit waits in `send`.  The supervisor
/// answers every request after the first without waiting, so the queue
/// drains as fast as the task is scheduled.
const CONNECTION_JOIN_QUEUE: usize = 1;

/// Own the handles of one client connection's driver and pin watcher.
///
/// Single ownership replaces a shared take-once slot: the two handles are
/// joined here exactly once.  The task is `Serving` until the first join
/// request, `Joining` while it joins the two tasks under that request's
/// deadline, and `Joined` afterwards.  When the connection is dropped
/// without a join, the request channel closes and both tasks are aborted.
async fn supervise_client_connection(
    mut joins: mpsc::Receiver<JoinRequest>,
    driver: JoinHandle<Result<(), PeerTransportError>>,
    pin_watcher: JoinHandle<()>,
) {
    // Serving.
    let Some(JoinRequest { deadline, reply }) = joins.recv().await else {
        driver.abort();
        pin_watcher.abort();
        return;
    };

    // Joining.  Later requests are answered while the join is in progress.
    let join = join_client_connection_tasks(driver, pin_watcher, deadline);
    tokio::pin!(join);
    let mut connection_alive = true;
    let result = loop {
        tokio::select! {
            biased;
            result = &mut join => break result,
            request = joins.recv(), if connection_alive => match request {
                Some(request) => {
                    let _ = request.reply.send(Ok(()));
                }
                None => connection_alive = false,
            },
        }
    };
    let _ = reply.send(result);

    // Joined.
    while let Some(request) = joins.recv().await {
        let _ = request.reply.send(Ok(()));
    }
}

/// Join a closed client connection's driver and pin watcher under one
/// absolute deadline, aborting whichever does not stop in time.
async fn join_client_connection_tasks(
    driver: JoinHandle<Result<(), PeerTransportError>>,
    pin_watcher: JoinHandle<()>,
    deadline: Instant,
) -> Result<(), PeerTransportError> {
    let mut first_error = None;
    match join_handle_until(driver, deadline).await {
        Some(Err(error)) => first_error = Some(PeerTransportError::Task(error)),
        Some(Ok(Err(error))) => first_error = Some(error),
        None => {
            first_error.get_or_insert(PeerTransportError::Timeout);
            tracing::warn!("peer HTTP/3 driver exceeded drain timeout");
        }
        Some(Ok(Ok(()))) => {}
    }
    match join_handle_until(pin_watcher, deadline).await {
        Some(Err(error)) => {
            first_error.get_or_insert(PeerTransportError::Task(error));
        }
        None => {
            first_error.get_or_insert(PeerTransportError::Timeout);
            tracing::warn!("peer pin watcher exceeded drain timeout");
        }
        Some(Ok(())) => {}
    }
    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

/// The QUIC application close code a relay uses when it closes a connection
/// established under a local peer identity it has retired.  Distinct from
/// the transport's ordinary `0` so a peer's diagnostics can tell a rotation
/// apart from a shutdown.
pub const LOCAL_IDENTITY_RETIRED_CODE: u32 = 0x4b52;

/// The close reason sent with [`LOCAL_IDENTITY_RETIRED_CODE`].
pub const LOCAL_IDENTITY_RETIRED_REASON: &[u8] = b"local identity retired";

impl ClientConnection {
    fn phase(&self) -> ClientConnectionPhase {
        self.phase.current()
    }

    /// Apply `event` to this connection.  Closing it, for either cause, also
    /// cancels its token, as every local close does (M7-C105), so the driver
    /// classifies the close as the one this side asked for.
    fn on_event(&self, event: ClientConnectionEvent) {
        publish_client_connection_event(&self.phase, event);
        match event {
            ClientConnectionEvent::RemoteGoAway => {}
            ClientConnectionEvent::Shutdown | ClientConnectionEvent::IdentityRetired => {
                self.cancel.cancel();
            }
        }
    }

    /// Record a stream-level outcome on its pooled connection.
    ///
    /// A typed [`PeerTransportError::GoAway`] observed on an already opened
    /// stream means the peer is closing this connection, so later opens are
    /// gated pre-dispatch here exactly as they are after a GOAWAY observed at
    /// request open; the existing driver still owns the bounded
    /// acknowledgement and lease drain.  A refusal alone leaves the connection
    /// as it is, and its caller, whose time may be short, is told at once: a
    /// GOAWAY that follows ends the connection by itself.  Every other result
    /// passes through.
    fn observe_stream_result<T>(
        &self,
        result: Result<T, PeerTransportError>,
    ) -> Result<T, PeerTransportError> {
        let over_quic = matches!(self.connection, PeerLink::Quic(_));
        let result = match result {
            Err(PeerTransportError::Capacity) if over_quic && self.phase().remote_goaway() => {
                Err(PeerTransportError::GoAway)
            }
            result => result,
        };
        // Over TCP one refused stream says nothing about the connection. A
        // peer that closes says so with a GOAWAY, which `PeerPool::serve` sees.
        if matches!(result, Err(PeerTransportError::GoAway)) && over_quic {
            self.on_event(ClientConnectionEvent::RemoteGoAway);
        }
        match result {
            // The typed cause wins over whatever the torn-down stream reported.
            Err(_) if self.phase().identity_retired() => {
                Err(PeerTransportError::LocalIdentityRetired)
            }
            Err(PeerTransportError::H3(_) | PeerTransportError::Quic(_)) if self.is_silent() => {
                Err(PeerTransportError::Silent)
            }
            other => other,
        }
    }

    /// Whether the peer acknowledges nothing at the moment.
    fn is_silent(&self) -> bool {
        self.last_look.is_silent(self.received())
    }

    /// How often something has arrived, as [`LastLook`] counts it.
    fn received(&self) -> u64 {
        match &self.connection {
            PeerLink::Quic(connection) => connection.stats().udp_rx.datagrams,
            PeerLink::Tcp(link) => link.received(),
        }
    }

    /// `waiting`, or `None` once the peer is silent.
    async fn unless_silent<T>(&self, waiting: impl Future<Output = T>) -> Option<T> {
        if self.limits.silence.is_none() {
            return Some(waiting.await);
        }
        tokio::select! {
            biased;
            result = waiting => Some(result),
            () = self.last_look.silence(|| self.received()) => None,
        }
    }

    fn has_ended(&self) -> bool {
        self.connection.is_closed() || self.cancel.is_cancelled()
    }

    /// Whether the peer has said over TCP that it takes no more requests on
    /// this connection.  It can stay open for as long as an earlier request
    /// lasts.  An HTTP/3 connection ends by itself then ([`Self::phase`]).
    fn peer_closes_over_tcp(&self) -> bool {
        match &self.sender {
            RequestSender::Http3 { .. } => false,
            RequestSender::Http2 { sender, .. } => {
                self.phase().remote_goaway() || h2_open_error(&mut sender.clone()).is_some()
            }
        }
    }

    /// Fence opens synchronously, before the actor can settle a waiting dial.
    fn close_for_retirement(&self) {
        // Cancel before closing, as every local close does (M7-C105), so the
        // driver classifies the close as the one this side asked for.
        self.on_event(ClientConnectionEvent::IdentityRetired);
        self.connection
            .close(LOCAL_IDENTITY_RETIRED_CODE, LOCAL_IDENTITY_RETIRED_REASON);
    }

    /// Close this connection because its local identity was retired.
    async fn retire_local_identity(&self, deadline: Instant) {
        self.close_for_retirement();
        let _ = self.shutdown_until(deadline).await;
    }

    // The driver can end while an admitted stream still owns its permit.
    // Observe that end directly. Closing the semaphore also wakes drains.
    async fn acquire_stream_permit_until(
        &self,
        deadline: Instant,
    ) -> Result<OwnedSemaphorePermit, PeerTransportError> {
        if self.cancel.is_cancelled() {
            return Err(PeerTransportError::Cancelled);
        }
        let mut queued = false;
        let result = mesh_transport::flow::acquire_stream_before(
            &self.stream_permits,
            deadline,
            || {
                queued = true;
                async {
                    let _waiting = match &self.sender {
                        RequestSender::Http2 { sender, .. } => {
                            // Register before checking h2. A GOAWAY is either
                            // already recorded or the driver sees this waiter
                            // after processing the frame under that same lock.
                            let waiting = self.phase.register_h2_wait();
                            observe_h2_goaway(&mut sender.clone(), &self.phase);
                            Some(waiting)
                        }
                        RequestSender::Http3 { .. } => None,
                    };
                    tokio::select! {
                        biased;
                        () = self.cancel.cancelled() => PeerTransportError::Cancelled,
                        () = remote_goaway_observed(&self.phase) => PeerTransportError::GoAway,
                        _ = self.connection.closed() => {
                            // Local shutdown can race the first branch.
                            if self.cancel.is_cancelled() {
                                PeerTransportError::Cancelled
                            } else if self.phase().remote_goaway() {
                                PeerTransportError::GoAway
                            } else {
                                PeerTransportError::Quic("peer connection is closed".to_owned())
                            }
                        }
                    }
                }
            },
            || PeerTransportError::Capacity,
        )
        .await;
        if queued {
            return after_stream_wait(
                self.phase(),
                &self.cancel,
                || self.connection.is_closed(),
                result,
            );
        }
        let permit = result?;
        // The initial token check already ran in this poll. Recheck only
        // the phase for a shutdown or GOAWAY racing the immediate grant.
        match self.phase() {
            ClientConnectionPhase::Live => Ok(permit),
            ClientConnectionPhase::RemoteGoAway => Err(PeerTransportError::GoAway),
            ClientConnectionPhase::Closed { .. } => Err(PeerTransportError::Cancelled),
        }
    }

    async fn open(
        self: &Arc<Self>,
        request: Request<()>,
    ) -> Result<PeerClientStream, PeerTransportError> {
        self.open_until(request, Instant::now() + self.limits.stream_timeout)
            .await
    }

    /// Open a request stream before an absolute caller-owned deadline.
    ///
    /// The permit wait has its own configured stream checkout bound, clipped
    /// to the caller deadline, and is the only setup step classified as
    /// [`PeerTransportError::Capacity`] on expiry.  The H3 request dispatch
    /// retains the ordinary [`PeerTransportError::Timeout`] classification
    /// when its deadline expires.
    async fn open_until(
        self: &Arc<Self>,
        request: Request<()>,
        deadline: Instant,
    ) -> Result<PeerClientStream, PeerTransportError> {
        self.open_until_with_progress(request, deadline, None).await
    }

    async fn open_until_with_progress(
        self: &Arc<Self>,
        request: Request<()>,
        deadline: Instant,
        progress: Option<&PeerOpenProgress>,
    ) -> Result<PeerClientStream, PeerTransportError> {
        self.pin_provider
            .snapshot()
            .verify(&self.identity)
            .map_err(map_probe_error)?;
        // Counted before anything else can wait: idle eviction claims the
        // connection only if no open has been counted since it was last
        // seen unused.
        if !record_connection_use(&self.uses) || self.connection.is_closed() {
            return Err(PeerTransportError::Quic(
                "peer connection is closed".to_owned(),
            ));
        }
        if self.phase().remote_goaway() {
            // Once a peer GOAWAY has been observed, do not acquire a permit
            // or touch the sender again.  The existing driver owns the
            // bounded acknowledgement and stream-lease drain.
            return Err(PeerTransportError::GoAway);
        }
        let permit_deadline = std::cmp::min(deadline, Instant::now() + self.limits.stream_timeout);
        if let Some(progress) = progress {
            progress.set_stage(PeerTransportOpenStage::StreamPermitCheckout);
        }
        let permit = self.acquire_stream_permit_until(permit_deadline).await?;
        // `SenderLock` is never recorded: dispatch is no longer serialised
        // per connection, so no open waits for a sender.
        if let Some(progress) = progress {
            progress.set_stage(PeerTransportOpenStage::H3Dispatch);
        }
        let (send, recv) =
            with_checkout_deadline(&self.cancel, deadline, self.sender.open(request))
                .await?
                .inspect_err(|error| {
                    if matches!(error, PeerTransportError::GoAway) {
                        // Do not reuse the emergency token: a peer that is
                        // closing has not dispatched this request
                        // (`RemoteClosing`, or an `H3_REQUEST_REJECTED` reset
                        // of a raced stream), while existing streams must
                        // remain alive until their leases are returned.
                        self.on_event(ClientConnectionEvent::RemoteGoAway);
                    }
                })?;

        let budgets = stream_budgets(&self.limits, self.connection_bytes.clone(), permit);
        if let Some(progress) = progress {
            progress.set_stage(PeerTransportOpenStage::Complete);
        }
        Ok(PeerClientStream::new(
            send,
            recv,
            budgets,
            self.clone(),
            self.limits.idle_timeout,
        ))
    }

    /// Cancel this connection's token and close the connection, in that order and
    /// without yielding in between.
    fn close_for_shutdown(&self) {
        self.on_event(ClientConnectionEvent::Shutdown);
        self.connection.close(0, b"shutdown");
    }

    async fn shutdown_until(&self, deadline: Instant) -> Result<(), PeerTransportError> {
        self.close_for_shutdown();
        let (reply, joined) = oneshot::channel();
        if self
            .joins
            .send(JoinRequest { deadline, reply })
            .await
            .is_err()
        {
            // The supervisor is gone, and the tasks it owned with it.
            return Ok(());
        }
        joined.await.unwrap_or(Ok(()))
    }

    async fn shutdown(&self) -> Result<(), PeerTransportError> {
        self.shutdown_until(Instant::now() + self.limits.drain_timeout)
            .await
    }
}

async fn join_handle_until<T>(
    mut handle: JoinHandle<T>,
    deadline: Instant,
) -> Option<Result<T, tokio::task::JoinError>> {
    match timeout_at(deadline, &mut handle).await {
        Ok(result) => Some(result),
        Err(_) => {
            handle.abort();
            let _ = handle.await;
            None
        }
    }
}

async fn join_handle_until_bounded<T>(
    mut handle: JoinHandle<T>,
    deadline: Instant,
) -> Option<Result<T, tokio::task::JoinError>> {
    match timeout_at(deadline, &mut handle).await {
        Ok(result) => Some(result),
        Err(_) => {
            handle.abort();
            // Do not await an aborted planned-drain task beyond the shared
            // deadline.  A task that does not join in this final bounded
            // window is reported as incomplete by the caller; dropping the
            // handle here cannot extend the transport drain budget.
            let _ = timeout_at(deadline, &mut handle).await;
            None
        }
    }
}

const FORCED_JOIN_GRACE: Duration = Duration::from_millis(100);

/// How the bounded join of one task group ended.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum DrainOutcome {
    /// Every task joined before the deadline.
    #[default]
    Joined,
    /// The deadline passed and the remaining tasks were aborted; they then
    /// joined.
    Forced,
    /// The aborted tasks did not join within the final bounded window.
    Incomplete,
}

impl DrainOutcome {
    /// Whether tasks had to be aborted at the deadline.
    fn forced(self) -> bool {
        self != Self::Joined
    }

    /// Whether aborted tasks were left unjoined.
    fn incomplete(self) -> bool {
        self == Self::Incomplete
    }
}

async fn drain_peer_tasks(
    tasks: &mut JoinSet<Result<(), PeerTransportError>>,
    deadline: Instant,
    cancellation_requested: bool,
    first_error: &mut Option<PeerTransportError>,
    label: &'static str,
) -> DrainOutcome {
    drain_peer_tasks_with_grace(
        tasks,
        deadline,
        cancellation_requested,
        first_error,
        label,
        true,
        true,
    )
    .await
}

/// Drain a task group without recording an individual task's own error as the
/// group's failure.  Used for forwarded-stream groups, where a stream ending
/// with an error is a stream-local lifecycle event (exactly as in normal
/// serving) and only a forced-deadline abort or a task panic fails the drain.
async fn drain_peer_tasks_without_recording_task_errors(
    tasks: &mut JoinSet<Result<(), PeerTransportError>>,
    deadline: Instant,
    cancellation_requested: bool,
    first_error: &mut Option<PeerTransportError>,
    label: &'static str,
) -> DrainOutcome {
    drain_peer_tasks_with_grace(
        tasks,
        deadline,
        cancellation_requested,
        first_error,
        label,
        true,
        false,
    )
    .await
}

async fn drain_peer_tasks_with_grace(
    tasks: &mut JoinSet<Result<(), PeerTransportError>>,
    deadline: Instant,
    cancellation_requested: bool,
    first_error: &mut Option<PeerTransportError>,
    label: &'static str,
    reserve_grace: bool,
    record_task_errors: bool,
) -> DrainOutcome {
    let wait_deadline = if cancellation_requested || !reserve_grace {
        deadline
    } else {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining > FORCED_JOIN_GRACE {
            deadline - FORCED_JOIN_GRACE
        } else {
            deadline
        }
    };
    let mut outcome = DrainOutcome::default();
    loop {
        match timeout_at(wait_deadline, tasks.join_next()).await {
            Ok(Some(Ok(Ok(())))) => {}
            Ok(Some(Ok(Err(error)))) if cancellation_requested || !record_task_errors => {
                tracing::debug!(
                    ?error,
                    task_group = label,
                    "peer task stopped during shutdown"
                );
            }
            Ok(Some(Ok(Err(error)))) => {
                first_error.get_or_insert(error);
            }
            Ok(Some(Err(error))) => {
                first_error.get_or_insert(PeerTransportError::Task(error));
            }
            Ok(None) => break,
            Err(_) => {
                tracing::warn!(
                    task_group = label,
                    "peer drain deadline exceeded; aborting tasks"
                );
                outcome = DrainOutcome::Forced;
                // A forced abort is a terminal timeout outcome even when all
                // cancelled tasks subsequently join. Never report a forced
                // drain as a clean success. Emergency cancellation preserves
                // the existing full join; planned drains reserve the final
                // grace window and report incomplete cleanup explicitly.
                if !cancellation_requested {
                    first_error.get_or_insert(PeerTransportError::Timeout);
                }
                tasks.abort_all();
                if cancellation_requested {
                    while tasks.join_next().await.is_some() {}
                    break;
                }
                loop {
                    match timeout_at(deadline, tasks.join_next()).await {
                        Ok(Some(_)) => {}
                        Ok(None) => break,
                        Err(_) => {
                            outcome = DrainOutcome::Incomplete;
                            first_error.get_or_insert(PeerTransportError::Timeout);
                            tasks.abort_all();
                            break;
                        }
                    }
                }
                break;
            }
        }
    }
    outcome
}

impl Drop for ClientConnection {
    fn drop(&mut self) {
        self.on_event(ClientConnectionEvent::Shutdown);
        self.connection.close(0, b"connection dropped");
        // Dropping `joins` closes the supervisor's channel: if the driver
        // and the pin watcher were never joined, it aborts them.
    }
}

/// One caller's hold on a pooled connection, shared by every clone of its
/// [`PeerConnectionHandle`].  While any exists, idle eviction leaves the
/// connection alone (E1-23).
struct ConnectionHandleLease {
    handles: Arc<AtomicUsize>,
    // A checkout normally has just one owner. Allocate the shared
    // lifetime only when a caller makes a second handle.
    shared: OnceLock<Arc<()>>,
}

impl ConnectionHandleLease {
    /// Take a lease on a pooled connection that is about to be handed out.
    /// `None` when idle eviction has already claimed the connection: the
    /// caller must treat it as unusable and dial a replacement.
    ///
    /// The use is counted first.  Once that has succeeded a pending claim
    /// can no longer win its compare-and-swap, and the next claim needs a
    /// fresh idle period, by which time the handle count is visible.
    fn checkout(uses: &AtomicU64, handles: &Arc<AtomicUsize>) -> Option<Self> {
        if !record_connection_use(uses) {
            return None;
        }
        Some(Self::hold(handles))
    }

    /// Take a lease on a connection this caller has just dialled, which no
    /// idle period can have elapsed on.
    fn dialed(uses: &AtomicU64, handles: &Arc<AtomicUsize>) -> Self {
        let lease = Self::hold(handles);
        let _ = record_connection_use(uses);
        lease
    }

    fn hold(handles: &Arc<AtomicUsize>) -> Self {
        handles.fetch_add(1, Ordering::AcqRel);
        Self {
            handles: Arc::clone(handles),
            shared: OnceLock::new(),
        }
    }
}

impl Clone for ConnectionHandleLease {
    fn clone(&self) -> Self {
        let group = self.shared.get_or_init(|| Arc::new(()));
        Self {
            handles: self.handles.clone(),
            shared: OnceLock::from(Arc::clone(group)),
        }
    }
}

impl Drop for ConnectionHandleLease {
    fn drop(&mut self) {
        // Every shared owner consumes its token this way, so exactly
        // one releases the checkout even when the drops race.
        if self
            .shared
            .take()
            .is_none_or(|group| Arc::into_inner(group).is_some())
        {
            self.handles.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// A reusable handle to one authenticated, pooled peer connection.
///
/// A pooled connection is not closed as unused while a handle to it exists.
#[derive(Clone)]
pub struct PeerConnectionHandle {
    inner: Arc<ClientConnection>,
    _lease: ConnectionHandleLease,
}

impl PeerConnectionHandle {
    /// Return the destination selected by the caller's membership snapshot.
    #[must_use]
    pub fn destination(&self) -> &PeerDestination {
        &self.inner.destination
    }

    /// A number that no other connection of this process has, also not a later
    /// one to the same destination.
    #[must_use]
    pub fn incarnation(&self) -> u64 {
        self.inner.incarnation
    }

    /// Return the verified peer identity obtained from the TLS connection.
    #[must_use]
    pub fn peer_identity(&self) -> &TlsIdentity {
        &self.inner.identity
    }

    /// Body bytes currently charged against this connection's budget:
    /// in-flight sends and received chunks not yet dropped.  A payload-free
    /// diagnostic (task row M7-C120): it reads the same counter the budget
    /// enforces.
    #[must_use]
    pub fn body_bytes_charged(&self) -> usize {
        self.inner.connection_bytes.load(Ordering::Acquire)
    }

    /// Open one request stream on this reusable connection.
    pub async fn open(&self, request: Request<()>) -> Result<PeerClientStream, PeerTransportError> {
        self.inner.open(request).await
    }

    /// Open one request stream before an absolute transport deadline.
    ///
    /// This is used by bounded health probes so stream-permit exhaustion can
    /// be reported as capacity even when the probe deadline is shorter than
    /// the connection's normal stream checkout timeout.  HTTP/3 dispatch
    /// retains its normal timeout classification.
    pub async fn open_until(
        &self,
        request: Request<()>,
        deadline: Instant,
    ) -> Result<PeerClientStream, PeerTransportError> {
        self.inner.open_until(request, deadline).await
    }

    /// Open one request stream while recording the bounded transport stage.
    ///
    /// The observer is scoped to this attempt and does not alter admission,
    /// deadlines, or transport error classification.
    pub async fn open_with_progress(
        &self,
        request: Request<()>,
        progress: &PeerOpenProgress,
    ) -> Result<PeerClientStream, PeerTransportError> {
        self.inner
            .open_until_with_progress(
                request,
                Instant::now() + self.inner.limits.stream_timeout,
                Some(progress),
            )
            .await
    }

    /// Authorize and open a request using a caller-owned membership snapshot.
    ///
    /// This check is local to the caller and is deliberately repeated by a
    /// receiving [`PeerServer`] before it admits the request body.
    pub async fn open_with_policy<P>(
        &self,
        request: Request<()>,
        policy: &P,
    ) -> Result<PeerClientStream, PeerTransportError>
    where
        P: PeerRequestPolicy,
    {
        if !policy.authorize(&self.inner.identity, &request) {
            return Err(PeerTransportError::PolicyRejected);
        }
        self.inner.open(request).await
    }

    /// Cancel and join the connection's HTTP/3 driver task.
    pub async fn shutdown(&self) -> Result<(), PeerTransportError> {
        self.inner.shutdown().await
    }
}

/// What every clone of one [`PeerClient`] shares: the way to its pool task
/// and the pool's published drain set.
struct PeerPoolShared {
    /// Commands to the pool task ([`run_peer_pool`]).  Set once, by the
    /// first asynchronous use of the client, which is where the task is
    /// spawned: constructing a client needs no runtime.
    commands: OnceLock<mpsc::Sender<PoolCommand>>,
    /// One coalescing notification for ended links and completed drains.
    reap: Arc<tokio::sync::Notify>,
    /// The connections draining under a superseded local identity, as last
    /// published by the pool task, its only writer.  Read synchronously by
    /// [`PeerClient::draining_connection_count`].
    draining: watch::Sender<Vec<std::sync::Weak<ClientConnection>>>,
}

impl PeerPoolShared {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            commands: OnceLock::new(),
            reap: Arc::default(),
            draining: watch::Sender::new(Vec::new()),
        })
    }
}

#[derive(Clone, Copy)]
struct RotationWindow {
    generation: u64,
    wave_timeout: Duration,
    /// Anchored once per installed generation. Repeated ticks must never
    /// extend the grace for work admitted before the switch.
    protect_until: Instant,
}

struct DrainingConnection {
    /// Keep the reservation until installation or drain completion.
    /// Granting a turn alone is insufficient: it can still be cancelled.
    successor: Option<(PeerDestination, Arc<OwnedSemaphorePermit>)>,
    connection: std::sync::Weak<ClientConnection>,
    local_generation: u64,
    /// Replaced because its peer was silent, and not because of its key.
    silent: bool,
}

/// A connection beside the one in use is only tried while this many
/// connection permits are free: its own, and one for whoever else dials.
const PERMITS_TO_TRY: usize = 2;

/// The most connections a client keeps draining under a superseded local
/// peer identity at once.
///
/// Each drained predecessor has exactly one replacement dialed under the
/// current identity, so this bounds the **additional outbound** connections a
/// rotation adds to four.  `docs/cluster.md` budgets "at most four additional
/// key-rotation replacement connections per node across both directions";
/// this constant enforces the outbound half.  The inbound half -- connections
/// peers opened to this relay under its predecessor -- is not replaced by
/// this relay at all (task row M8-C47), so it adds none.  When the bound is
/// reached, a destination keeps using its predecessor connection -- whose key
/// is still approved during the overlap -- instead of tearing it down.
pub const MAX_ROTATION_DRAINING_CONNECTIONS: usize = 4;

/// Enabled only when a second pool is attached. A primary pool that
/// already exists sees the same limit as its companion on activation.
type RotationBudget = Arc<OnceLock<Arc<Semaphore>>>;

/// Commands buffered for a client's pool task.
///
/// The pool task never waits on the network: every command is answered from
/// the state it owns, so the queue only fills for as long as the task is not
/// scheduled.  A caller whose command does not fit waits in `send`; a
/// checkout waits under its handshake deadline and the client's cancellation
/// and reports their expiry as it did when it waited for the pool.
const POOL_COMMAND_QUEUE: usize = 64;

/// A request to the task that owns a client's connection pool.
enum PoolCommand {
    /// Ask for a connection to `destination`: the pooled one, or the turn to
    /// dial it.  At most one turn per destination is out at a time; a
    /// checkout that arrives meanwhile is answered when that turn ends.
    Checkout {
        destination: PeerDestination,
        /// Take the first connection to the destination with room, and one
        /// more when none has.
        spread: bool,
        /// The caller's pin snapshot, taken when its checkout began.
        pins: PeerPinSnapshot,
        /// Read by the pool task when it answers, so a caller that waited
        /// for a turn decides with the identity current at that moment.
        local_identity: Option<Arc<crate::RotatingPeerIdentity>>,
        reply: oneshot::Sender<Result<Checkout, PeerTransportError>>,
    },
    /// The pooled connection for `destination`, left in the pool.
    Get {
        destination: PeerDestination,
        reply: oneshot::Sender<Option<Arc<ClientConnection>>>,
    },
    /// Every pooled connection, left in the pool.
    List {
        reply: oneshot::Sender<Vec<Arc<ClientConnection>>>,
    },
    /// Remove and return the pooled connection for `destination`.
    Take {
        destination: PeerDestination,
        reply: oneshot::Sender<Option<Arc<ClientConnection>>>,
    },
    /// Remove and return every pooled connection whose pin `pins` no longer
    /// approves.
    TakeUnpinned {
        pins: PeerPinSnapshot,
        reply: oneshot::Sender<Vec<Arc<ClientConnection>>>,
    },
    /// Arm an existing pool after attaching a companion. Its current
    /// wait may have started before automatic reaping was enabled.
    EnableReaping,
    /// Progress both automatic pools during the local key overlap, even
    /// when neither a full link nor a deselected carrier gets a checkout.
    AdvanceRotation {
        generation: u64,
        drain_timeout: Duration,
    },
    /// Remove and return every connection, draining first and then pooled,
    /// established under a local identity generation older than `generation`.
    TakeGenerationsBefore {
        generation: u64,
        reply: oneshot::Sender<Vec<Arc<ClientConnection>>>,
    },
    /// Begin the client's shutdown: cancel its token, close every pooled
    /// connection, and return them, still pooled, to be joined.  Cancelling
    /// and closing are one step of the pool task, so no pooled connection's
    /// driver is left cancelled but not yet closed while the caller waits to
    /// be scheduled (M7-C105).
    BeginShutdown {
        reply: oneshot::Sender<Vec<Arc<ClientConnection>>>,
    },
    /// Forget every pooled connection.
    Clear { reply: oneshot::Sender<()> },
    /// Use `connection` in place of a silent one, for new requests to its
    /// destination. Answers whether the pool took it.
    Replace {
        connection: Arc<ClientConnection>,
        reply: oneshot::Sender<bool>,
    },
    /// Use `connection`, over a carrier that comes earlier in the list, for
    /// new requests to its destination. Answers whether the pool took it.
    Prefer {
        connection: Arc<ClientConnection>,
        reply: oneshot::Sender<bool>,
    },
}

/// The pool's answer to a checkout.
enum Checkout {
    /// The pooled connection is usable as it is.
    Reuse {
        handle: PeerConnectionHandle,
        /// It is time to see whether a carrier that comes earlier in the list
        /// works again. Told to one caller each time.
        try_earlier: bool,
    },
    /// The caller holds the destination's dial turn.
    Dial {
        destination: PeerDestination,
        /// An unusable pooled connection the pool removed for this
        /// destination.  The caller shuts it down before dialing.
        previous: Option<Arc<ClientConnection>>,
        /// The local identity generation the pool read when it granted the
        /// turn; the dialed connection records it.
        local_generation: u64,
        /// The carrier to begin with: what worked last.
        begin_with: usize,
        /// A connection to this peer is still finishing its requests, and the
        /// peer has said that it closes and takes no more.
        peer_closes: bool,
        turn: DialTurn,
    },
}

/// The right to dial one destination, held by exactly one caller at a time.
///
/// Handing the dialed connection back pools it and ends the turn.  Dropping
/// the turn -- a failed dial, an expired deadline, a cancelled caller -- ends
/// it as well: the pool task observes either without the holder awaiting
/// anything, so a turn is released from synchronous code and from `Drop`.
struct DialTurn {
    capacity: DialCapacity,
    outcome: oneshot::Sender<DialOutcome>,
}

#[derive(Default)]
struct DialCapacity {
    /// The predecessor may still be draining after a failed first dial.
    replaces_draining: bool,
    reserved: Option<Arc<OwnedSemaphorePermit>>,
}

impl DialTurn {
    /// Hand the dialed connection to the pool.  The receiver resolves with
    /// whether the pool kept it: `false` once the client has begun shutting
    /// down or the connection has ended, in which case the pool closed it and
    /// the caller joins it.  It
    /// resolves with an error only when the pool task is gone.
    fn connected(self, connection: Arc<ClientConnection>) -> oneshot::Receiver<bool> {
        let (pooled, answer) = oneshot::channel();
        let _ = self.outcome.send(DialOutcome { connection, pooled });
        answer
    }
}

/// What a successful dial turn hands back to the pool.
struct DialOutcome {
    connection: Arc<ClientConnection>,
    /// Told whether the pool kept the connection.
    pooled: oneshot::Sender<bool>,
}

/// A checkout waiting for its destination's dial turn to end.
struct CheckoutWaiter {
    pins: PeerPinSnapshot,
    local_identity: Option<Arc<crate::RotatingPeerIdentity>>,
    reply: oneshot::Sender<Result<Checkout, PeerTransportError>>,
}

impl CheckoutWaiter {
    // Register a single close notification synchronously. An exhausted
    // Tokio budget can otherwise return Pending before installing it.
    // This polls only the oneshot's closed state, never the caller.
    fn still_waiting(&mut self, cx: &mut std::task::Context<'_>) -> bool {
        std::pin::pin!(tokio::task::unconstrained(self.reply.closed()))
            .poll(cx)
            .is_pending()
    }

    fn trim_closed_ends(waiters: &mut std::collections::VecDeque<Self>) {
        while waiters.front().is_some_and(|w| w.reply.is_closed()) {
            waiters.pop_front();
        }
        while waiters.back().is_some_and(|w| w.reply.is_closed()) {
            waiters.pop_back();
        }
    }
}

/// Watch a dial only when it looks full. A closed caller then invalidates
/// that observation without another message or allocation per waiter.
// The actor counts new arrivals since the last full observation.
// Removals preserve FIFO, so at most this many tail entries lack a
// watcher. A cancellation may safely make this an overestimate.
#[derive(Default)]
struct DialChanged {
    dirty: AtomicBool,
    // Only the pool task updates this count. Other threads can wake it.
    unobserved: AtomicUsize,
}

impl DialChanged {
    fn appended(&self) {
        let next = self.unobserved.load(Ordering::Relaxed).saturating_add(1);
        self.unobserved.store(next, Ordering::Relaxed);
        self.dirty.fetch_or(true, Ordering::Release);
    }
}

impl std::task::Wake for DialChanged {
    fn wake(self: Arc<Self>) {
        self.dirty.fetch_or(true, Ordering::Release);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.dirty.fetch_or(true, Ordering::Release);
    }
}

impl DialSlot {
    fn waiting(&self) -> usize {
        match self {
            Self::Dialing { waiters, .. } => waiters.len() + 1,
            Self::Idle => 0,
        }
    }

    fn refresh_full_dial(&mut self, room: usize) {
        let Self::Dialing {
            waiters, changed, ..
        } = self
        else {
            return;
        };
        if waiters.is_empty() || waiters.len() + 1 < room {
            return;
        }
        if changed
            .as_ref()
            .is_some_and(|signal| !signal.dirty.load(Ordering::Acquire))
        {
            return;
        }
        // An expired oldest request or a cancelled retry often frees
        // the only position we need. Avoid scanning the rest of the line.
        CheckoutWaiter::trim_closed_ends(waiters);
        if waiters.len() + 1 < room {
            return;
        }
        // Clear before checking closed senders. A concurrent close
        // appears in this scan or invalidates the next observation.
        if let Some(signal) = changed.as_ref() {
            signal.dirty.swap(false, Ordering::AcqRel);
        }
        // At the limit, a single vacated position is enough. Move the
        // shorter side in one block and preserve FIFO. A plain queue
        // past the limit can need multiple positions, so compact once.
        if waiters.len() + 1 == room {
            if let Some(index) = waiters.iter().position(|w| w.reply.is_closed()) {
                waiters.remove(index);
            }
        } else {
            waiters.retain(|w| !w.reply.is_closed());
        }
        if waiters.len() + 1 < room {
            // A short scan can leave other closed callers in the line.
            if let Some(signal) = changed.as_ref() {
                signal.dirty.fetch_or(true, Ordering::Release);
            }
            return;
        }
        let missing = changed.as_ref().map_or(waiters.len(), |signal| {
            signal.unobserved.swap(0, Ordering::Relaxed)
        });
        if missing == 0 {
            return;
        }
        let signal = changed.get_or_insert_with(|| Arc::new(DialChanged::default()));
        let waker = std::task::Waker::from(Arc::clone(signal));
        let mut cx = std::task::Context::from_waker(&waker);
        // Every new entry is appended at the back. A stable removal
        // cannot move an unobserved caller outside this suffix.
        let mut closed = false;
        for waiter in waiters.iter_mut().rev().take(missing) {
            closed |= !waiter.still_waiting(&mut cx);
        }
        if closed {
            waiters.retain(|w| !w.reply.is_closed());
        }
    }
}

/// The dial state of one destination a client has a slot for.
///
/// `Idle <-> Dialing`.  A slot exists from a destination's first checkout
/// and counts against `max_destinations`.  It is kept, `Idle`, while its
/// latest checkout succeeded, and removed when a turn ends in failure with
/// no caller left waiting.
enum DialSlot {
    /// No dial in flight: the next checkout is answered at once.
    Idle,
    /// One caller holds the turn.  `outcome` resolves when the turn ends:
    /// with the dialed connection, or with an error when it was dropped.
    /// Checkouts that arrive meanwhile wait, in arrival order; there is one
    /// entry per suspended caller.
    Dialing {
        outcome: oneshot::Receiver<DialOutcome>,
        waiters: std::collections::VecDeque<CheckoutWaiter>,
        changed: Option<Arc<DialChanged>>,
    },
}

/// How a queued or new checkout was answered.
enum Served {
    /// The caller is no longer waiting; nothing was decided.
    Gone,
    /// The pooled connection was usable.
    Reused,
    /// The caller was given the dial turn.
    TurnGranted(oneshot::Receiver<DialOutcome>),
    /// The pool decided to dial but the caller had stopped waiting.
    TurnAbandoned,
}

/// One owned slot per destination. Only secondary links can be retired
/// by another peer's checkout. Keep them separate so a busy peer does
/// not force every checkout to scan every primary.
#[derive(Default)]
struct DialDirectory {
    primary: HashMap<PeerDestination, DialSlot>,
    secondary: HashMap<PeerDestination, DialSlot>,
    /// If both classes keep completing, alternate which is observed first.
    secondary_first: bool,
}

impl DialDirectory {
    fn table_mut(&mut self, link: usize) -> &mut HashMap<PeerDestination, DialSlot> {
        if link == 0 {
            &mut self.primary
        } else {
            &mut self.secondary
        }
    }

    fn get(&self, key: &PeerDestination) -> Option<&DialSlot> {
        if key.link == 0 {
            self.primary.get(key)
        } else {
            self.secondary.get(key)
        }
    }

    fn get_mut(&mut self, key: &PeerDestination) -> Option<&mut DialSlot> {
        self.table_mut(key.link).get_mut(key)
    }

    fn insert(&mut self, key: PeerDestination, slot: DialSlot) -> Option<DialSlot> {
        self.table_mut(key.link).insert(key, slot)
    }

    fn remove(&mut self, key: &PeerDestination) -> Option<DialSlot> {
        self.table_mut(key.link).remove(key)
    }

    fn len(&self) -> usize {
        self.primary.len() + self.secondary.len()
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.primary.is_empty() && self.secondary.is_empty()
    }

    #[cfg(test)]
    fn values(&self) -> impl Iterator<Item = &DialSlot> {
        self.primary.values().chain(self.secondary.values())
    }
}

/// Everything a client's pool task owns.
struct PeerPool {
    limits: PeerTransportLimits,
    /// The owning client's token: cancels rotation drains at shutdown.
    cancel: CancellationToken,
    /// One usable connection per destination.
    connections: HashMap<PeerDestination, Arc<ClientConnection>>,
    /// One slot per admitted destination; see [`DialSlot`].
    dials: DialDirectory,
    /// Only Dialing slots have an outcome to poll. The actor owns every
    /// transition, including a cancelled turn immediately granted again.
    active_dials: usize,
    /// Connections established under a superseded local peer identity that
    /// still carry in-flight streams.  Bounded by
    /// [`MAX_ROTATION_DRAINING_CONNECTIONS`]; each is closed when its streams
    /// finish, at the drain budget, or when its generation is retired.
    draining: Vec<DrainingConnection>,
    /// Where `draining` is published for synchronous readers.
    draining_view: watch::Sender<Vec<std::sync::Weak<ClientConnection>>>,
    /// Connections that new requests left for a better carrier.  Nothing is
    /// wrong with them, and their requests may be long, so nothing ends them:
    /// each closes when its last handle and stream let go of it.  They are
    /// known here only to be closed when their key is retired.
    left: Vec<std::sync::Weak<ClientConnection>>,
    /// The client's connection permits.
    permits: Arc<Semaphore>,
    rotation_budget: RotationBudget,
    secondary: bool,
    /// Reap unused permits even if this pool gets no more checkouts.
    reap: Arc<tokio::sync::Notify>,
    /// Only predecessors of this generation use the shorter wave budget.
    rotation_window: Option<RotationWindow>,
    /// The retirement pass can finish before an outstanding dial does.
    /// Membership can only move this lower bound forward.
    retired_before: u64,
    /// Which carrier works for each destination. Empty for a client that has
    /// only one.
    choices: choice::Choices,
}

impl PeerPool {
    fn new(
        limits: PeerTransportLimits,
        cancel: CancellationToken,
        state: &PeerPoolShared,
        permits: Arc<Semaphore>,
        rotation_budget: RotationBudget,
        choices: choice::Choices,
    ) -> Self {
        Self {
            left: Vec::new(),
            permits,
            rotation_budget,
            secondary: false,
            reap: state.reap.clone(),
            rotation_window: None,
            retired_before: 0,
            choices,
            limits,
            cancel,
            connections: HashMap::new(),
            dials: DialDirectory::default(),
            active_dials: 0,
            draining: Vec::new(),
            draining_view: state.draining.clone(),
        }
    }

    fn publish_draining(&self) {
        self.draining_view.send_replace(
            self.draining
                .iter()
                .map(|entry| entry.connection.clone())
                .collect(),
        );
    }

    /// Removing a pooled connection also frees its directory slot. A
    /// concurrent dial keeps its own slot and its queue of waiting callers.
    fn take_pooled(&mut self, destination: &PeerDestination) -> Option<Arc<ClientConnection>> {
        let connection = self.connections.remove(destination)?;
        if matches!(self.dials.get(destination), Some(DialSlot::Idle)) {
            self.dials.remove(destination);
        }
        Some(connection)
    }

    /// Sweep the bounded pool once per group of terminal events. Keep
    /// in-flight turns and their waiters even when an old link has ended.
    fn reap_ended_connections(&mut self) {
        // Primary shutdown cancels the companion before its own shutdown
        // command necessarily runs. Leave its drivers for that joined pass.
        if self.cancel.is_cancelled() {
            return;
        }
        let dials = &mut self.dials;
        self.connections.retain(|destination, connection| {
            if !connection.has_ended() {
                return true;
            }
            if matches!(dials.get(destination), Some(DialSlot::Idle)) {
                dials.remove(destination);
            }
            false
        });
    }

    fn handle(&mut self, command: PoolCommand) {
        match command {
            PoolCommand::Checkout {
                destination,
                spread,
                pins,
                local_identity,
                reply,
            } => self.checkout(
                destination,
                spread,
                CheckoutWaiter {
                    pins,
                    local_identity,
                    reply,
                },
            ),
            PoolCommand::Get { destination, reply } => {
                let _ = reply.send(self.connections.get(&destination).cloned());
            }
            PoolCommand::List { reply } => {
                let _ = reply.send(self.connections.values().cloned().collect());
            }
            PoolCommand::Take { destination, reply } => {
                let _ = reply.send(self.take_pooled(&destination));
            }
            PoolCommand::TakeUnpinned { pins, reply } => {
                let stale: Vec<PeerDestination> = self
                    .connections
                    .iter()
                    .filter(|(_, connection)| !pins.contains(connection.identity.spki_sha256()))
                    .map(|(destination, _)| destination.clone())
                    .collect();
                let _ = reply.send(
                    stale
                        .into_iter()
                        .filter_map(|destination| self.take_pooled(&destination))
                        .collect(),
                );
            }
            PoolCommand::EnableReaping => self.reap_ended_connections(),
            PoolCommand::AdvanceRotation {
                generation,
                drain_timeout,
            } => {
                if !self.cancel.is_cancelled() && generation >= self.retired_before {
                    // A terminal event may race this rotation command.
                    self.reap_ended_connections();
                    if self
                        .rotation_window
                        .is_none_or(|window| generation > window.generation)
                    {
                        self.rotation_window = Some(RotationWindow {
                            generation,
                            wave_timeout: drain_timeout,
                            protect_until: Instant::now() + self.limits.drain_timeout,
                        });
                    }
                    self.drain_superseded_links(generation);
                }
            }
            PoolCommand::TakeGenerationsBefore { generation, reply } => {
                let _ = reply.send(self.take_generations_before(generation));
            }
            PoolCommand::BeginShutdown { reply } => {
                self.cancel.cancel();
                for connection in self.connections.values() {
                    connection.close_for_shutdown();
                }
                let _ = reply.send(self.connections.values().cloned().collect());
            }
            PoolCommand::Prefer { connection, reply } => {
                let _ = reply.send(self.prefer(connection));
            }
            PoolCommand::Clear { reply } => {
                self.connections.clear();
                let _ = reply.send(());
            }
            PoolCommand::Replace { connection, reply } => {
                let _ = reply.send(self.replace_silent(connection));
            }
        }
    }

    /// Admit one checkout: answer it now when its destination has no dial in
    /// flight, queue it behind the turn that is, or refuse a destination
    /// beyond the pool bound.
    fn checkout(&mut self, mut destination: PeerDestination, spread: bool, waiter: CheckoutWaiter) {
        if self.limits.spread
            && let Some(identity) = &waiter.local_identity
        {
            self.drain_superseded_links(identity.generation());
        }
        if spread {
            let Some(link) = self.choose_link(&mut destination) else {
                let _ = waiter.reply.send(Err(PeerTransportError::Capacity));
                return;
            };
            destination = destination.on_link(link);
        }
        let existing = match self.dials.get_mut(&destination) {
            Some(DialSlot::Dialing {
                waiters, changed, ..
            }) => {
                if waiter.reply.is_closed() {
                    return;
                }
                // Plain checkouts can wait behind one dial even when
                // spreading is disabled. Keep the line proportional to
                // peak live demand under repeated cancellation.
                CheckoutWaiter::trim_closed_ends(waiters);
                if !waiters.is_empty() && waiters.len() == waiters.capacity() {
                    waiters.retain(|w| !w.reply.is_closed());
                    // Avoid rescanning the full line after every near-full
                    // insertion when only one or two callers dropped.
                    let capacity = waiters.capacity();
                    if waiters.len() > capacity - capacity / 4 {
                        waiters.reserve(capacity - waiters.len() + 1);
                    }
                }
                if let Some(changed) = changed {
                    changed.appended();
                }
                waiters.push_back(waiter);
                return;
            }
            Some(DialSlot::Idle) => true,
            None => {
                if self.dials.len() >= self.limits.max_destinations {
                    let _ = waiter.reply.send(Err(PeerTransportError::Capacity));
                    return;
                }
                self.dials.insert(destination.clone(), DialSlot::Idle);
                false
            }
        };
        // Keep the first checkout on the stack. Only a second caller
        // waiting on an actual dial needs queue storage. A cancelled
        // checkout leaves any pre-existing idle slot in place.
        self.settle(
            destination,
            Some(waiter),
            std::collections::VecDeque::new(),
            existing,
        );
    }

    /// Begin to drain links that present a superseded local identity, as many
    /// as may drain at once.  A full link is not asked for any more, so with
    /// several links to a peer the checkout that would drain it never comes.
    /// It would keep the predecessor until that is retired, and then all of
    /// them would close together.  The readiness probe checks out every few
    /// seconds, so this goes on without other requests.
    fn drain_superseded_links(&mut self, generation: u64) {
        let mut superseded: Vec<_> = self
            .connections
            .iter()
            .filter(|(_, connection)| connection.local_generation < generation)
            .map(|(link, connection)| (link.clone(), connection.clone()))
            .collect();
        // The first link to each peer, which the probe goes over, and then
        // those with room, because new requests would go to them.
        superseded.sort_by_key(|(link, _)| (link.link > 0, self.used(link)));
        for (link, connection) in superseded {
            // Every link that is given up needs a permit for its successor.
            if self.permits_taken() >= self.limits.max_connections {
                return;
            }
            if matches!(self.dials.get(&link), Some(DialSlot::Dialing { .. })) {
                continue;
            }
            if !self.begin_drain(&connection, false) {
                return;
            }
            self.connections.remove(&link);
            self.dials.remove(&link);
        }
    }

    fn link_capacity(&self) -> usize {
        self.limits.max_streams_per_connection - self.limits.probe_reserve()
    }

    fn choose_link(&mut self, destination: &mut PeerDestination) -> Option<usize> {
        if self.dials.secondary.is_empty() && destination.link == 0 {
            // Without secondary links, nothing else can need retirement
            // or match this destination. The probe always uses link zero,
            // even when it is silent. A new primary still pays admission.
            let room = self.link_capacity();
            let Some(slot) = self.dials.get_mut(destination) else {
                return Some(0);
            };
            slot.refresh_full_dial(room);
            let waiting = slot.waiting();
            if waiting + self.carried(destination) < room {
                return Some(0);
            }
            return self
                .reserved_secondary(destination)
                .or_else(|| self.can_add_secondary().then_some(1));
        }
        // The incoming key is owned by checkout. Borrow its name for
        // the primary lookup, then restore the requested link before
        // checking silence. A previous secondary may be requested again.
        let requested = std::mem::take(&mut destination.link);
        let waiting = self.prepare_links(destination);
        destination.link = requested;
        let allow_silent = self.link_is_silent(destination);
        destination.link = 0;
        let selected = self.select_prepared(destination, waiting, allow_silent);
        destination.link = requested;
        selected
    }

    /// Retire ended secondary links and verify any apparently full dials
    /// for this peer before charging another link to the pool.
    /// Return the primary's queued demand after refreshing it. Only this
    /// actor changes the queue. The stream and handle counts stay live.
    fn prepare_links(&mut self, requested: &PeerDestination) -> Option<usize> {
        let room = self.link_capacity();
        debug_assert_eq!(requested.link, 0);
        let waiting = self.dials.primary.get_mut(requested).map(|slot| {
            slot.refresh_full_dial(room);
            slot.waiting()
        });
        let connections = &mut self.connections;
        self.dials.secondary.retain(|destination, slot| {
            if matches!(slot, DialSlot::Dialing { .. })
                && destination.address == requested.address
                && destination.server_name == requested.server_name
            {
                slot.refresh_full_dial(room);
            }
            let ended = matches!(slot, DialSlot::Idle)
                && connections
                    .get(destination)
                    .is_none_or(|it| it.connection.is_closed());
            if ended {
                connections.remove(destination);
            }
            !ended
        });
        waiting
    }

    fn link_is_silent(&self, destination: &PeerDestination) -> bool {
        self.connections
            .get(destination)
            .is_some_and(|it| it.is_silent())
    }

    #[cfg(test)]
    fn link_with_room(&self, destination: &PeerDestination) -> Option<usize> {
        let primary = self.dials.primary.get(destination).map(DialSlot::waiting);
        self.select_prepared(destination, primary, self.link_is_silent(destination))
    }

    /// The first link to a destination that has room for one more request, or
    /// the number of a new one.  `None` when there can be none.
    fn select_prepared(
        &self,
        destination: &PeerDestination,
        primary: Option<usize>,
        allow_silent: bool,
    ) -> Option<usize> {
        const INLINE_LINKS: usize = 2048;
        // On every link some streams stay free: on the first for the probe,
        // and on the others for what `Self::used` can't see yet.
        let room = self.link_capacity();
        // A usable primary always wins. Read live credits now, after
        // the requested link's silence check, without looking up its
        // dial slot again or scanning for a better secondary.
        if let Some(waiting) = primary
            && waiting + self.carried(destination) < room
            && (allow_silent || !self.link_is_silent(destination))
        {
            return Some(0);
        }
        let links = || {
            self.dials.secondary.iter().filter(|(other, _)| {
                #[cfg(test)]
                steps::count(1, 0);
                other.address == destination.address && other.server_name == destination.server_name
            })
        };
        // The first 2,048 links fit in 256 bytes. Only a full bitmap
        // can require another scan to find a free link.
        let mut occupied = [0_u64; INLINE_LINKS / 64];
        occupied[0] = 1;
        let mut count = 0;
        let mut first = None;
        for (link, slot) in links() {
            if first.is_some_and(|earlier| earlier < link.link) {
                continue;
            }
            #[cfg(test)]
            steps::count(0, 1);
            let waiting = slot.waiting();
            if waiting < room
                && waiting + self.carried(link) < room
                && (allow_silent || !self.link_is_silent(link))
            {
                if link.link == 1 {
                    return Some(1);
                }
                first = Some(link.link);
                continue;
            }
            count += 1;
            if let Some(word) = occupied.get_mut(link.link / 64) {
                *word |= 1_u64 << (link.link % 64);
            }
        }
        if first.is_some() {
            return first;
        }
        if primary.is_none() {
            return Some(0);
        }
        if let Some(replacement) = self.reserved_secondary(destination) {
            return Some(replacement);
        }
        if !self.can_add_secondary() {
            return None;
        }
        for (index, word) in occupied.into_iter().enumerate() {
            if word != u64::MAX {
                return Some(index * 64 + word.trailing_ones() as usize);
            }
        }
        if count < INLINE_LINKS {
            return Some(INLINE_LINKS);
        }
        // The first gap cannot exceed the number of links. Sparse
        // high link numbers never determine the size of this table.
        let mut taken = vec![false; count + 2];
        taken[0] = true;
        for (link, _) in links() {
            if let Some(taken) = taken.get_mut(link.link) {
                *taken = true;
            }
        }
        taken.iter().position(|taken| !taken)
    }

    /// This exact link already paid for its successor. Another peer's
    /// first connection may have filled the fresh-link quota since then.
    /// A draining predecessor with no reservation never grants an exception.
    fn reserved_secondary(&self, destination: &PeerDestination) -> Option<usize> {
        self.rotation_budget.get()?;
        self.draining.iter().find_map(|old| {
            let (link, _) = old.successor.as_ref()?;
            (link.link != 0
                && link.address == destination.address
                && link.server_name == destination.server_name
                && !self.dials.secondary.contains_key(link))
            .then_some(link.link)
        })
    }

    fn can_add_secondary(&self) -> bool {
        // The last eighth is for first links and for replaced ones.
        let most = self.limits.max_connections - self.limits.kept_back();
        self.dials.len() < most && self.permits_taken() < self.limits.max_connections
    }

    /// The connections there are, are being dialed, or are draining.
    fn permits_taken(&self) -> usize {
        let draining = self.draining.iter();
        self.dials.len()
            + draining
                .filter(|it| it.connection.strong_count() > 0)
                .count()
    }

    /// The requests that a link carries or is about to.  One counts twice
    /// between its checkout and its stream, so a link may seem full early and
    /// never late.
    fn used(&self, link: &PeerDestination) -> usize {
        #[cfg(test)]
        steps::count(0, 1);
        let waiting = self.dials.get(link).map_or(0, DialSlot::waiting);
        waiting + self.carried(link)
    }

    fn carried(&self, link: &PeerDestination) -> usize {
        self.connections.get(link).map_or(0, |connection| {
            let free = connection.stream_permits.available_permits();
            let handed_out = connection.handles.load(Ordering::Acquire);
            self.limits.max_streams_per_connection - free + handed_out
        })
    }

    /// A dial turn ended: pool what it dialed, then answer the waiters.
    ///
    /// Once the client has begun shutting down nothing is pooled any more:
    /// shutdown has already taken the connections it joins, so one pooled
    /// now would stay open, holding its connection permit, until the last
    /// clone of the client is dropped.  It is closed here instead and its
    /// dialer, told so, joins it.  One that ended before it got here is not
    /// pooled either, nor remembered as a carrier that works.
    fn finish_turn(&mut self, destination: PeerDestination, outcome: Option<DialOutcome>) {
        let waiters = match self.dials.remove(&destination) {
            Some(DialSlot::Dialing { waiters, .. }) => {
                self.active_dials -= 1;
                waiters
            }
            Some(DialSlot::Idle) | None => std::collections::VecDeque::new(),
        };
        let mut connected = false;
        if let Some(DialOutcome { connection, pooled }) = outcome {
            if connection.local_generation < self.retired_before {
                connection.close_for_retirement();
            } else if self.cancel.is_cancelled() || connection.has_ended() {
                connection.close_for_shutdown();
            } else {
                if let ConnectionPermit::Successor(permit) = &connection.connection_permit
                    && let Some(entry) = self.draining.iter_mut().find(|entry| {
                        entry
                            .successor
                            .as_ref()
                            .is_some_and(|(_, reserved)| Arc::ptr_eq(reserved, permit))
                    })
                {
                    // A failed, cancelled or retired turn never reaches
                    // this handoff. Its retry keeps the original place.
                    entry.successor = None;
                }
                self.choices.connected(&connection);
                self.connections.insert(destination.clone(), connection);
                connected = true;
            }
            let _ = pooled.send(connected);
        }
        self.settle(destination, None, waiters, connected);
    }

    /// Answer `waiters` in arrival order until one of them takes the dial
    /// turn, then leave the destination's slot in the state that follows.
    ///
    /// This is the only place a [`DialSlot`] changes.  `retain` is whether
    /// the latest decided checkout for the destination succeeded: with no
    /// turn out and nobody waiting, a slot is kept `Idle` after a success and
    /// removed after a failure.
    fn settle(
        &mut self,
        destination: PeerDestination,
        mut first: Option<CheckoutWaiter>,
        mut waiters: std::collections::VecDeque<CheckoutWaiter>,
        mut retain: bool,
    ) {
        // A new checkout already has an Idle slot. Finishing a dial
        // removed it to take the pending queue.
        let indexed = first.is_some();
        while let Some(waiter) = first.take().or_else(|| waiters.pop_front()) {
            match self.serve(&destination, waiter) {
                Served::Gone => {}
                Served::Reused => retain = true,
                Served::TurnAbandoned => retain = false,
                Served::TurnGranted(outcome) => {
                    self.start_turn(destination, outcome, waiters);
                    return;
                }
            }
        }
        if !retain {
            self.dials.remove(&destination);
        } else if !indexed {
            self.dials.insert(destination, DialSlot::Idle);
        }
    }

    fn start_turn(
        &mut self,
        destination: PeerDestination,
        outcome: oneshot::Receiver<DialOutcome>,
        waiters: std::collections::VecDeque<CheckoutWaiter>,
    ) {
        let previous = self.dials.insert(
            destination,
            DialSlot::Dialing {
                outcome,
                waiters,
                changed: None,
            },
        );
        debug_assert!(matches!(previous, None | Some(DialSlot::Idle)));
        self.active_dials += 1;
    }

    /// Decide one checkout against the pooled connection for its destination.
    fn serve(&mut self, destination: &PeerDestination, waiter: CheckoutWaiter) -> Served {
        let CheckoutWaiter {
            pins,
            local_identity,
            reply,
        } = waiter;
        if reply.is_closed() {
            return Served::Gone;
        }
        let local_generation = local_identity
            .as_ref()
            .map_or(0, |identity| identity.generation());
        if local_generation < self.retired_before {
            let _ = reply.send(Err(PeerTransportError::LocalIdentityRetired));
            return Served::Gone;
        }
        // The lease is taken here, in the pool task, as part of deciding the
        // connection is usable: a connection idle eviction has claimed is
        // unusable and is replaced below, and one that is handed out is
        // already counted as held, so it cannot be claimed before its
        // caller opens on it.
        let usable = self
            .connections
            .get(destination)
            .filter(|connection| {
                !connection.connection.is_closed()
                    && !connection.cancel.is_cancelled()
                    && pins.verify(&connection.identity).is_ok()
            })
            // Read once: a peer that begins to close after this refuses the
            // request itself, as one it did not process.
            .map(|connection| (connection, connection.peer_closes_over_tcp()))
            .and_then(|(connection, peer_closes)| {
                ConnectionHandleLease::checkout(&connection.uses, &connection.handles)
                    .map(|lease| (connection.clone(), lease, peer_closes))
            });
        // The successor needs a permit of its own.
        let has_successor =
            !self.limits.spread || self.permits_taken() < self.limits.max_connections;
        let previous = match usable {
            Some((connection, lease, peer_closes)) => {
                // Same local identity: reuse.  A superseded local identity, or
                // a peer that takes no more requests here: drain the
                // predecessor and dial a new one.  When the bounded drain set
                // is full, a superseded predecessor (still approved during the
                // overlap) keeps serving.
                let current = connection.local_generation >= local_generation && !peer_closes;
                let draining = !current && has_successor && self.begin_drain(&connection, false);
                if peer_closes && !draining {
                    // It would refuse the request, and there is no room for
                    // another connection beside it until one has drained.
                    let _ = reply.send(Err(PeerTransportError::Capacity));
                    return Served::Reused;
                }
                if !draining {
                    let room = self.permits.available_permits() >= PERMITS_TO_TRY;
                    let try_earlier = self.choices.try_earlier(&connection, room);
                    let handle = PeerConnectionHandle {
                        inner: connection,
                        _lease: lease,
                    };
                    let _ = reply.send(Ok(Checkout::Reuse {
                        handle,
                        try_earlier,
                    }));
                    return Served::Reused;
                }
                self.connections.remove(destination);
                None
            }
            // An unusable pooled connection is replaced: the turn holder
            // shuts it down before it dials.
            None => self.connections.remove(destination),
        };
        // This request may not be the first that looks for the successor of a
        // relay that is closing.
        let mut peer_closes = false;
        let mut capacity = DialCapacity::default();
        for entry in &self.draining {
            if capacity.reserved.is_none()
                && let Some((link, permit)) = &entry.successor
                && link == destination
            {
                capacity.reserved = Some(permit.clone());
            }
            if let Some(old) = entry.connection.upgrade()
                && old.destination == *destination
            {
                peer_closes |= old.peer_closes_over_tcp();
                capacity.replaces_draining |= !entry.silent && !old.has_ended();
            }
        }
        let (outcome, turn_ended) = oneshot::channel();
        match reply.send(Ok(Checkout::Dial {
            destination: destination.clone(),
            previous,
            local_generation,
            begin_with: self.choices.begin_with(destination),
            peer_closes,
            turn: DialTurn { outcome, capacity },
        })) {
            Ok(()) => Served::TurnGranted(turn_ended),
            Err(_) => Served::TurnAbandoned,
        }
    }

    /// Take a connection that was made beside the pooled one because the peer
    /// was silent on that. What the pooled one carries ends there.
    fn replace_silent(&mut self, connection: Arc<ClientConnection>) -> bool {
        let destination = connection.destination.clone();
        let idle = matches!(self.dials.get(&destination), Some(DialSlot::Idle));
        if self.cancel.is_cancelled() || connection.local_generation < self.retired_before || !idle
        {
            return false;
        }
        match self.connections.get(&destination).cloned() {
            Some(pooled)
                if pooled.is_silent()
                    && pooled.local_generation <= connection.local_generation
                    && self.begin_drain(&pooled, true) => {}
            _ => return false,
        }
        self.choices.connected(&connection);
        self.connections.insert(destination, connection);
        true
    }

    /// Take a connection that was made beside the pooled one, over a carrier
    /// that comes earlier in the list. What the pooled one carries ends there,
    /// and so does what the handles given out for it still open.
    fn prefer(&mut self, connection: Arc<ClientConnection>) -> bool {
        let destination = connection.destination.clone();
        let idle = matches!(self.dials.get(&destination), Some(DialSlot::Idle));
        let better = self.connections.get(&destination).is_some_and(|pooled| {
            pooled.carrier > connection.carrier
                && pooled.local_generation <= connection.local_generation
        });
        if self.cancel.is_cancelled()
            || connection.local_generation < self.retired_before
            || connection.has_ended()
            || !idle
            || !better
        {
            return false;
        }
        self.choices.connected(&connection);
        if let Some(pooled) = self.connections.insert(destination, connection) {
            self.left.retain(|left| left.strong_count() > 0);
            self.left.push(Arc::downgrade(&pooled));
        }
        true
    }

    fn reap_drains(&mut self) {
        self.draining.retain(|entry| {
            entry
                .connection
                .upgrade()
                .is_some_and(|connection| !connection.has_ended())
        });
    }

    /// Move `connection` into the bounded drain set, or refuse when the set
    /// is full.  A drained connection closes when its last stream lease is
    /// returned, at the drain budget, or when its generation is retired.  One
    /// that was only `silent` has no budget: should its peer answer again,
    /// nothing is wrong with it, and its requests may be long.
    fn begin_drain(&mut self, connection: &Arc<ClientConnection>, silent: bool) -> bool {
        // A handle can outlive its connection.
        self.reap_drains();
        if self
            .draining
            .iter()
            .any(|entry| std::ptr::eq(entry.connection.as_ptr(), Arc::as_ptr(connection)))
        {
            self.publish_draining();
            return true;
        }
        let of_its_kind = self.draining.iter().filter(|entry| entry.silent == silent);
        // With several links, the eighth that is kept for replacements.
        let most = if self.limits.spread {
            self.limits.for_successors()
        } else {
            MAX_ROTATION_DRAINING_CONNECTIONS
        };
        if of_its_kind.count() >= most {
            self.publish_draining();
            return false;
        }
        // A rotation has a single budget across UDP and TCP. The drain
        // task owns the permit until it has closed the predecessor. A
        // quiet pool cannot strand a permit after its last request ends.
        let (rotation, successor) = if !silent && let Some(budget) = self.rotation_budget.get() {
            // The directory is local to this pool. Only the semaphore can
            // guarantee space against simultaneous UDP and TCP dials. Check
            // capacity before taking a scarce rotation slot, so an ineligible
            // secondary cannot delay the only eligible primary.
            let reserved = if self.secondary || connection.destination.link != 0 {
                self.limits.secondary_permit(&self.permits, true).ok()
            } else {
                self.permits.clone().try_acquire_owned().ok()
            };
            let Some(permit) = reserved else {
                self.publish_draining();
                return false;
            };
            let Ok(slot) = budget.clone().try_acquire_owned() else {
                self.publish_draining();
                return false;
            };
            (
                Some(slot),
                Some((connection.destination.clone(), Arc::new(permit))),
            )
        } else {
            (None, None)
        };
        let finished = successor.as_ref().map(|_| self.reap.clone());
        self.draining.push(DrainingConnection {
            successor,
            connection: Arc::downgrade(connection),
            local_generation: connection.local_generation,
            silent,
        });
        self.publish_draining();
        let weak = Arc::downgrade(connection);
        let permits = connection.stream_permits.clone();
        let permit_count =
            u32::try_from(self.limits.max_streams_per_connection).unwrap_or(u32::MAX);
        let budget = (!silent).then(|| {
            self.rotation_window
                .filter(|window| connection.local_generation < window.generation)
                .map_or(self.limits.drain_timeout, |window| {
                    let grace = window
                        .protect_until
                        .saturating_duration_since(Instant::now());
                    window
                        .wave_timeout
                        .max(grace)
                        .min(self.limits.drain_timeout)
                })
        });
        let cancel = self.cancel.clone();
        let ended = connection.cancel.clone();
        tokio::spawn(async move {
            let _rotation = rotation;
            let budget = async {
                match budget {
                    Some(budget) => tokio::time::sleep(budget).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = cancel.cancelled() => {}
                _ = ended.cancelled() => {}
                _ = budget => {}
                _ = permits.acquire_many_owned(permit_count) => {}
            }
            if let Some(connection) = weak.upgrade() {
                let _ = connection
                    .shutdown_until(Instant::now() + Duration::from_secs(1))
                    .await;
            }
            if let Some(finished) = finished {
                finished.notify_one();
            }
        });
        true
    }

    fn take_generations_before(&mut self, generation: u64) -> Vec<Arc<ClientConnection>> {
        self.retired_before = self.retired_before.max(generation);
        let mut retired: Vec<Arc<ClientConnection>> = Vec::new();
        self.draining.retain(|entry| {
            if entry.local_generation < generation {
                if let Some(connection) = entry.connection.upgrade() {
                    retired.push(connection);
                }
                false
            } else {
                entry.connection.strong_count() > 0
            }
        });
        self.publish_draining();
        self.left.retain(|connection| match connection.upgrade() {
            Some(connection) if connection.local_generation < generation => {
                retired.push(connection);
                false
            }
            connection => connection.is_some(),
        });
        let stale: Vec<PeerDestination> = self
            .connections
            .iter()
            .filter(|(_, connection)| connection.local_generation < generation)
            .map(|(destination, _)| destination.clone())
            .collect();
        for destination in stale {
            if let Some(connection) = self.take_pooled(&destination) {
                retired.push(connection);
            }
        }
        retired
    }

    /// Resolve when a dial turn ends, with its destination and what it
    /// dialed (`None` when the turn was dropped).  Pending while no turn is
    /// out.
    async fn turn_ended(&mut self) -> (PeerDestination, Option<DialOutcome>) {
        std::future::poll_fn(|context| {
            // The command arm can start a dial. The actor then creates a
            // fresh turn_ended future before polling the next command.
            if self.active_dials == 0 {
                return std::task::Poll::Pending;
            }
            let primaries = self.dials.primary.iter_mut();
            let secondaries = self.dials.secondary.iter_mut();
            let (first, second) = if self.dials.secondary_first {
                (secondaries, primaries)
            } else {
                (primaries, secondaries)
            };
            for (destination, slot) in first.chain(second) {
                if let DialSlot::Dialing { outcome, .. } = slot
                    && let std::task::Poll::Ready(result) = Pin::new(outcome).poll(context)
                {
                    self.dials.secondary_first = destination.link == 0;
                    return std::task::Poll::Ready((destination.clone(), result.ok()));
                }
            }
            std::task::Poll::Pending
        })
        .await
    }
}

/// Own one client's connection pool: its pooled connections, its
/// per-destination dial turns and its rotation drain set.
///
/// Everything that used to be serialised around those three maps is now a
/// step of this one task.  Ended dial turns are handled before commands, so
/// a connection handed back by a caller is pooled before any command that
/// caller, or anyone it wakes, sends afterwards.  The task ends when the
/// last clone of its client is dropped.
async fn run_peer_pool(mut commands: mpsc::Receiver<PoolCommand>, mut pool: PeerPool) {
    let reap = pool.reap.clone();
    loop {
        tokio::select! {
            biased;
            () = reap.notified(), if pool.rotation_budget.get().is_some() => {
                pool.reap_ended_connections();
                pool.reap_drains();
                pool.publish_draining();
            }
            (destination, outcome) = pool.turn_ended() => {
                pool.finish_turn(destination, outcome);
            }
            command = commands.recv() => match command {
                Some(command) => pool.handle(command),
                None => break,
            },
        }
    }
}

/// An authenticated connection that is not in the pool yet.
struct Dialed {
    link: PeerLink,
    identity: TlsIdentity,
    sender: RequestSender,
    driver_task: JoinHandle<Result<(), PeerTransportError>>,
}

/// An on-demand authenticated peer client with one pooled connection and one
/// in-flight dial per destination.
#[derive(Clone)]
pub struct PeerClient {
    endpoint: quinn::Endpoint,
    pin_provider: SharedPeerPins,
    limits: PeerTransportLimits,
    connections: Arc<Semaphore>,
    state: Arc<PeerPoolShared>,
    cancel: CancellationToken,
    local_identity: Option<Arc<crate::RotatingPeerIdentity>>,
    /// What this client dials over, the preferred one first.
    dialers: Arc<[choice::Dialer]>,
    /// Connections over another carrier, for calls to the peers where that
    /// does better.
    nearby: Option<Arc<nearby::Nearby>>,
    /// Extra connections must leave room for first links in the shared budget.
    secondary: bool,
    rotation_budget: RotationBudget,
}

impl PeerClient {
    /// Construct a client from a Quinn endpoint configured with the mandatory
    /// TLS 1.3 peer client configuration.
    pub fn new(
        endpoint: quinn::Endpoint,
        approved_pins: ApprovedPeerPins,
        limits: PeerTransportLimits,
    ) -> Result<Self, PeerTransportError> {
        let pin_provider = SharedPeerPins::new(approved_pins)?;
        Self::new_with_pin_provider(endpoint, pin_provider, limits)
    }

    /// Construct a client backed by a caller-updated dynamic peer pin
    /// snapshot.  The initial snapshot may be empty, which fails closed until
    /// the caller publishes approved keys.
    pub fn new_with_pin_provider(
        endpoint: quinn::Endpoint,
        pin_provider: SharedPeerPins,
        limits: PeerTransportLimits,
    ) -> Result<Self, PeerTransportError> {
        limits.validate()?;
        Ok(Self {
            endpoint,
            pin_provider,
            connections: Arc::new(Semaphore::new(limits.max_connections)),
            state: PeerPoolShared::new(),
            cancel: CancellationToken::new(),
            limits,
            local_identity: None,
            dialers: Arc::new([choice::Dialer::Quic]),
            nearby: None,
            secondary: false,
            rotation_budget: Arc::default(),
        })
    }

    /// Track the rotating local identity this client's endpoint presents.
    ///
    /// The endpoint's client configuration must resolve its certificate
    /// through the same [`crate::RotatingPeerIdentity`]
    /// ([`crate::RotatingPeerIdentity::quinn_client_config`]).  With it, a
    /// pooled connection established under an older generation is not used
    /// for new streams once the identity changes: it moves to a bounded drain
    /// set and a fresh connection presents the current identity.
    #[must_use]
    pub fn with_local_identity(mut self, identity: Arc<crate::RotatingPeerIdentity>) -> Self {
        self.local_identity = Some(identity);
        self
    }

    /// The bounds every connection of this client has.
    #[must_use]
    pub const fn limits(&self) -> &PeerTransportLimits {
        &self.limits
    }

    /// The way to this client's pool task, which the first use spawns.
    fn pool(&self) -> &mpsc::Sender<PoolCommand> {
        self.state.commands.get_or_init(|| {
            let (commands, receiver) = mpsc::channel(POOL_COMMAND_QUEUE);
            let mut pool = PeerPool::new(
                self.limits.clone(),
                self.cancel.clone(),
                &self.state,
                self.connections.clone(),
                self.rotation_budget.clone(),
                choice::Choices::new(&self.dialers, &self.limits),
            );
            pool.secondary = self.secondary;
            tokio::spawn(run_peer_pool(receiver, pool));
            commands
        })
    }

    /// Send one command to the pool task and wait for its answer.  `None`
    /// when the task is gone, which only a stopped runtime causes.
    async fn ask_pool<T>(
        &self,
        command: impl FnOnce(oneshot::Sender<T>) -> PoolCommand,
    ) -> Option<T> {
        let (reply, answer) = oneshot::channel();
        self.pool().send(command(reply)).await.ok()?;
        answer.await.ok()
    }

    /// Notify both automatic pools of an installed identity at switch time
    /// and once per rekey tick during its overlap. The two share their
    /// rotation permits. No new connection is dialed by this notification.
    /// A busy pool can skip a tick: ordinary checkouts also advance drains.
    pub fn advance_nearby_rotation(&self, overlap: Duration, tick: Duration) {
        let (Some(nearby), Some(identity)) = (&self.nearby, &self.local_identity) else {
            return;
        };
        if !self.limits.spread {
            return;
        }
        let generation = identity.generation();
        let drain_timeout = self.limits.rotation_wave_timeout(overlap, tick);
        for client in [self, &nearby.client] {
            if let Some(commands) = client.state.commands.get() {
                let _ = commands.try_send(PoolCommand::AdvanceRotation {
                    generation,
                    drain_timeout,
                });
            }
        }
    }

    /// Close every connection -- pooled or draining -- established under a
    /// local identity generation older than `generation`, and return how many
    /// were closed.  In-flight streams on them end with a transport error.
    pub async fn retire_local_generations_before(&self, generation: u64) -> usize {
        let Some(nearby) = &self.nearby else {
            return self.retire_own_generations_before(generation).await;
        };
        // Establish both fences without waiting for a slow primary driver
        // to finish its join before notifying the companion pool.
        let (primary, secondary) = tokio::join!(
            self.retire_own_generations_before(generation),
            nearby.client.retire_own_generations_before(generation),
        );
        primary + secondary
    }

    async fn retire_own_generations_before(&self, generation: u64) -> usize {
        let retired = self
            .ask_pool(|reply| PoolCommand::TakeGenerationsBefore { generation, reply })
            .await
            .unwrap_or_default();
        let count = retired.len();
        let deadline = Instant::now() + Duration::from_secs(1);
        for connection in retired {
            connection.retire_local_identity(deadline).await;
        }
        count
    }

    /// The number of connections still draining under a superseded local
    /// peer identity.  Bounded by [`MAX_ROTATION_DRAINING_CONNECTIONS`].
    #[must_use]
    pub fn draining_connection_count(&self) -> usize {
        if let Some(budget) = self.rotation_budget.get() {
            return self
                .limits
                .rotation_budget_size()
                .saturating_sub(budget.available_permits());
        }
        let draining = |client: &Self| {
            let connections = client.state.draining.borrow();
            let open = connections.iter().filter(|it| it.strong_count() > 0);
            open.count()
        };
        draining(self) + self.nearby.as_ref().map_or(0, |it| draining(&it.client))
    }

    /// Return a pooled connection, dialing at most once concurrently for this
    /// destination.
    pub async fn connect(
        &self,
        destination: PeerDestination,
    ) -> Result<PeerConnectionHandle, PeerTransportError> {
        self.connect_to(destination, false).await
    }

    /// [`Self::connect`] for a request, which may go over any of the
    /// connections to its destination if the limits spread them
    /// ([`PeerTransportLimits::spreading_over`]).  When every one is full and
    /// there can be no more, this fails at once with
    /// [`PeerTransportError::Capacity`].
    pub async fn connect_for_request(
        &self,
        destination: PeerDestination,
    ) -> Result<PeerConnectionHandle, PeerTransportError> {
        self.connect_to(destination, self.limits.spread).await
    }

    /// [`Self::connect`], to find out whether a silent peer answers again.
    ///
    /// The packets that went unanswered are sent again after longer and longer
    /// waits, so an old connection may learn seconds late that its path works.
    /// This connects anew beside it. Whichever hears from the peer first is
    /// returned, and what the old connection carries stays on it.
    pub async fn connect_past_silence(
        &self,
        destination: PeerDestination,
    ) -> Result<PeerConnectionHandle, PeerTransportError> {
        let pooled = self.connect(destination).await?;
        if !pooled.inner.is_silent() {
            return Ok(pooled);
        }
        let dialed = tokio::select! {
            biased;
            () = pooled.inner.last_look.heard_again() => return Ok(pooled),
            dialed = self.dial_beside(&pooled.inner) => dialed?,
        };
        drop(pooled);
        let lease = ConnectionHandleLease::dialed(&dialed.uses, &dialed.handles);
        if self.replace_silent(&dialed).await {
            return Ok(PeerConnectionHandle {
                inner: dialed,
                _lease: lease,
            });
        }
        // Only a failed replacement needs another owned destination.
        // The parallel dial used the exact same link as the pooled one.
        let retry = dialed.destination.clone();
        drop(lease);
        drop(dialed);
        self.connect(retry).await
    }

    /// Whether requests to one peer are spread over several connections.
    #[must_use]
    pub const fn spreads(&self) -> bool {
        self.limits.spread
    }

    /// Whether several links may lead to this peer and the first of them
    /// answers.  Trouble on another link then says nothing of the peer.
    pub async fn first_link_answers(&self, destination: &PeerDestination) -> bool {
        self.limits.spread && self.primary_answers(destination).await
    }

    /// Whether the first connection still answers, also for a secondary
    /// connection when spreading is disabled.
    pub async fn primary_answers(&self, destination: &PeerDestination) -> bool {
        let destination = destination.clone().on_link(0);
        self.ask_pool(|reply| PoolCommand::Get { destination, reply })
            .await
            .flatten()
            .is_some_and(|first| {
                !first.connection.is_closed() && !first.cancel.is_cancelled() && !first.is_silent()
            })
    }

    async fn connect_to(
        &self,
        destination: PeerDestination,
        spread: bool,
    ) -> Result<PeerConnectionHandle, PeerTransportError> {
        if self.cancel.is_cancelled() {
            return Err(PeerTransportError::Cancelled);
        }
        let current_pins = self.pin_provider.snapshot();
        if current_pins.is_empty() {
            return Err(PeerTransportError::PinsUnavailable);
        }
        let deadline = Instant::now() + self.limits.handshake_timeout;
        let (reply, checkout) = oneshot::channel();
        with_checkout_deadline(
            &self.cancel,
            deadline,
            self.pool().send(PoolCommand::Checkout {
                destination,
                spread,
                pins: current_pins,
                local_identity: self.local_identity.clone(),
                reply,
            }),
        )
        .await?
        .map_err(|_| PeerTransportError::Cancelled)?;
        // Waiting here is waiting for this destination's dial turn: the pool
        // answers once no other caller is dialing it.
        let checkout = with_checkout_deadline(&self.cancel, deadline, checkout)
            .await?
            .map_err(|_| PeerTransportError::Cancelled)??;
        let (destination, previous, local_generation, begin_with, peer_closes, mut turn) =
            match checkout {
                Checkout::Reuse {
                    handle,
                    try_earlier,
                } => {
                    if try_earlier {
                        self.try_earlier_carriers(&handle.inner);
                    }
                    return Ok(handle);
                }
                Checkout::Dial {
                    destination,
                    previous,
                    local_generation,
                    begin_with,
                    peer_closes,
                    turn,
                } => (
                    destination,
                    previous,
                    local_generation,
                    begin_with,
                    peer_closes,
                    turn,
                ),
            };
        // An error below drops `turn`, which ends it as a failed dial.
        if let Some(previous) = previous {
            // How the predecessor ended says nothing about this dial: one
            // whose peer went silent, for example, reports a timeout.
            if let Err(error) = previous.shutdown_until(deadline).await {
                tracing::debug!(%error, "a replaced relay peer connection had failed");
            }
        }
        let order = choice::order(self.dialers.len(), begin_with);
        let dialed = self
            .dial(
                destination,
                local_generation,
                deadline,
                &order,
                std::mem::take(&mut turn.capacity),
            )
            .await
            .map_err(|error| match error {
                // Nobody has taken over from the peer that is closing. The
                // caller learns what it would have learned on the old
                // connection: the peer closes, and this request never ran.
                PeerTransportError::Timeout
                | PeerTransportError::Quic(_)
                | PeerTransportError::H3(_)
                    if peer_closes =>
                {
                    PeerTransportError::GoAway
                }
                error => error,
            })?;
        self.finish_dial(turn, dialed).await
    }

    /// End a dial turn with the connection it dialed.
    ///
    /// A dial that finishes after [`Self::shutdown`] began is not pooled:
    /// the pool closes it, this joins its tasks as shutdown joins the
    /// others, and the caller gets the same `Cancelled` a dial interrupted
    /// by shutdown gets.  Its connection permit is released with it.
    async fn finish_dial(
        &self,
        turn: DialTurn,
        dialed: Arc<ClientConnection>,
    ) -> Result<PeerConnectionHandle, PeerTransportError> {
        // Held before the connection is pooled, so it is never pooled
        // without its dialler's handle counted.
        let lease = ConnectionHandleLease::dialed(&dialed.uses, &dialed.handles);
        match turn.connected(dialed.clone()).await {
            // No pool task is left to refuse it, which only a stopped
            // runtime causes.
            Ok(true) | Err(_) => Ok(PeerConnectionHandle {
                _lease: lease,
                inner: dialed,
            }),
            Ok(false) => {
                let _ = dialed
                    .shutdown_until(Instant::now() + self.limits.drain_timeout)
                    .await;
                Err(if dialed.phase().identity_retired() {
                    PeerTransportError::LocalIdentityRetired
                } else if self.cancel.is_cancelled() {
                    PeerTransportError::Cancelled
                } else {
                    PeerTransportError::Quic("peer connection is closed".to_owned())
                })
            }
        }
    }

    /// Dial `destination` over the first of the carriers in `order` that
    /// connects, and build its pooled connection.  Only the holder of the
    /// destination's [`DialTurn`] calls this.
    async fn dial(
        &self,
        destination: PeerDestination,
        local_generation: u64,
        deadline: Instant,
        order: &[usize],
        capacity: DialCapacity,
    ) -> Result<Arc<ClientConnection>, PeerTransportError> {
        // Connection-pool exhaustion is a typed capacity condition and must
        // be reported as one, promptly.  Waiting on the semaphore under the
        // handshake deadline reported `Timeout` instead: it is
        // `with_checkout_deadline` that maps deadline expiry to `Timeout`,
        // and the `?` propagated that before the `map_err` intended to
        // produce `Capacity`, which only ever saw the semaphore's own closed
        // error.  So a caller learned nothing about capacity, and learned it
        // only after the whole handshake budget: the readiness probe
        // recorded the route `Unreachable` rather than `CapacityExhausted`,
        // collapsing the distinction that model is built on.
        //
        // A permit can also be moments from release: the caller has just
        // shut down the unusable pooled connection the pool removed for this
        // destination, and its permit lands when the last handle to it
        // drops.  Refusing instantly turns that ordinary replacement into a
        // spurious capacity error (measured: the peer-capacity gate went
        // from roughly one failure in six to five in fourteen).  So take a
        // free permit immediately, otherwise wait a short bounded grace
        // that stays well inside a probe's budget, and report exhaustion as
        // typed capacity either way.
        let connection_permit = if let Some(permit) = capacity.reserved {
            ConnectionPermit::Successor(permit)
        } else if self.secondary || (self.nearby.is_some() && destination.link != 0) {
            self.limits
                .secondary_permit(&self.connections, capacity.replaces_draining)?
                .into()
        } else {
            self.connection_permit(deadline).await?.into()
        };
        self.dial_with(
            connection_permit,
            destination,
            local_generation,
            deadline,
            order,
        )
        .await
    }

    async fn connection_permit(
        &self,
        deadline: Instant,
    ) -> Result<OwnedSemaphorePermit, PeerTransportError> {
        if let Ok(permit) = self.connections.clone().try_acquire_owned() {
            return Ok(permit);
        }
        let grace = deadline.min(Instant::now() + CAPACITY_RELEASE_GRACE);
        match timeout_at(grace, self.connections.clone().acquire_owned()).await {
            Ok(Ok(permit)) => Ok(permit),
            Ok(Err(_)) | Err(_) => Err(PeerTransportError::Capacity),
        }
    }

    /// [`Self::dial`] with a connection permit in hand.
    async fn dial_with(
        &self,
        connection_permit: ConnectionPermit,
        destination: PeerDestination,
        local_generation: u64,
        deadline: Instant,
        order: &[usize],
    ) -> Result<Arc<ClientConnection>, PeerTransportError> {
        let choice::Reached {
            carrier,
            dialed:
                Dialed {
                    link: connection,
                    identity,
                    sender,
                    driver_task,
                },
            cancel: connection_cancel,
            phase,
            stream_permits: driver_stream_permits,
            last_look,
        } = choice::first_to_connect(&self.dialers, order, |carrier| {
            self.reach(&destination, deadline, carrier)
        })
        .await?;
        let uses = Arc::new(AtomicU64::new(0));
        let handles = Arc::new(AtomicUsize::new(0));
        let pin_watcher = spawn_pin_watcher(
            &identity,
            &self.pin_provider,
            &connection,
            connection_cancel.clone(),
            Some(ConnectionIdleEviction {
                rotation_budget: self.rotation_budget.clone(),
                reap: self.state.reap.clone(),
                uses: uses.clone(),
                handles: handles.clone(),
                stream_permits: driver_stream_permits.clone(),
                max_streams: self.limits.max_streams_per_connection,
                idle_timeout: self.limits.idle_timeout,
                phase: phase.clone(),
            }),
            self.limits.silence,
            last_look.clone(),
        );

        let (joins, join_requests) = mpsc::channel(CONNECTION_JOIN_QUEUE);
        tokio::spawn(supervise_client_connection(
            join_requests,
            driver_task,
            pin_watcher,
        ));

        static INCARNATIONS: AtomicU64 = AtomicU64::new(1);
        let pooled = Arc::new(ClientConnection {
            incarnation: INCARNATIONS.fetch_add(1, Ordering::Relaxed),
            destination,
            identity,
            pin_provider: self.pin_provider.clone(),
            connection,
            sender,
            joins,
            stream_permits: driver_stream_permits,
            uses,
            handles,
            connection_bytes: Arc::new(AtomicUsize::new(0)),
            limits: self.limits.clone(),
            cancel: connection_cancel,
            phase,
            last_look,
            local_generation,
            carrier,
            runs_over: self.dialers[carrier].carrier(),
            connection_permit,
        });
        Ok(pooled)
    }

    /// Connect to `destination` over one carrier.
    async fn reach(
        &self,
        destination: &PeerDestination,
        deadline: Instant,
        carrier: usize,
    ) -> Result<choice::Reached, PeerTransportError> {
        let cancel = self.cancel.child_token();
        let phase = Arc::new(ClientConnectionEvents::default());
        let stream_permits = Arc::new(Semaphore::new(self.limits.max_streams_per_connection));
        let last_look = LastLook::default();
        let dialed = match &self.dialers[carrier] {
            choice::Dialer::Tcp(dialer) => {
                self.dial_tcp(dialer, destination, deadline, &cancel, &last_look, &phase)
                    .await?
            }
            choice::Dialer::Quic => {
                self.dial_quic(destination, deadline, &cancel, &phase, &stream_permits)
                    .await?
            }
        };
        Ok(choice::Reached {
            carrier,
            dialed,
            cancel,
            phase,
            stream_permits,
            last_look,
        })
    }

    /// Connect over TCP: the same checks as [`Self::dial_quic`], on another
    /// carrier.
    async fn dial_tcp(
        &self,
        dialer: &tcp::TcpDialer,
        destination: &PeerDestination,
        deadline: Instant,
        connection_cancel: &CancellationToken,
        last_look: &LastLook,
        phase: &Arc<ClientConnectionEvents>,
    ) -> Result<Dialed, PeerTransportError> {
        let (io, identity) = with_checkout_deadline(
            &self.cancel,
            deadline,
            dialer.dial(destination, &self.limits),
        )
        .await??;
        self.pin_provider
            .snapshot()
            .verify(&identity)
            .map_err(map_probe_error)?;
        let (sender, link, driver) = with_checkout_deadline(
            &self.cancel,
            deadline,
            tcp::start_client(io, &self.limits, self.dialers.len() > 1, last_look.clone()),
        )
        .await??;
        let cancel = connection_cancel.clone();
        let phase = phase.clone();
        let mut probe = sender.clone();
        let mut driver = driver;
        let driver_task = tokio::spawn(async move {
            // The H2 connection can accept GOAWAY and remain pending until
            // admitted streams finish. Only inspect it when a request is
            // queued, after a real driver poll. Terminal results have their
            // own wakeup via TcpLink::closed.
            let driver = std::future::poll_fn(move |cx| {
                let result = driver.as_mut().poll(cx);
                if result.is_pending() && phase.waiting_h2.load(Ordering::Relaxed) != 0 {
                    observe_h2_goaway(&mut probe, &phase);
                }
                result
            });
            tokio::select! {
                biased;
                () = cancel.cancelled() => Ok(()),
                result = driver => {
                    if let Err(error) = &result {
                        tracing::debug!(%error, "relay peer connection over TCP ended");
                    }
                    result
                }
            }
        });
        Ok(Dialed {
            link: PeerLink::Tcp(link),
            identity,
            sender: RequestSender::Http2 {
                sender,
                largest: self.limits.max_chunk_bytes,
            },
            driver_task,
        })
    }

    /// Connect over QUIC and start HTTP/3.
    async fn dial_quic(
        &self,
        destination: &PeerDestination,
        deadline: Instant,
        connection_cancel: &CancellationToken,
        phase: &Arc<ClientConnectionEvents>,
        stream_permits: &Arc<Semaphore>,
    ) -> Result<Dialed, PeerTransportError> {
        let connecting = self
            .endpoint
            .connect(destination.address, &destination.server_name)
            .map_err(|error| PeerTransportError::Quic(error.to_string()))?;
        let connection = with_checkout_deadline(&self.cancel, deadline, connecting)
            .await?
            .map_err(|error| match error {
                // The peer has no room for one more link from this relay.
                quinn::ConnectionError::ConnectionClosed(close)
                    if self.limits.spread
                        && close.error_code == quinn::TransportErrorCode::CONNECTION_REFUSED =>
                {
                    PeerTransportError::Capacity
                }
                error => PeerTransportError::Quic(error.to_string()),
            })?;
        configure_quic_connection(&connection, &self.limits)?;
        let identity = verified_peer_identity(&connection).map_err(map_probe_error)?;
        if let Err(error) = self.pin_provider.snapshot().verify(&identity) {
            if let PeerProbeError::UnapprovedPeer(pin) = &error {
                // A QUIC client can reject the authenticated server before
                // the server receives the last flight of client mTLS. Keep
                // a bounded record after closing, without logging certificates.
                // Use the same code and reason as Quinn's implicit close.
                connection.close(quinn::VarInt::from_u32(0), b"");
                tracing::warn!(
                    "closed unapproved peer before HTTP/3: spki={pin} local_port={} peer_port={}",
                    self.endpoint.local_addr().map_or(0, |addr| addr.port()),
                    destination.address.port(),
                );
            }
            return Err(map_probe_error(error));
        }

        let quic = h3_quinn::Connection::new(connection.clone());
        let mut builder = h3::client::builder();
        builder.max_field_section_size(self.limits.max_header_bytes as u64);
        let (mut driver, sender) =
            with_checkout_deadline(&self.cancel, deadline, builder.build::<_, _, Bytes>(quic))
                .await?
                .map_err(|error| PeerTransportError::H3(error.to_string()))?;
        if self.dialers.len() > 1 {
            // QUIC alone proves the key. Another carrier may work where this
            // peer never gets to HTTP/3 ([`tcp::start_client`]).
            with_checkout_deadline(&self.cancel, deadline, driver.wait_for_peer_settings())
                .await?
                .map_err(|error| PeerTransportError::H3(error.to_string()))?;
        }
        let driver_cancel = connection_cancel.clone();
        let driver_phase = phase.clone();
        let driver_wait_permits = stream_permits.clone();
        let driver_max_streams = self.limits.max_streams_per_connection;
        let driver_drain_timeout = self.limits.drain_timeout;
        let driver_connection = connection.clone();
        let driver_task = tokio::spawn(async move {
            let mut driver = driver;
            loop {
                tokio::select! {
                    biased;
                    _ = driver_cancel.cancelled() => {
                        let _ = driver.shutdown(0).await;
                        break Ok(());
                    }
                    _ = remote_goaway_observed(&driver_phase) => {
                    let permit_count = match u32::try_from(driver_max_streams) {
                        Ok(count) => count,
                        Err(_) => {
                            driver_connection.close(
                                quinn::VarInt::from_u32(0),
                                b"invalid peer stream permit bound",
                            );
                            return Err(PeerTransportError::InvalidLimits);
                        }
                    };
                    let deadline = Instant::now() + driver_drain_timeout;
                    // Keep polling the HTTP/3 driver while existing stream
                    // leases drain.  Waiting only on the semaphore can
                    // starve control/QPACK progress for an admitted stream.
                    let mut idle = Box::pin(driver.wait_idle());
                    let all_streams = tokio::select! {
                        biased;
                        _ = driver_cancel.cancelled() => {
                            driver_connection.close(
                                quinn::VarInt::from_u32(0),
                                b"peer emergency during GOAWAY acknowledgement",
                            );
                            return Ok(());
                        }
                        connection_result = &mut idle => {
                            // The connection went idle before the stream
                            // leases drained.  That is only a failure if
                            // the close itself was one: a peer that
                            // finished its own planned close first ends
                            // the connection with no error, and the wait
                            // below classifies exactly that case with
                            // `planned_idle_result`.  Classifying it the
                            // same way here is what keeps a benign close
                            // from being reported as a transport failure
                            // depending on which branch of this race wins.
                            let result =
                                planned_drain_result(connection_result, &driver_cancel);
                            driver_connection.close(
                                quinn::VarInt::from_u32(0),
                                if result.is_ok() {
                                    b"peer connection closed cleanly during GOAWAY drain"
                                        as &[u8]
                                } else {
                                    b"peer HTTP/3 driver stopped during GOAWAY drain" as &[u8]
                                },
                            );
                            return result;
                        }
                        result = timeout_at(
                            deadline,
                            driver_wait_permits.acquire_many_owned(permit_count),
                        ) => result,
                    };
                    drop(idle);
                    let Ok(Ok(_all_streams)) = all_streams else {
                        driver_connection.close(
                            quinn::VarInt::from_u32(0),
                            b"peer GOAWAY stream drain deadline",
                        );
                        return Err(PeerTransportError::Timeout);
                    };
                    let shutdown = tokio::select! {
                        biased;
                        _ = driver_cancel.cancelled() => {
                            driver_connection.close(
                                quinn::VarInt::from_u32(0),
                                b"peer emergency during GOAWAY acknowledgement",
                            );
                            return Ok(());
                        }
                        result = timeout_at(deadline, driver.shutdown(0)) => result,
                    };
                    match shutdown {
                        Ok(Ok(())) => {}
                        // This connection's own shutdown, drop or pin
                        // withdrawal closed it while the acknowledgement
                        // was being written (M7-C105).
                        Ok(Err(_)) if driver_cancel.is_cancelled() => return Ok(()),
                        // The peer finished its own planned close first:
                        // it closed the connection cleanly (application
                        // code 0 or H3_NO_ERROR) while this side was
                        // writing its acknowledgement.  That is the end
                        // the drain waits for, not a failure, and the
                        // idle wait below classifies it the same way
                        // (M7-C116).
                        Ok(Err(error))
                            if error.is_h3_no_error()
                                || error.is_remote_no_error_application_close() =>
                        {
                            return Ok(());
                        }
                        Ok(Err(error)) => {
                            driver_connection.close(
                                quinn::VarInt::from_u32(0),
                                b"peer GOAWAY acknowledgement failed",
                            );
                            return Err(PeerTransportError::H3(error.to_string()));
                        }
                        Err(_) => {
                            driver_connection.close(
                                quinn::VarInt::from_u32(0),
                                b"peer GOAWAY acknowledgement deadline",
                            );
                            return Err(PeerTransportError::Timeout);
                        }
                    }
                    let idle = tokio::select! {
                        biased;
                        _ = driver_cancel.cancelled() => {
                            driver_connection.close(
                                quinn::VarInt::from_u32(0),
                                b"peer emergency during GOAWAY wait",
                            );
                            return Ok(());
                        }
                        result = timeout_at(deadline, driver.wait_idle()) => result,
                    };
                    let idle_result = match idle {
                        Err(_) => {
                            driver_connection.close(
                                quinn::VarInt::from_u32(0),
                                b"peer GOAWAY idle deadline",
                            );
                            Err(PeerTransportError::Timeout)
                        }
                        Ok(connection_result) => {
                            let result =
                                planned_drain_result(connection_result, &driver_cancel);
                            if result.is_err() {
                                driver_connection.close(
                                    quinn::VarInt::from_u32(0),
                                    b"peer GOAWAY idle failure",
                                );
                            }
                            result
                        }
                    };
                    break idle_result;
                    }
                    result = driver.wait_for_remote_goaway() => {
                        if result.is_ok() {
                            // Reuse the same bounded acknowledgement path
                            // as an attempted post-GOAWAY open. The typed
                            // gate remains in `open_until`; this passive
                            // event only removes the need for a failed
                            // probe to wake the driver.
                            publish_client_connection_event(
                                &driver_phase,
                                ClientConnectionEvent::RemoteGoAway,
                            );
                        } else {
                            // A normal close or protocol error before
                            // GOAWAY preserves the existing terminal
                            // driver behavior and is never promoted to a
                            // planned drain.
                            break Ok(());
                        }
                    }
                }
            }
        });
        Ok(Dialed {
            link: PeerLink::Quic(connection),
            identity,
            sender: RequestSender::Http3 {
                built: sender,
                dispatched: OnceLock::new(),
            },
            driver_task,
        })
    }

    /// Return the current dynamic peer pin snapshot used for admission.
    #[must_use]
    pub fn pin_snapshot(&self) -> PeerPinSnapshot {
        self.pin_provider.snapshot()
    }

    fn connection_stats(&self, connection: &ClientConnection) -> PeerPoolConnectionStats {
        PeerPoolConnectionStats {
            available_stream_permits: connection.stream_permits.available_permits(),
            max_stream_permits: self.limits.max_streams_per_connection,
            closed: connection.connection.is_closed() || connection.cancel.is_cancelled(),
            carrier: connection.runs_over,
        }
    }

    /// Return bounded, redacted pool admission counters for diagnostics.
    ///
    /// The snapshot deliberately reports only semaphore counts and terminal
    /// state.  It is read-only and does not keep any pooled connection alive.
    pub async fn pool_stats(&self) -> PeerPoolStats {
        let mut pooled_connections = Vec::new();
        for client in self.with_its_nearby() {
            let connections = client.ask_pool(|reply| PoolCommand::List { reply }).await;
            let connections = connections.unwrap_or_default();
            pooled_connections.extend(connections.iter().map(|it| client.connection_stats(it)));
        }
        PeerPoolStats {
            available_connection_permits: self.connections.available_permits(),
            max_connection_permits: self.limits.max_connections,
            pooled_connections,
        }
    }

    /// Return one bounded, redacted admission snapshot for a selected route.
    ///
    /// This diagnostic view correlates a caller's route with its pooled
    /// connection without exposing the destination address or TLS name.
    pub async fn pool_stats_for(
        &self,
        destination: &PeerDestination,
    ) -> Option<PeerPoolConnectionStats> {
        let destination = destination.clone();
        self.ask_pool(|reply| PoolCommand::Get { destination, reply })
            .await
            .flatten()
            .map(|connection| self.connection_stats(&connection))
    }

    /// Close and join one pooled peer connection, if present.
    pub async fn close_peer(
        &self,
        destination: &PeerDestination,
    ) -> Result<(), PeerTransportError> {
        let Some(nearby) = &self.nearby else {
            return self.close_one(destination.clone(), None).await;
        };
        self.leave_nearby(destination);
        let deadline = Instant::now() + self.limits.drain_timeout;
        let (primary, secondary) = tokio::join!(
            self.close_one(destination.clone(), Some(deadline)),
            nearby.client.close_one(destination.clone(), Some(deadline)),
        );
        primary.and(secondary)
    }

    async fn close_one(
        &self,
        destination: PeerDestination,
        deadline: Option<Instant>,
    ) -> Result<(), PeerTransportError> {
        let connection = self
            .ask_pool(|reply| PoolCommand::Take { destination, reply })
            .await
            .flatten();
        if let Some(connection) = connection {
            let deadline = deadline.unwrap_or_else(|| Instant::now() + self.limits.drain_timeout);
            connection.shutdown_until(deadline).await?;
        }
        Ok(())
    }

    /// This client, and the one whose connections are beside its own.
    fn with_its_nearby(&self) -> impl Iterator<Item = &Self> {
        std::iter::once(self).chain(self.nearby.as_ref().map(|nearby| &nearby.client))
    }

    /// Close and join every pooled connection whose SPKI pin is absent from
    /// the current dynamic snapshot.
    ///
    /// Pin watchers close revoked connections immediately; this method gives
    /// callers an explicit joined cleanup point after publishing a snapshot.
    pub async fn refresh_pins(&self) -> Result<usize, PeerTransportError> {
        let closed = self.refresh_own_pins().await;
        match &self.nearby {
            Some(nearby) => Ok(nearby.client.refresh_own_pins().await? + closed?),
            None => closed,
        }
    }

    async fn refresh_own_pins(&self) -> Result<usize, PeerTransportError> {
        let pins = self.pin_provider.snapshot();
        let stale = self
            .ask_pool(|reply| PoolCommand::TakeUnpinned { pins, reply })
            .await
            .unwrap_or_default();
        let count = stale.len();
        let deadline = Instant::now() + self.limits.drain_timeout;
        let mut first_error = None;
        for connection in stale {
            if let Err(error) = connection.shutdown_until(deadline).await {
                first_error.get_or_insert(error);
            }
        }
        if let Some(error) = first_error {
            return Err(error);
        }
        Ok(count)
    }

    /// Open a request using a pooled connection selected from the destination.
    pub async fn open(
        &self,
        destination: PeerDestination,
        request: Request<()>,
    ) -> Result<PeerClientStream, PeerTransportError> {
        self.connect(destination).await?.open(request).await
    }

    /// Authorize and open a request using a caller-owned membership snapshot.
    pub async fn open_with_policy<P>(
        &self,
        destination: PeerDestination,
        request: Request<()>,
        policy: &P,
    ) -> Result<PeerClientStream, PeerTransportError>
    where
        P: PeerRequestPolicy,
    {
        self.connect(destination)
            .await?
            .open_with_policy(request, policy)
            .await
    }

    /// Cancel and join every pooled connection driver task.
    pub async fn shutdown(&self) -> Result<(), PeerTransportError> {
        let Some(nearby) = &self.nearby else {
            return self.shut_down_own().await;
        };
        let (own, beside) = tokio::join!(self.shut_down_own(), nearby.client.shut_down_own());
        own.and(beside)
    }

    async fn shut_down_own(&self) -> Result<(), PeerTransportError> {
        let connections = self
            .ask_pool(|reply| PoolCommand::BeginShutdown { reply })
            .await
            .unwrap_or_default();
        // Already cancelled by the pool task; this covers one that is gone.
        self.cancel.cancel();
        let deadline = Instant::now() + self.limits.drain_timeout;
        let mut first_error = None;
        for connection in connections {
            if let Err(error) = connection.shutdown_until(deadline).await {
                first_error.get_or_insert(error);
            }
        }
        if let Some(error) = first_error {
            return Err(error);
        }
        let _ = self.ask_pool(|reply| PoolCommand::Clear { reply }).await;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PeerShutdownMode {
    Emergency,
    PlannedDrain,
}

/// Where one planned listener drain is.
///
/// `Serving -> AdmissionClosed -> Draining(deadline)`.  The deadline exists
/// only once the drain has begun, and the drain can only begin after
/// admission closed, so every connection task that observes the drain reads
/// the same absolute budget with it.  Emergency server shutdown never leaves
/// `Serving`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PlannedDrainPhase {
    /// Streams are admitted.
    Serving,
    /// The admission boundary: a stream not yet dispatched is refused as
    /// not processed.
    AdmissionClosed,
    /// Established connections send GOAWAY and join their admitted streams
    /// before this shared absolute deadline.
    Draining(Instant),
}

/// What can move a [`PlannedDrainPhase`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PlannedDrainEvent {
    CloseAdmission,
    BeginDrain(Instant),
}

/// An event its planned-drain phase has no transition for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct IllegalPlannedDrainEvent;

impl PlannedDrainPhase {
    /// The only place a planned drain changes phase.
    fn on_event(self, event: PlannedDrainEvent) -> Result<Self, IllegalPlannedDrainEvent> {
        match (self, event) {
            (Self::Serving, PlannedDrainEvent::CloseAdmission) => Ok(Self::AdmissionClosed),
            (Self::AdmissionClosed, PlannedDrainEvent::BeginDrain(deadline)) => {
                Ok(Self::Draining(deadline))
            }
            (Self::Serving, PlannedDrainEvent::BeginDrain(_))
            | (Self::AdmissionClosed | Self::Draining(_), PlannedDrainEvent::CloseAdmission)
            | (Self::Draining(_), PlannedDrainEvent::BeginDrain(_)) => {
                Err(IllegalPlannedDrainEvent)
            }
        }
    }
}

/// Shared signal for one planned server drain.
///
/// The listener supervisor is its only writer; connection and stream tasks
/// sample the published [`PlannedDrainPhase`] and wait for it to change.
#[derive(Clone)]
struct PlannedDrainSignal {
    phase: watch::Sender<PlannedDrainPhase>,
}

impl PlannedDrainSignal {
    fn new() -> Self {
        Self {
            phase: watch::Sender::new(PlannedDrainPhase::Serving),
        }
    }

    fn on_event(&self, event: PlannedDrainEvent) -> Result<(), IllegalPlannedDrainEvent> {
        let mut applied = Ok(());
        self.phase
            .send_if_modified(|phase| match phase.on_event(event) {
                Ok(next) => {
                    *phase = next;
                    true
                }
                Err(refused) => {
                    applied = Err(refused);
                    false
                }
            });
        applied
    }

    /// Close the admission boundary.  Closing it again changes nothing.
    fn close_admission(&self) {
        let _ = self.on_event(PlannedDrainEvent::CloseAdmission);
    }

    /// Begin the drain with its shared absolute deadline.  Refused unless
    /// admission is closed and no drain has begun.
    fn begin_drain(&self, deadline: Instant) {
        let _ = self.on_event(PlannedDrainEvent::BeginDrain(deadline));
    }

    fn phase(&self) -> PlannedDrainPhase {
        *self.phase.borrow()
    }

    fn admission_closed(&self) -> bool {
        self.phase() != PlannedDrainPhase::Serving
    }

    fn begin_admission(&self) -> bool {
        // This final check is the admission linearization point.  A stream
        // that passes it before close_admission is already admitted and may
        // finish after GOAWAY; a resolver/policy path that reaches it after
        // the boundary is rejected before handler dispatch.
        !self.admission_closed()
    }

    /// The shared drain deadline, once the drain has begun.
    fn draining_deadline(&self) -> Option<Instant> {
        match self.phase() {
            PlannedDrainPhase::Draining(deadline) => Some(deadline),
            PlannedDrainPhase::Serving | PlannedDrainPhase::AdmissionClosed => None,
        }
    }

    fn is_draining(&self) -> bool {
        self.draining_deadline().is_some()
    }

    /// Resolve once the drain has begun.
    async fn draining(&self) {
        let mut phase = self.phase.subscribe();
        if phase
            .wait_for(|phase| matches!(phase, PlannedDrainPhase::Draining(_)))
            .await
            .is_err()
        {
            std::future::pending::<()>().await;
        }
    }
}

/// A server supervisor for authenticated, long-lived HTTP/3 peer requests.
pub struct PeerServer<P, H>
where
    P: PeerRequestPolicy,
    H: PeerRequestHandler,
{
    endpoint: quinn::Endpoint,
    pin_provider: SharedPeerPins,
    limits: PeerTransportLimits,
    policy: Arc<P>,
    handler: Arc<H>,
    diagnostics: Arc<PeerServerDiagnostics>,
    /// The free list of diagnostics cells, owned by the listener supervisor.
    diagnostics_slots: mpsc::Receiver<usize>,
    tcp: Option<PeerTcpListener>,
}

/// A bounded snapshot of one authenticated incoming peer connection.
///
/// The counters describe the target-side H3 stream lifecycle.  The QUIC
/// frame counters are cumulative for the connection and intentionally expose
/// only stream-credit/control categories; they contain no request payload or
/// header values.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerServerConnectionStats {
    /// Verified peer role identity.
    pub peer_node_id: String,
    /// The TLS server name the calling peer presented when it opened this
    /// connection, when the handshake carried one.
    ///
    /// This is the caller's SNI as the listener observed it, not a value this
    /// side chose.  It is a bounded identifier with no payload or credential
    /// content, and it lets an observer check that a dialling relay used the
    /// server name from its verified membership record.
    pub observed_server_name: Option<String>,
    /// Listener-local diagnostic identifier for this connection lifetime.
    ///
    /// Identifiers are allocated from a monotonic counter starting at one, so
    /// zero always means "no connection" to callers and an identifier is never
    /// reused by a later connection on the same listener, unlike the QUIC
    /// stack's slab-indexed stable id.
    pub connection_id: usize,
    /// H3 requests accepted by the target connection.
    pub accepted_streams: u64,
    /// Accepted requests currently resolving headers/policy.
    pub resolving_streams: u64,
    /// Requests currently owned by the application handler.
    pub active_streams: u64,
    /// Requests whose handler completed without an error.
    pub completed_streams: u64,
    /// Requests cancelled before normal completion, including requests
    /// rejected because the target stream permit ceiling was reached.
    pub cancelled_streams: u64,
    /// Requests that ended with a transport, authentication, or policy error.
    pub error_streams: u64,
    /// Server-side H3 stream permits available at the snapshot instant.
    pub available_stream_permits: usize,
    /// Configured server-side H3 stream permit ceiling.
    pub max_stream_permits: usize,
    /// Number of MAX_STREAMS (bidirectional) frames sent by the target.
    pub frame_tx_max_streams_bidi: u64,
    /// Number of MAX_STREAMS (bidirectional) frames received by the target.
    pub frame_rx_max_streams_bidi: u64,
    /// Number of STREAMS_BLOCKED (bidirectional) frames sent by the target.
    pub frame_tx_streams_blocked_bidi: u64,
    /// Number of STREAMS_BLOCKED (bidirectional) frames received by the target.
    pub frame_rx_streams_blocked_bidi: u64,
    /// Number of RESET_STREAM frames sent by the target.
    pub frame_tx_reset_stream: u64,
    /// Number of RESET_STREAM frames received by the target.
    pub frame_rx_reset_stream: u64,
    /// Number of STOP_SENDING frames sent by the target.
    pub frame_tx_stop_sending: u64,
    /// Number of STOP_SENDING frames received by the target.
    pub frame_rx_stop_sending: u64,
    /// Whether this connection successfully wrote its planned H3 GOAWAY.
    pub planned_goaway_sent: bool,
    /// Whether the planned drain had to cancel an admitted stream at its
    /// shared deadline.
    pub forced_stream_cancellation: bool,
    /// Whether the planned drain had to close QUIC at its shared deadline.
    pub forced_connection_close: bool,
    /// Whether a bounded cleanup join could not complete before the deadline.
    pub drain_join_incomplete: bool,
}

/// A bounded target-side snapshot of currently supervised peer connections.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PeerServerStats {
    /// One entry per currently supervised authenticated QUIC connection.
    pub connections: Vec<PeerServerConnectionStats>,
}

/// How a planned GOAWAY drain of one incoming peer connection was cut short.
/// In every case this side closed QUIC before the drain completed in order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DrainAbort {
    /// Writing GOAWAY failed with an HTTP/3 error.
    GoAwayFailed,
    /// Writing GOAWAY did not finish before the shared deadline.
    GoAwayDeadline,
    /// A pin revocation or connection-local emergency arrived while waiting
    /// for the HTTP/3 completion boundary.
    EmergencyAwaitingH3,
    /// HTTP/3 failed while waiting for its completion boundary.
    H3Failed,
    /// The shared deadline passed while waiting for the HTTP/3 completion
    /// boundary; `streams_outstanding` is whether admitted streams were
    /// still running.
    DeadlineAwaitingH3 { streams_outstanding: bool },
    /// An emergency arrived while joining admitted streams.
    EmergencyAwaitingStreams,
    /// The shared deadline passed while joining admitted streams.
    DeadlineAwaitingStreams,
}

impl DrainAbort {
    fn goaway_sent(self) -> bool {
        !matches!(self, Self::GoAwayFailed | Self::GoAwayDeadline)
    }

    /// Whether QUIC was closed because the drain ran out of its budget.
    fn forced_connection_close(self) -> bool {
        matches!(
            self,
            Self::GoAwayDeadline
                | Self::DeadlineAwaitingH3 { .. }
                | Self::EmergencyAwaitingStreams
                | Self::DeadlineAwaitingStreams
        )
    }

    /// Whether an admitted stream was cancelled by that close.
    fn forced_stream_cancellation(self) -> bool {
        matches!(
            self,
            Self::DeadlineAwaitingH3 {
                streams_outstanding: true
            } | Self::EmergencyAwaitingStreams
                | Self::DeadlineAwaitingStreams
        )
    }
}

/// The in-order steps of a planned GOAWAY drain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PlannedDrainStep {
    /// The listener's drain reached this connection; GOAWAY is not written.
    Requested,
    /// GOAWAY is written; HTTP/3 is driven to its completion boundary.
    GoAwaySent,
    /// HTTP/3 reported completion; admitted streams are being joined.
    H3Complete,
    /// Every admitted stream returned before the deadline.
    StreamsReturned,
}

/// Which way a finished connection left serving.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DrainRoute {
    /// The planned drain completed in order.
    Planned,
    /// The planned drain was cut short.
    Aborted(DrainAbort),
    /// The emergency ordering: process cancellation, pin revocation, a
    /// connection-local failure, or the peer closing first.
    Emergency { planned_deadline_published: bool },
}

/// The shutdown of one incoming peer connection.
///
/// ```text
/// Serving -> Planned(Requested -> GoAwaySent -> H3Complete -> StreamsReturned) -> Finished
///         |          \-> Aborted(cause) -------------------------------------/
///         \-> Emergency -----------------------------------------------------/
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PeerConnectionDrain {
    /// Accepting and serving request streams.
    Serving,
    /// A planned GOAWAY drain, in order so far.
    Planned(PlannedDrainStep),
    /// The planned drain was cut short and QUIC is closed.
    Aborted(DrainAbort),
    /// The emergency ordering.  `planned_deadline_published` is whether the
    /// listener had begun its planned drain, in which case this connection
    /// shares that deadline and reports how its cleanup went.
    Emergency { planned_deadline_published: bool },
    /// Stream tasks are joined (or abandoned at the deadline): terminal.
    Finished {
        route: DrainRoute,
        streams: DrainOutcome,
        pin_watcher_joined: bool,
    },
}

/// What can move a [`PeerConnectionDrain`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DrainEvent {
    /// The listener's planned drain was observed while serving.
    PlannedRequested,
    /// Serving ended any other way.
    EmergencyRequested {
        planned_deadline_published: bool,
    },
    GoAwaySent,
    GoAwayFailed,
    GoAwayDeadline,
    H3Complete,
    H3Failed,
    /// Connection-local cancellation during a planned drain.
    Emergency,
    /// The shared drain deadline passed during a planned drain.
    Deadline {
        streams_outstanding: bool,
    },
    StreamsReturned,
    /// The final bounded join of the stream tasks ended.
    TasksJoined(DrainOutcome),
    /// The pin watcher did not join before the deadline.
    PinWatcherAbandoned,
}

/// An event its connection drain state has no transition for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct IllegalDrainEvent;

/// The four drain facts [`PeerServerConnectionStats`] exposes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct DrainReport {
    planned_goaway_sent: bool,
    forced_stream_cancellation: bool,
    forced_connection_close: bool,
    drain_join_incomplete: bool,
}

impl PeerConnectionDrain {
    /// The only place a connection's drain state changes.
    fn on_event(self, event: DrainEvent) -> Result<Self, IllegalDrainEvent> {
        use DrainEvent as Event;
        use PlannedDrainStep as Step;
        let next = match (self, event) {
            (Self::Serving, Event::PlannedRequested) => Self::Planned(Step::Requested),
            (
                Self::Serving,
                Event::EmergencyRequested {
                    planned_deadline_published,
                },
            ) => Self::Emergency {
                planned_deadline_published,
            },

            (Self::Planned(Step::Requested), Event::GoAwaySent) => Self::Planned(Step::GoAwaySent),
            (Self::Planned(Step::Requested), Event::GoAwayFailed) => {
                Self::Aborted(DrainAbort::GoAwayFailed)
            }
            (Self::Planned(Step::Requested), Event::GoAwayDeadline) => {
                Self::Aborted(DrainAbort::GoAwayDeadline)
            }

            (Self::Planned(Step::GoAwaySent), Event::H3Complete) => Self::Planned(Step::H3Complete),
            (Self::Planned(Step::GoAwaySent), Event::H3Failed) => {
                Self::Aborted(DrainAbort::H3Failed)
            }
            (Self::Planned(Step::GoAwaySent), Event::Emergency) => {
                Self::Aborted(DrainAbort::EmergencyAwaitingH3)
            }
            (
                Self::Planned(Step::GoAwaySent),
                Event::Deadline {
                    streams_outstanding,
                },
            ) => Self::Aborted(DrainAbort::DeadlineAwaitingH3 {
                streams_outstanding,
            }),

            (Self::Planned(Step::H3Complete), Event::StreamsReturned) => {
                Self::Planned(Step::StreamsReturned)
            }
            (Self::Planned(Step::H3Complete), Event::Emergency) => {
                Self::Aborted(DrainAbort::EmergencyAwaitingStreams)
            }
            (Self::Planned(Step::H3Complete), Event::Deadline { .. }) => {
                Self::Aborted(DrainAbort::DeadlineAwaitingStreams)
            }

            (Self::Planned(Step::StreamsReturned), Event::TasksJoined(streams)) => Self::Finished {
                route: DrainRoute::Planned,
                streams,
                pin_watcher_joined: true,
            },
            (Self::Aborted(cause), Event::TasksJoined(streams)) => Self::Finished {
                route: DrainRoute::Aborted(cause),
                streams,
                pin_watcher_joined: true,
            },
            (
                Self::Emergency {
                    planned_deadline_published,
                },
                Event::TasksJoined(streams),
            ) => Self::Finished {
                route: DrainRoute::Emergency {
                    planned_deadline_published,
                },
                streams,
                pin_watcher_joined: true,
            },

            (
                Self::Finished {
                    route,
                    streams,
                    pin_watcher_joined: true,
                },
                Event::PinWatcherAbandoned,
            ) => Self::Finished {
                route,
                streams,
                pin_watcher_joined: false,
            },

            _ => return Err(IllegalDrainEvent),
        };
        Ok(next)
    }

    /// What the diagnostics report in this state.
    ///
    /// A written GOAWAY is reported as soon as it is written.  The forced
    /// and incomplete facts are reported once the stream tasks are joined,
    /// and only for a connection that took part in a planned drain.
    fn report(self) -> DrainReport {
        match self {
            Self::Serving | Self::Emergency { .. } | Self::Planned(PlannedDrainStep::Requested) => {
                DrainReport::default()
            }
            Self::Planned(_) => DrainReport {
                planned_goaway_sent: true,
                ..DrainReport::default()
            },
            Self::Aborted(cause) => DrainReport {
                planned_goaway_sent: cause.goaway_sent(),
                ..DrainReport::default()
            },
            Self::Finished {
                route:
                    DrainRoute::Emergency {
                        planned_deadline_published: false,
                    },
                ..
            } => DrainReport::default(),
            Self::Finished {
                route,
                streams,
                pin_watcher_joined,
            } => {
                let (planned_goaway_sent, forced_close, forced_cancellation) = match route {
                    DrainRoute::Planned => (true, false, false),
                    DrainRoute::Aborted(cause) => (
                        cause.goaway_sent(),
                        cause.forced_connection_close(),
                        cause.forced_stream_cancellation(),
                    ),
                    DrainRoute::Emergency { .. } => (false, false, false),
                };
                DrainReport {
                    planned_goaway_sent,
                    forced_stream_cancellation: forced_cancellation || streams.forced(),
                    forced_connection_close: forced_close || streams.forced(),
                    drain_join_incomplete: streams.incomplete() || !pin_watcher_joined,
                }
            }
        }
    }
}

/// One incoming connection's drain state, published to its diagnostics.
///
/// The connection task is the only writer.
struct ConnectionDrain {
    state: PeerConnectionDrain,
    diagnostics: Option<Arc<PeerServerConnectionDiagnostics>>,
}

impl ConnectionDrain {
    fn new(diagnostics: Option<Arc<PeerServerConnectionDiagnostics>>) -> Self {
        Self {
            state: PeerConnectionDrain::Serving,
            diagnostics,
        }
    }

    fn state(&self) -> PeerConnectionDrain {
        self.state
    }

    fn on_event(&mut self, event: DrainEvent) {
        match self.state.on_event(event) {
            Ok(next) => {
                self.state = next;
                if let Some(diagnostics) = &self.diagnostics {
                    diagnostics.drain.send_replace(next);
                }
            }
            Err(IllegalDrainEvent) => {
                tracing::warn!(
                    state = ?self.state,
                    ?event,
                    "peer connection drain refused an out-of-order event"
                );
            }
        }
    }
}

struct PeerServerConnectionDiagnostics {
    peer_node_id: String,
    observed_server_name: Option<String>,
    connection_id: usize,
    connection: PeerLink,
    stream_permits: Arc<Semaphore>,
    max_stream_permits: usize,
    requests: RequestCounters,
    /// The connection's drain state, published by its own task.
    drain: watch::Sender<PeerConnectionDrain>,
    /// Set once a later registration found this connection already closed:
    /// the entry stops being reported while its task finishes.
    superseded: AtomicBool,
}

/// In-process, bounded target-side peer diagnostics.
///
/// This is intentionally a library-owned observation point instead of an
/// unauthenticated endpoint.  At most `max_connections` entries are retained:
/// there is one cell per connection the listener can serve at once, and a
/// closed connection's entry stops being reported when a replacement is
/// registered.
///
/// Each cell is written only by the connection task that holds its
/// `DiagnosticsSlot`, so every cell has one writer at a time and
/// [`Self::snapshot`] samples them without waiting.
pub struct PeerServerDiagnostics {
    next_connection_id: AtomicUsize,
    slots: Box<[watch::Sender<Option<Arc<PeerServerConnectionDiagnostics>>>]>,
    /// Returns a released cell's index to the listener, which hands indices
    /// out.  It holds exactly the indices not leased, so it never overflows.
    free_slots: mpsc::Sender<usize>,
}

/// The lease of one diagnostics cell, held by one connection task.  Dropping
/// it clears the cell and returns its index to the listener.
struct DiagnosticsSlot {
    diagnostics: Arc<PeerServerDiagnostics>,
    index: usize,
}

impl Drop for DiagnosticsSlot {
    fn drop(&mut self) {
        if let Some(cell) = self.diagnostics.slots.get(self.index) {
            cell.send_replace(None);
        }
        let _ = self.diagnostics.free_slots.try_send(self.index);
    }
}

impl PeerServerDiagnostics {
    /// The diagnostics and the free list of its cells, which the listener
    /// supervisor owns.
    fn new(max_connections: usize) -> (Arc<Self>, mpsc::Receiver<usize>) {
        let (free_slots, free) = mpsc::channel(max_connections.max(1));
        for index in 0..max_connections {
            let _ = free_slots.try_send(index);
        }
        let diagnostics = Arc::new(Self {
            next_connection_id: AtomicUsize::new(1),
            slots: (0..max_connections)
                .map(|_| watch::Sender::new(None))
                .collect(),
            free_slots,
        });
        (diagnostics, free)
    }

    /// Return a bounded snapshot without exposing request payloads.
    pub fn snapshot(&self) -> PeerServerStats {
        let connections = self
            .slots
            .iter()
            .filter_map(|cell| cell.borrow().clone())
            .filter(|connection| !connection.superseded.load(Ordering::Acquire))
            .map(|connection| {
                let stats = connection.connection.stats().unwrap_or_default();
                let drain = connection.drain.borrow().report();
                let requests = connection.requests.snapshot();
                PeerServerConnectionStats {
                    peer_node_id: connection.peer_node_id.clone(),
                    observed_server_name: connection.observed_server_name.clone(),
                    connection_id: connection.connection_id,
                    accepted_streams: requests.accepted,
                    resolving_streams: requests.resolving,
                    active_streams: requests.active,
                    completed_streams: requests.completed,
                    cancelled_streams: requests.cancelled,
                    error_streams: requests.errors,
                    available_stream_permits: connection.stream_permits.available_permits(),
                    max_stream_permits: connection.max_stream_permits,
                    frame_tx_max_streams_bidi: stats.frame_tx.max_streams_bidi,
                    frame_rx_max_streams_bidi: stats.frame_rx.max_streams_bidi,
                    frame_tx_streams_blocked_bidi: stats.frame_tx.streams_blocked_bidi,
                    frame_rx_streams_blocked_bidi: stats.frame_rx.streams_blocked_bidi,
                    frame_tx_reset_stream: stats.frame_tx.reset_stream,
                    frame_rx_reset_stream: stats.frame_rx.reset_stream,
                    frame_tx_stop_sending: stats.frame_tx.stop_sending,
                    frame_rx_stop_sending: stats.frame_rx.stop_sending,
                    planned_goaway_sent: drain.planned_goaway_sent,
                    forced_stream_cancellation: drain.forced_stream_cancellation,
                    forced_connection_close: drain.forced_connection_close,
                    drain_join_incomplete: drain.drain_join_incomplete,
                }
            })
            .collect();
        PeerServerStats { connections }
    }

    /// Publish one connection in the cell `slot` leases.
    fn register(
        &self,
        slot: &DiagnosticsSlot,
        peer_node_id: &str,
        observed_server_name: Option<String>,
        connection: &PeerLink,
        stream_permits: Arc<Semaphore>,
        max_stream_permits: usize,
    ) -> Option<Arc<PeerServerConnectionDiagnostics>> {
        let cell = self.slots.get(slot.index)?;
        // Completed connection entries stop being reported when a
        // replacement is registered.
        for other in &self.slots {
            if let Some(entry) = other.borrow().as_ref()
                && entry.connection.is_closed()
            {
                entry.superseded.store(true, Ordering::Release);
            }
        }
        let observation = Arc::new(PeerServerConnectionDiagnostics {
            peer_node_id: peer_node_id.to_owned(),
            observed_server_name,
            // Monotonic and non-zero: zero is the callers' "no connection"
            // sentinel, and a slab-indexed QUIC stable id could be reused by a
            // later connection while an earlier entry is still being drained.
            connection_id: self.next_connection_id.fetch_add(1, Ordering::AcqRel),
            connection: connection.clone(),
            stream_permits,
            max_stream_permits,
            requests: RequestCounters::default(),
            drain: watch::Sender::new(PeerConnectionDrain::Serving),
            superseded: AtomicBool::new(false),
        });
        cell.send_replace(Some(observation.clone()));
        Some(observation)
    }
}

/// Read the TLS server name the calling peer presented on this connection.
///
/// The value comes from the completed handshake, so it is what the caller
/// actually sent rather than anything this side derived. Returning `None`
/// when the handshake carried no server name keeps the observation honest
/// instead of substituting a local default.
fn observed_server_name(connection: &quinn::Connection) -> Option<String> {
    connection
        .handshake_data()?
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .ok()?
        .server_name
}

impl<P, H> PeerServer<P, H>
where
    P: PeerRequestPolicy,
    H: PeerRequestHandler,
{
    /// Construct a server over a Quinn endpoint configured with mandatory
    /// TLS 1.3 relay peer authentication.
    pub fn new(
        endpoint: quinn::Endpoint,
        approved_pins: ApprovedPeerPins,
        limits: PeerTransportLimits,
        policy: P,
        handler: H,
    ) -> Result<Self, PeerTransportError> {
        let pin_provider = SharedPeerPins::new(approved_pins)?;
        Self::new_with_pin_provider(endpoint, pin_provider, limits, policy, handler)
    }

    /// Construct a server backed by caller-updated dynamic peer pin state.
    /// The initial snapshot may be empty, which rejects every peer until the
    /// caller publishes approved keys.
    pub fn new_with_pin_provider(
        endpoint: quinn::Endpoint,
        pin_provider: SharedPeerPins,
        limits: PeerTransportLimits,
        policy: P,
        handler: H,
    ) -> Result<Self, PeerTransportError> {
        limits.validate()?;
        let (diagnostics, diagnostics_slots) = PeerServerDiagnostics::new(limits.max_connections);
        Ok(Self {
            endpoint,
            pin_provider,
            limits,
            policy: Arc::new(policy),
            handler: Arc::new(handler),
            diagnostics,
            diagnostics_slots,
            tcp: None,
        })
    }

    /// Also accept peers over TCP, under the same limits, pins, policy,
    /// handler and shutdown as the QUIC endpoint.
    #[must_use]
    pub fn with_tcp(mut self, listener: PeerTcpListener) -> Self {
        self.tcp = Some(listener);
        self
    }

    /// Return the bounded in-process target-side diagnostics view.
    pub fn diagnostics(&self) -> Arc<PeerServerDiagnostics> {
        self.diagnostics.clone()
    }

    /// Run until cancellation, then close the endpoint and join all
    /// connection and request tasks immediately.
    pub async fn serve(self, cancel: CancellationToken) -> Result<(), PeerTransportError> {
        self.serve_with_mode(cancel, PeerShutdownMode::Emergency)
            .await
    }

    /// Run until cancellation, then send HTTP/3 GOAWAY to established
    /// connections and join admitted streams under the transport drain
    /// deadline.  Pin revocation and connection-local cancellation remain
    /// emergency closes; this mode only applies to the caller's planned
    /// listener shutdown signal.
    pub async fn serve_planned(self, cancel: CancellationToken) -> Result<(), PeerTransportError> {
        self.serve_with_mode(cancel, PeerShutdownMode::PlannedDrain)
            .await
    }

    /// Run with independent emergency and planned listener signals.
    ///
    /// An ordinary process/identity/pin cancellation remains emergency and
    /// closes immediately.  The separate planned token is the only signal
    /// allowed to enter the bounded HTTP/3 GOAWAY drain.  This seam is used by
    /// the in-process three-relay acceptance fixture; it does not change the
    /// default [`Self::serve`] behavior.
    pub async fn serve_with_planned_shutdown(
        self,
        emergency: CancellationToken,
        planned: CancellationToken,
    ) -> Result<(), PeerTransportError> {
        serve_peer_inner(
            self.endpoint,
            self.pin_provider,
            self.limits,
            self.policy,
            self.handler,
            self.diagnostics,
            self.diagnostics_slots,
            self.tcp,
            emergency,
            PeerShutdownMode::PlannedDrain,
            Some(planned),
        )
        .await
    }

    async fn serve_with_mode(
        self,
        cancel: CancellationToken,
        mode: PeerShutdownMode,
    ) -> Result<(), PeerTransportError> {
        serve_peer_inner(
            self.endpoint,
            self.pin_provider,
            self.limits,
            self.policy,
            self.handler,
            self.diagnostics,
            self.diagnostics_slots,
            self.tcp,
            cancel,
            mode,
            None,
        )
        .await
    }
}

/// Serve authenticated peer HTTP/3 requests until cancellation.
pub async fn serve_peer<P, H>(
    endpoint: quinn::Endpoint,
    approved_pins: ApprovedPeerPins,
    limits: PeerTransportLimits,
    policy: P,
    handler: H,
    cancel: CancellationToken,
) -> Result<(), PeerTransportError>
where
    P: PeerRequestPolicy,
    H: PeerRequestHandler,
{
    PeerServer::new(endpoint, approved_pins, limits, policy, handler)?
        .serve(cancel)
        .await
}

/// A peer connection that has not completed its handshake.
enum Incoming {
    Quic(Box<quinn::Incoming>),
    Tcp(tcp::Incoming),
}

/// A peer connection whose certificate chain has been verified.
enum Established {
    Quic(quinn::Connection),
    Tcp(Box<tcp::Established>),
}

impl Incoming {
    /// The relay it comes from: the address of its one endpoint over QUIC,
    /// and its host over TCP, where every connection has a port of its own.
    fn peer(&self) -> SocketAddr {
        match self {
            Self::Quic(incoming) => incoming.remote_address(),
            Self::Tcp(incoming) => SocketAddr::new(incoming.peer, 0),
        }
    }

    /// Close it before its handshake.
    fn refuse(self) {
        match self {
            Self::Quic(incoming) => incoming.refuse(),
            Self::Tcp(incoming) => drop(incoming),
        }
    }

    async fn establish(
        self,
        limits: &PeerTransportLimits,
    ) -> Result<Established, PeerTransportError> {
        match self {
            Self::Quic(incoming) => (*incoming)
                .await
                .map(Established::Quic)
                .map_err(|error| PeerTransportError::Quic(error.to_string())),
            Self::Tcp(incoming) => incoming
                .establish(limits)
                .await
                .map(|connection| Established::Tcp(Box::new(connection))),
        }
    }
}

/// The next TCP peer connection; never, for a server without a TCP listener.
async fn accept_tcp(listener: Option<&PeerTcpListener>) -> tcp::Incoming {
    let Some(listener) = listener else {
        return std::future::pending().await;
    };
    loop {
        match listener.accept().await {
            Ok(incoming) => return incoming,
            // Out of descriptors, or a connection that ended while it
            // waited: neither ends the listener.
            Err(error) => {
                tracing::debug!(%error, "could not accept a relay peer connection");
                let class = crate::transient_accept_error(&error).unwrap_or("other");
                tokio::time::sleep(crate::accept_error_backoff(class)).await;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve_peer_inner<P, H>(
    endpoint: quinn::Endpoint,
    pin_provider: SharedPeerPins,
    limits: PeerTransportLimits,
    policy: Arc<P>,
    handler: Arc<H>,
    diagnostics: Arc<PeerServerDiagnostics>,
    mut diagnostics_slots: mpsc::Receiver<usize>,
    tcp: Option<PeerTcpListener>,
    cancel: CancellationToken,
    mode: PeerShutdownMode,
    planned_cancel: Option<CancellationToken>,
) -> Result<(), PeerTransportError>
where
    P: PeerRequestPolicy,
    H: PeerRequestHandler,
{
    let permits = Arc::new(Semaphore::new(limits.max_connections));
    // With several links to a peer, those from each address: one client opens
    // all of its own from one.  An entry has a clone for each connection.
    let mut from_address: std::collections::HashMap<SocketAddr, Arc<()>> =
        std::collections::HashMap::new();
    // Only participating dual-carrier listeners need the cross-carrier
    // identity table. Fixed configurations keep address-based admission.
    let mut inbound = (limits.spread && tcp.as_ref().is_some_and(PeerTcpListener::counts_paths))
        .then(|| nearby::Inbound::new(&limits));
    let mut tasks = JoinSet::new();
    let child_cancel = cancel.child_token();
    let planned = PlannedDrainSignal::new();
    let planned_cancel_enabled = planned_cancel.is_some();
    let mut requested_mode = mode;
    let mut supervisor_error = None;

    loop {
        let can_accept = inbound
            .as_mut()
            .is_none_or(|owner| owner.can_accept(&permits, limits.max_connections));
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                // With the dual-signal API this is the emergency path. The
                // legacy PlannedDrain API has no second token, so its caller
                // cancellation remains the planned signal.
                requested_mode = if planned_cancel_enabled {
                    PeerShutdownMode::Emergency
                } else {
                    mode
                };
                break;
            }
            _ = async {
                if let Some(token) = &planned_cancel {
                    token.cancelled().await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if planned_cancel_enabled => {
                requested_mode = PeerShutdownMode::PlannedDrain;
                break;
            }
            // Before the next one: it holds its memory until then, and there may
            // always be a next one.
            Some(result) = tasks.join_next() => {
                match result {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => tracing::debug!(?error, "peer connection closed"),
                    Err(error) => {
                        supervisor_error = Some(PeerTransportError::Task(error));
                        break;
                    }
                }
            }
            () = nearby::Inbound::next(&mut inbound, &permits) => {}
            incoming = async {
                tokio::select! {
                    incoming = endpoint.accept() => incoming.map(|incoming| Incoming::Quic(Box::new(incoming))),
                    incoming = accept_tcp(tcp.as_ref()) => Some(Incoming::Tcp(incoming)),
                }
            }, if can_accept => {
                let Some(incoming) = incoming else { break };
                let permit = match permits.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => continue,
                };
                let link = if limits.spread && inbound.is_none() {
                    from_address.retain(|_, links| Arc::strong_count(links) > 1);
                    let further = from_address.contains_key(&incoming.peer());
                    let others = limits.kept_back() - limits.for_successors();
                    // This one has its permit already.
                    if further && permits.available_permits() < others {
                        // Refused before the handshake, so nothing was sent
                        // that could have been acted on.
                        incoming.refuse();
                        continue;
                    }
                    Some(from_address.entry(incoming.peer()).or_default().clone())
                } else {
                    None
                };
                let pin_provider = pin_provider.clone();
                let limits = limits.clone();
                let policy = policy.clone();
                let handler = handler.clone();
                // A connection permit and a diagnostics cell are released
                // together, the cell first, so a cell is free whenever a
                // permit is.  A connection without one is served unobserved.
                let diagnostics_slot =
                    diagnostics_slots
                        .try_recv()
                        .ok()
                        .map(|index| DiagnosticsSlot {
                            diagnostics: diagnostics.clone(),
                            index,
                        });
                // In planned mode the caller cancellation is the drain
                // request itself.  Keep established connection/stream
                // cancellation independent so admitted handlers survive
                // long enough to observe GOAWAY and finish under the shared
                // deadline.  Emergency mode retains the existing child
                // token propagation.
                // A dual-signal server gives established connection tasks an
                // emergency child token while the planned signal is carried by
                // `planned`. The legacy PlannedDrain form already has a
                // cancelled parent token, so it keeps its independent token.
                let connection_cancel = if planned_cancel_enabled {
                    child_cancel.child_token()
                } else {
                    match mode {
                        PeerShutdownMode::Emergency => child_cancel.child_token(),
                        PeerShutdownMode::PlannedDrain => CancellationToken::new(),
                    }
                };
                let planned = planned.clone();
                let handshake_deadline = Instant::now() + limits.handshake_timeout;
                let admission = inbound.as_ref().map(|owner| owner.admission(handshake_deadline));
                tasks.spawn(async move {
                    let _permit = permit;
                    let _link = link;
                    let diagnostics_slot = diagnostics_slot;
                    let handshake_cancel = connection_cancel.clone();
                    let handshake_planned = planned.clone();
                    let connection = tokio::select! {
                        biased;
                        _ = handshake_cancel.cancelled() => {
                            return Ok(())
                        }
                        _ = handshake_planned.draining(), if mode == PeerShutdownMode::PlannedDrain => {
                            return Ok(())
                        }
                        () = nearby::handshake_expired(&admission), if admission.is_some() => {
                            return Err(PeerTransportError::Timeout);
                        }
                        result = timeout_at(handshake_deadline, incoming.establish(&limits)) => {
                            result.map_err(|_| PeerTransportError::Timeout)??
                        }
                    };
                    match connection {
                        Established::Quic(connection) => {
                            serve_incoming_connection(
                                connection,
                                &pin_provider,
                                &limits,
                                policy,
                                handler,
                                diagnostics_slot,
                                admission,
                                connection_cancel,
                                mode,
                                planned,
                            )
                            .await
                        }
                        Established::Tcp(connection) => {
                            tcp::serve_connection(
                                *connection,
                                &pin_provider,
                                &limits,
                                policy,
                                handler,
                                diagnostics_slot,
                                admission,
                                connection_cancel,
                                mode,
                                planned,
                                handshake_deadline,
                            )
                            .await
                        }
                    }
                });
            }
        }
    }

    // Wake authenticated handshakes still waiting for an admission answer.
    drop(inbound);
    // A peer that dials now is refused at once, as over QUIC, instead of
    // waiting for an answer until this side has drained.
    drop(tcp);
    let deadline = Instant::now() + limits.drain_timeout;
    match requested_mode {
        PeerShutdownMode::Emergency => {
            child_cancel.cancel();
            endpoint.close(quinn::VarInt::from_u32(0), b"peer shutdown");
            let _ = drain_peer_tasks(
                &mut tasks,
                deadline,
                cancel.is_cancelled(),
                &mut supervisor_error,
                "peer-connections",
            )
            .await;
        }
        PeerShutdownMode::PlannedDrain => {
            // Quinn Endpoint::close() also closes established connections.
            // Remove the server configuration first so existing H3
            // connections can send GOAWAY and drain independently.
            endpoint.set_server_config(None);
            planned.close_admission();
            planned.begin_drain(deadline);
            let _ = drain_peer_tasks_with_grace(
                &mut tasks,
                deadline,
                false,
                &mut supervisor_error,
                "peer-connections",
                false,
                true,
            )
            .await;
            // All connection tasks have either drained or been joined/aborted
            // at the shared deadline before the endpoint is closed.
            endpoint.close(quinn::VarInt::from_u32(0), b"peer planned drain");
            child_cancel.cancel();
        }
    }
    if let Some(error) = supervisor_error {
        return Err(error);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn serve_incoming_connection<P, H>(
    connection: quinn::Connection,
    pin_provider: &SharedPeerPins,
    limits: &PeerTransportLimits,
    policy: Arc<P>,
    handler: Arc<H>,
    diagnostics_slot: Option<DiagnosticsSlot>,
    admission: Option<nearby::Admission>,
    cancel: CancellationToken,
    mode: PeerShutdownMode,
    planned: PlannedDrainSignal,
) -> Result<(), PeerTransportError>
where
    P: PeerRequestPolicy,
    H: PeerRequestHandler,
{
    configure_quic_connection(&connection, limits)?;
    let identity = verified_peer_identity(&connection).map_err(map_probe_error)?;
    pin_provider
        .snapshot()
        .verify(&identity)
        .map_err(map_probe_error)?;

    let _link_admission = nearby::admit(admission, identity.role_id()).await?;
    let quic = h3_quinn::Connection::new(connection.clone());
    let mut builder = h3::server::builder();
    builder.max_field_section_size(limits.max_header_bytes as u64);
    let mut h3_connection = timeout(limits.handshake_timeout, builder.build::<_, Bytes>(quic))
        .await
        .map_err(|_| PeerTransportError::Timeout)?
        .map_err(|error| PeerTransportError::H3(error.to_string()))?;
    // No idle eviction on the accepting side: the dialling side owns the
    // pooled connection and closes it when unused.  A dialler that vanished
    // is detected by its silence where that is noticed, and by the QUIC
    // liveness timeout otherwise.  What it carried, the data sockets of this
    // relay's devices for one, can only come back once that is known.
    let link = PeerLink::Quic(connection.clone());
    let pin_watcher = spawn_pin_watcher(
        &identity,
        pin_provider,
        &link,
        cancel.clone(),
        None,
        limits.silence,
        LastLook::default(),
    );
    let places = Places::new(limits);
    // The cell lease is held to the end of this connection: dropping it
    // removes the entry registered here.
    let connection_diagnostics = diagnostics_slot.as_ref().and_then(|slot| {
        slot.diagnostics.register(
            slot,
            identity.role_id(),
            observed_server_name(&connection),
            &link,
            places.free.clone(),
            limits.max_streams_per_connection,
        )
    });
    let connection_bytes = Arc::new(AtomicUsize::new(0));
    let mut stream_tasks = JoinSet::new();
    let stream_cancel = cancel.child_token();
    let mut connection_error = None;
    let mut drain = ConnectionDrain::new(connection_diagnostics.clone());

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                // A pin revocation or connection-local emergency wins if it
                // races the listener's planned signal.  If the planned
                // signal was already published, the deadline selection below
                // retains its absolute budget while preserving the emergency
                // close path.
                break;
            }
            _ = planned.draining(), if mode == PeerShutdownMode::PlannedDrain => {
                drain.on_event(DrainEvent::PlannedRequested);
                break;
            }
            // Before the next one: it holds its memory until then, and there may
            // always be a next one.
            Some(result) = stream_tasks.join_next() => {
                match result {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => tracing::debug!(?error, "HTTP/3 peer stream closed"),
                    Err(error) => {
                        connection_error = Some(PeerTransportError::Task(error));
                        break;
                    }
                }
            }
            result = h3_connection.accept() => {
                let resolver = match result {
                    Ok(Some(resolver)) => resolver,
                    Ok(None) => break,
                    Err(error) => {
                        connection_error = Some(PeerTransportError::H3(error.to_string()));
                        break;
                    }
                };
                if let Some(connection_diagnostics) = &connection_diagnostics {
                    connection_diagnostics.requests.record_accepted();
                }
                let Some(place) = places.find() else {
                    if let Some(connection_diagnostics) = &connection_diagnostics {
                        connection_diagnostics.requests.record_refused();
                    }
                    resolver.reject(h3::error::Code::H3_REQUEST_REJECTED);
                    continue;
                };
                let identity = identity.clone();
                let policy = policy.clone();
                let handler = handler.clone();
                let limits = limits.clone();
                let pin_provider = pin_provider.clone();
                let stream_cancel = stream_cancel.child_token();
                let connection_bytes = connection_bytes.clone();
                let connection_diagnostics = connection_diagnostics.clone();
                let planned = planned.clone();
                stream_tasks.spawn(async move {
                    let mut resolver = resolver;
                    let waited = matches!(place, Place::Wait(..));
                    let mut permit = place.take(&stream_cancel, std::future::pending()).await;
                    // A caller that has sent its whole request can only give up
                    // the answer. A reset request is found when it is resolved
                    // below.
                    if waited && permit.is_some() && resolver.transport_stream().is_stopped() {
                        permit = None;
                    }
                    let Some(permit) = permit else {
                        if let Some(connection_diagnostics) = &connection_diagnostics {
                            connection_diagnostics.requests.record_refused();
                        }
                        resolver.reject(h3::error::Code::H3_REQUEST_REJECTED);
                        return Ok(());
                    };
                    handle_incoming_stream(
                        resolver,
                        identity,
                        pin_provider,
                        policy,
                        handler,
                        limits,
                        connection_bytes,
                        permit,
                        connection_diagnostics,
                        stream_cancel,
                        planned,
                    )
                    .await
                });
            }
        }
    }

    // Once the listener has begun its planned drain, every connection task
    // -- including one leaving by the emergency ordering -- shares that
    // drain's absolute deadline.
    let planned_deadline = match mode {
        PeerShutdownMode::PlannedDrain => planned.draining_deadline(),
        PeerShutdownMode::Emergency => None,
    };
    if drain.state() == PeerConnectionDrain::Serving {
        drain.on_event(DrainEvent::EmergencyRequested {
            planned_deadline_published: planned_deadline.is_some(),
        });
    }
    let deadline = planned_deadline.unwrap_or_else(|| Instant::now() + limits.drain_timeout);
    if matches!(drain.state(), PeerConnectionDrain::Planned(_)) {
        let drain_wait_deadline = {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining > FORCED_JOIN_GRACE {
                deadline - FORCED_JOIN_GRACE
            } else {
                deadline
            }
        };
        // Send GOAWAY while QUIC is still open.  The accepted stream tasks
        // remain live while the H3 connection is driven to its post-GOAWAY
        // completion boundary.
        match timeout_at(drain_wait_deadline, h3_connection.shutdown(0)).await {
            Ok(Ok(())) => drain.on_event(DrainEvent::GoAwaySent),
            Ok(Err(error)) => {
                connection_error = Some(PeerTransportError::H3(error.to_string()));
                connection.close(quinn::VarInt::from_u32(0), b"peer planned drain failure");
                drain.on_event(DrainEvent::GoAwayFailed);
            }
            Err(_) => {
                connection_error = Some(PeerTransportError::Timeout);
                connection.close(quinn::VarInt::from_u32(0), b"peer planned drain failure");
                drain.on_event(DrainEvent::GoAwayDeadline);
            }
        }
        while drain.state() == PeerConnectionDrain::Planned(PlannedDrainStep::GoAwaySent) {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    // A pin revocation or connection-local emergency
                    // cancellation wins over a planned drain already in
                    // progress. The watcher has already closed QUIC;
                    // leave the planned loop immediately and join below.
                    connection_error.get_or_insert(PeerTransportError::Cancelled);
                    connection.close(quinn::VarInt::from_u32(0), b"peer emergency during drain");
                    drain.on_event(DrainEvent::Emergency);
                }
                _ = sleep_until(drain_wait_deadline) => {
                    connection_error.get_or_insert(PeerTransportError::Timeout);
                    let streams_outstanding = !stream_tasks.is_empty();
                    connection.close(quinn::VarInt::from_u32(0), b"peer planned drain deadline");
                    drain.on_event(DrainEvent::Deadline { streams_outstanding });
                }
                result = h3_connection.accept() => match result {
                    Ok(Some(resolver)) => {
                        // h3 rejects streams above the GOAWAY boundary
                        // before returning a resolver. If a resolver does
                        // surface here, consume and reset it with
                        // H3_REQUEST_REJECTED ("not processed") without
                        // dispatching; it is a bounded late-admission
                        // observation, not an application success.
                        if let Ok(Ok((_request, mut stream))) =
                            timeout_at(
                                drain_wait_deadline,
                                resolver.resolve_request_with_rejection_on_cancel(
                                    h3::error::Code::H3_REQUEST_REJECTED,
                                ),
                            ).await
                        {
                            stream.stop_sending(h3::error::Code::H3_REQUEST_REJECTED);
                            stream.stop_stream(h3::error::Code::H3_REQUEST_REJECTED);
                        }
                    }
                    Ok(None) => drain.on_event(DrainEvent::H3Complete),
                    Err(error) => {
                        connection_error = Some(PeerTransportError::H3(error.to_string()));
                        connection.close(quinn::VarInt::from_u32(0), b"peer planned H3 error");
                        drain.on_event(DrainEvent::H3Failed);
                    }
                },
                Some(result) = stream_tasks.join_next() => match result {
                    Ok(Ok(())) => {}
                    // A forwarded stream ending with an error is a
                    // stream-local lifecycle event, exactly as in normal
                    // serving.  Peers tearing down around GOAWAY reset
                    // their streams (H3_REQUEST_CANCELLED/REJECTED); that
                    // is the expected drain outcome, not a listener
                    // failure.  Only a task panic or the forced-deadline
                    // path above fails the drain.
                    Ok(Err(error)) => {
                        tracing::debug!(
                            ?error,
                            "peer stream closed during planned drain"
                        );
                    }
                    Err(error) => {
                        connection_error = Some(PeerTransportError::Task(error));
                    }
                },
            }
        }
        while drain.state() == PeerConnectionDrain::Planned(PlannedDrainStep::H3Complete) {
            if stream_tasks.is_empty() {
                drain.on_event(DrainEvent::StreamsReturned);
                break;
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    connection_error.get_or_insert(PeerTransportError::Cancelled);
                    connection.close(quinn::VarInt::from_u32(0), b"peer emergency during drain");
                    drain.on_event(DrainEvent::Emergency);
                }
                _ = sleep_until(drain_wait_deadline) => {
                    connection_error.get_or_insert(PeerTransportError::Timeout);
                    connection.close(quinn::VarInt::from_u32(0), b"peer planned drain deadline");
                    drain.on_event(DrainEvent::Deadline { streams_outstanding: true });
                }
                Some(result) = stream_tasks.join_next() => match result {
                    Ok(Ok(())) => {}
                    // A forwarded stream's own error is stream-local, as in
                    // normal serving; the drain joins it rather than
                    // treating an expected GOAWAY-induced reset as a
                    // listener failure.
                    Ok(Err(error)) => {
                        tracing::debug!(
                            ?error,
                            "peer stream closed during planned drain"
                        );
                    }
                    Err(error) => {
                        connection_error = Some(PeerTransportError::Task(error));
                    }
                },
            }
        }
        stream_cancel.cancel();
        // Join any stragglers.  Stream-handler errors here are stream-local and
        // must not fail the listener (matching normal serving); only a forced
        // abort at the shared deadline is reported as incomplete cleanup.
        let stream_drain = drain_peer_tasks_without_recording_task_errors(
            &mut stream_tasks,
            deadline,
            false,
            &mut connection_error,
            "peer-streams",
        )
        .await;
        // This is the terminal action after GOAWAY/accepted-stream draining.
        // A drain that was cut short has already closed QUIC, with the
        // reason for it.
        let completed_in_order =
            drain.state() == PeerConnectionDrain::Planned(PlannedDrainStep::StreamsReturned);
        drain.on_event(DrainEvent::TasksJoined(stream_drain));
        if completed_in_order {
            connection.close(
                quinn::VarInt::from_u64(h3::error::Code::H3_NO_ERROR.value())
                    .expect("H3_NO_ERROR fits a QUIC application close code"),
                b"peer planned drain",
            );
        }
    } else {
        // Preserve the existing emergency ordering for process cancellation,
        // pin revocation, and connection-local failures.
        stream_cancel.cancel();
        connection.close(quinn::VarInt::from_u32(0), b"peer drain");
        if timeout_at(deadline, h3_connection.shutdown(0))
            .await
            .is_err()
        {
            tracing::warn!("HTTP/3 peer connection drain deadline exceeded");
        }
        // A forwarded stream's own terminal error is stream-local; the
        // emergency close already cancelled it, and an expected reset must not
        // be promoted to a listener failure.  Only a forced-deadline abort is
        // reported as incomplete cleanup below.
        let stream_drain = drain_peer_tasks_without_recording_task_errors(
            &mut stream_tasks,
            deadline,
            cancel.is_cancelled() && planned_deadline.is_none(),
            &mut connection_error,
            "peer-streams",
        )
        .await;
        drain.on_event(DrainEvent::TasksJoined(stream_drain));
    }
    cancel.cancel();
    let pin_watcher_result = if planned_deadline.is_some() {
        join_handle_until_bounded(pin_watcher, deadline).await
    } else {
        join_handle_until(pin_watcher, deadline).await
    };
    match pin_watcher_result {
        Some(Err(error)) => {
            connection_error.get_or_insert(PeerTransportError::Task(error));
        }
        None => {
            tracing::warn!("peer pin watcher exceeded drain timeout");
            connection_error.get_or_insert(PeerTransportError::Timeout);
            drain.on_event(DrainEvent::PinWatcherAbandoned);
        }
        Some(Ok(())) => {}
    }
    if let Some(error) = connection_error {
        return Err(error);
    }
    Ok(())
}

/// How long a request waits for the place of one that has just ended. The peer
/// can know of that end, and send the next request, before this side has let go
/// of the place.
const PLACE_GRACE: Duration = Duration::from_millis(50);

/// The places for requests on one connection the relay serves.
#[derive(Clone)]
struct Places {
    free: Arc<Semaphore>,
    /// How many requests may wait for one, so that a peer that sends and
    /// resets them quickly cannot pile up work.
    waiting: Arc<Semaphore>,
}

/// What a request finds when it arrives.
enum Place {
    Taken(OwnedSemaphorePermit),
    Wait(Places, OwnedSemaphorePermit),
}

impl Places {
    fn new(limits: &PeerTransportLimits) -> Self {
        Self {
            free: Arc::new(Semaphore::new(limits.max_streams_per_connection)),
            waiting: Arc::new(Semaphore::new(limits.max_streams_per_connection)),
        }
    }

    /// `None` refuses the request at once.
    fn find(&self) -> Option<Place> {
        if let Ok(place) = self.free.clone().try_acquire_owned() {
            return Some(Place::Taken(place));
        }
        let waiting = self.waiting.clone().try_acquire_owned().ok()?;
        Some(Place::Wait(self.clone(), waiting))
    }
}

impl Place {
    /// Wait a moment for the place, unless the connection ends or the request
    /// is `gone`.
    async fn take(
        self,
        cancel: &CancellationToken,
        gone: impl Future<Output = ()>,
    ) -> Option<OwnedSemaphorePermit> {
        let (places, _waiting) = match self {
            Self::Taken(place) => return Some(place),
            Self::Wait(places, waiting) => (places, waiting),
        };
        tokio::select! {
            biased;
            () = cancel.cancelled() => None,
            () = gone => None,
            place = timeout(PLACE_GRACE, places.free.acquire_owned()) => place.ok()?.ok(),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_incoming_stream<P, H>(
    resolver: h3::server::RequestResolver<h3_quinn::Connection, Bytes>,
    identity: TlsIdentity,
    pin_provider: SharedPeerPins,
    policy: Arc<P>,
    handler: Arc<H>,
    limits: PeerTransportLimits,
    connection_bytes: Arc<AtomicUsize>,
    permit: OwnedSemaphorePermit,
    diagnostics: Option<Arc<PeerServerConnectionDiagnostics>>,
    cancel: CancellationToken,
    planned: PlannedDrainSignal,
) -> Result<(), PeerTransportError>
where
    P: PeerRequestPolicy,
    H: PeerRequestHandler,
{
    let mut diagnostics =
        RequestGuard::new(diagnostics.as_ref().map(|connection| &connection.requests));
    let result = async {
        if !pin_provider.snapshot().contains(identity.spki_sha256()) {
            resolver.reject(h3::error::Code::H3_REQUEST_CANCELLED);
            cancel.cancel();
            return Err(PeerTransportError::Authentication(
                "peer SPKI pin was revoked".to_owned(),
            ));
        }
        let (request, mut stream) = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(()),
            _ = planned.draining() => return Ok(()),
            result = timeout(
                limits.idle_timeout,
                resolver.resolve_request_with_rejection_on_cancel(
                    h3::error::Code::H3_REQUEST_REJECTED,
                ),
            ) => {
                result
                    .map_err(|_| PeerTransportError::Timeout)?
                    .map_err(|error| PeerTransportError::H3(error.to_string()))?
            }
        };
        if planned.admission_closed() {
            // A planned drain closed admission before this stream was
            // dispatched.  Reset with H3_REQUEST_REJECTED ("not processed")
            // so the caller classifies it as a pre-dispatch GoAway rather than
            // an ambiguous cancellation.
            stream.stop_sending(h3::error::Code::H3_REQUEST_REJECTED);
            stream.stop_stream(h3::error::Code::H3_REQUEST_REJECTED);
            return Ok(());
        }
        diagnostics.mark_active();
        if !policy.authorize(&identity, &request) {
            stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
            stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
            return Err(PeerTransportError::PolicyRejected);
        }
        if !planned.begin_admission() {
            // The planned-drain admission boundary closed while this stream was
            // resolving; it was never dispatched, so signal not-processed.
            stream.stop_sending(h3::error::Code::H3_REQUEST_REJECTED);
            stream.stop_stream(h3::error::Code::H3_REQUEST_REJECTED);
            return Ok(());
        }
        let budgets = stream_budgets(&limits, connection_bytes, permit);
        let (send, recv) = stream.split();
        let stream = PeerServerStream::new(
            ServerTx::H3(H3Tx::new(send)),
            ServerRx::H3(recv),
            budgets,
            limits.idle_timeout,
        );
        let handler_future = handler.handle(identity, request, stream);
        tokio::select! {
            biased;
            // The handler owns the request stream after admission.  On
            // cancellation its future is dropped, then the enclosing
            // connection performs the bounded QUIC close/join at the shared
            // deadline; do not move the stream into two select branches.
            _ = cancel.cancelled() => Ok(()),
            result = handler_future => result,
        }
    }
    .await;
    diagnostics.finish(request_outcome(
        cancel.is_cancelled() || planned.is_draining(),
        &result,
    ));
    result
}

fn request_outcome(cancelled: bool, result: &Result<(), PeerTransportError>) -> RequestOutcome {
    match result {
        _ if cancelled => RequestOutcome::Cancelled,
        Err(PeerTransportError::Cancelled) => RequestOutcome::Cancelled,
        Ok(()) => RequestOutcome::Completed,
        Err(_) => RequestOutcome::Error,
    }
}

#[cfg(test)]
#[path = "peer_resolver_lifecycle_tests.rs"]
mod resolver_lifecycle_tests;

/// What [`PeerPool::link_with_room`] does, counted, because a time says little
/// on a busy machine.
#[cfg(test)]
mod steps {
    use std::cell::Cell;

    thread_local! {
        static TAKEN: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
    }

    /// Destinations compared, and links looked at closely.
    pub(super) fn count(compared: usize, looked_at: usize) {
        let (a, b) = TAKEN.get();
        TAKEN.set((a + compared, b + looked_at));
    }

    pub(super) fn take() -> (usize, usize) {
        TAKEN.replace((0, 0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Task row M7-C224. The way to a link with room is looked for on every
    /// request, so it may grow with the number of links and no faster.
    #[test]
    fn finding_a_link_with_room_takes_a_few_steps_for_each_link() {
        const STREAMS: usize = 8;
        let limits = PeerTransportLimits {
            max_connections: 512,
            max_destinations: 512,
            max_streams_per_connection: STREAMS,
            ..PeerTransportLimits::default()
        };
        let choices = || choice::Choices::new(&[], &limits);
        for links in [32_usize, 128, 448] {
            let stop = CancellationToken::new();
            let permits = Arc::new(Semaphore::new(links));
            let mut pool = PeerPool::new(
                limits.clone(),
                stop,
                &PeerPoolShared::new(),
                permits,
                Arc::default(),
                choices(),
            );
            let to = PeerDestination::new("127.0.0.1:1".parse().unwrap(), "peer.test");
            for link in 0..links {
                // Its dial is out, and as many wait for it as it can carry.
                let (_, outcome) = oneshot::channel();
                let waiters = (0..STREAMS)
                    .map(|_| CheckoutWaiter {
                        pins: SharedPeerPins::empty().snapshot(),
                        local_identity: None,
                        reply: oneshot::channel().0,
                    })
                    .collect();
                let to = PeerDestination { link, ..to.clone() };
                pool.start_turn(to, outcome, waiters);
            }
            steps::take();
            let found = pool.link_with_room(&to);
            // The last eighth is not for a further link.
            assert_eq!(found, (links < 448).then_some(links));
            let (compared, looked_at) = steps::take();
            assert!(looked_at <= links, "{looked_at} looks at {links} links");
            assert!(
                compared <= 4 * links,
                "{compared} comparisons for {links} links"
            );
        }
    }

    #[tokio::test]
    async fn dialling_with_no_published_pins_is_its_own_typed_refusal() {
        // M7-C83.  An empty pin snapshot means the caller's membership
        // coordinator currently publishes no trust evidence at all.  The dial
        // is refused before a socket is opened or a certificate examined, so
        // it must not share a variant with a peer that *was* dialled and
        // failed its SPKI check: a caller that cannot tell them apart has to
        // report the first as `unknown` too, and deny a safe request the
        // retry it is entitled to.
        let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap())
            .expect("bind a client endpoint");
        let client = PeerClient::new_with_pin_provider(
            endpoint,
            SharedPeerPins::empty(),
            PeerTransportLimits::default(),
        )
        .expect("client with fail-closed pins");
        let destination = PeerDestination::new("127.0.0.1:1".parse().unwrap(), "peer.test");
        assert!(matches!(
            client.connect(destination).await,
            Err(PeerTransportError::PinsUnavailable)
        ));
    }

    #[test]
    fn spreading_needs_room_for_both_requests_and_the_probe() {
        let one = PeerTransportLimits {
            max_streams_per_connection: 1,
            ..PeerTransportLimits::default()
        };
        assert!(one.validate().is_ok());
        for links in [1, 8] {
            let mut spread = one.clone().spreading_over(links);
            assert!(matches!(
                spread.validate(),
                Err(PeerTransportError::InvalidLimits)
            ));
            spread.max_streams_per_connection = 2;
            assert!(spread.validate().is_ok());
        }
    }

    #[test]
    fn limits_are_explicit_and_bounded() {
        let defaults = PeerTransportLimits::default();
        assert!(defaults.validate().is_ok());
        assert_eq!(defaults.idle_timeout, DEFAULT_PEER_IDLE_TIMEOUT);
        assert_eq!(defaults.drain_timeout, DEFAULT_PEER_DRAIN_TIMEOUT);
        assert_eq!(
            defaults
                .clone()
                .with_timeouts(Duration::from_secs(7), Duration::from_secs(3))
                .unwrap()
                .idle_timeout,
            Duration::from_secs(7)
        );
        assert!(matches!(
            defaults.with_timeouts(Duration::ZERO, Duration::from_secs(3)),
            Err(PeerTransportError::InvalidLimits)
        ));
        assert!(matches!(
            PeerTransportLimits::new(
                0,
                1,
                1,
                1,
                1,
                1,
                1,
                Duration::from_secs(1),
                Duration::from_secs(1)
            ),
            Err(PeerTransportError::InvalidLimits)
        ));
        assert!(matches!(
            PeerBodyChunk::new(Bytes::from(vec![0; DEFAULT_PEER_BODY_CHUNK_BYTES + 1])),
            Err(PeerTransportError::ChunkTooLarge { .. })
        ));
    }

    #[test]
    fn body_budget_rejects_stream_and_connection_limits() {
        let budget = BodyBudget::new(Arc::new(AtomicUsize::new(0)), 4, 8, 4);
        let held = budget.reserve(4).unwrap();
        assert!(matches!(
            budget.reserve(1).map_err(PeerTransportError::from),
            Err(PeerTransportError::BodyTooLarge { maximum: 4, .. })
        ));
        drop(held);
        assert_eq!(budget.stream_bytes(), 0);
        assert_eq!(budget.connection_bytes(), 0);
    }

    #[test]
    fn body_budget_retained_chunks_saturate_and_connection_failure_rolls_back() {
        let connection_bytes = Arc::new(AtomicUsize::new(0));
        let budget = BodyBudget::new(connection_bytes.clone(), 8, 8, 8);
        let retained = PeerBodyChunk(budget.receive(Bytes::from_static(b"1234")).unwrap());
        let retained_clone = retained.clone();
        assert_eq!(budget.stream_bytes(), 4);
        assert_eq!(connection_bytes.load(Ordering::Acquire), 4);
        assert!(matches!(
            budget.reserve(5).map_err(PeerTransportError::from),
            Err(PeerTransportError::BodyTooLarge { maximum: 8, .. })
        ));
        drop(retained);
        assert_eq!(budget.stream_bytes(), 4);
        drop(retained_clone);
        assert_eq!(budget.stream_bytes(), 0);
        assert_eq!(connection_bytes.load(Ordering::Acquire), 0);

        let budget = BodyBudget::new(Arc::new(AtomicUsize::new(0)), 8, 4, 8);
        let held = budget.reserve(4).unwrap();
        assert!(matches!(
            budget.reserve(4).map_err(PeerTransportError::from),
            Err(PeerTransportError::BodyTooLarge { maximum: 4, .. })
        ));
        assert_eq!(budget.stream_bytes(), 4);
        assert_eq!(budget.connection_bytes(), 4);
        drop(held);
        assert_eq!(budget.stream_bytes(), 0);
        assert_eq!(budget.connection_bytes(), 0);
    }

    #[test]
    fn body_budget_allows_repeated_transfers_after_each_write_releases() {
        let budget = BodyBudget::new(Arc::new(AtomicUsize::new(0)), 4, 4, 4);
        // The byte ceilings are in-flight bounds, not a lifetime transfer
        // quota: completed writes release their charge and a long-lived H3
        // stream can keep transferring bounded chunks.
        for _ in 0..256 {
            let charge = budget.reserve(4).unwrap();
            drop(charge);
        }
        assert_eq!(budget.stream_bytes(), 0);
        assert_eq!(budget.connection_bytes(), 0);
    }

    #[test]
    fn full_rotation_sets_fit_and_oversize_updates_preserve_the_previous_set() {
        let pin = |n: u32| {
            let mut bytes = [0; 32];
            bytes[..4].copy_from_slice(&n.to_be_bytes());
            crate::SpkiSha256::from_bytes(bytes)
        };
        let shared = SharedPeerPins::empty();
        shared.replace((0..2048).rev().map(pin)).unwrap();
        let active = shared.snapshot();
        assert_eq!(active.len(), 2048);
        assert!(active.contains(pin(0)) && active.contains(pin(2047)));
        assert!(!active.contains(pin(2048)));
        let excessive = ApprovedPeerPins::new((0..2049).map(pin)).unwrap();
        for result in [
            shared.replace((0..2049).map(pin)),
            shared.replace_approved(excessive.clone()),
            SharedPeerPins::new(excessive).map(drop),
        ] {
            assert!(matches!(
                result,
                Err(PeerTransportError::TooManyPeerPins {
                    observed: 2049,
                    maximum: 2048
                })
            ));
            assert_eq!(shared.snapshot(), active);
        }
    }

    #[test]
    fn dynamic_pin_snapshots_are_bounded_and_fail_closed() {
        let first = crate::SpkiSha256::from_bytes([1; 32]);
        let second = crate::SpkiSha256::from_bytes([2; 32]);
        let approved = ApprovedPeerPins::new([first, second]).unwrap();
        let shared = SharedPeerPins::new(approved).unwrap();
        let initial = shared.snapshot();
        assert_eq!(initial.len(), 2);
        assert!(initial.contains(first));
        assert_eq!(initial.revision(), 0);

        shared.replace(std::iter::empty()).unwrap();
        let revoked = shared.snapshot();
        assert!(revoked.is_empty());
        assert!(!revoked.contains(first));
        assert_eq!(revoked.revision(), 1);

        shared
            .replace_approved(ApprovedPeerPins::default())
            .unwrap();
        assert!(shared.snapshot().is_empty());
        assert_eq!(shared.snapshot().len(), 0);

        let too_many = (0..=MAX_DYNAMIC_PEER_PINS)
            .map(|value| crate::SpkiSha256::from_bytes([value as u8; 32]));
        assert!(matches!(
            shared.replace(too_many),
            Err(PeerTransportError::TooManyPeerPins { .. })
        ));
        assert!(shared.snapshot().is_empty());
    }

    fn dial_pool(max_destinations: usize) -> PeerPool {
        PeerPool::new(
            PeerTransportLimits {
                max_destinations,
                ..PeerTransportLimits::default()
            },
            CancellationToken::new(),
            &PeerPoolShared::new(),
            Arc::new(Semaphore::new(4)),
            Arc::default(),
            choice::Choices::new(&[choice::Dialer::Quic], &PeerTransportLimits::default()),
        )
    }

    fn checkout(
        pool: &mut PeerPool,
        destination: &PeerDestination,
    ) -> oneshot::Receiver<Result<Checkout, PeerTransportError>> {
        let (reply, answer) = oneshot::channel();
        pool.handle(PoolCommand::Checkout {
            destination: destination.clone(),
            spread: false,
            pins: SharedPeerPins::empty().snapshot(),
            local_identity: None,
            reply,
        });
        answer
    }

    /// The dial turn a checkout was answered with, when it was.
    fn granted_turn(
        answer: &mut oneshot::Receiver<Result<Checkout, PeerTransportError>>,
    ) -> Option<DialTurn> {
        match answer.try_recv() {
            Ok(Ok(Checkout::Dial { previous, turn, .. })) => {
                assert!(previous.is_none());
                Some(turn)
            }
            Ok(Ok(Checkout::Reuse { .. })) => panic!("nothing is pooled in this fixture"),
            Ok(Err(error)) => panic!("checkout refused: {error:?}"),
            Err(_) => None,
        }
    }

    /// Let the pool observe one ended dial turn, as its task does.
    async fn observe_ended_turn(pool: &mut PeerPool) {
        let (destination, outcome) = timeout(Duration::from_secs(5), pool.turn_ended())
            .await
            .expect("a dial turn ended");
        pool.finish_turn(destination, outcome);
    }

    fn assert_active_dials(pool: &PeerPool, expected: usize) {
        assert_eq!(pool.active_dials, expected);
        assert_eq!(
            pool.dials
                .values()
                .filter(|s| matches!(s, DialSlot::Dialing { .. }))
                .count(),
            expected
        );
    }

    #[tokio::test]
    async fn dial_pool_reuses_cancelled_holes_beyond_an_inline_bitmap() {
        const GAPS: &[usize] = &[
            0, 1, 31, 63, 64, 65, 127, 447, 448, 511, 512, 513, 1023, 1024, 1025, 2047, 2048, 2049,
        ];
        let mut pool = dial_pool(4096);
        pool.limits.max_connections = 4096;
        pool.limits.max_streams_per_connection = 2;
        let base = PeerDestination::new("127.0.0.1:32".parse().unwrap(), "peer.test");
        let mut requested = base.clone().on_link(usize::MAX);
        let original = requested.clone();
        let name = requested.server_name.as_ptr();
        let mut owners = Vec::new();
        for index in 0..=2050 {
            if GAPS.contains(&index) {
                assert_eq!(pool.choose_link(&mut requested), Some(index));
            }
            let key = base.clone().on_link(index);
            owners.push(granted_turn(&mut checkout(&mut pool, &key)));
            assert!(owners[index].is_some());
        }
        // Very high link numbers must not choose the size of a temporary table.
        let _sparse = granted_turn(&mut checkout(&mut pool, &requested)).unwrap();
        // Other peers may be using exactly the link numbers we retire.
        let same_address = PeerDestination::new(base.address, "other.test").on_link(2048);
        let same_name =
            PeerDestination::new("127.0.0.1:33".parse().unwrap(), "peer.test").on_link(2049);
        let _other_name = granted_turn(&mut checkout(&mut pool, &same_address)).unwrap();
        let _other_address = granted_turn(&mut checkout(&mut pool, &same_name)).unwrap();
        for &gap in GAPS {
            drop(owners[gap].take().unwrap());
            observe_ended_turn(&mut pool).await;
            assert_eq!(pool.choose_link(&mut requested), Some(gap));
            assert_eq!(requested, original);
            assert_eq!(requested.server_name.as_ptr(), name);
            pool.limits.max_connections = pool.dials.len();
            assert_eq!(pool.choose_link(&mut requested), (gap == 0).then_some(0));
            pool.limits.max_connections = 4096;
            let key = base.clone().on_link(gap);
            owners[gap] = Some(granted_turn(&mut checkout(&mut pool, &key)).unwrap());
            assert_active_dials(&pool, owners.len() + 3);
        }
    }

    #[tokio::test]
    async fn dial_pool_ready_primary_and_secondary_regrants_take_turns() {
        const DEPTH: usize = 12;
        let mut pool = dial_pool(2);
        let dst = PeerDestination::new("127.0.0.1:25".parse().unwrap(), "peer.test");
        let mut owners = Vec::new();
        let mut lines = [
            std::collections::VecDeque::new(),
            std::collections::VecDeque::new(),
        ];
        for (index, line) in lines.iter_mut().enumerate() {
            let to = dst.clone().on_link(index);
            owners.push(granted_turn(&mut checkout(&mut pool, &to)).unwrap());
            for _ in 0..DEPTH {
                line.push_back(checkout(&mut pool, &to));
            }
        }
        // Every regrant is abandoned immediately, so both classes always
        // have a ready completion until the final pair is processed.
        drop(owners);
        let mut last = None;
        for _ in 0..2 * (DEPTH + 1) {
            let (to, outcome) = timeout(Duration::from_secs(5), pool.turn_ended())
                .await
                .unwrap();
            assert!(outcome.is_none());
            let link = to.link;
            assert_ne!(last, Some(link), "another ready link class was skipped");
            last = Some(link);
            pool.finish_turn(to, outcome);
            if let Some(mut follower) = lines[link].pop_front() {
                drop(granted_turn(&mut follower).expect("wrong waiter advanced"));
            }
        }
        assert!(lines.iter().all(|line| line.is_empty()));
        assert!(pool.dials.is_empty());
        assert_active_dials(&pool, 0);
    }

    #[tokio::test]
    async fn dial_pool_nonzero_uses_the_refreshed_primary_count() {
        let mut pool = dial_pool(8);
        pool.limits.max_connections = 8;
        pool.limits.max_streams_per_connection = 8;
        let key = PeerDestination::new("127.0.0.1:31".parse().unwrap(), "peer.test");
        let mut secondary = key.clone().on_link(1);
        let owner = granted_turn(&mut checkout(&mut pool, &key)).unwrap();
        let mut line = (0..6)
            .map(|_| checkout(&mut pool, &key))
            .collect::<Vec<_>>();
        assert_eq!(pool.choose_link(&mut secondary), Some(1));
        drop(line.remove(2));
        assert_eq!(pool.choose_link(&mut secondary), Some(0));
        assert_eq!(secondary.link, 1);
        drop(line);
        drop(owner);
        observe_ended_turn(&mut pool).await;
        assert!(pool.dials.is_empty());
    }

    #[tokio::test]
    async fn dial_pool_nonzero_lookup_preserves_input_and_skips_other_primaries() {
        let mut pool = dial_pool(256);
        for port in 1..=128 {
            let key = PeerDestination::new(
                std::net::SocketAddr::from(([127, 0, 0, 1], port)),
                "peer.test",
            );
            pool.dials.insert(key, DialSlot::Idle);
        }
        for port in [1, 127, 129] {
            let mut requested = PeerDestination::new(
                std::net::SocketAddr::from(([127, 0, 0, 1], port)),
                "peer.test",
            )
            .on_link(13);
            let original = requested.clone();
            let name = requested.server_name.as_ptr();
            steps::take();
            assert_eq!(pool.choose_link(&mut requested), Some(0));
            let (comparisons, _) = steps::take();
            assert_eq!(comparisons, 0);
            assert_eq!(requested, original);
            assert_eq!(requested.server_name.as_ptr(), name);
        }
    }

    #[tokio::test]
    async fn dial_pool_scans_secondary_links_without_losing_pending_turns() {
        let mut pool = dial_pool(16);
        pool.limits.max_streams_per_connection = 8;
        pool.limits.max_connections = 16;
        let mut primary = PeerDestination::new("127.0.0.1:14".parse().unwrap(), "peer.test");
        let mut extra = primary.clone().on_link(1);
        let mut unrelated = PeerDestination::new("127.0.0.1:15".parse().unwrap(), "other.test");
        let stale = unrelated.clone().on_link(2);
        let active = unrelated.clone().on_link(3);
        pool.dials.insert(primary.clone(), DialSlot::Idle);
        pool.dials.insert(extra.clone(), DialSlot::Idle);
        pool.dials.insert(stale.clone(), DialSlot::Idle);
        let owner = granted_turn(&mut checkout(&mut pool, &active)).unwrap();
        let mut follower = checkout(&mut pool, &active);
        assert_eq!(pool.dials.len(), 4);
        assert_eq!(pool.choose_link(&mut primary), Some(0));
        assert!(pool.dials.get(&extra).is_none());
        assert!(pool.dials.get(&stale).is_none());
        assert_eq!(pool.dials.len(), 2);
        assert_eq!(pool.used(&active), 2);
        // A nonzero requested link must still see the actual primary,
        // and a missing primary must leave its surviving sibling usable.
        assert_eq!(pool.choose_link(&mut extra), Some(0));
        assert_eq!(pool.choose_link(&mut unrelated), Some(3));
        drop(owner);
        observe_ended_turn(&mut pool).await;
        assert_eq!(pool.dials.secondary.len(), 1);
        assert_eq!(pool.used(&active), 1);
        let turn = granted_turn(&mut follower).expect("secondary waiter");
        drop(turn);
        observe_ended_turn(&mut pool).await;
        assert!(pool.dials.secondary.is_empty());
        assert_eq!(pool.dials.len(), 1);
        assert_eq!(pool.choose_link(&mut unrelated), Some(0));
        assert_active_dials(&pool, 0);
    }

    #[tokio::test]
    async fn dial_pool_counts_regrants_beside_other_destinations() {
        let mut pool = dial_pool(4);
        let a = PeerDestination::new("127.0.0.1:1".parse().unwrap(), "peer.test");
        let b = PeerDestination::new("127.0.0.1:2".parse().unwrap(), "peer.test");
        let idle = PeerDestination::new("127.0.0.1:3".parse().unwrap(), "peer.test");
        pool.dials.insert(idle, DialSlot::Idle);
        assert_active_dials(&pool, 0);
        let turn = granted_turn(&mut checkout(&mut pool, &a)).unwrap();
        let other = granted_turn(&mut checkout(&mut pool, &b)).unwrap();
        drop(checkout(&mut pool, &a));
        let mut replacement = checkout(&mut pool, &a);
        assert_active_dials(&pool, 2);
        drop(turn);
        observe_ended_turn(&mut pool).await;
        let successor = granted_turn(&mut replacement).unwrap();
        assert_active_dials(&pool, 2);
        drop(other);
        observe_ended_turn(&mut pool).await;
        assert_active_dials(&pool, 1);
        drop(successor);
        observe_ended_turn(&mut pool).await;
        assert_active_dials(&pool, 0);
        assert_eq!(pool.dials.len(), 1);
    }

    #[tokio::test]
    async fn dial_pool_shutdown_keeps_outstanding_turns_observable() {
        let mut pool = dial_pool(2);
        let to = PeerDestination::new("127.0.0.1:1".parse().unwrap(), "peer.test");
        let turn = granted_turn(&mut checkout(&mut pool, &to)).unwrap();
        drop(checkout(&mut pool, &to));
        let (reply, mut ack) = oneshot::channel();
        pool.handle(PoolCommand::BeginShutdown { reply });
        assert!(ack.try_recv().unwrap().is_empty());
        assert!(pool.cancel.is_cancelled());
        let (reply, mut ack) = oneshot::channel();
        pool.handle(PoolCommand::Clear { reply });
        ack.try_recv().unwrap();
        assert_active_dials(&pool, 1);
        drop(turn);
        observe_ended_turn(&mut pool).await;
        assert_active_dials(&pool, 0);
        assert!(pool.dials.is_empty());
    }

    #[tokio::test]
    async fn dial_pool_actor_rearms_when_an_idle_command_grants_a_turn() {
        timeout(Duration::from_secs(5), async {
            let (tx, rx) = mpsc::channel(4);
            let actor = tokio::spawn(run_peer_pool(rx, dial_pool(1)));
            for port in 1..=16 {
                let (reply, answer) = oneshot::channel();
                assert!(
                    tx.send(PoolCommand::Checkout {
                        destination: PeerDestination::new(
                            std::net::SocketAddr::from(([127, 0, 0, 1], port)),
                            "peer.test"
                        ),
                        spread: false,
                        pins: SharedPeerPins::empty().snapshot(),
                        local_identity: None,
                        reply,
                    })
                    .await
                    .is_ok()
                );
                let Ok(Ok(Checkout::Dial { turn, .. })) = answer.await else {
                    panic!("ended turn must be processed before the next checkout");
                };
                drop(turn);
            }
            drop(tx);
            actor.await.unwrap();
        })
        .await
        .expect("actor stranded a turn after an idle poll");
    }

    #[tokio::test]
    async fn dial_pool_releases_an_abandoned_turn_before_enforcing_saturation() {
        let destination = PeerDestination::new("127.0.0.1:1".parse().unwrap(), "peer.test");
        let other = PeerDestination::new("127.0.0.1:2".parse().unwrap(), "peer.test");
        let mut pool = dial_pool(1);
        let mut first = checkout(&mut pool, &destination);
        let abandoned = granted_turn(&mut first).expect("the first checkout dials");
        // The destination being dialed is accounted against the pool bound.
        assert!(matches!(
            checkout(&mut pool, &other).try_recv(),
            Ok(Err(PeerTransportError::Capacity))
        ));

        // A creator that is cancelled mid-dial drops its turn.  The pool
        // retires that slot, so the same destination dials afresh ...
        drop(abandoned);
        observe_ended_turn(&mut pool).await;
        assert!(pool.dials.is_empty());
        let mut replacement = checkout(&mut pool, &destination);
        let replacement_turn = granted_turn(&mut replacement).expect("a fresh dial turn");
        // ... while other destinations remain bounded by the live one.
        assert!(matches!(
            checkout(&mut pool, &other).try_recv(),
            Ok(Err(PeerTransportError::Capacity))
        ));
        drop(replacement_turn);
        observe_ended_turn(&mut pool).await;
        let mut admitted = checkout(&mut pool, &other);
        assert!(granted_turn(&mut admitted).is_some());
    }

    #[tokio::test]
    async fn dial_pool_bounds_cancelled_retries_and_keeps_live_callers_in_order() {
        let destination = PeerDestination::new("127.0.0.1:1".parse().unwrap(), "peer.test");
        let mut pool = dial_pool(4);
        let mut first = checkout(&mut pool, &destination);
        let held = granted_turn(&mut first).unwrap();
        let mut second = checkout(&mut pool, &destination);
        // Retain one live member on either side of each cancelled burst.
        // This defeats pruning from just the front or just the back.
        let mut newest = None;
        for _ in 0..256 {
            let stale = (0..128)
                .map(|_| checkout(&mut pool, &destination))
                .collect::<Vec<_>>();
            let tail = checkout(&mut pool, &destination);
            drop(stale);
            newest = Some(tail);
        }
        let mut third = newest.unwrap();
        let Some(DialSlot::Dialing { waiters, .. }) = pool.dials.get(&destination) else {
            panic!("one dial should still be in progress")
        };
        assert!(
            waiters.len() <= 256,
            "{} entries retained for two callers",
            waiters.len()
        );
        assert!(
            waiters.capacity() <= 512,
            "unbounded queue capacity {}",
            waiters.capacity()
        );
        drop(held);
        observe_ended_turn(&mut pool).await;
        let active = granted_turn(&mut second).expect("first live checkout gets the next turn");
        assert!(granted_turn(&mut third).is_none());
        drop(active);
        observe_ended_turn(&mut pool).await;
        let tail = granted_turn(&mut third).unwrap();
        drop(tail);
        observe_ended_turn(&mut pool).await;
        assert!(pool.dials.is_empty());
    }

    #[tokio::test]
    async fn dial_pool_ignores_cancelled_middle_waiters_before_spreading() {
        let destination = PeerDestination::new("127.0.0.1:1".parse().unwrap(), "peer.test");
        let mut pool = dial_pool(4);
        pool.limits.max_streams_per_connection = 8;
        pool.limits.max_connections = 4;
        let mut lead = checkout(&mut pool, &destination);
        let owner = granted_turn(&mut lead).unwrap();
        let mut first = checkout(&mut pool, &destination);
        let gone = (0..4)
            .map(|_| checkout(&mut pool, &destination))
            .collect::<Vec<_>>();
        let mut last = checkout(&mut pool, &destination);
        drop(gone);
        assert_eq!(pool.dials.len(), 1);
        let (reply, mut spread) = oneshot::channel();
        pool.handle(PoolCommand::Checkout {
            destination: destination.clone(),
            spread: true,
            pins: SharedPeerPins::empty().snapshot(),
            local_identity: None,
            reply,
        });
        assert_eq!(
            pool.dials.len(),
            1,
            "closed checkouts triggered a needless new dial"
        );
        assert!(matches!(
            spread.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert!(matches!(
            pool.dials.get(&destination),
            Some(DialSlot::Dialing { changed: None, .. })
        ));
        drop(owner);
        for receiver in [&mut first, &mut last, &mut spread] {
            observe_ended_turn(&mut pool).await;
            drop(granted_turn(receiver).expect("live callers must retain their order"));
        }
        observe_ended_turn(&mut pool).await;
        assert!(pool.dials.is_empty());
    }

    #[tokio::test]
    async fn dial_pool_first_caller_skips_the_wait_queue() {
        let to = PeerDestination::new("127.0.0.1:1".parse().unwrap(), "peer.test");
        let mut pool = dial_pool(4);
        let mut first = checkout(&mut pool, &to);
        let turn = granted_turn(&mut first).unwrap();
        let Some(DialSlot::Dialing { waiters, .. }) = pool.dials.get(&to) else {
            panic!("missing dial")
        };
        assert_eq!(
            waiters.capacity(),
            0,
            "a lone caller reserved waiting positions"
        );
        let mut next = checkout(&mut pool, &to);
        drop(turn);
        observe_ended_turn(&mut pool).await;
        drop(granted_turn(&mut next).unwrap());
        observe_ended_turn(&mut pool).await;
        assert!(pool.dials.is_empty());
    }

    #[tokio::test]
    async fn dial_pool_cancelled_checkout_preserves_an_existing_idle_slot() {
        let to = PeerDestination::new("127.0.0.1:1".parse().unwrap(), "peer.test");
        let mut pool = dial_pool(1);
        pool.dials.insert(to.clone(), DialSlot::Idle);
        let (reply, answer) = oneshot::channel();
        drop(answer);
        pool.handle(PoolCommand::Checkout {
            destination: to.clone(),
            spread: false,
            pins: SharedPeerPins::empty().snapshot(),
            local_identity: None,
            reply,
        });
        assert!(matches!(pool.dials.get(&to), Some(DialSlot::Idle)));
        assert_eq!(pool.permits_taken(), 1);
    }

    #[test]
    fn dial_pool_moves_the_destination_name_when_spreading() {
        let to = PeerDestination::new("127.0.0.1:1".parse().unwrap(), "peer.test");
        let bytes = to.server_name.as_ptr();
        let chosen = to.on_link(2);
        assert_eq!(chosen.server_name.as_ptr(), bytes);
        assert_eq!(chosen.link, 2);
    }

    #[tokio::test]
    async fn dial_pool_rechecks_a_full_line_after_a_middle_waiter_cancels() {
        let to = PeerDestination::new("127.0.0.1:1".parse().unwrap(), "peer.test");
        let mut pool = dial_pool(4);
        pool.limits.max_streams_per_connection = 8;
        let mut first = checkout(&mut pool, &to);
        let owner = granted_turn(&mut first).unwrap();
        let mut pending = (0..6).map(|_| checkout(&mut pool, &to)).collect::<Vec<_>>();
        pool.prepare_links(&to);
        let Some(DialSlot::Dialing {
            changed: Some(flag),
            ..
        }) = pool.dials.get(&to)
        else {
            panic!("full row was not watched")
        };
        let signal = Arc::clone(flag);
        assert!(!signal.dirty.load(Ordering::Acquire));
        let references = Arc::strong_count(&signal);
        for _ in 0..64 {
            pool.prepare_links(&to);
            assert_eq!(pool.used(&to), 7);
        }
        assert_eq!(references, Arc::strong_count(&signal));
        drop(pending.remove(3));
        assert!(signal.dirty.load(Ordering::Acquire));
        pool.prepare_links(&to);
        assert_eq!(pool.used(&to), 6);
        assert_eq!(pool.link_with_room(&to), Some(0));
        assert!(signal.dirty.load(Ordering::Acquire));

        // Plain checkouts that enter after monitoring began must also
        // invalidate the cached occupancy, even before they are polled.
        let more = checkout(&mut pool, &to);
        assert!(signal.dirty.load(Ordering::Acquire));
        pool.prepare_links(&to);
        assert!(!signal.dirty.load(Ordering::Acquire));
        drop(more);
        assert!(signal.dirty.load(Ordering::Acquire));
        pool.prepare_links(&to);
        assert_eq!(pool.used(&to), 6);
        drop(pending);
        drop(owner);
        observe_ended_turn(&mut pool).await;
        assert!(pool.dials.is_empty());
    }

    #[tokio::test]
    async fn full_dial_recycles_cancelled_positions_and_preserves_grant_order() {
        let to = PeerDestination::new("127.0.0.1:1".parse().unwrap(), "peer.test");
        let mut pool = dial_pool(1);
        pool.limits.max_connections = 1;
        pool.limits.max_streams_per_connection = 8;
        let mut first = checkout(&mut pool, &to);
        let owner = granted_turn(&mut first).unwrap();
        let mut line = (0..6)
            .map(|_| checkout(&mut pool, &to))
            .collect::<std::collections::VecDeque<_>>();
        let spread = |pool: &mut PeerPool| {
            let (reply, answer) = oneshot::channel();
            pool.handle(PoolCommand::Checkout {
                destination: to.clone(),
                spread: true,
                pins: SharedPeerPins::empty().snapshot(),
                local_identity: None,
                reply,
            });
            answer
        };
        // Exercise both a cached full line and queues with a freshly
        // inserted, as yet unobserved caller. Rotate past the ring end.
        for (i, pos) in [0, 0, 0, 5, 5, 5, 3, 3, 3, 1, 1, 4, 4, 2, 5, 1, 0]
            .into_iter()
            .cycle()
            .take(4096)
            .enumerate()
        {
            if i % 11 == 0 {
                assert!(matches!(
                    spread(&mut pool).try_recv(),
                    Ok(Err(PeerTransportError::Capacity))
                ));
            }
            drop(line.remove(pos).unwrap());
            let mut answer = spread(&mut pool);
            assert!(matches!(
                answer.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            line.push_back(answer);
            assert_eq!(pool.used(&to), 7);
            assert_eq!(pool.dials.len(), 1);
        }
        // Plain checkouts can exceed the spreading threshold. A single
        // cancelled position must not accidentally admit an eighth call.
        line.push_back(checkout(&mut pool, &to));
        drop(line.remove(3).unwrap());
        assert!(matches!(
            spread(&mut pool).try_recv(),
            Ok(Err(PeerTransportError::Capacity))
        ));
        drop(line.remove(0).unwrap());
        let mut answer = spread(&mut pool);
        assert!(matches!(
            answer.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        line.push_back(answer);
        drop(owner);
        for mut answer in line {
            observe_ended_turn(&mut pool).await;
            drop(granted_turn(&mut answer).expect("surviving calls retain arrival order"));
        }
        observe_ended_turn(&mut pool).await;
        assert!(pool.dials.is_empty());
    }

    #[tokio::test]
    async fn a_late_close_is_observed_when_registration_used_the_last_task_budget() {
        async fn exhaust_budget() {
            for _ in 0..4096 {
                if !tokio::task::coop::has_budget_remaining() {
                    return;
                }
                tokio::task::consume_budget().await;
            }
            panic!("a spawned task should have a finite cooperative budget");
        }
        // A spawned task has a real scheduler budget even if the test
        // itself is driven by an unconstrained block_on.
        tokio::spawn(async {
            let to = PeerDestination::new("127.0.0.1:1".parse().unwrap(), "peer.test");
            let mut pool = dial_pool(1);
            pool.limits.max_connections = 1;
            pool.limits.max_streams_per_connection = 8;
            let mut first = checkout(&mut pool, &to);
            let owner = granted_turn(&mut first).unwrap();
            let mut line = (0..6).map(|_| checkout(&mut pool, &to)).collect::<Vec<_>>();
            exhaust_budget().await;
            pool.prepare_links(&to);
            // Flush any deferred wake caused by an exhausted budget. The
            // next clean observation must still hear a later cancellation.
            tokio::task::yield_now().await;
            pool.prepare_links(&to);
            let Some(DialSlot::Dialing {
                changed: Some(changed),
                ..
            }) = pool.dials.get(&to)
            else {
                panic!("the full line needs a close watcher");
            };
            let observed = Arc::clone(changed);
            assert!(!observed.dirty.load(Ordering::Acquire));
            drop(line.remove(3));
            assert!(observed.dirty.load(Ordering::Acquire));
            pool.prepare_links(&to);
            assert_eq!(pool.link_with_room(&to), Some(0));
            // Repeat for an arrival after the first observation, rather
            // than a caller in the initial group.
            exhaust_budget().await;
            let addition = checkout(&mut pool, &to);
            tokio::task::yield_now().await;
            pool.prepare_links(&to);
            assert!(!observed.dirty.load(Ordering::Acquire));
            assert_eq!(pool.link_with_room(&to), None);
            drop(addition);
            assert!(observed.dirty.load(Ordering::Acquire));
            pool.prepare_links(&to);
            assert_eq!(pool.link_with_room(&to), Some(0));
            drop(owner);
            for mut receiver in line {
                observe_ended_turn(&mut pool).await;
                drop(granted_turn(&mut receiver).expect("live callers must retain FIFO order"));
            }
            observe_ended_turn(&mut pool).await;
            assert!(pool.dials.is_empty());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn a_full_dial_watches_every_new_arrival_after_compaction() {
        let to = PeerDestination::new("127.0.0.1:1".parse().unwrap(), "peer.test");
        for cancelled in 0..3 {
            let mut pool = dial_pool(1);
            pool.limits.max_connections = 1;
            pool.limits.max_streams_per_connection = 8;
            let mut first = checkout(&mut pool, &to);
            let owner = granted_turn(&mut first).unwrap();
            let mut old = (0..6).map(|_| checkout(&mut pool, &to)).collect::<Vec<_>>();
            pool.prepare_links(&to);
            assert_eq!(pool.link_with_room(&to), None);
            // Internal holes survive trimming at the ends. Three arrivals
            // then force a stable compaction before the next full check.
            for i in [4, 2, 1] {
                drop(old.remove(i));
            }
            let mut added = (0..3).map(|_| checkout(&mut pool, &to)).collect::<Vec<_>>();
            pool.prepare_links(&to);
            assert_eq!(pool.link_with_room(&to), None);
            // A watcher installed only on the last addition misses this
            // cancellation for either of the two earlier arrivals.
            drop(added.remove(cancelled));
            pool.prepare_links(&to);
            assert_eq!(pool.link_with_room(&to), Some(0));
            drop(owner);
            for mut receiver in old.into_iter().chain(added) {
                observe_ended_turn(&mut pool).await;
                drop(granted_turn(&mut receiver).unwrap());
            }
            observe_ended_turn(&mut pool).await;
            assert!(pool.dials.is_empty());
        }
    }

    #[tokio::test]
    async fn dial_pool_grants_one_turn_per_destination_in_arrival_order() {
        let destination = PeerDestination::new("127.0.0.1:1".parse().unwrap(), "peer.test");
        let mut pool = dial_pool(4);
        let mut first = checkout(&mut pool, &destination);
        let mut second = checkout(&mut pool, &destination);
        let third = checkout(&mut pool, &destination);
        let mut fourth = checkout(&mut pool, &destination);
        let first_turn = granted_turn(&mut first).expect("the first checkout dials");
        // At most one dial per destination: the others wait for it.
        assert!(granted_turn(&mut second).is_none());
        assert!(granted_turn(&mut fourth).is_none());
        assert_eq!(pool.dials.len(), 1);

        // The first dial fails: the next waiter, and only it, dials.
        drop(first_turn);
        observe_ended_turn(&mut pool).await;
        let second_turn = granted_turn(&mut second).expect("the second checkout dials next");
        assert!(granted_turn(&mut fourth).is_none());

        // A waiter that stopped waiting is passed over.
        drop(third);
        drop(second_turn);
        observe_ended_turn(&mut pool).await;
        let fourth_turn = granted_turn(&mut fourth).expect("the fourth checkout dials last");

        // The last turn fails with nobody waiting: the slot is released.
        drop(fourth_turn);
        observe_ended_turn(&mut pool).await;
        assert!(pool.dials.is_empty());
    }

    /// The counters of one pooled connection and its idle eviction, with no
    /// stream out, for the E1-23 claim/checkout races.
    pub(super) fn idle_eviction_fixture(idle_timeout: Duration) -> ConnectionIdleEviction {
        ConnectionIdleEviction {
            rotation_budget: Arc::default(),
            reap: Arc::default(),
            uses: Arc::new(AtomicU64::new(0)),
            handles: Arc::new(AtomicUsize::new(0)),
            stream_permits: Arc::new(Semaphore::new(4)),
            max_streams: 4,
            idle_timeout,
            phase: Arc::new(ClientConnectionEvents::default()),
        }
    }

    /// A use made early in an idle period is noticed at the next sample,
    /// not at the end of the period: the connection is evicted between one
    /// and one and a quarter idle timeouts after its last use, wherever in
    /// the sampling schedule that use fell.
    #[tokio::test]
    async fn idle_eviction_follows_the_last_use_by_at_most_a_quarter_more() {
        let idle = Duration::from_secs(60);
        for tenths in 0..=30_u32 {
            let eviction = idle_eviction_fixture(idle);
            let start = Instant::now();
            let last_use = start + idle * tenths / 10 + Duration::from_millis(1);
            let mut used = false;
            let mut mark = None;
            let mut now = start;
            let claimed_at = loop {
                if !used && now >= last_use {
                    assert!(record_connection_use(&eviction.uses));
                    used = true;
                }
                if eviction.claim_if_idle(&mut mark, now) {
                    break now;
                }
                let next = eviction.next_sample(mark, now);
                assert!(next > now, "the sampling schedule stalled");
                // A use between two samples happens before the later one.
                now = next;
                assert!(now < start + idle * 10, "never evicted");
            };
            if used {
                let after = claimed_at.duration_since(last_use);
                assert!(
                    after >= idle - Duration::from_millis(1) && after <= idle * 5 / 4,
                    "use at {tenths}/10 idle: evicted {after:?} after the last use"
                );
            }
        }
    }

    /// A checkout served after idle eviction has claimed the connection --
    /// between the claim and the close that follows it -- is told the
    /// connection is unusable, so the pool dials a replacement instead of
    /// handing out a connection that is about to close.
    #[tokio::test]
    async fn checkout_after_an_idle_claim_finds_the_connection_unusable() {
        let idle = Duration::from_secs(60);
        let eviction = idle_eviction_fixture(idle);
        let start = Instant::now();
        let mut mark = None;
        assert!(!eviction.claim_if_idle(&mut mark, start));
        assert!(!eviction.claim_if_idle(&mut mark, start + idle / 2));
        assert!(eviction.claim_if_idle(&mut mark, start + idle));
        assert!(
            ConnectionHandleLease::checkout(&eviction.uses, &eviction.handles).is_none(),
            "a claimed connection was handed out"
        );
        assert_eq!(eviction.handles.load(Ordering::Acquire), 0);
    }

    #[test]
    fn a_single_handle_only_shares_its_lease_on_clone() {
        let handles = Arc::new(AtomicUsize::new(0));
        let first = ConnectionHandleLease::hold(&handles);
        let second = ConnectionHandleLease::hold(&handles);
        assert!(first.shared.get().is_none());
        assert_eq!(handles.load(Ordering::Acquire), 2);
        let alias = first.clone();
        let another = alias.clone();
        assert_eq!(handles.load(Ordering::Acquire), 2);
        drop((alias, first));
        assert_eq!(handles.load(Ordering::Acquire), 2);
        drop(second);
        assert_eq!(handles.load(Ordering::Acquire), 1);
        drop(another);
        assert_eq!(handles.load(Ordering::Acquire), 0);
    }

    #[test]
    fn simultaneous_first_clones_and_final_drops_release_one_checkout() {
        let handles = Arc::new(AtomicUsize::new(0));
        let lease = ConnectionHandleLease::hold(&handles);
        let together = std::sync::Barrier::new(4);
        let readers = &lease;
        let copies = std::thread::scope(|threads| {
            let mut clones = Vec::new();
            for _ in 0..4 {
                clones.push(threads.spawn(|| {
                    together.wait();
                    readers.clone()
                }));
            }
            clones
                .into_iter()
                .map(|t| t.join().unwrap())
                .collect::<Vec<_>>()
        });
        drop(lease);
        assert_eq!(handles.load(Ordering::Acquire), 1);
        std::thread::scope(|threads| {
            for copy in copies {
                let together = &together;
                threads.spawn(move || {
                    together.wait();
                    drop(copy);
                });
            }
        });
        assert_eq!(handles.load(Ordering::Acquire), 0);
    }

    /// A checkout served just before the idle period ends counts as a use:
    /// the pending claim loses, and the connection is not claimed again
    /// before a whole new idle period has passed since it was seen unused.
    #[tokio::test]
    async fn checkout_before_an_idle_claim_restarts_the_idle_period() {
        let idle = Duration::from_secs(60);
        let eviction = idle_eviction_fixture(idle);
        let start = Instant::now();
        let mut mark = None;
        assert!(!eviction.claim_if_idle(&mut mark, start));
        let lease = ConnectionHandleLease::checkout(&eviction.uses, &eviction.handles)
            .expect("an unclaimed connection is handed out");
        // The handle is dropped at once, without an open: the checkout
        // alone must have restarted the idle period.
        drop(lease);
        assert!(
            !eviction.claim_if_idle(&mut mark, start + idle),
            "a connection checked out during the idle period was claimed"
        );
        assert!(!eviction.claim_if_idle(&mut mark, start + idle + idle / 2));
        assert!(eviction.claim_if_idle(&mut mark, start + idle * 2));
    }

    /// A handle held for many idle periods without an open keeps its
    /// connection: it is never claimed under its holder, and an open on it
    /// is still admitted.  Once the last clone is dropped the idle period
    /// starts over.
    #[tokio::test]
    async fn held_handle_is_never_claimed_however_long_it_is_held() {
        let idle = Duration::from_secs(60);
        let eviction = idle_eviction_fixture(idle);
        let start = Instant::now();
        let mut mark = None;
        assert!(!eviction.claim_if_idle(&mut mark, start));
        let lease = ConnectionHandleLease::checkout(&eviction.uses, &eviction.handles)
            .expect("an unclaimed connection is handed out");
        let clone = lease.clone();
        for periods in 1..=5 {
            assert!(
                !eviction.claim_if_idle(&mut mark, start + idle * periods),
                "a held connection was claimed after {periods} idle periods"
            );
        }
        drop(lease);
        assert!(!eviction.claim_if_idle(&mut mark, start + idle * 6));
        assert!(
            record_connection_use(&eviction.uses),
            "open on a held handle"
        );
        drop(clone);
        assert_eq!(eviction.handles.load(Ordering::Acquire), 0);
        assert!(!eviction.claim_if_idle(&mut mark, start + idle * 7));
        assert!(!eviction.claim_if_idle(&mut mark, start + idle * 7 + idle / 2));
        assert!(eviction.claim_if_idle(&mut mark, start + idle * 8));
    }

    #[tokio::test]
    async fn checkout_deadline_is_absolute_and_cancellation_wakes_waiters() {
        let cancel = CancellationToken::new();
        let deadline = Instant::now() + Duration::from_millis(35);
        with_checkout_deadline(
            &cancel,
            deadline,
            tokio::time::sleep(Duration::from_millis(10)),
        )
        .await
        .unwrap();
        assert!(matches!(
            with_checkout_deadline(
                &cancel,
                deadline,
                tokio::time::sleep(Duration::from_millis(50)),
            )
            .await,
            Err(PeerTransportError::Timeout)
        ));

        cancel.cancel();
        assert!(matches!(
            with_checkout_deadline(
                &cancel,
                Instant::now() + Duration::from_secs(1),
                tokio::time::sleep(Duration::from_secs(1)),
            )
            .await,
            Err(PeerTransportError::Cancelled)
        ));
    }

    #[tokio::test]
    async fn cancelled_dial_creator_releases_its_pool_marker() {
        let mut pool = dial_pool(4);
        let destination = PeerDestination::new("127.0.0.1:1".parse().unwrap(), "peer.test");
        // A creator whose dial fails releases its turn by dropping it.
        let mut failed = checkout(&mut pool, &destination);
        drop(granted_turn(&mut failed).expect("a dial turn"));
        observe_ended_turn(&mut pool).await;
        assert!(pool.dials.is_empty());

        // A creator that is cancelled while it holds the turn never takes
        // its answer: the turn inside the unread answer is dropped with it.
        let dropped_destination = PeerDestination::new("127.0.0.1:2".parse().unwrap(), "peer.test");
        drop(checkout(&mut pool, &dropped_destination));
        assert_eq!(pool.dials.len(), 1);
        observe_ended_turn(&mut pool).await;
        assert!(pool.dials.is_empty());

        // A creator cancelled before the pool answered is never given one.
        let (reply, answer) = oneshot::channel();
        drop(answer);
        pool.handle(PoolCommand::Checkout {
            destination: dropped_destination,
            spread: false,
            pins: SharedPeerPins::empty().snapshot(),
            local_identity: None,
            reply,
        });
        assert!(pool.dials.is_empty());
    }

    #[tokio::test]
    async fn connection_supervisor_joins_once_and_answers_later_requests_at_once() {
        let (joins, requests) = mpsc::channel(CONNECTION_JOIN_QUEUE);
        let (finish_driver, driver_may_finish) = oneshot::channel::<()>();
        let driver = tokio::spawn(async move {
            let _ = driver_may_finish.await;
            Err(PeerTransportError::PolicyRejected)
        });
        let pin_watcher = tokio::spawn(async {});
        tokio::spawn(supervise_client_connection(requests, driver, pin_watcher));
        let deadline = Instant::now() + Duration::from_secs(5);
        let (reply, mut first) = oneshot::channel();
        assert!(joins.send(JoinRequest { deadline, reply }).await.is_ok());
        // A second caller is answered while the first is still joining.
        let (reply, second) = oneshot::channel();
        assert!(joins.send(JoinRequest { deadline, reply }).await.is_ok());
        assert!(matches!(
            timeout(Duration::from_secs(5), second).await,
            Ok(Ok(Ok(())))
        ));
        assert!(first.try_recv().is_err());

        // The first caller, and only it, gets the driver's own result.
        finish_driver.send(()).unwrap();
        assert!(matches!(
            timeout(Duration::from_secs(5), first).await,
            Ok(Ok(Err(PeerTransportError::PolicyRejected)))
        ));
        let (reply, third) = oneshot::channel();
        assert!(joins.send(JoinRequest { deadline, reply }).await.is_ok());
        assert!(matches!(
            timeout(Duration::from_secs(5), third).await,
            Ok(Ok(Ok(())))
        ));
    }

    #[tokio::test]
    async fn connection_supervisor_aborts_unjoined_tasks_when_the_connection_is_dropped() {
        let (joins, requests) = mpsc::channel::<JoinRequest>(CONNECTION_JOIN_QUEUE);
        let (driver_alive, driver_gone) = oneshot::channel::<()>();
        let (watcher_alive, watcher_gone) = oneshot::channel::<()>();
        let driver = tokio::spawn(async move {
            let _alive = driver_alive;
            std::future::pending::<Result<(), PeerTransportError>>().await
        });
        let pin_watcher = tokio::spawn(async move {
            let _alive = watcher_alive;
            std::future::pending::<()>().await
        });
        tokio::spawn(supervise_client_connection(requests, driver, pin_watcher));

        drop(joins);
        assert!(matches!(
            timeout(Duration::from_secs(5), driver_gone).await,
            Ok(Err(_))
        ));
        assert!(matches!(
            timeout(Duration::from_secs(5), watcher_gone).await,
            Ok(Err(_))
        ));
    }

    #[tokio::test]
    async fn peer_shutdown_uses_one_shared_drain_deadline() {
        let mut tasks = JoinSet::new();
        tasks.spawn(async {
            tokio::time::sleep(Duration::from_secs(60)).await;
            Ok(())
        });
        let started = Instant::now();
        let mut first_error = None;
        let _ = drain_peer_tasks(
            &mut tasks,
            started + Duration::from_millis(25),
            true,
            &mut first_error,
            "test-drain",
        )
        .await;
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(tasks.is_empty());
        assert!(first_error.is_none());
    }

    #[test]
    fn planned_admission_gate_preserves_preboundary_and_rejects_postboundary() {
        let planned = PlannedDrainSignal::new();
        let preadmitted = planned.begin_admission();
        planned.close_admission();

        assert!(preadmitted);
        assert!(!planned.begin_admission());
    }

    #[test]
    fn planned_drain_phase_transition_table() {
        use PlannedDrainEvent::{BeginDrain, CloseAdmission};
        use PlannedDrainPhase::{AdmissionClosed, Draining, Serving};
        let deadline = Instant::now() + Duration::from_secs(30);
        let later = deadline + Duration::from_secs(1);
        assert_eq!(Serving.on_event(CloseAdmission), Ok(AdmissionClosed));
        assert_eq!(
            AdmissionClosed.on_event(BeginDrain(deadline)),
            Ok(Draining(deadline))
        );
        // The drain cannot begin before admission is closed, admission
        // cannot close twice, and a begun drain keeps its deadline.
        for (phase, event) in [
            (Serving, BeginDrain(deadline)),
            (AdmissionClosed, CloseAdmission),
            (Draining(deadline), CloseAdmission),
            (Draining(deadline), BeginDrain(later)),
        ] {
            assert_eq!(phase.on_event(event), Err(IllegalPlannedDrainEvent));
        }
    }

    #[tokio::test]
    async fn planned_drain_signal_publishes_the_deadline_with_the_drain() {
        let planned = PlannedDrainSignal::new();
        let deadline = Instant::now() + Duration::from_secs(30);
        assert_eq!(planned.draining_deadline(), None);
        assert_eq!(
            planned.on_event(PlannedDrainEvent::BeginDrain(deadline)),
            Err(IllegalPlannedDrainEvent)
        );
        assert!(planned.begin_admission() && !planned.is_draining());

        let observer = planned.clone();
        let observed = tokio::spawn(async move {
            observer.draining().await;
            observer.draining_deadline()
        });
        planned.close_admission();
        assert!(planned.admission_closed() && !planned.is_draining());
        planned.begin_drain(deadline);
        // Whoever observes the drain reads its deadline with it.
        assert_eq!(observed.await.unwrap(), Some(deadline));
        planned.begin_drain(deadline + Duration::from_secs(1));
        assert_eq!(planned.draining_deadline(), Some(deadline));
    }

    #[tokio::test(start_paused = true)]
    async fn checkout_race_deadline_returns_a_queued_grant_to_the_next_waiter() {
        let places = Arc::new(Semaphore::new(1));
        let held = places.clone().try_acquire_owned().unwrap();
        let end = Instant::now() + Duration::from_secs(1);
        let checkout = |deadline| {
            mesh_transport::flow::acquire_stream_before(
                &places,
                deadline,
                std::future::pending,
                || PeerTransportError::Capacity,
            )
        };
        let mut first = std::pin::pin!(checkout(end));
        let mut next = std::pin::pin!(checkout(end + Duration::from_secs(1)));
        assert!(futures_util::poll!(&mut first).is_pending());
        assert!(futures_util::poll!(&mut next).is_pending());
        // The semaphore assigns the place before the first task runs again.
        // The deadline is absolute, even if a timer and a grant are both ready.
        tokio::time::advance(Duration::from_secs(1)).await;
        drop(held);
        assert!(matches!(first.await, Err(PeerTransportError::Capacity)));
        let next = next.await.unwrap();
        assert_eq!(places.available_permits(), 0);
        drop(next);
        assert_eq!(places.available_permits(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn checkout_race_expired_dispatch_does_not_poll_the_sender_again() {
        let cancel = CancellationToken::new();
        let end = Instant::now() + Duration::from_secs(1);
        let polls = std::cell::Cell::new(0);
        let dispatch = std::future::poll_fn(|_| {
            polls.set(polls.get() + 1);
            if polls.get() == 1 {
                std::task::Poll::Pending
            } else {
                std::task::Poll::Ready(())
            }
        });
        let mut task = std::pin::pin!(with_checkout_deadline(&cancel, end, dispatch));
        assert!(futures_util::poll!(&mut task).is_pending());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(matches!(task.await, Err(PeerTransportError::Timeout)));
        assert_eq!(polls.get(), 1);
        let expired = with_checkout_deadline(&cancel, end, async {
            panic!("dispatched after expiration");
        });
        assert!(matches!(expired.await, Err(PeerTransportError::Timeout)));
    }

    #[tokio::test]
    async fn checkout_race_terminal_close_between_stop_and_grant_returns_one_place() {
        let places = Arc::new(Semaphore::new(2));
        let live = places.clone().try_acquire_owned().unwrap();
        let returning = places.clone().try_acquire_owned().unwrap();
        let local = CancellationToken::new();
        let ended = CancellationToken::new();
        let grant = mesh_transport::flow::acquire_stream_before(
            &places,
            Instant::now() + Duration::from_secs(5),
            || async {
                // The TCP driver signals its own end independently of local
                // cancellation. Inject that end just after the pending poll.
                let mut stopped = std::pin::pin!(ended.cancelled());
                assert!(futures_util::poll!(&mut stopped).is_pending());
                ended.cancel();
                drop(returning);
                std::future::pending::<PeerTransportError>().await
            },
            || PeerTransportError::Capacity,
        )
        .await;
        assert!(grant.is_ok());
        assert_eq!(places.available_permits(), 0);
        assert!(ended.is_cancelled() && !local.is_cancelled());
        assert!(matches!(
            after_stream_wait(
                ClientConnectionPhase::Live,
                &local,
                || ended.is_cancelled(),
                grant
            ),
            Err(PeerTransportError::Quic(_))
        ));
        assert_eq!(places.available_permits(), 1);
        drop(live);
        assert_eq!(places.available_permits(), 2);
    }

    #[tokio::test]
    async fn a_goaway_between_stop_and_grant_returns_only_the_queued_permit() {
        let permits = Arc::new(Semaphore::new(2));
        let held = permits.clone().try_acquire_owned().unwrap();
        let returning = permits.clone().try_acquire_owned().unwrap();
        let local = CancellationToken::new();
        let published = Arc::new(ClientConnectionEvents::default());
        let grant = mesh_transport::flow::acquire_stream_before(
            &permits,
            Instant::now() + Duration::from_secs(5),
            || async {
                // A different thread can deliver this announcement after
                // the stop check but before the next acquisition poll.
                drop(returning);
                publish_client_connection_event(&published, ClientConnectionEvent::RemoteGoAway);
                std::future::pending::<PeerTransportError>().await
            },
            || PeerTransportError::Capacity,
        )
        .await;
        assert!(grant.is_ok());
        assert_eq!(permits.available_permits(), 0);
        let phase = published.current();
        assert!(matches!(
            after_stream_wait(phase, &local, || true, grant),
            Err(PeerTransportError::GoAway)
        ));
        assert_eq!(permits.available_permits(), 1);
        assert!(matches!(
            after_stream_wait(phase, &local, || true, Err(PeerTransportError::Capacity)),
            Err(PeerTransportError::GoAway)
        ));
        local.cancel();
        assert!(matches!(
            after_stream_wait(phase, &local, || true, Err(PeerTransportError::Capacity)),
            Err(PeerTransportError::Cancelled)
        ));
        drop(held);
        assert_eq!(permits.available_permits(), 2);
    }

    #[tokio::test]
    async fn queued_cancellation_racing_a_grant_wins_with_or_without_goaway() {
        for concurrent_goaway in [false, true] {
            let permits = Arc::new(Semaphore::new(2));
            let held = permits.clone().try_acquire_owned().unwrap();
            let returning = permits.clone().try_acquire_owned().unwrap();
            let local = CancellationToken::new();
            let published = ClientConnectionEvents::default();
            let grant = mesh_transport::flow::acquire_stream_before(
                &permits,
                Instant::now() + Duration::from_secs(5),
                || async {
                    // Both stop branches went pending. Inject a cancellation
                    // and a returned permit before polling the checkout.
                    let mut stop = std::pin::pin!(local.cancelled());
                    let mut remote = std::pin::pin!(remote_goaway_observed(&published));
                    assert!(futures_util::poll!(&mut stop).is_pending());
                    assert!(futures_util::poll!(&mut remote).is_pending());
                    local.cancel();
                    if concurrent_goaway {
                        publish_client_connection_event(
                            &published,
                            ClientConnectionEvent::RemoteGoAway,
                        );
                    }
                    drop(returning);
                    std::future::pending::<PeerTransportError>().await
                },
                || PeerTransportError::Capacity,
            )
            .await;
            assert!(grant.is_ok());
            assert_eq!(permits.available_permits(), 0);
            let phase = published.current();
            assert_eq!(phase.remote_goaway(), concurrent_goaway);
            assert!(matches!(
                after_stream_wait(phase, &local, || true, grant),
                Err(PeerTransportError::Cancelled)
            ));
            assert_eq!(permits.available_permits(), 1);
            assert!(matches!(
                after_stream_wait(phase, &local, || true, Err(PeerTransportError::Capacity)),
                Err(PeerTransportError::Cancelled)
            ));
            drop(held);
            assert_eq!(permits.available_permits(), 2);
        }
    }

    #[test]
    fn published_close_beats_a_queued_deadline_before_token_cancellation() {
        let local = CancellationToken::new();
        for cause in [LocalCloseCause::Shutdown, LocalCloseCause::IdentityRetired] {
            for remote_goaway in [false, true] {
                let phase = ClientConnectionPhase::Closed {
                    cause,
                    remote_goaway,
                };
                assert!(matches!(
                    after_stream_wait(phase, &local, || true, Err(PeerTransportError::Capacity)),
                    Err(PeerTransportError::Cancelled)
                ));
            }
        }
    }

    #[tokio::test]
    async fn goaway_registration_survives_cancellation_and_late_waiters() {
        let state = ClientConnectionEvents::default();
        let wait = || async {
            let _waiting = state.register_h2_wait();
            remote_goaway_observed(&state).await;
        };
        let mut active = std::pin::pin!(wait());
        assert!(futures_util::poll!(&mut active).is_pending());
        {
            let mut cancelled = std::pin::pin!(wait());
            assert!(futures_util::poll!(&mut cancelled).is_pending());
            assert_eq!(state.waiting_h2.load(Ordering::Relaxed), 2);
        }
        assert_eq!(state.waiting_h2.load(Ordering::Relaxed), 1);
        assert!(publish_client_connection_event(
            &state,
            ClientConnectionEvent::RemoteGoAway
        ));
        assert!(futures_util::poll!(&mut active).is_ready());
        let mut late = std::pin::pin!(wait());
        assert!(futures_util::poll!(&mut late).is_ready());
        assert_eq!(state.waiting_h2.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn client_connection_phase_transition_table() {
        use ClientConnectionEvent::{IdentityRetired, RemoteGoAway, Shutdown};
        use ClientConnectionPhase::{Closed, Live};
        let closed = |cause, remote_goaway| Closed {
            cause,
            remote_goaway,
        };
        let goaway = ClientConnectionPhase::RemoteGoAway;
        let shutdown = LocalCloseCause::Shutdown;
        let retired = LocalCloseCause::IdentityRetired;
        for (phase, event, next) in [
            (Live, RemoteGoAway, Some(goaway)),
            (Live, Shutdown, Some(closed(shutdown, false))),
            (Live, IdentityRetired, Some(closed(retired, false))),
            (goaway, RemoteGoAway, None),
            (goaway, Shutdown, Some(closed(shutdown, true))),
            (goaway, IdentityRetired, Some(closed(retired, true))),
            (
                closed(shutdown, false),
                RemoteGoAway,
                Some(closed(shutdown, true)),
            ),
            (closed(shutdown, true), RemoteGoAway, None),
            (closed(shutdown, false), Shutdown, None),
            (
                closed(shutdown, true),
                IdentityRetired,
                Some(closed(retired, true)),
            ),
            (
                closed(retired, false),
                RemoteGoAway,
                Some(closed(retired, true)),
            ),
            // A shutdown never demotes a retirement, and nothing reopens.
            (closed(retired, false), Shutdown, None),
            (closed(retired, true), IdentityRetired, None),
        ] {
            let state = ClientConnectionEvents::default();
            if phase.remote_goaway() {
                assert!(publish_client_connection_event(&state, RemoteGoAway));
            }
            if let Closed { cause, .. } = phase {
                let close = match cause {
                    LocalCloseCause::Shutdown => Shutdown,
                    LocalCloseCause::IdentityRetired => IdentityRetired,
                };
                assert!(publish_client_connection_event(&state, close));
            }
            assert_eq!(state.current(), phase);
            assert_eq!(
                publish_client_connection_event(&state, event),
                next.is_some()
            );
            assert_eq!(
                state.current(),
                next.unwrap_or(phase),
                "{phase:?} + {event:?}"
            );
        }
        assert!(!Live.remote_goaway() && !Live.identity_retired());
        assert!(goaway.remote_goaway() && !goaway.identity_retired());
        assert!(closed(shutdown, true).remote_goaway());
        assert!(!closed(shutdown, true).identity_retired());
        assert!(closed(retired, false).identity_retired());
        assert!(!closed(retired, false).remote_goaway());

        let published = ClientConnectionEvents::default();
        assert!(publish_client_connection_event(&published, RemoteGoAway));
        assert!(!publish_client_connection_event(&published, RemoteGoAway));
        assert!(publish_client_connection_event(&published, IdentityRetired));
        assert_eq!(published.current(), closed(retired, true));
    }

    fn drained(events: &[DrainEvent]) -> PeerConnectionDrain {
        events
            .iter()
            .fold(PeerConnectionDrain::Serving, |state, event| {
                state
                    .on_event(*event)
                    .unwrap_or_else(|_| panic!("{state:?} refused {event:?}"))
            })
    }

    fn report(goaway: bool, streams: bool, close: bool, incomplete: bool) -> DrainReport {
        DrainReport {
            planned_goaway_sent: goaway,
            forced_stream_cancellation: streams,
            forced_connection_close: close,
            drain_join_incomplete: incomplete,
        }
    }

    #[test]
    fn peer_connection_drain_reports_each_route() {
        use DrainEvent as Event;
        use DrainOutcome::{Forced, Incomplete, Joined};
        let planned = [Event::PlannedRequested, Event::GoAwaySent];
        // The planned drain in order: GOAWAY is reported as soon as it is
        // written, and nothing is forced.
        assert_eq!(
            drained(&[Event::PlannedRequested]).report(),
            DrainReport::default()
        );
        assert_eq!(
            drained(&planned).report(),
            report(true, false, false, false)
        );
        let clean = [
            Event::PlannedRequested,
            Event::GoAwaySent,
            Event::H3Complete,
            Event::StreamsReturned,
            Event::TasksJoined(Joined),
        ];
        assert_eq!(drained(&clean).report(), report(true, false, false, false));
        assert_eq!(
            drained(&clean)
                .on_event(Event::PinWatcherAbandoned)
                .unwrap()
                .report(),
            report(true, false, false, true)
        );

        // Cut short: what was forced is reported once the tasks are joined.
        for (cut, joined, expected) in [
            (
                Event::GoAwayFailed,
                Joined,
                report(false, false, false, false),
            ),
            (
                Event::GoAwayFailed,
                Forced,
                report(false, true, true, false),
            ),
            (
                Event::GoAwayDeadline,
                Joined,
                report(false, false, true, false),
            ),
            (
                Event::GoAwayDeadline,
                Incomplete,
                report(false, true, true, true),
            ),
        ] {
            let aborted = drained(&[Event::PlannedRequested, cut]);
            assert_eq!(aborted.report(), DrainReport::default());
            assert_eq!(
                aborted
                    .on_event(Event::TasksJoined(joined))
                    .unwrap()
                    .report(),
                expected,
                "{cut:?} then {joined:?}"
            );
        }
        for (cut, joined, expected) in [
            (Event::H3Failed, Joined, report(true, false, false, false)),
            (Event::Emergency, Joined, report(true, false, false, false)),
            (Event::Emergency, Forced, report(true, true, true, false)),
            (
                Event::Deadline {
                    streams_outstanding: false,
                },
                Joined,
                report(true, false, true, false),
            ),
            (
                Event::Deadline {
                    streams_outstanding: true,
                },
                Joined,
                report(true, true, true, false),
            ),
        ] {
            let aborted = drained(&[Event::PlannedRequested, Event::GoAwaySent, cut]);
            assert_eq!(aborted.report(), report(true, false, false, false));
            assert_eq!(
                aborted
                    .on_event(Event::TasksJoined(joined))
                    .unwrap()
                    .report(),
                expected,
                "{cut:?} then {joined:?}"
            );
        }
        for cut in [
            Event::Emergency,
            Event::Deadline {
                streams_outstanding: false,
            },
        ] {
            let aborted = drained(&[
                Event::PlannedRequested,
                Event::GoAwaySent,
                Event::H3Complete,
                cut,
                Event::TasksJoined(Joined),
            ]);
            assert_eq!(aborted.report(), report(true, true, true, false), "{cut:?}");
        }

        // The emergency ordering reports its cleanup only when the listener
        // had begun a planned drain.
        for (published, joined, abandoned, expected) in [
            (false, Incomplete, true, DrainReport::default()),
            (true, Joined, false, DrainReport::default()),
            (true, Forced, false, report(false, true, true, false)),
            (true, Incomplete, false, report(false, true, true, true)),
            (true, Joined, true, report(false, false, false, true)),
        ] {
            let mut state = drained(&[
                Event::EmergencyRequested {
                    planned_deadline_published: published,
                },
                Event::TasksJoined(joined),
            ]);
            if abandoned {
                state = state.on_event(Event::PinWatcherAbandoned).unwrap();
            }
            assert_eq!(
                state.report(),
                expected,
                "{published} {joined:?} {abandoned}"
            );
        }
    }

    #[test]
    fn peer_connection_drain_refuses_out_of_order_events() {
        use DrainEvent as Event;
        use DrainOutcome::Joined;
        let serving = PeerConnectionDrain::Serving;
        let requested = drained(&[Event::PlannedRequested]);
        let goaway_sent = drained(&[Event::PlannedRequested, Event::GoAwaySent]);
        let h3_complete = drained(&[
            Event::PlannedRequested,
            Event::GoAwaySent,
            Event::H3Complete,
        ]);
        let emergency = drained(&[Event::EmergencyRequested {
            planned_deadline_published: true,
        }]);
        let finished = drained(&[
            Event::EmergencyRequested {
                planned_deadline_published: true,
            },
            Event::TasksJoined(Joined),
        ]);
        for (state, event) in [
            // Nothing drains before serving ends, and serving ends once.
            (serving, Event::GoAwaySent),
            (serving, Event::TasksJoined(Joined)),
            (requested, Event::PlannedRequested),
            // GOAWAY comes before the HTTP/3 boundary, which comes before
            // the streams are joined.
            (requested, Event::H3Complete),
            (requested, Event::StreamsReturned),
            (requested, Event::TasksJoined(Joined)),
            (goaway_sent, Event::GoAwaySent),
            (goaway_sent, Event::StreamsReturned),
            (goaway_sent, Event::TasksJoined(Joined)),
            (h3_complete, Event::H3Complete),
            (h3_complete, Event::H3Failed),
            (h3_complete, Event::TasksJoined(Joined)),
            // The emergency ordering has no planned steps.
            (emergency, Event::GoAwaySent),
            (emergency, Event::PlannedRequested),
            (emergency, Event::PinWatcherAbandoned),
            // A finished connection only records an abandoned pin watcher,
            // and only once.
            (finished, Event::TasksJoined(Joined)),
            (finished, Event::Emergency),
            (
                finished.on_event(Event::PinWatcherAbandoned).unwrap(),
                Event::PinWatcherAbandoned,
            ),
        ] {
            assert_eq!(
                state.on_event(event),
                Err(IllegalDrainEvent),
                "{state:?} + {event:?}"
            );
        }
        assert!(!DrainOutcome::Joined.forced() && !DrainOutcome::Joined.incomplete());
        assert!(DrainOutcome::Forced.forced() && !DrainOutcome::Forced.incomplete());
        assert!(DrainOutcome::Incomplete.forced() && DrainOutcome::Incomplete.incomplete());
    }
}
