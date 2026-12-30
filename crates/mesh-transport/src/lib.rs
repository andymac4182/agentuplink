//! Shared listener and peer limits, key snapshots and transport diagnostics.
//!
//! A caller supplies TLS configuration and identity policy. Optional protocol
//! adapters enforce their framing and flow-control limits without owning the
//! application's trust roots, credentials or crypto provider.

#![deny(missing_docs)]

use std::time::Duration;

use thiserror::Error;

pub mod admission;
mod admission_model;
pub mod carrier;
mod diagnostics;
pub mod flow;
#[cfg(feature = "http3")]
pub mod h3_body;
#[cfg(feature = "http2")]
pub mod http2;
#[cfg(feature = "http3")]
pub mod http3;
#[cfg(any(feature = "http2", feature = "http3"))]
mod identity;
pub mod isolation;
pub mod pins;
pub mod pool;
pub mod requests;
pub mod silence;
pub use diagnostics::{AcceptedSocketDiagnostics, RecordSocketDiagnostics};

/// Maximum number of TLS handshakes and HTTP connections supervised at once.
///
/// The public API intentionally takes a fixed `ServerConfig`; this hard cap
/// prevents an unauthenticated peer from creating an unbounded number of
/// handshake tasks before the relay's admission layer runs.
pub const DEFAULT_MAX_CONCURRENT_HANDSHAKES: usize = 64;

/// Default number of extra connections the listener accepts beyond
/// [`DEFAULT_MAX_CONCURRENT_HANDSHAKES`] only to refuse them (task row
/// M6-C153).
///
/// Each such connection completes TLS, reads one request head and a body of
/// at most [`MAX_REFUSAL_BODY_BYTES`], is answered `503 CONNECTION_LIMIT` with
/// `Retry-After`, and is closed with `close_notify`, all within
/// [`DEFAULT_REFUSAL_TIMEOUT`].  The margin bounds that TLS work.  When the
/// margin is also full the listener stops calling `accept`, so further
/// connections wait in the kernel listen backlog instead of being reset.
pub const DEFAULT_REFUSAL_MARGIN: usize = 16;

/// Largest accepted [`ListenerCapacity::max_connections`].
pub const MAX_LISTENER_CONNECTIONS: usize = 4096;

/// Largest accepted [`ListenerCapacity::refusal_margin`].
pub const MAX_REFUSAL_MARGIN: usize = 256;

/// Default bound on the whole life of one over-capacity connection: TLS
/// handshake, request, refusal and close.
pub const DEFAULT_REFUSAL_TIMEOUT: Duration = Duration::from_secs(5);

/// Largest request body an over-capacity connection reads before answering.
///
/// The body is read, not ignored, because closing a socket with unread bytes
/// in its receive buffer sends a TCP reset, which can destroy the refusal
/// before the client reads it.
pub const MAX_REFUSAL_BODY_BYTES: usize = 64 * 1024;

/// Retry hint carried by a `CONNECTION_LIMIT` refusal, in milliseconds.
pub const CONNECTION_LIMIT_RETRY_AFTER_MS: u64 = 1_000;

/// The fixed, payload-free body of a `CONNECTION_LIMIT` refusal.  Its shape
/// matches the relay's other flat error bodies.
pub const CONNECTION_LIMIT_BODY: &str = concat!(
    r#"{"code":"CONNECTION_LIMIT","execution":"not_dispatched","#,
    r#""message":"relay listener connection limit reached","#,
    r#""retryable":true,"retry_after_ms":1000}"#
);

/// Maximum HTTP/2 streams advertised for one accepted connection.
///
/// A connection permit is held until the HTTP connection future completes;
/// this second bound prevents one long-lived HTTP/2 connection from creating
/// an unbounded number of concurrent request streams.  Device WebSocket
/// quotas remain an application-level concern because Hyper hands an HTTP/1
/// upgrade to the route's `on_upgrade` task before its connection future
/// completes.
pub const DEFAULT_MAX_HTTP2_STREAMS: u32 = 100;

/// Maximum HTTP header-list bytes accepted by HTTP/2.
pub const DEFAULT_MAX_HTTP2_HEADER_LIST_BYTES: u32 = 32 * 1024;

/// Maximum HTTP/1 header count accepted by Hyper.
pub const DEFAULT_MAX_HTTP1_HEADERS: usize = 100;

/// Deadline for a TCP connection to complete its TLS handshake.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Deadline for an accepted connection to dispatch its first complete HTTP
/// request after its TLS handshake completes.
///
/// A connection permit is held for the whole HTTP connection, so the
/// pre-request phase needs its own bound.  Hyper cannot supply one: the
/// `hyper_util` protocol sniffer waits for up to the 24-byte HTTP/2 preface
/// with no deadline of its own, and HTTP/2 has no header-read timeout at all.
/// A peer that completes the TLS handshake and then sends nothing — or just a
/// prefix of the preface — would otherwise hold its permit until it closed the
/// socket, so [`DEFAULT_MAX_CONCURRENT_HANDSHAKES`] silent connections would
/// block every further accept.
///
/// This bound covers the entire pre-request phase: version sniffing, the
/// HTTP/2 preamble, and the first request head.  It is disarmed permanently as
/// soon as any request is dispatched to the router, so an established device
/// WebSocket upgrade or a long-lived consumer request is never closed by it.
pub const DEFAULT_PRE_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Deadline for Hyper to read one complete HTTP/1 request head.
///
/// Hyper arms this bound for every head read, so it also bounds an idle
/// HTTP/1 keep-alive connection between requests.  It is not armed while a
/// request is in flight, while a response body is streaming, or after an
/// upgrade, so legitimately long-lived connections are unaffected.  Hyper
/// discards the setting (logging a warning) unless a timer is installed on the
/// builder, as required by the listener.
pub const DEFAULT_HTTP1_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

const MIN_ACCEPTED_SEND_BUFFER_BYTES: u32 = 1024;
const MAX_ACCEPTED_SEND_BUFFER_BYTES: u32 = 1024 * 1024;

/// Smallest accepted listener deadline.  Shorter values are indistinguishable
/// from scheduling noise on a loaded host and would close healthy connections.
const MIN_LISTENER_TIMEOUT: Duration = Duration::from_millis(100);
/// Largest accepted listener deadline, matching the documented 300-second
/// ceiling used by the other configured handshake and overlap bounds.
const MAX_LISTENER_TIMEOUT: Duration = Duration::from_secs(300);
const LISTENER_TIMEOUT_RANGE: &str = "must be 100ms..=300s";

/// Bounded deadlines applied to every accepted listener connection.
///
/// Each value is a configuration value with a documented default rather than a
/// literal in the accept path.  `validate` enforces the same kind of range and
/// cross-field rules as the relay's configured limits, and is called before the
/// listener accepts its first socket so an invalid deployment fails closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListenerTimeouts {
    /// Deadline for a TCP connection to complete its TLS handshake.
    ///
    /// Default [`DEFAULT_HANDSHAKE_TIMEOUT`]; accepts 100ms..=300s.
    pub handshake_timeout: Duration,
    /// Deadline for a handshaken connection to dispatch its first complete
    /// HTTP request.
    ///
    /// Default [`DEFAULT_PRE_REQUEST_TIMEOUT`]; accepts 100ms..=300s.  The
    /// bound applies only to the pre-request phase; it is disarmed once the
    /// connection dispatches a request.
    pub pre_request_timeout: Duration,
    /// Deadline for Hyper to read one complete HTTP/1 request head, including
    /// an idle keep-alive gap between requests.
    ///
    /// Default [`DEFAULT_HTTP1_HEADER_READ_TIMEOUT`]; accepts 100ms..=300s and
    /// must not exceed `pre_request_timeout`.
    pub http1_header_read_timeout: Duration,
}

impl Default for ListenerTimeouts {
    fn default() -> Self {
        Self {
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            pre_request_timeout: DEFAULT_PRE_REQUEST_TIMEOUT,
            http1_header_read_timeout: DEFAULT_HTTP1_HEADER_READ_TIMEOUT,
        }
    }
}

impl ListenerTimeouts {
    /// Validate every configured listener deadline and their cross-field rule.
    ///
    /// The pre-request bound encloses the first HTTP/1 head read, so an
    /// HTTP/1 header deadline larger than the pre-request deadline would be
    /// unreachable configuration on a first request and a weaker bound than
    /// the operator asked for on an idle keep-alive connection.
    pub fn validate(&self) -> Result<(), TransportError> {
        for (field, value) in [
            ("handshake_timeout", self.handshake_timeout),
            ("pre_request_timeout", self.pre_request_timeout),
            ("http1_header_read_timeout", self.http1_header_read_timeout),
        ] {
            if !(MIN_LISTENER_TIMEOUT..=MAX_LISTENER_TIMEOUT).contains(&value) {
                return Err(TransportError::InvalidListenerTimeouts {
                    field,
                    reason: LISTENER_TIMEOUT_RANGE,
                });
            }
        }
        if self.http1_header_read_timeout > self.pre_request_timeout {
            return Err(TransportError::InvalidListenerTimeouts {
                field: "http1_header_read_timeout",
                reason: "must not exceed pre_request_timeout",
            });
        }
        Ok(())
    }
}

/// The listener's connection limit and its bounded over-capacity refusal
/// (task row M6-C153).
///
/// `max_connections` permits are held for the whole HTTP connection, as
/// before.  A connection accepted while they are all held takes one of
/// `refusal_margin` refusal slots and is answered `503 CONNECTION_LIMIT`
/// (see [`DEFAULT_REFUSAL_MARGIN`]).  While both are full the listener does
/// not accept, so the kernel listen backlog holds further connections; it
/// never accepts and drops one.  A margin of zero therefore means "no TLS
/// work beyond the limit": excess connections wait in the backlog until a
/// permit frees.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListenerCapacity {
    /// Concurrent served connections.  Default
    /// [`DEFAULT_MAX_CONCURRENT_HANDSHAKES`]; accepts
    /// 1..=[`MAX_LISTENER_CONNECTIONS`].
    pub max_connections: usize,
    /// Concurrent over-capacity refusals.  Default
    /// [`DEFAULT_REFUSAL_MARGIN`]; accepts 0..=[`MAX_REFUSAL_MARGIN`].
    pub refusal_margin: usize,
    /// Bound on one over-capacity connection's whole life.  Default
    /// [`DEFAULT_REFUSAL_TIMEOUT`]; accepts 100ms..=300s.
    pub refusal_timeout: Duration,
}

impl Default for ListenerCapacity {
    fn default() -> Self {
        Self {
            max_connections: DEFAULT_MAX_CONCURRENT_HANDSHAKES,
            refusal_margin: DEFAULT_REFUSAL_MARGIN,
            refusal_timeout: DEFAULT_REFUSAL_TIMEOUT,
        }
    }
}

impl ListenerCapacity {
    /// Validate the limit, the margin and the refusal deadline.
    pub fn validate(&self) -> Result<(), TransportError> {
        if !(1..=MAX_LISTENER_CONNECTIONS).contains(&self.max_connections) {
            return Err(TransportError::InvalidListenerCapacity {
                field: "max_connections",
                reason: "must be 1..=4096",
            });
        }
        if self.refusal_margin > MAX_REFUSAL_MARGIN {
            return Err(TransportError::InvalidListenerCapacity {
                field: "refusal_margin",
                reason: "must be 0..=256",
            });
        }
        if !(MIN_LISTENER_TIMEOUT..=MAX_LISTENER_TIMEOUT).contains(&self.refusal_timeout) {
            return Err(TransportError::InvalidListenerCapacity {
                field: "refusal_timeout",
                reason: LISTENER_TIMEOUT_RANGE,
            });
        }
        Ok(())
    }
}

/// How recently a connection must have arrived with every permit held for
/// the listener to be under pressure.
pub const PRESSURE_WINDOW: Duration = Duration::from_secs(1);

/// Default [`ListenerTurnover::max_age`].
pub const DEFAULT_TURNOVER_MAX_AGE: Duration = Duration::from_secs(10);

/// Default [`ListenerTurnover::max_requests`].
pub const DEFAULT_TURNOVER_MAX_REQUESTS: u64 = 1_000;

/// Smallest accepted [`ListenerTurnover::max_age`].
pub const MIN_TURNOVER_MAX_AGE: Duration = Duration::from_secs(1);

/// Largest accepted [`ListenerTurnover::max_age`].
pub const MAX_TURNOVER_MAX_AGE: Duration = Duration::from_secs(3_600);

/// Largest accepted [`ListenerTurnover::max_requests`].
pub const MAX_TURNOVER_MAX_REQUESTS: u64 = 1_000_000;

/// How long a connection accepted over the limit on a listener with turnover
/// waits for a freed permit, before TLS, before it is refused.  Half the
/// refusal's `retry_after_ms`.  The refusal's own deadline
/// ([`crate::ListenerCapacity::refusal_timeout`]) starts only after this
/// wait, so a hand-off connection that is refused is bounded by the sum.
pub const HANDOFF_WAIT: Duration = Duration::from_millis(500);

/// When a served keep-alive connection is recycled while its listener is
/// under pressure (task row M6-C193).  Set only on the public consumer
/// listener: device control and data sockets are never recycled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListenerTurnover {
    /// The upper bound of a connection's turnover age.  Each connection draws
    /// its own age uniformly between 50% and 100% of this value, counted from
    /// the later of its first byte and the start of the pressure episode,
    /// and is recycled once it has lived that long.  Default
    /// [`DEFAULT_TURNOVER_MAX_AGE`]; accepts 1 s..=3600 s.
    pub max_age: Duration,
    /// Requests served since the pressure episode began after which the
    /// connection is recycled.  Default [`DEFAULT_TURNOVER_MAX_REQUESTS`];
    /// accepts 1..=1,000,000.
    pub max_requests: u64,
}

impl Default for ListenerTurnover {
    fn default() -> Self {
        Self {
            max_age: DEFAULT_TURNOVER_MAX_AGE,
            max_requests: DEFAULT_TURNOVER_MAX_REQUESTS,
        }
    }
}

impl ListenerTurnover {
    /// Validate both bounds.
    pub fn validate(&self) -> Result<(), TransportError> {
        if !(MIN_TURNOVER_MAX_AGE..=MAX_TURNOVER_MAX_AGE).contains(&self.max_age) {
            return Err(TransportError::InvalidListenerTurnover {
                field: "max_age",
                reason: "must be 1s..=3600s",
            });
        }
        if !(1..=MAX_TURNOVER_MAX_REQUESTS).contains(&self.max_requests) {
            return Err(TransportError::InvalidListenerTurnover {
                field: "max_requests",
                reason: "must be 1..=1000000",
            });
        }
        Ok(())
    }
}

/// Validate an optional TCP send buffer size before accepting connections.
pub fn validate_send_buffer(bytes: Option<u32>) -> Result<(), TransportError> {
    if let Some(requested_bytes) = bytes
        && !(MIN_ACCEPTED_SEND_BUFFER_BYTES..=MAX_ACCEPTED_SEND_BUFFER_BYTES)
            .contains(&requested_bytes)
    {
        return Err(TransportError::InvalidSocketConfiguration { requested_bytes });
    }
    Ok(())
}

/// Pause after a resource-exhaustion `accept` error before accepting again
/// (M6-C155); see [`accept_error_backoff`].
///
/// A connection that cannot be accepted stays pending, so without a pause the
/// accept loop would spin on the same error at full speed.
pub const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);

/// The pause before accepting again after a transient `accept` error of
/// `class` (review of M6-C155).
///
/// Only resource exhaustion (`EMFILE`, `ENFILE`, `ENOBUFS`, `ENOMEM`) waits
/// [`ACCEPT_ERROR_BACKOFF`]: retrying at once would spin on the same error.
/// An aborted or reset connection is peer-caused and retried immediately with
/// no pause, so a client that connects and resets repeatedly cannot throttle
/// the listener to one accept per backoff.
pub fn accept_error_backoff(class: &str) -> Duration {
    match class {
        "connection_aborted" | "connection_reset" => Duration::ZERO,
        _ => ACCEPT_ERROR_BACKOFF,
    }
}

/// A fixed label for an `accept` error the listener survives (M6-C155), or
/// `None` for one that ends it.
///
/// Recoverable: the process or system is out of file descriptors (`EMFILE`,
/// `ENFILE`), buffer space or memory (`ENOBUFS`, `ENOMEM`), or the peer went
/// away between the handshake and `accept` (`ECONNABORTED`; on Windows also
/// `WSAECONNRESET`).  These describe the moment, not the listener.  Anything
/// else (a closed or invalid listening socket) still ends the listener with
/// [`TransportError::Accept`].
pub fn transient_accept_error(error: &std::io::Error) -> Option<&'static str> {
    #[cfg(unix)]
    if let Some(errno) = rustix::io::Errno::from_io_error(error) {
        use rustix::io::Errno;
        return match errno {
            Errno::MFILE => Some("process_file_descriptors_exhausted"),
            Errno::NFILE => Some("system_file_descriptors_exhausted"),
            Errno::NOBUFS => Some("no_buffer_space"),
            Errno::NOMEM => Some("out_of_memory"),
            Errno::CONNABORTED => Some("connection_aborted"),
            _ => None,
        };
    }
    #[cfg(windows)]
    match error.raw_os_error() {
        // WSAEMFILE, WSAENOBUFS, WSAECONNABORTED, WSAECONNRESET.
        Some(10024) => return Some("process_file_descriptors_exhausted"),
        Some(10055) => return Some("no_buffer_space"),
        Some(10053) => return Some("connection_aborted"),
        Some(10054) => return Some("connection_reset"),
        Some(_) => return None,
        None => {}
    }
    match error.kind() {
        std::io::ErrorKind::ConnectionAborted => Some("connection_aborted"),
        std::io::ErrorKind::OutOfMemory => Some("out_of_memory"),
        _ => None,
    }
}

/// Errors returned by the listener supervisor itself.  A malformed or
/// unauthorized client handshake is a connection-local event and is closed;
/// it does not terminate the listener.
#[derive(Debug, Error)]
pub enum TransportError {
    /// The listener failed to accept a TCP connection.
    #[error("TCP accept failed: {0}")]
    Accept(#[source] std::io::Error),
    /// A supervised connection task panicked or was cancelled unexpectedly.
    #[error("transport connection task failed: {0}")]
    Task(#[source] tokio::task::JoinError),
    /// A connection task encountered an HTTP serving error.
    #[error("HTTP connection failed: {0}")]
    Http(String),
    /// The accepted socket could not be configured as requested.
    #[error("accepted TCP socket configuration failed for {requested_bytes} bytes: {source}")]
    SocketConfiguration {
        /// Requested send buffer size.
        requested_bytes: u32,
        /// Platform error returned by the socket option.
        #[source]
        source: std::io::Error,
    },
    /// The accepted-socket option was outside the bounded test/deployment
    /// range.
    #[error(
        "accepted TCP socket send buffer request {requested_bytes} is outside the 1024..=1048576 byte range"
    )]
    InvalidSocketConfiguration {
        /// Requested send buffer size that failed validation.
        requested_bytes: u32,
    },
    /// A configured listener deadline was outside its documented range or
    /// violated the cross-field rule.
    #[error("listener timeout {field} is invalid: {reason}")]
    InvalidListenerTimeouts {
        /// Name of the offending [`ListenerTimeouts`] field.
        field: &'static str,
        /// Bounded explanation; it never contains connection data.
        reason: &'static str,
    },
    /// A configured [`ListenerCapacity`] value was outside its range.
    #[error("listener capacity {field} is invalid: {reason}")]
    InvalidListenerCapacity {
        /// Name of the offending [`ListenerCapacity`] field.
        field: &'static str,
        /// Bounded explanation; it never contains connection data.
        reason: &'static str,
    },
    /// A configured [`crate::ListenerTurnover`] value was outside its range.
    #[error("listener turnover {field} is invalid: {reason}")]
    InvalidListenerTurnover {
        /// Name of the offending [`crate::ListenerTurnover`] field.
        field: &'static str,
        /// Bounded explanation; it never contains connection data.
        reason: &'static str,
    },
    #[cfg(feature = "pinned-origin")]
    /// An origin listener was given zero or more than two pins.
    #[error("origin pin set contains {count} pins; expected 1..=2")]
    InvalidOriginPins {
        /// Number of pins supplied to the origin listener.
        count: usize,
    },
}

#[cfg(test)]
mod tests;
