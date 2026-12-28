//! Shared cluster-runtime constants, monotonic clock, and minimal relay/cluster seam types.

use std::{
    fmt,
    sync::{Arc, OnceLock, Weak},
    time::{Duration, Instant},
};

use crate::peer_runtime::peer_readiness::PeerReadiness;

/// The longest owner lease a relay may be configured with. A relay that
/// stops renewing loses every device it owns within this bound; the
/// prolonged-unready ownership surrender (M7-C184) is derived from it.
pub const MAX_OWNER_LEASE: Duration = Duration::from_secs(30);

/// Maximum consumer/device payload in the M1 echo profile.
pub const MAX_BODY_BYTES: usize = tunnel_protocol::MAX_PAYLOAD_LEN;

/// The one M1 application export. Later adapters add their own negotiated
/// feature names; the relay never accepts an executable or URL from a peer.
pub const ECHO_SERVICE_TYPE: &str = "echo";

/// The catalog service type of an `http-forward/1` export.
pub const HTTP_FORWARD_SERVICE_TYPE: &str = "http-forward";

static MONOTONIC_ORIGIN: OnceLock<Instant> = OnceLock::new();

/// Process-local monotonic milliseconds since first clock observation.
#[must_use]
pub fn monotonic_millis() -> u64 {
    MONOTONIC_ORIGIN
        .get_or_init(Instant::now)
        .elapsed()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

/// Process-local monotonic milliseconds for a specific `Instant`.
#[must_use]
pub fn monotonic_millis_at(instant: Instant) -> u64 {
    let origin = *MONOTONIC_ORIGIN.get_or_init(Instant::now);
    instant
        .saturating_duration_since(origin)
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

/// Whether this relay currently owns, is registering, or has lost a device session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Custody {
    Held,
    /// The device is registering here. Its claim comes before its session.
    Coming,
    Gone,
}

/// Dispatch phase of a forwarded HTTP stream before or after OPEN submission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HttpDispatch {
    Preparing,
    Submitted,
}

/// Optional hint describing how an ingress relay is opening a forwarded HTTP request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HttpOpening {
    Ordinary,
    Proxy,
    /// Opens a WebSocket: open for hours, and mostly quiet.
    WebSocket,
    BodylessRead,
    FixedPost(u64),
    /// A connection, which takes a grant of its own.
    Connect,
}

impl HttpOpening {
    /// What an ingress relay tells the owner about a forwarded request, or
    /// `None` when there is nothing the owner could use.
    #[must_use]
    pub fn peer_value(self) -> Option<String> {
        match self {
            Self::BodylessRead => Some("read".to_owned()),
            Self::FixedPost(len) => Some(format!("post={len}")),
            Self::WebSocket => Some("websocket".to_owned()),
            Self::Ordinary | Self::Proxy | Self::Connect => None,
        }
    }

    /// The opposite of [`Self::peer_value`]. Anything else is an ordinary
    /// opening, which is always correct and only slower.
    #[must_use]
    pub fn from_peer_value(value: &str) -> Self {
        match value {
            "read" => return Self::BodylessRead,
            "websocket" => return Self::WebSocket,
            _ => {}
        }
        let Some(len) = value.strip_prefix("post=") else {
            return Self::Ordinary;
        };
        match len.parse::<u64>() {
            // One spelling for each length, so no sign and no leading zero.
            Ok(parsed @ 1..) if parsed.to_string() == len => Self::FixedPost(parsed),
            _ => Self::Ordinary,
        }
    }
}

/// What an owner says of its exit on an answer to another relay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Told {
    pub unanswered: u32,
    pub open: u32,
}

impl Told {
    /// Two plain numbers, or nothing.
    #[must_use]
    pub fn read(value: &str) -> Option<Self> {
        let number = |text: &str| {
            let plain = !text.is_empty() && text.bytes().all(|it| it.is_ascii_digit());
            plain.then(|| text.parse().ok()).flatten()
        };
        let (unanswered, open) = value.split_once(',')?;
        Some(Self {
            unanswered: number(unanswered)?,
            open: number(open)?,
        })
    }
}

impl fmt::Display for Told {
    fn fmt(&self, to: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(to, "{},{}", self.unanswered, self.open)
    }
}

/// A local readiness transition can recover between two load samples.
/// Observe it at the writer without retaining the peer runtime. This is
/// installed only when rebalancing is enabled.
#[derive(Default)]
pub struct SettlingObserver(OnceLock<Weak<PeerReadiness>>);

impl SettlingObserver {
    /// Install a weak observer on `readiness` once.
    pub fn set(&self, readiness: &Arc<PeerReadiness>) {
        let _ = self.0.set(Arc::downgrade(readiness));
    }

    /// Upgrade the installed readiness handle, if any.
    #[must_use]
    pub fn get(&self) -> Option<Arc<PeerReadiness>> {
        self.0.get().and_then(Weak::upgrade)
    }
}

/// Non-cluster local readiness checks observed by [`crate::PeerRuntime`]
/// (e.g. Redis authority probe, clock-offset health, and node boot fence).
pub trait LocalReadinessCheck: Send + Sync + 'static {
    /// Whether all local checks currently report ready.
    fn is_ready(&self) -> bool;

    /// Attach settling observers on every local check that can flap readiness.
    fn track_settling(&self, readiness: &Arc<PeerReadiness>);
}

/// Borrowed carrier identity fields recorded in peer transport diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CarrierDiagnosticKey<'a> {
    pub session_id: &'a str,
    pub epoch: u64,
    pub generation: u64,
    pub connection_id: &'a str,
}
