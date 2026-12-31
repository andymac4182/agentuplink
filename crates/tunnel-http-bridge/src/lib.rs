#![forbid(unsafe_code)]
//! Implementation gate 2 of `docs/http-forwarding.md`: the `http-forward/1`
//! codec connected to an in-process streaming Rust HTTP handler.
//!
//! * [`owner::forward`] is the ingress adapter.  It normalizes an
//!   [`http::Request`] with a streaming body, writes `REQUEST_HEAD`, `BODY*`,
//!   `END` and FIN onto a bounded [`stream::FrameSender`], and concurrently
//!   decodes the response direction into an [`http::Response`] whose body
//!   streams.
//! * [`device::serve`] is the handler adapter.  It decodes the request
//!   direction, builds a typed [`http::Request`] and calls an in-process
//!   handler directly: there is no address, listener or socket anywhere in
//!   this crate.  The handler's response is encoded as `RESPONSE_HEAD`,
//!   `BODY*`, `END` and FIN.
//! * [`stream`] is the bounded stand-in for one logical tunnel stream: a
//!   byte-credited queue with ordered FIN and a reserved-capacity RESET.
//!   Gate 3 replaces it with the real owner/peer/device carriers.
//!
//! Both directions of an exchange run concurrently, every queue is bounded,
//! and no lock is held across an await.  Failures before response headers
//! become scoped gateway responses with sanitized `code`/`execution`
//! metadata; failures after headers error the body stream and emit RESET,
//! never a fabricated END.

#[cfg(all(feature = "short-limits", not(debug_assertions)))]
compile_error!("`short-limits` is for `scripts/t3-connect/accept.mjs limits`, not for a release");

mod addressed;
pub mod body;
mod body_zstd;
pub mod carrier;
pub mod device;
mod exchange;
pub mod normalize;
pub mod owner;
mod private;
pub mod progress;
mod pump;
pub mod status;
pub mod stream;
pub mod websocket;

pub use addressed::{Addressed, ForwardedOrigin, PASSED_ERROR, Relays};
pub use body::{BodyError, BodySender, ChannelBody};
pub use body_zstd::{
    BodyZstdAnswer, BodyZstdRefusal, BodyZstdTotals, PlainBodies, body_zstd_totals,
    count_refused_record,
};
pub use carrier::{
    CarrierClosed, CarrierEvent, CarrierReader, CarrierWriter, HANDOFF_CAPACITY, InboundEnd,
    OutboundEnd, detail_from_reason, detail_from_status, pump_inbound, pump_outbound,
    reset_reason_for, result_outcome,
};
pub use device::{HandlerCancellation, serve, serve_paused, serve_prepared};
pub use normalize::NormalizeError;
pub use owner::{
    ExchangeHandle, PendingHead, begin_normalized, begin_paused, forward, forward_paused,
    rejection_response,
};
pub use progress::{
    MAX_PROGRESS_BUDGET, PauseController, PauseSignal, ProgressBudgets, ProgressKind,
};
pub use status::{
    ExchangeReport, Execution, FromDevice, GatewayError, Origin, Outcome, ResetDetail,
    gateway_status,
};
pub use stream::{
    Frame, FrameReceiver, FrameSender, QueueStats, ResetNotifier, ResetSignal, SendError,
    SignaledReset, channel, reset_signal_pair,
};
/// Re-exported so a stream owner outside the HTTP path (the filesystem
/// export) can name the code of a RESET it raises.
pub use tunnel_http_forward::HttpErrorCode;
/// The codec's payload-free record-position tracker, re-exported for carrier
/// endpoints that record transport diagnostics.
pub use tunnel_http_forward::{RecordPosition, RecordTracker, TrackerSnapshot};

use std::time::Duration;

pub use tunnel_http_forward::Profile;

/// The default absolute application deadline for one exchange.
pub const DEFAULT_DEADLINE: Duration = Duration::from_secs(300);
/// The hard ceiling on a configured deadline.  There is no unlimited value.
pub const MAX_DEADLINE: Duration = Duration::from_secs(24 * 60 * 60);
/// The longest grace after the deadline during which an endpoint that has
/// aborted keeps discarding peer frames, so its RESET can reach the peer
/// before the receiver is dropped.  The grace is also capped by the
/// configured deadline itself.
pub const DISCARD_GRACE: Duration = Duration::from_secs(5);
/// The default body queue, in chunks.
pub const DEFAULT_BODY_QUEUE: usize = 4;
/// The hard ceiling on the body queue, in chunks.
pub const MAX_BODY_QUEUE: usize = 64;

/// A rejected adapter configuration.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ConfigError {
    /// Zero, or above [`MAX_DEADLINE`].
    Deadline,
    /// Zero, or above [`MAX_BODY_QUEUE`].
    BodyQueue,
    /// A transport progress budget of zero or above [`MAX_PROGRESS_BUDGET`].
    ProgressBudget,
}

impl core::fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "invalid http bridge configuration: {self:?}")
    }
}

impl std::error::Error for ConfigError {}

/// Per-exchange adapter limits.  Every one is finite and bounded by
/// construction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BridgeConfig {
    body_queue: usize,
    deadline: Duration,
    response_head: Option<Duration>,
    progress: ProgressBudgets,
    body_zstd: bool,
    handler_in_place: bool,
}

impl Default for BridgeConfig {
    fn default() -> Self {
        Self {
            body_queue: DEFAULT_BODY_QUEUE,
            deadline: DEFAULT_DEADLINE,
            response_head: None,
            progress: ProgressBudgets::default(),
            body_zstd: false,
            handler_in_place: false,
        }
    }
}

impl BridgeConfig {
    /// Set the transport progress budgets (each already bounded by
    /// [`ProgressBudgets`]).
    #[must_use]
    pub const fn with_progress(self, progress: ProgressBudgets) -> Self {
        Self { progress, ..self }
    }

    #[must_use]
    pub const fn progress(&self) -> ProgressBudgets {
        self.progress
    }

    /// Accept BODY_ZSTD records and send them when they pay. Off by default.
    /// Set it only when both ends of this stream negotiated the feature.
    #[must_use]
    pub const fn with_body_zstd(self, body_zstd: bool) -> Self {
        Self { body_zstd, ..self }
    }

    #[must_use]
    pub const fn body_zstd(&self) -> bool {
        self.body_zstd
    }

    /// Run the handler in the exchange's own task, which saves starting one
    /// and passing the request and the response between the two. For a
    /// handler that only waits: one that computes or blocks holds up its own
    /// exchange's deadline and cancellation. Off by default.
    #[must_use]
    pub const fn with_handler_in_place(self, handler_in_place: bool) -> Self {
        Self {
            handler_in_place,
            ..self
        }
    }

    #[must_use]
    pub const fn handler_in_place(&self) -> bool {
        self.handler_in_place
    }

    /// Set the absolute application deadline for the whole exchange.  It
    /// also bounds terminal discard of a peer that never finishes.
    ///
    /// # Errors
    /// [`ConfigError::Deadline`] for zero or above [`MAX_DEADLINE`].
    pub fn with_deadline(self, deadline: Duration) -> Result<Self, ConfigError> {
        if deadline.is_zero() || deadline > MAX_DEADLINE {
            return Err(ConfigError::Deadline);
        }
        Ok(Self { deadline, ..self })
    }

    /// Set the queue capacity, in chunks, between a pump and the local HTTP
    /// body it feeds.  Each chunk is at most one BODY payload.
    ///
    /// # Errors
    /// [`ConfigError::BodyQueue`] for zero or above [`MAX_BODY_QUEUE`].
    pub fn with_body_queue(self, body_queue: usize) -> Result<Self, ConfigError> {
        if body_queue == 0 || body_queue > MAX_BODY_QUEUE {
            return Err(ConfigError::BodyQueue);
        }
        Ok(Self { body_queue, ..self })
    }

    #[must_use]
    pub const fn deadline(&self) -> Duration {
        self.deadline
    }

    /// Bound how long the exchange may run before a response head exists
    /// (task row M4-71).  On the device it runs from the exchange's start
    /// until the handler returns its response; on the owner, until the
    /// device's `RESPONSE_HEAD` is decoded.  Missing it fails the exchange
    /// `HTTP_DEADLINE_EXCEEDED`, exactly as the absolute deadline does.
    ///
    /// Once the head exists only the absolute [`Self::deadline`] and the
    /// transport progress budgets bound the exchange, so a streaming
    /// response -- an SSE GET that stays open and silent between events --
    /// is not cut at the head bound.  Like the absolute deadline it never
    /// pauses.  Unset by default: the exchange then has no bound shorter
    /// than the absolute deadline.
    ///
    /// # Errors
    /// [`ConfigError::Deadline`] for zero or above [`MAX_DEADLINE`].
    pub fn with_response_head_deadline(self, bound: Duration) -> Result<Self, ConfigError> {
        if bound.is_zero() || bound > MAX_DEADLINE {
            return Err(ConfigError::Deadline);
        }
        Ok(Self {
            response_head: Some(bound),
            ..self
        })
    }

    /// The effective response-head bound: the configured one, never later
    /// than the absolute deadline.  `None` when none is configured.
    #[must_use]
    pub fn response_head_deadline(&self) -> Option<Duration> {
        self.response_head.map(|bound| bound.min(self.deadline))
    }

    /// How long after the exchange starts terminal discard may continue:
    /// the deadline plus `min(deadline, DISCARD_GRACE)`.
    #[must_use]
    pub fn discard_bound(&self) -> Duration {
        let grace = if self.deadline < DISCARD_GRACE {
            self.deadline
        } else {
            DISCARD_GRACE
        };
        self.deadline.saturating_add(grace)
    }

    #[must_use]
    pub const fn body_queue(&self) -> usize {
        self.body_queue
    }
}
