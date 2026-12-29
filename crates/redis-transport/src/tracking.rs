//! Caller-owned RESP2 client tracking with an explicit invalidation redirect.

mod state;

use std::{
    fmt,
    future::poll_fn,
    num::NonZeroU64,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    task::Poll,
};

use atomic_waker::AtomicWaker;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::Instant,
};

use crate::{
    connect::Verified,
    error::{Error, Kind, Sent, Stage, Violation},
    line::Line,
    reply::{ReplyLimits, Value, Values},
    request::{Place, Reply, Request},
};

use state::{CacheMark, Event, Lifecycle, LifecycleEvent, Mode, State, transition};

pub use state::Lifecycle as InvalidationLifecycle;

const INVALIDATION_CHANNEL: &[u8] = b"__redis__:invalidate";

/// Bounds data commands and RESP2 invalidation frames for client tracking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrackingConfig {
    /// Maximum encoded bytes in tracking setup, ordinary/marked commands and CLIENT TRACKING OFF.
    pub max_command_bytes: usize,
    /// Maximum invalidated keys in one frame. A flush invalidation has no keys.
    pub max_invalidated_keys: usize,
    /// RESP2 bounds used for setup acknowledgements and invalidation frames.
    pub reply: ReplyLimits,
}

/// Redis's RESP2 server-side tracking mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrackingMode {
    /// Track keys from read-only commands on the data connection.
    Default,
    /// Track a read only after [`TrackingData::cache_next`].
    OptIn,
    /// Track reads unless [`TrackingData::do_not_cache_next`] marks one out.
    OptOut,
    /// Send invalidations for matching keys without keeping a per-key table.
    /// An empty prefix list asks Redis to broadcast every key.
    Broadcast {
        /// Binary key prefixes. Their RESP2 framing is checked against
        /// [`TrackingConfig::max_command_bytes`] before any prefix is copied.
        prefixes: Vec<Vec<u8>>,
    },
}

/// Mode options for [`Verified::client_tracking_with_options`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrackingOptions {
    mode: TrackingMode,
    no_loop: bool,
}

impl TrackingOptions {
    /// Select a tracking mode with Redis's normal loopback invalidations.
    #[must_use]
    pub fn new(mode: TrackingMode) -> Self {
        Self {
            mode,
            no_loop: false,
        }
    }

    /// Suppress invalidations for writes made by this data connection.
    ///
    /// With default or opt-out tracking, Redis still removes a modified key
    /// from its tracking table. Read it again to receive later invalidations.
    #[must_use]
    pub fn no_loop(mut self) -> Self {
        self.no_loop = true;
        self
    }
}

impl Default for TrackingConfig {
    fn default() -> Self {
        Self {
            max_command_bytes: 64 * 1024,
            max_invalidated_keys: 4096,
            reply: ReplyLimits {
                bytes: 1024 * 1024,
                line: 64 * 1024,
                depth: 4,
                values: 16 * 1024,
            },
        }
    }
}

/// One Redis tracking invalidation received on the redirected RESP2 stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Invalidation {
    /// Keys Redis says the caller must remove from its local cache.
    Keys(Vec<Vec<u8>>),
    /// Redis flushed a database; the caller must clear its complete local cache.
    All,
}

/// A verified socket that has subscribed to Redis's RESP2 invalidation channel.
///
/// This setup handle is consumed when paired with another verified connection
/// by Verified::client_tracking. It has no reconnect or resubscribe path.
pub struct InvalidationConnection<S, I> {
    line: Line<S>,
    identity: I,
    client_id: NonZeroU64,
    max_invalidated_keys: usize,
    reply: ReplyLimits,
}

impl<S, I> Verified<S, I> {
    /// Read this connection's CLIENT ID and subscribe it to Redis's RESP2
    /// invalidation channel. Keep it exclusive and pair it with a connection
    /// verified against the same Redis identity.
    pub async fn client_invalidations(
        self,
        config: TrackingConfig,
        deadline: Instant,
    ) -> Result<InvalidationConnection<S, I>, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let identity = self.identity;
        let mut line = self.line;
        line.limit(config.reply);

        let mut client_id_request = Request::new("CLIENT").arg("ID");
        if client_id_request.encoded_len() > config.max_command_bytes {
            return Err(Error::unsent(Kind::TooLarge, Stage::Check));
        }
        let id_reply = line
            .run(client_id_request, Place::Refused, deadline, Stage::Reply)
            .await?;
        let client_id = match id_reply.value() {
            Value::Integer(id) if state::client_id_is_valid(id) => u64::try_from(id)
                .ok()
                .and_then(NonZeroU64::new)
                .ok_or_else(protocol_error)?,
            _ => return Err(protocol_error()),
        };

        let mut subscribe = Request::new("SUBSCRIBE").arg(INVALIDATION_CHANNEL);
        if subscribe.encoded_len() > config.max_command_bytes {
            return Err(Error::unsent(Kind::TooLarge, Stage::Check));
        }
        line.write_stream_command(subscribe, "SUBSCRIBE", deadline)
            .await?;
        let acknowledgement = line.read_stream_reply(deadline).await?;
        parse_subscription_ack(&acknowledgement)?;

        Ok(InvalidationConnection {
            line,
            identity,
            client_id,
            max_invalidated_keys: config.max_invalidated_keys,
            reply: config.reply,
        })
    }

    /// Enable RESP2 tracking with an explicit redirect to invalidations and
    /// OPTIN mode. This preserves the original OPTIN wire behavior.
    pub async fn client_tracking(
        self,
        invalidations: InvalidationConnection<S, I>,
        config: TrackingConfig,
        deadline: Instant,
    ) -> Result<TrackingPair<S, I>, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
        I: PartialEq,
    {
        self.client_tracking_with_options(
            invalidations,
            config,
            TrackingOptions::new(TrackingMode::OptIn),
            deadline,
        )
        .await
    }

    /// Enable RESP2 tracking with an explicit redirect and typed mode options.
    ///
    /// The Redis identity returned by both connection checks must match.
    /// Broadcast prefixes are binary-safe and bounded by
    /// `config.max_command_bytes` before the request is allocated or copied.
    /// The resulting pair can be split into concurrently owned handles.
    pub async fn client_tracking_with_options(
        self,
        invalidations: InvalidationConnection<S, I>,
        config: TrackingConfig,
        options: TrackingOptions,
        deadline: Instant,
    ) -> Result<TrackingPair<S, I>, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
        I: PartialEq,
    {
        if self.identity != invalidations.identity {
            return Err(Error::refused(
                "tracking connections did not verify the same Redis identity",
            ));
        }

        let TrackingOptions { mode, no_loop } = options;
        let (mode, prefixes) = match mode {
            TrackingMode::Default => (Mode::Default, None),
            TrackingMode::OptIn => (Mode::OptIn, None),
            TrackingMode::OptOut => (Mode::OptOut, None),
            TrackingMode::Broadcast { prefixes } => (Mode::Broadcast, Some(prefixes)),
        };
        let prefixes = prefixes.as_deref().unwrap_or_default();
        let client_id = invalidations.client_id.get().to_string();
        let wire_bytes = state::tracking_command_bytes(
            config.max_command_bytes,
            client_id.len(),
            mode,
            no_loop,
            prefixes.len(),
            prefixes.iter().map(Vec::len),
        );
        if wire_bytes.is_none() {
            return Err(Error::unsent(Kind::TooLarge, Stage::Check));
        }

        let mut line = self.line;
        line.limit(config.reply);
        let mut request = Request::new("CLIENT")
            .arg("TRACKING")
            .arg("ON")
            .arg("REDIRECT")
            .arg(client_id);
        match mode {
            Mode::Default => {}
            Mode::OptIn => request = request.arg("OPTIN"),
            Mode::OptOut => request = request.arg("OPTOUT"),
            Mode::Broadcast => {
                request = request.arg("BCAST");
                for prefix in prefixes {
                    request = request.arg("PREFIX").arg(prefix);
                }
            }
        }
        if no_loop {
            request = request.arg("NOLOOP");
        }
        let reply = line
            .run(request, Place::Refused, deadline, Stage::Reply)
            .await?;
        if !matches!(reply.value(), Value::Status(b"OK")) {
            return Err(protocol_error());
        }

        let lifecycle = Arc::new(TrackingLifecycle::new());
        Ok(TrackingPair {
            data: TrackingData {
                line: Some(line),
                identity: self.identity,
                config,
                mode,
                lifecycle: Arc::clone(&lifecycle),
                state: State::Ready,
            },
            invalidations: InvalidationReader {
                line: Some(invalidations.line),
                max_invalidated_keys: invalidations.max_invalidated_keys,
                reply: invalidations.reply,
                lifecycle,
                state: State::Ready,
            },
        })
    }
}

/// A pair of separately owned, verified RESP2 client-tracking connections.
pub struct TrackingPair<S, I> {
    data: TrackingData<S, I>,
    invalidations: InvalidationReader<S>,
}

impl<S, I> TrackingPair<S, I> {
    /// Split the data and invalidation connections so callers can poll them
    /// concurrently. If either side fails or is dropped, both handles refuse
    /// further cached reads.
    #[must_use]
    pub fn split(self) -> (TrackingData<S, I>, InvalidationReader<S>) {
        (self.data, self.invalidations)
    }
}

impl<S, I> fmt::Debug for TrackingPair<S, I> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TrackingPair")
            .field("data", &self.data.state)
            .field("invalidations", &self.invalidations.state)
            .finish_non_exhaustive()
    }
}

/// The caller-owned RESP2 data connection with tracking enabled and redirected.
pub struct TrackingData<S, I> {
    line: Option<Line<S>>,
    identity: I,
    config: TrackingConfig,
    mode: Mode,
    lifecycle: Arc<TrackingLifecycle>,
    state: State,
}

impl<S, I> TrackingData<S, I> {
    /// The identity returned by the factory's verification of the data socket.
    #[must_use]
    pub fn identity(&self) -> &I {
        &self.identity
    }

    /// The invalidation stream's explicit lifecycle state.
    #[must_use]
    pub fn invalidation_lifecycle(&self) -> InvalidationLifecycle {
        self.lifecycle.status()
    }

    /// Run one ordinary command on this same caller-owned data socket.
    /// Reads follow Redis's selected tracking mode.
    pub async fn run(&mut self, mut request: Request, deadline: Instant) -> Result<Reply, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.ensure_active()?;
        if !state::ordinary_request_allowed(
            request.command_count(),
            request.place() == Place::Shared,
        ) {
            return Err(Error::unsent(
                Kind::Refused("tracking requires one ordinary command"),
                Stage::Check,
            ));
        }
        if request.encoded_len() > self.config.max_command_bytes {
            return Err(Error::unsent(Kind::TooLarge, Stage::Check));
        }
        if deadline <= Instant::now() {
            return Err(Error::unsent(Kind::TimedOut, Stage::Reply));
        }

        let mut operation = self.begin()?;
        let reply = operation
            .line()
            .run(request, Place::Shared, deadline, Stage::Reply)
            .await?;
        if !operation.lifecycle.is_active() {
            return Err(closed_error());
        }
        operation.restore()?;
        Ok(reply)
    }

    /// Send CLIENT CACHING YES immediately before exactly one ordinary
    /// shared-lane command on this same connection and under one deadline.
    ///
    /// This API does not keep a local cache. If the invalidation stream fails,
    /// callers must discard cached values and this handle refuses later reads.
    pub async fn cache_next(&mut self, request: Request, deadline: Instant) -> Result<Reply, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.ensure_active()?;
        if !state::cache_mark_allowed(self.mode, CacheMark::Yes) {
            return Err(Error::unsent(
                Kind::Refused("CLIENT CACHING YES requires OPTIN tracking"),
                Stage::Check,
            ));
        }
        self.cache_marked_next(request, "YES", deadline).await
    }

    /// In OPTOUT mode, send CLIENT CACHING NO immediately before exactly one
    /// ordinary command on this same connection under one absolute deadline.
    pub async fn do_not_cache_next(
        &mut self,
        request: Request,
        deadline: Instant,
    ) -> Result<Reply, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.ensure_active()?;
        if !state::cache_mark_allowed(self.mode, CacheMark::No) {
            return Err(Error::unsent(
                Kind::Refused("CLIENT CACHING NO requires OPTOUT tracking"),
                Stage::Check,
            ));
        }
        self.cache_marked_next(request, "NO", deadline).await
    }

    /// Send CLIENT TRACKING OFF on the owned data socket and finish its
    /// invalidation lifecycle as `Disabled` after Redis returns exact `+OK`.
    ///
    /// A complete Redis error keeps the still-enabled connection usable. An
    /// unexpected reply, cancellation or uncertain exchange retires the pair
    /// and records `Lost`; the command is never retried. Exact `+OK` retires
    /// the data socket and wakes a pending invalidation read with `Disabled`.
    pub async fn disable(&mut self, deadline: Instant) -> Result<(), Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.ensure_active()?;
        if deadline <= Instant::now() {
            return Err(Error::unsent(Kind::TimedOut, Stage::Reply));
        }
        let mut request = Request::new("CLIENT").arg("TRACKING").arg("OFF");
        if request.encoded_len() > self.config.max_command_bytes {
            return Err(Error::unsent(Kind::TooLarge, Stage::Check));
        }

        let mut operation = self.begin()?;
        match operation
            .line()
            .run(request, Place::Refused, deadline, Stage::Reply)
            .await
        {
            Ok(reply) if matches!(reply.value(), Value::Status(b"OK")) => {
                let disabled = operation.lifecycle.finish(LifecycleEvent::Disabled);
                operation.retire();
                if disabled {
                    Ok(())
                } else {
                    Err(closed_error())
                }
            }
            Err(error) if error.sent() == Sent::Answered => {
                operation.restore()?;
                Err(error)
            }
            Err(error) => Err(error),
            Ok(_) => Err(protocol_error()),
        }
    }

    async fn cache_marked_next(
        &mut self,
        mut request: Request,
        mark: &str,
        deadline: Instant,
    ) -> Result<Reply, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        if !state::ordinary_request_allowed(
            request.command_count(),
            request.place() == Place::Shared,
        ) {
            return Err(Error::unsent(
                Kind::Refused("tracking requires one ordinary command"),
                Stage::Check,
            ));
        }
        if deadline <= Instant::now() {
            return Err(Error::unsent(Kind::TimedOut, Stage::Reply));
        }

        let mut caching = Request::new("CLIENT").arg("CACHING").arg(mark);
        let Some(bytes) = caching.encoded_len().checked_add(request.encoded_len()) else {
            return Err(Error::unsent(Kind::TooLarge, Stage::Check));
        };
        if bytes > self.config.max_command_bytes {
            return Err(Error::unsent(Kind::TooLarge, Stage::Check));
        }

        let mut operation = self.begin()?;
        let acknowledgement = operation
            .line()
            .run(caching, Place::Refused, deadline, Stage::Reply)
            .await?;
        if !matches!(acknowledgement.value(), Value::Status(b"OK")) {
            return Err(protocol_error());
        }
        if !operation.lifecycle.is_active() {
            return Err(closed_error());
        }
        let reply = operation
            .line()
            .run(request, Place::Shared, deadline, Stage::Reply)
            .await?;
        if !operation.lifecycle.is_active() {
            return Err(closed_error());
        }
        operation.restore()?;
        Ok(reply)
    }

    fn ensure_active(&mut self) -> Result<(), Error> {
        if self.lifecycle.is_active() {
            Ok(())
        } else {
            self.close();
            Err(closed_error())
        }
    }

    fn begin(&mut self) -> Result<InFlight<'_, S>, Error> {
        let Some(next) = transition(self.state, Event::Begin) else {
            return Err(closed_error());
        };
        self.state = next;
        let Some(line) = self.line.take() else {
            self.state = State::Closed;
            self.lifecycle.finish(LifecycleEvent::Lost);
            return Err(closed_error());
        };
        Ok(InFlight {
            slot: &mut self.line,
            state: &mut self.state,
            lifecycle: Arc::clone(&self.lifecycle),
            line: Some(line),
            restored: false,
        })
    }

    fn close(&mut self) {
        self.state = State::Closed;
        self.line = None;
        self.lifecycle.finish(LifecycleEvent::Lost);
    }
}

impl<S, I> Drop for TrackingData<S, I> {
    fn drop(&mut self) {
        self.lifecycle.finish(LifecycleEvent::Lost);
    }
}

impl<S, I> fmt::Debug for TrackingData<S, I> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TrackingData")
            .field("config", &self.config)
            .field("mode", &self.mode)
            .field("state", &self.state)
            .field("invalidation_lifecycle", &self.lifecycle.status())
            .finish_non_exhaustive()
    }
}

/// Pull-based reader for the redirected RESP2 invalidation stream.
pub struct InvalidationReader<S> {
    line: Option<Line<S>>,
    max_invalidated_keys: usize,
    reply: ReplyLimits,
    lifecycle: Arc<TrackingLifecycle>,
    state: State,
}

impl<S> InvalidationReader<S> {
    /// The shared invalidation lifecycle: active, explicitly disabled or lost.
    #[must_use]
    pub fn lifecycle(&self) -> InvalidationLifecycle {
        self.lifecycle.status()
    }

    /// Read one bounded key invalidation or flush marker before deadline.
    /// A malformed or cancelled read closes both tracking handles; no
    /// reconnect or resubscribe is attempted.
    pub async fn next(&mut self, deadline: Instant) -> Result<Invalidation, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        if !self.lifecycle.is_active() {
            self.close();
            return Err(closed_error());
        }
        if deadline <= Instant::now() {
            return Err(Error::unsent(Kind::TimedOut, Stage::Reply));
        }

        let max_invalidated_keys = self.max_invalidated_keys;
        let lifecycle = Arc::clone(&self.lifecycle);
        let mut operation = self.begin()?;
        let bytes = tokio::select! {
            biased;
            () = lifecycle.wait_terminal() => return Err(closed_error()),
            reply = operation.line().read_stream_reply(deadline) => reply?,
        };
        let invalidation = parse_invalidation(&bytes, max_invalidated_keys)?;
        if !operation.lifecycle.is_active() {
            return Err(closed_error());
        }
        operation.restore()?;
        Ok(invalidation)
    }

    fn begin(&mut self) -> Result<InFlight<'_, S>, Error> {
        let Some(next) = transition(self.state, Event::Begin) else {
            return Err(closed_error());
        };
        self.state = next;
        let Some(line) = self.line.take() else {
            self.state = State::Closed;
            self.lifecycle.finish(LifecycleEvent::Lost);
            return Err(closed_error());
        };
        Ok(InFlight {
            slot: &mut self.line,
            state: &mut self.state,
            lifecycle: Arc::clone(&self.lifecycle),
            line: Some(line),
            restored: false,
        })
    }

    fn close(&mut self) {
        self.state = State::Closed;
        self.line = None;
        self.lifecycle.finish(LifecycleEvent::Lost);
    }
}

impl<S> Drop for InvalidationReader<S> {
    fn drop(&mut self) {
        self.lifecycle.finish(LifecycleEvent::Lost);
    }
}

impl<S> fmt::Debug for InvalidationReader<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InvalidationReader")
            .field("max_invalidated_keys", &self.max_invalidated_keys)
            .field("reply", &self.reply)
            .field("state", &self.state)
            .field("lifecycle", &self.lifecycle.status())
            .finish_non_exhaustive()
    }
}

struct TrackingLifecycle {
    state: AtomicU8,
    waker: AtomicWaker,
}

impl TrackingLifecycle {
    fn new() -> Self {
        Self {
            state: AtomicU8::new(Lifecycle::Active as u8),
            waker: AtomicWaker::new(),
        }
    }

    fn status(&self) -> Lifecycle {
        match self.state.load(Ordering::Acquire) {
            value if value == Lifecycle::Active as u8 => Lifecycle::Active,
            value if value == Lifecycle::Disabled as u8 => Lifecycle::Disabled,
            _ => Lifecycle::Lost,
        }
    }

    fn is_active(&self) -> bool {
        self.status() == Lifecycle::Active
    }

    fn finish(&self, event: LifecycleEvent) -> bool {
        loop {
            let current = self.status();
            let next = state::lifecycle_transition(current, event);
            if current == next {
                return false;
            }
            if self
                .state
                .compare_exchange(
                    current as u8,
                    next as u8,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                self.waker.wake();
                return true;
            }
        }
    }

    async fn wait_terminal(&self) {
        poll_fn(|context| {
            if !self.is_active() {
                return Poll::Ready(());
            }
            self.waker.register(context.waker());
            if self.is_active() {
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        })
        .await
    }
}

struct InFlight<'a, S> {
    slot: &'a mut Option<Line<S>>,
    state: &'a mut State,
    lifecycle: Arc<TrackingLifecycle>,
    line: Option<Line<S>>,
    restored: bool,
}

impl<S> InFlight<'_, S> {
    fn line(&mut self) -> &mut Line<S> {
        self.line
            .as_mut()
            .expect("an in-flight tracking operation owns its socket")
    }

    fn restore(mut self) -> Result<(), Error> {
        if !self.lifecycle.is_active() {
            return Err(closed_error());
        }
        let Some(next) = transition(*self.state, Event::Complete) else {
            return Err(protocol_error());
        };
        let Some(line) = self.line.take() else {
            return Err(closed_error());
        };
        *self.state = next;
        *self.slot = Some(line);
        self.restored = true;
        Ok(())
    }

    fn retire(mut self) {
        *self.state = State::Closed;
        *self.slot = None;
        self.line = None;
        self.restored = true;
    }
}

impl<S> Drop for InFlight<'_, S> {
    fn drop(&mut self) {
        if !self.restored {
            *self.state = transition(*self.state, Event::Failed).unwrap_or(State::Closed);
            *self.slot = None;
            self.lifecycle.finish(LifecycleEvent::Lost);
        }
    }
}

fn parse_subscription_ack(bytes: &[u8]) -> Result<(), Error> {
    let Some(value) = Values::new(bytes, 1).next() else {
        return Err(protocol_error());
    };
    if let Value::Error(error) = value {
        return Err(Error::answered(error).at(Stage::Reply));
    }
    let Value::Array(mut fields) = value else {
        return Err(protocol_error());
    };
    if !matches!(fields.next(), Some(Value::Bulk(b"subscribe")))
        || !matches!(fields.next(), Some(Value::Bulk(INVALIDATION_CHANNEL)))
        || !matches!(fields.next(), Some(Value::Integer(1)))
        || fields.next().is_some()
    {
        return Err(protocol_error());
    }
    Ok(())
}

fn parse_invalidation(bytes: &[u8], maximum: usize) -> Result<Invalidation, Error> {
    let Some(value) = Values::new(bytes, 1).next() else {
        return Err(protocol_error());
    };
    if let Value::Error(error) = value {
        return Err(Error::answered(error).at(Stage::Reply));
    }
    let Value::Array(mut fields) = value else {
        return Err(protocol_error());
    };
    if !matches!(fields.next(), Some(Value::Bulk(b"message")))
        || !matches!(fields.next(), Some(Value::Bulk(INVALIDATION_CHANNEL)))
    {
        return Err(protocol_error());
    }
    let invalidation = match fields.next() {
        Some(Value::Null | Value::NullArray) => Invalidation::All,
        Some(Value::Array(keys)) => {
            let count = keys.len();
            if !state::invalidation_count_allowed(count, maximum) {
                return Err(limit_error());
            }
            let mut copied = Vec::with_capacity(count);
            for key in keys {
                let Value::Bulk(key) = key else {
                    return Err(protocol_error());
                };
                copied.push(key.to_vec());
            }
            Invalidation::Keys(copied)
        }
        _ => return Err(protocol_error()),
    };
    if fields.next().is_some() {
        return Err(protocol_error());
    }
    Ok(invalidation)
}

fn protocol_error() -> Error {
    Error::new(
        Kind::Protocol(Violation::Framing),
        Stage::Reply,
        Sent::Unknown,
    )
}

fn limit_error() -> Error {
    Error::new(
        Kind::Protocol(Violation::Limit),
        Stage::Reply,
        Sent::Unknown,
    )
}

fn closed_error() -> Error {
    Error::unsent(Kind::Closed, Stage::Reply)
}

#[cfg(test)]
mod tests {
    use super::{INVALIDATION_CHANNEL, parse_invalidation, parse_subscription_ack};
    use crate::{Invalidation, Kind, Violation};

    #[test]
    fn subscribe_ack_requires_the_exact_resp2_invalidation_target() {
        let mut good = format!(
            concat!("*3\r\n$9\r\nsubscribe\r\n$", "{}\r\n"),
            INVALIDATION_CHANNEL.len()
        )
        .into_bytes();
        good.extend_from_slice(INVALIDATION_CHANNEL);
        good.extend_from_slice(b"\r\n:1\r\n");
        assert!(parse_subscription_ack(&good).is_ok());
        assert!(
            parse_subscription_ack(b"*3\r\n$9\r\nsubscribe\r\n$7\r\notherxx\r\n:1\r\n").is_err()
        );
        assert!(
            parse_subscription_ack(
                b"*3\r\n$9\r\nsubscribe\r\n$20\r\n__redis__:invalidate\r\n:2\r\n"
            )
            .is_err()
        );
    }

    #[test]
    fn invalidations_require_key_arrays_or_a_null_flush_marker() {
        let mut wire = format!(
            concat!("*3\r\n$7\r\nmessage\r\n$", "{}\r\n"),
            INVALIDATION_CHANNEL.len()
        )
        .into_bytes();
        wire.extend_from_slice(INVALIDATION_CHANNEL);
        wire.extend_from_slice(b"\r\n*2\r\n$1\r\na\r\n$1\r\nb\r\n");
        assert_eq!(
            parse_invalidation(&wire, 2).unwrap(),
            Invalidation::Keys(vec![b"a".to_vec(), b"b".to_vec()])
        );

        let mut flush = format!(
            concat!("*3\r\n$7\r\nmessage\r\n$", "{}\r\n"),
            INVALIDATION_CHANNEL.len()
        )
        .into_bytes();
        flush.extend_from_slice(INVALIDATION_CHANNEL);
        flush.extend_from_slice(b"\r\n$-1\r\n");
        assert_eq!(parse_invalidation(&flush, 2).unwrap(), Invalidation::All);

        assert!(matches!(
            parse_invalidation(&wire, 1).unwrap_err().kind(),
            Kind::Protocol(Violation::Limit)
        ));
        assert!(
            parse_invalidation(
                b"*3\r\n$7\r\nmessage\r\n$6\r\nwrong!\r\n*1\r\n$1\r\na\r\n",
                2
            )
            .is_err()
        );
    }
}
