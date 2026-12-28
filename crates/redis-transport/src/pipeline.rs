//! Bounded pipeline admission for independent RESP2 requests.
//!
//! Queue slots, encoded wire bytes, in-flight batches and retained replies
//! are separate limits.  A request that cannot fit is refused before its
//! buffer is allocated.  Capacity returns when the matching lifetime ends:
//! dispatch, cancellation, timeout, disconnect, or dropping a retained view.

use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

use tokio::{
    sync::Notify,
    time::{Instant, timeout_at},
};

use crate::{
    error::{Error, Kind, Stage},
    request::Request,
};

/// Configurable bounds for queued work, batches and retained replies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PipelineLimits {
    /// Commands that may wait, including those still being encoded.
    pub queue_commands: usize,
    /// Encoded bytes of those commands, including RESP framing and prefixes.
    pub queue_bytes: usize,
    /// Most commands in a batch of more than one request.
    pub batch_commands: usize,
    /// Soft byte target for a multi-request batch.  One valid request may
    /// exceed this and still run alone, up to [`Self::queue_bytes`].
    pub batch_bytes: usize,
    /// Batches that may be unanswered at once.
    pub in_flight_batches: usize,
    /// Reply views a caller may hold, including answers still in flight.
    pub retained_replies: usize,
    /// Combined wire bytes of those retained views.
    pub retained_bytes: usize,
}

impl Default for PipelineLimits {
    fn default() -> Self {
        Self {
            queue_commands: 1024,
            queue_bytes: 4 * 1024 * 1024,
            batch_commands: 64,
            batch_bytes: 16 * 1024,
            in_flight_batches: 2,
            retained_replies: 1024,
            retained_bytes: 64 * 1024 * 1024,
        }
    }
}

impl PipelineLimits {
    /// Clamp every count to at least one so a configured zero cannot stall
    /// the connection by refusing even a lone request.
    #[must_use]
    pub fn clamped(self) -> Self {
        Self {
            queue_commands: self.queue_commands.max(1),
            queue_bytes: self.queue_bytes.max(1),
            batch_commands: self.batch_commands.max(1),
            batch_bytes: self.batch_bytes.max(1),
            in_flight_batches: self.in_flight_batches.max(1),
            retained_replies: self.retained_replies.max(1),
            retained_bytes: self.retained_bytes.max(1),
        }
    }
}

fn digits(number: usize) -> usize {
    number.checked_ilog10().unwrap_or(0) as usize + 1
}

/// Exact RESP2 length of one command, including framing.  `None` if the
/// command is empty, the length overflows, or it exceeds `limit`.
#[must_use]
pub fn command_len<'a, I>(fields: I, limit: usize) -> Option<usize>
where
    I: IntoIterator<Item = &'a [u8]>,
{
    let mut count = 0usize;
    // `*<count>\r\n` is filled in after the field count is known.
    let mut size = 0usize;
    for field in fields {
        count = count.checked_add(1)?;
        // `$<len>\r\n<body>\r\n`
        let extra = 5usize
            .checked_add(digits(field.len()))?
            .checked_add(field.len())?;
        size = size.checked_add(extra)?;
        if size > limit {
            return None;
        }
    }
    if count == 0 {
        return None;
    }
    size = size.checked_add(3 + digits(count))?;
    (size <= limit).then_some(size)
}

/// Length of a command whose field at `index` is `prefix` followed by `field`.
#[must_use]
pub fn prefixed_command_len(
    fields: &[&[u8]],
    index: usize,
    prefix: &[u8],
    limit: usize,
) -> Option<usize> {
    if index == 0 || index >= fields.len() {
        return None;
    }
    let joined_len = prefix.len().checked_add(fields[index].len())?;
    // Size the joined field without allocating its bytes or copying the slice.
    let mut count = 0usize;
    let mut size = 0usize;
    for (at, field) in fields.iter().enumerate() {
        count += 1;
        let len = if at == index { joined_len } else { field.len() };
        size = size.checked_add(5 + digits(len) + len)?;
        if size > limit {
            return None;
        }
    }
    size = size.checked_add(3 + digits(count))?;
    (count > 0 && size <= limit).then_some(size)
}

/// Encode one command after proving it fits in `limit`.  The buffer is
/// allocated only after that check.
pub fn encode_command(fields: &[&[u8]], limit: usize) -> Result<Vec<u8>, Error> {
    let size = command_len(fields.iter().copied(), limit)
        .ok_or_else(|| Error::unsent(Kind::TooLarge, Stage::Check))?;
    let mut out = Vec::with_capacity(size);
    write_command(&mut out, fields);
    debug_assert_eq!(out.len(), size);
    Ok(out)
}

/// Encode `prefix` + field `index` after the same preflight.
pub fn encode_prefixed(
    fields: &[&[u8]],
    index: usize,
    prefix: &[u8],
    limit: usize,
) -> Result<Vec<u8>, Error> {
    let size = prefixed_command_len(fields, index, prefix, limit)
        .ok_or_else(|| Error::unsent(Kind::TooLarge, Stage::Check))?;
    let mut joined = Vec::with_capacity(prefix.len() + fields[index].len());
    joined.extend_from_slice(prefix);
    joined.extend_from_slice(fields[index]);
    let mut replaced: Vec<&[u8]> = fields.to_vec();
    replaced[index] = &joined;
    let mut out = Vec::with_capacity(size);
    write_command(&mut out, &replaced);
    debug_assert_eq!(out.len(), size);
    Ok(out)
}

fn write_command(out: &mut Vec<u8>, fields: &[&[u8]]) {
    out.push(b'*');
    out.extend_from_slice(fields.len().to_string().as_bytes());
    out.extend_from_slice(b"\r\n");
    for field in fields {
        out.push(b'$');
        out.extend_from_slice(field.len().to_string().as_bytes());
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(field);
        out.extend_from_slice(b"\r\n");
    }
}

/// Build a [`Request`] only after its encoded size, including framing, fits.
pub fn bounded_request(name: &str, args: &[&[u8]], limit: usize) -> Result<Request, Error> {
    let mut fields = Vec::with_capacity(1 + args.len());
    fields.push(name.as_bytes());
    fields.extend_from_slice(args);
    let _ = command_len(fields.iter().copied(), limit)
        .ok_or_else(|| Error::unsent(Kind::TooLarge, Stage::Check))?;
    Ok(Request::new(name).args(args.iter().copied()))
}

/// Live occupancy of one pipeline.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Occupied {
    pub queued_commands: usize,
    pub queued_bytes: usize,
    pub in_flight_batches: usize,
    pub retained_replies: usize,
    pub retained_bytes: usize,
}

/// Admission counters for one connection.  Callers share this through [`Arc`].
pub struct Admission {
    limits: PipelineLimits,
    queued_commands: AtomicUsize,
    queued_bytes: AtomicUsize,
    in_flight: AtomicUsize,
    retained_replies: AtomicUsize,
    retained_bytes: AtomicUsize,
    closed: AtomicBool,
    freed: Notify,
}

/// Queue credit held until dispatch, cancellation or disconnect.
pub struct Queued {
    owner: Arc<Admission>,
    commands: usize,
    bytes: usize,
}

impl std::fmt::Debug for Queued {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Queued")
            .field("commands", &self.commands)
            .field("bytes", &self.bytes)
            .finish_non_exhaustive()
    }
}

/// In-flight batch credit held until every reply of the batch is consumed.
pub struct InFlight {
    owner: Arc<Admission>,
}

impl std::fmt::Debug for InFlight {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("InFlight").finish_non_exhaustive()
    }
}

/// Retained reply credit held until the view is dropped.
pub struct Held {
    owner: Arc<Admission>,
    bytes: usize,
}

impl std::fmt::Debug for Held {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Held")
            .field("bytes", &self.bytes)
            .finish_non_exhaustive()
    }
}

impl Admission {
    #[must_use]
    pub fn new(limits: PipelineLimits) -> Arc<Self> {
        Arc::new(Self {
            limits: limits.clamped(),
            queued_commands: AtomicUsize::new(0),
            queued_bytes: AtomicUsize::new(0),
            in_flight: AtomicUsize::new(0),
            retained_replies: AtomicUsize::new(0),
            retained_bytes: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
            freed: Notify::new(),
        })
    }

    #[must_use]
    pub fn limits(&self) -> PipelineLimits {
        self.limits
    }

    #[must_use]
    pub fn occupied(&self) -> Occupied {
        Occupied {
            queued_commands: self.queued_commands.load(Ordering::Acquire),
            queued_bytes: self.queued_bytes.load(Ordering::Acquire),
            in_flight_batches: self.in_flight.load(Ordering::Acquire),
            retained_replies: self.retained_replies.load(Ordering::Acquire),
            retained_bytes: self.retained_bytes.load(Ordering::Acquire),
        }
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.freed.notify_waiters();
    }

    fn closed_error() -> Error {
        Error::unsent(Kind::Closed, Stage::Queue)
    }

    fn too_large() -> Error {
        Error::unsent(Kind::TooLarge, Stage::Check)
    }

    /// Whether this request can ever enter the queue.
    #[must_use]
    pub fn fits(&self, commands: usize, bytes: usize) -> bool {
        commands > 0
            && commands <= self.limits.queue_commands
            && bytes > 0
            && bytes <= self.limits.queue_bytes
    }

    fn try_queue(&self, commands: usize, bytes: usize) -> Result<bool, Error> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Self::closed_error());
        }
        if !self.fits(commands, bytes) {
            return Err(Self::too_large());
        }
        loop {
            let queued_commands = self.queued_commands.load(Ordering::Acquire);
            let queued_bytes = self.queued_bytes.load(Ordering::Acquire);
            if queued_commands + commands > self.limits.queue_commands
                || queued_bytes + bytes > self.limits.queue_bytes
            {
                return Ok(false);
            }
            if self
                .queued_commands
                .compare_exchange(
                    queued_commands,
                    queued_commands + commands,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_err()
            {
                continue;
            }
            if self
                .queued_bytes
                .compare_exchange(
                    queued_bytes,
                    queued_bytes + bytes,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                return Ok(true);
            }
            self.queued_commands.fetch_sub(commands, Ordering::AcqRel);
            self.freed.notify_waiters();
        }
    }

    /// Reserve queue credit, waiting until `deadline` if the queue is full.
    pub async fn admit(
        self: &Arc<Self>,
        commands: usize,
        bytes: usize,
        deadline: Instant,
    ) -> Result<Queued, Error> {
        if Instant::now() >= deadline {
            return Err(Error::unsent(Kind::TimedOut, Stage::Queue));
        }
        if self.try_queue(commands, bytes)? {
            return Ok(Queued {
                owner: Arc::clone(self),
                commands,
                bytes,
            });
        }
        timeout_at(deadline, async {
            loop {
                let freed = self.freed.notified();
                if self.try_queue(commands, bytes)? {
                    return Ok(Queued {
                        owner: Arc::clone(self),
                        commands,
                        bytes,
                    });
                }
                freed.await;
            }
        })
        .await
        .unwrap_or_else(|_| Err(Error::unsent(Kind::TimedOut, Stage::Queue)))
    }

    /// Move a queued request into an in-flight batch.  A lone request takes
    /// a batch of its own immediately.
    pub fn dispatch(self: &Arc<Self>, queued: Queued) -> Result<InFlight, Error> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Self::closed_error());
        }
        if self.in_flight.load(Ordering::Acquire) >= self.limits.in_flight_batches {
            return Err(Error::unsent(
                Kind::Refused("in-flight batch limit"),
                Stage::Queue,
            ));
        }
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        drop(queued);
        Ok(InFlight {
            owner: Arc::clone(self),
        })
    }

    fn try_retain(&self) -> Result<bool, Error> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Self::closed_error());
        }
        let mut used = self.retained_replies.load(Ordering::Relaxed);
        loop {
            if used >= self.limits.retained_replies {
                return Ok(false);
            }
            match self.retained_replies.compare_exchange_weak(
                used,
                used + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Ok(true),
                Err(now) => used = now,
            }
        }
    }

    /// Reserve one retained-reply slot.  Bytes are charged when the view exists.
    pub async fn reserve_reply(self: &Arc<Self>, deadline: Instant) -> Result<Held, Error> {
        if Instant::now() >= deadline {
            return Err(Error::unsent(Kind::TimedOut, Stage::Queue));
        }
        if self.try_retain()? {
            return Ok(Held {
                owner: Arc::clone(self),
                bytes: 0,
            });
        }
        timeout_at(deadline, async {
            loop {
                let freed = self.freed.notified();
                if self.try_retain()? {
                    return Ok(Held {
                        owner: Arc::clone(self),
                        bytes: 0,
                    });
                }
                freed.await;
            }
        })
        .await
        .unwrap_or_else(|_| Err(Error::unsent(Kind::TimedOut, Stage::Queue)))
    }

    /// Whether a new caller may start while retained views occupy the budget.
    #[must_use]
    pub fn retained_open(&self) -> bool {
        self.retained_replies.load(Ordering::Acquire) < self.limits.retained_replies
            && self.retained_bytes.load(Ordering::Acquire) < self.limits.retained_bytes
    }
}

impl Queued {
    #[must_use]
    pub fn commands(&self) -> usize {
        self.commands
    }

    #[must_use]
    pub fn bytes(&self) -> usize {
        self.bytes
    }
}

impl Drop for Queued {
    fn drop(&mut self) {
        self.owner
            .queued_commands
            .fetch_sub(self.commands, Ordering::AcqRel);
        self.owner
            .queued_bytes
            .fetch_sub(self.bytes, Ordering::AcqRel);
        self.owner.freed.notify_waiters();
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.owner.in_flight.fetch_sub(1, Ordering::AcqRel);
        self.owner.freed.notify_waiters();
    }
}

impl Held {
    /// Charge the reply's wire bytes.  A view larger than the remaining
    /// budget is still kept; further admissions wait until it is dropped.
    pub fn charge(&mut self, bytes: usize) {
        if self.bytes != 0 {
            self.owner
                .retained_bytes
                .fetch_sub(self.bytes, Ordering::AcqRel);
        }
        self.bytes = bytes;
        self.owner.retained_bytes.fetch_add(bytes, Ordering::AcqRel);
        if !self.owner.retained_open() {
            self.owner.freed.notify_waiters();
        }
    }

    #[must_use]
    pub fn bytes(&self) -> usize {
        self.bytes
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.owner.retained_replies.fetch_sub(1, Ordering::AcqRel);
        if self.bytes != 0 {
            self.owner
                .retained_bytes
                .fetch_sub(self.bytes, Ordering::AcqRel);
        }
        self.owner.freed.notify_waiters();
    }
}

/// Slot-and-byte budget used by a shared connection for retained replies.
pub(crate) struct RetainedBudget {
    inner: Arc<Admission>,
}

impl RetainedBudget {
    pub(crate) fn new(replies: usize, bytes: usize) -> Self {
        Self {
            inner: Admission::new(PipelineLimits {
                retained_replies: replies,
                retained_bytes: bytes,
                ..PipelineLimits::default()
            }),
        }
    }

    pub(crate) fn close(&self) {
        self.inner.close();
    }

    pub(crate) fn try_reserve(&self) -> Option<Held> {
        if self.inner.closed.load(Ordering::Acquire) || !self.inner.retained_open() {
            return None;
        }
        match self.inner.try_retain() {
            Ok(true) => Some(Held {
                owner: Arc::clone(&self.inner),
                bytes: 0,
            }),
            _ => None,
        }
    }

    pub(crate) async fn reserve(&self, deadline: Instant) -> Result<Held, Error> {
        if Instant::now() >= deadline {
            return Err(Error::unsent(Kind::TimedOut, Stage::Queue));
        }
        if let Some(hold) = self.try_reserve() {
            return Ok(hold);
        }
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(Error::unsent(Kind::Closed, Stage::Queue));
        }
        timeout_at(deadline, async {
            loop {
                let freed = self.inner.freed.notified();
                if self.inner.closed.load(Ordering::Acquire) {
                    return Err(Error::unsent(Kind::Closed, Stage::Queue));
                }
                if self.inner.retained_open() && self.inner.try_retain()? {
                    return Ok(Held {
                        owner: Arc::clone(&self.inner),
                        bytes: 0,
                    });
                }
                freed.await;
            }
        })
        .await
        .unwrap_or_else(|_| Err(Error::unsent(Kind::TimedOut, Stage::Queue)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        pin::pin,
        task::{Context, Waker},
        time::Duration,
    };

    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use crate::{Kind, Reply, Sent, SharedConfig, Stage, Value, share_verified};

    fn ping_len() -> usize {
        command_len([b"PING".as_slice()], 64).unwrap()
    }

    #[test]
    fn framing_and_prefixes_count_before_any_buffer() {
        let ping = command_len([b"PING".as_slice()], 64).unwrap();
        assert_eq!(ping, b"*1\r\n$4\r\nPING\r\n".len());
        let get = command_len([b"GET".as_slice(), b"key"], 64).unwrap();
        assert_eq!(get, b"*2\r\n$3\r\nGET\r\n$3\r\nkey\r\n".len());
        assert!(command_len([b"GET".as_slice(), b"key"], get - 1).is_none());
        let prefixed =
            prefixed_command_len(&[b"GET".as_slice(), b"row"], 1, b"tenant:", get + 16).unwrap();
        assert_eq!(
            prefixed,
            command_len([b"GET".as_slice(), b"tenant:row"], 64).unwrap()
        );
        let encoded = encode_command(&[b"GET".as_slice(), b"key"], get).unwrap();
        assert_eq!(encoded.len(), get);
        let refused = encode_command(&[b"GET".as_slice(), &[b'x'; 32]], 16).unwrap_err();
        assert_eq!(
            (refused.kind(), refused.stage()),
            (&Kind::TooLarge, Stage::Check)
        );
        let request = bounded_request("GET", &[b"key"], 8).unwrap_err();
        assert_eq!(request.kind(), &Kind::TooLarge);
        assert!(bounded_request("GET", &[b"key"], 64).is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn queue_and_byte_limits_recover_after_cancel_timeout_and_close() {
        let admission = Admission::new(PipelineLimits {
            queue_commands: 2,
            queue_bytes: ping_len() * 2,
            ..PipelineLimits::default()
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        let first = admission.admit(1, ping_len(), deadline).await.unwrap();
        let second = admission.admit(1, ping_len(), deadline).await.unwrap();
        assert_eq!(admission.occupied().queued_commands, 2);
        let mut blocked = pin!(admission.admit(1, ping_len(), deadline));
        assert!(
            blocked
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        drop(first);
        let third = blocked.await.unwrap();
        drop((second, third));
        assert_eq!(admission.occupied().queued_commands, 0);

        let held = admission.admit(1, ping_len(), deadline).await.unwrap();
        let held2 = admission.admit(1, ping_len(), deadline).await.unwrap();
        let timed = admission
            .admit(1, ping_len(), Instant::now() + Duration::from_millis(10))
            .await
            .unwrap_err();
        assert_eq!(timed.kind(), &Kind::TimedOut);
        drop((held, held2));

        let oversized = admission
            .admit(1, ping_len() * 3, deadline)
            .await
            .unwrap_err();
        assert_eq!(oversized.kind(), &Kind::TooLarge);
        admission.close();
        let closed = admission.admit(1, ping_len(), deadline).await.unwrap_err();
        assert_eq!(closed.kind(), &Kind::Closed);
        assert_eq!(admission.occupied(), Occupied::default());
    }

    #[tokio::test(start_paused = true)]
    async fn in_flight_batches_and_retained_views_return_at_their_lifetime() {
        let admission = Admission::new(PipelineLimits {
            queue_commands: 4,
            queue_bytes: 1024,
            in_flight_batches: 1,
            retained_replies: 1,
            retained_bytes: 16,
            ..PipelineLimits::default()
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        let queued = admission.admit(1, ping_len(), deadline).await.unwrap();
        let flight = admission.dispatch(queued).unwrap();
        assert_eq!(admission.occupied().in_flight_batches, 1);
        assert_eq!(admission.occupied().queued_commands, 0);
        let next = admission.admit(1, ping_len(), deadline).await.unwrap();
        assert!(admission.dispatch(next).is_err());
        drop(flight);
        let queued = admission.admit(1, ping_len(), deadline).await.unwrap();
        let flight = admission.dispatch(queued).unwrap();
        drop(flight);

        let mut held = admission.reserve_reply(deadline).await.unwrap();
        held.charge(8);
        assert_eq!(admission.occupied().retained_replies, 1);
        let mut blocked = pin!(admission.reserve_reply(deadline));
        assert!(
            blocked
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        drop(held);
        let mut again = blocked.await.unwrap();
        again.charge(32);
        assert!(!admission.retained_open());
        drop(again);
        assert!(admission.retained_open());
        assert_eq!(admission.occupied().retained_replies, 0);
        assert_eq!(admission.occupied().retained_bytes, 0);
    }

    async fn expect_ping(peer: &mut tokio::io::DuplexStream) {
        let mut got = vec![0; ping_len()];
        peer.read_exact(&mut got).await.unwrap();
        assert_eq!(got, b"*1\r\n$4\r\nPING\r\n");
    }

    #[tokio::test(start_paused = true)]
    async fn a_lone_request_leaves_at_once_and_pipeline_errors_stay_in_order() {
        let (io, mut peer) = duplex(4096);
        let shared = share_verified(io, SharedConfig::default());
        let start = Instant::now();
        let deadline = start + Duration::from_secs(2);
        let query = shared.run(Request::new("PING"), deadline);
        let (reply, ()) = tokio::join!(query, async {
            expect_ping(&mut peer).await;
            peer.write_all(b"+PONG\r\n").await.unwrap();
        });
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert!(matches!(reply.unwrap().value(), Value::Status(b"PONG")));

        let pipeline = Request::new("PING").and("GET").arg("missing").and("PING");
        let query = shared.run(pipeline, deadline);
        let (reply, ()) = tokio::join!(query, async {
            let mut got = vec![0; 128];
            let n = peer.read(&mut got).await.unwrap();
            assert!(got[..n].windows(4).any(|w| w == b"PING"));
            peer.write_all(b"+PONG\r\n-WRONGTYPE no\r\n+PONG\r\n")
                .await
                .unwrap();
        });
        let reply = reply.unwrap();
        let mut values = reply.values();
        assert!(matches!(values.next(), Some(Value::Status(b"PONG"))));
        assert!(
            matches!(values.next(), Some(Value::Error(error)) if error.code() == Some("WRONGTYPE"))
        );
        assert!(matches!(values.next(), Some(Value::Status(b"PONG"))));
        assert!(values.next().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_server_bounds_many_small_commands_and_then_recovers() {
        let (io, mut peer) = duplex(64 * 1024);
        let shared = share_verified(
            io,
            SharedConfig {
                batches: 1,
                far_batches: 1,
                batch_commands: 1,
                queue_commands: 2,
                queue_bytes: 256,
                ..SharedConfig::default()
            },
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        let first = shared.clone();
        let in_flight =
            tokio::spawn(async move { first.run(Request::new("PING"), deadline).await });
        expect_ping(&mut peer).await;
        let mut queued = Vec::new();
        for _ in 0..2 {
            let shared = shared.clone();
            queued.push(tokio::spawn(async move {
                shared.run(Request::new("PING"), deadline).await
            }));
            tokio::task::yield_now().await;
        }
        let overflow = shared.clone();
        let blocked =
            tokio::spawn(async move { overflow.run(Request::new("PING"), deadline).await });
        tokio::task::yield_now().await;
        assert!(!blocked.is_finished());

        peer.write_all(b"+PONG\r\n").await.unwrap();
        assert!(matches!(
            in_flight.await.unwrap().unwrap().value(),
            Value::Status(b"PONG")
        ));
        for _ in 0..3 {
            expect_ping(&mut peer).await;
            peer.write_all(b"+PONG\r\n").await.unwrap();
        }
        for task in queued {
            assert!(matches!(
                task.await.unwrap().unwrap().value(),
                Value::Status(b"PONG")
            ));
        }
        assert!(matches!(
            blocked.await.unwrap().unwrap().value(),
            Value::Status(b"PONG")
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn held_reply_views_stay_charged_until_dropped() {
        let (io, mut peer) = duplex(4096);
        let shared = share_verified(
            io,
            SharedConfig {
                retained_replies: 1,
                retained_bytes: 64,
                ..SharedConfig::default()
            },
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        let first = shared.clone();
        let query = tokio::spawn(async move { first.run(Request::new("PING"), deadline).await });
        expect_ping(&mut peer).await;
        peer.write_all(b"+PONG\r\n").await.unwrap();
        let held: Reply = query.await.unwrap().unwrap();
        assert!(held.wire_len() > 0);

        let second = shared.clone();
        let blocked = tokio::spawn(async move { second.run(Request::new("PING"), deadline).await });
        tokio::task::yield_now().await;
        assert!(!blocked.is_finished());
        drop(held);
        expect_ping(&mut peer).await;
        peer.write_all(b"+PONG\r\n").await.unwrap();
        assert!(matches!(
            blocked.await.unwrap().unwrap().value(),
            Value::Status(b"PONG")
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn an_oversized_command_is_refused_before_it_can_queue() {
        let large = bounded_request("GET", &[&[b'x'; 300]], 256).unwrap_err();
        assert_eq!((large.kind(), large.sent()), (&Kind::TooLarge, Sent::No));
        let (io, _peer) = duplex(4096);
        let shared = share_verified(
            io,
            SharedConfig {
                queue_bytes: 256,
                ..SharedConfig::default()
            },
        );
        let oversized = shared
            .run(
                Request::new("GET").arg(vec![b'x'; 300]),
                Instant::now() + Duration::from_secs(1),
            )
            .await
            .unwrap_err();
        assert_eq!(
            (oversized.kind(), oversized.sent()),
            (&Kind::TooLarge, Sent::No)
        );
    }
}
