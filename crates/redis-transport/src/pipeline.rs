//! Bounded pipeline admission for independent RESP2 requests.
//!
//! Queue slots, encoded wire bytes, in-flight batches and retained replies
//! are separate limits.  A request that cannot fit is refused before its
//! buffer is allocated.  Capacity returns when the matching lifetime ends:
//! dispatch, cancellation, timeout, disconnect, or dropping a retained view.

use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering, fence},
};

use tokio::{
    sync::Notify,
    time::{Instant, timeout_at},
};

use crate::{
    diagnostics::Inner,
    error::{Error, Kind, Stage},
    request::{DEC2, Request, digits, write_usize_dec},
    words::Retained,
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

/// Exact RESP2 length of one command, including framing.  `None` if the
/// command is empty, the length overflows, or it exceeds `limit`.
#[must_use]
pub fn command_len<'a, I>(fields: I, limit: usize) -> Option<usize>
where
    I: IntoIterator<Item = &'a [u8]>,
{
    command_layout(fields, limit).map(|(_, size)| size)
}

fn command_layout<'a>(
    fields: impl IntoIterator<Item = &'a [u8]>,
    limit: usize,
) -> Option<(usize, usize)> {
    let mut count = 0usize;
    // `*<count>\r\n` is filled in after the field count is known.
    let mut size = 0usize;
    for field in fields {
        count = count.checked_add(1)?;
        // `$<len>\r\n<body>\r\n`
        let extra = if field.len() < 100 {
            5 + fast_digits(field.len()) + field.len()
        } else {
            5usize
                .checked_add(digits(field.len()))?
                .checked_add(field.len())?
        };
        size = size.checked_add(extra)?;
        if size > limit {
            return None;
        }
    }
    if count == 0 {
        return None;
    }
    size = size.checked_add(3 + digits(count))?;
    (size <= limit).then_some((count, size))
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
        count = count.checked_add(1)?;
        let len = if at == index { joined_len } else { field.len() };
        let extra = if len < 100 {
            5 + fast_digits(len) + len
        } else {
            5usize.checked_add(digits(len))?.checked_add(len)?
        };
        size = size.checked_add(extra)?;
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
    encode_fields(fields.iter().copied(), limit)
        .ok_or_else(|| Error::unsent(Kind::TooLarge, Stage::Check))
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
    let mut out = Vec::with_capacity(size);
    write_command_prefixed(&mut out, fields, index, prefix);
    debug_assert_eq!(out.len(), size);
    Ok(out)
}

#[inline(always)]
fn fast_digits(number: usize) -> usize {
    if number < 10 {
        1
    } else if number < 100 {
        2
    } else {
        digits(number)
    }
}

/// Write a decimal count and its line ending into the preflighted output.
#[inline(always)]
fn write_count(out: &mut Vec<u8>, count: usize) {
    let mut decimal = [0; 20];
    out.extend_from_slice(write_usize_dec(&mut decimal, count));
    out.extend_from_slice(b"\r\n");
}

fn write_command_plain<'a>(
    out: &mut Vec<u8>,
    count: usize,
    size: usize,
    fields: impl Iterator<Item = &'a [u8]>,
) {
    if size <= 64 {
        let mut buf = [0u8; 64];
        let mut pos = 0usize;
        write_staged_count(&mut buf, &mut pos, count);
        for field in fields {
            write_staged_field(&mut buf, &mut pos, field);
        }
        out.extend_from_slice(&buf[..pos]);
    } else if count > 4 {
        let mut stage = [0u8; 512];
        let mut pos = 0usize;
        write_staged_count(&mut stage, &mut pos, count);
        for field in fields {
            if field.len() > 240 {
                if pos != 0 {
                    out.extend_from_slice(&stage[..pos]);
                    pos = 0;
                }
                write_plain_field(out, field);
                continue;
            }
            let needed = 5 + fast_digits(field.len()) + field.len();
            if stage.len() - pos < needed {
                out.extend_from_slice(&stage[..pos]);
                pos = 0;
            }
            write_staged_field(&mut stage, &mut pos, field);
        }
        if pos != 0 {
            out.extend_from_slice(&stage[..pos]);
        }
    } else {
        out.push(b'*');
        write_count(out, count);
        for field in fields {
            write_plain_field(out, field);
        }
    }
}

fn write_command_prefixed(out: &mut Vec<u8>, fields: &[&[u8]], index: usize, prefix: &[u8]) {
    out.push(b'*');
    write_count(out, fields.len());
    for field in &fields[..index] {
        write_plain_field(out, field);
    }
    write_field(out, prefix, fields[index]);
    for field in &fields[index + 1..] {
        write_plain_field(out, field);
    }
}

#[inline(always)]
fn write_staged_count<const N: usize>(buf: &mut [u8; N], pos: &mut usize, count: usize) {
    buf[*pos] = b'*';
    *pos += 1;
    if count < 10 {
        buf[*pos] = b'0' + count as u8;
        *pos += 1;
    } else if count < 100 {
        let pair = count * 2;
        buf[*pos..*pos + 2].copy_from_slice(&DEC2[pair..pair + 2]);
        *pos += 2;
    } else if count < 1_000 {
        buf[*pos] = b'0' + (count / 100) as u8;
        let pair = (count % 100) * 2;
        buf[*pos + 1..*pos + 3].copy_from_slice(&DEC2[pair..pair + 2]);
        *pos += 3;
    } else {
        let mut decimal = [0; 20];
        let digits = write_usize_dec(&mut decimal, count);
        buf[*pos..*pos + digits.len()].copy_from_slice(digits);
        *pos += digits.len();
    }
    buf[*pos..*pos + 2].copy_from_slice(b"\r\n");
    *pos += 2;
}

#[inline(always)]
fn write_staged_field<const N: usize>(buf: &mut [u8; N], pos: &mut usize, field: &[u8]) {
    let length = field.len();
    buf[*pos] = b'$';
    *pos += 1;
    if length < 10 {
        buf[*pos] = b'0' + length as u8;
        *pos += 1;
    } else if length < 100 {
        let pair = length * 2;
        buf[*pos..*pos + 2].copy_from_slice(&DEC2[pair..pair + 2]);
        *pos += 2;
    } else {
        buf[*pos] = b'0' + (length / 100) as u8;
        let pair = (length % 100) * 2;
        buf[*pos + 1..*pos + 3].copy_from_slice(&DEC2[pair..pair + 2]);
        *pos += 3;
    }
    buf[*pos..*pos + 2].copy_from_slice(b"\r\n");
    *pos += 2;
    crate::request::copy_short(&mut buf[*pos..*pos + length], field);
    *pos += length;
    buf[*pos..*pos + 2].copy_from_slice(b"\r\n");
    *pos += 2;
}

#[inline(always)]
fn write_plain_field(out: &mut Vec<u8>, field: &[u8]) {
    let length = field.len();
    if length < 10 {
        out.extend_from_slice(&[b'$', b'0' + length as u8, b'\r', b'\n']);
    } else if length < 100 {
        let pair = length * 2;
        out.extend_from_slice(&[b'$', DEC2[pair], DEC2[pair + 1], b'\r', b'\n']);
    } else {
        out.push(b'$');
        write_count(out, length);
    }
    if length <= 64 {
        crate::request::extend_short(out, field);
    } else {
        out.extend_from_slice(field);
    }
    out.extend_from_slice(b"\r\n");
}

#[inline(always)]
fn write_field(out: &mut Vec<u8>, prefix: &[u8], field: &[u8]) {
    let length = prefix.len() + field.len();
    if length < 10 {
        out.extend_from_slice(&[b'$', b'0' + length as u8, b'\r', b'\n']);
    } else if length < 100 {
        let pair = length * 2;
        out.extend_from_slice(&[b'$', DEC2[pair], DEC2[pair + 1], b'\r', b'\n']);
    } else {
        out.push(b'$');
        write_count(out, length);
    }
    if !prefix.is_empty() {
        out.extend_from_slice(prefix);
    }
    out.extend_from_slice(field);
    out.extend_from_slice(b"\r\n");
}

pub(crate) fn encode_fields<'a>(
    fields: impl Iterator<Item = &'a [u8]> + Clone,
    limit: usize,
) -> Option<Vec<u8>> {
    let (count, size) = command_layout(fields.clone(), limit)?;
    let mut out = Vec::with_capacity(size);
    write_command_plain(&mut out, count, size, fields);
    debug_assert_eq!(out.len(), size);
    Some(out)
}

/// Build a [`Request`] only after its encoded size, including framing, fits.
pub fn bounded_request(name: &str, args: &[&[u8]], limit: usize) -> Result<Request, Error> {
    let fields = std::iter::once(name.as_bytes()).chain(args.iter().copied());
    let _ =
        command_len(fields, limit).ok_or_else(|| Error::unsent(Kind::TooLarge, Stage::Check))?;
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
    waiters: AtomicUsize,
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
    owner: HeldOwner,
    bytes: usize,
}

enum HeldOwner {
    Admission(Arc<Admission>),
    Shared(Arc<Inner>),
}

struct Waiter<'a>(&'a AtomicUsize);

impl<'a> Waiter<'a> {
    fn new(waiters: &'a AtomicUsize) -> Self {
        waiters.fetch_add(1, Ordering::SeqCst);
        Self(waiters)
    }
}

impl Drop for Waiter<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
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
            waiters: AtomicUsize::new(0),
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
        self.notify_freed();
    }

    fn notify_freed(&self) {
        fence(Ordering::SeqCst);
        if self.waiters.load(Ordering::Relaxed) != 0 {
            self.freed.notify_waiters();
        }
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
            self.notify_freed();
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
                tokio::pin!(freed);
                freed.as_mut().enable();
                let _waiter = Waiter::new(&self.waiters);
                fence(Ordering::SeqCst);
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
                owner: HeldOwner::Admission(Arc::clone(self)),
                bytes: 0,
            });
        }
        timeout_at(deadline, async {
            loop {
                let freed = self.freed.notified();
                tokio::pin!(freed);
                freed.as_mut().enable();
                let _waiter = Waiter::new(&self.waiters);
                fence(Ordering::SeqCst);
                if self.try_retain()? {
                    return Ok(Held {
                        owner: HeldOwner::Admission(Arc::clone(self)),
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
        self.owner.notify_freed();
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.owner.in_flight.fetch_sub(1, Ordering::AcqRel);
        self.owner.notify_freed();
    }
}

impl Held {
    /// Charge the reply's wire bytes.  A view larger than the remaining
    /// budget is still kept; further admissions wait until it is dropped.
    pub fn charge(&mut self, bytes: usize) {
        match &self.owner {
            HeldOwner::Admission(owner) => {
                adjust_bytes(&owner.retained_bytes, self.bytes, bytes);
            }
            HeldOwner::Shared(owner) => owner.retained.charge(self.bytes, bytes),
        }
        self.bytes = bytes;
    }

    #[must_use]
    pub fn bytes(&self) -> usize {
        self.bytes
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        match &self.owner {
            HeldOwner::Admission(owner) => {
                owner.retained_replies.fetch_sub(1, Ordering::AcqRel);
                if self.bytes != 0 {
                    adjust_bytes(&owner.retained_bytes, self.bytes, 0);
                }
                owner.notify_freed();
            }
            HeldOwner::Shared(owner) => {
                if owner.retained.leave(self.bytes) {
                    owner.retained_freed.notify_waiters();
                }
            }
        }
    }
}

/// Slot-and-byte budget used by a shared connection for retained replies.
pub(crate) struct RetainedBudget {
    inner: Arc<Inner>,
}

impl RetainedBudget {
    pub(crate) fn new(inner: Arc<Inner>) -> Self {
        Self { inner }
    }

    pub(crate) fn close(&self) {
        self.inner.retained_closed.store(true, Ordering::Release);
        fence(Ordering::SeqCst);
        if self.inner.retained.waiting() {
            self.inner.retained_freed.notify_waiters();
        }
    }

    pub(crate) fn try_reserve(&self) -> Option<Held> {
        if self.inner.retained_closed.load(Ordering::Acquire) {
            return None;
        }
        self.inner.retained.enter().map(|(replies, _)| {
            self.inner.note_retained_peak(replies);
            Held {
                owner: HeldOwner::Shared(Arc::clone(&self.inner)),
                bytes: 0,
            }
        })
    }

    pub(crate) async fn reserve(&self, deadline: Instant, started: Instant) -> Result<Held, Error> {
        if started >= deadline {
            return Err(Error::unsent(Kind::TimedOut, Stage::Queue));
        }
        if let Some(hold) = self.try_reserve() {
            return Ok(hold);
        }
        if self.inner.retained_closed.load(Ordering::Acquire) {
            return Err(Error::unsent(Kind::Closed, Stage::Queue));
        }
        timeout_at(deadline, async {
            self.inner.retained.line_up();
            struct InLine<'a>(&'a Retained);
            impl Drop for InLine<'_> {
                fn drop(&mut self) {
                    self.0.step_out();
                }
            }
            let _in_line = InLine(&self.inner.retained);
            loop {
                let freed = self.inner.retained_freed.notified();
                tokio::pin!(freed);
                freed.as_mut().enable();
                fence(Ordering::SeqCst);
                if self.inner.retained_closed.load(Ordering::Acquire) {
                    return Err(Error::unsent(Kind::Closed, Stage::Queue));
                }
                if let Some((replies, _)) = self.inner.retained.enter_from_line() {
                    self.inner.note_retained_peak(replies);
                    return Ok(Held {
                        owner: HeldOwner::Shared(Arc::clone(&self.inner)),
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

fn adjust_bytes(counter: &AtomicUsize, old: usize, new: usize) {
    let mut current = counter.load(Ordering::Relaxed);
    loop {
        let after = current.saturating_sub(old).saturating_add(new);
        match counter.compare_exchange_weak(current, after, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return,
            Err(now) => current = now,
        }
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

    fn plain(fields: &[&[u8]]) -> Vec<u8> {
        let mut out = format!("*{}\r\n", fields.len()).into_bytes();
        for field in fields {
            out.extend_from_slice(format!("${}\r\n", field.len()).as_bytes());
            out.extend_from_slice(field);
            out.extend_from_slice(b"\r\n");
        }
        out
    }

    #[test]
    fn staged_count_fast_paths_keep_decimal_boundaries() {
        for count in [0, 9, 10, 99, 100, 999, 1_000, usize::MAX] {
            let mut actual = [0; 32];
            let mut pos = 0;
            write_staged_count(&mut actual, &mut pos, count);
            assert_eq!(&actual[..pos], format!("*{count}\r\n").as_bytes());
        }
    }

    #[test]
    fn command_encoding_covers_small_and_staged_paths() {
        let at_64 = vec![b'a'; 53];
        let fields_64 = [at_64.as_slice()];
        let expected_64 = plain(&fields_64);
        assert_eq!(expected_64.len(), 64);
        assert_eq!(encode_command(&fields_64, 64).unwrap(), expected_64);

        let at_65 = vec![b'b'; 54];
        let fields_65 = [at_65.as_slice()];
        let expected_65 = plain(&fields_65);
        assert_eq!(expected_65.len(), 65);
        assert_eq!(encode_command(&fields_65, 65).unwrap(), expected_65);

        let mut owned: Vec<_> = (0..60)
            .map(|index| vec![b'a' + (index % 26) as u8; 8 + index % 17])
            .collect();
        owned[1] = vec![b'p'; 239];
        owned[2] = vec![b'l'; 241];
        owned.push(vec![b'm'; 240]);
        owned.push(vec![b'z'; 100]);
        let fields: Vec<_> = owned.iter().map(Vec::as_slice).collect();
        let expected = plain(&fields);
        assert_eq!(encode_command(&fields, expected.len()).unwrap(), expected);

        let joined = [b"tenant:".as_slice(), fields[1]].concat();
        let mut prefixed_fields = fields.clone();
        prefixed_fields[1] = &joined;
        let expected_prefixed = plain(&prefixed_fields);
        assert_eq!(
            encode_prefixed(&fields, 1, b"tenant:", expected_prefixed.len()).unwrap(),
            expected_prefixed
        );
    }

    #[test]
    fn binary_prefix_across_digit_boundary() {
        let fields: &[&[u8]] = &[b"SET", b"123456789", b""];
        let expected = b"*3\r\n$3\r\nSET\r\n$10\r\n\x00123456789\r\n$0\r\n\r\n";
        assert_eq!(
            encode_prefixed(fields, 1, &[0], expected.len()).unwrap(),
            expected
        );
        assert!(encode_prefixed(fields, 1, &[0], expected.len() - 1).is_err());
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
