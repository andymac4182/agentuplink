use crate::{
    Config, Error, Reply, Response, Value,
    capacity::{Capacity, Reservation},
    driver,
    handoff::{Cache, Output, Producer, Ticket},
    independent,
    session::{Input, Socket},
    wire,
};
use std::sync::Arc;
use tokio::time::Instant;

// A retained group stores consecutive complete frames in the producer's
// existing buffer. The outer array is virtual and has no wire bytes of its own.
pub(crate) enum Group {
    Owned(Vec<Value>),
    View(wire::ArrayLayout),
}

pub(crate) enum Target {
    One(Option<Producer>, bool),
    Pipeline {
        reply: Option<Producer>,
        values: Group,
        count: usize,
        bytes_left: usize,
    },
}

#[derive(Clone, Copy)]
enum Mode {
    Single,
    View,
    Pipeline(usize, bool),
}

// A short GET has a fixed two-bulk layout. Keep the inspected key itself
// through admission and pass it to the regular encoder. No command data is
// copied or allocated until both count and byte credits have been granted.
enum Single<'a, A> {
    Get(&'a [u8]),
    Other(&'a [A]),
}

impl<'a, A: AsRef<[u8]>> Single<'a, A> {
    #[inline]
    fn prepare(args: &'a [A], config: &Config) -> Result<(usize, Self), Error> {
        if let [verb, key] = args
            && verb.as_ref() == b"GET"
        {
            let key = key.as_ref();
            if key.len() < 100 {
                // 13 bytes for the array and verb, then a 6- or 7-byte
                // bulk wrapper. All lanes have a validated configuration.
                let size = 19 + key.len() + usize::from(key.len() >= 10);
                return (size <= config.limits.request)
                    .then_some((size, Self::Get(key)))
                    .ok_or(Error::NotDispatched);
            }
        }
        if !independent(args) {
            return Err(Error::NotDispatched);
        }
        Ok((
            wire::packed_len_with(args, config.limits)?,
            Self::Other(args),
        ))
    }

    #[inline]
    fn encode(self, out: &mut Vec<u8>) {
        match self {
            Self::Get(key) => wire::pack(&[b"GET".as_slice(), key], out),
            Self::Other(args) => wire::pack(args, out),
        }
    }
}

// An initial run of GETs with equal short key widths shares every byte of
// RESP framing. The key bytes may be arbitrary. Mixed suffixes, large keys
// and all other commands retain the ordinary encoder.
#[derive(Clone, Copy, Default)]
struct GetRun {
    count: usize,
    width: usize,
}

// Only the two lane entry points supply rows. Vec<A> and &[A] both expose
// a stable slice from inspection through encoding, including after a wait.
impl GetRun {
    fn prepare<A: AsRef<[u8]>>(
        commands: &[impl AsRef<[A]>],
        config: &Config,
    ) -> Result<(usize, Self), Error> {
        if commands.is_empty() || commands.len() > config.batch_commands {
            return Err(Error::NotDispatched);
        }
        let (first, shape) = Single::prepare(commands[0].as_ref(), config)?;
        let mut run = Self::default();
        if let Single::Get(key) = shape {
            run.width = key.len();
            run.count = 1;
            for command in &commands[1..] {
                let [verb, other] = command.as_ref() else {
                    break;
                };
                if other.as_ref().len() != run.width || verb.as_ref() != b"GET" {
                    break;
                }
                run.count += 1;
            }
        }
        // The first command was always preflighted above, even if it was
        // not a GET. The run is capped at 1024 rows of at most 119 bytes.
        let done = run.count.max(1);
        let mut n = first.checked_mul(done).ok_or(Error::NotDispatched)?;
        if n > config.limits.request {
            return Err(Error::NotDispatched);
        }
        for command in &commands[done..] {
            let (size, _) = Single::prepare(command.as_ref(), config)?;
            n = n.checked_add(size).ok_or(Error::NotDispatched)?;
            if n > config.limits.request {
                return Err(Error::NotDispatched);
            }
        }
        Ok((n, run))
    }

    fn encode<A: AsRef<[u8]>>(self, commands: &[impl AsRef<[A]>], out: &mut Vec<u8>) {
        debug_assert!(out.is_empty());
        let mut ordinary = commands;
        if self.count > 1 {
            let (prefix, suffix) = commands.split_at(self.count);
            ordinary = suffix;
            let key = prefix[0].as_ref()[1].as_ref();
            if key.len() != self.width {
                return;
            }
            // The complete buffer is already budgeted. Emit one real row,
            // tile its framing in place, then fill the remaining keys. No
            // temporary key list or separate command buffer is required.
            wire::pack(&[b"GET".as_slice(), key], out);
            let stride = out.len();
            let target = stride * self.count;
            while out.len() < target {
                let bytes = out.len().min(target - out.len());
                out.extend_from_within(..bytes);
            }
            let end = stride - 2;
            let start = end - self.width;
            for (row, command) in out[stride..].chunks_exact_mut(stride).zip(&prefix[1..]) {
                let key = command.as_ref()[1].as_ref();
                if key.len() != self.width {
                    // A non-stable AsRef must fail the final length check
                    // without publishing any prefix of this pipeline.
                    out.clear();
                    return;
                }
                row[start..end].copy_from_slice(key);
            }
        }
        for command in ordinary {
            wire::pack(command.as_ref(), out);
        }
    }
}

// In transit only. Dequeue moves the reservation and deadline back into
// the ordinary request before the driver can park or commit it.
pub(crate) struct Dispatch {
    mode: Mode,
    deadline: Instant,
    reservation: Reservation,
}

pub(crate) struct Request {
    pub reply: Producer,
    mode: Mode,
    pub deadline: Instant,
    reservation: Reservation,
}

impl Target {
    pub fn withdrawn(&self) -> bool {
        match self {
            Self::One(reply, _) | Self::Pipeline { reply, .. } => {
                reply.as_ref().is_some_and(Producer::is_closed)
            }
        }
    }

    // Dropping the only producer releases the caller. The remaining reply
    // count and byte budget must outlive a committed caller's deadline.
    pub fn expire(&mut self) {
        match self {
            Self::One(reply, _) => *reply = None,
            Self::Pipeline { reply, values, .. } => {
                *reply = None;
                *values = Group::Owned(Vec::new());
            }
        }
    }
}

impl Request {
    #[inline]
    fn into_message(self) -> Producer {
        self.reply.queue(Dispatch {
            mode: self.mode,
            deadline: self.deadline,
            reservation: self.reservation,
        })
    }

    #[inline]
    pub fn from_message(mut reply: Producer) -> Self {
        let Dispatch {
            mode,
            deadline,
            reservation,
        } = reply.dequeue();
        Self {
            reply,
            mode,
            deadline,
            reservation,
        }
    }

    pub fn count(&self) -> usize {
        match self.mode {
            Mode::Pipeline(count, _) => count,
            _ => 1,
        }
    }

    pub fn commit_at(&self, waiting: Option<usize>, active: usize) -> bool {
        self.deadline > Instant::now() && self.reply.commit_at(waiting, active)
    }

    pub fn stage(
        mut self,
        output: &mut Vec<u8>,
        reply_bytes: usize,
        released: &mut Option<Reservation>,
    ) -> Target {
        self.reply.stage(output);
        self.reservation.accumulate(released);
        match self.mode {
            Mode::Pipeline(count, view) => Target::Pipeline {
                reply: Some(self.reply),
                values: if view {
                    Group::View(wire::ArrayLayout::pipeline(count))
                } else {
                    Group::Owned(Vec::new())
                },
                count,
                bytes_left: reply_bytes,
            },
            mode => Target::One(Some(self.reply), matches!(mode, Mode::View)),
        }
    }
}

struct Inbox {
    tx: crate::publication::Sender<Producer>,
    cache: Arc<Cache>,
    capacity: Arc<Capacity>,
    config: Config,
}

/// Cloneable handle to a single connection. Every committed command consumes
/// one FIFO reply, even if its caller subsequently times out or is cancelled.
#[derive(Clone)]
pub struct Lane(Arc<Inbox>);

impl Lane {
    pub(crate) fn start(
        stream: Box<dyn Socket>,
        input: Input,
        config: Config,
    ) -> Result<Self, Error> {
        let runtime = tokio::runtime::Handle::try_current().map_err(|_| Error::NotDispatched)?;
        // The channel supplies FIFO storage and wakeups only. Every Request
        // must own a joint count + byte reservation, including lookahead.
        // This avoids a second semaphore and duplicate queue accounting.
        let (tx, rx) = crate::publication::channel();
        let capacity = Capacity::lane(
            config.queue,
            config.waiting_bytes,
            crate::window::Window::callers(&config),
        );
        // Bound the waiting queue, lookahead and active window even if callers
        // stop polling completed replies or retain borrowed views indefinitely.
        let cache = Cache::with_capacity(capacity.clone());
        runtime.spawn(driver::run(
            stream,
            input,
            config,
            rx,
            driver::AdmissionGuard {
                capacity: capacity.clone(),
                cache: cache.clone(),
            },
        ));
        Ok(Self(Arc::new(Inbox {
            tx,
            capacity,
            config,
            cache,
        })))
    }

    pub fn is_closed(&self) -> bool {
        self.0.tx.is_closed()
    }

    pub async fn closed(&self) {
        self.0.tx.closed().await
    }

    #[inline]
    pub fn query(&self, args: &[Vec<u8>]) -> impl Future<Output = Reply> {
        self.query_args(args)
    }

    #[inline]
    pub fn query_before(&self, args: &[Vec<u8>], deadline: Instant) -> impl Future<Output = Reply> {
        self.query_args_before(args, deadline)
    }

    #[inline]
    pub fn query_args<A: AsRef<[u8]>>(&self, args: &[A]) -> impl Future<Output = Reply> {
        self.single(args, None, Mode::Single, owned)
    }

    #[inline]
    pub fn query_args_before<A: AsRef<[u8]>>(
        &self,
        args: &[A],
        deadline: Instant,
    ) -> impl Future<Output = Reply> {
        self.single(args, Some(deadline), Mode::Single, owned)
    }

    /// Retain the validated reply and borrow its payload for as long as needed.
    #[inline]
    pub fn query_view<A: AsRef<[u8]>>(
        &self,
        args: &[A],
    ) -> impl Future<Output = Result<Response, Error>> {
        self.single(args, None, Mode::View, retained)
    }

    #[inline]
    pub fn query_view_before<A: AsRef<[u8]>>(
        &self,
        args: &[A],
        deadline: Instant,
    ) -> impl Future<Output = Result<Response, Error>> {
        self.single(args, Some(deadline), Mode::View, retained)
    }

    // Construct one state machine for validation, admission and completion.
    // A relative timeout starts at first poll even if the future was held.
    #[inline]
    fn single<A: AsRef<[u8]>, T>(
        &self,
        args: &[A],
        deadline: Option<Instant>,
        mode: Mode,
        finish: impl FnOnce(Ticket<'_>, Output) -> T,
    ) -> impl Future<Output = Result<T, Error>> {
        self.submit(
            deadline,
            move |config| Single::prepare(args, config),
            Single::encode,
            mode,
            finish,
        )
    }

    #[inline]
    pub(crate) fn view_command<C: wire::Command + ?Sized>(
        &self,
        command: &C,
        deadline: Instant,
    ) -> impl Future<Output = Result<Response, Error>> {
        self.submit(
            Some(deadline),
            move |config| Ok((wire::command_len(command, config.limits)?, command)),
            |command: &C, buf| command.encode(buf),
            Mode::View,
            retained,
        )
    }

    /// Release the response slot immediately after projecting the borrowed data.
    pub async fn query_with<A: AsRef<[u8]>, T>(
        &self,
        args: &[A],
        project: impl FnOnce(wire::Frame<'_>) -> T,
    ) -> Result<T, Error> {
        self.single(args, None, Mode::View, move |ticket, output| {
            Self::project_reply(ticket, output, project)
        })
        .await
    }

    #[inline]
    fn project_reply<T>(
        ticket: Ticket<'_>,
        output: Output,
        project: impl FnOnce(wire::Frame<'_>) -> T,
    ) -> T {
        let Output::View(layout) = output else {
            unreachable!("requested a projected reply")
        };
        project(ticket.view(layout))
    }

    /// Project a reply with a prefix prepended to one argument directly in
    /// the lane's request buffer. This avoids building a temporary namespaced
    /// key, including while waiting for queue or byte capacity. Field zero is
    /// the command verb and cannot be prefixed.
    pub async fn query_prefixed_with<T>(
        &self,
        args: &[&[u8]],
        index: usize,
        prefix: &[u8],
        project: impl FnOnce(wire::Frame<'_>) -> T,
    ) -> Result<T, Error> {
        self.submit(
            None,
            |config| {
                if !independent(args) {
                    return Err(Error::NotDispatched);
                }
                let plan = crate::fixture_codec::Prefixed::prepare(
                    args,
                    index,
                    prefix,
                    config.limits.request,
                )
                .ok_or(Error::NotDispatched)?;
                Ok((plan.packed_len(), plan))
            },
            crate::fixture_codec::Prefixed::encode,
            Mode::View,
            move |ticket, output| Self::project_reply(ticket, output, project),
        )
        .await
    }

    pub async fn pipeline<A: AsRef<[u8]>>(&self, commands: &[Vec<A>]) -> Result<Vec<Value>, Error> {
        self.pipeline_before(commands, Instant::now() + self.0.config.timeout)
            .await
    }

    /// Send an ordered, non-transactional set of independent commands in one
    /// batch. Server errors remain in their original positions as Rejected.
    pub async fn pipeline_before<A: AsRef<[u8]>>(
        &self,
        commands: &[Vec<A>],
        deadline: Instant,
    ) -> Result<Vec<Value>, Error> {
        self.submit_group(commands, deadline, false, group_values)
            .await
    }

    /// Borrow all replies from a single retained response. The view is an
    /// array with one element per command, including Redis error codes.
    /// Project before retaining more groups than the lane's response slots.
    pub async fn pipeline_view<A: AsRef<[u8]>>(
        &self,
        commands: &[Vec<A>],
    ) -> Result<Response, Error> {
        self.pipeline_view_before(commands, Instant::now() + self.0.config.timeout)
            .await
    }

    pub async fn pipeline_view_before<A: AsRef<[u8]>>(
        &self,
        commands: &[Vec<A>],
        deadline: Instant,
    ) -> Result<Response, Error> {
        self.submit_group(commands, deadline, true, retained).await
    }

    /// Send borrowed argument slices as one ordered, non-transactional group.
    /// Each row may have a different arity. Errors retain their positions.
    pub async fn pipeline_slices<A: AsRef<[u8]>>(
        &self,
        commands: &[&[A]],
    ) -> Result<Vec<Value>, Error> {
        self.pipeline_slices_before(commands, Instant::now() + self.0.config.timeout)
            .await
    }

    /// Like [`Self::pipeline_slices`] with an absolute caller deadline.
    #[inline]
    pub fn pipeline_slices_before<A: AsRef<[u8]>>(
        &self,
        commands: &[&[A]],
        deadline: Instant,
    ) -> impl Future<Output = Result<Vec<Value>, Error>> {
        self.submit_group(commands, deadline, false, group_values)
    }

    /// Send borrowed rows and retain one response containing all replies.
    /// The returned handle owns its storage independently of the input rows.
    pub async fn pipeline_slices_view<A: AsRef<[u8]>>(
        &self,
        commands: &[&[A]],
    ) -> Result<Response, Error> {
        self.pipeline_slices_view_before(commands, Instant::now() + self.0.config.timeout)
            .await
    }

    /// Like [`Self::pipeline_slices_view`] with an absolute caller deadline.
    #[inline]
    pub fn pipeline_slices_view_before<A: AsRef<[u8]>>(
        &self,
        commands: &[&[A]],
        deadline: Instant,
    ) -> impl Future<Output = Result<Response, Error>> {
        self.submit_group(commands, deadline, true, retained)
    }

    #[inline]
    fn submit_group<A: AsRef<[u8]>, T>(
        &self,
        commands: &[impl AsRef<[A]>],
        deadline: Instant,
        view: bool,
        finish: impl FnOnce(Ticket<'_>, Output) -> T,
    ) -> impl Future<Output = Result<T, Error>> {
        self.submit(
            Some(deadline),
            move |config| GetRun::prepare(commands, config),
            move |plan: GetRun, buf| plan.encode(commands, buf),
            Mode::Pipeline(commands.len(), view),
            finish,
        )
    }

    async fn submit<P, T>(
        &self,
        deadline: Option<Instant>,
        prepare: impl FnOnce(&Config) -> Result<(usize, P), Error>,
        encode: impl FnOnce(P, &mut Vec<u8>),
        mode: Mode,
        finish: impl FnOnce(Ticket<'_>, Output) -> T,
    ) -> Result<T, Error> {
        let inbox = &*self.0;
        let deadline = deadline.unwrap_or_else(|| Instant::now() + inbox.config.timeout);
        let (n, plan) = prepare(&inbox.config)?;
        // One clock check before admission. Neither packet allocation nor
        // encoding begins until the caller owns both parts of the grant.
        let (active, reservation) = match inbox.capacity.try_admit(n, deadline)? {
            Some(pair) => pair,
            None => inbox.capacity.admit(n, deadline).await?,
        };
        let (mut ticket, mut reply) = inbox.cache.checkout(active, n);
        encode(plan, &mut reply.buffer);
        // Sending to a closed channel fails synchronously and returns both
        // permits. A separate is_closed check cannot rule out a racing close.
        if reply.buffer.len() != n || Instant::now() >= deadline {
            return Err(Error::NotDispatched);
        }
        inbox
            .tx
            .send(
                Request {
                    reply,
                    mode,
                    deadline,
                    reservation,
                }
                .into_message(),
            )
            .map_err(|_| Error::NotDispatched)?;
        let result = ticket.receive().await?;
        Ok(finish(ticket, result))
    }
}

#[inline]
fn owned(_: Ticket<'_>, output: Output) -> Value {
    let Output::Owned(value) = output else {
        unreachable!("requested an owned reply")
    };
    value
}

#[inline]
fn group_values(_: Ticket<'_>, output: Output) -> Vec<Value> {
    let Output::Owned(Value::Array(values)) = output else {
        unreachable!("requested an explicit pipeline")
    };
    values
}

#[inline]
fn retained(ticket: Ticket<'_>, output: Output) -> Response {
    let Output::View(layout) = output else {
        unreachable!("requested a retained reply")
    };
    ticket.response(layout)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Session;
    use std::{future::ready, pin::pin};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

    fn fixture(config: Config) -> (Lane, DuplexStream) {
        let (a, b) = duplex(256);
        (
            Session::with_config(a, config)
                .unwrap()
                .into_lane()
                .unwrap(),
            b,
        )
    }

    fn paused_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap()
    }

    async fn poll_pending<F: Future>(call: std::pin::Pin<&mut F>) {
        tokio::select! {
            biased;
            _ = call => panic!("expected pending call"),
            _ = ready(()) => {}
        }
    }

    // Manually poll the real owner so a second wake cannot hide a missed
    // socket or deadline turn. The sender stays live through each assertion.
    fn stepped_lane(
        config: Config,
        bytes: usize,
    ) -> (Lane, DuplexStream, impl Future<Output = ()>) {
        let (socket, peer) = duplex(bytes);
        let (tx, rx) = crate::publication::channel();
        let capacity = Capacity::lane(
            config.queue,
            config.waiting_bytes,
            crate::window::Window::callers(&config),
        );
        let cache = Cache::with_capacity(capacity.clone());
        let owner = driver::run(
            Box::new(socket),
            Input::new(config.limits),
            config,
            rx,
            driver::AdmissionGuard {
                capacity: capacity.clone(),
                cache: cache.clone(),
            },
        );
        (
            Lane(Arc::new(Inbox {
                tx,
                cache,
                capacity,
                config,
            })),
            peer,
            owner,
        )
    }

    // The owner is manually stepped, so fail a missing wake or incomplete
    // batch immediately instead of waiting on an undriven socket forever.
    async fn after_prefixed_step<F: Future>(result: F) -> F::Output {
        tokio::time::timeout(std::time::Duration::from_millis(1), result)
            .await
            .expect("incomplete prefixed lane step")
    }

    #[tokio::test(start_paused = true)]
    async fn cancellations_self_wake_without_starving_a_reply_or_reassigning_it() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::task::{Context, Wake, Waker};
        use tokio::time::{Duration, advance};

        let (lane, mut peer, owner) = stepped_lane(
            Config {
                batch_commands: 1,
                max_batches: 4,
                queue: 512,
                ..Config::default()
            },
            64,
        );
        let mut owner = pin!(owner);
        let start = Instant::now();
        let mut head = pin!(lane.query_args_before(&[b"PING"], start + Duration::from_millis(100)));
        poll_pending(head.as_mut()).await;
        poll_pending(owner.as_mut()).await;
        after_prefixed_step(peer.read_exact(&mut [0; 14]))
            .await
            .unwrap();

        let mut cancelled = Vec::new();
        for _ in 0..512 {
            let mut call =
                Box::pin(lane.query_args_before(&[b"PING"], start + Duration::from_millis(10)));
            poll_pending(call.as_mut()).await;
            cancelled.push(call);
        }
        // Make sure the driver has indexed the parked prefix before the callers
        // disappear. Their drops must therefore enqueue cancellation hints.
        for _ in 0..8 {
            tokio::task::yield_now().await;
            poll_pending(owner.as_mut()).await;
        }
        assert!(lane.0.capacity.occupied().0 > 1);
        drop(cancelled);

        // The cancellation wave and its ten-millisecond deadlines become ready
        // together. The head has a later deadline but an already available reply;
        // servicing either timer must not strand that physical reply.
        advance(Duration::from_millis(12)).await;
        peer.write_all(b":1\r\n").await.unwrap();

        struct Scheduled(AtomicBool);
        impl Wake for Scheduled {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::Release);
            }
        }
        let scheduled = Arc::new(Scheduled(AtomicBool::new(false)));
        let waker = Waker::from(scheduled.clone());
        let step = |mut o: std::pin::Pin<&mut dyn Future<Output = ()>>| {
            assert!(
                o.as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
        };
        let clock = Instant::now();
        step(owner.as_mut());
        // One bounded pass must service the physical reply even under a
        // simultaneous expiry storm. It need not retire the entire waiting
        // queue, so demand a real follow-up wake for each remaining turn.
        let value = tokio::select! {
            biased;
            value = head.as_mut() => value,
            _ = ready(()) => panic!("head starved by cancellation scan"),
        };
        assert_eq!(value, Ok(Value::Integer(1)));
        for _ in 0..4 {
            let (n, bytes) = lane.0.capacity.occupied();
            assert_eq!(bytes, 14 * n);
            if n == 0 {
                break;
            }
            assert!(
                scheduled.0.swap(false, Ordering::AcqRel),
                "credit still held without scheduling a follow-up poll"
            );
            tokio::task::yield_now().await;
            step(owner.as_mut());
        }
        assert_eq!(lane.0.capacity.occupied(), (0, 0));
        assert_eq!(Instant::now(), clock);
        assert!(!lane.is_closed());
        // The second PING was committed before its caller canceled. Its
        // reply cannot be delivered to a later caller on this lane.
        let mut ping = [0; 14];
        after_prefixed_step(peer.read_exact(&mut ping))
            .await
            .unwrap();
        assert_eq!(&ping, b"*1\r\n$4\r\nPING\r\n");
        let mut newcomer =
            pin!(lane.query_args_before(&[b"PING"], start + Duration::from_millis(90)));
        poll_pending(newcomer.as_mut()).await;
        step(owner.as_mut());
        after_prefixed_step(peer.read_exact(&mut ping))
            .await
            .unwrap();
        assert_eq!(&ping, b"*1\r\n$4\r\nPING\r\n");
        peer.write_all(b":2\r\n:3\r\n").await.unwrap();
        step(owner.as_mut());
        assert_eq!(
            after_prefixed_step(newcomer.as_mut()).await,
            Ok(Value::Integer(3))
        );
        assert_eq!(lane.0.capacity.occupied(), (0, 0));
        assert_eq!(lane.0.capacity.available(), lane.0.capacity.callers());
        assert!(!lane.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn prefixed_credit_includes_the_decimal_carry_before_checkout() {
        let args: [&[u8]; 2] = [b"DEL", b"12345678"];
        let expected = b"*2\r\n$3\r\nDEL\r\n$10\r\n\0\xff12345678\r\n";
        let n = expected.len();
        for (request, waiting_bytes) in [(n, n + 1), (n + 1, n)] {
            let (lane, mut peer, owner) = stepped_lane(
                Config {
                    limits: wire::Limits {
                        request,
                        ..wire::Limits::default()
                    },
                    waiting_bytes,
                    ..Config::default()
                },
                64,
            );
            let mut owner = pin!(owner);

            // Warm a reusable packet. An early checkout would remove it
            // even if the eventual command never obtained byte credit.
            let mut warm = pin!(lane.query_args(&[b"PING"]));
            poll_pending(warm.as_mut()).await;
            poll_pending(owner.as_mut()).await;
            after_prefixed_step(peer.read_exact(&mut [0; 14]))
                .await
                .unwrap();
            peer.write_all(b":0\r\n").await.unwrap();
            poll_pending(owner.as_mut()).await;
            assert_eq!(after_prefixed_step(warm).await, Ok(Value::Integer(0)));
            assert_eq!(lane.0.cache.cached(), 1);

            // Fail once against the request cap and once against the
            // independent waiting-byte cap, without publishing anything.
            let bad = lane.query_prefixed_with(&args, 1, b"\0\xffx", |_| ());
            assert_eq!(after_prefixed_step(bad).await, Err(Error::NotDispatched));
            assert_eq!(lane.0.capacity.occupied(), (0, 0));

            let held = waiting_bytes - n + 1;
            let credit = lane
                .0
                .capacity
                .reserve(held, Instant::now() + lane.0.config.timeout)
                .await
                .unwrap();
            {
                let mut cancelled = pin!(lane.query_prefixed_with(&args, 1, b"\0\xff", |_| ()));
                poll_pending(cancelled.as_mut()).await;
                assert_eq!(lane.0.cache.cached(), 1);
            }
            let mut call = pin!(lane.query_prefixed_with(&args, 1, b"\0\xff", |f| f.into_owned()));
            poll_pending(call.as_mut()).await;
            assert_eq!(lane.0.capacity.occupied(), (1, held));
            assert_eq!(lane.0.cache.cached(), 1);
            drop(credit);
            poll_pending(call.as_mut()).await;
            assert_eq!(lane.0.capacity.occupied(), (1, n));
            assert_eq!(lane.0.cache.cached(), 0);
            poll_pending(owner.as_mut()).await;
            let mut bytes = [0; 30];
            after_prefixed_step(peer.read_exact(&mut bytes))
                .await
                .unwrap();
            assert_eq!(&bytes, expected);
            assert_eq!(lane.0.capacity.occupied(), (0, 0));
            peer.write_all(b":1\r\n").await.unwrap();
            poll_pending(owner.as_mut()).await;
            assert_eq!(after_prefixed_step(call).await, Ok(Value::Integer(1)));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn prefixed_batch_drains_a_cancelled_middle_reply() {
        let (lane, mut peer, owner) = stepped_lane(
            Config {
                queue: 3,
                batch_commands: 3,
                max_batches: 1,
                ..Config::default()
            },
            128,
        );
        let mut owner = pin!(owner);
        let args: [&[u8]; 2] = [b"DEL", b"k"];
        let mut first = pin!(lane.query_prefixed_with(&args, 1, b"a/", |f| f.into_owned()));
        let mut middle = Box::pin(lane.query_prefixed_with(&args, 1, b"b/", |_| ()));
        let mut last = pin!(lane.query_prefixed_with(&args, 1, b"c/", |f| f.into_owned()));
        poll_pending(first.as_mut()).await;
        poll_pending(middle.as_mut()).await;
        poll_pending(last.as_mut()).await;
        let expected = concat!(
            "*2\r\n$3\r\nDEL\r\n$3\r\na/k\r\n",
            "*2\r\n$3\r\nDEL\r\n$3\r\nb/k\r\n",
            "*2\r\n$3\r\nDEL\r\n$3\r\nc/k\r\n",
        )
        .as_bytes();
        assert_eq!(lane.0.capacity.occupied(), (3, expected.len()));
        poll_pending(owner.as_mut()).await;
        let mut bytes = vec![0; expected.len()];
        after_prefixed_step(peer.read_exact(&mut bytes))
            .await
            .unwrap();
        assert_eq!(bytes, expected);
        assert_eq!(lane.0.capacity.occupied(), (0, 0));

        drop(middle);
        peer.write_all(b":1\r\n-ERR abandoned\r").await.unwrap();
        poll_pending(owner.as_mut()).await;
        poll_pending(last.as_mut()).await;
        peer.write_all(b"\n:0\r\n").await.unwrap();
        poll_pending(owner.as_mut()).await;
        assert_eq!(after_prefixed_step(first).await, Ok(Value::Integer(1)));
        assert_eq!(after_prefixed_step(last).await, Ok(Value::Integer(0)));
        assert!(!lane.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn an_unpublished_queue_waiter_does_not_take_a_response_slot() {
        let config = Config {
            queue: 1,
            max_batches: 1,
            batch_commands: 1,
            ..Config::default()
        };
        let (lane, _peer, _driver) = stepped_lane(config, 64);
        let mut first = Box::pin(lane.query_args(&[b"PING"]));
        let mut second = Box::pin(lane.query_args(&[b"PING"]));
        poll_pending(first.as_mut()).await;
        poll_pending(second.as_mut()).await;
        assert_eq!(lane.0.capacity.occupied(), (1, 14));
        assert_eq!(lane.0.cache.available(), 2);
        drop((second, first));
    }

    #[tokio::test(start_paused = true)]
    async fn queue_and_slot_pressure_share_fifo_without_holding_partial_credit() {
        let config = Config {
            queue: 1,
            max_batches: 1,
            batch_commands: 1,
            ..Config::default()
        };
        let (lane, mut peer, driver) = stepped_lane(config, 128);
        let mut owner = pin!(driver);
        let held: Vec<_> = (0..3)
            .map(|_| lane.0.cache.try_reserve().unwrap().unwrap())
            .collect();
        let mut oldest = Box::pin(lane.query_args(&[b"PING"]));
        let mut first = Box::pin(lane.query_args(&[b"GET", b"aaa"]));
        let mut next = Box::pin(lane.query_args(&[b"GET", b"bbb"]));
        poll_pending(oldest.as_mut()).await;
        poll_pending(first.as_mut()).await;
        assert_eq!(lane.0.capacity.occupied(), (0, 0));
        // Cancel just after a slot was returned. A new arrival must
        // wait behind the first live caller even before that caller polls.
        drop(held);
        drop(oldest);
        poll_pending(next.as_mut()).await;
        assert_eq!(lane.0.capacity.occupied(), (0, 0));
        poll_pending(first.as_mut()).await;
        assert_eq!(lane.0.capacity.occupied(), (1, 22));
        poll_pending(owner.as_mut()).await;
        let mut frame = [0; 22];
        peer.read_exact(&mut frame).await.unwrap();
        assert_eq!(&frame, b"*2\r\n$3\r\nGET\r\n$3\r\naaa\r\n");
        poll_pending(next.as_mut()).await;
        peer.write_all(b":1\r\n").await.unwrap();
        poll_pending(owner.as_mut()).await;
        assert_eq!(first.await, Ok(Value::Integer(1)));
        peer.read_exact(&mut frame).await.unwrap();
        assert_eq!(&frame, b"*2\r\n$3\r\nGET\r\n$3\r\nbbb\r\n");
        peer.write_all(b":2\r\n").await.unwrap();
        poll_pending(owner.as_mut()).await;
        assert_eq!(next.await, Ok(Value::Integer(2)));
        assert_eq!(lane.0.capacity.occupied(), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn a_retained_reply_releases_one_slot_to_the_oldest_live_query() {
        use std::time::Duration;
        let (lane, mut peer, driver) = stepped_lane(
            Config {
                queue: 1,
                max_batches: 1,
                batch_commands: 1,
                ..Config::default()
            },
            128,
        );
        let mut owner = pin!(driver);
        let mut held = Vec::new();
        for i in 0..3 {
            let mut query = Box::pin(lane.query_view(&[b"PING"]));
            poll_pending(query.as_mut()).await;
            poll_pending(owner.as_mut()).await;
            peer.read_exact(&mut [0; 14]).await.unwrap();
            peer.write_all(&[b':', b'0' + i, b'\r', b'\n'])
                .await
                .unwrap();
            poll_pending(owner.as_mut()).await;
            held.push(query.await.unwrap());
        }
        assert_eq!(lane.0.cache.available(), 0);
        let now = Instant::now();
        let mut early =
            Box::pin(lane.query_args_before(&[b"PING"], now + Duration::from_millis(5)));
        let mut first = Box::pin(lane.query_args(&[b"GET", b"aaa"]));
        let mut last = Box::pin(lane.query_args(&[b"GET", b"bbb"]));
        poll_pending(early.as_mut()).await;
        poll_pending(first.as_mut()).await;
        poll_pending(last.as_mut()).await;
        drop(held.pop());
        tokio::time::advance(Duration::from_millis(5)).await;
        assert_eq!(early.await, Err(Error::NotDispatched));
        poll_pending(last.as_mut()).await;
        assert_eq!(lane.0.capacity.occupied(), (0, 0));
        poll_pending(first.as_mut()).await;
        poll_pending(owner.as_mut()).await;
        let mut frame = [0; 22];
        peer.read_exact(&mut frame).await.unwrap();
        assert_eq!(&frame, b"*2\r\n$3\r\nGET\r\n$3\r\naaa\r\n");
        poll_pending(last.as_mut()).await;
        assert_eq!(lane.0.capacity.occupied(), (0, 0));
        peer.write_all(b":3\r\n").await.unwrap();
        poll_pending(owner.as_mut()).await;
        // The result has arrived but the caller has not yet polled it.
        poll_pending(last.as_mut()).await;
        assert_eq!(lane.0.capacity.occupied(), (0, 0));
        assert_eq!(first.await, Ok(Value::Integer(3)));
        poll_pending(last.as_mut()).await;
        poll_pending(owner.as_mut()).await;
        peer.read_exact(&mut frame).await.unwrap();
        assert_eq!(&frame, b"*2\r\n$3\r\nGET\r\n$3\r\nbbb\r\n");
        peer.write_all(b":4\r\n").await.unwrap();
        poll_pending(owner.as_mut()).await;
        assert_eq!(last.await, Ok(Value::Integer(4)));
        assert_eq!(held[0].view(), wire::Frame::Integer(0));
        assert_eq!(held[1].view(), wire::Frame::Integer(1));
        drop(held);
        assert_eq!(lane.0.cache.available(), 3);
        assert_eq!(lane.0.capacity.occupied(), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn a_quiet_flush_keeps_publication_and_shutdown_wakes_armed() {
        use std::{
            sync::atomic::{AtomicBool, Ordering::Relaxed},
            task::{Context, Wake, Waker},
        };
        #[derive(Default)]
        struct Signal(AtomicBool);
        impl Wake for Signal {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Relaxed);
            }
        }

        // An exact batch fills without polling the inbox to Pending. A
        // short batch can reuse its Pending registration through the flush.
        for batch_commands in [1, 64] {
            let (lane, mut peer, owner) = stepped_lane(
                Config {
                    batch_commands,
                    max_batches: 2,
                    ..Config::default()
                },
                64,
            );
            let mut owner = pin!(owner);
            let signal = Arc::new(Signal::default());
            let waker = Waker::from(signal.clone());
            let poll_owner = |owner: std::pin::Pin<&mut _>| {
                Future::poll(owner, &mut Context::from_waker(&waker))
            };
            {
                let mut first = pin!(lane.query_view(&[b"PING"]));
                poll_pending(first.as_mut()).await;
                assert!(poll_owner(owner.as_mut()).is_pending());
                signal.0.store(false, Relaxed);

                // No socket activity or advancing time to rescue a lost wake.
                let mut second = pin!(lane.query_view(&[b"PING"]));
                poll_pending(second.as_mut()).await;
                assert!(signal.0.swap(false, Relaxed));
                assert!(poll_owner(owner.as_mut()).is_pending());
                peer.read_exact(&mut [0; 28]).await.unwrap();
                peer.write_all(b":1\r\n:2\r\n").await.unwrap();
                assert!(poll_owner(owner.as_mut()).is_pending());
                assert_eq!(first.await.unwrap().view(), wire::Frame::Integer(1));
                assert_eq!(second.await.unwrap().view(), wire::Frame::Integer(2));
            }
            signal.0.store(false, Relaxed);
            drop(lane);
            assert!(signal.0.load(Relaxed));
            assert!(poll_owner(owner.as_mut()).is_ready());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_timeout_wave_services_an_earlier_active_deadline_and_a_ready_reply() {
        use tokio::time::{Duration, advance};
        let (lane, mut peer, owner) = stepped_lane(
            Config {
                batch_commands: 1,
                max_batches: 2,
                queue: 256,
                ..Config::default()
            },
            64,
        );
        let mut owner = pin!(owner);
        let start = Instant::now();
        let mut head = pin!(lane.query_args(&[b"PING"]));
        let mut early = pin!(lane.query_args_before(&[b"PING"], start + Duration::from_millis(5)));
        poll_pending(head.as_mut()).await;
        poll_pending(early.as_mut()).await;
        poll_pending(owner.as_mut()).await;
        peer.read_exact(&mut [0; 28]).await.unwrap();

        let mut waiters = Vec::new();
        for _ in 0..256 {
            let mut call =
                Box::pin(lane.query_args_before(&[b"PING"], start + Duration::from_millis(10)));
            poll_pending(call.as_mut()).await;
            waiters.push(call);
        }
        // With batch_commands=1 the driver indexes up to 64 per turn.
        for _ in 0..5 {
            tokio::task::yield_now().await;
            poll_pending(owner.as_mut()).await;
        }
        advance(Duration::from_millis(12)).await;
        peer.write_all(b":1\r\n").await.unwrap();
        poll_pending(owner.as_mut()).await;
        tokio::select! {
            biased;
            result = &mut early => assert_eq!(result, Err(Error::OutcomeUnknown)),
            _ = ready(()) => panic!("an earlier deadline waited behind later ones"),
        }
        tokio::select! {
            biased;
            result = &mut head => assert_eq!(result, Ok(Value::Integer(1))),
            _ = ready(()) => panic!("the timeout wave starved a ready reply"),
        }
        // Exactly 256 expirations this turn. The active call still owes a
        // physical reply even though its caller has been told the outcome.
        assert_eq!(lane.0.capacity.occupied(), (1, 14));
        peer.write_all(b":2\r\n").await.unwrap();
        poll_pending(owner.as_mut()).await;
        assert_eq!(lane.0.capacity.occupied(), (0, 0));
        for call in waiters {
            assert_eq!(call.await, Err(Error::NotDispatched));
        }
        assert!(!lane.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_read_turn_also_advances_an_already_blocked_write() {
        const COUNT: usize = 128;
        let (lane, mut peer, owner) = stepped_lane(
            Config {
                batch_commands: COUNT,
                max_batches: 2,
                ..Config::default()
            },
            14 * COUNT,
        );
        let mut owner = pin!(owner);
        let commands = vec![vec![b"PING"]; COUNT];
        let mut group = pin!(lane.pipeline(&commands));
        let mut next = pin!(lane.query_args(&[b"PING"]));
        poll_pending(group.as_mut()).await;
        poll_pending(next.as_mut()).await;
        poll_pending(owner.as_mut()).await;
        // The first batch exactly fills the socket. Its replies exactly
        // fill a read turn. There is no further wake from the peer.
        peer.read_exact(&mut [0; 14 * COUNT]).await.unwrap();
        peer.write_all(&b":1\r\n".repeat(COUNT)).await.unwrap();
        poll_pending(owner.as_mut()).await;
        let mut ping = [0; 14];
        tokio::select! {
            biased;
            result = peer.read_exact(&mut ping) => result.unwrap(),
            _ = ready(()) => panic!("a full read turn stalled the pending write"),
        };
        assert_eq!(&ping, b"*1\r\n$4\r\nPING\r\n");
        peer.write_all(b":2\r\n").await.unwrap();
        poll_pending(owner.as_mut()).await;
        assert_eq!(next.await, Ok(Value::Integer(2)));
        assert_eq!(group.await.unwrap(), vec![Value::Integer(1); COUNT]);
    }

    // A Tokio timeout cannot interrupt a synchronous destructor. Run both
    // runtimes on a test worker and put a wall-clock bound on shutdown too.
    fn bounded_shutdown(check: fn()) {
        let (done, wait) = std::sync::mpsc::sync_channel(1);
        let _worker = std::thread::spawn(move || {
            let _ = done.send(std::panic::catch_unwind(check));
        });
        if let Err(error) = wait
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("runtime shutdown stalled")
        {
            std::panic::resume_unwind(error);
        }
    }

    async fn timely<F: Future>(future: F) -> F::Output {
        tokio::time::timeout(std::time::Duration::from_millis(500), future)
            .await
            .expect("missing wake before the request deadline")
    }

    #[test]
    fn last_publisher_wakes_both_callers_after_unpolled_owner_shutdown() {
        bounded_shutdown(|| {
            let owner = paused_runtime();
            let (lane, _peer) = {
                let _entered = owner.enter();
                fixture(Config::default())
            };
            // Pause one sender just after it acquired the publication guard.
            let publishing = lane.0.tx.hold_publication();
            let caller = paused_runtime();
            let enqueue = || {
                let client = lane.clone();
                let (sent, queued) = tokio::sync::oneshot::channel();
                let task = caller.spawn(async move {
                    let mut call = pin!(client.query_args(&[b"PING"]));
                    poll_pending(call.as_mut()).await;
                    sent.send(()).unwrap();
                    call.await
                });
                caller.block_on(timely(queued)).unwrap();
                task
            };
            // Independent tasks ensure that one ticket cannot wake the other.
            let first = enqueue();
            let second = enqueue();
            assert_eq!(lane.0.capacity.occupied(), (2, 28));
            drop(owner);
            caller.block_on(timely(lane.closed()));
            assert!(lane.is_closed());
            assert_eq!(lane.0.capacity.occupied(), (2, 28));
            assert!(!first.is_finished() && !second.is_finished());

            std::thread::spawn(move || drop(publishing)).join().unwrap();
            let (a, b) = caller.block_on(timely(async { tokio::join!(first, second) }));
            assert_eq!(a.unwrap(), Err(Error::NotDispatched));
            assert_eq!(b.unwrap(), Err(Error::NotDispatched));
            assert_eq!(lane.0.capacity.occupied(), (0, 0));
        });
    }

    #[test]
    fn caller_shutdown_releases_its_reply_slot_but_preserves_an_exported_view() {
        bounded_shutdown(|| {
            let owner = paused_runtime();
            let caller = paused_runtime();
            let (lane, mut peer) = owner.block_on(async {
                fixture(Config {
                    queue: 2,
                    max_batches: 1,
                    batch_commands: 1,
                    ..Config::default()
                })
            });
            let (sent, queued) = tokio::sync::oneshot::channel();
            let (export, view) = tokio::sync::oneshot::channel();
            let client = lane.clone();
            let user = caller.spawn(async move {
                let mut first = pin!(client.query_view(&[b"PING"]));
                let mut second = pin!(client.query_view(&[b"PING"]));
                poll_pending(first.as_mut()).await;
                poll_pending(second.as_mut()).await;
                sent.send(()).unwrap();
                let keep = first.await.unwrap();
                let local = second.await.unwrap();
                assert_eq!(local.view(), wire::Frame::Bulk(Some(b"drop")));
                export.send(keep).unwrap();
                std::future::pending::<()>().await;
                drop(local);
            });
            caller.block_on(timely(queued)).unwrap();

            // Two more retained replies fill all four response slots. Their
            // completion also establishes that both user replies were posted.
            let (held, ()) = owner.block_on(timely(async {
                tokio::join!(
                    async {
                        [
                            lane.query_view(&[b"PING"]).await.unwrap(),
                            lane.query_view(&[b"PING"]).await.unwrap(),
                        ]
                    },
                    async {
                        for reply in [
                            b"$4\r\nkeep\r\n".as_slice(),
                            b"$4\r\ndrop\r\n",
                            b":3\r\n",
                            b":4\r\n",
                        ] {
                            peer.read_exact(&mut [0; 14]).await.unwrap();
                            peer.write_all(reply).await.unwrap();
                        }
                    }
                )
            }));
            let keep = caller.block_on(timely(view)).unwrap();
            assert_eq!(keep.view(), wire::Frame::Bulk(Some(b"keep")));
            assert!(lane.0.cache.try_reserve().unwrap().is_none());

            let (waiting, blocked) = tokio::sync::oneshot::channel();
            let client = lane.clone();
            let waiter = owner.spawn(async move {
                let mut next = pin!(client.query_args(&[b"PING"]));
                poll_pending(next.as_mut()).await;
                waiting.send(()).unwrap();
                next.await
            });
            owner.block_on(timely(blocked)).unwrap();
            assert_eq!(lane.0.capacity.occupied(), (0, 0));
            drop(caller);
            assert!(owner.block_on(timely(user)).unwrap_err().is_cancelled());
            assert!(!lane.is_closed());
            let (result, ()) = owner.block_on(timely(async {
                tokio::join!(waiter, async {
                    peer.read_exact(&mut [0; 14]).await.unwrap();
                    peer.write_all(b":5\r\n").await.unwrap();
                })
            }));
            assert_eq!(result.unwrap(), Ok(Value::Integer(5)));
            assert_eq!(lane.0.capacity.occupied(), (0, 0));
            drop(owner);
            assert_eq!(keep.view(), wire::Frame::Bulk(Some(b"keep")));
            assert_eq!(held[0].view(), wire::Frame::Integer(3));
            assert_eq!(held[1].view(), wire::Frame::Integer(4));
            drop((keep, held));
            assert_eq!(lane.0.cache.cached(), 0);
        });
    }

    #[test]
    fn runtime_drop_before_first_driver_poll_closes_both_admission_queues() {
        let owner = paused_runtime();
        let (lane, _peer) = {
            // Entering a current-thread runtime does not run spawned tasks.
            let _entered = owner.enter();
            fixture(Config::default())
        };
        let caller = paused_runtime();
        let mut queued = pin!(lane.query_args(&[b"PING"]));
        caller.block_on(poll_pending(queued.as_mut()));
        assert_eq!(lane.0.capacity.occupied(), (1, 14));
        drop(owner);
        caller.block_on(async {
            assert!(lane.is_closed());
            assert_eq!(queued.await, Err(Error::NotDispatched));
            assert_eq!(lane.0.capacity.occupied(), (0, 0));
            let end = Instant::now() + lane.0.config.timeout;
            assert!(matches!(
                lane.0.cache.reserve(end).await,
                Err(Error::NotDispatched)
            ));
            assert!(matches!(
                lane.0.capacity.reserve(1, end).await,
                Err(Error::NotDispatched)
            ));
        });
    }

    #[test]
    fn runtime_drop_wakes_slot_waiters_without_invalidating_retained_views() {
        let owner = paused_runtime();
        let (lane, mut peer) = owner.block_on(async {
            fixture(Config {
                queue: 1,
                batch_commands: 1,
                max_batches: 1,
                ..Config::default()
            })
        });
        let held = owner.block_on(async {
            let mut held = Vec::new();
            // One waiting slot, one lookahead and one active slot.
            for _ in 0..3 {
                let (response, ()) = tokio::join!(lane.query_view(&[b"PING"]), async {
                    peer.read_exact(&mut [0; 14]).await.unwrap();
                    peer.write_all(b":17\r\n").await.unwrap();
                });
                held.push(response.unwrap());
            }
            held
        });
        let caller = paused_runtime();
        let mut waiter = pin!(lane.query_args(&[b"PING"]));
        caller.block_on(poll_pending(waiter.as_mut()));
        drop(owner);
        caller.block_on(async {
            let start = Instant::now();
            lane.closed().await;
            assert_eq!(waiter.await, Err(Error::NotDispatched));
            assert_eq!(lane.query_args(&[b"PING"]).await, Err(Error::NotDispatched));
            assert_eq!(Instant::now(), start);
            for response in held {
                assert_eq!(response.view(), wire::Frame::Integer(17));
            }
            assert_eq!(lane.0.cache.cached(), 0);
        });
    }

    #[test]
    fn runtime_drop_distinguishes_a_partial_pipeline_from_a_queued_command() {
        let owner = paused_runtime();
        let (socket, mut peer) = duplex(4);
        let lane = owner.block_on(async {
            Session::with_config(
                socket,
                Config {
                    queue: 1,
                    batch_commands: 2,
                    max_batches: 1,
                    ..Config::default()
                },
            )
            .unwrap()
            .into_lane()
            .unwrap()
        });
        let commands = [vec![b"PING"], vec![b"PING"]];
        let mut group = pin!(lane.pipeline_view(&commands));
        let mut queued = pin!(lane.query_args(&[b"PING"]));
        owner.block_on(async {
            poll_pending(group.as_mut()).await;
            peer.read_exact(&mut [0; 28]).await.unwrap();
            // The socket holds one complete frame. Finishing this write
            // requires the driver to consume it. The second stays partial.
            peer.write_all(b":1\r\n:2").await.unwrap();
            poll_pending(queued.as_mut()).await;
            assert_eq!(lane.0.capacity.occupied(), (1, 14));
        });
        drop(owner);
        paused_runtime().block_on(async {
            assert_eq!(group.await.unwrap_err(), Error::OutcomeUnknown);
            assert_eq!(queued.await, Err(Error::NotDispatched));
            assert_eq!(lane.0.capacity.occupied(), (0, 0));
        });
    }

    #[tokio::test(start_paused = true)]
    async fn a_cooperative_yield_is_not_an_idle_socket_check() {
        use std::{future::poll_fn, task::Poll};
        use tokio::task::{coop, yield_now};

        // A spawned task always receives a cooperative budget, even if
        // the runtime's outer block_on future is unconstrained.
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        enum Case {
            Parked,
            Inbox,
            Cancelled,
            Expired,
            Outstanding,
        }
        for case in [
            Case::Parked,
            Case::Inbox,
            Case::Cancelled,
            Case::Expired,
            Case::Outstanding,
        ] {
            tokio::spawn(async move {
                let outstanding = case == Case::Outstanding;
                let (lane, mut peer, owner) = stepped_lane(
                    Config {
                        limits: wire::Limits {
                            frame: 4,
                            ..wire::Limits::default()
                        },
                        batch_commands: 1,
                        max_batches: if outstanding { 2 } else { 1 },
                        ..Config::default()
                    },
                    64,
                );
                let mut owner = pin!(owner);
                let deadline = Instant::now() + std::time::Duration::from_millis(5);
                let mut first = Some(Box::pin(lane.query_args_before(&[b"PING"], deadline)));
                let mut second = pin!(lane.query_args(&[b"PING"]));
                let mut next = pin!(lane.query_args(&[b"PING"]));
                poll_pending(first.as_mut().unwrap().as_mut()).await;
                if outstanding {
                    poll_pending(second.as_mut()).await;
                }
                if case != Case::Inbox {
                    poll_pending(next.as_mut()).await;
                }
                poll_pending(owner.as_mut()).await;
                peer.read_exact(&mut [0; 14]).await.unwrap();
                if outstanding {
                    peer.read_exact(&mut [0; 14]).await.unwrap();
                }
                match case {
                    Case::Inbox => poll_pending(next.as_mut()).await,
                    Case::Cancelled => drop(first.take()),
                    Case::Expired => {
                        tokio::time::advance(std::time::Duration::from_millis(8)).await
                    }
                    _ => {}
                }
                assert_eq!(lane.0.capacity.occupied(), (1, 14));
                // The first frame consumes the final cooperative step. A
                // cancelled or expired call must still consume this reply.
                peer.write_all(b":1\r\n:2\r\n").await.unwrap();
                if outstanding {
                    peer.write_all(b":3\r\n").await.unwrap();
                }
                yield_now().await;
                poll_fn(|cx| {
                    for _ in 0..4096 {
                        let Poll::Ready(step) = coop::poll_proceed(cx) else {
                            panic!("expected a fresh cooperative budget");
                        };
                        if !coop::has_budget_remaining() {
                            drop(step); // restore exactly the last step
                            assert!(owner.as_mut().poll(cx).is_pending());
                            return Poll::Ready(());
                        }
                        step.made_progress();
                    }
                    panic!("expected a budgeted task");
                })
                .await;
                let reserved = lane.0.capacity.occupied();
                yield_now().await;
                // The real idle probe now sees the extra frame. Shut down
                // without writing the parked call or assigning it the stray reply.
                let finished = poll_fn(|cx| Poll::Ready(owner.as_mut().poll(cx).is_ready())).await;
                if let Some(first) = first {
                    let expected = if case == Case::Expired {
                        Err(Error::OutcomeUnknown)
                    } else {
                        Ok(Value::Integer(1))
                    };
                    assert_eq!(first.await, expected, "{case:?}");
                }
                if outstanding {
                    assert_eq!(second.await, Ok(Value::Integer(2)));
                }
                let result = tokio::time::timeout(std::time::Duration::from_millis(5), next)
                    .await
                    .expect("missing wake for the parked call");
                assert_eq!(result, Err(Error::NotDispatched), "{case:?}");
                assert_eq!(reserved, (1, 14), "premature dispatch");
                assert!(finished);
                assert!(lane.is_closed());
                assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_stray_reply_in_the_next_read_cannot_answer_a_waiting_call() {
        // Only the first reply fits. The next frame is already readable
        // before a second command can take the sole dispatch slot.
        let (lane, mut peer) = fixture(Config {
            limits: wire::Limits {
                frame: 4,
                ..wire::Limits::default()
            },
            batch_commands: 1,
            max_batches: 1,
            ..Config::default()
        });
        let mut first = pin!(lane.query_args(&[b"PING"]));
        let mut next = pin!(lane.query_args(&[b"PING"]));
        tokio::select! {
            biased;
            _ = &mut first => panic!("early reply"),
            _ = &mut next => panic!("early dispatch"),
            _ = ready(()) => {}
        }
        peer.read_exact(&mut [0; 14]).await.unwrap();
        peer.write_all(b":1\r\n:2\r\n").await.unwrap();
        assert_eq!(first.await, Ok(Value::Integer(1)));
        assert_eq!(next.await, Err(Error::NotDispatched));
        assert!(lane.is_closed());
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_last_reply_rearms_idle_eof_and_preserves_the_next_call() {
        use std::time::Duration;
        let (lane, mut peer) = fixture(Config {
            batch_commands: 1,
            max_batches: 1,
            ..Config::default()
        });
        let start = Instant::now();
        {
            let mut first = pin!(lane.query_args(&[b"PING"]));
            tokio::select! {
                biased;
                _ = &mut first => panic!("early reply"),
                _ = ready(()) => {}
            }
            peer.read_exact(&mut [0; 14]).await.unwrap();
        }
        let mut next = pin!(lane.query_args(&[b"PING"]));
        tokio::select! {
            biased;
            _ = &mut next => panic!("early dispatch"),
            _ = ready(()) => {}
        }
        peer.write_all(b":1\r\n").await.unwrap();
        peer.read_exact(&mut [0; 14]).await.unwrap();
        peer.write_all(b":2\r\n").await.unwrap();
        assert_eq!(next.await, Ok(Value::Integer(2)));
        assert_eq!(Instant::now(), start);
        drop(peer);
        tokio::time::timeout(Duration::from_millis(1), lane.closed())
            .await
            .unwrap();
        assert_eq!(Instant::now(), start);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_eof_wakes_byte_waiters_without_waiting_for_the_deadline() {
        let (lane, peer) = fixture(Config::default());
        let credit = lane
            .0
            .capacity
            .reserve(
                lane.0.config.waiting_bytes,
                Instant::now() + lane.0.config.timeout,
            )
            .await
            .unwrap();
        let mut call = pin!(lane.query_args(&[b"PING"]));
        let start = Instant::now();
        tokio::select! {
            biased;
            value = &mut call => panic!("expected byte wait, got {value:?}"),
            _ = ready(()) => {}
        }
        assert_eq!(lane.0.capacity.occupied(), (1, lane.0.config.waiting_bytes));
        drop(peer);
        lane.closed().await;
        assert_eq!(call.await, Err(Error::NotDispatched));
        assert_eq!(Instant::now(), start);
        drop(credit);
        assert_eq!(lane.0.capacity.occupied(), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn late_reservation_publication_fails_and_releases_credits() {
        let (lane, peer) = fixture(Config::default());
        let deadline = Instant::now() + lane.0.config.timeout;
        let reservation = lane.0.capacity.reserve(1, deadline).await.unwrap();
        let active = lane.0.cache.reserve(deadline).await.unwrap();
        drop(peer);
        lane.closed().await;
        let (mut ticket, reply) = lane.0.cache.checkout(active, 1);
        assert!(
            lane.0
                .tx
                .send(
                    Request {
                        reply,
                        mode: Mode::Single,
                        deadline,
                        reservation,
                    }
                    .into_message()
                )
                .is_err()
        );
        let before = Instant::now();
        assert!(matches!(ticket.receive().await, Err(Error::NotDispatched)));
        assert_eq!(Instant::now(), before);
        assert_eq!(lane.0.capacity.occupied(), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn pipeline_rejects_an_incomplete_frame_at_the_remaining_budget() {
        let (lane, mut peer) = fixture(Config {
            reply_bytes: 8,
            ..Config::default()
        });
        let commands = [vec![b"PING"], vec![b"PING"]];
        let start = Instant::now();
        let (result, ()) = tokio::join!(lane.pipeline(&commands), async {
            peer.read_exact(&mut [0; 28]).await.unwrap();
            peer.write_all(b":1\r\n+abc").await.unwrap();
        });
        assert_eq!(result, Err(Error::OutcomeUnknown));
        assert!(lane.is_closed());
        assert_eq!(Instant::now(), start);
    }

    #[tokio::test(start_paused = true)]
    async fn pipeline_budget_excludes_coalesced_neighbours() {
        let (lane, mut peer) = fixture(Config {
            reply_bytes: 8,
            ..Config::default()
        });
        let commands = [vec![b"PING"], vec![b"PING"]];
        let (first, values, last, ()) = tokio::join!(
            biased;
            lane.query_args(&[b"PING"]),
            lane.pipeline(&commands),
            lane.query_args(&[b"PING"]),
            async {
                peer.read_exact(&mut [0; 56]).await.unwrap();
                peer.write_all(b":7\r\n:1\r\n:2\r\n:3\r\n").await.unwrap();
            }
        );
        assert_eq!(first, Ok(Value::Integer(7)));
        assert_eq!(values, Ok(vec![Value::Integer(1), Value::Integer(2)]));
        assert_eq!(last, Ok(Value::Integer(3)));
        assert!(!lane.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn retained_view_preserves_nested_values_across_following_calls() {
        use crate::wire::Frame;
        let (lane, mut peer) = fixture(Config::default());
        let (view, next, ()) = tokio::join!(
            biased;
            lane.query_view(&[b"PING"]),
            lane.query_with(&[b"PING"], |frame| frame.into_owned()),
            async {
                peer.read_exact(&mut [0; 28]).await.unwrap();
                peer.write_all(b"*3\r\n$3\r\na\x00b\r\n*-1\r\n*2\r\n$-1\r\n-ERR detail\r\n:7\r\n").await.unwrap();
            }
        );
        let view = view.unwrap();
        assert_eq!(next, Ok(Value::Integer(7)));
        assert_eq!(
            view.view().into_owned(),
            Value::Array(vec![
                Value::Bulk(Some(b"a\x00b".to_vec())),
                Value::NullArray,
                Value::Array(vec![Value::Bulk(None), Value::Rejected("ERR".into())]),
            ])
        );
        assert!(matches!(view.view(), Frame::Array(array) if array.len() == 3));
    }

    #[tokio::test(start_paused = true)]
    async fn retained_and_unpolled_results_share_a_bounded_window() {
        let (lane, mut peer) = fixture(Config {
            batch_commands: 1,
            max_batches: 1,
            queue: 1,
            ..Config::default()
        });
        let mut held = Vec::new();
        for n in 1..=2 {
            let (view, ()) = tokio::join!(lane.query_view(&[b"PING"]), async {
                peer.read_exact(&mut [0; 14]).await.unwrap();
                peer.write_all(b":1\r\n").await.unwrap();
            });
            held.push(view.unwrap());
            assert_eq!(held.len(), n);
        }
        {
            let mut unpolled = pin!(lane.query_args(&[b"PING"]));
            tokio::select! {
                biased;
                _ = &mut unpolled => panic!("pending request"),
                _ = ready(()) => {}
            }
            peer.read_exact(&mut [0; 14]).await.unwrap();
            peer.write_all(b":3\r\n").await.unwrap();
            tokio::task::yield_now().await;
            assert_eq!(lane.query_args(&[b"PING"]).await, Err(Error::NotDispatched));
        }
        let (result, ()) = tokio::join!(lane.query_args(&[b"PING"]), async {
            peer.read_exact(&mut [0; 14]).await.unwrap();
            peer.write_all(b":4\r\n").await.unwrap();
        });
        assert_eq!(result, Ok(Value::Integer(4)));
        assert_eq!(held[0].view(), wire::Frame::Integer(1));
    }

    #[tokio::test(start_paused = true)]
    async fn borrowed_bulk_survives_burst_trim_and_cannot_refill_new_banks() {
        let config = Config {
            queue: 1024,
            ..Config::default()
        };
        let (lane, mut peer) = fixture(config);
        let mut held = Vec::new();
        // Fill every cache tier while retaining one old-generation response.
        for id in 0..=65u8 {
            let (reply, ()) = tokio::join!(lane.query_view(&[b"PING"]), async {
                let mut command = [0; 14];
                peer.read_exact(&mut command).await.unwrap();
                assert_eq!(&command, b"*1\r\n$4\r\nPING\r\n");
                peer.write_all(&[b'$', b'1', b'\r', b'\n', id, b'\r', b'\n'])
                    .await
                    .unwrap();
            });
            held.push(reply.unwrap());
        }
        let old = held.pop().unwrap();
        drop(held);
        assert_eq!(lane.0.cache.cached(), 65);
        tokio::time::advance(config.watchdog * 2).await;
        tokio::task::yield_now().await;
        assert_eq!(lane.0.cache.cached(), 0);
        assert_eq!(old.view(), wire::Frame::Bulk(Some(&[65])));

        let (current, ()) = tokio::join!(lane.query_view(&[b"PING"]), async {
            peer.read_exact(&mut [0; 14]).await.unwrap();
            peer.write_all(b"$1\r\nz\r\n").await.unwrap();
        });
        let current = current.unwrap();
        assert_eq!(current.view(), wire::Frame::Bulk(Some(b"z")));
        assert_eq!(old.view(), wire::Frame::Bulk(Some(&[65])));
        drop(current);
        assert_eq!(lane.0.cache.cached(), 1);
        drop(old);
        assert_eq!(lane.0.cache.cached(), 1);
        assert!(!lane.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn a_quiet_lane_trims_reuse_and_restarts_its_watchdog() {
        use std::time::Duration;
        let delay = Duration::from_millis(100);
        let (lane, mut peer) = fixture(Config {
            watchdog: delay,
            ..Config::default()
        });
        let (first, second, ()) = tokio::join!(
            lane.query_view(&[b"PING"]),
            lane.query_view(&[b"PING"]),
            async {
                peer.read_exact(&mut [0; 28]).await.unwrap();
                peer.write_all(b":1\r\n:1\r\n").await.unwrap();
            }
        );
        drop(first.unwrap());
        let second = second.unwrap();
        assert_eq!(lane.0.cache.cached(), 1);
        tokio::time::advance(delay * 2).await;
        tokio::task::yield_now().await;
        assert_eq!(lane.0.cache.cached(), 0);
        drop(second);
        assert_eq!(lane.0.cache.cached(), 0);
        assert!(!lane.is_closed());
        let (third, ()) = tokio::join!(lane.query_view(&[b"PING"]), async {
            peer.read_exact(&mut [0; 14]).await.unwrap();
            tokio::time::sleep(delay / 2).await;
            peer.write_all(b":3\r\n").await.unwrap();
        });
        assert_eq!(third.unwrap().view(), wire::Frame::Integer(3));
        assert_eq!(lane.0.cache.cached(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn adaptive_batches_survive_cancellation_until_their_wire_replies_arrive() {
        use tokio::time::{Duration, advance};

        async fn no_request(peer: &mut DuplexStream) {
            tokio::task::yield_now().await;
            let mut byte = [0];
            tokio::select! {
                biased;
                n = peer.read(&mut byte) => panic!("unexpected request {n:?}"),
                _ = ready(()) => {}
            }
        }

        let (lane, mut peer) = fixture(Config {
            queue: 16,
            batch_commands: 1,
            max_batches: 4,
            ..Config::default()
        });
        let mut calls = Vec::new();
        for _ in 0..12 {
            let mut call = Box::pin(lane.query_args(&[b"PING"]));
            tokio::select! {
                biased;
                _ = call.as_mut() => panic!("no replies yet"),
                _ = ready(()) => {}
            }
            calls.push(call);
        }
        let delay = Duration::from_millis(4);
        // Two full, delayed flights while more callers wait.
        for pair in [b":1\r\n:2\r\n", b":3\r\n:4\r\n"] {
            peer.read_exact(&mut [0; 28]).await.unwrap();
            no_request(&mut peer).await;
            advance(delay).await;
            peer.write_all(pair).await.unwrap();
        }

        peer.read_exact(&mut [0; 56]).await.unwrap();
        drop(calls.remove(4));
        no_request(&mut peer).await;
        assert_eq!(lane.0.capacity.occupied(), (4, 56));
        advance(delay).await;
        peer.write_all(b":5\r\n").await.unwrap();
        peer.read_exact(&mut [0; 14]).await.unwrap();
        no_request(&mut peer).await;
        advance(delay).await;
        peer.write_all(b":6\r\n:7\r\n:8\r\n:9\r\n").await.unwrap();
        peer.read_exact(&mut [0; 42]).await.unwrap();
        peer.write_all(b":10\r\n:11\r\n:12\r\n").await.unwrap();
        for (call, expected) in calls.into_iter().zip((1..=12).filter(|i| *i != 5)) {
            assert_eq!(call.await, Ok(Value::Integer(expected)));
        }
        assert_eq!(lane.0.capacity.occupied(), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn full_dispatch_and_waiting_queue_bound_publication() {
        let (lane, mut peer) = fixture(Config {
            queue: 2,
            waiting_bytes: 28,
            max_batches: 1,
            batch_commands: 1,
            ..Config::default()
        });
        let mut first = pin!(lane.query_args(&[b"PING"]));
        tokio::select! {
            biased;
            _ = &mut first => panic!("pending request"),
            _ = ready(()) => {}
        }
        peer.read_exact(&mut [0; 14]).await.unwrap();
        assert_eq!(lane.0.capacity.occupied(), (0, 0));
        let mut second = pin!(lane.query_args(&[b"PING"]));
        let mut third = pin!(lane.query_args(&[b"PING"]));
        tokio::select! {
            biased;
            _ = &mut second => panic!("pending request"),
            _ = &mut third => panic!("pending request"),
            _ = ready(()) => {}
        }
        assert_eq!(lane.0.capacity.occupied(), (2, 28));
        let deadline = Instant::now() + std::time::Duration::from_millis(50);
        assert_eq!(
            lane.query_args_before(&[b"PING"], deadline).await,
            Err(Error::NotDispatched)
        );
        assert_eq!(lane.0.capacity.occupied(), (2, 28));
        peer.write_all(b":1\r\n").await.unwrap();
        assert_eq!(first.await, Ok(Value::Integer(1)));
        peer.read_exact(&mut [0; 14]).await.unwrap();
        assert_eq!(lane.0.capacity.occupied(), (1, 14));
        peer.write_all(b":2\r\n").await.unwrap();
        assert_eq!(second.await, Ok(Value::Integer(2)));
        peer.read_exact(&mut [0; 14]).await.unwrap();
        assert_eq!(lane.0.capacity.occupied(), (0, 0));
        peer.write_all(b":3\r\n").await.unwrap();
        assert_eq!(third.await, Ok(Value::Integer(3)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_shorter_waiting_deadline_unlinks_only_the_late_arrival() {
        use std::time::Duration;
        let (lane, mut peer) = fixture(Config {
            max_batches: 1,
            batch_commands: 1,
            ..Config::default()
        });
        let start = Instant::now();
        let mut head = pin!(lane.query_args(&[b"PING"]));
        tokio::select! {
            biased;
            _ = &mut head => panic!("pending head"),
            _ = ready(()) => {}
        }
        peer.read_exact(&mut [0; 14]).await.unwrap();
        let mut earlier = pin!(lane.query_args(&[b"PING"]));
        tokio::select! {
            biased;
            _ = &mut earlier => panic!("full dispatch window"),
            _ = ready(()) => {}
        }
        let short = start + Duration::from_millis(30);
        assert_eq!(
            lane.query_args_before(&[b"PING"], short).await,
            Err(Error::NotDispatched)
        );
        assert!(Instant::now() >= short && Instant::now() < short + Duration::from_millis(5));
        assert_eq!(lane.0.capacity.occupied(), (1, 14));
        peer.write_all(b":1\r\n").await.unwrap();
        assert_eq!(head.await, Ok(Value::Integer(1)));
        peer.read_exact(&mut [0; 14]).await.unwrap();
        peer.write_all(b":2\r\n").await.unwrap();
        assert_eq!(earlier.await, Ok(Value::Integer(2)));
        assert_eq!(lane.0.capacity.occupied(), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn partial_pipeline_expiry_preserves_its_remaining_positions() {
        use std::time::Duration;
        let (lane, mut peer) = fixture(Config::default());
        let short = Instant::now() + Duration::from_millis(40);
        let mut first = pin!(lane.query_args(&[b"PING"]));
        let commands = [vec![b"PING"], vec![b"PING"], vec![b"PING"]];
        let mut pipeline = pin!(lane.pipeline_before(&commands, short));
        let mut last = pin!(lane.query_args(&[b"PING"]));
        tokio::select! {
            biased;
            _ = &mut first => panic!("pending first"),
            _ = &mut pipeline => panic!("pending pipeline"),
            _ = &mut last => panic!("pending last"),
            _ = ready(()) => {}
        }
        peer.read_exact(&mut [0; 70]).await.unwrap();
        peer.write_all(b":1\r\n:2\r\n").await.unwrap();
        assert_eq!(first.await, Ok(Value::Integer(1)));
        assert_eq!(pipeline.await, Err(Error::OutcomeUnknown));
        assert!(Instant::now() >= short && Instant::now() < short + Duration::from_millis(5));
        assert!(!lane.is_closed());
        peer.write_all(b":3\r\n:4\r\n:5\r\n").await.unwrap();
        assert_eq!(last.await, Ok(Value::Integer(5)));
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_write_cannot_hide_a_queued_callers_deadline() {
        use std::time::Duration;
        let (stream, mut peer) = duplex(1);
        let lane = Session::new(stream).into_lane().unwrap();
        let start = Instant::now();
        let first_deadline = start + Duration::from_millis(60);
        let mut head = pin!(lane.query_args_before(&[b"PING"], first_deadline));
        tokio::select! {
            biased;
            _ = &mut head => panic!("pending write"),
            _ = ready(()) => {}
        }
        peer.read_exact(&mut [0; 1]).await.unwrap();
        let short = start + Duration::from_millis(10);
        assert_eq!(
            lane.query_args_before(&[b"PING"], short).await,
            Err(Error::NotDispatched)
        );
        assert!(Instant::now() >= short && Instant::now() < short + Duration::from_millis(5));
        assert_eq!(head.await, Err(Error::OutcomeUnknown));
        assert!(
            Instant::now() >= first_deadline
                && Instant::now() < first_deadline + Duration::from_millis(5)
        );
        peer.read_exact(&mut [0; 13]).await.unwrap();
        peer.write_all(b":1\r\n").await.unwrap();
        let (value, ()) = tokio::join!(lane.query_args(&[b"PING"]), async {
            peer.read_exact(&mut [0; 14]).await.unwrap();
            peer.write_all(b":2\r\n").await.unwrap();
        });
        assert_eq!(value, Ok(Value::Integer(2)));
    }

    #[tokio::test(start_paused = true)]
    async fn dropped_parked_call_frees_capacity_while_head_is_still_silent() {
        use std::time::Duration;
        let (lane, mut peer) = fixture(Config {
            queue: 1,
            max_batches: 1,
            batch_commands: 1,
            waiting_bytes: 14,
            ..Config::default()
        });
        let mut head = pin!(lane.query_args(&[b"PING"]));
        tokio::select! {
            biased;
            _ = &mut head => panic!("pending head"),
            _ = ready(()) => {}
        }
        peer.read_exact(&mut [0; 14]).await.unwrap();
        {
            let mut parked = pin!(lane.query_args(&[b"PING"]));
            tokio::select! {
                biased;
                _ = &mut parked => panic!("full dispatch window"),
                _ = ready(()) => {}
            }
            // Leave the driver waiting on a silent stream with an indexed call.
            tokio::time::sleep(Duration::from_millis(1)).await;
            assert_eq!(lane.0.capacity.occupied(), (1, 14));
        }
        let now = Instant::now();
        // Reserving credits does not publish anything or wake the driver.
        let permit = lane
            .0
            .capacity
            .reserve(14, now + Duration::from_millis(40))
            .await
            .unwrap();
        assert_eq!(Instant::now(), now);
        drop(permit);
        let mut replacement = pin!(lane.query_args(&[b"PING"]));
        tokio::select! {
            biased;
            _ = &mut replacement => panic!("head is still outstanding"),
            _ = ready(()) => {}
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
        // Neither a reused slot nor a different slot with the same numeric
        // index is a valid target for a delayed cancellation hint.
        lane.0.cache.cancellations.mark(0, false);
        lane.0.cache.cancellations.mark(0, true);
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(lane.0.capacity.occupied(), (1, 14));
        peer.write_all(b":1\r\n").await.unwrap();
        assert_eq!(head.await, Ok(Value::Integer(1)));
        peer.read_exact(&mut [0; 14]).await.unwrap();
        peer.write_all(b":3\r\n").await.unwrap();
        assert_eq!(replacement.await, Ok(Value::Integer(3)));
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_pipeline_releases_collected_values_but_keeps_its_wire_debt() {
        let cache = Cache::new(4);
        let end = Instant::now() + std::time::Duration::from_secs(2);
        let (ticket, reply) = cache.checkout(cache.reserve(end).await.unwrap(), 28);
        assert!(reply.park(2));
        assert!(reply.commit_at(Some(2), 1));
        let mut target = Target::Pipeline {
            reply: Some(reply),
            values: Group::Owned(vec![Value::Bulk(Some(vec![0; 4096]))]),
            count: 2,
            bytes_left: 19,
        };
        drop(ticket);
        let mut budget = 256;
        cache.cancellations.drain(0, &mut budget, |id, sent| {
            assert_eq!((id, sent), (1, true));
            assert!(target.withdrawn());
            target.expire();
        });
        match target {
            Target::Pipeline {
                reply: None,
                values: Group::Owned(values),
                count,
                bytes_left,
            } => {
                assert_eq!(values.capacity(), 0);
                assert_eq!((count, bytes_left), (2, 19));
            }
            _ => panic!("cancelled partial pipeline retained its owner"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn abandoned_pipeline_still_drains_exactly_its_count_and_budget() {
        use std::time::Duration;
        for oversized in [false, true] {
            let (lane, mut peer) = fixture(Config {
                reply_bytes: 8,
                ..Config::default()
            });
            let commands = [vec![b"PING"], vec![b"PING"]];
            let mut next = pin!(lane.query_args(&[b"PING"]));
            {
                let mut abandoned = pin!(lane.pipeline(&commands));
                tokio::select! {
                    biased;
                    _ = &mut abandoned => panic!("pending pipeline"),
                    _ = &mut next => panic!("pending next request"),
                    _ = ready(()) => {}
                }
                peer.read_exact(&mut [0; 42]).await.unwrap();
                peer.write_all(b":1\r\n").await.unwrap();
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
            if oversized {
                peer.write_all(b":22\r\n:3\r\n").await.unwrap();
                assert_eq!(next.await, Err(Error::OutcomeUnknown));
                assert!(lane.is_closed());
            } else {
                peer.write_all(b":2\r\n:3\r\n").await.unwrap();
                assert_eq!(next.await, Ok(Value::Integer(3)));
                assert!(!lane.is_closed());
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn retained_pipeline_is_exact_across_nested_fragmented_and_rejected_frames() {
        let wire = b"*2\r\n:3\r\n$2\r\nab\r\n-ERR detail\r\n$-1\r\n+OK\r\n";
        let (lane, mut peer) = fixture(Config {
            reply_bytes: wire.len(),
            ..Config::default()
        });
        let commands = vec![vec![b"PING"]; 4];
        let peer_task = tokio::spawn(async move {
            peer.read_exact(&mut [0; 14 * 4]).await.unwrap();
            for part in wire.chunks(3) {
                peer.write_all(part).await.unwrap();
                tokio::task::yield_now().await;
            }
            peer.read_exact(&mut [0; 14]).await.unwrap();
            peer.write_all(b":99\r\n").await.unwrap();
        });
        let held = lane.pipeline_view(&commands).await.unwrap();
        let expected = Value::Array(vec![
            Value::Array(vec![Value::Integer(3), Value::Bulk(Some(b"ab".to_vec()))]),
            Value::Rejected("ERR".to_owned()),
            Value::Bulk(None),
            Value::Simple(b"OK".to_vec()),
        ]);
        assert_eq!(held.view().into_owned(), expected);
        assert_eq!(lane.query_args(&[b"PING"]).await, Ok(Value::Integer(99)));
        // The old group's data must remain valid across reuse and EOF.
        peer_task.await.unwrap();
        assert_eq!(held.view().into_owned(), expected);
    }

    #[tokio::test(start_paused = true)]
    async fn retained_pipeline_with_bulk_runs_keeps_independent_reply_boundaries() {
        let (lane, mut peer) = fixture(Config::default());
        let commands = vec![vec![b"PING"]; 3];
        let peer_task = tokio::spawn(async move {
            peer.read_exact(&mut [0; 14 * 3]).await.unwrap();
            let wire = b"$3\r\none\r\n*3\r\n$3\r\ntwo\r\n$3\r\na\0b\r\n$3\r\nsix\r\n$-1\r\n";
            for part in wire.chunks(7) {
                peer.write_all(part).await.unwrap();
                tokio::task::yield_now().await;
            }
            peer.read_exact(&mut [0; 14]).await.unwrap();
            peer.write_all(b"$3\r\nnew\r\n").await.unwrap();
        });
        let held = lane.pipeline_view(&commands).await.unwrap();
        let expected = Value::Array(vec![
            Value::Bulk(Some(b"one".to_vec())),
            Value::Array(vec![
                Value::Bulk(Some(b"two".to_vec())),
                Value::Bulk(Some(b"a\0b".to_vec())),
                Value::Bulk(Some(b"six".to_vec())),
            ]),
            Value::Bulk(None),
        ]);
        assert_eq!(held.view().into_owned(), expected);
        assert_eq!(
            lane.query_args(&[b"PING"]).await,
            Ok(Value::Bulk(Some(b"new".to_vec())))
        );
        peer_task.await.unwrap();
        let wire::Frame::Array(mut replies) = held.view() else {
            panic!("expected pipeline")
        };
        assert_eq!(replies.len(), 3);
        assert_eq!(replies.next(), Some(wire::Frame::Bulk(Some(b"one"))));
        let Some(wire::Frame::Array(mut nested)) = replies.next() else {
            panic!("expected bulk array")
        };
        assert_eq!(nested.nth(1), Some(wire::Frame::Bulk(Some(b"a\0b"))));
        assert_eq!(replies.next(), Some(wire::Frame::Bulk(None)));
        assert_eq!(replies.next(), None);
        assert_eq!(held.view().into_owned(), expected);
    }

    #[tokio::test(start_paused = true)]
    async fn binary_get_run_preserves_shape_after_a_changed_reply() {
        let (lane, mut peer) = fixture(Config::default());
        let keys = [
            b"\0\xff\r\n",
            b"k1\r\n",
            b"\0\0\0\0",
            b"key3",
            b"\xff\xffxy",
        ];
        let commands: Vec<_> = keys
            .iter()
            .map(|key| vec![b"GET".as_slice(), key.as_slice()])
            .collect();
        let (held, ()) = tokio::join!(lane.pipeline_view(&commands), async {
            let mut requests = [0; 5 * 23];
            peer.read_exact(&mut requests).await.unwrap();
            for (request, key) in requests.as_chunks::<23>().0.iter().zip(keys) {
                assert_eq!(&request[..17], b"*2\r\n$3\r\nGET\r\n$4\r\n");
                assert_eq!(&request[17..21], key);
                assert_eq!(&request[21..], b"\r\n");
            }
            // Start with a homogeneous binary run, then change the layout
            // to nil, empty bulk, and a nested array in the same read.
            peer.write_all(b"$4\r\n\0\xff\r\n\r\n$4\r\n\r\n\xff\0\r\n$-1\r\n$0\r\n\r\n*3\r\n*-1\r\n$2\r\n\0\xff\r\n-ERR detail\r\n")
                .await.unwrap();
        });
        let held = held.unwrap();
        let wire::Frame::Array(mut replies) = held.view() else {
            panic!("expected pipeline")
        };
        assert_eq!(replies.len(), 5);
        assert_eq!(replies.next(), Some(wire::Frame::Bulk(Some(b"\0\xff\r\n"))));
        assert_eq!(replies.next(), Some(wire::Frame::Bulk(Some(b"\r\n\xff\0"))));
        assert_eq!(replies.next(), Some(wire::Frame::Bulk(None)));
        assert_eq!(replies.next(), Some(wire::Frame::Bulk(Some(b""))));
        let Some(wire::Frame::Array(mut nested)) = replies.next() else {
            panic!("expected nested array")
        };
        assert_eq!(nested.next(), Some(wire::Frame::NullArray));
        assert_eq!(nested.next(), Some(wire::Frame::Bulk(Some(b"\0\xff"))));
        assert_eq!(nested.next(), Some(wire::Frame::Rejected(b"ERR")));
        assert_eq!(nested.next(), None);
        assert_eq!(replies.next(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn retained_pipeline_enforces_aggregate_and_per_frame_limits() {
        for (cap, frame) in [(7, 8), (8, 3)] {
            let (lane, mut peer) = fixture(Config {
                reply_bytes: cap,
                limits: wire::Limits {
                    frame,
                    ..wire::Limits::default()
                },
                ..Config::default()
            });
            let commands = vec![vec![b"PING"]; 2];
            let (result, _) = tokio::join!(lane.pipeline_view(&commands), async {
                peer.read_exact(&mut [0; 28]).await.unwrap();
                peer.write_all(b":2\r\n:3\r\n").await.unwrap();
            });
            assert_eq!(result.unwrap_err(), Error::OutcomeUnknown);
            lane.closed().await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn expired_retained_group_drains_only_its_remaining_wire_positions() {
        let (lane, mut peer) = fixture(Config::default());
        let commands = vec![vec![b"PING"]; 2];
        let end = Instant::now() + std::time::Duration::from_millis(10);
        let peer_task = tokio::spawn(async move {
            peer.read_exact(&mut [0; 28]).await.unwrap();
            peer.write_all(b":11\r\n").await.unwrap();
            peer.read_exact(&mut [0; 14]).await.unwrap();
            peer.write_all(b":22\r\n:33\r\n").await.unwrap();
        });
        assert_eq!(
            lane.pipeline_view_before(&commands, end).await.unwrap_err(),
            Error::OutcomeUnknown
        );
        assert_eq!(lane.query_args(&[b"PING"]).await, Ok(Value::Integer(33)));
        peer_task.await.unwrap();
    }
    #[tokio::test(start_paused = true)]
    async fn held_future_starts_relative_timeout_only_when_polled() {
        use std::time::Duration;
        let timeout = Duration::from_millis(20);
        let (lane, mut peer) = fixture(Config {
            timeout,
            ..Config::default()
        });
        let query = lane.query_view(&[b"GET", b"key"]);
        let stale = lane.query_args_before(&[b"GET", b"old"], Instant::now() + timeout);
        tokio::time::advance(timeout + timeout).await;
        assert_eq!(stale.await, Err(Error::NotDispatched));
        let (reply, _) = tokio::join!(query, async {
            let mut encoded = [0; 22];
            peer.read_exact(&mut encoded).await.unwrap();
            assert_eq!(&encoded, b"*2\r\n$3\r\nGET\r\n$3\r\nkey\r\n");
            peer.write_all(b"$2\r\nok\r\n").await.unwrap();
        });
        assert_eq!(reply.unwrap().view(), wire::Frame::Bulk(Some(b"ok")));
    }

    #[test]
    fn short_get_plan_matches_wire_and_exact_limits() {
        let mut config = Config::default();
        for len in (0..=110).chain([999, 1000, 8192]) {
            let key = vec![0x81; len];
            let args = [b"GET".as_slice(), key.as_slice()];
            let mut expected = Vec::new();
            wire::pack(&args, &mut expected);
            config.limits.request = expected.len() - 1;
            assert!(matches!(
                Single::prepare(&args, &config),
                Err(Error::NotDispatched)
            ));
            config.limits.request = expected.len();
            let (n, plan) = Single::prepare(&args, &config).unwrap();
            assert_eq!(n, expected.len());
            let mut actual = Vec::new();
            plan.encode(&mut actual);
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn get_runs_are_byte_exact_for_binary_keys_and_ordinary_suffixes() {
        let mut config = Config {
            batch_commands: 1024,
            ..Config::default()
        };
        for (len, count) in [
            (0, 4),
            (1, 5),
            (9, 31),
            (10, 2),
            (47, 33),
            (99, 1024),
            (100, 8),
        ] {
            let mut commands: Vec<_> = (0..count)
                .map(|index| {
                    let key = (0..len).map(|i| (index + i) as u8).collect::<Vec<_>>();
                    vec![b"GET".to_vec(), key]
                })
                .collect();
            for mixed in [false, true] {
                if mixed {
                    commands.extend([
                        vec![b"GET".to_vec(), vec![0; len + 1]],
                        vec![b"PING".to_vec()],
                        vec![b"DEL".to_vec(), vec![0xff; len]],
                    ]);
                }
                let mut expected = Vec::new();
                for command in &commands {
                    wire::pack(command, &mut expected);
                }
                config.limits.request = expected.len() - 1;
                assert!(GetRun::prepare(&commands, &config).is_err());
                config.limits.request += 1;
                if commands.len() > config.batch_commands {
                    assert!(GetRun::prepare(&commands, &config).is_err());
                    continue;
                }
                let (n, run) = GetRun::prepare(&commands, &config).unwrap();
                assert_eq!(n, expected.len());
                let mut actual = Vec::with_capacity(n);
                let original = actual.as_ptr();
                run.encode(&commands, &mut actual);
                assert_eq!(actual, expected);
                assert_eq!(actual.as_ptr(), original);

                let rows: Vec<_> = commands.iter().map(Vec::as_slice).collect();
                let (bytes, borrowed) = GetRun::prepare(&rows, &config).unwrap();
                assert_eq!(
                    (bytes, borrowed.count, borrowed.width),
                    (n, run.count, run.width)
                );
                actual.clear();
                borrowed.encode(&rows, &mut actual);
                assert_eq!(actual, expected);
                assert_eq!(actual.as_ptr(), original);
            }
        }
        let bad = [vec![b"GET", b"key"], vec![b"GET", b"two"], vec![b"BAD"]];
        assert!(GetRun::prepare(&bad, &config).is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn borrowed_rows_preserve_binary_keys_mixed_arity_and_retained_replies() {
        let (lane, mut peer) = fixture(Config::default());
        let response = {
            let key = [0xff, 0, b'\r', b'\n'];
            let alternate = [0, b'$', 7, 0xfe];
            let first = [b"GET".as_slice(), &key];
            let second = [b"GET".as_slice(), &alternate];
            let both = [b"MGET".as_slice(), &key, &alternate];
            let ping = [b"PING".as_slice()];
            let rows = [first.as_slice(), &second, &both, &ping];
            let expected = [
                b"*2\r\n$3\r\nGET\r\n$4\r\n\xff\0\r\n\r\n".as_slice(),
                b"*2\r\n$3\r\nGET\r\n$4\r\n\0$\x07\xfe\r\n",
                b"*3\r\n$4\r\nMGET\r\n$4\r\n\xff\0\r\n\r\n$4\r\n\0$\x07\xfe\r\n",
                b"*1\r\n$4\r\nPING\r\n",
            ]
            .concat();
            let end = Instant::now() + std::time::Duration::from_secs(1);
            let (reply, ()) = tokio::join!(lane.pipeline_slices_view_before(&rows, end), async {
                let mut input = vec![0; expected.len()];
                peer.read_exact(&mut input).await.unwrap();
                assert_eq!(input, expected);
                peer.write_all(b"$3\r\n\xff").await.unwrap();
                tokio::task::yield_now().await;
                peer.write_all(b"\0$\r\n-ERR detail\r\n*2\r\n$-1\r\n:9\r\n+PONG\r\n")
                    .await
                    .unwrap();
            });
            reply.unwrap()
        };

        let ping = [b"PING".as_slice()];
        let rows = [ping.as_slice(); 2];
        let (owned, ()) = tokio::join!(lane.pipeline_slices(&rows), async {
            let mut input = [0; 28];
            peer.read_exact(&mut input).await.unwrap();
            assert_eq!(&input, b"*1\r\n$4\r\nPING\r\n*1\r\n$4\r\nPING\r\n");
            peer.write_all(b"-ERR message\r\n:5\r\n").await.unwrap();
        });
        assert_eq!(
            owned.unwrap(),
            [Value::Rejected("ERR".into()), Value::Integer(5)]
        );
        // The original rows are gone. A second group has used the same lane.
        assert_eq!(
            response.view().into_owned(),
            Value::Array(vec![
                Value::Bulk(Some(vec![0xff, 0, b'$'])),
                Value::Rejected("ERR".into()),
                Value::Array(vec![Value::Bulk(None), Value::Integer(9)]),
                Value::Simple(b"PONG".to_vec()),
            ])
        );
    }

    #[tokio::test(start_paused = true)]
    async fn borrowed_and_vec_groups_reject_invalid_input_without_publishing_a_prefix() {
        let mut config = Config {
            batch_commands: 3,
            ..Config::default()
        };
        config.limits.request = 28;
        let (lane, mut peer) = fixture(config);
        let ping = [b"PING".as_slice()];
        let row = ping.as_slice();
        // Existing turbofish calls, including empty groups, remain unambiguous.
        let end = Instant::now() + std::time::Duration::from_secs(1);
        assert_eq!(lane.pipeline::<&[u8]>(&[]).await, Err(Error::NotDispatched));
        assert_eq!(
            lane.pipeline_view_before::<&[u8]>(&[], end)
                .await
                .unwrap_err(),
            Error::NotDispatched
        );
        assert_eq!(
            lane.pipeline_slices::<&[u8]>(&[]).await,
            Err(Error::NotDispatched)
        );
        // The last argument row is empty, the group exceeds the byte limit,
        // or the command count exceeds the configured maximum.
        for invalid in [&[row, &[]][..], &[row; 3][..], &[row; 4][..]] {
            assert_eq!(
                lane.pipeline_slices_view(invalid).await.unwrap_err(),
                Error::NotDispatched
            );
        }
        let rows = [row; 2];
        assert_eq!(
            lane.pipeline_slices_before(&rows, Instant::now()).await,
            Err(Error::NotDispatched)
        );
        let call = lane.pipeline_slices_view(&rows);
        tokio::time::advance(std::time::Duration::from_secs(3)).await;
        let (reply, ()) = tokio::join!(call, async {
            let mut first = [0; 28];
            peer.read_exact(&mut first).await.unwrap();
            assert_eq!(&first, b"*1\r\n$4\r\nPING\r\n*1\r\n$4\r\nPING\r\n");
            peer.write_all(b":1\r\n:2\r\n").await.unwrap();
        });
        assert_eq!(
            reply.unwrap().view().into_owned(),
            Value::Array(vec![Value::Integer(1), Value::Integer(2)])
        );
    }

    #[tokio::test(start_paused = true)]
    async fn retained_runs_preserve_nulls_empty_values_and_mixed_tails() {
        let (lane, mut peer) = fixture(Config::default());
        let commands = vec![vec![b"PING"]; 4];
        for width in [0usize, 1, 9, 10, 99, 100, 999, 1000] {
            let mut bytes = Vec::new();
            let mut expected = Vec::new();
            for fill in [0, b'\r', b'\n', 255] {
                let body = vec![fill; width];
                bytes.extend_from_slice(format!("${width}\r\n").as_bytes());
                bytes.extend_from_slice(&body);
                bytes.extend_from_slice(b"\r\n");
                expected.push(Value::Bulk(Some(body)));
            }
            let (response, ()) = tokio::join!(lane.pipeline_view(&commands), async {
                peer.read_exact(&mut [0; 56]).await.unwrap();
                for chunk in bytes.chunks(113) {
                    peer.write_all(chunk).await.unwrap();
                    tokio::task::yield_now().await;
                }
            });
            let held = response.unwrap();
            assert_eq!(held.view().into_owned(), Value::Array(expected.clone()));
            let wire::Frame::Array(items) = held.view() else {
                panic!("group")
            };
            assert_eq!(
                items.map(wire::Frame::into_owned).collect::<Vec<_>>(),
                expected
            );
        }
        for (tail, last) in [
            (&b"$-1\r\n"[..], Value::Bulk(None)),
            (&b"$0\r\n\r\n"[..], Value::Bulk(Some(Vec::new()))),
            (&b"-ERR detail\r\n"[..], Value::Rejected("ERR".to_owned())),
            (&b"*1\r\n:2\r\n"[..], Value::Array(vec![Value::Integer(2)])),
        ] {
            let (response, ()) = tokio::join!(lane.pipeline_view(&commands), async {
                peer.read_exact(&mut [0; 56]).await.unwrap();
                peer.write_all(b"$-1\r\n$-1\r\n$-1\r\n").await.unwrap();
                peer.write_all(tail).await.unwrap();
            });
            let mut expected = vec![Value::Bulk(None); 3];
            expected.push(last);
            assert_eq!(
                response.unwrap().view().into_owned(),
                Value::Array(expected)
            );
        }
    }
}
