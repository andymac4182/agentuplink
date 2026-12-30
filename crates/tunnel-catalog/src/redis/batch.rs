//! Commands that wait for one lane go out together.
//!
//! Over TLS, Redis takes one TLS record from a connection in each turn of its
//! loop, and with `appendfsync always` a turn ends with a sync of the disk.
//! A command in a record of its own costs its lane a whole sync, so a lane
//! did 100 commands a second on a disk that takes 10 ms, however many
//! callers it had.  Here the first commands go at once, and those that come
//! while [`OUTSTANDING`] batches are unanswered go in one record after them.
//! A lane with little to do waits for nothing.
//!
//! Each caller has the reply to its own command, an error included, and
//! nothing is sent twice.  What bounds a caller's wait is its own deadline:
//! up to [`QUEUE`] commands can be ahead of it, and large ones take a batch
//! each.  The driver samples each deadline just before claiming that command.
//! It finishes gathering and polls the send once in the same turn. Time can
//! pass between the sample and that poll. From the claim on, a lost answer
//! leaves the outcome unknown.
//!
//! One task owns the connection.  It gives the connection up when Redis has
//! owed an answer and sent none for [`REDIS_OPERATION_TIMEOUT`], whether or
//! not a caller still waits.  [`HANDOVER`] before that nobody new is given
//! the connection, and those that wait on it still have their answer if it
//! comes.  Redis answers a batch in one write, so a part of
//! its replies followed by silence counts as silence, and its callers hear
//! that the outcome is unknown.

use std::{
    future::{Future, poll_fn},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    task::Poll,
};

use redis::{
    Cmd, Pipeline, RedisError, RedisFuture, RedisResult, Value,
    aio::{ConnectionLike, MultiplexedConnection},
};
use tokio::{
    sync::{mpsc, oneshot, watch},
    task::JoinSet,
    time::{Duration, Instant, sleep_until},
};

use super::{
    REDIS_OPERATION_TIMEOUT,
    lane::lane_lost,
    redis_timeout,
    transport::{self, Transport},
};

/// Batches on their way at once.  With a second one Redis has work while the
/// answer to the first travels.
const OUTSTANDING: usize = 2;
/// Most commands in a batch.
const COMMANDS: usize = 64;
/// Most bytes in a batch of more than one: one TLS record, which is also
/// what Redis reads at a time.
const BYTES: usize = 16 * 1024;
/// Commands that wait here.  More of them wait to get in, each under its own
/// deadline and before a copy of it is made.
const QUEUE: usize = 256;
/// A caller's deadline runs from a moment before its command is sent, so the
/// caller that times out sees a little less silence than the whole limit.  It
/// must not leave the connection it saw hang to the next one.
const HANDOVER: Duration = Duration::from_millis(50);

/// Whether a command has left, decided once, by whoever comes first: the
/// connection's task that sends it or the caller that gives it up.
#[derive(Default)]
struct Ticket(AtomicU8);

impl Ticket {
    const WAITING: u8 = 0;
    const SENT: u8 = 1;
    const GIVEN_UP: u8 = 2;

    fn settle(&self, outcome: u8) -> bool {
        self.0
            .compare_exchange(Self::WAITING, outcome, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

enum Work {
    One(Cmd),
    /// Sent as it is, in a batch of its own.
    Pipeline {
        pipeline: Pipeline,
        offset: usize,
        count: usize,
    },
}

impl Work {
    /// About what it takes on the wire, or `None` if it goes alone.
    fn size(&self) -> Option<usize> {
        let Self::One(command) = self else {
            return None;
        };
        let size = command
            .args_iter()
            .map(|argument| match argument {
                redis::Arg::Simple(bytes) => bytes.len() + 16,
                _ => 32,
            })
            .sum();
        Some(size)
    }
}

struct Waiting {
    work: Work,
    deadline: Option<Instant>,
    ticket: Arc<Ticket>,
    reply: oneshot::Sender<RedisResult<Vec<Value>>>,
}

/// One physical connection, shared by the callers of a lane.  Each caller has
/// its own handle.
#[derive(Clone)]
pub(super) struct BatchedConnection {
    carrier: Carrier,
    database: i64,
    deadline: Option<Instant>,
}

/// What carries the commands: redis-rs with the task here, or
/// `redis-transport`, which has a task of its own with the same rules.
#[derive(Clone)]
enum Carrier {
    Batches(Batches),
    Transport(Transport),
}

#[derive(Clone)]
struct Batches {
    commands: mpsc::Sender<Waiting>,
    /// Since when Redis has owed an answer without sending one.
    silent: watch::Receiver<Option<Instant>>,
    /// The ticket of the last command of this handle.
    ticket: Arc<Ticket>,
}

impl BatchedConnection {
    /// A script command is built for a single call. Hand its buffers to the
    /// queue once a slot is available. The other carrier already borrows it.
    pub(super) async fn query_owned<T: redis::FromRedisValue>(
        &mut self,
        command: Cmd,
    ) -> RedisResult<T> {
        let Carrier::Batches(batches) = &mut self.carrier else {
            return command.query_async(self).await;
        };
        let mut values = batches.ask(self.deadline, || Work::One(command)).await?;
        let value = values.pop().ok_or_else(closed)?;
        // Match Cmd::query_async, including errors nested in an array.
        Ok(redis::from_redis_value(value.extract_error()?)?)
    }

    pub(super) fn new(connection: MultiplexedConnection) -> Self {
        let (commands, waiting) = mpsc::channel(QUEUE);
        let (silent_tx, silent) = watch::channel(None);
        let database = connection.get_db();
        tokio::spawn(run(connection, waiting, silent_tx));
        Self {
            carrier: Carrier::Batches(Batches {
                commands,
                silent,
                ticket: Arc::default(),
            }),
            database,
            deadline: None,
        }
    }

    /// The same over a connection of `redis-transport`.
    pub(super) fn over(shared: redis_transport::Shared, database: i64) -> Self {
        Self {
            carrier: Carrier::Transport(Transport::new(shared)),
            database,
            deadline: None,
        }
    }

    /// Set this handle's deadline for selecting commands to send.
    pub(super) fn send_before(&mut self, deadline: Instant) {
        self.deadline = Some(deadline);
        match &mut self.carrier {
            Carrier::Batches(batches) => batches.ticket = Arc::default(),
            Carrier::Transport(transport) => transport.forget(),
        }
    }

    /// How long after a deadline its caller waits for word of its command.
    pub(super) fn patience(&self) -> Duration {
        match self.carrier {
            Carrier::Batches(_) => Duration::ZERO,
            Carrier::Transport(_) => transport::PATIENCE,
        }
    }

    /// Whether the driver may have sent this handle's last command.
    /// A false answer prevents it from ever being sent.
    pub(super) fn has_sent(&self) -> bool {
        match &self.carrier {
            Carrier::Batches(batches) => {
                !batches.ticket.settle(Ticket::GIVEN_UP)
                    && batches.ticket.0.load(Ordering::Acquire) == Ticket::SENT
            }
            Carrier::Transport(transport) => transport.may_have_run(),
        }
    }

    /// Whether the connection is of no more use: it broke, or Redis has been
    /// silent on it for too long.  One that is only slow is neither.
    pub(super) fn is_lost(&self) -> bool {
        match &self.carrier {
            Carrier::Batches(batches) => {
                batches.commands.is_closed()
                    || batches
                        .silent
                        .borrow()
                        .is_some_and(|since| since.elapsed() + HANDOVER >= REDIS_OPERATION_TIMEOUT)
            }
            Carrier::Transport(transport) => transport.is_lost(),
        }
    }

    #[cfg(test)]
    pub(super) fn is_transport(&self) -> bool {
        matches!(self.carrier, Carrier::Transport(_))
    }

    /// Whether `redis-transport` could not read an answer here.
    pub(super) fn is_unreadable(&self) -> bool {
        match &self.carrier {
            Carrier::Batches(_) => false,
            Carrier::Transport(transport) => transport.is_unreadable(),
        }
    }

    /// Clone the transport's lock-free observer, if this is an opt-in lane.
    pub(super) fn transport_diagnostics(&self) -> Option<redis_transport::Diagnostics> {
        match &self.carrier {
            Carrier::Batches(_) => None,
            Carrier::Transport(transport) => Some(transport.diagnostics()),
        }
    }
}

impl Batches {
    async fn ask(
        &mut self,
        deadline: Option<Instant>,
        work: impl FnOnce() -> Work,
    ) -> RedisResult<Vec<Value>> {
        self.ticket = Arc::default();
        let Ok(place) = self.commands.reserve().await else {
            // Given up for silence, or broken.
            let silent = self
                .silent
                .borrow()
                .is_some_and(|since| since.elapsed() + HANDOVER >= REDIS_OPERATION_TIMEOUT);
            return Err(if silent { redis_timeout() } else { closed() });
        };
        let (reply, answer) = oneshot::channel();
        place.send(Waiting {
            work: work(),
            deadline,
            ticket: Arc::clone(&self.ticket),
            reply,
        });
        answer.await.map_err(|_| closed())?
    }
}

impl ConnectionLike for BatchedConnection {
    fn req_packed_command<'a>(&'a mut self, command: &'a Cmd) -> RedisFuture<'a, Value> {
        Box::pin(async move {
            let mut values = match &mut self.carrier {
                Carrier::Batches(batches) => {
                    let work = || Work::One(command.clone());
                    batches.ask(self.deadline, work).await?
                }
                Carrier::Transport(transport) => transport.command(command, self.deadline).await?,
            };
            values.pop().ok_or_else(closed)
        })
    }

    fn req_packed_commands<'a>(
        &'a mut self,
        pipeline: &'a Pipeline,
        offset: usize,
        count: usize,
    ) -> RedisFuture<'a, Vec<Value>> {
        Box::pin(async move {
            match &mut self.carrier {
                Carrier::Batches(batches) => {
                    let work = || Work::Pipeline {
                        pipeline: pipeline.clone(),
                        offset,
                        count,
                    };
                    batches.ask(self.deadline, work).await
                }
                Carrier::Transport(transport) => {
                    transport.pipeline(pipeline, offset, self.deadline).await
                }
            }
        })
    }

    fn get_db(&self) -> i64 {
        self.database
    }
}

fn closed() -> RedisError {
    RedisError::from(std::io::Error::new(
        std::io::ErrorKind::BrokenPipe,
        "Redis authority connection closed",
    ))
}

/// Ends when the last handle is gone or the connection is lost.  What waits
/// then was never sent.
async fn run(
    mut connection: MultiplexedConnection,
    mut waiting: mpsc::Receiver<Waiting>,
    silent: watch::Sender<Option<Instant>>,
) {
    // The silence below ends the wait for an answer.
    connection.set_response_timeout(REDIS_OPERATION_TIMEOUT * 5);
    let hung = watch::Sender::new(false);
    let mut sent = JoinSet::new();
    let mut left_over = None;
    loop {
        let since = *silent.borrow();
        tokio::select! {
            biased;
            Some(answered) = sent.join_next(), if !sent.is_empty() => {
                if !answered.unwrap_or(false) {
                    return;
                }
                silent.send_replace((!sent.is_empty()).then(Instant::now));
            }
            () = sleep_until(since.unwrap_or_else(Instant::now) + REDIS_OPERATION_TIMEOUT),
                if since.is_some() =>
            {
                // These never left, and what kept them is Redis's silence and
                // not a broken connection, so that is what they hear.
                waiting.close();
                while let Some(one) = left_over.take().or_else(|| waiting.try_recv().ok()) {
                    let _ = one.reply.send(Err(redis_timeout()));
                }
                hung.send_replace(true);
                while sent.join_next().await.is_some() {}
                return;
            }
            next = next(&mut left_over, &mut waiting), if sent.len() < OUTSTANDING => {
                let Some(first) = next else { return };
                let batch = gather(first, &mut left_over, &mut waiting);
                if batch.is_empty() {
                    // A refilled queue of refusals must also give the
                    // scheduler a turn. No ticket was claimed in this scan.
                    if !waiting.is_empty() {
                        tokio::task::yield_now().await;
                    }
                    continue;
                }
                // Enqueue in gather order before spawning the wait. With
                // redis-rs 1.8.5 the lane has no concurrency limiter and each
                // of our two batches needs one of 50 channel slots. The
                // unconstrained poll reaches that send even at zero budget.
                // Socket backpressure is downstream, in the Redis driver.
                let mut sending = Box::pin(send(connection.clone(), batch, hung.subscribe()));
                match poll_once(sending.as_mut()).await {
                    Poll::Ready(true) => {}
                    Poll::Ready(false) => return,
                    Poll::Pending => {
                        if sent.is_empty() {
                            silent.send_replace(Some(Instant::now()));
                        }
                        sent.spawn(sending);
                    }
                }
            }
        }
    }
}

/// Poll `future` once, whatever this task has done in its turn so far.
async fn poll_once<T>(mut future: Pin<&mut (impl Future<Output = T> + ?Sized)>) -> Poll<T> {
    let mut once = std::pin::pin!(tokio::task::unconstrained(poll_fn(|context| {
        Poll::Ready(future.as_mut().poll(context))
    })));
    poll_fn(|context| once.as_mut().poll(context)).await
}

async fn next(
    left_over: &mut Option<Waiting>,
    waiting: &mut mpsc::Receiver<Waiting>,
) -> Option<Waiting> {
    match left_over.take() {
        Some(first) => Some(first),
        None => waiting.recv().await,
    }
}

/// `first` and what goes in one record with it, without the commands that
/// were given up.  The rest counts as sent from here on, and the caller hands
/// it over at once.
fn gather(
    first: Waiting,
    left_over: &mut Option<Waiting>,
    waiting: &mut mpsc::Receiver<Waiting>,
) -> Vec<Waiting> {
    let leaves = |one: &Waiting| {
        !one.reply.is_closed()
            && one
                .deadline
                .is_none_or(|deadline| Instant::now() < deadline)
            && one.ticket.settle(Ticket::SENT)
    };
    let mut bytes = first.work.size();
    let mut batch = Vec::new();
    if leaves(&first) {
        batch.push(first);
    } else {
        // Its caller hears that it was never sent.
        let _ = first.reply.send(Err(redis_timeout()));
        bytes = Some(0);
    }
    // Each receive frees a slot. Even if every rejected command is
    // replaced at once, examine at most QUEUE entries, including first.
    let mut examined = 1;
    while examined < QUEUE
        && batch.len() < COMMANDS
        && let Some(so_far) = bytes
        && let Ok(next) = waiting.try_recv()
    {
        examined += 1;
        let total = next.work.size().map(|size| so_far + size);
        if !batch.is_empty() && total.is_none_or(|total| total > BYTES) {
            *left_over = Some(next);
            break;
        }
        if leaves(&next) {
            batch.push(next);
            bytes = total;
        } else {
            let _ = next.reply.send(Err(redis_timeout()));
        }
    }
    batch
}

/// Whether the lane can keep this connection.
async fn send(
    connection: MultiplexedConnection,
    batch: Vec<Waiting>,
    mut hung: watch::Receiver<bool>,
) -> bool {
    let (work, replies): (Vec<_>, Vec<_>) =
        batch.into_iter().map(|one| (one.work, one.reply)).unzip();
    let results = tokio::select! {
        biased;
        results = request(connection, work) => results,
        _ = hung.wait_for(|hung| *hung) => Err(redis_timeout()),
    };
    distribute(replies, results)
}

/// Check every slot, including those whose callers have gone, before the
/// first delivery. A short or extra group would shift the remaining answers.
fn distribute<G>(
    replies: Vec<oneshot::Sender<RedisResult<G>>>,
    results: RedisResult<Vec<G>>,
) -> bool {
    match results.and_then(|answers| exact_count(answers, replies.len())) {
        Ok(mut answers) => {
            // An error of one command is its value, and its caller's alone.
            for reply in replies.into_iter().rev() {
                let answer = answers.pop().ok_or_else(closed);
                let _ = reply.send(answer);
            }
            true
        }
        Err(error) => {
            let answered = !lane_lost(&error);
            for reply in replies {
                let _ = reply.send(Err(error.clone()));
            }
            answered
        }
    }
}

/// A count mismatch leaves reply ownership uncertain. A parse error retires
/// the connection and keeps the lost-reply semantics for dispatched writes.
fn exact_count<T>(values: Vec<T>, expected: usize) -> RedisResult<Vec<T>> {
    if values.len() != expected {
        return Err((redis::ErrorKind::Parse, "Redis batch reply count mismatch").into());
    }
    Ok(values)
}

/// The values of each piece of work.
async fn request(
    mut connection: MultiplexedConnection,
    work: Vec<Work>,
) -> RedisResult<Vec<Vec<Value>>> {
    match work.as_slice() {
        [Work::One(command)] => {
            let value = connection.send_packed_command(command).await?;
            Ok(vec![vec![value]])
        }
        [
            Work::Pipeline {
                pipeline,
                offset,
                count,
            },
        ] => {
            let values = connection
                .send_packed_commands(pipeline, *offset, *count)
                .await?;
            // redis-rs already skipped the offset. EXEC, even nil or an
            // empty array, occupies one position in this caller's group.
            Ok(vec![exact_count(values, *count)?])
        }
        _ => {
            let mut pipeline = Pipeline::with_capacity(work.len());
            for one in work {
                if let Work::One(command) = one {
                    pipeline.add_command(command);
                }
            }
            let count = pipeline.len();
            let values = connection.send_packed_commands(&pipeline, 0, count).await?;
            Ok(values.into_iter().map(|value| vec![value]).collect())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::carriers::{Over, with_each_carrier};
    use redis_transport::SharedConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    use super::*;

    const DEADLINE: Duration = Duration::from_secs(5);

    type Answer = oneshot::Receiver<RedisResult<Vec<Value>>>;

    fn ping() -> (Waiting, Answer) {
        let (reply, answer) = oneshot::channel();
        let item = Waiting {
            work: Work::One(redis::cmd("PING")),
            deadline: None,
            ticket: Arc::default(),
            reply,
        };
        (item, answer)
    }

    fn test_queue() -> (BatchedConnection, mpsc::Receiver<Waiting>) {
        let (commands, waiting) = mpsc::channel(1);
        let connection = BatchedConnection {
            carrier: Carrier::Batches(Batches {
                commands,
                silent: watch::channel(None).1,
                ticket: Arc::default(),
            }),
            database: 0,
            deadline: None,
        };
        (connection, waiting)
    }

    #[tokio::test(start_paused = true)]
    async fn owned_script_moves_its_buffer_only_into_a_free_slot_and_can_be_cancelled() {
        let (mut connection, mut waiting) = test_queue();
        let Carrier::Batches(batches) = &connection.carrier else {
            unreachable!()
        };
        let (first, _answer) = ping();
        batches.commands.try_send(first).unwrap();
        let deadline = Instant::now() + DEADLINE;
        connection.send_before(deadline);
        let mut script = redis::cmd("EVALSHA");
        script.arg("script").arg(0);
        let buffer = |cmd: &Cmd| match cmd.args_iter().next() {
            Some(redis::Arg::Simple(bytes)) => bytes.as_ptr().addr(),
            _ => panic!("expected a command name"),
        };
        let original = buffer(&script);
        let queued = {
            let mut call = std::pin::pin!(connection.query_owned::<String>(script));
            assert!(poll_once(call.as_mut()).await.is_pending());
            assert_eq!(waiting.try_recv().unwrap().deadline, None);
            assert!(waiting.try_recv().is_err());
            assert!(poll_once(call.as_mut()).await.is_pending());
            let queued = waiting.try_recv().expect("free slot");
            assert_eq!(queued.deadline, Some(deadline));
            let Work::One(cmd) = &queued.work else {
                panic!("expected one command")
            };
            assert_eq!(buffer(cmd), original);
            queued
        };
        assert!(queued.reply.is_closed());
        assert!(gather(queued, &mut None, &mut waiting).is_empty());
        assert!(!connection.has_sent());
    }

    #[tokio::test]
    async fn owned_script_keeps_redis_reply_conversion_and_nested_errors() {
        let (mut connection, mut waiting) = test_queue();
        for reply in [
            b"*1\r\n$2\r\n42\r\n".as_slice(),
            b"*1\r\n$1\r\nx\r\n",
            b"*1\r\n-NOPERM denied\r\n",
        ] {
            let value = redis::parse_redis_value(reply).unwrap();
            let mut outcomes = Vec::new();
            for owned in [false, true] {
                let cmd = redis::cmd("EVALSHA");
                let query = async {
                    if owned {
                        connection.query_owned::<Vec<u64>>(cmd).await
                    } else {
                        cmd.query_async::<Vec<u64>>(&mut connection).await
                    }
                };
                let respond = async {
                    let queued = waiting.recv().await.unwrap();
                    queued.reply.send(Ok(vec![value.clone()])).unwrap();
                };
                let (result, ()) = tokio::join!(query, respond);
                outcomes.push(result.map_err(|error| error.kind()));
            }
            assert_eq!(outcomes[0], outcomes[1]);
        }
    }

    /// Each timeout wakes the next producer synchronously. Holding all
    /// the receipts caps this at two queues of work even without the fix.
    fn replenish(
        commands: &mpsc::Sender<Waiting>,
        since: watch::Receiver<Option<Instant>>,
    ) -> mpsc::Receiver<(Arc<Ticket>, Answer)> {
        use std::task::{Context, Wake, Waker};

        struct Refill {
            commands: mpsc::Sender<Waiting>,
            answers: mpsc::Sender<(Arc<Ticket>, Answer)>,
            since: watch::Receiver<Option<Instant>>,
        }

        impl Wake for Refill {
            fn wake(self: Arc<Self>) {
                let left = self.answers.capacity();
                if left == 0 || self.answers.is_closed() || self.commands.is_closed() {
                    return;
                }
                // The first scan fits the live head and 255 refusals. At
                // refusal 256 the head must already be awaiting a reply.
                if left == QUEUE {
                    assert!(self.since.borrow().is_some());
                }
                let (mut item, mut answer) = ping();
                if left.is_multiple_of(2) {
                    item.deadline = Some(Instant::now());
                } else {
                    assert!(item.ticket.settle(Ticket::GIVEN_UP));
                }
                let waker = Waker::from(Arc::clone(&self));
                let mut cx = Context::from_waker(&waker);
                assert!(Pin::new(&mut answer).poll(&mut cx).is_pending());
                let receipt = (Arc::clone(&item.ticket), answer);
                assert!(self.answers.try_send(receipt).is_ok());
                assert!(self.commands.try_send(item).is_ok());
            }
        }

        let (answers, receipts) = mpsc::channel(2 * QUEUE);
        Arc::new(Refill {
            commands: commands.clone(),
            answers,
            since,
        })
        .wake();
        receipts
    }

    #[tokio::test(start_paused = true)]
    async fn replenished_refusals_allow_handoff_then_yield() {
        let (ours, _peer) = tokio::io::duplex(128);
        let info = redis::RedisConnectionInfo::default().set_skip_set_lib_name();
        // Withhold the driver so the live command loses its answer.
        let (connection, _driver) = MultiplexedConnection::new(&info, ours).await.unwrap();
        let (commands, waiting) = mpsc::channel(QUEUE);
        let (mut head, mut answer) = ping();
        head.deadline = Some(Instant::now() + Duration::from_millis(1));
        let ticket = Arc::clone(&head.ticket);
        assert!(commands.try_send(head).is_ok());
        let (silent, since) = watch::channel(None);
        let mut refused = replenish(&commands, since);
        let mut running = Box::pin(run(connection, waiting, silent));

        // Head + 255 refusals, then 256 refusals and an explicit yield.
        // Even an unconstrained poll must leave the final replacement queued.
        assert!(poll_once(running.as_mut()).await.is_pending());
        assert_eq!(refused.len(), 2 * QUEUE);
        assert_eq!(commands.capacity(), QUEUE - 1);
        assert!(!ticket.settle(Ticket::GIVEN_UP));
        assert_eq!(ticket.0.load(Ordering::Acquire), Ticket::SENT);

        assert!(poll_once(running.as_mut()).await.is_pending());
        assert_eq!(commands.capacity(), QUEUE);
        for index in 0..2 * QUEUE {
            let (ticket, mut reply) = refused.try_recv().unwrap();
            // The expired tickets can still be given up. The others were
            // given up before the driver saw them.
            assert_eq!(ticket.settle(Ticket::GIVEN_UP), index.is_multiple_of(2));
            assert_eq!(ticket.0.load(Ordering::Acquire), Ticket::GIVEN_UP);
            assert!(reply.try_recv().unwrap().unwrap_err().is_timeout());
        }
        tokio::time::timeout(DEADLINE, running).await.unwrap();
        assert!(answer.try_recv().unwrap().unwrap_err().is_timeout());
        assert_eq!(ticket.0.load(Ordering::Acquire), Ticket::SENT);
    }

    #[tokio::test(start_paused = true)]
    async fn abandoned_followers_leave_the_next_live_ticket_in_fifo_order() {
        let (commands, mut waiting) = mpsc::channel(QUEUE);
        let (first, _first_answer) = ping();
        for _ in 1..QUEUE {
            let (item, gone) = ping();
            drop(gone);
            assert!(commands.try_send(item).is_ok());
        }
        let (second, _second_answer) = ping();
        let second_ticket = Arc::clone(&second.ticket);
        assert!(commands.try_send(second).is_ok());
        let mut left = None;
        assert_eq!(gather(first, &mut left, &mut waiting).len(), 1);
        assert!(left.is_none());
        assert_eq!(second_ticket.0.load(Ordering::Acquire), Ticket::WAITING);

        let (third, _third_answer) = ping();
        let third_ticket = Arc::clone(&third.ticket);
        assert!(commands.try_send(third).is_ok());
        let first = next(&mut left, &mut waiting).await.unwrap();
        let batch = gather(first, &mut left, &mut waiting);
        assert_eq!(batch.len(), 2);
        assert!(Arc::ptr_eq(&batch[0].ticket, &second_ticket));
        assert!(Arc::ptr_eq(&batch[1].ticket, &third_ticket));
    }

    /// Inject malformed successes at the client boundary. A partial read on
    /// the socket would still be waiting for the remaining replies.
    #[test]
    fn short_or_extra_groups_fail_every_caller() {
        for count in [0, 1, 3] {
            let (a, first) = oneshot::channel();
            let (b, second) = oneshot::channel();
            let groups: Vec<_> = (0..count).map(|n| vec![Value::Int(n)]).collect();
            assert!(!distribute(vec![a, b], Ok(groups)));
            for mut answer in [first, second] {
                let error = answer.try_recv().unwrap().unwrap_err();
                assert_eq!(error.kind(), redis::ErrorKind::Parse);
            }
        }
    }

    #[test]
    fn exact_groups_keep_their_places_after_a_caller_leaves() {
        let (a, mut first) = oneshot::channel();
        let (b, gone) = oneshot::channel();
        let (c, mut last) = oneshot::channel();
        drop(gone);
        let groups = vec![
            vec![Value::Nil],
            vec![Value::Int(2)],
            vec![Value::Array(vec![])],
        ];
        assert!(distribute(vec![a, b, c], Ok(groups)));
        assert_eq!(first.try_recv().unwrap().unwrap(), [Value::Nil]);
        assert_eq!(last.try_recv().unwrap().unwrap(), [Value::Array(vec![])]);
    }

    #[test]
    fn a_pipeline_counts_only_top_level_values() {
        for (count, values) in [
            (0, vec![]),
            (1, vec![Value::Nil]),
            (1, vec![Value::Array(vec![])]),
        ] {
            assert_eq!(exact_count(values.clone(), count).unwrap(), values);
        }
        for values in [vec![], vec![Value::Nil, Value::Nil]] {
            let error = exact_count(values, 1).unwrap_err();
            assert_eq!(error.kind(), redis::ErrorKind::Parse);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn first_polls_queue_both_batches_in_order_without_cooperative_budget() {
        use tokio::task::coop;

        let (ours, mut peer) = tokio::io::duplex(128);
        let info = redis::RedisConnectionInfo::default().set_skip_set_lib_name();
        let (connection, driver) = MultiplexedConnection::new(&info, ours).await.unwrap();
        let hung = watch::Sender::new(false);
        let batch = |work| {
            let (reply, answer) = oneshot::channel();
            let item = Waiting {
                work,
                deadline: None,
                ticket: Arc::default(),
                reply,
            };
            (
                send(connection.clone(), vec![item], hung.subscribe()),
                answer,
            )
        };

        // Make the driver flush the first batch before it can take the next.
        let mut pipeline = redis::pipe();
        pipeline
            .atomic()
            .cmd("GET")
            .arg("x".repeat(BYTES))
            .cmd("SMEMBERS")
            .arg("empty");
        let ping = redis::cmd("PING");
        let mut expected = pipeline.get_packed_pipeline();
        expected.extend(ping.get_packed_command());
        let (a, mut first) = batch(Work::Pipeline {
            pipeline,
            offset: 3,
            count: 1,
        });
        let (b, mut second) = batch(Work::One(ping));
        tokio::pin!(a, b);
        while coop::has_budget_remaining() {
            coop::consume_budget().await;
        }
        assert!(poll_once(a.as_mut()).await.is_pending());
        assert!(!coop::has_budget_remaining());
        assert!(poll_once(b.as_mut()).await.is_pending());

        // Only now start the driver. Neither send gets another poll until
        // the peer has read both requests and answered them in wire order.
        let exchange = async {
            let mut wire = vec![0; expected.len()];
            peer.read_exact(&mut wire).await.unwrap();
            assert!(wire == expected, "expected the transaction before PING");
            peer.write_all(b"+OK\r\n+QUEUED\r\n+QUEUED\r\n*2\r\n$-1\r\n*0\r\n+PONG\r\n")
                .await
                .unwrap();
            assert!(b.await);
            assert!(a.await);
        };
        tokio::select! {
            biased;
            () = driver => panic!("driver stopped before both answers"),
            result = tokio::time::timeout(DEADLINE, exchange) => result.unwrap(),
        }
        let exec = Value::Array(vec![Value::Nil, Value::Array(vec![])]);
        assert_eq!(first.try_recv().unwrap().unwrap(), [exec]);
        assert_eq!(
            second.try_recv().unwrap().unwrap(),
            [Value::SimpleString("PONG".into())]
        );
    }

    with_each_carrier! {
        #[tokio::test(start_paused = true)]
        commands_that_wait_go_out_together,
        a_quiet_lane_waits_for_nothing,
        a_batch_keeps_its_callers_apart,
        a_caller_that_leaves_takes_no_other_reply_with_it,
        a_caller_behind_large_commands_gives_up_unsent,
        an_answer_just_before_the_end_is_still_an_answer,
        a_pipeline_waits_its_turn_in_a_batch_of_its_own,
        a_part_of_the_replies_and_then_silence_is_silence,
        commands_that_wait_out_a_silence_hear_of_a_timeout,
        silence_is_noticed_without_a_caller,
        an_earlier_answer_puts_the_end_off_once,
        a_lost_connection_fails_every_caller,
    }

    /// A connection to a Redis that takes one write in each turn of its loop,
    /// as it does over TLS, and `turn` for a turn.
    async fn connect(
        over: Over,
        turn: Duration,
    ) -> (BatchedConnection, tokio::task::JoinHandle<Vec<usize>>) {
        let (ours, theirs) = tokio::io::duplex(256 * 1024);
        let redis = tokio::spawn(serve(theirs, turn));
        if over == Over::Transport {
            let shared = redis_transport::share_verified(ours, SharedConfig::default());
            return (BatchedConnection::over(shared, 0), redis);
        }
        let (opened, connection) = oneshot::channel();
        tokio::spawn(async move {
            // redis-rs keeps the information borrowed as long as it runs.
            let info = redis::RedisConnectionInfo::default().set_skip_set_lib_name();
            let (connection, driver) = MultiplexedConnection::new(&info, ours).await.unwrap();
            assert!(opened.send(connection).is_ok());
            driver.await;
        });
        (BatchedConnection::new(connection.await.unwrap()), redis)
    }

    /// How many commands each turn had.  `ECHO` answers its argument, and an
    /// error if that is `bad`.  From `hang` on it answers nothing.
    async fn serve(mut stream: DuplexStream, turn: Duration) -> Vec<usize> {
        let mut turns = Vec::new();
        let mut input = Vec::new();
        let mut silent = false;
        loop {
            let mut read = vec![0; BYTES];
            let count = stream.read(&mut read).await.unwrap_or(0);
            if count == 0 {
                return turns;
            }
            tokio::time::sleep(turn).await;
            input.extend_from_slice(&read[..count]);
            let mut replies = Vec::new();
            let mut commands = 0;
            while let Some((words, rest)) = command(&input) {
                silent |= words[1] == "hang";
                let reply = match words[1].as_str() {
                    _ if silent => String::new(),
                    "bad" => "-ERR bad\r\n".to_owned(),
                    word => format!("${}\r\n{word}\r\n", word.len()),
                };
                replies.extend_from_slice(reply.as_bytes());
                input.drain(..rest);
                commands += 1;
            }
            turns.push(commands);
            if stream.write_all(&replies).await.is_err() {
                return turns;
            }
        }
    }

    /// The first whole command and where it ends.
    fn command(input: &[u8]) -> Option<(Vec<String>, usize)> {
        fn line(input: &[u8], from: usize) -> Option<(usize, usize)> {
            let end = from + input[from..].windows(2).position(|two| two == b"\r\n")?;
            let number = std::str::from_utf8(&input[from + 1..end]).ok()?;
            Some((number.parse().ok()?, end + 2))
        }
        let (count, mut at) = (!input.is_empty()).then(|| line(input, 0))??;
        let mut words = Vec::new();
        for _ in 0..count {
            let (length, start) = (at < input.len()).then(|| line(input, at))??;
            let word = input.get(start..start + length)?;
            words.push(String::from_utf8(word.to_vec()).unwrap());
            at = start + length + 2;
        }
        (at <= input.len()).then_some((words, at))
    }

    async fn echo(connection: &BatchedConnection, word: &str) -> RedisResult<String> {
        let mut connection = connection.clone();
        redis::cmd("ECHO")
            .arg(word)
            .query_async(&mut connection)
            .await
    }

    /// Out of time, whether the wait itself ended or word came that it did.
    fn is_late(answer: &Option<RedisResult<String>>) -> bool {
        match answer {
            None => true,
            Some(answer) => answer.as_ref().is_err_and(RedisError::is_timeout),
        }
    }

    /// 300 callers at once: each had cost a turn of its own.
    async fn commands_that_wait_go_out_together(over: Over) {
        let (connection, redis) = connect(over, Duration::from_millis(10)).await;
        let started = tokio::time::Instant::now();
        let callers: Vec<_> = (0..300)
            .map(|number| {
                let connection = connection.clone();
                tokio::spawn(async move {
                    let word = format!("word-{number}");
                    assert_eq!(echo(&connection, &word).await.unwrap(), word);
                })
            })
            .collect();
        for caller in callers {
            caller.await.expect("each has its own answer");
        }
        assert!(started.elapsed() < Duration::from_millis(100));
        drop(connection);
        let turns = tokio::time::timeout(DEADLINE, redis)
            .await
            .unwrap()
            .unwrap();
        assert!(turns.len() < 10, "{turns:?}");
        assert_eq!(turns.iter().sum::<usize>(), 300);
    }

    /// One command goes at once, and the second does not wait for it.
    async fn a_quiet_lane_waits_for_nothing(over: Over) {
        let (connection, _redis) = connect(over, Duration::from_millis(10)).await;
        let started = tokio::time::Instant::now();
        echo(&connection, "one").await.unwrap();
        assert_eq!(started.elapsed().as_millis(), 10);
        let (one, two) = tokio::join!(echo(&connection, "one"), echo(&connection, "two"));
        assert_eq!((one.unwrap(), two.unwrap()), ("one".into(), "two".into()));
        assert!(started.elapsed() <= Duration::from_millis(31));
    }

    /// An error is its own caller's, and a caller that has gone is skipped.
    async fn a_batch_keeps_its_callers_apart(over: Over) {
        let (connection, redis) = connect(over, Duration::from_millis(10)).await;
        let first = tokio::join!(echo(&connection, "a"), echo(&connection, "b"));
        assert!(first.0.is_ok() && first.1.is_ok());
        let (a, b, good, bad, last) = tokio::join!(
            echo(&connection, "a"),
            echo(&connection, "b"),
            echo(&connection, "good"),
            echo(&connection, "bad"),
            echo(&connection, "last"),
        );
        assert!(a.is_ok() && b.is_ok());
        assert_eq!(good.unwrap(), "good");
        assert!(bad.unwrap_err().to_string().contains("bad"));
        assert_eq!(last.unwrap(), "last");

        // Two batches are on their way when the third gives up in the queue.
        let after = async |milliseconds, word| {
            tokio::time::sleep(Duration::from_millis(milliseconds)).await;
            let wait = Duration::from_millis(if word == "gone" { 1 } else { 100 });
            tokio::time::timeout(wait, echo(&connection, word)).await
        };
        let (a, b, gone) = tokio::join!(after(0, "a"), after(1, "b"), after(2, "gone"));
        assert!(a.is_ok() && b.is_ok() && gone.is_err());
        echo(&connection, "end").await.unwrap();
        drop(connection);
        let turns = tokio::time::timeout(DEADLINE, redis)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(turns.iter().sum::<usize>(), 2 + 5 + 2 + 1, "{turns:?}");
    }

    /// A caller that goes after its command went out: Redis runs it, its reply
    /// goes nowhere, and the others in the batch have theirs.
    async fn a_caller_that_leaves_takes_no_other_reply_with_it(over: Over) {
        let (connection, redis) = connect(over, Duration::from_millis(10)).await;
        let ask = |word: &'static str| {
            let connection = connection.clone();
            tokio::spawn(async move { echo(&connection, word).await })
        };
        let first = [ask("a"), ask("b"), ask("c"), ask("d")];
        tokio::time::sleep(Duration::from_millis(5)).await;
        // All four are on their way.  The second goes.
        first[1].abort();
        let second = [ask("e"), ask("f"), ask("g")];
        for (caller, word) in first.into_iter().zip(["a", "b", "c", "d"]) {
            match caller.await {
                Ok(answer) => assert_eq!(answer.unwrap(), word),
                Err(gone) => assert!(gone.is_cancelled() && word == "b"),
            }
        }
        for (caller, word) in second.into_iter().zip(["e", "f", "g"]) {
            assert_eq!(caller.await.unwrap().unwrap(), word);
        }
        drop(connection);
        let turns = tokio::time::timeout(DEADLINE, redis)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(turns.iter().sum::<usize>(), 7, "{turns:?}");
    }

    /// Ask with a deadline, as a lane does.  Says whether the command left.
    async fn echo_before(
        connection: &BatchedConnection,
        word: &str,
        wait: Duration,
    ) -> (Option<RedisResult<String>>, bool) {
        let mut connection = connection.clone();
        let deadline = Instant::now() + wait;
        connection.send_before(deadline);
        let mut command = redis::cmd("ECHO");
        command.arg(word);
        let until = deadline + connection.patience();
        let answer = tokio::time::timeout_at(until, command.query_async(&mut connection)).await;
        (answer.ok(), connection.has_sent())
    }

    /// Commands that fill a batch each, 300 of them on a Redis that takes
    /// 100 ms for a turn: those that still wait at their deadline hear in
    /// time that they were never sent, and they never are.
    async fn a_caller_behind_large_commands_gives_up_unsent(over: Over) {
        let (connection, redis) = connect(over, Duration::from_millis(100)).await;
        let started = Instant::now();
        let callers: Vec<_> = (0..300)
            .map(|_| {
                let connection = connection.clone();
                tokio::spawn(async move {
                    let word = "w".repeat(BYTES);
                    let result = echo_before(&connection, &word, REDIS_OPERATION_TIMEOUT).await;
                    (result, Instant::now())
                })
            })
            .collect();
        let (mut answered, mut unknown, mut unsent) = (0, 0, 0);
        for caller in callers {
            let ((answer, sent), ended) = caller.await.unwrap();
            // The clock of a timer has whole milliseconds.
            assert!(ended <= started + REDIS_OPERATION_TIMEOUT + Duration::from_millis(1));
            match (answer, sent) {
                (Some(Ok(word)), true) => {
                    assert_eq!(word.len(), BYTES);
                    answered += 1;
                }
                (answer, sent) if is_late(&answer) && sent => unknown += 1,
                (None | Some(Err(_)), false) => unsent += 1,
                other => panic!("{other:?}"),
            }
        }
        assert!(
            // The transport tries now and then whether one batch more pays.
            answered > 0 && unknown <= OUTSTANDING + usize::from(over == Over::Transport),
            "{answered} {unknown}"
        );
        assert!(!connection.is_lost(), "slow, not lost");
        assert_eq!(echo(&connection, "after").await.unwrap(), "after");
        drop(connection);
        let turns = redis.await.unwrap();
        assert_eq!(turns.iter().sum::<usize>(), answered + unknown + 1);
        assert_eq!(answered + unknown + unsent, 300);
    }

    /// The last look at a deadline and the hand-over to redis-rs are one step:
    /// after one turn of the task that owns the connection, a command that
    /// had time is with redis-rs, and its caller has the answer if that has
    /// none to give.  One without time was not handed over.
    #[tokio::test(start_paused = true)]
    async fn a_command_is_handed_over_in_the_step_that_checks_its_deadline() {
        for in_time in [true, false] {
            let (ours, _theirs) = tokio::io::duplex(1024);
            let info = redis::RedisConnectionInfo::default().set_skip_set_lib_name();
            let (connection, driver) = MultiplexedConnection::new(&info, ours).await.unwrap();
            // From here on redis-rs refuses what it is given, and at once.
            drop(driver);
            let (commands, waiting) = mpsc::channel(QUEUE);
            let (reply, mut answer) = oneshot::channel();
            let ticket = Arc::new(Ticket::default());
            let mut command = redis::cmd("ECHO");
            command.arg("word");
            let deadline = Instant::now() + Duration::from_millis(u64::from(in_time));
            let sends = commands.try_send(Waiting {
                work: Work::One(command),
                deadline: Some(deadline),
                ticket: Arc::clone(&ticket),
                reply,
            });
            assert!(sends.is_ok());
            let mut running = Box::pin(run(connection, waiting, watch::Sender::new(None)));
            assert_eq!(poll_once(running.as_mut()).await.is_ready(), in_time);
            let error = answer.try_recv().expect("already").expect_err("no Redis");
            assert_eq!(error.is_timeout(), !in_time, "{error}");
            assert_eq!(ticket.settle(Ticket::GIVEN_UP), !in_time);
        }
    }

    /// Nobody new is given a connection that is about to be given up, and a
    /// late answer still reaches the caller that waits for it.
    async fn an_answer_just_before_the_end_is_still_an_answer(over: Over) {
        let late = REDIS_OPERATION_TIMEOUT - HANDOVER / 2;
        let (connection, _redis) = connect(over, late).await;
        let waits = connection.clone();
        let caller = tokio::spawn(async move { echo_before(&waits, "late", DEADLINE).await });
        tokio::time::sleep(REDIS_OPERATION_TIMEOUT - HANDOVER * 2).await;
        assert!(!connection.is_lost());
        tokio::time::sleep(HANDOVER + HANDOVER / 4).await;
        assert!(connection.is_lost());
        let (answer, sent) = caller.await.unwrap();
        assert!(sent && answer.unwrap().unwrap() == "late");
        assert!(!connection.is_lost(), "Redis owes nothing now");
    }

    /// A pipeline takes its place in the queue like any command, and keeps its
    /// values together.
    async fn a_pipeline_waits_its_turn_in_a_batch_of_its_own(over: Over) {
        let (connection, redis) = connect(over, Duration::from_millis(10)).await;
        let ask = |word: &'static str| {
            let connection = connection.clone();
            tokio::spawn(async move { echo(&connection, word).await })
        };
        let before = [ask("a"), ask("b"), ask("c"), ask("d")];
        tokio::task::yield_now().await;
        let mut piped = connection.clone();
        let mut pipeline = redis::pipe();
        pipeline.cmd("ECHO").arg("one").cmd("ECHO").arg("two");
        let values = pipeline.query_async::<Vec<String>>(&mut piped);
        let after = async { echo(&connection, "after").await };
        let (values, after) = tokio::join!(values, after);
        assert_eq!(values.unwrap(), ["one", "two"]);
        assert_eq!(after.unwrap(), "after");
        assert!(piped.has_sent());
        for caller in before {
            caller.await.unwrap().unwrap();
        }
        // One that has no time left is not sent either.
        piped.send_before(Instant::now());
        assert!(
            pipeline
                .query_async::<Vec<String>>(&mut piped)
                .await
                .is_err()
        );
        assert!(!piped.has_sent());
        drop((connection, piped));
        assert_eq!(redis.await.unwrap().iter().sum::<usize>(), 7);
    }

    /// Redis answers a part of a batch and hangs: the callers of that batch
    /// know that their commands left and not what became of them, and the
    /// connection is given up in time.
    async fn a_part_of_the_replies_and_then_silence_is_silence(over: Over) {
        let (connection, _redis) = connect(over, Duration::from_millis(10)).await;
        let started = Instant::now();
        let mut callers = Vec::new();
        for word in ["a", "b", "c", "d", "hang", "e"] {
            let connection = connection.clone();
            callers.push(tokio::spawn(async move {
                echo_before(&connection, word, REDIS_OPERATION_TIMEOUT * 2).await
            }));
        }
        for (index, caller) in callers.into_iter().enumerate() {
            let (answer, sent) = caller.await.unwrap();
            assert!(sent, "{index}");
            // The first goes at once, in a batch of its own or with others.
            if let Some(Ok(_)) = answer {
                assert!(index < 4);
            } else {
                assert!(answer.unwrap().unwrap_err().is_timeout(), "{index}");
            }
        }
        assert!(connection.is_lost());
        assert!(started.elapsed() <= REDIS_OPERATION_TIMEOUT + Duration::from_millis(20));
    }

    /// Redis is silent while more commands wait than it takes at once, and
    /// more than the queue holds: those that never left hear of a timeout too,
    /// and not of a broken connection, which would end the sessions they are
    /// for.
    async fn commands_that_wait_out_a_silence_hear_of_a_timeout(over: Over) {
        let (connection, _redis) = connect(over, Duration::from_millis(10)).await;
        let mut callers = Vec::new();
        for index in 0..2_000 {
            let connection = connection.clone();
            let word = if index == 0 { "hang" } else { "a" };
            callers.push(tokio::spawn(async move {
                echo_before(&connection, word, REDIS_OPERATION_TIMEOUT * 2).await
            }));
        }
        let mut unsent = 0;
        for caller in callers {
            let (answer, sent) = caller.await.unwrap();
            assert!(answer.unwrap().unwrap_err().is_timeout(), "sent: {sent}");
            unsent += usize::from(!sent);
        }
        assert!(unsent > 0);
        assert!(connection.is_lost());
    }

    /// Silence is noticed when no caller is left to report it, and what comes
    /// after was never sent.
    async fn silence_is_noticed_without_a_caller(over: Over) {
        let (connection, _redis) = connect(over, Duration::from_millis(10)).await;
        for word in ["hang", "a"] {
            let (answer, sent) = echo_before(&connection, word, Duration::from_millis(5)).await;
            assert!(is_late(&answer) && sent);
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!connection.is_lost());
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(connection.is_lost());
        let (answer, sent) = echo_before(&connection, "late", DEADLINE).await;
        assert!(answer.unwrap().is_err() && !sent);
    }

    /// The first is answered after the second went out.  That is progress, but
    /// it saves the connection for one more limit and not for good.
    async fn an_earlier_answer_puts_the_end_off_once(over: Over) {
        let (connection, _redis) = connect(over, Duration::from_millis(1_500)).await;
        let (first, second) = tokio::join!(echo_before(&connection, "a", DEADLINE), async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            echo_before(&connection, "hang", REDIS_OPERATION_TIMEOUT).await
        },);
        assert!(first.0.unwrap().is_ok());
        // At 2.2 s Redis had answered 0.7 s before.
        assert!(is_late(&second.0) && second.1 && !connection.is_lost());
        tokio::time::sleep(Duration::from_millis(1_310)).await;
        assert!(connection.is_lost());
    }

    /// The connection ends with commands on their way and in the queue: each
    /// caller hears of it, and at once.
    async fn a_lost_connection_fails_every_caller(over: Over) {
        let (connection, redis) = connect(over, Duration::from_secs(3)).await;
        let callers: Vec<_> = (0..200)
            .map(|_| {
                let connection = connection.clone();
                tokio::spawn(async move { echo(&connection, "word").await })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(5)).await;
        redis.abort();
        for caller in callers {
            let error = tokio::time::timeout(Duration::from_millis(5), caller)
                .await
                .expect("at once")
                .unwrap()
                .expect_err("the connection is gone");
            assert!(
                error.is_connection_dropped() || error.is_io_error(),
                "{error}"
            );
        }
    }
}
