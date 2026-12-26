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
use tokio::{sync::mpsc, time::Instant};

pub(crate) enum Target {
    One(Option<Producer>, bool),
    Pipeline {
        reply: Option<Producer>,
        values: Vec<Value>,
        count: usize,
        bytes_left: usize,
    },
}

#[derive(Clone, Copy)]
enum Mode {
    Single,
    View,
    Pipeline(usize),
}

pub(crate) struct Request {
    pub reply: Producer,
    mode: Mode,
    pub deadline: Instant,
    _reservation: Reservation,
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
                *values = Vec::new();
            }
        }
    }
}

impl Request {
    pub fn count(&self) -> usize {
        match self.mode {
            Mode::Pipeline(count) => count,
            _ => 1,
        }
    }

    pub fn commit_at(&self, waiting: Option<usize>, active: usize) -> bool {
        self.deadline > Instant::now() && self.reply.commit_at(waiting, active)
    }

    pub fn stage(mut self, output: &mut Vec<u8>, reply_bytes: usize) -> Target {
        self.reply.stage(output);
        match self.mode {
            Mode::Pipeline(count) => Target::Pipeline {
                reply: Some(self.reply),
                values: Vec::new(),
                count,
                bytes_left: reply_bytes,
            },
            mode => Target::One(Some(self.reply), matches!(mode, Mode::View)),
        }
    }
}

struct Inbox {
    tx: mpsc::UnboundedSender<Request>,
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
        let (tx, rx) = mpsc::unbounded_channel();
        let capacity = Capacity::new(config.queue, config.waiting_bytes);
        // Bound the waiting queue, lookahead and active window even if callers
        // stop polling completed replies or retain borrowed views indefinitely.
        let cache = Cache::new(config.queue + 1 + config.max_batches * config.batch_commands);
        runtime.spawn(driver::run(
            stream,
            input,
            config,
            rx,
            capacity.clone(),
            cache.clone(),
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

    pub async fn query(&self, args: &[Vec<u8>]) -> Reply {
        self.query_args(args).await
    }

    pub async fn query_before(&self, args: &[Vec<u8>], deadline: Instant) -> Reply {
        self.query_args_before(args, deadline).await
    }

    pub async fn query_args<A: AsRef<[u8]>>(&self, args: &[A]) -> Reply {
        self.query_args_before(args, Instant::now() + self.0.config.timeout)
            .await
    }

    pub async fn query_args_before<A: AsRef<[u8]>>(&self, args: &[A], deadline: Instant) -> Reply {
        if !independent(args) {
            return Err(Error::NotDispatched);
        }
        let n = wire::packed_len_with(args, self.0.config.limits)?;
        match self
            .submit(n, deadline, |buf| wire::pack(args, buf), Mode::Single)
            .await?
        {
            (_, Output::Owned(value)) => Ok(value),
            _ => unreachable!("requested an owned reply"),
        }
    }

    /// Retain the validated reply and borrow its payload for as long as needed.
    pub async fn query_view<A: AsRef<[u8]>>(&self, args: &[A]) -> Result<Response, Error> {
        self.query_view_before(args, Instant::now() + self.0.config.timeout)
            .await
    }

    pub async fn query_view_before<A: AsRef<[u8]>>(
        &self,
        args: &[A],
        deadline: Instant,
    ) -> Result<Response, Error> {
        if !independent(args) {
            return Err(Error::NotDispatched);
        }
        let n = wire::packed_len_with(args, self.0.config.limits)?;
        match self
            .submit(n, deadline, |buf| wire::pack(args, buf), Mode::View)
            .await?
        {
            (ticket, Output::View(layout)) => Ok(ticket.response(layout)),
            _ => unreachable!("requested a retained reply"),
        }
    }

    /// Release the response slot immediately after projecting the borrowed data.
    pub async fn query_with<A: AsRef<[u8]>, T>(
        &self,
        args: &[A],
        project: impl FnOnce(wire::Frame<'_>) -> T,
    ) -> Result<T, Error> {
        let response = self.query_view(args).await?;
        Ok(project(response.view()))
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
        let cfg = self.0.config;
        if commands.is_empty() || commands.len() > cfg.batch_commands {
            return Err(Error::NotDispatched);
        }
        let mut n = 0usize;
        for command in commands {
            if !independent(command) {
                return Err(Error::NotDispatched);
            }
            n = n
                .checked_add(wire::packed_len_with(command, cfg.limits)?)
                .ok_or(Error::NotDispatched)?;
            if n > cfg.limits.request {
                return Err(Error::NotDispatched);
            }
        }
        match self
            .submit(
                n,
                deadline,
                |buf| {
                    for command in commands {
                        wire::pack(command, buf);
                    }
                },
                Mode::Pipeline(commands.len()),
            )
            .await?
        {
            (_, Output::Owned(Value::Array(values))) => Ok(values),
            _ => unreachable!("requested an explicit pipeline"),
        }
    }

    async fn submit(
        &self,
        n: usize,
        deadline: Instant,
        encode: impl FnOnce(&mut Vec<u8>),
        mode: Mode,
    ) -> Result<(Ticket, Output), Error> {
        let inbox = &*self.0;
        if n > inbox.config.waiting_bytes || Instant::now() >= deadline {
            return Err(Error::NotDispatched);
        }
        // Neither encoding nor the response handoff can allocate until both
        // the outstanding-caller window and the waiting budgets are reserved.
        let active = inbox.cache.reserve(deadline).await?;
        let reservation = inbox.capacity.reserve(n, deadline).await?;
        let (mut ticket, mut reply) = inbox.cache.checkout(active, n);
        encode(&mut reply.buffer);
        if reply.buffer.len() != n || inbox.tx.is_closed() || Instant::now() >= deadline {
            return Err(Error::NotDispatched);
        }
        inbox
            .tx
            .send(Request {
                reply,
                mode,
                deadline,
                _reservation: reservation,
            })
            .map_err(|_| Error::NotDispatched)?;
        let result = ticket.receive().await?;
        Ok((ticket, result))
    }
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
                .send(Request {
                    reply,
                    mode: Mode::Single,
                    deadline,
                    _reservation: reservation,
                })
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
            values: vec![Value::Bulk(Some(vec![0; 4096]))],
            count: 2,
            bytes_left: 19,
        };
        drop(ticket);
        cache.cancellations.drain(|id, sent| {
            assert_eq!((id, sent), (1, true));
            assert!(target.withdrawn());
            target.expire();
        });
        match target {
            Target::Pipeline {
                reply: None,
                values,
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
}
