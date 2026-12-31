use crate::{
    Config, Error, Lane, Reply, independent,
    wire::{self, Decoder, Frame},
};
use bytes::{Buf, BufMut, BytesMut};
use std::{
    future::poll_fn,
    pin::{Pin, pin},
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    time::{Instant, timeout_at},
};

pub(crate) trait Socket: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Socket for T {}

const READ_SIZE: usize = 8192;
const RETAIN: usize = 32 * 1024;

pub(crate) struct Input {
    pub bytes: BytesMut,
    pub decoder: Decoder,
    cap: usize,
    oversized: bool,
}

impl Input {
    pub(crate) fn new(limits: wire::Limits) -> Self {
        Self {
            bytes: BytesMut::new(),
            decoder: Decoder::new(limits),
            cap: limits.frame,
            oversized: false,
        }
    }

    // The number of expected replies is a sizing hint, never a read limit.
    // A burst of 64 small GETs can exceed 16 KiB. Grow only an empty
    // buffer so fragmented frames never move for speculative read-ahead.
    #[inline]
    pub(crate) fn prepare_burst(&mut self, pending: usize, budget: usize) {
        if pending < 8 || !self.bytes.is_empty() {
            return;
        }
        let target = 512 * pending.min(64).next_power_of_two();
        let target = target.min(self.cap).min(budget);
        if self.bytes.capacity() < target {
            self.bytes.reserve(target);
        }
    }

    pub async fn read(&mut self, stream: &mut dyn Socket, budget: usize) -> Result<(), Error> {
        poll_fn(|cx| self.poll_read(cx, stream, budget)).await
    }

    // The driver already owns a poll loop. Keep the read reservation and
    // BufMut limit here for both callers without nesting an async state
    // machine on every pending socket poll.
    pub fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        stream: &mut dyn Socket,
        budget: usize,
    ) -> Poll<Result<(), Error>> {
        let remaining = self.cap.min(budget).saturating_sub(self.bytes.len());
        if remaining == 0 {
            return Poll::Ready(Err(Error::OutcomeUnknown));
        }
        if self.bytes.len() == self.bytes.capacity() {
            // A single Redis lookup should not retain an 8 KiB slab on
            // every idle lane. Grow normally once a frame outgrows this read.
            let chunk = if self.bytes.capacity() == 0 {
                512
            } else {
                READ_SIZE
            };
            self.bytes.reserve(remaining.min(chunk));
        }
        let mut dst = (&mut self.bytes).limit(remaining);
        match ready!(pin!(stream.read_buf(&mut dst)).poll(cx)) {
            Ok(n) if n != 0 => Poll::Ready(Ok(())),
            _ => Poll::Ready(Err(Error::OutcomeUnknown)),
        }
    }

    pub fn consume(&mut self, n: usize) {
        // Advancing a BytesMut hides the consumed prefix from capacity()
        // without releasing its backing storage. Carry the high-water mark
        // until the final coalesced frame has been consumed.
        // A 128-key reply with 256-byte values and framing exceeds 32 KiB.
        self.oversized |= self.bytes.capacity() > 64 * 1024;
        if n == self.bytes.len() {
            if self.oversized {
                self.oversized = false;
                self.bytes = BytesMut::new();
            } else {
                self.bytes.clear();
            }
        } else {
            self.bytes.advance(n);
        }
    }
}

pub(crate) fn clear_output(out: &mut Vec<u8>) {
    if out.capacity() > RETAIN {
        *out = Vec::new();
    } else {
        out.clear();
    }
}

/// Exclusive use of a physical connection. A cancelled or incomplete exchange
/// permanently consumes the connection. Transactions stay on this session and
/// disqualify it from future sharing. A single exchange must produce its
/// complete frame before both the caller deadline and the watchdog measured
/// from dispatch. Partial writes and reply fragments extend neither clock.
pub struct Session {
    stream: Option<Box<dyn Socket>>,
    input: Input,
    out: Vec<u8>,
    config: Config,
    transaction: bool,
    started: bool,
}

impl Session {
    pub fn new<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(stream: S) -> Self {
        Self::with_config(stream, Config::default()).expect("valid default transport limits")
    }

    pub fn with_config<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
        stream: S,
        config: Config,
    ) -> Result<Self, Error> {
        config.validate()?;
        Ok(Self {
            stream: Some(Box::new(stream)),
            input: Input::new(config.limits),
            out: Vec::new(),
            config,
            transaction: false,
            started: false,
        })
    }

    pub fn is_reusable(&self) -> bool {
        self.stream.is_some() && !self.transaction && self.input.bytes.is_empty()
    }

    pub async fn initialize(&mut self, args: &[Vec<u8>], deadline: Instant) -> Reply {
        if self.started
            || !self.is_reusable()
            || !matches!(
                args.first().map(Vec::as_slice),
                Some(b"AUTH" | b"SELECT" | b"PING" | b"INFO")
            )
        {
            return Err(Error::NotDispatched);
        }
        let result = self
            .exchange(args, deadline, false, |frame| frame.into_owned())
            .await;
        if result.is_err() {
            self.stream = None;
        }
        result
    }

    pub fn into_lane(mut self) -> Result<Lane, Error> {
        if !self.is_reusable() {
            return Err(Error::NotDispatched);
        }
        Lane::start(
            self.stream.take().ok_or(Error::NotDispatched)?,
            self.input,
            self.config,
        )
    }

    pub async fn execute(&mut self, args: &[Vec<u8>], deadline: Instant) -> Reply {
        self.execute_args(args, deadline).await
    }

    pub async fn execute_args<A: AsRef<[u8]>>(&mut self, args: &[A], deadline: Instant) -> Reply {
        self.execute_with(args, deadline, |frame| frame.into_owned())
            .await
    }

    /// Project directly from the receive buffer without allocating an owned
    /// response tree. The closure cannot retain the session's input buffer.
    pub async fn execute_with<A: AsRef<[u8]>, T>(
        &mut self,
        args: &[A],
        deadline: Instant,
        project: impl FnOnce(Frame<'_>) -> T,
    ) -> Result<T, Error> {
        let transaction = match args.first().map(AsRef::as_ref) {
            Some(b"WATCH" | b"UNWATCH" | b"MULTI" | b"EXEC" | b"DISCARD") => true,
            Some(b"WAIT" | b"XREAD") => false,
            Some(b"CLIENT") if args.len() == 2 && args[1].as_ref() == b"ID" => false,
            _ if independent(args) => false,
            _ => return Err(Error::NotDispatched),
        };
        self.execute_command(args, deadline, transaction, project)
            .await
    }

    pub(crate) async fn execute_command<C: wire::Command + ?Sized, T>(
        &mut self,
        args: &C,
        deadline: Instant,
        transaction: bool,
        project: impl FnOnce(Frame<'_>) -> T,
    ) -> Result<T, Error> {
        self.started = true;
        self.exchange(args, deadline, transaction, project).await
    }

    async fn exchange<C: wire::Command + ?Sized, T>(
        &mut self,
        args: &C,
        deadline: Instant,
        transaction: bool,
        project: impl FnOnce(Frame<'_>) -> T,
    ) -> Result<T, Error> {
        let len = wire::command_len(args, self.config.limits)?;
        let stream = self.stream.as_deref_mut().ok_or(Error::NotDispatched)?;
        if Instant::now() >= deadline {
            return Err(Error::NotDispatched);
        }
        self.out.clear();
        self.out.reserve(len);
        args.encode(&mut self.out);
        // An exact read can end at a frame boundary with more data still
        // in the socket. Check again before writing, including after a pool
        // checkout. Never mistake a forced cooperative yield for quiet.
        let quiet = poll_fn(|cx| {
            if Pin::new(&mut *stream)
                .poll_read(cx, &mut ReadBuf::new(&mut [0]))
                .is_ready()
            {
                return Poll::Ready(false);
            }
            if !tokio::task::coop::has_budget_remaining() && Instant::now() < deadline {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            Poll::Ready(true)
        })
        .await;
        if !quiet {
            self.stream = None;
            clear_output(&mut self.out);
            return Err(Error::NotDispatched);
        }
        let now = Instant::now();
        if now >= deadline {
            clear_output(&mut self.out);
            return Err(Error::NotDispatched);
        }
        // Restore the socket only after parsing one entire response. Dropping
        // this future during write, flush or read drops the socket with it.
        let mut stream = self.stream.take().ok_or(Error::NotDispatched)?;
        self.transaction |= transaction;
        let until = deadline.min(now + self.config.watchdog);
        let result = timeout_at(until, async {
            stream
                .write_all(&self.out)
                .await
                .map_err(|_| Error::OutcomeUnknown)?;
            stream.flush().await.map_err(|_| Error::OutcomeUnknown)?;
            loop {
                self.input
                    .read(&mut *stream, self.config.limits.frame)
                    .await?;
                if Instant::now() >= until {
                    return Err(Error::OutcomeUnknown);
                }
                if let Some((frame, used)) = self.input.decoder.decode_ref(&self.input.bytes)? {
                    let result = match frame {
                        Frame::Rejected(code) => {
                            Err(Error::Server(String::from_utf8_lossy(code).into_owned()))
                        }
                        frame => Ok(project(frame)),
                    };
                    self.input.consume(used);
                    break result;
                }
            }
        })
        .await
        .unwrap_or(Err(Error::OutcomeUnknown));
        clear_output(&mut self.out);
        if !matches!(result, Err(Error::OutcomeUnknown)) && self.input.bytes.is_empty() {
            self.stream = Some(stream);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_second_lease_cannot_inherit_a_reply_past_an_exact_read() {
        use crate::{Pool, Value};
        const GET: [&[u8]; 2] = [b"GET", b"k"];
        let (io, mut peer) = tokio::io::duplex(1024);
        let pool = Pool::new(vec![Session::new(io)]).unwrap();
        let end = Instant::now() + std::time::Duration::from_secs(1);
        // A 504-byte bulk and its framing fill the default cold 512-byte
        // read exactly. The extra frame is still in the socket.
        let mut frames = b"$504\r\n".to_vec();
        frames.extend_from_slice(&[b'x'; 504]);
        frames.extend_from_slice(b"\r\n:2\r\n");
        let (first, ()) = tokio::join!(pool.execute_args(&GET, end), async {
            let mut request = [0; 20];
            peer.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"*2\r\n$3\r\nGET\r\n$1\r\nk\r\n");
            peer.write_all(&frames).await.unwrap();
        });
        assert_eq!(first, Ok(Value::Bulk(Some(vec![b'x'; 504]))));
        assert_eq!(
            pool.execute_args(&[b"PING"], end).await,
            Err(Error::NotDispatched)
        );
        assert_eq!(pool.capacity(), 0);
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_session_rechecks_the_socket_after_a_quiet_exchange() {
        use crate::Value;
        let (io, mut peer) = tokio::io::duplex(64);
        let mut session = Session::new(io);
        let end = Instant::now() + std::time::Duration::from_secs(1);
        let (first, ()) = tokio::join!(session.execute_args(&[b"PING"], end), async {
            peer.read_exact(&mut [0; 14]).await.unwrap();
            peer.write_all(b":1\r\n").await.unwrap();
        });
        assert_eq!(first, Ok(Value::Integer(1)));
        assert!(session.is_reusable());
        peer.write_all(b":2\r\n").await.unwrap();
        assert_eq!(
            session.execute_args(&[b"PING"], end).await,
            Err(Error::NotDispatched)
        );
        assert!(!session.is_reusable());
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn burst_reads_grow_only_empty_buffers_and_respect_wire_budgets() {
        let limits = wire::Limits::default();
        let mut input = Input::new(limits);
        let (mut stream, mut peer) = tokio::io::duplex(32 * 1024);
        input.prepare_burst(1, limits.frame);
        assert_eq!(input.bytes.capacity(), 0);
        peer.write_all(b"+OK\r\n").await.unwrap();
        input.read(&mut stream, limits.frame).await.unwrap();
        assert_eq!(input.bytes.capacity(), 512);
        input.consume(5);

        let mut body = b"$256\r\n".to_vec();
        body.extend_from_slice(&[b'x'; 256]);
        body.extend_from_slice(b"\r\n");
        let wave = body.repeat(64);
        peer.write_all(&wave).await.unwrap();
        input.prepare_burst(64, limits.frame);
        input.read(&mut stream, limits.frame).await.unwrap();
        assert_eq!(&input.bytes[..], &wave);
        assert_eq!(input.bytes.capacity(), 32 * 1024);
        input.consume(wave.len());

        // A warm buffer must not read past an explicit pipeline budget.
        peer.write_all(b":1\r\n:2\r\n:3\r\n").await.unwrap();
        input.prepare_burst(64, 8);
        input.read(&mut stream, 8).await.unwrap();
        assert_eq!(&input.bytes[..], b":1\r\n:2\r\n");
        assert_eq!(input.read(&mut stream, 8).await, Err(Error::OutcomeUnknown));
        input.consume(8);
        input.read(&mut stream, limits.frame).await.unwrap();
        assert_eq!(&input.bytes[..], b":3\r\n");

        let mut small = Input::new(wire::Limits {
            frame: 1024,
            ..limits
        });
        small.prepare_burst(128, 512);
        assert_eq!(small.bytes.capacity(), 512);
        small.bytes.extend_from_slice(b"$256\r\nx");
        assert_eq!(small.decoder.decode_ref(&small.bytes).unwrap(), None);
        small.prepare_burst(128, limits.frame);
        assert_eq!(small.bytes.capacity(), 512);
        assert_eq!(&small.bytes[..], b"$256\r\nx");
        let mut capped = Input::new(wire::Limits {
            frame: 1024,
            ..limits
        });
        capped.prepare_burst(128, limits.frame);
        assert_eq!(capped.bytes.capacity(), 1024);
    }

    #[tokio::test(start_paused = true)]
    async fn coalesced_prefix_preserves_every_split_of_the_next_nested_reply() {
        use crate::Value;
        use std::{future::ready, pin::pin};
        const NESTED: &[u8] = b"*3\r\n$4\r\na\r\nb\r\n*2\r\n:-7\r\n$-1\r\n-ERR nested\r\n";
        let (stream, mut peer) = tokio::io::duplex(1024);
        let lane = Session::with_config(
            stream,
            Config {
                reply_bytes: NESTED.len() + 8,
                ..Config::default()
            },
        )
        .unwrap()
        .into_lane()
        .unwrap();
        let commands = vec![vec![b"PING"]; 3];
        for cut in 0..=NESTED.len() {
            let mut first = pin!(lane.query_args(&[b"PING"]));
            let mut group = pin!(lane.pipeline(&commands));
            let mut next = pin!(lane.query_args(&[b"PING"]));
            tokio::select! {
                biased;
                _ = &mut first => panic!("early head"),
                _ = &mut group => panic!("early group"),
                _ = &mut next => panic!("early tail"),
                _ = ready(()) => {}
            }
            peer.read_exact(&mut [0; 5 * 14]).await.unwrap();
            let mut prefix = b":0\r\n:1\r\n".to_vec();
            prefix.extend_from_slice(&NESTED[..cut]);
            peer.write_all(&prefix).await.unwrap();
            // Wait for consumption before exposing the rest of this frame.
            assert_eq!(first.await, Ok(Value::Integer(0)));
            let mut rest = NESTED[cut..].to_vec();
            rest.extend_from_slice(b":2\r\n:9\r\n");
            peer.write_all(&rest).await.unwrap();
            assert_eq!(
                group.await,
                Ok(vec![
                    Value::Integer(1),
                    Value::Array(vec![
                        Value::Bulk(Some(b"a\r\nb".to_vec())),
                        Value::Array(vec![Value::Integer(-7), Value::Bulk(None)]),
                        Value::Rejected("ERR".into()),
                    ]),
                    Value::Integer(2),
                ]),
                "split {cut}"
            );
            assert_eq!(next.await, Ok(Value::Integer(9)));
            assert!(!lane.is_closed());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_large_frame_and_its_suffix_resume_after_both_poll_budgets() {
        use crate::Value;
        const COUNT: usize = 132;
        const LEN: usize = 256 * 1024 + 513;
        let body = vec![b'x'; LEN];
        let mut responses = format!("${LEN}\r\n").into_bytes();
        responses.extend_from_slice(&body);
        responses.extend_from_slice(b"\r\n");
        for i in 1..COUNT {
            responses.extend_from_slice(format!(":{i}\r\n").as_bytes());
        }
        let (stream, mut peer) = tokio::io::duplex(512 * 1024);
        let lane = Session::with_config(
            stream,
            Config {
                batch_commands: COUNT,
                reply_bytes: responses.len(),
                ..Config::default()
            },
        )
        .unwrap()
        .into_lane()
        .unwrap();
        let commands = vec![vec![b"PING"]; COUNT];
        let (result, ()) = tokio::join!(lane.pipeline(&commands), async {
            peer.read_exact(&mut [0; COUNT * 14]).await.unwrap();
            // No further reply or EOF can wake the driver after either yield.
            peer.write_all(&responses).await.unwrap();
        });
        let mut values = result.unwrap().into_iter();
        assert_eq!(values.next(), Some(Value::Bulk(Some(body))));
        assert!(values.eq((1..COUNT as i64).map(Value::Integer)));
        assert!(!lane.is_closed());
    }

    #[test]
    fn coalesced_tail_releases_the_large_backing_allocation() {
        let mut input = Input::new(wire::Limits::default());
        let cap = wire::MAX_FRAME;
        input.bytes = BytesMut::with_capacity(cap);
        input
            .bytes
            .extend_from_slice(format!("${}\r\n", cap - 17).as_bytes());
        input.bytes.resize(cap - 7, b'a');
        input.bytes.extend_from_slice(b"\r\n+OK\r\n");
        let (frame, used) = input.decoder.decode_ref(&input.bytes).unwrap().unwrap();
        assert!(matches!(frame, Frame::Bulk(Some(body)) if body.len() == cap - 17));
        input.consume(used);
        let (frame, used) = input.decoder.decode_ref(&input.bytes).unwrap().unwrap();
        assert_eq!(frame, Frame::Simple(b"OK"));
        input.consume(used);
        assert_eq!(input.bytes.capacity(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn burst_partial_suffix_cannot_extend_the_watchdog() {
        use std::time::Duration;
        const COUNT: usize = 64;
        let (stream, mut peer) = tokio::io::duplex(2048);
        let watchdog = Duration::from_millis(40);
        let lane = Session::with_config(
            stream,
            Config {
                watchdog,
                timeout: Duration::from_secs(1),
                ..Config::default()
            },
        )
        .unwrap()
        .into_lane()
        .unwrap();
        let mut prefix = b":1\r\n$1024\r\n".to_vec();
        prefix.resize(512, b'a');
        let commands = vec![vec![b"PING"]; COUNT];
        let start = Instant::now();
        let (reply, ()) = tokio::join!(lane.pipeline(&commands), async {
            peer.read_exact(&mut [0; COUNT * 14]).await.unwrap();
            peer.write_all(&prefix).await.unwrap();
            // The first complete reply and a partial bulk filled a cold input.
            // Continuing only the bulk should not extend the inter-reply timer.
            tokio::time::sleep(watchdog / 2).await;
            peer.write_all(b"b").await.unwrap();
        });
        assert_eq!(reply, Err(Error::OutcomeUnknown));
        let elapsed = Instant::now().duration_since(start);
        assert!(
            elapsed >= watchdog && elapsed < watchdog + watchdog / 2,
            "{elapsed:?}"
        );
        assert!(lane.is_closed());
    }
}
