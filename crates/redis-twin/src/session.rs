use crate::{
    Config, Error, Lane, Reply, independent,
    wire::{self, Decoder, Frame},
};
use bytes::{Buf, BufMut, BytesMut};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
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

    // A pending read never consumes input. The driver may keep polling writes
    // while the socket is waiting for a reply or an idle disconnect.
    pub async fn read(&mut self, stream: &mut dyn Socket, budget: usize) -> Result<(), Error> {
        let remaining = self.cap.min(budget).saturating_sub(self.bytes.len());
        if remaining == 0 {
            return Err(Error::OutcomeUnknown);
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
        match stream.read_buf(&mut dst).await {
            Ok(n) if n != 0 => Ok(()),
            _ => Err(Error::OutcomeUnknown),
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
        self.started = true;
        self.exchange(args, deadline, transaction, project).await
    }

    async fn exchange<A: AsRef<[u8]>, T>(
        &mut self,
        args: &[A],
        deadline: Instant,
        transaction: bool,
        project: impl FnOnce(Frame<'_>) -> T,
    ) -> Result<T, Error> {
        let len = wire::packed_len_with(args, self.config.limits)?;
        if self.stream.is_none() || Instant::now() >= deadline {
            return Err(Error::NotDispatched);
        }
        self.out.clear();
        self.out.reserve(len);
        wire::pack(args, &mut self.out);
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
}
