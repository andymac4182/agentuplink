//! RESP2 transport over caller-supplied streams. A session owns one connection.
//! A lane takes over that connection and pipelines independent commands in order.
//! Neither mode reconnects. Only the opt-in [`Script`] helper sends source after a cache miss.
#![forbid(unsafe_code)]
#![doc = include_str!("../README.md")]

mod cancel;
mod capacity;
mod capacity_word;
mod deadlines;
mod driver;
mod handoff;
mod lane;
mod pool;
mod publication;
mod script;
mod session;
mod slots;
mod window;
pub mod wire;

pub use handoff::Response;
pub use lane::Lane;
pub use pool::{Lease, Pool};
pub use script::Script;
pub use session::Session;
use std::{fmt, time::Duration};

pub type Reply = Result<Value, Error>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Simple(Vec<u8>),
    Integer(i64),
    Bulk(Option<Vec<u8>>),
    NullArray,
    Array(Vec<Value>),
    /// Redis error code, preserved inside an array or an explicit pipeline.
    Rejected(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// No command bytes were committed to the transport.
    NotDispatched,
    /// Dispatch started. The operation may have taken effect.
    OutcomeUnknown,
    /// A complete Redis error reply. The command reached the server.
    Server(String),
}

impl Error {
    pub fn may_have_run(&self) -> bool {
        !matches!(self, Self::NotDispatched)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotDispatched => f.write_str("command was not dispatched"),
            Self::OutcomeUnknown => f.write_str("command outcome is unknown"),
            Self::Server(code) => write!(f, "Redis returned {code}"),
        }
    }
}

impl std::error::Error for Error {}

/// Per-connection limits. Counts and byte budgets are independent. A pipeline
/// occupies one queue slot but counts each of its commands toward a batch.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub limits: wire::Limits,
    /// Hard count of requests being encoded, queued or held as lookahead.
    pub queue: usize,
    /// Sum of their complete encoded lengths in bytes.
    pub waiting_bytes: usize,
    pub batch_commands: usize,
    /// Soft target. One request may exceed this up to the hard request limit.
    pub batch_bytes: usize,
    /// Hard ceiling on batches awaiting physical replies. Start with at most
    /// two and allow additional batches only on a busy, distant connection.
    /// One preserves strictly sequential batches.
    pub max_batches: usize,
    pub timeout: Duration,
    /// Maximum time from dispatch to the first complete reply or between
    /// complete replies while work remains. A server rejection is a complete
    /// reply. New writes, partial frames and caller cancellations do not reset
    /// this timer. Individual caller deadlines remain independent.
    pub watchdog: Duration,
    /// Maximum combined wire bytes retained by a single explicit pipeline.
    pub reply_bytes: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            limits: wire::Limits::default(),
            queue: 1024,
            waiting_bytes: 4 * 1024 * 1024,
            batch_commands: 64,
            batch_bytes: 16 * 1024,
            max_batches: 8,
            timeout: Duration::from_secs(2),
            watchdog: Duration::from_secs(2),
            reply_bytes: 8 * 1024 * 1024,
        }
    }
}

impl Config {
    pub fn validate(&self) -> Result<(), Error> {
        use tokio::{sync::Semaphore, time::Instant};
        let now = Instant::now();
        if !self.limits.is_valid()
            || !(1..=65536).contains(&self.queue)
            || !(1..=Semaphore::MAX_PERMITS.min(u32::MAX as usize)).contains(&self.waiting_bytes)
            || !(1..=1024).contains(&self.batch_commands)
            || self.batch_bytes == 0
            || !(1..=16).contains(&self.max_batches)
            || self.reply_bytes == 0
            || self.timeout.is_zero()
            || self.watchdog.is_zero()
            || now.checked_add(self.timeout).is_none()
            || now.checked_add(self.watchdog).is_none()
        {
            return Err(Error::NotDispatched);
        }
        Ok(())
    }
}

// Limit shared sockets to commands with one ordinary reply and no client state
// change. Scripts are supplied by the caller. The transport never retries them.
fn independent<A: AsRef<[u8]>>(args: &[A]) -> bool {
    matches!(
        args.first().map(AsRef::as_ref),
        Some(
            b"GET"
                | b"MGET"
                | b"SET"
                | b"ECHO"
                | b"PING"
                | b"EVALSHA"
                | b"EVAL"
                | b"HGET"
                | b"HMGET"
                | b"HGETALL"
                | b"HSET"
                | b"HDEL"
                | b"HEXISTS"
                | b"EXISTS"
                | b"DEL"
                | b"UNLINK"
                | b"EXPIRE"
                | b"PEXPIRE"
                | b"PTTL"
                | b"TTL"
                | b"INCR"
                | b"INCRBY"
                | b"SMEMBERS"
                | b"SCARD"
                | b"SADD"
                | b"SREM"
                | b"ZRANGE"
                | b"ZADD"
                | b"ZREM"
                | b"ZCARD"
                | b"ZCOUNT"
                | b"XLEN"
                | b"XRANGE"
                | b"XADD"
                | b"TIME"
        )
    )
}
