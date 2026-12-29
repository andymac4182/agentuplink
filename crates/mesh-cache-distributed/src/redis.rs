//! Redis store backed by one caller-supplied RESP2 connection.
//!
//! Each operation submits at most one command. In particular, a lost write
//! acknowledgement is surfaced to the caller and never triggers a replay.

use bytes::Bytes;
use mesh_cache::store::{Hit, Store};
use redis_transport::{
    Error, Owner, PreparedScript, Reply, Request, RetryPolicy, Sent, Shared, Value,
};
use std::{fmt, time::Duration};
use tokio::time::Instant;

const PREFIX: &[u8] = b"mesh-cache\x01";
/// Same request ceiling the previous lane used.
pub const MAX_REQUEST: usize = 1 << 20;
const TIMEOUT: Duration = Duration::from_secs(2);
// Redis scripts represent numbers as doubles. Keep integer milliseconds exact.
const MAX_TTL_MS: u64 = (1_u64 << 53) - 1;

// One atomic observation. Only expiring values are eligible for promotion.
// GETRANGE uses an inclusive end, so reading through the limit detects an
// oversize value without ever materializing the rest of it in the script.
const READ: &[u8] = br#"local t=redis.call('PTTL',KEYS[1])
if t<=0 then return false end
local v=redis.call('GETRANGE',KEYS[1],0,ARGV[1])
if #v>tonumber(ARGV[1]) then return -1 end
return {t,v}"#;

/// A local limit, a Redis command failure, or an unexpected response.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RedisError {
    InvalidConfiguration,
    KeyTooLarge,
    ValueTooLarge,
    TtlOutOfRange,
    UnexpectedReply,
    Transport(TransportError),
}

/// Dispatch certainty preserved from `redis-transport`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TransportError {
    /// No command bytes were committed to the transport.
    NotDispatched,
    /// Dispatch started. The operation may have taken effect.
    OutcomeUnknown,
    /// A complete Redis error reply. The command reached the server.
    Server(String),
}

impl TransportError {
    pub fn may_have_run(&self) -> bool {
        !matches!(self, Self::NotDispatched)
    }
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotDispatched => f.write_str("command was not dispatched"),
            Self::OutcomeUnknown => f.write_str("command outcome is unknown"),
            Self::Server(code) => write!(f, "Redis returned {code}"),
        }
    }
}

impl std::error::Error for TransportError {}

impl fmt::Display for RedisError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfiguration => f.write_str("invalid Redis cache namespace or limits"),
            Self::KeyTooLarge => f.write_str("cache key exceeds the configured limit"),
            Self::ValueTooLarge => f.write_str("cache value exceeds the configured limit"),
            Self::TtlOutOfRange => f.write_str("cache lifetime exceeds the supported range"),
            Self::UnexpectedReply => f.write_str("unexpected Redis cache response"),
            Self::Transport(error) => fmt::Display::fmt(error, f),
        }
    }
}

impl std::error::Error for RedisError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(error) => Some(error),
            _ => None,
        }
    }
}

impl From<Error> for RedisError {
    fn from(error: Error) -> Self {
        Self::Transport(TransportError::from(error))
    }
}

impl From<Error> for TransportError {
    fn from(error: Error) -> Self {
        if let Some(code) = error.server().and_then(|server| server.code()) {
            return Self::Server(code.to_owned());
        }
        match error.sent() {
            Sent::No => Self::NotDispatched,
            Sent::Unknown | Sent::Answered => Self::OutcomeUnknown,
        }
    }
}

#[derive(Clone)]
enum Connection {
    Shared(Shared),
    Managed(Owner),
}

/// A binary cache namespace. Clones share their connection owner and prefix.
#[derive(Clone)]
pub struct RedisStore {
    connection: Connection,
    prefix: Bytes,
    max_key_bytes: usize,
    max_value_bytes: usize,
    range_end: Bytes,
    prepared: Option<PreparedScript>,
}

impl RedisStore {
    /// Key limits apply to the user key before namespacing. The namespace and
    /// both capacities must be nonempty. The physical key and value must each
    /// fit the default request ceiling. The connection additionally enforces
    /// its own limits on the complete command, including RESP framing.
    pub fn new(
        shared: Shared,
        namespace: &[u8],
        max_key_bytes: usize,
        max_value_bytes: usize,
    ) -> Result<Self, RedisError> {
        Self::build(
            Connection::Shared(shared),
            namespace,
            max_key_bytes,
            max_value_bytes,
        )
    }

    /// Opt into a persistent [`redis_transport::Owner`] connection. Eligible
    /// cache reads use its bounded safe-read retry policy; writes remain
    /// single-dispatch and preserve unknown outcomes.
    pub fn with_owner(
        owner: Owner,
        namespace: &[u8],
        max_key_bytes: usize,
        max_value_bytes: usize,
    ) -> Result<Self, RedisError> {
        Self::build(
            Connection::Managed(owner),
            namespace,
            max_key_bytes,
            max_value_bytes,
        )
    }

    fn build(
        connection: Connection,
        namespace: &[u8],
        max_key_bytes: usize,
        max_value_bytes: usize,
    ) -> Result<Self, RedisError> {
        let header = PREFIX.len() + size_of::<u32>();
        if namespace.is_empty()
            || max_key_bytes == 0
            || !(1..=MAX_REQUEST).contains(&max_value_bytes)
            || namespace
                .len()
                .checked_add(max_key_bytes)
                .is_none_or(|n| n > MAX_REQUEST - header)
        {
            return Err(RedisError::InvalidConfiguration);
        }
        let mut prefix = Vec::with_capacity(header + namespace.len());
        prefix.extend_from_slice(PREFIX);
        prefix.extend_from_slice(&(namespace.len() as u32).to_be_bytes());
        prefix.extend_from_slice(namespace);
        Ok(Self {
            connection,
            prefix: Bytes::from(prefix),
            max_key_bytes,
            max_value_bytes,
            range_end: Bytes::from(max_value_bytes.to_string()),
            prepared: None,
        })
    }

    /// Use the shared prepared-script path: `EVALSHA` first, one `EVAL`
    /// fallback on a complete top-level `NOSCRIPT`. Direct `EVAL` remains
    /// the default so existing callers keep their current command shape.
    #[must_use]
    pub fn with_prepared_scripts(mut self) -> Self {
        let source = std::str::from_utf8(READ).expect("cache read script is UTF-8");
        self.prepared = Some(PreparedScript::new(source));
        self
    }

    fn check_key(&self, key: &[u8]) -> Result<(), RedisError> {
        if key.len() > self.max_key_bytes {
            return Err(RedisError::KeyTooLarge);
        }
        Ok(())
    }

    fn physical(&self, key: &[u8]) -> Vec<u8> {
        let mut physical = Vec::with_capacity(self.prefix.len() + key.len());
        physical.extend_from_slice(&self.prefix);
        physical.extend_from_slice(key);
        physical
    }

    fn hit(&self, reply: &Reply, started: Instant) -> Result<Option<Hit>, RedisError> {
        let mut fields = match reply.value() {
            Value::Null => return Ok(None),
            Value::Integer(-1) => return Err(RedisError::ValueTooLarge),
            Value::Array(fields) if fields.len() == 2 => fields,
            _ => return Err(RedisError::UnexpectedReply),
        };
        let (Some(Value::Integer(ttl)), Some(Value::Bulk(value))) = (fields.next(), fields.next())
        else {
            return Err(RedisError::UnexpectedReply);
        };
        if value.len() > self.max_value_bytes {
            return Err(RedisError::ValueTooLarge);
        }
        if ttl <= 0 {
            return Ok(None);
        }
        let ms = ttl as u64;
        if ms > MAX_TTL_MS {
            return Err(RedisError::TtlOutOfRange);
        }
        // PTTL is measured partway through this operation. Anchor it before
        // submission so queueing and the return trip cannot add lifetime.
        let expires_at = started
            .checked_add(Duration::from_millis(ms))
            .ok_or(RedisError::TtlOutOfRange)?;
        if expires_at <= Instant::now() {
            return Ok(None);
        }
        Ok(Some(Hit {
            value: Bytes::copy_from_slice(value),
            expires_at,
        }))
    }

    async fn run(&self, request: Request, deadline: Instant) -> Result<Reply, RedisError> {
        match &self.connection {
            Connection::Shared(shared) => Ok(shared.run(request, deadline).await?),
            Connection::Managed(owner) => Ok(owner.run(request, deadline).await?),
        }
    }

    async fn run_read(&self, request: Request, deadline: Instant) -> Result<Reply, RedisError> {
        match &self.connection {
            Connection::Shared(shared) => Ok(shared.run(request, deadline).await?),
            Connection::Managed(owner) => Ok(owner
                .run_with(request, deadline, RetryPolicy::SafeRead)
                .await?),
        }
    }
}

impl Store for RedisStore {
    // The reply projection copies only the bytes of this value.
    const COMPACT_HITS: bool = true;
    type Error = RedisError;

    async fn get(&self, key: &[u8]) -> Result<Option<Hit>, RedisError> {
        self.check_key(key)?;
        let physical = self.physical(key);
        let started = Instant::now();
        let deadline = started + TIMEOUT;
        let reply = if let Some(script) = &self.prepared {
            match &self.connection {
                Connection::Shared(shared) => {
                    shared
                        .script(
                            script.as_script(),
                            &[&physical],
                            &[&self.range_end],
                            deadline,
                        )
                        .await?
                }
                Connection::Managed(owner) => {
                    owner
                        .script_with(
                            script.as_script(),
                            &[&physical],
                            &[&self.range_end],
                            deadline,
                            RetryPolicy::SafeRead,
                        )
                        .await?
                }
            }
        } else {
            self.run_read(
                Request::new("EVAL")
                    .arg(READ)
                    .arg(b"1")
                    .arg(&physical)
                    .arg(&self.range_end),
                deadline,
            )
            .await?
        };
        self.hit(&reply, started)
    }

    async fn put(&self, key: &[u8], value: &[u8], ttl: Duration) -> Result<(), RedisError> {
        let ms = ttl.as_millis();
        if ms == 0 {
            return self.invalidate(key).await;
        }
        if ms > u128::from(MAX_TTL_MS) {
            return Err(RedisError::TtlOutOfRange);
        }
        if value.len() > self.max_value_bytes {
            return Err(RedisError::ValueTooLarge);
        }
        self.check_key(key)?;
        let physical = self.physical(key);
        let deadline = Instant::now() + TIMEOUT;
        let mut digits = [0; 16];
        let reply = self
            .run(
                Request::new("SET")
                    .arg(&physical)
                    .arg(value)
                    .arg(b"PX")
                    .arg(decimal(ms as u64, &mut digits)),
                deadline,
            )
            .await?;
        match reply.value() {
            Value::Status(b"OK") => Ok(()),
            _ => Err(RedisError::UnexpectedReply),
        }
    }

    async fn invalidate(&self, key: &[u8]) -> Result<(), RedisError> {
        self.check_key(key)?;
        let physical = self.physical(key);
        let deadline = Instant::now() + TIMEOUT;
        let reply = self
            .run(Request::new("DEL").arg(&physical), deadline)
            .await?;
        match reply.value() {
            Value::Integer(0 | 1) => Ok(()),
            _ => Err(RedisError::UnexpectedReply),
        }
    }
}

// MAX_TTL_MS fits sixteen decimal digits. No heap allocation per SET.
fn decimal(mut value: u64, digits: &mut [u8; 16]) -> &[u8] {
    let mut start = digits.len();
    loop {
        start -= 1;
        digits[start] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            return &digits[start..];
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_cache::store::Store;
    use redis_transport::{SharedConfig, share_verified};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    async fn read_command(peer: &mut tokio::io::DuplexStream) -> Vec<Vec<u8>> {
        let mut buf = Vec::new();
        loop {
            let mut byte = [0; 1];
            peer.read_exact(&mut byte).await.unwrap();
            buf.push(byte[0]);
            if buf.starts_with(b"*") && buf.windows(2).any(|pair| pair == b"\r\n") {
                break;
            }
        }
        let header = buf.windows(2).position(|pair| pair == b"\r\n").unwrap();
        let count: usize = std::str::from_utf8(&buf[1..header])
            .unwrap()
            .parse()
            .unwrap();
        let mut args = Vec::new();
        for _ in 0..count {
            let mut prefix = [0; 1];
            peer.read_exact(&mut prefix).await.unwrap();
            assert_eq!(prefix[0], b'$');
            let mut line = Vec::new();
            loop {
                peer.read_exact(&mut prefix).await.unwrap();
                line.push(prefix[0]);
                if line.ends_with(b"\r\n") {
                    break;
                }
            }
            let len: usize = std::str::from_utf8(&line[..line.len() - 2])
                .unwrap()
                .parse()
                .unwrap();
            let mut body = vec![0; len + 2];
            peer.read_exact(&mut body).await.unwrap();
            args.push(body[..len].to_vec());
        }
        args
    }

    #[tokio::test]
    async fn default_reads_still_send_eval() {
        let (client, mut peer) = duplex(64 * 1024);
        let shared = share_verified(client, SharedConfig::default());
        let store = RedisStore::new(shared, b"ns", 8, 8).unwrap();
        let get = tokio::spawn(async move { store.get(b"k").await });
        let command = read_command(&mut peer).await;
        assert_eq!(command[0], b"EVAL");
        peer.write_all(b"$-1\r\n").await.unwrap();
        assert!(get.await.unwrap().unwrap().is_none());
    }

    #[tokio::test]
    async fn prepared_reads_send_evalsha_then_eval_on_noscript() {
        let (client, mut peer) = duplex(64 * 1024);
        let shared = share_verified(client, SharedConfig::default());
        let store = RedisStore::new(shared, b"ns", 8, 8)
            .unwrap()
            .with_prepared_scripts();
        let prepared = PreparedScript::new(std::str::from_utf8(READ).unwrap());
        let get = tokio::spawn(async move { store.get(b"k").await });
        let first = read_command(&mut peer).await;
        assert_eq!(first[0], b"EVALSHA");
        assert_eq!(first[1], prepared.hash().as_bytes());
        peer.write_all(b"-NOSCRIPT missing\r\n").await.unwrap();
        let fallback = read_command(&mut peer).await;
        assert_eq!(fallback[0], b"EVAL");
        assert_eq!(fallback[1], READ);
        peer.write_all(b"$-1\r\n").await.unwrap();
        assert!(get.await.unwrap().unwrap().is_none());
    }
}
