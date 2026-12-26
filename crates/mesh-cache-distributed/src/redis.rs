//! Redis store backed by one caller-supplied RESP2 lane.
//!
//! Each operation submits at most one command. In particular, a lost write
//! acknowledgement is surfaced to the caller and never triggers a replay.

use bytes::Bytes;
use mesh_cache::store::{Hit, Store};
use redis_twin::{
    Lane,
    wire::{Frame, MAX_REQUEST},
};
use std::{borrow::Cow, fmt, time::Duration};
use tokio::time::Instant;

const PREFIX: &[u8] = b"mesh-cache\x01";
const INLINE_KEY: usize = 128;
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
    Transport(redis_twin::Error),
}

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

impl From<redis_twin::Error> for RedisError {
    fn from(error: redis_twin::Error) -> Self {
        Self::Transport(error)
    }
}

/// A binary cache namespace. Clones share their lane and immutable prefix.
#[derive(Clone)]
pub struct RedisStore {
    lane: Lane,
    prefix: Bytes,
    max_key_bytes: usize,
    max_value_bytes: usize,
    range_end: Bytes,
}

impl RedisStore {
    /// Key limits apply to the user key before namespacing. The namespace and
    /// both capacities must be nonempty. The physical key and value must each
    /// fit the default request ceiling. The lane additionally enforces its own
    /// limits on the complete command, including RESP framing.
    pub fn new(
        lane: Lane,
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
            lane,
            prefix: Bytes::from(prefix),
            max_key_bytes,
            max_value_bytes,
            range_end: Bytes::from(max_value_bytes.to_string()),
        })
    }

    fn key<'a>(
        &self,
        key: &[u8],
        buf: &'a mut [u8; INLINE_KEY],
    ) -> Result<Cow<'a, [u8]>, RedisError> {
        if key.len() > self.max_key_bytes {
            return Err(RedisError::KeyTooLarge);
        }
        // Construction checked this sum even at the maximum key length.
        let len = self.prefix.len() + key.len();
        if let Some(out) = buf.get_mut(..len) {
            let (head, tail) = out.split_at_mut(self.prefix.len());
            head.copy_from_slice(&self.prefix);
            tail.copy_from_slice(key);
            return Ok(Cow::Borrowed(out));
        }
        let mut encoded = Vec::with_capacity(len);
        encoded.extend_from_slice(&self.prefix);
        encoded.extend_from_slice(key);
        Ok(Cow::Owned(encoded))
    }

    fn hit(&self, frame: Frame<'_>, started: Instant) -> Result<Option<Hit>, RedisError> {
        let mut fields = match frame {
            Frame::Bulk(None) => return Ok(None),
            Frame::Integer(-1) => return Err(RedisError::ValueTooLarge),
            Frame::Array(fields) if fields.len() == 2 => fields,
            _ => return Err(RedisError::UnexpectedReply),
        };
        let (Some(Frame::Integer(ttl)), Some(Frame::Bulk(Some(value)))) =
            (fields.next(), fields.next())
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
}

impl Store for RedisStore {
    // The lane projection copies only the bytes of this value.
    const COMPACT_HITS: bool = true;
    type Error = RedisError;

    async fn get(&self, key: &[u8]) -> Result<Option<Hit>, RedisError> {
        let mut buf = [0; INLINE_KEY];
        let key = self.key(key, &mut buf)?;
        let args: [&[u8]; 5] = [b"EVAL", READ, b"1", &key, &self.range_end];
        let started = Instant::now();
        self.lane
            .query_with(&args, |reply| self.hit(reply, started))
            .await?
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
        let mut buf = [0; INLINE_KEY];
        let key = self.key(key, &mut buf)?;
        let mut digits = [0; 16];
        let args: [&[u8]; 5] = [b"SET", &key, value, b"PX", decimal(ms as u64, &mut digits)];
        self.lane
            .query_with(&args, |reply| match reply {
                Frame::Simple(b"OK") => Ok(()),
                _ => Err(RedisError::UnexpectedReply),
            })
            .await?
    }

    async fn invalidate(&self, key: &[u8]) -> Result<(), RedisError> {
        let mut buf = [0; INLINE_KEY];
        let key = self.key(key, &mut buf)?;
        let args: [&[u8]; 2] = [b"DEL", &key];
        self.lane
            .query_with(&args, |reply| match reply {
                Frame::Integer(0 | 1) => Ok(()),
                _ => Err(RedisError::UnexpectedReply),
            })
            .await?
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
