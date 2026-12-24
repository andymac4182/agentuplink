use std::sync::LazyLock;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::{Store, StoreError, digest, encode};

/// Held for one webhook of an environment, and for all of them.
pub const MAX_HELD_PER_HOOK: usize = 100;
pub const MAX_HELD_HOOKS: usize = 1000;
/// Bodies held for one environment, before encoding.
pub const MAX_HELD_BYTES: usize = 8 * 1024 * 1024;
const HELD_SECONDS: i64 = 24 * 60 * 60;

/// A webhook an offline environment opted to have held.  The path carries
/// the sender's secret, so a held request lives no longer than a day.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HeldHook {
    pub delivery_id: String,
    pub received_at: DateTime<Utc>,
    pub method: String,
    /// `{hook id}/{token}` and the query, as the sender wrote them.
    pub path_and_query: String,
    pub hook_id: String,
    pub headers: Vec<(String, String)>,
    /// base64url
    pub body: String,
}

/// A held request and the record that [`Store::hook_done`] removes.
#[derive(Clone, Debug)]
pub struct Queued {
    pub hook: HeldHook,
    record: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HoldOutcome {
    Held,
    Full,
}

/// A record is `<expiry>:<hook digest>:<request>`, oldest first, so what is
/// too old is always at the head.
const DROP_EXPIRED: &str = r"
while true do
  local head = redis.call('LINDEX', KEYS[1], 0)
  if not head or tonumber(string.match(head, '^%d+')) > tonumber(ARGV[1]) then break end
  redis.call('LPOP', KEYS[1])
end
";

static PUSH: LazyLock<redis::Script> = LazyLock::new(|| {
    redis::Script::new(&format!(
        r"{DROP_EXPIRED}
local total, same, bytes = 0, 0, #ARGV[2]
for _, held in ipairs(redis.call('LRANGE', KEYS[1], 0, -1)) do
  total = total + 1
  bytes = bytes + #held
  if string.match(held, '^%d+:(%x+):') == ARGV[3] then same = same + 1 end
end
if total >= tonumber(ARGV[4]) or same >= tonumber(ARGV[5]) or bytes > tonumber(ARGV[6]) then
  return 0
end
redis.call('RPUSH', KEYS[1], ARGV[2])
redis.call('EXPIRE', KEYS[1], ARGV[7])
redis.call('SADD', KEYS[2], ARGV[8])
return 1
"
    ))
});

static AT: LazyLock<redis::Script> = LazyLock::new(|| {
    redis::Script::new(&format!(
        r"{DROP_EXPIRED}
if redis.call('EXISTS', KEYS[1]) == 0 then redis.call('SREM', KEYS[2], ARGV[3]) end
return redis.call('LINDEX', KEYS[1], ARGV[2])
"
    ))
});

impl Store {
    pub(crate) fn held_key(&self, endpoint_key: &str) -> String {
        self.key("held", &[endpoint_key])
    }

    /// Append to an environment's queue unless it is full.
    pub async fn hold_hook(
        &self,
        endpoint_key: &str,
        hook: &HeldHook,
    ) -> Result<HoldOutcome, StoreError> {
        let hook_digest = digest(&[&hook.hook_id]);
        let expires = hook.received_at.timestamp() + HELD_SECONDS;
        let held: i64 = PUSH
            .key(self.held_key(endpoint_key))
            .key(self.singleton("holding"))
            .arg(hook.received_at.timestamp())
            .arg(format!("{expires}:{hook_digest}:{}", encode(hook)?))
            .arg(&hook_digest)
            .arg(MAX_HELD_HOOKS)
            .arg(MAX_HELD_PER_HOOK)
            // base64 is a third longer than what it encodes.
            .arg(MAX_HELD_BYTES * 4 / 3)
            .arg(HELD_SECONDS)
            .arg(endpoint_key)
            .invoke_async(&mut self.connection.clone())
            .await?;
        Ok(if held == 1 {
            HoldOutcome::Held
        } else {
            HoldOutcome::Full
        })
    }

    /// Endpoints that may have held requests.
    pub async fn holding(&self) -> Result<Vec<String>, StoreError> {
        self.query(redis::cmd("SMEMBERS").arg(self.singleton("holding")))
            .await
    }

    /// The held request at a place in the queue, the oldest at 0.  It stays
    /// there until [`Self::hook_done`].
    pub async fn held_hook(
        &self,
        endpoint_key: &str,
        index: usize,
        now: DateTime<Utc>,
    ) -> Result<Option<Queued>, StoreError> {
        let record: Option<String> = AT
            .key(self.held_key(endpoint_key))
            .key(self.singleton("holding"))
            .arg(now.timestamp())
            .arg(index)
            .arg(endpoint_key)
            .invoke_async(&mut self.connection.clone())
            .await?;
        let Some(record) = record else {
            return Ok(None);
        };
        let hook = record
            .splitn(3, ':')
            .nth(2)
            .and_then(|hook| serde_json::from_str(hook).ok())
            .ok_or(StoreError::Corrupt("held webhook"))?;
        Ok(Some(Queued { hook, record }))
    }

    /// Remove a delivered request.
    pub async fn hook_done(&self, endpoint_key: &str, done: &Queued) -> Result<(), StoreError> {
        self.query(
            redis::cmd("LREM")
                .arg(self.held_key(endpoint_key))
                .arg(1)
                .arg(&done.record),
        )
        .await
    }
}
