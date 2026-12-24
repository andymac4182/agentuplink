use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::{Store, StoreError, encode};

pub const MAX_HELD_HOOKS: usize = 100;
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HoldOutcome {
    Held,
    Full,
}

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
        let key = self.held_key(endpoint_key);
        let record = encode(hook)?;
        let held: i64 = redis::Script::new(
            r"
local length = redis.call('LLEN', KEYS[1])
if length >= tonumber(ARGV[2]) then return 0 end
local bytes = #ARGV[1]
for _, held in ipairs(redis.call('LRANGE', KEYS[1], 0, -1)) do bytes = bytes + #held end
if bytes > tonumber(ARGV[3]) then return 0 end
redis.call('RPUSH', KEYS[1], ARGV[1])
redis.call('EXPIRE', KEYS[1], ARGV[4])
redis.call('SADD', KEYS[2], ARGV[5])
return 1
",
        )
        .key(key)
        .key(self.singleton("holding"))
        .arg(record)
        .arg(MAX_HELD_HOOKS)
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

    /// The oldest held request, left in place until [`Self::hook_done`].
    pub async fn next_held_hook(&self, endpoint_key: &str) -> Result<Option<HeldHook>, StoreError> {
        let key = self.held_key(endpoint_key);
        let record: Option<String> = self.query(redis::cmd("LINDEX").arg(&key).arg(0)).await?;
        match record {
            Some(record) => serde_json::from_str(&record)
                .map(Some)
                .map_err(|_| StoreError::Corrupt("held webhook")),
            None => {
                let _: i64 = redis::Script::new(
                    r"
if redis.call('EXISTS', KEYS[1]) == 1 then return 0 end
return redis.call('SREM', KEYS[2], ARGV[1])
",
                )
                .key(key)
                .key(self.singleton("holding"))
                .arg(endpoint_key)
                .invoke_async(&mut self.connection.clone())
                .await?;
                Ok(None)
            }
        }
    }

    /// Remove a delivered request.
    pub async fn hook_done(&self, endpoint_key: &str, hook: &HeldHook) -> Result<(), StoreError> {
        self.query(
            redis::cmd("LREM")
                .arg(self.held_key(endpoint_key))
                .arg(1)
                .arg(encode(hook)?),
        )
        .await
    }
}
