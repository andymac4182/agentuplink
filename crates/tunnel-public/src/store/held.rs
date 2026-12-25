use std::sync::LazyLock;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::{Store, StoreError, digest, encode};

/// Held for one webhook of an address, and for all of them.
pub const MAX_HELD_PER_GROUP: usize = 100;
pub const MAX_HELD: usize = 1000;
/// Bodies held for one address, before encoding.
pub const MAX_HELD_BYTES: usize = 8 * 1024 * 1024;
const HELD_SECONDS: i64 = 24 * 60 * 60;
/// Longer than one delivery may take, so that a claim ends by itself only
/// when its relay died.
const CLAIM_SECONDS: i64 = 30;

/// A webhook for a device that is away.  The path may carry the sender's
/// secret, so a held request lives no longer than a day.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HeldRequest {
    /// Whose it is: a device, or an account whatever device it has.  A name
    /// can be someone else's within the day.
    pub owner: String,
    pub delivery_id: String,
    pub received_at: DateTime<Utc>,
    pub method: String,
    /// As the service gets them.
    pub path_and_query: String,
    /// What has a share of the queue: one webhook, or one path.
    pub group: String,
    pub headers: Vec<(String, String)>,
    /// base64url
    pub body: String,
}

/// A held request and the record that [`Store::held_done`] removes.
#[derive(Clone, Debug)]
pub struct Queued {
    pub request: HeldRequest,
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
    pub fn held_key(&self, name: &str) -> String {
        self.key("held", &[name])
    }

    /// Append to an address's queue unless it is full.
    pub async fn hold(&self, name: &str, request: &HeldRequest) -> Result<HoldOutcome, StoreError> {
        let group = digest(&[&request.group]);
        let expires = request.received_at.timestamp() + HELD_SECONDS;
        let held: i64 = PUSH
            .key(self.held_key(name))
            .key(self.singleton("holding"))
            .arg(request.received_at.timestamp())
            .arg(format!("{expires}:{group}:{}", encode(request)?))
            .arg(&group)
            .arg(MAX_HELD)
            .arg(MAX_HELD_PER_GROUP)
            // base64 is a third longer than what it encodes.
            .arg(MAX_HELD_BYTES * 4 / 3)
            .arg(HELD_SECONDS)
            .arg(name)
            .invoke_async(&mut self.connection.clone())
            .await?;
        Ok(if held == 1 {
            HoldOutcome::Held
        } else {
            HoldOutcome::Full
        })
    }

    /// Names of addresses that may have held requests.
    pub async fn holding(&self) -> Result<Vec<String>, StoreError> {
        self.query(redis::cmd("SMEMBERS").arg(self.singleton("holding")))
            .await
    }

    /// The held request at a place in the queue, the oldest at 0.  It stays
    /// there until [`Self::held_done`].
    pub async fn held_at(
        &self,
        name: &str,
        index: usize,
        now: DateTime<Utc>,
    ) -> Result<Option<Queued>, StoreError> {
        let record: Option<String> = AT
            .key(self.held_key(name))
            .key(self.singleton("holding"))
            .arg(now.timestamp())
            .arg(index)
            .arg(name)
            .invoke_async(&mut self.connection.clone())
            .await?;
        let Some(record) = record else {
            return Ok(None);
        };
        let request = record
            .splitn(3, ':')
            .nth(2)
            .and_then(|text| serde_json::from_str(text).ok())
            .ok_or(StoreError::Corrupt("held request"))?;
        Ok(Some(Queued { request, record }))
    }

    fn claim_key(&self, name: &str, queued: &Queued) -> String {
        self.key("held-claim", &[name, &queued.record])
    }

    /// Whether the caller is the one to deliver a request now.  Of two callers
    /// on any relays, one is.
    pub async fn claim_held(&self, name: &str, queued: &Queued) -> Result<bool, StoreError> {
        let claimed: Option<String> = self
            .query(
                redis::cmd("SET")
                    .arg(self.claim_key(name, queued))
                    .arg(1)
                    .arg("NX")
                    .arg("EX")
                    .arg(CLAIM_SECONDS),
            )
            .await?;
        Ok(claimed.is_some())
    }

    /// Let the next caller deliver a request that keeps its place.  A claim on
    /// one that is done stays, for whoever read it before it was removed.
    pub async fn unclaim_held(&self, name: &str, queued: &Queued) -> Result<(), StoreError> {
        self.query(redis::cmd("DEL").arg(self.claim_key(name, queued)))
            .await
    }

    /// Remove a request that was delivered, or is nobody's any more.
    pub async fn held_done(&self, name: &str, done: &Queued) -> Result<(), StoreError> {
        self.query(
            redis::cmd("LREM")
                .arg(self.held_key(name))
                .arg(1)
                .arg(&done.record),
        )
        .await
    }
}
