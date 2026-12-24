use std::sync::LazyLock;

use crate::{Batch, Store, StoreError};

static COUNT: LazyLock<redis::Script> = LazyLock::new(|| {
    redis::Script::new(
        r"
local count = redis.call('INCR', KEYS[1])
if count == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
return count
",
    )
});

impl Store {
    /// Record a one-time token id until `expires_at`.  `false` when it was
    /// already recorded, which means a replay.
    pub async fn consume(
        &self,
        scope: &str,
        jti: &str,
        expires_at: i64,
        now: i64,
    ) -> Result<bool, StoreError> {
        let mut batch = Batch::default();
        self.consume_in(&mut batch, scope, jti, expires_at, now);
        self.commit(batch).await
    }

    /// As [`Self::consume`], together with the writes the token allows.
    pub(crate) fn consume_in(
        &self,
        batch: &mut Batch,
        scope: &str,
        jti: &str,
        expires_at: i64,
        now: i64,
    ) {
        let key = self.key("replay", &[scope, jti]);
        batch.absent(&key);
        batch.set_for(&key, "1", expires_at.saturating_sub(now));
    }

    /// Count one event of `subject` and say whether it is within `limit` per
    /// window.  Windows are fixed, so a burst across an edge can reach twice
    /// the limit.
    pub async fn within_rate(
        &self,
        limiter: &str,
        subject: &str,
        limit: u32,
        window_seconds: u32,
    ) -> Result<bool, StoreError> {
        let key = self.key("rate", &[limiter, subject]);
        let count: u32 = COUNT
            .key(key)
            .arg(window_seconds)
            .invoke_async(&mut self.connection.clone())
            .await?;
        Ok(count <= limit)
    }
}
