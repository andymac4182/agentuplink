use std::collections::HashMap;

use crate::contract::{
    activity::MAX_TTL_HOURS,
    time::parse_iso,
    wire::{AgentActivityState, DevicePreferences, DeviceRegistration, Platform},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::{Batch, EnvironmentIdentity, Records, StoreError, encode};

const ACTIVITY_SECONDS: i64 = (MAX_TTL_HOURS + 1) * 60 * 60;
/// Threads kept per environment before old ones are dropped on write.
const MAX_THREADS: usize = 256;

/// A registered phone.  Push tokens are not kept.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Device {
    pub device_id: String,
    pub label: String,
    pub platform: Platform,
    pub ios_major_version: Option<u32>,
    pub android_api_level: Option<u32>,
    pub app_version: Option<String>,
    pub preferences: DevicePreferences,
    pub updated_at: DateTime<Utc>,
}

fn thread_state(raw: &str) -> Result<AgentActivityState, StoreError> {
    serde_json::from_str(raw).map_err(|_| StoreError::Corrupt("activity"))
}

fn thread_query(key: &str) -> redis::Cmd {
    let mut command = redis::Cmd::with_capacity(2, "HGETALL".len() + key.len());
    command.arg("HGETALL").arg(key);
    command
}

// Rendering reads the thread ID from the JSON. Only trimming needs a
// field name for each value it might remove after a concurrent update.
fn display_queries(keys: impl Iterator<Item = String>) -> redis::Pipeline {
    let mut pipeline = redis::Pipeline::with_capacity(keys.size_hint().0);
    for key in keys {
        let mut command = redis::Cmd::with_capacity(2, "HVALS".len() + key.len());
        command.arg("HVALS").arg(key);
        pipeline.add_command(command);
    }
    pipeline
}

fn display_states(environments: Vec<redis::Value>) -> Result<Vec<AgentActivityState>, StoreError> {
    // Reuse each HVALS array and consume its strings in place. Redis has
    // already parsed the response, so no second vector per environment.
    let count = environments
        .iter()
        .filter_map(redis::Value::as_sequence)
        .map(<[_]>::len)
        .sum();
    let mut states = Vec::with_capacity(count);
    for group in environments {
        let values = group
            .into_sequence()
            .map_err(|_| StoreError::Corrupt("activity"))?;
        for value in values {
            let raw = redis::from_redis_value::<String>(value).map_err(redis::RedisError::from)?;
            states.push(thread_state(&raw)?);
        }
    }
    Ok(states)
}

// Keep the original JSON for comparison. Re-encoding a parsed state can
// change whitespace, field order and the stored spelling of trimmed text.
type DatedThread = (Option<DateTime<Utc>>, String, String);

/// The expired and excess threads are both prefixes in timestamp order.
/// A concurrent trim may have removed the whole prefix since the commit.
fn threads_to_drop(threads: &mut [DatedThread], now: DateTime<Utc>) -> (&[DatedThread], usize) {
    threads.sort_unstable();
    let oldest_shown = now - chrono::Duration::hours(MAX_TTL_HOURS);
    let expired = threads.partition_point(|(at, _, _)| at.is_none_or(|at| at < oldest_shown));
    let excess = threads.len().saturating_sub(MAX_THREADS);
    (&threads[..expired.max(excess)], expired)
}

// A publisher may refresh or delete any of the selected fields after
// HGETALL. Compare and remove each unchanged field in one Redis operation.
// A concurrent update to one thread need not keep other expired threads.
// A different thread might also have gone away. Stop trimming unexpired
// fields once the current size, less our successful deletes, fits the cap.
const TRIM_UNCHANGED: &str = r"
local first_live = 3 + 2 * tonumber(ARGV[1])
local excess = 0
if first_live <= #ARGV then
  excess = redis.call('HLEN', KEYS[1]) - tonumber(ARGV[2])
end
local removed = 0
for i = 3, #ARGV, 2 do
  if i >= first_live and removed >= excess then break end
  if redis.call('HGET', KEYS[1], ARGV[i]) == ARGV[i + 1] then
    removed = removed + redis.call('HDEL', KEYS[1], ARGV[i])
  end
end
return removed
";

fn trim_command(
    key: &str,
    fields: HashMap<String, String>,
    now: DateTime<Utc>,
) -> Result<Option<redis::Cmd>, StoreError> {
    let mut threads = Vec::with_capacity(fields.len());
    for (thread, raw) in fields {
        // Validate every full record, including fields outside the prefix.
        let state = thread_state(&raw)?;
        threads.push((parse_iso(&state.updated_at), thread, raw));
    }
    let (dropped, expired) = threads_to_drop(&mut threads, now);
    if dropped.is_empty() {
        return Ok(None);
    }
    let bytes = "EVAL".len()
        + TRIM_UNCHANGED.len()
        + 1
        + key.len()
        + 40 // Two decimal usize arguments, each at most 20 bytes.
        + dropped
            .iter()
            .map(|(_, id, raw)| id.len() + raw.len())
            .sum::<usize>();
    let mut command = redis::Cmd::with_capacity(6 + 2 * dropped.len(), bytes);
    command
        .arg("EVAL")
        .arg(TRIM_UNCHANGED)
        .arg(1)
        .arg(key)
        .arg(expired)
        .arg(MAX_THREADS);
    for (_, thread, raw) in dropped {
        command.arg(thread).arg(raw);
    }
    Ok(Some(command))
}

impl Records {
    pub(crate) fn activity_key(&self, identity_digest: &str) -> String {
        self.key("activity", &[identity_digest])
    }

    /// Store one thread's state, or remove it for `None`.  `false` when the
    /// proof was already used; nothing is written then.
    #[allow(clippy::too_many_arguments)]
    pub async fn publish_activity(
        &self,
        identity: EnvironmentIdentity<'_>,
        thread_id: &str,
        state: Option<&AgentActivityState>,
        jti: &str,
        proof_expires_at: i64,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        let digest = identity.digest();
        let key = self.activity_key(&digest);
        let mut batch = Batch::default();
        self.consume_in(
            &mut batch,
            &format!("activity:{digest}"),
            jti,
            proof_expires_at,
            now.timestamp(),
        );
        match state {
            Some(state) => batch.set_field_owned(&key, thread_id, encode(state)?),
            None => batch.delete_field(&key, thread_id),
        }
        batch.expire(&key, ACTIVITY_SECONDS);
        let Some(threads) = self.commit_with_hash_len(batch, &key).await? else {
            return Ok(false);
        };
        if threads > MAX_THREADS {
            self.drop_old_threads(&key, now).await?;
        }
        Ok(true)
    }

    fn activity_reads<'a>(
        &self,
        identities: impl IntoIterator<Item = EnvironmentIdentity<'a>>,
    ) -> redis::Pipeline {
        display_queries(
            identities
                .into_iter()
                .map(|identity| self.activity_key(&identity.digest())),
        )
    }

    /// What several environments may show, in one round trip.
    pub async fn activity(
        &self,
        identities: impl IntoIterator<Item = EnvironmentIdentity<'_>>,
    ) -> Result<Vec<AgentActivityState>, StoreError> {
        let pipeline = self.activity_reads(identities);
        if pipeline.is_empty() {
            return Ok(Vec::new());
        }
        display_states(self.query_all(&pipeline).await?)
    }

    /// Drop what no screen would show, then the oldest above the limit.
    async fn drop_old_threads(&self, key: &str, now: DateTime<Utc>) -> Result<(), StoreError> {
        let fields = self.query(&thread_query(key)).await?;
        if let Some(command) = trim_command(key, fields, now)? {
            self.query::<usize>(&command).await?;
        }
        Ok(())
    }

    fn devices_key(&self, user_id: &str) -> String {
        self.key("devices", &[user_id])
    }

    pub async fn register_device(
        &self,
        user_id: &str,
        device: &DeviceRegistration,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let record = Device {
            device_id: device.device_id.to_string(),
            label: device.label.to_string(),
            platform: device.platform,
            ios_major_version: device.ios_major_version,
            android_api_level: device.android_api_level,
            app_version: device.app_version.as_ref().map(ToString::to_string),
            preferences: device.preferences.clone(),
            updated_at: now,
        };
        self.query(
            redis::cmd("HSET")
                .arg(self.devices_key(user_id))
                .arg(&record.device_id)
                .arg(encode(&record)?),
        )
        .await
    }

    pub async fn has_device(&self, user_id: &str, device_id: &str) -> Result<bool, StoreError> {
        self.query(
            redis::cmd("HEXISTS")
                .arg(self.devices_key(user_id))
                .arg(device_id),
        )
        .await
    }

    pub async fn unregister_device(
        &self,
        user_id: &str,
        device_id: &str,
    ) -> Result<(), StoreError> {
        self.query(
            redis::cmd("HDEL")
                .arg(self.devices_key(user_id))
                .arg(device_id),
        )
        .await
    }

    /// An account's phones, most recent first.
    pub async fn devices(&self, user_id: &str) -> Result<Vec<Device>, StoreError> {
        let records: Vec<String> = self
            .query(redis::cmd("HVALS").arg(self.devices_key(user_id)))
            .await?;
        let mut devices = records
            .iter()
            .map(|record| serde_json::from_str(record).map_err(|_| StoreError::Corrupt("device")))
            .collect::<Result<Vec<Device>, _>>()?;
        devices.sort_by_key(|device| std::cmp::Reverse(device.updated_at));
        Ok(devices)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_trim_can_leave_no_fields_to_delete() {
        let now = DateTime::UNIX_EPOCH;
        assert!(threads_to_drop(&mut [], now).0.is_empty());
        let cutoff = now - chrono::Duration::hours(MAX_TTL_HOURS);
        let mut threads: Vec<_> = (0..MAX_THREADS)
            .map(|n| (Some(cutoff), n.to_string(), String::new()))
            .collect();
        assert!(threads_to_drop(&mut threads, now).0.is_empty());

        // After another publisher trims below the cap, stale rows still go.
        let mut threads = [
            (Some(now), "fresh".to_owned(), String::new()),
            (None, "invalid".to_owned(), String::new()),
            (
                Some(cutoff - chrono::Duration::milliseconds(1)),
                "old".to_owned(),
                String::new(),
            ),
        ];
        let (dropped, expired) = threads_to_drop(&mut threads, now);
        assert_eq!(expired, 2);
        assert!(
            dropped
                .iter()
                .map(|(_, id, _)| id.as_str())
                .eq(["invalid", "old"])
        );
    }

    #[test]
    fn expiry_and_capacity_remove_overlapping_prefixes_once() {
        let now = DateTime::UNIX_EPOCH;
        let mut threads: Vec<_> = (0..MAX_THREADS)
            .map(|n| (Some(now), format!("thread-{n}"), String::new()))
            .collect();
        threads.extend([
            (Some(now), "a".to_owned(), String::new()),
            (None, "invalid".to_owned(), String::new()),
        ]);
        let (dropped, expired) = threads_to_drop(&mut threads, now);
        assert_eq!(expired, 1);
        assert!(
            dropped
                .iter()
                .map(|(_, id, _)| id.as_str())
                .eq(["invalid", "a"])
        );
    }

    fn raw_state(id: &str, updated_at: DateTime<Utc>) -> String {
        serde_json::json!({
            "environmentId": "env", "threadId": id, "projectTitle": "project",
            "threadTitle": "thread", "phase": "running", "headline": "work",
            "modelTitle": "model", "updatedAt": crate::contract::time::iso(updated_at),
            "deepLink": "/thread"
        })
        .to_string()
    }

    struct DisplayWire {
        request: Vec<u8>,
        answers: Option<Vec<redis::Value>>,
    }

    impl redis::aio::ConnectionLike for DisplayWire {
        fn req_packed_command<'a>(
            &'a mut self,
            _: &'a redis::Cmd,
        ) -> redis::RedisFuture<'a, redis::Value> {
            panic!("separate activity read")
        }

        fn req_packed_commands<'a>(
            &'a mut self,
            request: &'a redis::Pipeline,
            offset: usize,
            count: usize,
        ) -> redis::RedisFuture<'a, Vec<redis::Value>> {
            let answers = self.answers.take().expect("second activity round trip");
            assert_eq!((offset, count), (0, answers.len()));
            assert_eq!(request.get_packed_pipeline(), self.request);
            Box::pin(std::future::ready(Ok(answers)))
        }

        fn get_db(&self) -> i64 {
            0
        }
    }

    fn values(rows: &[&str]) -> redis::Value {
        use std::fmt::Write as _;
        let mut reply = format!("*{}\r\n", rows.len());
        for raw in rows {
            write!(reply, "${}\r\n{raw}\r\n", raw.len()).unwrap();
        }
        redis::parse_redis_value(reply.as_bytes()).unwrap()
    }

    #[tokio::test]
    async fn display_reads_one_pipeline_with_empty_groups_duplicate_values_and_equal_times() {
        assert!(display_queries(std::iter::empty()).is_empty());
        assert!(display_states(vec![]).unwrap().is_empty());
        let at = DateTime::UNIX_EPOCH;
        let a = raw_state("a", at);
        let z = raw_state("z", at);
        let commands = display_queries(["x", "y", "z"].into_iter().map(str::to_owned));
        let mut wire = DisplayWire {
            request: b"*2\r\n$5\r\nHVALS\r\n$1\r\nx\r\n*2\r\n$5\r\nHVALS\r\n$1\r\ny\r\n*2\r\n$5\r\nHVALS\r\n$1\r\nz\r\n".to_vec(),
            answers: Some(vec![values(&[&z,&z]), values(&[]), values(&[&a])]),
        };
        let rows = display_states(commands.query_async(&mut wire).await.unwrap()).unwrap();
        assert!(wire.answers.is_none());
        let ids: Vec<_> = rows.iter().map(|row| row.thread_id.as_str()).collect();
        assert_eq!(ids, ["z", "z", "a"]);
        let summary = crate::contract::activity::aggregate(&rows, at).unwrap();
        assert_eq!(summary.active_count, 3);
        assert_eq!(summary.activities[0].thread_id, "z");
        assert_eq!(summary.activities[2].thread_id, "a");
        assert_eq!(
            thread_query("x").get_packed_command(),
            b"*2\r\n$7\r\nHGETALL\r\n$1\r\nx\r\n"
        );
    }

    #[tokio::test]
    async fn display_reads_reject_bad_values_and_redis_errors_in_any_group() {
        let good = raw_state("good", DateTime::UNIX_EPOCH);
        let query = display_queries(["x", "y"].into_iter().map(str::to_owned));
        for bad in [
            values(&["{}"]),
            redis::parse_redis_value(b"*1\r\n$1\r\n\xff\r\n").unwrap(),
            redis::parse_redis_value(b"-WRONGTYPE activity\r\n").unwrap(),
        ] {
            let mut wire = DisplayWire {
                request: query.get_packed_pipeline(),
                answers: Some(vec![values(&[&good]), bad]),
            };
            let result = query
                .query_async(&mut wire)
                .await
                .map_err(StoreError::from)
                .and_then(display_states);
            assert!(matches!(
                result,
                Err(StoreError::Corrupt("activity") | StoreError::Redis(_))
            ));
        }
    }

    #[tokio::test]
    #[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
    async fn display_reads_preserve_each_environment_and_reject_malformed_json() {
        use tunnel_public::store::{Store, StoreTls};
        let url = std::env::var("TUNNEL_CATALOG_REDIS_URL").unwrap();
        let namespace = format!("test-{}", uuid::Uuid::new_v4().simple());
        let records = Records(
            Store::connect(&url, &namespace, StoreTls::default())
                .await
                .unwrap(),
        );
        let ids = ["z", "missing", "a"].map(|environment_id| EnvironmentIdentity {
            environment_id,
            public_key: "test",
        });
        assert!(records.activity([]).await.unwrap().is_empty());
        assert!(records.activity(ids).await.unwrap().is_empty());
        let [first, empty, last] = ids.map(|id| records.activity_key(&id.digest()));
        let now = DateTime::UNIX_EPOCH;
        let mut seed = Batch::default();
        let z = raw_state("z", now);
        seed.set_field(&first, "one", &z);
        seed.set_field(&first, "two", &z);
        seed.set_field_owned(&last, "three", raw_state("a", now));
        seed.expire(&first, 60);
        seed.expire(&last, 60);
        assert!(records.commit(seed).await.unwrap());
        let rows = records.activity(ids).await.unwrap();
        let names: Vec<_> = rows.iter().map(|row| row.thread_id.as_str()).collect();
        assert_eq!(names, ["z", "z", "a"]);
        let duplicated = records.activity([ids[2], ids[2]]).await.unwrap();
        assert_eq!(duplicated, [rows[2].clone(), rows[2].clone()]);
        let mut damage = Batch::default();
        damage.set_field(&empty, "malformed", "{}");
        damage.expire(&empty, 60);
        assert!(records.commit(damage).await.unwrap());
        assert!(matches!(
            records.activity(ids).await,
            Err(StoreError::Corrupt("activity"))
        ));
    }

    #[test]
    fn trim_validates_the_whole_snapshot_even_outside_the_expired_prefix() {
        let now = DateTime::UNIX_EPOCH;
        let mut fields = HashMap::new();
        assert!(trim_command("key", fields.clone(), now).unwrap().is_none());
        fields.insert("live".to_owned(), raw_state("live", now));
        assert!(trim_command("key", fields.clone(), now).unwrap().is_none());
        fields.insert(
            "old".to_owned(),
            raw_state("old", now - chrono::Duration::hours(25)),
        );
        fields.insert(
            "bad".to_owned(),
            r#"{"updatedAt":"1970-01-01T00:00:00.000Z"}"#.to_owned(),
        );
        assert!(matches!(
            trim_command("key", fields, now),
            Err(StoreError::Corrupt("activity"))
        ));
    }

    #[tokio::test]
    #[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
    async fn stale_trim_rechecks_capacity_after_another_thread_is_removed() {
        use tunnel_public::store::{Store, StoreTls};
        let url = std::env::var("TUNNEL_CATALOG_REDIS_URL").unwrap();
        let namespace = format!("test-{}", uuid::Uuid::new_v4().simple());
        let records = Records(
            Store::connect(&url, &namespace, StoreTls::default())
                .await
                .unwrap(),
        );
        let now = DateTime::UNIX_EPOCH;
        for expired in [false, true] {
            for removed in [false, true] {
                let key = records.activity_key(&format!("trim-{expired}-{removed}"));
                let mut seed = Batch::default();
                for n in 0..MAX_THREADS {
                    let id = format!("live-{n}");
                    seed.set_field_owned(&key, &id, raw_state(&id, now));
                }
                seed.set_field_owned(
                    &key,
                    "oldest",
                    raw_state("oldest", now - chrono::Duration::minutes(5)),
                );
                if expired {
                    seed.set_field_owned(
                        &key,
                        "expired",
                        raw_state("expired", now - chrono::Duration::hours(25)),
                    );
                }
                seed.expire(&key, 60);
                assert!(records.commit(seed).await.unwrap());
                let fields = records.query(&thread_query(&key)).await.unwrap();
                let pending = trim_command(&key, fields, now).unwrap().unwrap();

                if removed {
                    let mut update = Batch::default();
                    update.delete_field(&key, "live-0");
                    assert!(records.commit(update).await.unwrap());
                }
                let expected = usize::from(expired) + usize::from(!removed);
                assert_eq!(records.query::<usize>(&pending).await.unwrap(), expected);
                assert_eq!(records.query::<usize>(&pending).await.unwrap(), 0);
                let remaining: HashMap<String, String> =
                    records.query(&thread_query(&key)).await.unwrap();
                assert_eq!(remaining.len(), MAX_THREADS);
                assert!(!remaining.contains_key("expired"));
                assert_eq!(remaining.contains_key("oldest"), removed);
            }
        }
    }

    #[tokio::test]
    #[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
    async fn stale_trim_preserves_refreshed_and_reformatted_threads() {
        use tunnel_public::store::{Store, StoreTls};
        let url = std::env::var("TUNNEL_CATALOG_REDIS_URL").unwrap();
        let namespace = format!("test-{}", uuid::Uuid::new_v4().simple());
        let records = Records(
            Store::connect(&url, &namespace, StoreTls::default())
                .await
                .unwrap(),
        );
        let now = DateTime::UNIX_EPOCH;
        let old = now - chrono::Duration::hours(25);
        let key = records.activity_key("stale-trim");

        let mut seed = Batch::default();
        for n in 0..MAX_THREADS - 3 {
            let id = format!("live-{n}");
            seed.set_field_owned(&key, &id, raw_state(&id, now));
        }
        for id in ["fresh", "reformatted", "gone", "unchanged"] {
            seed.set_field_owned(&key, id, raw_state(id, old));
        }
        seed.expire(&key, 60);
        assert_eq!(
            records.commit_with_hash_len(seed, &key).await.unwrap(),
            Some(MAX_THREADS + 1)
        );
        let fields = records.query(&thread_query(&key)).await.unwrap();
        let pending = trim_command(&key, fields, now).unwrap().unwrap();

        // A second publisher commits between the old HGETALL and its trim.
        // One value has new activity. Another is byte-different but decodes
        // to exactly the old state. A third was independently removed.
        let fresh = raw_state("fresh", now);
        let reformatted = format!("{}\n", raw_state("reformatted", old));
        let mut update = Batch::default();
        update.set_field(&key, "fresh", &fresh);
        update.set_field(&key, "reformatted", &reformatted);
        update.delete_field(&key, "gone");
        assert!(records.commit(update).await.unwrap());

        assert_eq!(records.query::<usize>(&pending).await.unwrap(), 1);
        assert_eq!(records.query::<usize>(&pending).await.unwrap(), 0);
        let remaining: HashMap<String, String> = records.query(&thread_query(&key)).await.unwrap();
        assert_eq!(remaining.len(), MAX_THREADS - 1);
        assert_eq!(remaining["fresh"], fresh);
        assert_eq!(remaining["reformatted"], reformatted);
        assert!(!remaining.contains_key("gone"));
        assert!(!remaining.contains_key("unchanged"));
        assert_eq!(remaining["live-0"], raw_state("live-0", now));
    }
}
