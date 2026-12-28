//! Final validation for the explicit offline fleet recovery profile.
//!
//! Some Redis versions search the current connection's watch list for every
//! WATCH argument. Watching hundreds of thousands of keys on one connection
//! becomes quadratic, even if the commands are pipelined. Keep WATCH on the
//! generation, fixed roots and expiring records. For persistent keys, compare
//! the exact, validated fields and membership inside the same script that
//! would activate the incarnation. This also catches edits outside the writer
//! API that do not advance the generation. A separate command in MULTI would
//! not suffice, since a failed comparison would not stop the next command.

use std::time::Duration;

use redis::{Cmd, FromRedisValue, aio::MultiplexedConnection};

use super::recovery_scanner::{MAX_SCAN_BATCH_BYTES, MAX_SCAN_BATCH_KEYS};
use super::recovery_schema::{
    MAX_RECOVERY_SNAPSHOT_VALUE_BYTES, ObservedRedisKey, ObservedRedisValue,
};
use crate::CatalogError;

/// Activation prepends incarnation, tenants, run, generation and both
/// restart keys before the per-observation comparisons.
pub(super) const ACTIVATION_KEYS: usize = 6;

/// Applies only to the last offline transaction. Ordinary reads and all
/// online lanes retain their normal, shorter operation deadline.
pub(super) const FINAL_CHECK_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CHECK_BYTES: usize = 384 * 1024 * 1024;

/// Share the initial scan's limits with both final transactions. Redis can
/// return more keys than COUNT requested, so bound each raw page before
/// accepting it or advancing the cursor.
pub(super) fn check_script() -> String {
    format!(
        "local page_keys = {MAX_SCAN_BATCH_KEYS}\n\
         local page_bytes = {MAX_SCAN_BATCH_BYTES}\n\
         local key_bytes = {MAX_RECOVERY_SNAPSHOT_VALUE_BYTES}\n{CHECK}"
    )
}

// The protocol sends one key and one bounded argument per observed key.
// Hash fields and set members are unique by schema validation. Cardinality
// plus an exact match for every expected entry proves equality independent
// of Redis iteration order. Never return field values as diagnostics.
const CHECK: &str = r#"
local function fleet_unchanged(key_offset, arg_offset)
  local expected = #KEYS - key_offset
  if #ARGV - arg_offset ~= expected then return false end
  for n = 1, expected do
    local key = KEYS[key_offset + n]
    local row = ARGV[arg_offset + n]
    local tag = string.sub(row, 1, 1)
    local ttl = redis.call('PTTL', key)
    if tag == 'w' then
      if ttl < 0 then return false end
    else
      if ttl ~= -1 then return false end
      local kind = redis.call('TYPE', key).ok
      if tag == 's' then
        if kind ~= 'string' or redis.call('GET', key) ~= string.sub(row, 2) then return false end
      elseif tag == 'h' then
        if kind ~= 'hash' then return false end
        local fields = cjson.decode(string.sub(row, 2))
        if redis.call('HLEN', key) ~= #fields then return false end
        for _, pair in ipairs(fields) do
          if redis.call('HGET', key, pair[1]) ~= pair[2] then return false end
        end
      elseif tag == 'm' then
        if kind ~= 'set' then return false end
        local members = cjson.decode(string.sub(row, 2))
        if redis.call('SCARD', key) ~= #members then return false end
        for _, member in ipairs(members) do
          if redis.call('SISMEMBER', key, member) ~= 1 then return false end
        end
      else
        return false
      end
    end
  end
  -- Every observed key exists. A complete scan must return at least those
  -- keys. An extra key or a SCAN duplicate conservatively forces a retry.
  local count, cursor = 0, '0'
  repeat
    local page = redis.call('SCAN', cursor, 'MATCH', ARGV[1] .. '*', 'COUNT', page_keys / 2)
    if #page[2] > page_keys then return false end
    count = count + #page[2]
    if count > expected then return false end
    local bytes = 0
    for _, key in ipairs(page[2]) do
      if #key == 0 or #key > key_bytes then return false end
      bytes = bytes + #key
      if bytes > page_bytes then return false end
    end
    cursor = page[1]
  until cursor == '0'
  return count == expected
end
"#;

/// Private to a single recovery attempt. Never persisted or logged.
pub(super) struct FleetCheck {
    entries: Vec<(String, Vec<u8>)>,
}

impl FleetCheck {
    pub(super) fn new(observed: Vec<ObservedRedisKey>) -> Result<Self, CatalogError> {
        Self::with_budget(observed, MAX_CHECK_BYTES)
    }

    fn with_budget(
        observed: Vec<ObservedRedisKey>,
        mut remaining: usize,
    ) -> Result<Self, CatalogError> {
        let mut entries = Vec::with_capacity(observed.len());
        for item in observed {
            let row = if item.ttl_ms >= 0 {
                // These were individually watched before reading their values.
                vec![b'w']
            } else {
                encode(item.value)?
            };
            remaining = remaining
                .checked_sub(item.key.len())
                .and_then(|n| n.checked_sub(row.len()))
                .ok_or(CatalogError::Conflict("fleet recovery comparison bound"))?;
            entries.push((item.key, row));
        }
        Ok(Self { entries })
    }

    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(super) fn keys(&self, command: &mut Cmd) {
        for (key, _) in &self.entries {
            command.arg(key);
        }
    }

    pub(super) fn values(&self, command: &mut Cmd) {
        for (_, value) in &self.entries {
            command.arg(value.as_slice());
        }
    }

    pub(super) async fn probe(
        self,
        connection: &mut MultiplexedConnection,
        prefix: &str,
    ) -> Result<bool, CatalogError> {
        let mut command = redis::cmd("EVAL");
        command
            .arg(format!(
                "{}\nreturn fleet_unchanged(0, 1) and 1 or 0",
                check_script()
            ))
            .arg(self.len());
        self.keys(&mut command);
        command.arg(prefix);
        self.values(&mut command);
        drop(self);
        let mut pipeline = redis::pipe();
        pipeline.atomic().add_command(command);
        let response: Option<(i64,)> = final_transaction(connection, pipeline).await?;
        Ok(response == Some((1,)))
    }
}

fn encode(value: ObservedRedisValue) -> Result<Vec<u8>, CatalogError> {
    let mut row = Vec::new();
    match value {
        ObservedRedisValue::String(value) => {
            row.push(b's');
            row.extend_from_slice(value.as_bytes());
        }
        ObservedRedisValue::Hash(fields) => {
            row.push(b'h');
            serde_json::to_writer(&mut row, &fields).map_err(|_| encoding_error())?;
        }
        ObservedRedisValue::Set(members) => {
            row.push(b'm');
            serde_json::to_writer(&mut row, &members).map_err(|_| encoding_error())?;
        }
        ObservedRedisValue::Zset(_) => return Err(encoding_error()),
    }
    Ok(row)
}

fn encoding_error() -> CatalogError {
    CatalogError::Serialization("invalid fleet recovery comparison".into())
}

pub(super) async fn final_transaction<T: FromRedisValue>(
    connection: &mut MultiplexedConnection,
    pipeline: redis::Pipeline,
) -> Result<T, CatalogError> {
    tokio::time::timeout(FINAL_CHECK_TIMEOUT, pipeline.query_async(connection))
        .await
        .map_err(|_| super::redis_timeout())?
        .map_err(CatalogError::Database)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redis::recovery_schema::ObservedRedisType;

    #[test]
    fn comparison_budget_includes_keys_tags_and_encoded_fields() {
        let observed = vec![
            ObservedRedisKey::string("k", -1, "x"),
            ObservedRedisKey::hash("h", -1, vec![("q".into(), "\"".into())]),
            ObservedRedisKey::set("m", -1, vec!["a\nb".into()]),
            ObservedRedisKey::string("w", 100, "watched"),
        ];
        let expected = ["sx", r#"h[["q","\""]]"#, r#"m["a\nb"]"#, "w"];
        let size: usize = expected.iter().map(|row| 1 + row.len()).sum();
        let exact = FleetCheck::with_budget(observed.clone(), size).unwrap();
        assert_eq!(exact.len(), 4);
        for ((_, row), wanted) in exact.entries.iter().zip(expected) {
            assert_eq!(row.as_slice(), wanted.as_bytes());
        }
        assert!(matches!(
            FleetCheck::with_budget(observed, size - 1),
            Err(CatalogError::Conflict("fleet recovery comparison bound"))
        ));
        // A sorted set is only permitted as a watched ephemeral record.
        let mut record = ObservedRedisKey {
            key: "z".into(),
            redis_type: ObservedRedisType::Zset,
            ttl_ms: -1,
            value: ObservedRedisValue::Zset(vec![("a".into(), "0".into())]),
        };
        assert!(FleetCheck::new(vec![record.clone()]).is_err());
        record.ttl_ms = 1;
        assert_eq!(FleetCheck::new(vec![record]).unwrap().entries[0].1, b"w");
    }

    async fn write(connection: &mut MultiplexedConnection, name: &str, args: &[&str]) {
        redis::cmd(name)
            .arg(args)
            .query_async::<redis::Value>(connection)
            .await
            .unwrap();
    }

    // Exercise exactly the key and argument offsets used for activation
    // without writing an actual deployment binding.
    async fn activation_matches(
        connection: &mut MultiplexedConnection,
        prefix: &str,
        check: &FleetCheck,
    ) -> bool {
        let mut command = redis::cmd("EVAL");
        command
            .arg(format!(
                "{}\nreturn fleet_unchanged({ACTIVATION_KEYS}, 6) and 1 or 0",
                check_script()
            ))
            .arg(ACTIVATION_KEYS + check.len());
        for _ in 0..ACTIVATION_KEYS {
            command.arg(prefix);
        }
        check.keys(&mut command);
        command.arg(prefix);
        for _ in 0..5 {
            command.arg("reserved");
        }
        check.values(&mut command);
        command.query_async::<i64>(connection).await.unwrap() == 1
    }

    #[tokio::test]
    #[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
    async fn fleet_probe_and_activation_compare_exact_values_ttls_and_key_counts() {
        let url = std::env::var("TUNNEL_CATALOG_REDIS_URL").unwrap();
        let mut conn = redis::Client::open(url)
            .unwrap()
            .get_multiplexed_async_connection()
            .await
            .unwrap();
        let prefix = format!("tunnel-catalog:test-compare-{}:", uuid::Uuid::new_v4());
        let [s, h, m, w, extra] =
            ["s", "h", "m", "w", "extra"].map(|part| format!("{prefix}{part}"));
        let observed = vec![
            ObservedRedisKey::string(&s, -1, "first"),
            ObservedRedisKey::hash(
                &h,
                -1,
                vec![("one".into(), "line\n2".into()), ("two".into(), "ß".into())],
            ),
            ObservedRedisKey::set(&m, -1, vec!["left".into(), "right".into()]),
            ObservedRedisKey::string(&w, 60_000, "watch"),
        ];
        let check = FleetCheck::new(observed.clone()).unwrap();
        write(&mut conn, "SET", &[&s, "first"]).await;
        write(&mut conn, "HSET", &[&h, "two", "ß", "one", "line\n2"]).await;
        write(&mut conn, "SADD", &[&m, "right", "left"]).await;
        write(&mut conn, "SET", &[&w, "watch", "PX", "60000"]).await;
        assert!(activation_matches(&mut conn, &prefix, &check).await);
        assert!(
            FleetCheck::new(observed.clone())
                .unwrap()
                .probe(&mut conn, &prefix)
                .await
                .unwrap()
        );

        write(&mut conn, "HSET", &[&h, "two", "ss"]).await;
        assert!(!activation_matches(&mut conn, &prefix, &check).await);
        write(&mut conn, "HSET", &[&h, "two", "ß", "extra", "field"]).await;
        assert!(!activation_matches(&mut conn, &prefix, &check).await);
        write(&mut conn, "HDEL", &[&h, "extra"]).await;
        write(&mut conn, "SREM", &[&m, "right"]).await;
        write(&mut conn, "SADD", &[&m, "other"]).await;
        assert!(!activation_matches(&mut conn, &prefix, &check).await);
        write(&mut conn, "SADD", &[&m, "right"]).await;
        assert!(!activation_matches(&mut conn, &prefix, &check).await);
        write(&mut conn, "SREM", &[&m, "other"]).await;
        write(&mut conn, "PEXPIRE", &[&s, "60000"]).await;
        assert!(!activation_matches(&mut conn, &prefix, &check).await);
        write(&mut conn, "PERSIST", &[&s]).await;
        write(&mut conn, "PERSIST", &[&w]).await;
        assert!(!activation_matches(&mut conn, &prefix, &check).await);
        write(&mut conn, "PEXPIRE", &[&w, "60000"]).await;
        assert!(activation_matches(&mut conn, &prefix, &check).await);
        write(&mut conn, "SET", &[&extra, "new"]).await;
        assert!(!activation_matches(&mut conn, &prefix, &check).await);
        write(&mut conn, "DEL", &[&extra]).await;
        write(&mut conn, "WATCH", &[&w]).await;
        write(&mut conn, "SET", &[&w, "changed", "PX", "60000"]).await;
        assert!(
            !FleetCheck::new(observed.clone())
                .unwrap()
                .probe(&mut conn, &prefix)
                .await
                .unwrap()
        );
        write(&mut conn, "SET", &[&s, "other"]).await;
        assert!(
            !FleetCheck::new(observed)
                .unwrap()
                .probe(&mut conn, &prefix)
                .await
                .unwrap()
        );
        write(&mut conn, "DEL", &[&s, &h, &m, &w]).await;
    }
}
