use std::sync::LazyLock;

use redis::aio::ConnectionManager;

use super::{Loaded, Store, StoreError};

/// Compare every checked document, then run every write.
///
/// `ARGV` is the number of checks, each as key index and expected text
/// (empty for "does not exist"; no document is empty), then the writes, each
/// as argument count, command, key index and arguments.
const APPLY: &str = r"
local at = 2
for _ = 1, tonumber(ARGV[1]) do
  local current = redis.call('GET', KEYS[tonumber(ARGV[at])])
  local expected = ARGV[at + 1]
  if (current or '') ~= expected then return 0 end
  at = at + 2
end
while at <= #ARGV do
  local count = tonumber(ARGV[at])
  local command = {ARGV[at + 1], KEYS[tonumber(ARGV[at + 2])]}
  for offset = 1, count do command[2 + offset] = ARGV[at + 2 + offset] end
  redis.call(unpack(command))
  at = at + 3 + count
end
";

// redis::Script exposes the hash but keeps the source private. Keep the
// same two strings so a miss can run EVAL directly, without SCRIPT LOAD.
struct CommitScript {
    source: String,
    hash: String,
}

impl CommitScript {
    fn new(result: &str) -> Self {
        let source = format!("{APPLY}{result}");
        let hash = redis::Script::new(&source).get_hash().to_owned();
        Self { source, hash }
    }

    fn get_hash(&self) -> &str {
        &self.hash
    }

    #[cold]
    fn eval(&self, cached: redis::Cmd) -> redis::Cmd {
        // The key count, KEYS and ARGV must be byte-identical, including
        // the empty comparison marker and any repeated final count key.
        let mut fields = cached.args_iter().map(|arg| match arg {
            redis::Arg::Simple(bytes) => bytes,
            _ => unreachable!("batch commands never contain cursors"),
        });
        let argc = fields.len();
        let _ = fields.next(); // EVALSHA
        let _ = fields.next(); // hash
        let bytes = 4 + self.source.len() + fields.clone().map(<[u8]>::len).sum::<usize>();
        let mut source = redis::Cmd::with_capacity(argc, bytes);
        source.arg("EVAL").arg(&self.source);
        for field in fields {
            source.arg(field);
        }
        source
    }
}

static COMMIT: LazyLock<CommitScript> = LazyLock::new(|| CommitScript::new("return 1\n"));

// Zero is reserved for a failed comparison. A successful empty hash
// returns one. Pass Redis errors through before adding the offset.
static COMMIT_WITH_HASH_LEN: LazyLock<CommitScript> = LazyLock::new(|| {
    const COUNT: &str = r"local length = redis.pcall('HLEN', KEYS[#KEYS])
if type(length) == 'table' then return length end
return 1 + length
";
    CommitScript::new(COUNT)
});

/// Writes that happen together, or not at all if a document they depend on
/// changed.
#[derive(Clone, Debug, Default)]
pub struct Batch {
    keys: Vec<String>,
    checks: Vec<(usize, String)>,
    writes: Vec<Write>,
}

// Keep command names, counts and integer arguments out of the heap.
// A write owns only the text the caller needs to keep until commit.
#[derive(Clone, Debug)]
struct Write {
    key: usize,
    operation: Operation,
}

#[derive(Clone, Debug)]
enum Operation {
    Set(String),
    SetFor(String, i64),
    Delete,
    SetField(String, String),
    DeleteField(String),
    AddMember(String),
    RemoveMember(String),
    Expire(i64),
}

impl Operation {
    // Redis verb, argument count and upper bound on argument bytes.
    fn layout(&self) -> (&'static str, usize, usize) {
        match self {
            Self::Set(value) => ("SET", 1, value.len()),
            Self::SetFor(value, _) => ("SET", 3, value.len() + 2 + 20),
            Self::Delete => ("DEL", 0, 0),
            Self::SetField(field, value) => ("HSET", 2, field.len() + value.len()),
            Self::DeleteField(field) => ("HDEL", 1, field.len()),
            Self::AddMember(member) => ("SADD", 1, member.len()),
            Self::RemoveMember(member) => ("SREM", 1, member.len()),
            Self::Expire(_) => ("EXPIRE", 1, 20),
        }
    }
}

impl Batch {
    fn index(&mut self, key: &str) -> usize {
        let at = self.keys.iter().position(|known| known == key);
        at.unwrap_or_else(|| {
            self.keys.push(key.to_owned());
            self.keys.len() - 1
        }) + 1
    }

    /// Commit only if `key` still holds what `loaded` was read from.
    pub fn unchanged<T>(&mut self, key: &str, loaded: &Loaded<T>) {
        self.unchanged_raw(key, loaded.raw.clone());
    }

    /// Move the original text from a [`Loaded`] record into a comparison. The
    /// decoded value remains available to the caller.
    pub fn unchanged_raw(&mut self, key: &str, raw: Option<String>) {
        let index = self.index(key);
        self.checks.push((index, raw.unwrap_or_default()));
    }

    /// Commit only if `key` does not exist.
    pub fn absent(&mut self, key: &str) {
        self.unchanged_raw(key, None);
    }

    fn write(&mut self, key: &str, operation: Operation) {
        let key = self.index(key);
        self.writes.push(Write { key, operation });
    }

    pub fn set(&mut self, key: &str, value: &str) {
        self.set_owned(key, value.to_owned());
    }

    pub fn set_owned(&mut self, key: &str, value: String) {
        self.write(key, Operation::Set(value));
    }

    pub fn set_for(&mut self, key: &str, value: &str, seconds: i64) {
        self.set_for_owned(key, value.to_owned(), seconds);
    }

    pub fn set_for_owned(&mut self, key: &str, value: String, seconds: i64) {
        self.write(key, Operation::SetFor(value, seconds.max(1)));
    }

    pub fn delete(&mut self, key: &str) {
        self.write(key, Operation::Delete);
    }

    pub fn set_field(&mut self, key: &str, field: &str, value: &str) {
        self.set_field_owned(key, field, value.to_owned());
    }

    pub fn set_field_owned(&mut self, key: &str, field: &str, value: String) {
        self.write(key, Operation::SetField(field.to_owned(), value));
    }

    pub fn delete_field(&mut self, key: &str, field: &str) {
        self.write(key, Operation::DeleteField(field.to_owned()));
    }

    pub fn add_member(&mut self, key: &str, member: &str) {
        self.write(key, Operation::AddMember(member.to_owned()));
    }

    pub fn remove_member(&mut self, key: &str, member: &str) {
        self.write(key, Operation::RemoveMember(member.to_owned()));
    }

    pub fn expire(&mut self, key: &str, seconds: i64) {
        self.write(key, Operation::Expire(seconds));
    }

    fn prepare(self, script: &'static CommitScript, count: Option<&str>) -> redis::Cmd {
        // The count, if requested, uses the last key. Repeating an earlier
        // key preserves the script's existing one-based indices.
        let extra = count.filter(|key| self.keys.last().map(String::as_str) != Some(*key));
        let keys = self.keys.len() + usize::from(extra.is_some());
        let mut argc = 4 + keys + 2 * self.checks.len();
        // EVALSHA, hash, key count and check count. Reserve at most 20
        // decimal digits per integer, independent of host pointer width.
        let mut bytes = 7 + script.get_hash().len() + 40 + extra.map_or(0, str::len);
        bytes += self.keys.iter().map(String::len).sum::<usize>();
        bytes += self
            .checks
            .iter()
            .map(|(_, text)| 20 + text.len())
            .sum::<usize>();
        for write in &self.writes {
            let (command, n, len) = write.operation.layout();
            argc += 3 + n;
            bytes += 1 + command.len() + 20 + len;
        }

        // Write directly into the two contiguous command buffers, without
        // a per-argument Vec or a second copy of each document.
        let mut call = redis::Cmd::with_capacity(argc, bytes);
        call.arg("EVALSHA").arg(script.get_hash()).arg(keys);
        for key in self.keys {
            call.arg(key);
        }
        if let Some(key) = extra {
            call.arg(key);
        }
        call.arg(self.checks.len());
        for (index, expected) in self.checks {
            call.arg(index).arg(expected);
        }
        for write in self.writes {
            let (command, n, _) = write.operation.layout();
            call.arg(n).arg(command).arg(write.key);
            match write.operation {
                Operation::Delete => {}
                Operation::Set(value)
                | Operation::DeleteField(value)
                | Operation::AddMember(value)
                | Operation::RemoveMember(value) => {
                    call.arg(value);
                }
                Operation::SetField(field, value) => {
                    call.arg(field).arg(value);
                }
                Operation::Expire(seconds) => {
                    call.arg(seconds);
                }
                Operation::SetFor(value, seconds) => {
                    call.arg(value).arg("EX").arg(seconds);
                }
            }
        }
        call
    }

    async fn execute(
        self,
        connection: &mut impl redis::aio::ConnectionLike,
        script: &'static CommitScript,
        count: Option<&str>,
    ) -> Result<usize, StoreError> {
        let call = self.prepare(script, count);
        // Only a top-level NOSCRIPT proves that no write ran. query_async
        // recursively extracts nested errors, so inspect the outer reply first.
        let error = match connection.req_packed_command(&call).await {
            Ok(redis::Value::ServerError(error)) => error.into(),
            Err(error) => error,
            Ok(value) => {
                return Ok(redis::from_redis_value(value.extract_error()?)
                    .map_err(redis::RedisError::from)?);
            }
        };
        if error.kind() != redis::ErrorKind::Server(redis::ServerErrorKind::NoScript) {
            return Err(error.into());
        }
        // A lost reply may already represent a write. Never repeat EVAL.
        Ok(script.eval(call).query_async(connection).await?)
    }

    pub async fn run(self, connection: &mut ConnectionManager) -> Result<bool, StoreError> {
        Ok(self.execute(connection, &COMMIT, None).await? == 1)
    }
}

impl Store {
    /// Return the hash length after all the writes, or None on a comparison
    /// failure. If the length lookup fails, the writes have already happened.
    pub async fn commit_with_hash_len(
        &self,
        batch: Batch,
        key: &str,
    ) -> Result<Option<usize>, StoreError> {
        let result = batch
            .execute(
                &mut self.connection.clone(),
                &COMMIT_WITH_HASH_LEN,
                Some(key),
            )
            .await?;
        Ok(result.checked_sub(1))
    }
}

#[cfg(test)]
mod fallback_tests {
    use super::*;
    use redis::{RedisFuture, RedisResult, Value, parse_redis_value as reply};
    use std::{collections::VecDeque, future::ready, io};

    #[derive(Default)]
    struct Wire {
        replies: VecDeque<RedisResult<Value>>,
        sent: Vec<Vec<Vec<u8>>>,
    }

    impl redis::aio::ConnectionLike for Wire {
        fn req_packed_command<'a>(&'a mut self, cmd: &'a redis::Cmd) -> RedisFuture<'a, Value> {
            self.sent.push(
                cmd.args_iter()
                    .map(|arg| match arg {
                        redis::Arg::Simple(bytes) => bytes.to_vec(),
                        _ => panic!("unexpected cursor"),
                    })
                    .collect(),
            );
            Box::pin(ready(self.replies.pop_front().expect("unexpected command")))
        }

        fn req_packed_commands<'a>(
            &'a mut self,
            _: &'a redis::Pipeline,
            _: usize,
            _: usize,
        ) -> RedisFuture<'a, Vec<Value>> {
            panic!("a script must run only once")
        }

        fn get_db(&self) -> i64 {
            0
        }
    }

    #[tokio::test]
    async fn one_miss_reuses_the_exact_arguments_and_leaves_later_calls_on_hashes() {
        for (script, count) in [(&*COMMIT, None), (&*COMMIT_WITH_HASH_LEN, Some("hash"))] {
            let mut batch = Batch::default();
            batch.absent("marker");
            batch.set_field("hash", "f\0", "v\r\n");
            batch.set_for("marker", "", 30);
            let mut wire = Wire::default();
            wire.replies.extend([
                reply(b"-NOSCRIPT missing\r\n"),
                reply(b":1\r\n"),
                reply(b":0\r\n"),
                reply(b":1\r\n"),
            ]);
            for n in [1, 0, 1] {
                assert_eq!(
                    batch
                        .clone()
                        .execute(&mut wire, script, count)
                        .await
                        .unwrap(),
                    n
                );
            }
            let [hash, eval, conflict, hit] = wire.sent.as_slice() else {
                panic!("unexpected command count")
            };
            assert_eq!(hash[0].as_slice(), b"EVALSHA");
            assert_eq!(
                hash[1].as_slice(),
                redis::Script::new(&script.source).get_hash().as_bytes()
            );
            assert_eq!(eval[0].as_slice(), b"EVAL");
            assert_eq!(eval[1].as_slice(), script.source.as_bytes());
            assert_eq!(hash[2..], eval[2..]);
            assert_eq!(conflict, hash);
            assert_eq!(hit, hash);
        }
    }

    #[tokio::test]
    async fn no_replay_for_nested_errors_rejections_lost_replies_or_a_second_miss() {
        const MISS: &[u8] = b"-NOSCRIPT missing\r\n";
        for (script, count) in [(&*COMMIT, None), (&*COMMIT_WITH_HASH_LEN, Some("hash"))] {
            for after_miss in [false, true] {
                for failure in [
                    reply(b"-ERR NOSCRIPT is only text\r\n"),
                    reply(b"-WRONGTYPE wrong key\r\n"),
                    reply(b"*1\r\n-NOSCRIPT nested\r\n"),
                    reply(b"+invalid-count\r\n"),
                    Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
                    Err(io::Error::from(io::ErrorKind::TimedOut).into()),
                ] {
                    let mut wire = Wire::default();
                    if after_miss {
                        wire.replies
                            .push_back(reply(MISS).and_then(Value::extract_error));
                    }
                    wire.replies.push_back(failure);
                    assert!(
                        Batch::default()
                            .execute(&mut wire, script, count)
                            .await
                            .is_err()
                    );
                    assert_eq!(wire.sent.len(), 1 + usize::from(after_miss));
                }
            }
            let mut wire = Wire::default();
            wire.replies.extend([reply(MISS), reply(MISS)]);
            assert!(
                Batch::default()
                    .execute(&mut wire, script, count)
                    .await
                    .is_err()
            );
            assert_eq!(wire.sent.len(), 2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::StoreTls;

    #[test]
    fn moved_comparisons_retain_original_storage_and_exact_script_bytes() {
        let source = Loaded {
            value: Some(7_u32),
            raw: Some("  7 \n".to_owned()),
        };
        let mut borrowed = Batch::default();
        borrowed.unchanged("left", &source);
        borrowed.absent("right");
        let address = source.raw.as_ref().unwrap().as_ptr();
        let mut moved = Batch::default();
        moved.unchanged_raw("left", source.raw);
        moved.unchanged_raw("right", None);
        assert_eq!(source.value, Some(7));
        assert_eq!(moved.checks[0].1.as_ptr(), address);
        assert_eq!(moved.checks[0].1, "  7 \n");
        assert_eq!(
            moved.prepare(&COMMIT, None).get_packed_command(),
            borrowed.prepare(&COMMIT, None).get_packed_command()
        );
    }

    #[test]
    fn packed_script_preserves_argument_counts_indices_and_integer_rules() {
        let mut batch = Batch::default();
        batch.absent("document");
        batch.set_owned("document", "v\0\r\n".to_owned());
        batch.set_for_owned("expiring", String::new(), -2);
        batch.set_field_owned("hash", "field", "é".to_owned());
        batch.delete_field("hash", "field");
        batch.add_member("set", "member");
        batch.remove_member("set", "member");
        batch.expire("set", i64::MIN);
        batch.delete("document");

        // The count key is appended, leaving every previous key index intact.
        let mut expected = redis::cmd("EVALSHA");
        expected.arg(COMMIT_WITH_HASH_LEN.get_hash());
        expected.arg(&["5", "document", "expiring", "hash", "set", "hash"]);
        expected.arg(&["1", "1", ""]);
        expected.arg(&["1", "SET", "1", "v\0\r\n"]);
        expected.arg(&["3", "SET", "2", "", "EX", "1"]);
        expected.arg(&["2", "HSET", "3", "field", "é"]);
        expected.arg(&["1", "HDEL", "3", "field"]);
        expected.arg(&["1", "SADD", "4", "member"]);
        expected.arg(&["1", "SREM", "4", "member"]);
        expected.arg(&["1", "EXPIRE", "4", "-9223372036854775808"]);
        expected.arg(&["0", "DEL", "1"]);
        assert_eq!(
            batch
                .prepare(&COMMIT_WITH_HASH_LEN, Some("hash"))
                .get_packed_command(),
            expected.get_packed_command()
        );
    }

    #[tokio::test]
    #[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
    async fn hash_length_follows_all_writes_and_distinguishes_zero_from_conflict() {
        let url = std::env::var("TUNNEL_CATALOG_REDIS_URL").unwrap();
        let namespace = format!("test-{}", uuid::Uuid::new_v4().simple());
        let store = Store::connect(&url, &namespace, StoreTls::default())
            .await
            .unwrap();
        let hash = store.singleton("items");
        let marker = store.singleton("marker");

        let mut write = Batch::default();
        write.set_field(&hash, "field", "value");
        write.expire(&hash, 60);
        write.absent(&marker);
        write.set_for(&marker, "set", 60);
        assert_eq!(
            store.commit_with_hash_len(write, &hash).await.unwrap(),
            Some(1)
        );
        let ttl: i64 = store.query(redis::cmd("TTL").arg(&hash)).await.unwrap();
        assert!((1..=60).contains(&ttl));

        // A rejected batch does not try HLEN, even on a non-hash key.
        let mut conflict = Batch::default();
        conflict.absent(&marker);
        conflict.delete_field(&hash, "field");
        assert_eq!(
            store.commit_with_hash_len(conflict, &marker).await.unwrap(),
            None
        );
        assert_eq!(
            store
                .commit_with_hash_len(Batch::default(), &hash)
                .await
                .unwrap(),
            Some(1)
        );

        let mut remove = Batch::default();
        remove.delete_field(&hash, "field");
        remove.expire(&hash, 60);
        assert_eq!(
            store.commit_with_hash_len(remove, &hash).await.unwrap(),
            Some(0)
        );

        let mut expire = Batch::default();
        expire.set_field(&hash, "field", "value");
        expire.expire(&hash, 0);
        assert_eq!(
            store.commit_with_hash_len(expire, &hash).await.unwrap(),
            Some(0)
        );

        // A failed count has the same error code as a direct HLEN and
        // cannot roll back a write that preceded it.
        let mut wrong_type = Batch::default();
        wrong_type.set_for(&hash, "text", 60);
        let counted = store.commit_with_hash_len(wrong_type, &hash).await;
        let direct = store.query::<usize>(redis::cmd("HLEN").arg(&hash)).await;
        let (Err(StoreError::Redis(counted)), Err(StoreError::Redis(direct))) = (counted, direct)
        else {
            panic!("both counts must fail on a string");
        };
        assert_eq!(counted.kind(), direct.kind());
        assert_eq!(counted.code(), direct.code());
        assert_eq!(counted.code(), Some("WRONGTYPE"));

        // Ordinary commits still accept zero-argument writes.
        let mut clear = Batch::default();
        clear.delete(&marker);
        assert!(store.commit(clear).await.unwrap());
    }
}
