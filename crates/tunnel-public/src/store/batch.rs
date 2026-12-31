use std::sync::LazyLock;

use redis_transport::{Decode, PreparedScript};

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

static COMMIT: LazyLock<PreparedScript> =
    LazyLock::new(|| PreparedScript::new(format!("{APPLY}return 1\n")));

// Zero is reserved for a failed comparison. A successful empty hash
// returns one. Pass Redis errors through before adding the offset.
static COMMIT_WITH_HASH_LEN: LazyLock<PreparedScript> = LazyLock::new(|| {
    const COUNT: &str = r"local length = redis.pcall('HLEN', KEYS[#KEYS])
if type(length) == 'table' then return length end
return 1 + length
";
    PreparedScript::new(format!("{APPLY}{COUNT}"))
});

/// Writes that happen together, or not at all if a document they depend on
/// changed.
#[derive(Clone, Debug, Default)]
pub struct Batch {
    keys: Vec<String>,
    checks: Vec<(usize, String)>,
    writes: Vec<Write>,
}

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
    fn layout(&self) -> (&'static str, usize) {
        match self {
            Self::Set(_) => ("SET", 1),
            Self::SetFor(_, _) => ("SET", 3),
            Self::Delete => ("DEL", 0),
            Self::SetField(_, _) => ("HSET", 2),
            Self::DeleteField(_) => ("HDEL", 1),
            Self::AddMember(_) => ("SADD", 1),
            Self::RemoveMember(_) => ("SREM", 1),
            Self::Expire(_) => ("EXPIRE", 1),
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

    fn prepare(self, count: Option<&str>) -> (Vec<String>, Vec<String>) {
        // The count, if requested, uses the last key. Repeating an earlier
        // key preserves the script's existing one-based indices.
        let extra = count.filter(|key| self.keys.last().map(String::as_str) != Some(*key));
        let mut keys = self.keys;
        if let Some(key) = extra {
            keys.push(key.to_owned());
        }

        let mut arguments = Vec::with_capacity(
            1 + 2 * self.checks.len()
                + self
                    .writes
                    .iter()
                    .map(|write| 3 + write.operation.layout().1)
                    .sum::<usize>(),
        );
        arguments.push(self.checks.len().to_string());
        for (index, expected) in self.checks {
            arguments.push(index.to_string());
            arguments.push(expected);
        }
        for write in self.writes {
            let (command, count) = write.operation.layout();
            arguments.push(count.to_string());
            arguments.push(command.to_owned());
            arguments.push(write.key.to_string());
            match write.operation {
                Operation::Delete => {}
                Operation::Set(value)
                | Operation::DeleteField(value)
                | Operation::AddMember(value)
                | Operation::RemoveMember(value) => arguments.push(value),
                Operation::SetField(field, value) => {
                    arguments.push(field);
                    arguments.push(value);
                }
                Operation::Expire(seconds) => arguments.push(seconds.to_string()),
                Operation::SetFor(value, seconds) => {
                    arguments.push(value);
                    arguments.push("EX".to_owned());
                    arguments.push(seconds.to_string());
                }
            }
        }
        (keys, arguments)
    }

    async fn execute(
        self,
        store: &Store,
        script: &PreparedScript,
        count: Option<&str>,
    ) -> Result<usize, StoreError> {
        let (keys, arguments) = self.prepare(count);
        let reply = store.run_script(script, &keys, &arguments).await?;
        usize::decode(reply.value()).map_err(StoreError::Redis)
    }

    pub async fn run(self, store: &Store) -> Result<bool, StoreError> {
        Ok(self.execute(store, &COMMIT, None).await? == 1)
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
            .execute(self, &COMMIT_WITH_HASH_LEN, Some(key))
            .await?;
        Ok(result.checked_sub(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moved_comparisons_retain_original_storage() {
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
        assert_eq!(moved.prepare(None), borrowed.prepare(None));
    }

    #[test]
    fn script_arguments_preserve_counts_indices_and_integer_rules() {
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

        let (keys, arguments) = batch.prepare(Some("hash"));
        assert_eq!(keys, ["document", "expiring", "hash", "set", "hash"]);
        assert_eq!(
            arguments,
            [
                "1",
                "1",
                "",
                "1",
                "SET",
                "1",
                "v\0\r\n",
                "3",
                "SET",
                "2",
                "",
                "EX",
                "1",
                "2",
                "HSET",
                "3",
                "field",
                "é",
                "1",
                "HDEL",
                "3",
                "field",
                "1",
                "SADD",
                "4",
                "member",
                "1",
                "SREM",
                "4",
                "member",
                "1",
                "EXPIRE",
                "4",
                "-9223372036854775808",
                "0",
                "DEL",
                "1"
            ]
        );
        assert!(COMMIT.as_script().paired());
        assert!(COMMIT_WITH_HASH_LEN.as_script().paired());
    }

    #[tokio::test]
    #[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
    async fn hash_length_follows_all_writes_and_distinguishes_zero_from_conflict() {
        use crate::store::StoreTls;
        use redis_transport::Request;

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
        let ttl: i64 = store
            .query_read(Request::new("TTL").arg(&hash))
            .await
            .unwrap();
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

        // A failed count happens after any preceding write and preserves the
        // server error's stable type and code.
        let mut wrong_type = Batch::default();
        wrong_type.set_for(&hash, "text", 60);
        let counted = store.commit_with_hash_len(wrong_type, &hash).await;
        let direct = store
            .query_read::<usize>(Request::new("HLEN").arg(&hash))
            .await;
        let (Err(StoreError::Redis(counted)), Err(StoreError::Redis(direct))) = (counted, direct)
        else {
            panic!("both counts must fail on a string");
        };
        assert_eq!(counted.sent(), redis_transport::Sent::Answered);
        assert_eq!(counted.sent(), direct.sent());
        assert_eq!(
            counted.server().and_then(|error| error.code()),
            Some("WRONGTYPE")
        );
        assert_eq!(
            counted.server().and_then(|error| error.code()),
            direct.server().and_then(|error| error.code())
        );

        // Ordinary commits still accept zero-argument writes.
        let mut clear = Batch::default();
        clear.delete(&marker);
        assert!(store.commit(clear).await.unwrap());
    }
}
