use std::sync::LazyLock;

use redis::aio::ConnectionManager;

use super::{Loaded, StoreError};

/// Compare every checked document, then run every write.
///
/// `ARGV` is the number of checks, each as key index and expected text
/// (empty for "does not exist"; no document is empty), then the writes, each
/// as argument count, command, key index and arguments.
static COMMIT: LazyLock<redis::Script> = LazyLock::new(|| {
    redis::Script::new(
        r"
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
return 1
",
    )
});

/// Writes that happen together, or not at all if a document they depend on
/// changed.
#[derive(Clone, Debug, Default)]
pub struct Batch {
    keys: Vec<String>,
    checks: Vec<(usize, String)>,
    writes: Vec<Vec<String>>,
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
        let index = self.index(key);
        self.checks
            .push((index, loaded.raw.clone().unwrap_or_default()));
    }

    /// Commit only if `key` does not exist.
    pub fn absent(&mut self, key: &str) {
        let index = self.index(key);
        self.checks.push((index, String::new()));
    }

    fn write(&mut self, command: &str, key: &str, args: &[&str]) {
        let index = self.index(key);
        let mut write = vec![
            args.len().to_string(),
            command.to_owned(),
            index.to_string(),
        ];
        write.extend(args.iter().map(|arg| (*arg).to_owned()));
        self.writes.push(write);
    }

    pub fn set(&mut self, key: &str, value: &str) {
        self.write("SET", key, &[value]);
    }

    pub fn set_for(&mut self, key: &str, value: &str, seconds: i64) {
        self.write("SET", key, &[value, "EX", &seconds.max(1).to_string()]);
    }

    pub fn delete(&mut self, key: &str) {
        self.write("DEL", key, &[]);
    }

    pub fn set_field(&mut self, key: &str, field: &str, value: &str) {
        self.write("HSET", key, &[field, value]);
    }

    pub fn delete_field(&mut self, key: &str, field: &str) {
        self.write("HDEL", key, &[field]);
    }

    pub fn add_member(&mut self, key: &str, member: &str) {
        self.write("SADD", key, &[member]);
    }

    pub fn remove_member(&mut self, key: &str, member: &str) {
        self.write("SREM", key, &[member]);
    }

    pub fn expire(&mut self, key: &str, seconds: i64) {
        self.write("EXPIRE", key, &[&seconds.to_string()]);
    }

    pub async fn run(self, connection: &mut ConnectionManager) -> Result<bool, StoreError> {
        let mut call = COMMIT.prepare_invoke();
        for key in &self.keys {
            call.key(key);
        }
        call.arg(self.checks.len());
        for (index, expected) in &self.checks {
            call.arg(index).arg(expected);
        }
        for part in self.writes.iter().flatten() {
            call.arg(part);
        }
        let done: i64 = call.invoke_async(connection).await?;
        Ok(done == 1)
    }
}
