//! The records of one tenant, written down for another Redis.
//!
//! By kind and not as Redis dumps them, so that the two may be of different
//! versions and only ordinary commands are used.

use std::collections::{BTreeMap, BTreeSet};

use chrono::Utc;
use serde::{Deserialize, Serialize};

use super::{Store, StoreError};

/// One key of a tenant.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Copied {
    /// Without the prefix, which is another one elsewhere.
    name: String,
    /// Milliseconds since 1970.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_at: Option<i64>,
    #[serde(flatten)]
    value: Value,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Value {
    Text(String),
    List(Vec<String>),
    Set(BTreeSet<String>),
    Map(BTreeMap<String, String>),
}

impl Store {
    /// Everything of a store made by [`Self::of_tenant`].  Nothing may write
    /// there meanwhile.
    ///
    /// # Errors
    /// Redis, or a record of a kind this version does not know.
    pub async fn copy(&self) -> Result<Vec<Copied>, StoreError> {
        // A scan may find a key twice.
        let mut names = BTreeSet::new();
        self.scan(&format!("{}*", self.prefix), async |keys| {
            names.extend(
                keys.iter()
                    .filter_map(|key| key.strip_prefix(&self.prefix))
                    .map(str::to_owned),
            );
            Ok(())
        })
        .await?;
        let mut copied = Vec::with_capacity(names.len());
        for name in names {
            let key = self.singleton(&name);
            let left: i64 = self.query(redis::cmd("PTTL").arg(&key)).await?;
            let kind: String = self.query(redis::cmd("TYPE").arg(&key)).await?;
            let value = match kind.as_str() {
                "string" => match self.query(redis::cmd("GET").arg(&key)).await? {
                    Some(text) => Value::Text(text),
                    None => continue,
                },
                "list" => Value::List(
                    self.query(redis::cmd("LRANGE").arg(&key).arg(0).arg(-1))
                        .await?,
                ),
                "set" => Value::Set(self.query(redis::cmd("SMEMBERS").arg(&key)).await?),
                "hash" => Value::Map(self.query(redis::cmd("HGETALL").arg(&key)).await?),
                // It ran out just now.
                "none" => continue,
                _ => return Err(StoreError::Corrupt("tenant's")),
            };
            copied.push(Copied {
                name,
                expires_at: (left >= 0).then(|| Utc::now().timestamp_millis() + left),
                value,
            });
        }
        Ok(copied)
    }

    /// Write down here what [`Self::copy`] read elsewhere.  What was under the
    /// same keys is gone.
    ///
    /// # Errors
    /// Redis.  It can be repeated then.
    pub async fn paste(&self, copied: &[Copied]) -> Result<(), StoreError> {
        for one in copied {
            let key = self.singleton(&one.name);
            let (command, parts): (_, Vec<&str>) = match &one.value {
                Value::Text(text) => ("SET", vec![text]),
                Value::List(items) => ("RPUSH", items.iter().map(String::as_str).collect()),
                Value::Set(items) => ("SADD", items.iter().map(String::as_str).collect()),
                Value::Map(fields) => (
                    "HSET",
                    fields
                        .iter()
                        .flat_map(|(name, value)| [name.as_str(), value.as_str()])
                        .collect(),
                ),
            };
            let mut change = redis::pipe();
            change.atomic().cmd("DEL").arg(&key).ignore();
            if !parts.is_empty() {
                change.cmd(command).arg(&key).arg(&parts).ignore();
                if let Some(at) = one.expires_at {
                    change.cmd("PEXPIREAT").arg(&key).arg(at).ignore();
                }
            }
            let _: () = change
                .query_async(&mut self.connection.clone())
                .await
                .map_err(StoreError::Redis)?;
        }
        Ok(())
    }
}
