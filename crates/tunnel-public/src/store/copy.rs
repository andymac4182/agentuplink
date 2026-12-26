//! The records of one tenant, written down for another Redis.
//!
//! By kind and not as Redis dumps them, so that the two may be of different
//! versions and only ordinary commands are used.

use std::collections::{BTreeMap, BTreeSet};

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

// A key can have a very large value. Keep only one payload in each
// pipeline and use its round trip to ask for the next key's metadata.
enum Read {
    Text,
    List,
    Set,
    Map,
}

fn read_command(verb: &str, key: &str) -> redis::Cmd {
    let range = verb == "LRANGE";
    let mut cmd = redis::Cmd::with_capacity(
        if range { 4 } else { 2 },
        verb.len() + key.len() + if range { 3 } else { 0 },
    );
    cmd.arg(verb).arg(key);
    if range {
        cmd.arg(0).arg(-1);
    }
    cmd
}

// Preserve command errors in wire order, even when the following key's
// metadata fails in the same pipeline as the current value.
fn take<T: redis::FromRedisValue>(
    replies: &mut impl Iterator<Item = redis::Value>,
) -> Result<T, StoreError> {
    let reply = replies.next().ok_or(StoreError::Corrupt("tenant's"))?;
    Ok(redis::from_redis_value(reply.extract_error()?).map_err(redis::RedisError::from)?)
}

async fn copy_records(
    connection: &mut impl redis::aio::ConnectionLike,
    names: BTreeSet<String>,
    key_for: impl Fn(&str) -> String,
) -> Result<Vec<Copied>, StoreError> {
    let mut copied = Vec::with_capacity(names.len());
    if names.is_empty() {
        return Ok(copied);
    }
    let mut names = names.into_iter();
    let mut pipe = redis::Pipeline::with_capacity(3);
    let mut pending: Option<(String, i64, Read)> = None;
    loop {
        let next = names.next().map(|name| {
            let key = key_for(&name);
            // Redis 7+ gives the exact millisecond deadline for PEXPIREAT.
            // A relative TTL would age while either payload is in flight.
            pipe.add_command(read_command("PEXPIRETIME", &key))
                .add_command(read_command("TYPE", &key));
            (name, key)
        });
        if pipe.is_empty() {
            break;
        }
        let replies: Vec<redis::Value> = pipe.ignore_errors().query_async(connection).await?;
        if replies.len() != pipe.len() {
            return Err(StoreError::Corrupt("tenant's"));
        }
        let mut replies = replies.into_iter();
        pipe.clear();

        if let Some((name, deadline, read)) = pending.take() {
            let value = match read {
                // A string can expire after TYPE. Keep processing the
                // metadata already received for the next key.
                Read::Text => take::<Option<String>>(&mut replies)?.map(Value::Text),
                Read::List => Some(Value::List(take(&mut replies)?)),
                Read::Set => Some(Value::Set(take(&mut replies)?)),
                Read::Map => Some(Value::Map(take(&mut replies)?)),
            };
            if let Some(value) = value {
                copied.push(Copied {
                    name,
                    expires_at: (deadline >= 0).then_some(deadline),
                    value,
                });
            }
        }
        let Some((name, key)) = next else { break };
        let deadline: i64 = take(&mut replies)?;
        let kind: String = take(&mut replies)?;
        let (verb, read) = match kind.as_str() {
            "string" => ("GET", Read::Text),
            "list" => ("LRANGE", Read::List),
            "set" => ("SMEMBERS", Read::Set),
            "hash" => ("HGETALL", Read::Map),
            "none" => continue,
            _ => return Err(StoreError::Corrupt("tenant's")),
        };
        pipe.add_command(read_command(verb, &key));
        pending = Some((name, deadline, read));
    }
    Ok(copied)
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
        copy_records(&mut self.connection.clone(), names, |name| {
            self.singleton(name)
        })
        .await
    }

    /// Write down here what [`Self::copy`] read elsewhere.  What was under the
    /// same keys is gone.
    ///
    /// # Errors
    /// Redis.  It can be repeated then.
    pub async fn paste(&self, copied: &[Copied]) -> Result<(), StoreError> {
        for one in copied {
            let key = self.singleton(&one.name);
            let mut change = redis::Pipeline::with_capacity(3);
            change.atomic().cmd("DEL").arg(&key).ignore();
            // Feed the existing collections directly to redis-rs, preserving
            // the order of list elements and field/value pairs. Empty
            // collections only remove the old key.
            let added = match &one.value {
                Value::Text(text) => Some(change.cmd("SET").arg(&key).arg(text)),
                Value::List(items) if !items.is_empty() => {
                    Some(change.cmd("RPUSH").arg(&key).arg(items))
                }
                Value::Set(items) if !items.is_empty() => {
                    Some(change.cmd("SADD").arg(&key).arg(items))
                }
                Value::Map(fields) if !fields.is_empty() => {
                    Some(change.cmd("HSET").arg(&key).arg(fields))
                }
                _ => None,
            };
            if let Some(added) = added {
                added.ignore();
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

#[cfg(test)]
mod tests {
    use super::*;
    use redis::{RedisFuture, Value as Reply};
    use std::{collections::VecDeque, future::ready};

    #[derive(Default)]
    struct Wire {
        turns: VecDeque<(Vec<u8>, Vec<Reply>)>,
    }

    impl Wire {
        fn expect(&mut self, commands: &[&str], answers: Vec<Reply>) {
            let mut batch = redis::pipe();
            for command in commands {
                let mut fields = command.split(' ');
                batch.cmd(fields.next().unwrap());
                for field in fields {
                    batch.arg(field);
                }
            }
            self.turns.push_back((batch.get_packed_pipeline(), answers));
        }
    }

    impl redis::aio::ConnectionLike for Wire {
        fn req_packed_command<'a>(&'a mut self, _: &'a redis::Cmd) -> RedisFuture<'a, Reply> {
            panic!("unexpected separate command")
        }

        fn req_packed_commands<'a>(
            &'a mut self,
            pipeline: &'a redis::Pipeline,
            offset: usize,
            count: usize,
        ) -> RedisFuture<'a, Vec<Reply>> {
            let (expected, answers) = self.turns.pop_front().expect("extra round trip");
            assert!((1..=3).contains(&count));
            assert_eq!((offset, count), (0, answers.len()));
            assert_eq!(pipeline.get_packed_pipeline(), expected);
            Box::pin(ready(Ok(answers)))
        }

        fn get_db(&self) -> i64 {
            0
        }
    }

    fn names(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    fn text(s: &str) -> Reply {
        Reply::SimpleString(s.to_owned())
    }

    #[tokio::test]
    async fn one_record_and_the_next_pair_keep_wire_order_and_expiry() {
        use Reply::{Array, Int, Nil};
        let mut wire = Wire::default();
        let key = |name: &str| format!("tenant:{name}");
        assert!(
            copy_records(&mut wire, names(&[]), key)
                .await
                .unwrap()
                .is_empty()
        );
        wire.expect(
            &["PEXPIRETIME tenant:a", "TYPE tenant:a"],
            vec![Int(-1), text("string")],
        );
        wire.expect(
            &["GET tenant:a", "PEXPIRETIME tenant:b", "TYPE tenant:b"],
            vec![text("first"), Int(1_831_001_111_123), text("list")],
        );
        wire.expect(
            &[
                "LRANGE tenant:b 0 -1",
                "PEXPIRETIME tenant:c",
                "TYPE tenant:c",
            ],
            vec![
                Array(vec![text("second"), text("third")]),
                Int(-2),
                text("none"),
            ],
        );
        wire.expect(
            &["PEXPIRETIME tenant:d", "TYPE tenant:d"],
            vec![Int(1), text("string")],
        );
        wire.expect(
            &["GET tenant:d", "PEXPIRETIME tenant:e", "TYPE tenant:e"],
            vec![Nil, Int(0), text("set")],
        );
        wire.expect(
            &["SMEMBERS tenant:e", "PEXPIRETIME tenant:f", "TYPE tenant:f"],
            vec![Array(vec![text("member")]), Int(-1), text("hash")],
        );
        wire.expect(
            &["HGETALL tenant:f"],
            vec![Array(vec![text("field"), text("value")])],
        );
        let result = copy_records(&mut wire, names(&["b", "a", "c", "a", "d", "f", "e"]), key)
            .await
            .unwrap();
        assert!(wire.turns.is_empty());
        let [a, b, e, f] = result.as_slice() else {
            panic!("unexpected export")
        };
        assert_eq!(
            [a, b, e, f].map(|record| record.name.as_str()),
            ["a", "b", "e", "f"]
        );
        assert_eq!(a.value, Value::Text("first".into()));
        assert_eq!(b.value, Value::List(vec!["second".into(), "third".into()]));
        assert_eq!(e.value, Value::Set(BTreeSet::from(["member".into()])));
        assert_eq!(
            f.value,
            Value::Map(BTreeMap::from([("field".into(), "value".into())]))
        );
        assert_eq!((a.expires_at, f.expires_at), (None, None));
        assert_eq!(b.expires_at, Some(1_831_001_111_123));
        assert_eq!(e.expires_at, Some(0));
    }

    #[tokio::test]
    async fn vanished_or_unknown_last_key_has_no_payload_turn() {
        for kind in ["none", "zset"] {
            let mut wire = Wire::default();
            wire.expect(
                &["PEXPIRETIME x", "TYPE x"],
                vec![Reply::Int(-2), text(kind)],
            );
            let result = copy_records(&mut wire, names(&["x"]), str::to_owned).await;
            if kind == "none" {
                assert!(result.unwrap().is_empty());
            } else {
                assert!(matches!(result, Err(StoreError::Corrupt("tenant's"))));
            }
            assert!(wire.turns.is_empty());
        }
    }

    #[tokio::test]
    async fn an_absent_payload_does_not_silence_a_later_error() {
        for missing in [false, true] {
            let mut wire = Wire::default();
            wire.expect(
                &["PEXPIRETIME a", "TYPE a"],
                vec![Reply::Int(-1), text("string")],
            );
            wire.expect(
                &["GET a", "PEXPIRETIME b", "TYPE b"],
                vec![
                    if missing {
                        Reply::Nil
                    } else {
                        Reply::BulkString(vec![0xff])
                    },
                    Reply::Int(-1),
                    redis::parse_redis_value(b"-WRONGTYPE second\r\n").unwrap(),
                ],
            );
            let Err(StoreError::Redis(err)) =
                copy_records(&mut wire, names(&["a", "b"]), str::to_owned).await
            else {
                panic!("missing failure")
            };
            // Invalid UTF-8 in the first result fails conversion before TYPE.
            // A missing string does not mask the second key's error.
            assert_eq!(err.code() == Some("WRONGTYPE"), missing);
            assert!(wire.turns.is_empty());
        }
    }

    #[tokio::test]
    async fn a_later_metadata_error_cannot_hide_a_failed_read() {
        let mut wire = Wire::default();
        wire.expect(
            &["PEXPIRETIME a", "TYPE a"],
            vec![Reply::Int(-1), text("string")],
        );
        wire.expect(
            &["GET a", "PEXPIRETIME b", "TYPE b"],
            vec![
                redis::parse_redis_value(b"-WRONGTYPE first\r\n").unwrap(),
                redis::parse_redis_value(b"-ERR second\r\n").unwrap(),
                text("string"),
            ],
        );
        let result = copy_records(&mut wire, names(&["a", "b"]), str::to_owned).await;
        let Err(StoreError::Redis(err)) = result else {
            panic!("missing failure")
        };
        assert_eq!(err.code(), Some("WRONGTYPE"));
        assert!(wire.turns.is_empty());
    }
}
