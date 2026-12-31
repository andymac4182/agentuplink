//! The records of one tenant, written down for another Redis.
//!
//! By kind and not as Redis dumps them, so that the two may be of different
//! versions and only ordinary commands are used.

use std::collections::{BTreeMap, BTreeSet};

use redis_transport::{Decode, Request, Values};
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

fn read_command(verb: &str, key: &str) -> Request {
    let command = Request::new(verb).arg(key);
    if verb == "LRANGE" {
        command.number(0).number(-1)
    } else {
        command
    }
}

// Preserve command errors in wire order, even when the following key's
// metadata fails in the same pipeline as the current value.
fn take<'a, T: Decode<'a>>(replies: &mut Values<'a>) -> Result<T, StoreError> {
    let reply = replies.next().ok_or(StoreError::Corrupt("tenant's"))?;
    T::decode(reply).map_err(StoreError::Redis)
}

async fn copy_records(
    store: &Store,
    names: BTreeSet<String>,
    key_for: impl Fn(&str) -> String,
) -> Result<Vec<Copied>, StoreError> {
    let mut copied = Vec::with_capacity(names.len());
    if names.is_empty() {
        return Ok(copied);
    }
    let mut names = names.into_iter();
    let mut pending: Option<(String, String, i64, Read)> = None;
    loop {
        let next = names.next().map(|name| {
            let key = key_for(&name);
            // Redis 7+ gives the exact millisecond deadline for PEXPIREAT.
            // A relative TTL would age while either payload is in flight.
            (name, key)
        });
        let request = match (&pending, &next) {
            (Some((_, key, _, read)), next) => {
                let payload = match read {
                    Read::Text => read_command("GET", key),
                    Read::List => read_command("LRANGE", key),
                    Read::Set => read_command("SMEMBERS", key),
                    Read::Map => read_command("HGETALL", key),
                };
                if let Some((_, next_key)) = next {
                    payload
                        .and("PEXPIRETIME")
                        .arg(next_key)
                        .and("TYPE")
                        .arg(next_key)
                } else {
                    payload
                }
            }
            (None, Some((_, key))) => Request::new("PEXPIRETIME").arg(key).and("TYPE").arg(key),
            (None, None) => break,
        };
        let reply = store.query_raw_read(request).await?;
        let mut replies = reply.values();

        if let Some((name, _, deadline, read)) = pending.take() {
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
        let read = match kind.as_str() {
            "string" => Read::Text,
            "list" => Read::List,
            "set" => Read::Set,
            "hash" => Read::Map,
            "none" => continue,
            _ => return Err(StoreError::Corrupt("tenant's")),
        };
        pending = Some((name, key, deadline, read));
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
        copy_records(self, names, |name| self.singleton(name)).await
    }

    /// Write down here what [`Self::copy`] read elsewhere.  What was under the
    /// same keys is gone.
    ///
    /// # Errors
    /// Redis.  It can be repeated then.
    pub async fn paste(&self, copied: &[Copied]) -> Result<(), StoreError> {
        for one in copied {
            let key = self.singleton(&one.name);
            // Keep each replacement in one Redis transaction. A timeout is
            // still ambiguous, and Leased::run never replays the mutation.
            let mut request = Request::new("MULTI").and("DEL").arg(&key);
            let mut queued = 1;
            match &one.value {
                Value::Text(text) => {
                    request = request.and("SET").arg(&key).arg(text);
                    queued += 1;
                }
                Value::List(items) if !items.is_empty() => {
                    request = request.and("RPUSH").arg(&key).args(items);
                    queued += 1;
                }
                Value::Set(items) if !items.is_empty() => {
                    request = request.and("SADD").arg(&key).args(items);
                    queued += 1;
                }
                Value::Map(fields) if !fields.is_empty() => {
                    request = request.and("HSET").arg(&key);
                    for (field, value) in fields {
                        request = request.arg(field).arg(value);
                    }
                    queued += 1;
                }
                _ => {}
            }
            let has_payload = match &one.value {
                Value::Text(_) => true,
                Value::List(items) => !items.is_empty(),
                Value::Set(items) => !items.is_empty(),
                Value::Map(fields) => !fields.is_empty(),
            };
            if let Some(at) = one.expires_at.filter(|_| has_payload) {
                request = request.and("PEXPIREAT").arg(&key).number(at);
                queued += 1;
            }
            let lease_deadline = tokio::time::Instant::now() + super::CONNECT_TIMEOUT;
            let mut connection = self
                .leases
                .lease(lease_deadline)
                .await
                .map_err(StoreError::Redis)?;
            let reply = connection
                .run(
                    request.and("EXEC"),
                    tokio::time::Instant::now() + super::RESPONSE_TIMEOUT,
                )
                .await
                .map_err(StoreError::Redis)?;
            let mut replies = reply.values();
            let _: () = take(&mut replies)?; // MULTI
            for _ in 0..queued {
                let _: () = take(&mut replies)?; // QUEUED
            }
            let _: Vec<()> = take(&mut replies)?; // EXEC results
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use redis_transport::Sent;

    async fn scripted_store(
        turns: Vec<(Vec<&'static str>, &'static [u8])>,
    ) -> (Store, tokio::task::JoinHandle<()>) {
        use std::fmt::Write as _;
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("redis://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let startup = (vec!["PING"], b"+PONG\r\n".as_slice());
            for (commands, reply) in std::iter::once(startup).chain(turns) {
                let mut expected = String::new();
                for command in commands {
                    let fields = command.split(' ');
                    write!(expected, "*{}\r\n", fields.clone().count()).unwrap();
                    for field in fields {
                        write!(expected, "${}\r\n{field}\r\n", field.len()).unwrap();
                    }
                }
                let mut read = vec![0; expected.len()];
                stream.read_exact(&mut read).await.unwrap();
                assert_eq!(read, expected.as_bytes());
                stream.write_all(reply).await.unwrap();
            }
        });
        let store = Store::connect(&url, "wire", super::super::StoreTls::default())
            .await
            .unwrap();
        (store, server)
    }

    fn names(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    #[tokio::test]
    async fn one_record_and_the_next_pair_keep_wire_order_and_expiry() {
        let (store, server) = scripted_store(vec![
            (vec!["PEXPIRETIME a", "TYPE a"], b":-1\r\n+string\r\n"),
            (
                vec!["GET a", "PEXPIRETIME b", "TYPE b"],
                b"+first\r\n:1831001111123\r\n+list\r\n",
            ),
            (
                vec!["LRANGE b 0 -1", "PEXPIRETIME c", "TYPE c"],
                b"*2\r\n+second\r\n+third\r\n:-2\r\n+none\r\n",
            ),
            (vec!["PEXPIRETIME d", "TYPE d"], b":1\r\n+string\r\n"),
            (
                vec!["GET d", "PEXPIRETIME e", "TYPE e"],
                b"$-1\r\n:0\r\n+set\r\n",
            ),
            (
                vec!["SMEMBERS e", "PEXPIRETIME f", "TYPE f"],
                b"*1\r\n+member\r\n:-1\r\n+hash\r\n",
            ),
            (vec!["HGETALL f"], b"*2\r\n+field\r\n+value\r\n"),
        ])
        .await;
        assert!(
            copy_records(&store, names(&[]), str::to_owned)
                .await
                .unwrap()
                .is_empty()
        );
        let result = copy_records(
            &store,
            names(&["b", "a", "c", "a", "d", "f", "e"]),
            str::to_owned,
        )
        .await
        .unwrap();
        server.await.unwrap();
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
        for (reply, known) in [
            (b":-2\r\n+none\r\n".as_slice(), true),
            (b":-2\r\n+zset\r\n".as_slice(), false),
        ] {
            let (store, server) =
                scripted_store(vec![(vec!["PEXPIRETIME x", "TYPE x"], reply)]).await;
            let result = copy_records(&store, names(&["x"]), str::to_owned).await;
            if known {
                assert!(result.unwrap().is_empty());
            } else {
                assert!(matches!(result, Err(StoreError::Corrupt("tenant's"))));
            }
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn an_absent_payload_does_not_silence_a_later_error() {
        for (reply, expected) in [
            (
                b"$1\r\n\xff\r\n:-1\r\n-WRONGTYPE second\r\n".as_slice(),
                None,
            ),
            (
                b"$-1\r\n:-1\r\n-WRONGTYPE second\r\n".as_slice(),
                Some("WRONGTYPE"),
            ),
            (
                b"-WRONGTYPE first\r\n-ERR second\r\n+string\r\n".as_slice(),
                Some("WRONGTYPE"),
            ),
        ] {
            let (store, server) = scripted_store(vec![
                (vec!["PEXPIRETIME a", "TYPE a"], b":-1\r\n+string\r\n"),
                (vec!["GET a", "PEXPIRETIME b", "TYPE b"], reply),
            ])
            .await;
            let Err(StoreError::Redis(error)) =
                copy_records(&store, names(&["a", "b"]), str::to_owned).await
            else {
                panic!("missing failure")
            };
            assert_eq!(error.server().and_then(|server| server.code()), expected);
            server.await.unwrap();
        }
    }

    #[test]
    fn copied_records_round_trip_without_changing_collections_or_expiry() {
        let copied = Copied {
            name: "metadata".into(),
            expires_at: Some(1_831_001_111_123),
            value: Value::Map(BTreeMap::from([
                ("a".into(), "first".into()),
                ("b".into(), "second".into()),
            ])),
        };
        let encoded = serde_json::to_string(&copied).unwrap();
        assert_eq!(serde_json::from_str::<Copied>(&encoded).unwrap(), copied);
    }

    #[tokio::test]
    #[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
    async fn transaction_errors_are_reported_after_nested_exec_replies() {
        use crate::store::StoreTls;

        let url = std::env::var("TUNNEL_CATALOG_REDIS_URL").unwrap();
        let namespace = format!("test-{}", uuid::Uuid::new_v4().simple());
        let store = Store::connect(&url, &namespace, StoreTls::default())
            .await
            .unwrap();
        let key = store.singleton("transaction");
        let mut connection = store
            .leases
            .lease(tokio::time::Instant::now() + super::super::CONNECT_TIMEOUT)
            .await
            .unwrap();
        let reply = connection
            .run(
                Request::new("MULTI")
                    .and("SET")
                    .arg(&key)
                    .arg("value")
                    .and("RPUSH")
                    .arg(&key)
                    .arg("item")
                    .and("EXPIRE")
                    .arg(&key)
                    .number(60)
                    .and("EXEC"),
                tokio::time::Instant::now() + super::super::RESPONSE_TIMEOUT,
            )
            .await
            .unwrap();
        let mut replies = reply.values();
        let _: () = take(&mut replies).unwrap(); // MULTI
        for _ in 0..3 {
            let _: () = take(&mut replies).unwrap(); // QUEUED
        }
        let Err(StoreError::Redis(error)) = take::<Vec<()>>(&mut replies) else {
            panic!("the EXEC error was not reported");
        };
        assert_eq!(
            error.server().and_then(|server| server.code()),
            Some("WRONGTYPE")
        );
        assert_eq!(error.sent(), Sent::Answered);

        let value: String = store
            .query_read(Request::new("GET").arg(&key))
            .await
            .unwrap();
        let ttl: i64 = store
            .query_read(Request::new("TTL").arg(&key))
            .await
            .unwrap();
        assert_eq!(value, "value");
        assert!((1..=60).contains(&ttl));
    }
}
