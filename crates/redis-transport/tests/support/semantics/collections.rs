use super::Probe;

use redis_transport::Value;

const LIST: &str = "semantics:collections:list";
const HASH: &str = "semantics:collections:hash";
const SET: &str = "semantics:collections:set";
const MOVED: &str = "semantics:collections:moved";

fn array<'a>(value: Value<'a>, command: &str) -> Vec<Value<'a>> {
    match value {
        Value::Array(values) => values.collect(),
        _ => panic!("{command} should return a RESP2 array"),
    }
}

fn bulk<'a>(value: Value<'a>, command: &str) -> &'a [u8] {
    match value {
        Value::Bulk(bytes) => bytes,
        _ => panic!("{command} array item should be a RESP2 bulk string"),
    }
}

fn set_members(value: Value<'_>, expected: &[&str]) {
    let mut actual = array(value, "SMEMBERS")
        .into_iter()
        .map(|value| bulk(value, "SMEMBERS"))
        .collect::<Vec<_>>();
    actual.sort();
    let mut expected = expected
        .iter()
        .map(|value| value.as_bytes())
        .collect::<Vec<_>>();
    expected.sort();
    assert_eq!(actual, expected, "SMEMBERS contents");
}

fn hash_pairs(value: Value<'_>, expected: &[(&str, &str)]) {
    let values = array(value, "HGETALL");
    let (pairs, remainder) = values.as_chunks::<2>();
    assert!(remainder.is_empty(), "HGETALL pair count");
    let mut actual = pairs
        .iter()
        .map(|&[field, value]| (bulk(field, "HGETALL field"), bulk(value, "HGETALL value")))
        .collect::<Vec<_>>();
    actual.sort();
    let mut expected = expected
        .iter()
        .map(|(field, value)| (field.as_bytes(), value.as_bytes()))
        .collect::<Vec<_>>();
    expected.sort();
    assert_eq!(actual, expected, "HGETALL field/value pairs");
}

pub(super) async fn check(p: &mut Probe<'_>) {
    check_list(p).await;
    check_hash(p).await;
    check_set(p).await;
}

async fn check_list(p: &mut Probe<'_>) {
    p.integer(&["RPUSH", LIST, "one", "two", "three"], 3).await;
    p.integer(&["LPUSH", LIST, "front"], 4).await;
    p.integer(&["LLEN", LIST], 4).await;
    p.array(
        &["LRANGE", LIST, "0", "-1"],
        &["front", "one", "two", "three"],
    )
    .await;
    p.bulk(&["LINDEX", LIST, "2"], "two").await;

    p.status(&["LSET", LIST, "1", "updated"], "OK").await;
    p.integer(&["LREM", LIST, "1", "three"], 1).await;
    p.array(&["LRANGE", LIST, "0", "-1"], &["front", "updated", "two"])
        .await;

    p.bulk(&["LPOP", LIST], "front").await;
    p.bulk(&["RPOP", LIST], "two").await;
    p.array(&["LRANGE", LIST, "0", "-1"], &["updated"]).await;
    p.bulk(&["LPOP", LIST], "updated").await;
    p.null(&["LPOP", LIST]).await;
    p.integer(&["LLEN", LIST], 0).await;
}

async fn check_hash(p: &mut Probe<'_>) {
    p.integer(&["HSET", HASH, "owner", "alice", "state", "ready"], 2)
        .await;
    p.integer(&["HSET", HASH, "state", "active"], 0).await;
    p.integer(&["HLEN", HASH], 2).await;
    p.bulk(&["HGET", HASH, "state"], "active").await;
    p.integer(&["HEXISTS", HASH, "owner"], 1).await;
    p.integer(&["HEXISTS", HASH, "missing"], 0).await;

    let reply = p.run(&["HMGET", HASH, "owner", "missing", "state"]).await;
    let values = array(reply.value(), "HMGET");
    assert_eq!(values.len(), 3, "HMGET preserves requested field count");
    assert!(matches!(values[0], Value::Bulk(b"alice")));
    assert!(matches!(values[1], Value::Null));
    assert!(matches!(values[2], Value::Bulk(b"active")));

    let reply = p.run(&["HGETALL", HASH]).await;
    hash_pairs(reply.value(), &[("owner", "alice"), ("state", "active")]);
    p.integer(&["HDEL", HASH, "owner", "missing"], 1).await;
    p.integer(&["HLEN", HASH], 1).await;
    let reply = p.run(&["HGETALL", HASH]).await;
    hash_pairs(reply.value(), &[("state", "active")]);
    p.null(&["HGET", HASH, "owner"]).await;
}

async fn check_set(p: &mut Probe<'_>) {
    p.integer(&["SADD", SET, "amber", "blue", "green"], 3).await;
    p.integer(&["SADD", SET, "blue", "gold"], 1).await;
    p.integer(&["SCARD", SET], 4).await;
    p.integer(&["SISMEMBER", SET, "blue"], 1).await;
    p.integer(&["SISMEMBER", SET, "missing"], 0).await;
    let reply = p.run(&["SMEMBERS", SET]).await;
    set_members(reply.value(), &["amber", "blue", "gold", "green"]);

    p.integer(&["SMOVE", SET, MOVED, "gold"], 1).await;
    p.integer(&["SMOVE", SET, MOVED, "missing"], 0).await;
    p.integer(&["SREM", SET, "green", "missing"], 1).await;
    let reply = p.run(&["SMEMBERS", SET]).await;
    set_members(reply.value(), &["amber", "blue"]);
    let reply = p.run(&["SMEMBERS", MOVED]).await;
    set_members(reply.value(), &["gold"]);
    p.integer(&["SCARD", SET], 2).await;
}
