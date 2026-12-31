use super::{Probe, Version, array, bulk};

use redis_transport::Value;

const LIST: &str = "semantics:collections:list";
const HASH: &str = "semantics:collections:hash";
const SET: &str = "semantics:collections:set";
const MOVED: &str = "semantics:collections:moved";

fn unordered(value: Value<'_>, command: &str, expected: &[&str]) {
    let mut actual = array(value, command)
        .into_iter()
        .map(|value| bulk(value, command))
        .collect::<Vec<_>>();
    actual.sort();
    let mut expected = expected
        .iter()
        .map(|value| value.as_bytes())
        .collect::<Vec<_>>();
    expected.sort();
    assert_eq!(actual, expected, "{command} contents");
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
    if p.capabilities.version >= Version(7, 0, 0) {
        check_queue_moves(p).await;
        check_hash_updates(p).await;
        check_set_algebra(p).await;
    }
}

async fn check_list(p: &mut Probe<'_>) {
    if p.supports("LMOVEM") {
        let (from, to) = ("lists:move-many:from", "lists:move-many:to");
        p.integer(&["RPUSH", from, "a", "b", "c"], 3).await;
        p.integer(&["RPUSH", to, "existing"], 1).await;
        p.array(
            &["LMOVEM", from, to, "LEFT", "RIGHT", "COUNT", "2", "OBO"],
            &["a", "b"],
        )
        .await;
        p.array(&["LRANGE", from, "0", "-1"], &["c"]).await;
        p.array(&["LRANGE", to, "0", "-1"], &["existing", "a", "b"])
            .await;
    }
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
    unordered(
        reply.value(),
        "SMEMBERS",
        &["amber", "blue", "gold", "green"],
    );

    p.integer(&["SMOVE", SET, MOVED, "gold"], 1).await;
    p.integer(&["SMOVE", SET, MOVED, "missing"], 0).await;
    p.integer(&["SREM", SET, "green", "missing"], 1).await;
    let reply = p.run(&["SMEMBERS", SET]).await;
    unordered(reply.value(), "SMEMBERS", &["amber", "blue"]);
    let reply = p.run(&["SMEMBERS", MOVED]).await;
    unordered(reply.value(), "SMEMBERS", &["gold"]);
    p.integer(&["SCARD", SET], 2).await;
    check_set_cardinality(p).await;
}

async fn check_set_cardinality(p: &mut Probe<'_>) {
    let (first, second, wrongtype) = (
        "semantics:collections:card:first",
        "semantics:collections:card:second",
        "semantics:collections:card:wrongtype",
    );
    if !(p.supports("SDIFFCARD") || p.supports("SUNIONCARD")) {
        return;
    }

    p.integer(&["SADD", first, "a", "b", "c", "d", "shared"], 5)
        .await;
    p.integer(&["SADD", second, "b", "shared", "x", "y"], 4)
        .await;
    p.status(&["SET", wrongtype, "string"], "OK").await;

    if p.supports("SDIFFCARD") {
        p.integer(&["SDIFFCARD", "2", first, second], 3).await;
        p.integer(&["SDIFFCARD", "2", first, second, "LIMIT", "2"], 2)
            .await;
        p.server_error(&["SDIFFCARD", "2", first, wrongtype], "WRONGTYPE")
            .await;
    }
    if p.supports("SUNIONCARD") {
        p.integer(&["SUNIONCARD", "2", first, second], 7).await;
        p.integer(&["SUNIONCARD", "2", first, second, "LIMIT", "3"], 3)
            .await;
        p.server_error(&["SUNIONCARD", "2", first, wrongtype], "WRONGTYPE")
            .await;
    }
    p.integer(&["SCARD", first], 5).await;
    p.integer(&["SCARD", second], 4).await;
}

/// Use the same list for the ordered operations. Draining the final item
/// must remove the key, including when the pop asked for more than it held.
async fn check_queue_moves(p: &mut Probe<'_>) {
    let queue = "semantics:collections:queue";
    p.integer(&["LPUSHX", LIST, "missing"], 0).await;
    p.integer(&["RPUSH", LIST, "a", "b", "a"], 3).await;
    p.integer(&["RPUSHX", LIST, "tail"], 4).await;
    p.integer(&["LPUSHX", LIST, "head"], 5).await;
    p.integer(&["LINSERT", LIST, "BEFORE", "missing", "x"], -1)
        .await;
    p.integer(&["LINSERT", LIST, "AFTER", "a", "x"], 6).await;
    p.integer(&["LPOS", LIST, "a", "RANK", "-1"], 4).await;
    p.null(&["LPOS", LIST, "missing"]).await;
    let positions = p.run(&["LPOS", LIST, "a", "COUNT", "0"]).await;
    assert!(matches!(
        array(positions.value(), "LPOS").as_slice(),
        [Value::Integer(1), Value::Integer(4)]
    ));
    p.status(&["LTRIM", LIST, "1", "-2"], "OK").await;
    p.bulk(&["LMOVE", LIST, queue, "LEFT", "RIGHT"], "a").await;
    p.bulk(&["RPOPLPUSH", LIST, queue], "a").await;
    p.bulk(&["LMOVE", LIST, queue, "RIGHT", "LEFT"], "b").await;
    p.array(&["LRANGE", queue, "0", "-1"], &["b", "a", "a"])
        .await;
    p.array(&["RPOP", LIST, "2"], &["x"]).await;
    let popped = p
        .run(&["LMPOP", "2", LIST, queue, "LEFT", "COUNT", "5"])
        .await;
    let parts = array(popped.value(), "LMPOP");
    assert_eq!(parts.len(), 2);
    assert_eq!(bulk(parts[0], "LMPOP source"), queue.as_bytes());
    assert!(matches!(
        array(parts[1], "LMPOP values").as_slice(),
        [Value::Bulk(b"b"), Value::Bulk(b"a"), Value::Bulk(b"a")]
    ));
    p.integer(&["EXISTS", LIST, queue], 0).await;
    assert!(matches!(
        p.run(&["LMPOP", "2", LIST, queue, "LEFT"]).await.value(),
        Value::NullArray
    ));
}

async fn check_hash_updates(p: &mut Probe<'_>) {
    let key = "semantics:collections:updates";
    p.status(&["HMSET", key, "price", "1.25", "count", "4"], "OK")
        .await;
    p.integer(&["HSETNX", key, "price", "99"], 0).await;
    p.integer(&["HSETNX", key, "tag", "a\0b"], 1).await;
    p.integer(&["HSTRLEN", key, "tag"], 3).await;
    p.bulk(&["HINCRBYFLOAT", key, "price", "0.25"], "1.5").await;
    p.integer(&["HINCRBY", key, "count", "-5"], -1).await;
    p.server_error(&["HINCRBY", key, "price", "1"], "ERR").await;
    unordered(
        p.run(&["HKEYS", key]).await.value(),
        "HKEYS",
        &["price", "count", "tag"],
    );
    unordered(
        p.run(&["HVALS", key]).await.value(),
        "HVALS",
        &["1.5", "-1", "a\0b"],
    );
    let sampled = p.run(&["HRANDFIELD", key, "9", "WITHVALUES"]).await;
    hash_pairs(
        sampled.value(),
        &[("price", "1.5"), ("count", "-1"), ("tag", "a\0b")],
    );
    p.integer(&["HDEL", key, "price", "count", "tag"], 3).await;
    p.null(&["HRANDFIELD", key]).await;
}

async fn check_set_algebra(p: &mut Probe<'_>) {
    let dest = "semantics:collections:output";
    p.integer(&["SADD", MOVED, "blue"], 1).await;
    let membership = p
        .run(&["SMISMEMBER", SET, "amber", "gold", "blue", "amber"])
        .await;
    assert!(matches!(
        array(membership.value(), "SMISMEMBER").as_slice(),
        [
            Value::Integer(1),
            Value::Integer(0),
            Value::Integer(1),
            Value::Integer(1)
        ]
    ));
    p.integer(&["SINTERCARD", "2", SET, MOVED, "LIMIT", "1"], 1)
        .await;
    for (read, store, expected) in [
        ("SUNION", "SUNIONSTORE", &["amber", "blue", "gold"][..]),
        ("SINTER", "SINTERSTORE", &["blue"][..]),
        ("SDIFF", "SDIFFSTORE", &["amber"][..]),
    ] {
        unordered(p.run(&[read, SET, MOVED]).await.value(), read, expected);
        p.integer(&[store, dest, SET, MOVED], expected.len() as i64)
            .await;
        unordered(p.run(&["SMEMBERS", dest]).await.value(), store, expected);
    }
    // A singleton makes the random result deterministic even with replacement.
    p.array(&["SRANDMEMBER", dest, "-2"], &["amber", "amber"])
        .await;
    p.bulk(&["SPOP", dest], "amber").await;
    p.null(&["SPOP", dest]).await;
    p.integer(&["EXISTS", dest], 0).await;
}
