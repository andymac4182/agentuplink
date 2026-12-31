use std::collections::{HashMap, HashSet};

use redis_transport::Value;

use super::{Probe, array, bulk};

const PREFIX: &str = "semantics:keyspace:";
const SCAN_A: &str = "semantics:keyspace:scan:string:a";
const SCAN_B: &str = "semantics:keyspace:scan:string:b";
const SCAN_C: &str = "semantics:keyspace:scan:string:c";
const SCAN_WRONG_TYPE: &str = "semantics:keyspace:scan:string:not-a-string";
const SCAN_PATTERN: &str = "semantics:keyspace:scan:string:*";

#[derive(Clone, Copy)]
enum ExpiryKind {
    RelativeSeconds,
    RelativeMilliseconds,
    AbsoluteSeconds,
    AbsoluteMilliseconds,
}

impl ExpiryKind {
    fn ttl_command(self) -> &'static str {
        match self {
            Self::RelativeSeconds | Self::AbsoluteSeconds => "TTL",
            Self::RelativeMilliseconds | Self::AbsoluteMilliseconds => "PTTL",
        }
    }

    fn scale(self) -> i64 {
        match self {
            Self::RelativeSeconds | Self::AbsoluteSeconds => 1,
            Self::RelativeMilliseconds | Self::AbsoluteMilliseconds => 1_000,
        }
    }

    fn argument(self, now: ServerTime, horizon_seconds: i64) -> i64 {
        match self {
            Self::RelativeSeconds => horizon_seconds,
            Self::RelativeMilliseconds => horizon_seconds * 1_000,
            Self::AbsoluteSeconds => now.seconds + horizon_seconds,
            Self::AbsoluteMilliseconds => now.milliseconds + horizon_seconds * 1_000,
        }
    }
}

#[derive(Clone, Copy)]
struct ServerTime {
    seconds: i64,
    milliseconds: i64,
}

fn text(value: Value<'_>, command: &str) -> String {
    std::str::from_utf8(bulk(value, command))
        .unwrap_or_else(|_| panic!("{command} value should be UTF-8"))
        .to_owned()
}

fn integer(value: Value<'_>, command: &str) -> i64 {
    match value {
        Value::Integer(number) => number,
        _ => panic!("{command} should return a RESP2 integer"),
    }
}

async fn server_time(p: &mut Probe<'_>) -> ServerTime {
    let reply = p.run(&["TIME"]).await;
    let parts = array(reply.value(), "TIME");
    assert_eq!(parts.len(), 2, "TIME result fields");
    let seconds = text(parts[0], "TIME seconds")
        .parse::<i64>()
        .expect("TIME seconds should be decimal");
    let microseconds = text(parts[1], "TIME microseconds")
        .parse::<i64>()
        .expect("TIME microseconds should be decimal");
    assert!((0..1_000_000).contains(&microseconds));
    ServerTime {
        seconds,
        milliseconds: seconds * 1_000 + microseconds / 1_000,
    }
}

pub(super) async fn check(p: &mut Probe<'_>) {
    check_key_operations(p).await;
    check_expiry(p).await;
    check_scans(p).await;
    check_sort(p).await;
    check_object(p).await;
}

async fn check_key_operations(p: &mut Probe<'_>) {
    let source = format!("{PREFIX}copy:source");
    let destination = format!("{PREFIX}copy:destination");
    p.status(&["SET", &source, "copy-source-value"], "OK").await;
    p.integer(&["EXISTS", &source], 1).await;
    p.integer(
        &["EXISTS", &source, &source, "semantics:keyspace:missing"],
        2,
    )
    .await;
    p.status(&["TYPE", &source], "string").await;
    p.status(&["TYPE", "semantics:keyspace:missing"], "none")
        .await;

    p.integer(&["COPY", &source, &destination], 1).await;
    p.bulk(&["GET", &source], "copy-source-value").await;
    p.bulk(&["GET", &destination], "copy-source-value").await;
    p.status(&["SET", &destination, "preserved-on-copy"], "OK")
        .await;
    p.integer(&["COPY", &source, &destination], 0).await;
    p.bulk(&["GET", &destination], "preserved-on-copy").await;
    p.integer(&["COPY", &source, &destination, "REPLACE"], 1)
        .await;
    p.bulk(&["GET", &destination], "copy-source-value").await;

    let rename_source = format!("{PREFIX}rename:source");
    let rename_target = format!("{PREFIX}rename:target");
    p.status(&["SET", &rename_source, "rename-first"], "OK")
        .await;
    p.integer(&["RENAMENX", &rename_source, &rename_target], 1)
        .await;
    p.integer(&["EXISTS", &rename_source], 0).await;
    p.bulk(&["GET", &rename_target], "rename-first").await;

    let nx_source = format!("{PREFIX}rename:nx-source");
    let nx_target = format!("{PREFIX}rename:nx-target");
    p.status(&["SET", &nx_source, "nx-source"], "OK").await;
    p.status(&["SET", &nx_target, "nx-target"], "OK").await;
    p.integer(&["RENAMENX", &nx_source, &nx_target], 0).await;
    p.bulk(&["GET", &nx_source], "nx-source").await;
    p.bulk(&["GET", &nx_target], "nx-target").await;
    p.status(&["RENAME", &nx_source, &nx_target], "OK").await;
    p.integer(&["EXISTS", &nx_source], 0).await;
    p.bulk(&["GET", &nx_target], "nx-source").await;

    let list = format!("{PREFIX}type:list");
    p.integer(&["RPUSH", &list, "item"], 1).await;
    p.status(&["TYPE", &list], "list").await;

    let unlink = format!("{PREFIX}unlink");
    p.status(&["SET", &unlink, "discard"], "OK").await;
    p.integer(&["UNLINK", &unlink, "semantics:keyspace:unlink:missing"], 1)
        .await;
    p.integer(&["EXISTS", &unlink], 0).await;
}

async fn check_expiry(p: &mut Probe<'_>) {
    p.integer(&["TTL", "semantics:keyspace:ttl:missing"], -2)
        .await;
    p.integer(&["PTTL", "semantics:keyspace:ttl:missing"], -2)
        .await;
    p.integer(&["PERSIST", "semantics:keyspace:persist:missing"], 0)
        .await;

    let now = server_time(p).await;
    for (command, kind) in [
        ("EXPIRE", ExpiryKind::RelativeSeconds),
        ("PEXPIRE", ExpiryKind::RelativeMilliseconds),
        ("EXPIREAT", ExpiryKind::AbsoluteSeconds),
        ("PEXPIREAT", ExpiryKind::AbsoluteMilliseconds),
    ] {
        exercise_expiry(p, command, &format!("{PREFIX}expiry:{command}"), kind, now).await;
    }

    let immediate = format!("{PREFIX}expiry:immediate");
    p.status(&["SET", &immediate, "expires-now"], "OK").await;
    p.integer(&["PEXPIRE", &immediate, "0"], 1).await;
    p.integer(&["EXISTS", &immediate], 0).await;
    p.integer(&["TTL", &immediate], -2).await;
    p.integer(&["PTTL", &immediate], -2).await;
}

async fn exercise_expiry(
    p: &mut Probe<'_>,
    command: &str,
    key: &str,
    kind: ExpiryKind,
    now: ServerTime,
) {
    p.status(&["SET", key, "expiry-fixture"], "OK").await;
    p.integer(&["TTL", key], -1).await;
    p.integer(&["PTTL", key], -1).await;

    assert_eq!(expire(p, command, key, kind, now, 14_400, "XX").await, 0);
    assert_eq!(expire(p, command, key, kind, now, 14_400, "GT").await, 0);
    p.integer(&["TTL", key], -1).await;
    p.integer(&["PTTL", key], -1).await;
    assert_eq!(expire(p, command, key, kind, now, 14_400, "LT").await, 1);
    assert_ttl_at_least(p, key, kind, 10_000).await;
    p.integer(&["PERSIST", key], 1).await;
    p.integer(&["TTL", key], -1).await;
    p.integer(&["PTTL", key], -1).await;

    assert_eq!(expire(p, command, key, kind, now, 14_400, "NX").await, 1);
    assert_ttl_at_least(p, key, kind, 10_000).await;
    assert_eq!(expire(p, command, key, kind, now, 3_600, "NX").await, 0);
    assert_ttl_at_least(p, key, kind, 10_000).await;

    assert_eq!(expire(p, command, key, kind, now, 21_600, "XX").await, 1);
    assert_ttl_at_least(p, key, kind, 18_000).await;
    assert_eq!(expire(p, command, key, kind, now, 10_800, "GT").await, 0);
    assert_ttl_at_least(p, key, kind, 18_000).await;

    assert_eq!(expire(p, command, key, kind, now, 7_200, "LT").await, 1);
    assert_ttl_between(p, key, kind, 6_000, 8_000).await;
    assert_eq!(expire(p, command, key, kind, now, 10_800, "GT").await, 1);
    assert_ttl_between(p, key, kind, 9_000, 12_000).await;
    assert_eq!(expire(p, command, key, kind, now, 3_600, "LT").await, 1);
    assert_ttl_between(p, key, kind, 3_000, 5_000).await;
    match kind {
        ExpiryKind::AbsoluteSeconds => p.integer(&["EXPIRETIME", key], now.seconds + 3_600).await,
        ExpiryKind::AbsoluteMilliseconds => {
            p.integer(&["PEXPIRETIME", key], now.milliseconds + 3_600_000)
                .await
        }
        _ => {}
    }

    p.integer(&["PERSIST", key], 1).await;
    p.integer(&["EXPIRETIME", key], -1).await;
    p.integer(&["PEXPIRETIME", key], -1).await;
    p.integer(&["TTL", key], -1).await;
    p.integer(&["PTTL", key], -1).await;
    p.integer(&["PERSIST", key], 0).await;
}

async fn expire(
    p: &mut Probe<'_>,
    command: &str,
    key: &str,
    kind: ExpiryKind,
    now: ServerTime,
    horizon_seconds: i64,
    condition: &str,
) -> i64 {
    let amount = kind.argument(now, horizon_seconds).to_string();
    let reply = p
        .run_args(command, &[key, amount.as_str(), condition])
        .await;
    integer(reply.value(), command)
}

async fn assert_ttl_at_least(p: &mut Probe<'_>, key: &str, kind: ExpiryKind, seconds: i64) {
    let command = kind.ttl_command();
    let reply = p.run(&[command, key]).await;
    let actual = integer(reply.value(), command);
    assert!(
        actual >= seconds * kind.scale(),
        "{command} horizon too short"
    );
}

async fn assert_ttl_between(
    p: &mut Probe<'_>,
    key: &str,
    kind: ExpiryKind,
    minimum_seconds: i64,
    maximum_seconds: i64,
) {
    let command = kind.ttl_command();
    let reply = p.run(&[command, key]).await;
    let actual = integer(reply.value(), command);
    let minimum = minimum_seconds * kind.scale();
    let maximum = maximum_seconds * kind.scale();
    assert!(
        (minimum..=maximum).contains(&actual),
        "{command} outside fixed horizon"
    );
}

async fn check_scans(p: &mut Probe<'_>) {
    for (key, value) in [(SCAN_A, "a"), (SCAN_B, "b"), (SCAN_C, "c")] {
        p.status(&["SET", key, value], "OK").await;
    }
    p.integer(&["RPUSH", SCAN_WRONG_TYPE, "not-a-string"], 1)
        .await;

    let expected = [SCAN_A, SCAN_B, SCAN_C]
        .into_iter()
        .map(|s| s.as_bytes().to_vec())
        .collect::<HashSet<_>>();
    let found = scan_members(p, "SCAN", None, SCAN_PATTERN).await;
    assert_eq!(found, expected, "SCAN MATCH and TYPE contents");

    let hash = format!("{PREFIX}hscan");
    p.integer(
        &[
            "HSET", &hash, "field:a", "alpha", "field:b", "bravo", "skip:c", "ignored",
        ],
        3,
    )
    .await;
    let hash_pairs = scan_pairs(p, "HSCAN", &hash, "field:*").await;
    assert_eq!(
        hash_pairs,
        HashMap::from([
            (b"field:a".to_vec(), b"alpha".to_vec()),
            (b"field:b".to_vec(), b"bravo".to_vec()),
        ]),
        "HSCAN MATCH fields"
    );

    let set = format!("{PREFIX}sscan");
    p.integer(&["SADD", &set, "member:a", "member:b", "skip:c"], 3)
        .await;
    let members = scan_members(p, "SSCAN", Some(&set), "member:*").await;
    assert_eq!(
        members,
        HashSet::from([b"member:a".to_vec(), b"member:b".to_vec()]),
        "SSCAN MATCH members"
    );

    let zset = format!("{PREFIX}zscan");
    p.integer(
        &[
            "ZADD", &zset, "1", "member:a", "2", "member:b", "3", "skip:c",
        ],
        3,
    )
    .await;
    let scores = scan_pairs(p, "ZSCAN", &zset, "member:*").await;
    assert_eq!(
        scores,
        HashMap::from([
            (b"member:a".to_vec(), b"1".to_vec()),
            (b"member:b".to_vec(), b"2".to_vec()),
        ]),
        "ZSCAN MATCH members and scores"
    );
}

/// Iterate the cursor until zero. Empty pages and duplicate entries are legal.
/// Keep each page intact so that a truncated field/value pair cannot borrow
/// a value from the next reply.
async fn scan(
    p: &mut Probe<'_>,
    command: &str,
    key: Option<&str>,
    pattern: &str,
    mut visit: impl FnMut(Vec<Value<'_>>),
) {
    let mut cursor = "0".to_owned();
    for _ in 0..64 {
        let reply = match key {
            Some(key) => {
                p.run_args(command, &[key, &cursor, "MATCH", pattern, "COUNT", "1"])
                    .await
            }
            None => {
                p.run_args(
                    command,
                    &[&cursor, "MATCH", pattern, "COUNT", "16", "TYPE", "string"],
                )
                .await
            }
        };
        let parts = array(reply.value(), command);
        assert_eq!(parts.len(), 2, "{command} result fields");
        cursor = text(parts[0], command);
        visit(array(parts[1], command));
        if cursor == "0" {
            return;
        }
    }
    panic!("{command} exceeded its fixed page bound");
}

async fn scan_members(
    p: &mut Probe<'_>,
    command: &str,
    key: Option<&str>,
    pattern: &str,
) -> HashSet<Vec<u8>> {
    let mut members = HashSet::new();
    scan(p, command, key, pattern, |values| {
        members.extend(values.into_iter().map(|v| bulk(v, command).to_vec()));
    })
    .await;
    members
}

async fn scan_pairs(
    p: &mut Probe<'_>,
    command: &str,
    key: &str,
    pattern: &str,
) -> HashMap<Vec<u8>, Vec<u8>> {
    let mut pairs = HashMap::new();
    scan(p, command, Some(key), pattern, |values| {
        let (entries, remainder) = values.as_slice().as_chunks::<2>();
        assert!(remainder.is_empty(), "{command} pair count");
        for &[key, value] in entries {
            let key = bulk(key, command).to_vec();
            let value = bulk(value, command).to_vec();
            if let Some(previous) = pairs.insert(key, value.clone()) {
                assert_eq!(previous, value, "{command} repeated item changed");
            }
        }
    })
    .await;
    pairs
}

async fn check_sort(p: &mut Probe<'_>) {
    let list = format!("{PREFIX}sort:list");
    p.integer(&["RPUSH", &list, "3", "1", "2"], 3).await;
    p.array(&["SORT", &list], &["1", "2", "3"]).await;
    p.array(&["SORT_RO", &list, "DESC"], &["3", "2", "1"]).await;
    p.server_error(
        &["SORT_RO", &list, "STORE", "semantics:keyspace:readonly"],
        "ERR",
    )
    .await;
    p.integer(&["EXISTS", "semantics:keyspace:readonly"], 0)
        .await;
    p.array(&["SORT", &list, "DESC"], &["3", "2", "1"]).await;
    p.array(&["SORT", &list, "LIMIT", "1", "1"], &["2"]).await;
    p.array(&["SORT", &list, "BY", "nosort"], &["3", "1", "2"])
        .await;

    let alpha = format!("{PREFIX}sort:alpha");
    p.integer(&["RPUSH", &alpha, "2", "10", "1"], 3).await;
    p.array(&["SORT", &alpha, "ALPHA"], &["1", "10", "2"]).await;
    p.array(&["SORT", &alpha, "ALPHA", "DESC"], &["2", "10", "1"])
        .await;

    let set = format!("{PREFIX}sort:set");
    p.integer(&["SADD", &set, "3", "1", "2"], 3).await;
    p.array(&["SORT", &set, "ASC"], &["1", "2", "3"]).await;

    let by = format!("{PREFIX}sort:by");
    p.integer(&["RPUSH", &by, "c", "a", "b"], 3).await;
    for (member, weight, label) in [
        ("a", "3", "alpha"),
        ("b", "1", "bravo"),
        ("c", "2", "charlie"),
    ] {
        let weight_key = format!("{PREFIX}sort:weight:{member}");
        let label_key = format!("{PREFIX}sort:label:{member}");
        p.status(&["SET", &weight_key, weight], "OK").await;
        p.status(&["SET", &label_key, label], "OK").await;
    }
    let by_pattern = format!("{PREFIX}sort:weight:*");
    let get_pattern = format!("{PREFIX}sort:label:*");
    p.array(
        &[
            "SORT",
            &by,
            "BY",
            &by_pattern,
            "ASC",
            "GET",
            "#",
            "GET",
            &get_pattern,
        ],
        &["b", "bravo", "c", "charlie", "a", "alpha"],
    )
    .await;
    p.array(
        &[
            "SORT",
            &by,
            "BY",
            &by_pattern,
            "DESC",
            "LIMIT",
            "1",
            "1",
            "GET",
            &get_pattern,
        ],
        &["charlie"],
    )
    .await;

    let stored = format!("{PREFIX}sort:stored");
    p.integer(&["SORT", &list, "ASC", "STORE", &stored], 3)
        .await;
    p.array(&["LRANGE", &stored, "0", "-1"], &["1", "2", "3"])
        .await;
}

async fn check_object(p: &mut Probe<'_>) {
    let key = format!("{PREFIX}object:properties");
    p.status(&["SET", &key, "non-integer-object-value"], "OK")
        .await;
    let encoding = p.run(&["OBJECT", "ENCODING", &key]).await;
    let encoding = bulk(encoding.value(), "OBJECT ENCODING");
    assert!(
        !encoding.is_empty(),
        "OBJECT ENCODING should name an encoding"
    );

    let refcount = p.run(&["OBJECT", "REFCOUNT", &key]).await;
    assert!(
        integer(refcount.value(), "OBJECT REFCOUNT") >= 1,
        "OBJECT REFCOUNT should be positive"
    );
}
