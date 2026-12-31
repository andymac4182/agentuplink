use std::collections::{HashMap, HashSet};

use redis_transport::{Kind, Place, Reply, Request, Sent, Stage, Value};

use super::{Probe, ServerTime, array, bulk, integer, scan, server_time};

const PREFIX: &str = "semantics:keyspace:";
const SCAN_A: &str = "semantics:keyspace:scan:string:a";
const SCAN_B: &str = "semantics:keyspace:scan:string:b";
const SCAN_C: &str = "semantics:keyspace:scan:string:c";
const SCAN_WRONG_TYPE: &str = "semantics:keyspace:scan:string:not-a-string";
const SCAN_PATTERN: &str = "semantics:keyspace:scan:string:*";
const KEYS_PATTERN: &str = "semantics:keyspace:keys:scope:item:*";
const KEYS_A: &str = "semantics:keyspace:keys:scope:item:a";
const KEYS_B: &str = "semantics:keyspace:keys:scope:item:b";
const KEYS_OUTSIDE_SCOPE: &str = "semantics:keyspace:keys:other:item:c";

const DUMP_SOURCE: &str = "semantics:keyspace:dump:source";
const DUMP_REPLACEMENT_SOURCE: &str = "semantics:keyspace:dump:replacement-source";
const RESTORE_TARGET: &str = "semantics:keyspace:dump:restored";
const DUMP_VALUE: &[u8] = b"source\0binary\xffvalue";
const REPLACEMENT_VALUE: &[u8] = b"replacement\0binary\xfevalue";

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

pub(super) async fn check(p: &mut Probe<'_>) {
    check_keyspace_commands(p).await;
    check_key_operations(p).await;
    check_expiry(p).await;
    check_scans(p).await;
    check_sort(p).await;
    check_object(p).await;
}

async fn check_keyspace_commands(p: &mut Probe<'_>) {
    check_keys(p).await;
    check_dbsize(p).await;
    check_randomkey(p).await;
    check_touch(p).await;
    check_dump_restore(p).await;
    check_database_moves(p).await;
}

// The semantic gate starts a separate disposable Redis for each lane.
// Restore the original database before the rest of the gate runs.
async fn check_database_moves(p: &mut Probe<'_>) {
    let (anchor, moving) = (
        "semantics:keyspace:db:anchor",
        "semantics:keyspace:db:moving",
    );
    p.status(&["SET", anchor, "db-zero"], "OK").await;
    p.status(&["SET", moving, "relocated"], "OK").await;
    p.integer(&["MOVE", moving, "1"], 1).await;
    p.integer(&["MOVE", moving, "1"], 0).await;
    p.null(&["GET", moving]).await;

    p.status(&["SWAPDB", "0", "1"], "OK").await;
    p.null(&["GET", anchor]).await;
    p.bulk(&["GET", moving], "relocated").await;
    p.status(&["SWAPDB", "0", "1"], "OK").await;
    p.bulk(&["GET", anchor], "db-zero").await;
    p.null(&["GET", moving]).await;
}

async fn check_keys(p: &mut Probe<'_>) {
    for key in [KEYS_A, KEYS_B, KEYS_OUTSIDE_SCOPE] {
        p.status(&["SET", key, "synthetic-keyspace-value"], "OK")
            .await;
    }

    let reply = p.run(&["KEYS", KEYS_PATTERN]).await;
    let found = array(reply.value(), "KEYS")
        .into_iter()
        .map(|value| bulk(value, "KEYS").to_vec())
        .collect::<HashSet<_>>();
    let expected = HashSet::from([KEYS_A, KEYS_B].map(|key| key.as_bytes().to_vec()));
    assert_eq!(found, expected, "KEYS exact scoped pattern contents");
}

async fn check_dbsize(p: &mut Probe<'_>) {
    let key = format!("{PREFIX}dbsize:delta:single");
    p.integer(&["EXISTS", &key], 0).await;
    let before = integer(p.run(&["DBSIZE"]).await.value(), "DBSIZE");
    p.status(&["SET", &key, "synthetic-dbsize-value"], "OK")
        .await;
    let after = integer(p.run(&["DBSIZE"]).await.value(), "DBSIZE");
    assert_eq!(after, before + 1, "DBSIZE after one new scoped key");
}

async fn check_randomkey(p: &mut Probe<'_>) {
    p.status(
        &["SET", "semantics:keyspace:randomkey:sentinel", "present"],
        "OK",
    )
    .await;
    let reply = p.run(&["RANDOMKEY"]).await;
    let selected = match reply.value() {
        Value::Bulk(key) => key.to_vec(),
        _ => panic!("RANDOMKEY on a non-empty server should return a RESP2 bulk string"),
    };
    let exists = run_raw(p, Request::new("EXISTS").arg(&selected), "EXISTS").await;
    assert_eq!(
        integer(exists.value(), "EXISTS"),
        1,
        "RANDOMKEY selected key"
    );
}

async fn check_touch(p: &mut Probe<'_>) {
    let first = format!("{PREFIX}touch:first");
    let second = format!("{PREFIX}touch:second");
    p.status(&["SET", &first, "one"], "OK").await;
    p.status(&["SET", &second, "two"], "OK").await;
    p.integer(
        &["TOUCH", &first, &second, "semantics:keyspace:touch:missing"],
        2,
    )
    .await;
}

async fn check_dump_restore(p: &mut Probe<'_>) {
    let set = run_raw(
        p,
        Request::new("SET").arg(DUMP_SOURCE).arg(DUMP_VALUE),
        "SET",
    )
    .await;
    assert!(
        matches!(set.value(), Value::Status(value) if value == b"OK"),
        "SET binary source should return a RESP2 status"
    );

    let dump = dump_bytes(p, DUMP_SOURCE).await;
    let restored = run_raw(p, restore_request(RESTORE_TARGET, &dump, false), "RESTORE").await;
    assert!(
        matches!(restored.value(), Value::Status(value) if value == b"OK"),
        "RESTORE with ttl=0 should return a RESP2 status"
    );
    assert_binary_value(p, RESTORE_TARGET, DUMP_VALUE).await;
    p.integer(&["PTTL", RESTORE_TARGET], -1).await;

    expect_server_error(
        p,
        restore_request(RESTORE_TARGET, &dump, false),
        "RESTORE",
        "BUSYKEY",
    )
    .await;

    let set = run_raw(
        p,
        Request::new("SET")
            .arg(DUMP_REPLACEMENT_SOURCE)
            .arg(REPLACEMENT_VALUE),
        "SET",
    )
    .await;
    assert!(
        matches!(set.value(), Value::Status(value) if value == b"OK"),
        "SET binary replacement source should return a RESP2 status"
    );
    let replacement_dump = dump_bytes(p, DUMP_REPLACEMENT_SOURCE).await;
    let replaced = run_raw(
        p,
        restore_request(RESTORE_TARGET, &replacement_dump, true),
        "RESTORE",
    )
    .await;
    assert!(
        matches!(replaced.value(), Value::Status(value) if value == b"OK"),
        "RESTORE REPLACE with ttl=0 should return a RESP2 status"
    );
    assert_binary_value(p, RESTORE_TARGET, REPLACEMENT_VALUE).await;
    p.integer(&["PTTL", RESTORE_TARGET], -1).await;
}

async fn dump_bytes(p: &mut Probe<'_>, key: &str) -> Vec<u8> {
    let reply = p.run(&["DUMP", key]).await;
    match reply.value() {
        Value::Bulk(bytes) => bytes.to_vec(),
        _ => panic!("DUMP existing key should return a RESP2 bulk string"),
    }
}

fn restore_request(key: &str, dump: &[u8], replace: bool) -> Request {
    let request = Request::new("RESTORE").arg(key).arg("0").arg(dump);
    if replace {
        request.arg("REPLACE")
    } else {
        request
    }
}

async fn assert_binary_value(p: &mut Probe<'_>, key: &str, expected: &[u8]) {
    let reply = run_raw(p, Request::new("GET").arg(key), "GET").await;
    assert!(
        matches!(reply.value(), Value::Bulk(value) if value == expected),
        "GET after RESTORE should preserve exact binary bytes"
    );
}

async fn run_raw(p: &mut Probe<'_>, request: Request, command: &'static str) -> Reply {
    p.client
        .execute_request(command, request, Place::Shared)
        .await
        .unwrap_or_else(|error| {
            panic!(
                "{command} failed: {:?}, {:?}, {:?}",
                error.kind(),
                error.stage(),
                error.sent()
            )
        })
}

async fn expect_server_error(
    p: &mut Probe<'_>,
    request: Request,
    command: &'static str,
    expected: &'static str,
) {
    let error = p
        .client
        .execute_request(command, request, Place::Shared)
        .await
        .expect_err("server should reject duplicate RESTORE without REPLACE");
    assert_eq!(
        (error.stage(), error.sent()),
        (Stage::Reply, Sent::Answered),
        "{command} rejection should be a complete server reply"
    );
    assert!(
        matches!(error.kind(), Kind::Server(server) if server.code() == Some(expected)),
        "{command} rejection should use the {expected} server error"
    );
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
    let reply = p.run(&[command, key, amount.as_str(), condition]).await;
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
    let found = scan::members(
        p,
        &["SCAN"],
        &["MATCH", SCAN_PATTERN, "COUNT", "16", "TYPE", "string"],
    )
    .await;
    assert_eq!(found, expected, "SCAN MATCH and TYPE contents");

    let hash = format!("{PREFIX}hscan");
    p.integer(
        &[
            "HSET", &hash, "field:a", "alpha", "field:b", "bravo", "skip:c", "ignored",
        ],
        3,
    )
    .await;
    let hash_pairs = scan::pairs(p, &["HSCAN", &hash], &["MATCH", "field:*", "COUNT", "1"]).await;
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
    let members = scan::members(p, &["SSCAN", &set], &["MATCH", "member:*", "COUNT", "1"]).await;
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
    let scores = scan::pairs(p, &["ZSCAN", &zset], &["MATCH", "member:*", "COUNT", "1"]).await;
    assert_eq!(
        scores,
        HashMap::from([
            (b"member:a".to_vec(), b"1".to_vec()),
            (b"member:b".to_vec(), b"2".to_vec()),
        ]),
        "ZSCAN MATCH members and scores"
    );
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
