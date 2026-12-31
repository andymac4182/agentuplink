//! Live semantics for RESP2 commands that need an exclusively leased socket.

use std::time::Duration;

use redis_transport::{Kind, Place, Reply, Request, Sent, Stage, Value};
use tokio::time::Instant;

use super::LiveLease;

const DEADLINE: Duration = Duration::from_secs(5);
const AVAILABLE: &str = "0.05";
const EMPTY: &str = "0.001";
const STREAM_AVAILABLE_MS: &str = "50";
const STREAM_EMPTY_MS: &str = "1";

fn request(command: &str, arguments: &[&str]) -> Request {
    Request::new(command).args(arguments.iter().copied())
}

async fn send(lease: &mut LiveLease, request: Request, command: &str) -> Reply {
    lease
        .run(request, Instant::now() + DEADLINE)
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

async fn ordinary(lease: &mut LiveLease, command: &str, arguments: &[&str]) -> Reply {
    send(lease, request(command, arguments), command).await
}

async fn blocking(lease: &mut LiveLease, command: &str, arguments: &[&str]) -> Reply {
    let request = request(command, arguments);
    assert_eq!(
        request.place(),
        Place::Leased,
        "{command} must be routed to a leased connection"
    );
    send(lease, request, command).await
}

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

async fn integer(lease: &mut LiveLease, command: &str, arguments: &[&str], expected: i64) {
    let reply = ordinary(lease, command, arguments).await;
    assert!(
        matches!(reply.value(), Value::Integer(actual) if actual == expected),
        "{command} should return integer {expected}"
    );
}

async fn status(lease: &mut LiveLease, command: &str, arguments: &[&str], expected: &str) {
    let reply = ordinary(lease, command, arguments).await;
    assert!(
        matches!(reply.value(), Value::Status(actual) if actual == expected.as_bytes()),
        "{command} should return status {expected}"
    );
}

fn expect_bulk(value: Value<'_>, command: &str, expected: &str) {
    assert_eq!(bulk(value, command), expected.as_bytes(), "{command} value");
}

fn expect_bulks(value: Value<'_>, command: &str, expected: &[&str]) {
    let actual = array(value, command);
    assert_eq!(actual.len(), expected.len(), "{command} array length");
    for (actual, expected) in actual.into_iter().zip(expected) {
        expect_bulk(actual, command, expected);
    }
}

fn expect_pair(value: Value<'_>, command: &str, key: &str, item: &str) {
    let parts = array(value, command);
    assert_eq!(parts.len(), 2, "{command} reply length");
    expect_bulk(parts[0], command, key);
    expect_bulk(parts[1], command, item);
}

fn expect_null_bulk(reply: &Reply, command: &str) {
    assert!(
        matches!(reply.value(), Value::Null),
        "{command} timeout should be a RESP2 null bulk string"
    );
}

fn expect_null_array(reply: &Reply, command: &str) {
    assert!(
        matches!(reply.value(), Value::NullArray),
        "{command} timeout should be a RESP2 null array"
    );
}

async fn range(lease: &mut LiveLease, key: &str, expected: &[&str]) {
    let reply = ordinary(lease, "LRANGE", &[key, "0", "-1"]).await;
    expect_bulks(reply.value(), "LRANGE", expected);
}

pub(super) async fn check(lease: &mut LiveLease) {
    blocking_lists(lease).await;
    blocking_sorted_sets(lease).await;
    blocking_streams(lease).await;
    a_refusal_keeps_the_lease_aligned(lease).await;
}

async fn blocking_lists(lease: &mut LiveLease) {
    let blpop_first = "leased:blocking:blpop:first";
    let blpop_second = "leased:blocking:blpop:second";
    integer(lease, "RPUSH", &[blpop_first, "head", "tail"], 2).await;
    integer(lease, "RPUSH", &[blpop_second, "other"], 1).await;
    let reply = blocking(lease, "BLPOP", &[blpop_first, blpop_second, AVAILABLE]).await;
    expect_pair(reply.value(), "BLPOP", blpop_first, "head");
    range(lease, blpop_first, &["tail"]).await;
    range(lease, blpop_second, &["other"]).await;

    let brpop_first = "leased:blocking:brpop:first";
    let brpop_second = "leased:blocking:brpop:second";
    integer(lease, "RPUSH", &[brpop_first, "first", "last"], 2).await;
    integer(lease, "RPUSH", &[brpop_second, "other"], 1).await;
    let reply = blocking(lease, "BRPOP", &[brpop_first, brpop_second, AVAILABLE]).await;
    expect_pair(reply.value(), "BRPOP", brpop_first, "last");
    range(lease, brpop_first, &["first"]).await;
    range(lease, brpop_second, &["other"]).await;

    let moving_source = "leased:blocking:brpoplpush:source";
    let moving_destination = "leased:blocking:brpoplpush:destination";
    integer(lease, "RPUSH", &[moving_source, "first", "last"], 2).await;
    integer(lease, "RPUSH", &[moving_destination, "existing"], 1).await;
    let reply = blocking(
        lease,
        "BRPOPLPUSH",
        &[moving_source, moving_destination, AVAILABLE],
    )
    .await;
    expect_bulk(reply.value(), "BRPOPLPUSH", "last");
    range(lease, moving_source, &["first"]).await;
    range(lease, moving_destination, &["last", "existing"]).await;

    let move_source = "leased:blocking:blmove:source";
    let move_destination = "leased:blocking:blmove:destination";
    integer(lease, "RPUSH", &[move_source, "left", "right"], 2).await;
    integer(lease, "RPUSH", &[move_destination, "existing"], 1).await;
    let reply = blocking(
        lease,
        "BLMOVE",
        &[move_source, move_destination, "LEFT", "RIGHT", AVAILABLE],
    )
    .await;
    expect_bulk(reply.value(), "BLMOVE", "left");
    range(lease, move_source, &["right"]).await;
    range(lease, move_destination, &["existing", "left"]).await;

    let pop_empty = "leased:blocking:blmpop:empty";
    let pop_items = "leased:blocking:blmpop:items";
    integer(lease, "RPUSH", &[pop_items, "one", "two", "three"], 3).await;
    let reply = blocking(
        lease,
        "BLMPOP",
        &[AVAILABLE, "2", pop_empty, pop_items, "LEFT", "COUNT", "2"],
    )
    .await;
    let parts = array(reply.value(), "BLMPOP");
    assert_eq!(parts.len(), 2, "BLMPOP top-level reply length");
    expect_bulk(parts[0], "BLMPOP key", pop_items);
    expect_bulks(parts[1], "BLMPOP values", &["one", "two"]);
    range(lease, pop_items, &["three"]).await;

    if command_supported(lease, "BLMOVEM").await {
        let move_many_source = "leased:blocking:blmovem:source";
        let move_many_destination = "leased:blocking:blmovem:destination";
        integer(
            lease,
            "RPUSH",
            &[move_many_source, "one", "two", "three"],
            3,
        )
        .await;
        integer(lease, "RPUSH", &[move_many_destination, "existing"], 1).await;
        let reply = blocking(
            lease,
            "BLMOVEM",
            &[
                move_many_source,
                move_many_destination,
                "LEFT",
                "RIGHT",
                AVAILABLE,
                "COUNT",
                "2",
                "OBO",
            ],
        )
        .await;
        expect_bulks(reply.value(), "BLMOVEM", &["one", "two"]);
        range(lease, move_many_source, &["three"]).await;
        range(lease, move_many_destination, &["existing", "one", "two"]).await;
        expect_null_array(
            &blocking(
                lease,
                "BLMOVEM",
                &[
                    "leased:blocking:timeout:blmovem:source",
                    "leased:blocking:timeout:blmovem:destination",
                    "LEFT",
                    "RIGHT",
                    EMPTY,
                    "COUNT",
                    "2",
                    "OBO",
                ],
            )
            .await,
            "BLMOVEM",
        );
    }

    for (command, arguments) in [
        ("BLPOP", vec!["leased:blocking:timeout:blpop", EMPTY]),
        ("BRPOP", vec!["leased:blocking:timeout:brpop", EMPTY]),
    ] {
        expect_null_array(
            &blocking(lease, command, &arguments).await,
            command,
        );
    }
    expect_null_bulk(
        &blocking(
            lease,
            "BRPOPLPUSH",
            &[
                "leased:blocking:timeout:brpoplpush:source",
                "leased:blocking:timeout:brpoplpush:destination",
                EMPTY,
            ],
        )
        .await,
        "BRPOPLPUSH",
    );
    expect_null_bulk(
        &blocking(
            lease,
            "BLMOVE",
            &[
                "leased:blocking:timeout:blmove:source",
                "leased:blocking:timeout:blmove:destination",
                "LEFT",
                "RIGHT",
                EMPTY,
            ],
        )
        .await,
        "BLMOVE",
    );
    expect_null_array(
        &blocking(
            lease,
            "BLMPOP",
            &[
                EMPTY,
                "2",
                "leased:blocking:timeout:blmpop:first",
                "leased:blocking:timeout:blmpop:second",
                "LEFT",
                "COUNT",
                "2",
            ],
        )
        .await,
        "BLMPOP",
    );
}

async fn blocking_sorted_sets(lease: &mut LiveLease) {
    let minimum = "leased:blocking:bzpopmin";
    integer(lease, "ZADD", &[minimum, "1", "alpha", "3", "omega"], 2).await;
    let reply = blocking(lease, "BZPOPMIN", &[minimum, AVAILABLE]).await;
    expect_bulks(reply.value(), "BZPOPMIN", &[minimum, "alpha", "1"]);
    let reply = ordinary(lease, "ZRANGE", &[minimum, "0", "-1", "WITHSCORES"]).await;
    expect_bulks(reply.value(), "ZRANGE", &["omega", "3"]);

    let maximum = "leased:blocking:bzpopmax";
    integer(lease, "ZADD", &[maximum, "2", "beta", "4", "delta"], 2).await;
    let reply = blocking(lease, "BZPOPMAX", &[maximum, AVAILABLE]).await;
    expect_bulks(reply.value(), "BZPOPMAX", &[maximum, "delta", "4"]);
    let reply = ordinary(lease, "ZRANGE", &[maximum, "0", "-1", "WITHSCORES"]).await;
    expect_bulks(reply.value(), "ZRANGE", &["beta", "2"]);

    let multi_min_first = "leased:blocking:bzmpop:min:first";
    let multi_min_second = "leased:blocking:bzmpop:min:second";
    integer(
        lease,
        "ZADD",
        &[multi_min_first, "1", "one", "2", "two"],
        2,
    )
    .await;
    integer(lease, "ZADD", &[multi_min_second, "0", "zero"], 1).await;
    let reply = blocking(
        lease,
        "BZMPOP",
        &[
            AVAILABLE,
            "2",
            multi_min_first,
            multi_min_second,
            "MIN",
            "COUNT",
            "2",
        ],
    )
    .await;
    let parts = array(reply.value(), "BZMPOP MIN");
    assert_eq!(parts.len(), 2, "BZMPOP MIN top-level reply length");
    expect_bulk(parts[0], "BZMPOP MIN key", multi_min_first);
    let entries = array(parts[1], "BZMPOP MIN entries");
    assert_eq!(entries.len(), 2, "BZMPOP MIN count");
    expect_bulks(entries[0], "BZMPOP MIN first entry", &["one", "1"]);
    expect_bulks(entries[1], "BZMPOP MIN second entry", &["two", "2"]);

    let multi_max = "leased:blocking:bzmpop:max";
    integer(lease, "ZADD", &[multi_max, "2", "middle", "5", "top"], 2).await;
    let reply = blocking(
        lease,
        "BZMPOP",
        &[AVAILABLE, "1", multi_max, "MAX", "COUNT", "1"],
    )
    .await;
    let parts = array(reply.value(), "BZMPOP MAX");
    assert_eq!(parts.len(), 2, "BZMPOP MAX top-level reply length");
    expect_bulk(parts[0], "BZMPOP MAX key", multi_max);
    let entries = array(parts[1], "BZMPOP MAX entries");
    assert_eq!(entries.len(), 1, "BZMPOP MAX count");
    expect_bulks(entries[0], "BZMPOP MAX entry", &["top", "5"]);
    let reply = ordinary(lease, "ZRANGE", &[multi_max, "0", "-1", "WITHSCORES"]).await;
    expect_bulks(reply.value(), "ZRANGE", &["middle", "2"]);

    for (command, arguments) in [
        (
            "BZPOPMIN",
            vec!["leased:blocking:timeout:bzpopmin", EMPTY],
        ),
        (
            "BZPOPMAX",
            vec!["leased:blocking:timeout:bzpopmax", EMPTY],
        ),
    ] {
        expect_null_array(&blocking(lease, command, &arguments).await, command);
    }
    expect_null_array(
        &blocking(
            lease,
            "BZMPOP",
            &[
                EMPTY,
                "2",
                "leased:blocking:timeout:bzmpop:first",
                "leased:blocking:timeout:bzmpop:second",
                "MIN",
            ],
        )
        .await,
        "BZMPOP",
    );
}

async fn blocking_streams(lease: &mut LiveLease) {
    let read_key = "leased:blocking:xread";
    let added = ordinary(
        lease,
        "XADD",
        &[read_key, "1-0", "kind", "created", "owner", "one"],
    )
    .await;
    assert!(matches!(added.value(), Value::Bulk(b"1-0")));
    let reply = blocking(
        lease,
        "XREAD",
        &[
            "COUNT",
            "1",
            "BLOCK",
            STREAM_AVAILABLE_MS,
            "STREAMS",
            read_key,
            "0-0",
        ],
    )
    .await;
    expect_stream_read(
        reply.value(),
        "XREAD",
        read_key,
        "1-0",
        &["kind", "created", "owner", "one"],
    );
    expect_null_array(
        &blocking(
            lease,
            "XREAD",
            &["BLOCK", STREAM_EMPTY_MS, "STREAMS", read_key, "$"],
        )
        .await,
        "XREAD",
    );

    let group_key = "leased:blocking:xreadgroup";
    let added = ordinary(
        lease,
        "XADD",
        &[group_key, "2-0", "kind", "queued", "owner", "two"],
    )
    .await;
    assert!(matches!(added.value(), Value::Bulk(b"2-0")));
    status(lease, "XGROUP", &["CREATE", group_key, "leased-workers", "0-0"], "OK").await;
    let reply = blocking(
        lease,
        "XREADGROUP",
        &[
            "GROUP",
            "leased-workers",
            "worker-a",
            "COUNT",
            "1",
            "BLOCK",
            STREAM_AVAILABLE_MS,
            "STREAMS",
            group_key,
            ">",
        ],
    )
    .await;
    expect_stream_read(
        reply.value(),
        "XREADGROUP",
        group_key,
        "2-0",
        &["kind", "queued", "owner", "two"],
    );
    let reply = ordinary(lease, "XPENDING", &[group_key, "leased-workers"]).await;
    let pending = array(reply.value(), "XPENDING");
    assert_eq!(pending.len(), 4, "XPENDING summary reply length");
    assert!(matches!(pending[0], Value::Integer(1)), "pending count");
    assert_eq!(bulk(pending[1], "XPENDING minimum id"), b"2-0");
    assert_eq!(bulk(pending[2], "XPENDING maximum id"), b"2-0");
    let consumers = array(pending[3], "XPENDING consumers");
    assert_eq!(consumers.len(), 1, "XPENDING consumer count");
    let consumer = array(consumers[0], "XPENDING consumer");
    assert_eq!(consumer.len(), 2, "XPENDING consumer fields");
    assert_eq!(bulk(consumer[0], "XPENDING consumer name"), b"worker-a");
    assert_eq!(bulk(consumer[1], "XPENDING consumer pending"), b"1");
    expect_null_array(
        &blocking(
            lease,
            "XREADGROUP",
            &[
                "GROUP",
                "leased-workers",
                "worker-a",
                "BLOCK",
                STREAM_EMPTY_MS,
                "STREAMS",
                group_key,
                ">",
            ],
        )
        .await,
        "XREADGROUP",
    );
}

fn expect_stream_read(
    value: Value<'_>,
    command: &str,
    key: &str,
    id: &str,
    fields: &[&str],
) {
    let streams = array(value, command);
    assert_eq!(streams.len(), 1, "{command} stream count");
    let stream = array(streams[0], command);
    assert_eq!(stream.len(), 2, "{command} stream tuple length");
    expect_bulk(stream[0], command, key);
    let entries = array(stream[1], command);
    assert_eq!(entries.len(), 1, "{command} entry count");
    let entry = array(entries[0], command);
    assert_eq!(entry.len(), 2, "{command} entry tuple length");
    expect_bulk(entry[0], command, id);
    expect_bulks(entry[1], command, fields);
}

async fn a_refusal_keeps_the_lease_aligned(lease: &mut LiveLease) {
    let request = request("MONITOR", &[]);
    assert_eq!(request.place(), Place::Refused);
    let error = lease
        .run(request, Instant::now() + DEADLINE)
        .await
        .expect_err("MONITOR must be refused before it reaches Redis");
    assert!(matches!(error.kind(), Kind::Refused(_)));
    assert_eq!((error.stage(), error.sent()), (Stage::Check, Sent::No));

    let reply = ordinary(lease, "PING", &[]).await;
    assert!(
        matches!(reply.value(), Value::Status(b"PONG")),
        "the leased lane must stay aligned after a refused command"
    );
}

async fn command_supported(lease: &mut LiveLease, command: &str) -> bool {
    let reply = ordinary(lease, "COMMAND", &["INFO", command]).await;
    let mut entries = array(reply.value(), "COMMAND INFO");
    assert_eq!(entries.len(), 1, "COMMAND INFO result count for {command}");
    match entries.pop().expect("one COMMAND INFO result") {
        Value::Array(_) => true,
        Value::Null => false,
        other => panic!("COMMAND INFO {command} returned unexpected {other:?}"),
    }
}
