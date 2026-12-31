mod deletion;
mod metadata;

use super::Probe;

use redis_transport::Value;

const KEY: &str = "streams:events";
const GROUP: &str = "workers";

fn array(value: Value<'_>) -> Vec<Value<'_>> {
    match value {
        Value::Array(values) => values.collect(),
        _ => panic!("expected RESP2 array"),
    }
}

fn empty_array(value: Value<'_>) -> bool {
    match value {
        Value::NullArray => true,
        Value::Array(values) => values.is_empty(),
        _ => false,
    }
}

fn bulk<'a>(value: Value<'a>) -> &'a [u8] {
    match value {
        Value::Bulk(bytes) => bytes,
        _ => panic!("expected RESP2 bulk string"),
    }
}

fn integer(value: Value<'_>) -> i64 {
    match value {
        Value::Integer(number) => number,
        _ => panic!("expected RESP2 integer"),
    }
}

fn field<'a>(value: Value<'a>, name: &str) -> Value<'a> {
    let values = array(value);
    let (fields, remainder) = values.as_chunks::<2>();
    assert!(remainder.is_empty());
    for &[key, value] in fields {
        if bulk(key) == name.as_bytes() {
            return value;
        }
    }
    panic!("missing RESP2 metadata field");
}

fn entry(value: Value<'_>, id: &str, fields: &[&str]) {
    let parts = array(value);
    assert_eq!(parts.len(), 2);
    assert_eq!(bulk(parts[0]), id.as_bytes());
    let values = array(parts[1]);
    assert_eq!(values.len(), fields.len());
    for (actual, expected) in values.into_iter().zip(fields) {
        assert_eq!(bulk(actual), expected.as_bytes());
    }
}

fn entries(value: Value<'_>, expected: &[(&str, &[&str])]) {
    let values = array(value);
    assert_eq!(values.len(), expected.len());
    for (actual, (id, fields)) in values.into_iter().zip(expected) {
        entry(actual, id, fields);
    }
}

pub(super) fn stream(value: Value<'_>, key: &str, expected: &[(&str, &[&str])]) {
    let streams = array(value);
    assert_eq!(streams.len(), 1);
    let parts = array(streams[0]);
    assert_eq!(parts.len(), 2);
    assert_eq!(bulk(parts[0]), key.as_bytes());
    entries(parts[1], expected);
}

fn pending_record(value: Value<'_>, id: &str, consumer: &str) {
    let parts = array(value);
    assert_eq!(parts.len(), 4);
    assert_eq!(bulk(parts[0]), id.as_bytes());
    assert_eq!(bulk(parts[1]), consumer.as_bytes());
    assert!(integer(parts[2]) >= 0);
    assert!(integer(parts[3]) >= 1);
}

pub(super) fn pending_summary(
    value: Value<'_>,
    count: i64,
    minimum: Option<&str>,
    maximum: Option<&str>,
    expected_owners: &[(&str, i64)],
) {
    let parts = array(value);
    assert_eq!(parts.len(), 4);
    assert_eq!(integer(parts[0]), count);
    match minimum {
        Some(id) => assert_eq!(bulk(parts[1]), id.as_bytes()),
        None => assert!(matches!(parts[1], Value::Null)),
    }
    match maximum {
        Some(id) => assert_eq!(bulk(parts[2]), id.as_bytes()),
        None => assert!(matches!(parts[2], Value::Null)),
    }

    let mut owners = if empty_array(parts[3]) {
        Vec::new()
    } else {
        array(parts[3])
            .into_iter()
            .map(|owner| {
                let pair = array(owner);
                assert_eq!(pair.len(), 2);
                // The XPENDING summary encodes each consumer's count as
                // a bulk string while the total is a RESP2 integer.
                let count = std::str::from_utf8(bulk(pair[1]))
                    .expect("XPENDING consumer count should be ASCII")
                    .parse::<i64>()
                    .expect("XPENDING consumer count should be decimal");
                (bulk(pair[0]).to_vec(), count)
            })
            .collect::<Vec<_>>()
    };
    owners.sort_by(|left, right| left.0.cmp(&right.0));
    let mut expected = expected_owners
        .iter()
        .map(|(name, pending)| (name.as_bytes().to_vec(), *pending))
        .collect::<Vec<_>>();
    expected.sort_by(|left, right| left.0.cmp(&right.0));
    assert_eq!(owners, expected);
}

fn group_metadata(value: Value<'_>, last_id: &str, consumers: i64, pending: i64) {
    let groups = array(value);
    assert_eq!(groups.len(), 1);
    assert_eq!(bulk(field(groups[0], "name")), GROUP.as_bytes());
    assert_eq!(integer(field(groups[0], "consumers")), consumers);
    assert_eq!(integer(field(groups[0], "pending")), pending);
    assert_eq!(
        bulk(field(groups[0], "last-delivered-id")),
        last_id.as_bytes()
    );
}

fn consumer_metadata(value: Value<'_>, expected: &[(&str, i64)]) {
    let mut consumers = array(value)
        .into_iter()
        .map(|consumer| {
            (
                bulk(field(consumer, "name")).to_vec(),
                integer(field(consumer, "pending")),
            )
        })
        .collect::<Vec<_>>();
    consumers.sort_by(|left, right| left.0.cmp(&right.0));
    let mut expected = expected
        .iter()
        .map(|(name, pending)| (name.as_bytes().to_vec(), *pending))
        .collect::<Vec<_>>();
    expected.sort_by(|left, right| left.0.cmp(&right.0));
    assert_eq!(consumers, expected);
}

pub(super) async fn check(p: &mut Probe<'_>) {
    if p.capabilities.version >= super::Version(7, 0, 0) {
        metadata::check(p).await;
    }
    p.bulk(
        &["XADD", KEY, "1-0", "kind", "created", "owner", "one"],
        "1-0",
    )
    .await;
    p.bulk(
        &["XADD", KEY, "1-1", "kind", "updated", "owner", "two"],
        "1-1",
    )
    .await;
    p.bulk(
        &["XADD", KEY, "2-0", "kind", "closed", "owner", "three"],
        "2-0",
    )
    .await;
    p.integer(&["XLEN", KEY], 3).await;

    let forward = p.run(&["XRANGE", KEY, "-", "+"]).await;
    entries(
        forward.value(),
        &[
            ("1-0", &["kind", "created", "owner", "one"]),
            ("1-1", &["kind", "updated", "owner", "two"]),
            ("2-0", &["kind", "closed", "owner", "three"]),
        ],
    );
    let reverse = p.run(&["XREVRANGE", KEY, "+", "-"]).await;
    entries(
        reverse.value(),
        &[
            ("2-0", &["kind", "closed", "owner", "three"]),
            ("1-1", &["kind", "updated", "owner", "two"]),
            ("1-0", &["kind", "created", "owner", "one"]),
        ],
    );
    let read = p.run(&["XREAD", "COUNT", "3", "STREAMS", KEY, "0-0"]).await;
    stream(
        read.value(),
        KEY,
        &[
            ("1-0", &["kind", "created", "owner", "one"]),
            ("1-1", &["kind", "updated", "owner", "two"]),
            ("2-0", &["kind", "closed", "owner", "three"]),
        ],
    );
    p.null_array(&["XREAD", "STREAMS", KEY, "2-0"]).await;

    if p.supports("XINFO|STREAM") {
        let info = p.run(&["XINFO", "STREAM", KEY]).await;
        let info = info.value();
        assert_eq!(integer(field(info, "length")), 3);
        assert_eq!(bulk(field(info, "last-generated-id")), b"2-0");
        entry(
            field(info, "first-entry"),
            "1-0",
            &["kind", "created", "owner", "one"],
        );
        entry(
            field(info, "last-entry"),
            "2-0",
            &["kind", "closed", "owner", "three"],
        );
    }

    p.status(&["XGROUP", "CREATE", KEY, GROUP, "0"], "OK").await;
    let has_create_consumer = p.supports("XGROUP|CREATECONSUMER");
    if has_create_consumer {
        p.integer(&["XGROUP", "CREATECONSUMER", KEY, GROUP, "bob"], 1)
            .await;
        p.integer(&["XGROUP", "CREATECONSUMER", KEY, GROUP, "bob"], 0)
            .await;
    }
    if p.supports("XINFO|GROUPS") {
        let groups = p.run(&["XINFO", "GROUPS", KEY]).await;
        group_metadata(
            groups.value(),
            "0-0",
            if has_create_consumer { 1 } else { 0 },
            0,
        );
    }

    let delivered = p
        .run(&[
            "XREADGROUP",
            "GROUP",
            GROUP,
            "alice",
            "COUNT",
            "2",
            "STREAMS",
            KEY,
            ">",
        ])
        .await;
    stream(
        delivered.value(),
        KEY,
        &[
            ("1-0", &["kind", "created", "owner", "one"]),
            ("1-1", &["kind", "updated", "owner", "two"]),
        ],
    );
    let replay = p
        .run(&["XREADGROUP", "GROUP", GROUP, "alice", "STREAMS", KEY, "0"])
        .await;
    stream(
        replay.value(),
        KEY,
        &[
            ("1-0", &["kind", "created", "owner", "one"]),
            ("1-1", &["kind", "updated", "owner", "two"]),
        ],
    );

    let summary = p.run(&["XPENDING", KEY, GROUP]).await;
    pending_summary(
        summary.value(),
        2,
        Some("1-0"),
        Some("1-1"),
        &[("alice", 2)],
    );
    let details = p.run(&["XPENDING", KEY, GROUP, "-", "+", "10"]).await;
    let details = array(details.value());
    assert_eq!(details.len(), 2);
    pending_record(details[0], "1-0", "alice");
    pending_record(details[1], "1-1", "alice");

    if p.supports("XAUTOCLAIM") {
        let claimed = p
            .run(&[
                "XAUTOCLAIM",
                KEY,
                GROUP,
                "bob",
                "0",
                "0-0",
                "COUNT",
                "1",
                "JUSTID",
            ])
            .await;
        let claimed = array(claimed.value());
        assert!(claimed.len() == 2 || claimed.len() == 3);
        assert!(!bulk(claimed[0]).is_empty());
        let ids = array(claimed[1]);
        assert_eq!(ids.len(), 1);
        assert_eq!(bulk(ids[0]), b"1-0");
        if let Some(deleted) = claimed.get(2) {
            assert!(empty_array(*deleted));
        }
    } else {
        let claimed = p.run(&["XCLAIM", KEY, GROUP, "bob", "0", "1-0"]).await;
        entries(
            claimed.value(),
            &[("1-0", &["kind", "created", "owner", "one"])],
        );
    }
    let claimed = p.run(&["XCLAIM", KEY, GROUP, "carol", "0", "1-1"]).await;
    entries(
        claimed.value(),
        &[("1-1", &["kind", "updated", "owner", "two"])],
    );

    let details = p.run(&["XPENDING", KEY, GROUP, "-", "+", "10"]).await;
    let details = array(details.value());
    assert_eq!(details.len(), 2);
    pending_record(details[0], "1-0", "bob");
    pending_record(details[1], "1-1", "carol");
    let summary = p.run(&["XPENDING", KEY, GROUP]).await;
    pending_summary(
        summary.value(),
        2,
        Some("1-0"),
        Some("1-1"),
        &[("bob", 1), ("carol", 1)],
    );

    if p.supports("XINFO|GROUPS") {
        let groups = p.run(&["XINFO", "GROUPS", KEY]).await;
        group_metadata(groups.value(), "1-1", 3, 2);
    }
    if p.supports("XINFO|CONSUMERS") {
        let consumers = p.run(&["XINFO", "CONSUMERS", KEY, GROUP]).await;
        consumer_metadata(consumers.value(), &[("alice", 0), ("bob", 1), ("carol", 1)]);
    }

    p.integer(&["XACK", KEY, GROUP, "1-0"], 1).await;
    p.integer(&["XACK", KEY, GROUP, "1-0"], 0).await;
    let summary = p.run(&["XPENDING", KEY, GROUP]).await;
    pending_summary(
        summary.value(),
        1,
        Some("1-1"),
        Some("1-1"),
        &[("carol", 1)],
    );
    p.integer(&["XGROUP", "DELCONSUMER", KEY, GROUP, "carol"], 1)
        .await;
    let summary = p.run(&["XPENDING", KEY, GROUP]).await;
    pending_summary(summary.value(), 0, None, None, &[]);

    p.status(&["XGROUP", "SETID", KEY, GROUP, "1-0"], "OK")
        .await;
    if p.supports("XINFO|GROUPS") {
        let groups = p.run(&["XINFO", "GROUPS", KEY]).await;
        group_metadata(groups.value(), "1-0", 2, 0);
    }
    let rewound = p
        .run(&[
            "XREADGROUP",
            "GROUP",
            GROUP,
            "alice",
            "COUNT",
            "2",
            "STREAMS",
            KEY,
            ">",
        ])
        .await;
    stream(
        rewound.value(),
        KEY,
        &[
            ("1-1", &["kind", "updated", "owner", "two"]),
            ("2-0", &["kind", "closed", "owner", "three"]),
        ],
    );
    p.integer(&["XACK", KEY, GROUP, "1-1", "2-0"], 2).await;
    p.null_array(&["XREADGROUP", "GROUP", GROUP, "alice", "STREAMS", KEY, ">"])
        .await;
    let summary = p.run(&["XPENDING", KEY, GROUP]).await;
    pending_summary(summary.value(), 0, None, None, &[]);

    p.integer(&["XGROUP", "DELCONSUMER", KEY, GROUP, "alice"], 0)
        .await;
    p.integer(&["XGROUP", "DESTROY", KEY, GROUP], 1).await;
    p.integer(&["XGROUP", "DESTROY", KEY, GROUP], 0).await;
    // The omitted marker is exact and works on the Redis 5 stream baseline.
    p.integer(&["XTRIM", KEY, "MAXLEN", "1"], 2).await;
    let retained = p.run(&["XRANGE", KEY, "-", "+"]).await;
    entries(
        retained.value(),
        &[("2-0", &["kind", "closed", "owner", "three"])],
    );
    p.integer(&["XDEL", KEY, "2-0"], 1).await;
    p.integer(&["XLEN", KEY], 0).await;
    p.integer(&["DEL", KEY], 1).await;
    p.integer(&["EXISTS", KEY], 0).await;

    if p.supports("XACKDEL") {
        const ACKDEL_KEY: &str = "streams:ackdel";
        p.bulk(&["XADD", ACKDEL_KEY, "7-0", "kind", "finished"], "7-0")
            .await;
        p.status(&["XGROUP", "CREATE", ACKDEL_KEY, GROUP, "0"], "OK")
            .await;
        let delivered = p
            .run(&[
                "XREADGROUP",
                "GROUP",
                GROUP,
                "ack-worker",
                "STREAMS",
                ACKDEL_KEY,
                ">",
            ])
            .await;
        stream(
            delivered.value(),
            ACKDEL_KEY,
            &[("7-0", &["kind", "finished"])],
        );
        let acknowledged = p
            .run(&["XACKDEL", ACKDEL_KEY, GROUP, "ACKED", "IDS", "1", "7-0"])
            .await;
        let statuses = array(acknowledged.value());
        assert_eq!(statuses.len(), 1);
        assert_eq!(integer(statuses[0]), 1);
        p.integer(&["XLEN", ACKDEL_KEY], 0).await;
        let pending = p.run(&["XPENDING", ACKDEL_KEY, GROUP]).await;
        pending_summary(pending.value(), 0, None, None, &[]);
        p.integer(&["XGROUP", "DESTROY", ACKDEL_KEY, GROUP], 1)
            .await;
        p.integer(&["DEL", ACKDEL_KEY], 1).await;
    }

    deletion::check(p).await;
}
