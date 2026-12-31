//! RESP2 semantics for per-field hash expiry and Redis 8 hash helpers.
//!
//! Capability selection is made by the parent probe from INFO server and a
//! fixed COMMAND INFO allowlist. Keys and values are synthetic.

use redis_transport::Value;

use super::{Probe, array, server_time};

const KEY: &str = "semantics:hash-expiry:fields";
const FIELD_EXPIRY: &[&str] = &[
    "HEXPIRE",
    "HEXPIREAT",
    "HEXPIRETIME",
    "HPERSIST",
    "HPEXPIRE",
    "HPEXPIREAT",
    "HPEXPIRETIME",
    "HPTTL",
    "HTTL",
];

fn integers(value: Value<'_>, command: &str) -> Vec<i64> {
    array(value, command)
        .into_iter()
        .map(|value| match value {
            Value::Integer(number) => number,
            _ => panic!("{command} array item should be a RESP2 integer"),
        })
        .collect()
}

fn values(value: Value<'_>, command: &str, expected: &[Option<&[u8]>]) {
    let actual = array(value, command);
    assert_eq!(actual.len(), expected.len(), "{command} result count");
    for (actual, expected) in actual.into_iter().zip(expected) {
        match (actual, expected) {
            (Value::Bulk(actual), Some(expected)) => {
                assert_eq!(actual, *expected, "{command} bulk value")
            }
            (Value::Null, None) => {}
            _ => panic!("{command} array item should be the expected RESP2 bulk or null"),
        }
    }
}

async fn field_integers(
    p: &mut Probe<'_>,
    command: &str,
    key: &str,
    options: &[&str],
    fields: &[&str],
) -> Vec<i64> {
    let count = fields.len().to_string();
    let mut arguments = Vec::with_capacity(4 + options.len() + fields.len());
    arguments.extend([command, key]);
    arguments.extend_from_slice(options);
    arguments.extend(["FIELDS", count.as_str()]);
    arguments.extend_from_slice(fields);
    let reply = p.run(&arguments).await;
    integers(reply.value(), command)
}

async fn expect_fields(
    p: &mut Probe<'_>,
    command: &str,
    key: &str,
    options: &[&str],
    fields: &[&str],
    expected: &[i64],
) {
    let actual = field_integers(p, command, key, options, fields).await;
    assert_eq!(actual.as_slice(), expected, "{command} field results");
}

pub(super) async fn check(p: &mut Probe<'_>) {
    if FIELD_EXPIRY.iter().all(|name| p.supports(name)) {
        check_field_expiry(p).await;
        check_field_conditions(p).await;
    } else {
        println!(
            "Skipping hash-field expiry family on {} {}",
            p.capabilities.flavor, p.capabilities.version
        );
    }

    if p.supports("HGETDEL") {
        check_hgetdel(p).await;
    }
    if p.supports("HGETEX") && p.supports("HTTL") && p.supports("HPEXPIRETIME") {
        check_hgetex(p).await;
    } else if p.supports("HGETEX") {
        println!("Skipping HGETEX expiry read-back without HTTL and HPEXPIRETIME");
    }
    if p.supports("HSETEX") && p.supports("HPTTL") {
        check_hsetex(p).await;
    } else if p.supports("HSETEX") {
        println!("Skipping HSETEX expiry read-back without HPTTL");
    }
}

async fn check_field_expiry(p: &mut Probe<'_>) {
    p.integer(
        &[
            "HSET",
            KEY,
            "relative-seconds",
            "one",
            "relative-milliseconds",
            "two",
            "absolute-seconds",
            "three",
            "absolute-milliseconds",
            "four",
            "persistent",
            "five",
        ],
        5,
    )
    .await;

    let now = server_time(p).await;
    let expires_seconds = (now.seconds + 14_400).to_string();
    let expires_milliseconds = (now.milliseconds + 14_400_000).to_string();
    for (command, deadline, field) in [
        ("HEXPIRE", "14400", "relative-seconds"),
        ("HPEXPIRE", "14400000", "relative-milliseconds"),
        ("HEXPIREAT", expires_seconds.as_str(), "absolute-seconds"),
        (
            "HPEXPIREAT",
            expires_milliseconds.as_str(),
            "absolute-milliseconds",
        ),
    ] {
        expect_fields(p, command, KEY, &[deadline], &[field, "missing"], &[1, -2]).await;
    }
    for (command, field, timestamp) in [
        ("HEXPIRETIME", "absolute-seconds", now.seconds + 14_400),
        (
            "HPEXPIRETIME",
            "absolute-milliseconds",
            now.milliseconds + 14_400_000,
        ),
    ] {
        expect_fields(
            p,
            command,
            KEY,
            &[],
            &[field, "persistent", "missing"],
            &[timestamp, -1, -2],
        )
        .await;
    }
    for (command, field, scale) in [
        ("HTTL", "relative-seconds", 1),
        ("HPTTL", "relative-milliseconds", 1000),
    ] {
        let ttl = field_integers(p, command, KEY, &[], &[field, "persistent", "missing"]).await;
        assert_eq!(ttl.len(), 3, "{command} field count");
        assert!(
            (14_390 * scale..=14_400 * scale).contains(&ttl[0]),
            "{command} horizon"
        );
        assert_eq!(&ttl[1..], &[-1, -2]);
    }
    let fields = [
        "relative-seconds",
        "relative-milliseconds",
        "absolute-seconds",
        "absolute-milliseconds",
        "missing",
    ];
    expect_fields(p, "HPERSIST", KEY, &[], &fields, &[1, 1, 1, 1, -2]).await;
    expect_fields(p, "HTTL", KEY, &[], &fields, &[-1, -1, -1, -1, -2]).await;
    for (field, value) in [
        ("relative-seconds", "one"),
        ("relative-milliseconds", "two"),
        ("absolute-seconds", "three"),
        ("absolute-milliseconds", "four"),
        ("persistent", "five"),
    ] {
        p.bulk(&["HGET", KEY, field], value).await;
    }

    p.integer(&["HSET", KEY, "expires-now", "gone"], 1).await;
    expect_fields(p, "HEXPIRE", KEY, &["0"], &["expires-now"], &[2]).await;
    p.null(&["HGET", KEY, "expires-now"]).await;
    expect_fields(p, "HTTL", KEY, &[], &["expires-now"], &[-2]).await;

    p.server_error(
        &[
            "HEXPIRE",
            KEY,
            "60",
            "NX",
            "XX",
            "FIELDS",
            "1",
            "persistent",
        ],
        "ERR",
    )
    .await;
    p.server_error(&["HPEXPIRE", KEY, "-1", "FIELDS", "1", "persistent"], "ERR")
        .await;
    p.bulk(&["HGET", KEY, "persistent"], "five").await;
    expect_fields(p, "HTTL", KEY, &[], &["persistent"], &[-1]).await;

    const WRONG_TYPE: &str = "semantics:hash-expiry:wrong-type";
    p.integer(&["RPUSH", WRONG_TYPE, "value"], 1).await;
    p.server_error(
        &["HEXPIRE", WRONG_TYPE, "60", "FIELDS", "1", "field"],
        "WRONGTYPE",
    )
    .await;
    p.array(&["LRANGE", WRONG_TYPE, "0", "-1"], &["value"])
        .await;
}

async fn check_field_conditions(p: &mut Probe<'_>) {
    for (command, read, scale) in [("HEXPIRE", "HTTL", 1), ("HPEXPIRE", "HPTTL", 1000)] {
        let key = format!("semantics:hash-expiry:{command}");
        let fields = ["nx", "gt", "lt", "volatile"];
        p.integer(
            &[
                "HSET", &key, "nx", "one", "gt", "two", "lt", "three", "volatile", "four",
            ],
            4,
        )
        .await;
        let initial = (7200 * scale).to_string();
        expect_fields(p, command, &key, &[&initial], &["volatile"], &[1]).await;
        for (option, seconds, names, expected) in [
            ("XX", 10_800, &["nx", "volatile"][..], &[0, 1][..]),
            ("GT", 21_600, &["gt", "volatile"], &[0, 1]),
            ("NX", 3_600, &["nx", "volatile"], &[1, 0]),
            ("LT", 1_800, &["lt"], &[1]),
            ("LT", 14_400, &["volatile"], &[1]),
        ] {
            let amount = (seconds * scale).to_string();
            expect_fields(p, command, &key, &[&amount, option], names, expected).await;
        }
        let ttl = field_integers(p, read, &key, &[], &fields).await;
        assert_eq!(ttl.len(), 4);
        assert_eq!(ttl[1], -1, "GT treats persistent fields as infinite");
        for (index, seconds) in [(0, 3600), (2, 1800), (3, 14400)] {
            assert!(
                ((seconds - 10) * scale..=seconds * scale).contains(&ttl[index]),
                "{read} field {index}"
            );
        }
        p.array(
            &["HMGET", &key, "nx", "gt", "lt", "volatile"],
            &["one", "two", "three", "four"],
        )
        .await;
    }
}

async fn check_hgetdel(p: &mut Probe<'_>) {
    const KEY: &str = "semantics:hash-expiry:hgetdel";
    p.integer(&["HSET", KEY, "delete", "removed", "keep", "retained"], 2)
        .await;
    let reply = p
        .run(&["HGETDEL", KEY, "FIELDS", "3", "delete", "missing", "keep"])
        .await;
    values(
        reply.value(),
        "HGETDEL",
        &[Some(b"removed"), None, Some(b"retained")],
    );
    p.null(&["HGET", KEY, "delete"]).await;
    p.null(&["HGET", KEY, "keep"]).await;

    p.integer(&["HSET", KEY, "survives-rejection", "value"], 1)
        .await;
    p.server_error(
        &["HGETDEL", KEY, "FIELDS", "2", "survives-rejection"],
        "ERR",
    )
    .await;
    p.bulk(&["HGET", KEY, "survives-rejection"], "value").await;
}

async fn check_hgetex(p: &mut Probe<'_>) {
    const KEY: &str = "semantics:hash-expiry:hgetex";
    p.integer(
        &[
            "HSET",
            KEY,
            "relative",
            "one",
            "absolute",
            "two",
            "persistent",
            "three",
        ],
        3,
    )
    .await;
    let now = server_time(p).await;
    let absolute = (now.milliseconds + 14_400_000).to_string();

    let reply = p
        .run(&[
            "HGETEX",
            KEY,
            "EX",
            "14400",
            "FIELDS",
            "3",
            "relative",
            "missing",
            "persistent",
        ])
        .await;
    values(
        reply.value(),
        "HGETEX EX",
        &[Some(b"one"), None, Some(b"three")],
    );
    let ttl = field_integers(p, "HTTL", KEY, &[], &["relative", "missing"]).await;
    assert_eq!(ttl.len(), 2);
    assert!((14_390..=14_400).contains(&ttl[0]), "HGETEX EX horizon");
    assert_eq!(ttl[1], -2);

    let reply = p
        .run(&["HGETEX", KEY, "PERSIST", "FIELDS", "1", "relative"])
        .await;
    values(reply.value(), "HGETEX PERSIST", &[Some(b"one")]);
    expect_fields(p, "HTTL", KEY, &[], &["relative"], &[-1]).await;

    let reply = p
        .run(&["HGETEX", KEY, "PXAT", &absolute, "FIELDS", "1", "absolute"])
        .await;
    values(reply.value(), "HGETEX PXAT", &[Some(b"two")]);
    let expiry = field_integers(p, "HPEXPIRETIME", KEY, &[], &["absolute"]).await;
    assert_eq!(expiry.as_slice(), &[now.milliseconds + 14_400_000]);

    p.server_error(
        &[
            "HGETEX", KEY, "EX", "60", "PERSIST", "FIELDS", "1", "relative",
        ],
        "ERR",
    )
    .await;
    expect_fields(p, "HTTL", KEY, &[], &["relative"], &[-1]).await;
    p.null(&["HGET", KEY, "missing"]).await;
    p.bulk(&["HGET", KEY, "absolute"], "two").await;
}

async fn check_hsetex(p: &mut Probe<'_>) {
    const KEY: &str = "semantics:hash-expiry:hsetex";
    p.integer(
        &[
            "HSETEX", KEY, "PX", "14400000", "FIELDS", "2", "one", "first", "two", "second",
        ],
        1,
    )
    .await;
    p.integer(
        &[
            "HSETEX",
            KEY,
            "FNX",
            "PX",
            "14400000",
            "FIELDS",
            "2",
            "one",
            "ignored",
            "orphan",
            "not-created",
        ],
        0,
    )
    .await;
    p.bulk(&["HGET", KEY, "one"], "first").await;
    p.null(&["HGET", KEY, "orphan"]).await;

    p.integer(
        &[
            "HSETEX",
            KEY,
            "FXX",
            "FIELDS",
            "2",
            "one",
            "ignored",
            "orphan",
            "not-created",
        ],
        0,
    )
    .await;
    p.integer(
        &[
            "HSETEX",
            KEY,
            "FXX",
            "KEEPTTL",
            "FIELDS",
            "2",
            "one",
            "updated",
            "two",
            "updated-too",
        ],
        1,
    )
    .await;
    p.bulk(&["HGET", KEY, "one"], "updated").await;
    p.bulk(&["HGET", KEY, "two"], "updated-too").await;
    let ttl = field_integers(p, "HPTTL", KEY, &[], &["one", "two"]).await;
    assert_eq!(ttl.len(), 2);
    assert!(
        ttl.iter()
            .all(|ttl| (14_390_000..=14_400_000).contains(ttl))
    );

    p.server_error(
        &[
            "HSETEX", KEY, "FNX", "FXX", "FIELDS", "1", "one", "rejected",
        ],
        "ERR",
    )
    .await;
    p.bulk(&["HGET", KEY, "one"], "updated").await;
    let ttl = field_integers(p, "HPTTL", KEY, &[], &["one"]).await;
    assert_eq!(ttl.len(), 1);
    assert!((14_390_000..=14_400_000).contains(&ttl[0]));
}
