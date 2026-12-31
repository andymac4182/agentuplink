use super::{Probe, array, integer as integer_reply};

use redis_transport::Value;

const VALUE: &str = "semantics:strings:value";
const CONDITIONAL: &str = "semantics:strings:conditional";
const COUNTER: &str = "semantics:strings:counter";
const RANGE: &str = "semantics:strings:range";
const BINARY: &str = "semantics:strings:binary\0key";

pub(super) async fn check(p: &mut Probe<'_>) {
    check_values(p).await;
    check_conditional_strings(p).await;
    check_counters(p).await;
    if p.supports("INCREX") {
        check_bounded_increment(p).await;
    }
    check_ranges(p).await;
    check_common_subsequence(p).await;
    check_bitmaps(p).await;
}

fn bulk(value: Value<'_>, expected: &[u8], command: &str) {
    assert!(
        matches!(value, Value::Bulk(actual) if actual == expected),
        "{command} bulk reply shape or value"
    );
}

fn integer(value: Value<'_>, expected: i64, command: &str) {
    assert!(
        matches!(value, Value::Integer(actual) if actual == expected),
        "{command} integer reply shape or value"
    );
}

fn mget(value: Value<'_>, expected: &[Option<&[u8]>]) {
    let values = array(value, "MGET");
    assert_eq!(values.len(), expected.len(), "MGET result count");
    for (value, expected) in values.into_iter().zip(expected) {
        match expected {
            Some(expected) => bulk(value, expected, "MGET"),
            None => assert!(matches!(value, Value::Null), "MGET missing value"),
        }
    }
}

fn integers(value: Value<'_>, expected: &[Option<i64>], command: &str) {
    let values = array(value, command);
    assert_eq!(values.len(), expected.len(), "{command} result count");
    for (value, expected) in values.into_iter().zip(expected) {
        match expected {
            Some(expected) => integer(value, *expected, command),
            None => assert!(matches!(value, Value::Null), "{command} null result"),
        }
    }
}

async fn check_values(p: &mut Probe<'_>) {
    let legacy = "semantics:strings:legacy";
    p.integer(&["SETNX", legacy, "one"], 1).await;
    p.integer(&["SETNX", legacy, "ignored"], 0).await;
    p.bulk(&["GETSET", legacy, "two"], "one").await;
    p.bulk(&["GET", legacy], "two").await;
    for (command, ttl) in [("SETEX", "600"), ("PSETEX", "600000")] {
        p.status(&[command, legacy, ttl, command], "OK").await;
        p.bulk(&["GET", legacy], command).await;
        assert!(matches!(
            p.run(&["PTTL", legacy]).await.value(),
            Value::Integer(1..=600000)
        ));
        p.integer(&["PERSIST", legacy], 1).await;
    }

    p.status(
        &["MSET", VALUE, "one", "semantics:strings:second", "two"],
        "OK",
    )
    .await;
    let reply = p
        .run(&[
            "MGET",
            VALUE,
            "semantics:strings:missing",
            "semantics:strings:second",
        ])
        .await;
    mget(reply.value(), &[Some(b"one"), None, Some(b"two")]);

    p.integer(
        &[
            "MSETNX",
            VALUE,
            "changed",
            "semantics:strings:third",
            "three",
        ],
        0,
    )
    .await;
    let reply = p.run(&["MGET", VALUE, "semantics:strings:third"]).await;
    mget(reply.value(), &[Some(b"one"), None]);
    p.integer(
        &[
            "MSETNX",
            "semantics:strings:third",
            "three",
            "semantics:strings:fourth",
            "four",
        ],
        1,
    )
    .await;
    let reply = p
        .run(&[
            "MGET",
            "semantics:strings:third",
            "semantics:strings:fourth",
        ])
        .await;
    mget(reply.value(), &[Some(b"three"), Some(b"four")]);

    p.status(&["SET", CONDITIONAL, "seed"], "OK").await;
    p.null(&["SET", CONDITIONAL, "ignored", "NX"]).await;
    p.bulk(&["GET", CONDITIONAL], "seed").await;
    p.null(&["SET", "semantics:strings:absent", "ignored", "XX"])
        .await;
    p.null(&["GET", "semantics:strings:absent"]).await;
    p.status(&["SET", CONDITIONAL, "updated", "XX"], "OK").await;
    let reply = p.run(&["SET", CONDITIONAL, "final", "GET"]).await;
    bulk(reply.value(), b"updated", "SET GET");
    p.bulk(&["GET", CONDITIONAL], "final").await;
    let reply = p
        .run(&["SET", "semantics:strings:set-get-missing", "created", "GET"])
        .await;
    assert!(
        matches!(reply.value(), Value::Null),
        "SET GET on a missing key"
    );
    p.bulk(&["GET", "semantics:strings:set-get-missing"], "created")
        .await;

    p.status(
        &["SET", "semantics:strings:keep-ttl", "before", "EX", "60"],
        "OK",
    )
    .await;
    p.status(
        &["SET", "semantics:strings:keep-ttl", "after", "KEEPTTL"],
        "OK",
    )
    .await;
    let reply = p.run(&["TTL", "semantics:strings:keep-ttl"]).await;
    assert!(
        matches!(reply.value(), Value::Integer(seconds) if (1..=60).contains(&seconds)),
        "SET KEEPTTL should preserve a positive TTL no greater than 60 seconds"
    );
    p.bulk(&["GET", "semantics:strings:keep-ttl"], "after")
        .await;

    p.status(
        &["SET", "semantics:strings:ttl", "before", "EX", "60"],
        "OK",
    )
    .await;
    let reply = p
        .run(&["GETEX", "semantics:strings:ttl", "PX", "60000"])
        .await;
    bulk(reply.value(), b"before", "GETEX PX");
    let reply = p.run(&["TTL", "semantics:strings:ttl"]).await;
    assert!(
        matches!(reply.value(), Value::Integer(seconds) if (1..=60).contains(&seconds)),
        "GETEX PX should leave a positive TTL no greater than 60 seconds"
    );
    let reply = p.run(&["GETEX", "semantics:strings:ttl", "PERSIST"]).await;
    bulk(reply.value(), b"before", "GETEX PERSIST");
    p.integer(&["TTL", "semantics:strings:ttl"], -1).await;
    let reply = p.run(&["GETDEL", "semantics:strings:ttl"]).await;
    bulk(reply.value(), b"before", "GETDEL");
    p.null(&["GET", "semantics:strings:ttl"]).await;

    p.server_error(
        &["SET", "semantics:strings:bad-expiry", "value", "EX", "0"],
        "ERR",
    )
    .await;
    p.null(&["GET", "semantics:strings:bad-expiry"]).await;
}

async fn check_counters(p: &mut Probe<'_>) {
    p.integer(&["INCR", COUNTER], 1).await;
    p.integer(&["INCRBY", COUNTER, "4"], 5).await;
    p.integer(&["DECRBY", COUNTER, "2"], 3).await;
    p.integer(&["DECR", COUNTER], 2).await;
    p.bulk(&["GET", COUNTER], "2").await;

    p.status(&["SET", "semantics:strings:float", "1.5"], "OK")
        .await;
    p.bulk(&["INCRBYFLOAT", "semantics:strings:float", "0.75"], "2.25")
        .await;
    p.bulk(&["GET", "semantics:strings:float"], "2.25").await;

    p.status(&["SET", "semantics:strings:not-integer", "untouched"], "OK")
        .await;
    p.server_error(&["INCR", "semantics:strings:not-integer"], "ERR")
        .await;
    p.bulk(&["GET", "semantics:strings:not-integer"], "untouched")
        .await;

    p.status(
        &[
            "SET",
            "semantics:strings:max-integer",
            "9223372036854775807",
        ],
        "OK",
    )
    .await;
    p.server_error(&["INCR", "semantics:strings:max-integer"], "ERR")
        .await;
    p.bulk(
        &["GET", "semantics:strings:max-integer"],
        "9223372036854775807",
    )
    .await;
}

async fn check_ranges(p: &mut Probe<'_>) {
    let reply = p.run(&["SET", BINARY, "A\0B"]).await;
    assert!(matches!(reply.value(), Value::Status(b"OK")));
    let reply = p.run(&["GET", BINARY]).await;
    bulk(reply.value(), b"A\0B", "GET binary");
    p.integer(&["STRLEN", BINARY], 3).await;
    p.integer(&["APPEND", BINARY, "\0C"], 5).await;
    p.integer(&["STRLEN", BINARY], 5).await;
    let reply = p.run(&["GET", BINARY]).await;
    bulk(reply.value(), b"A\0B\0C", "GET after APPEND");
    let reply = p.run(&["MGET", BINARY, VALUE]).await;
    mget(reply.value(), &[Some(b"A\0B\0C"), Some(b"one")]);
    let reply = p.run(&["GETRANGE", BINARY, "1", "3"]).await;
    bulk(reply.value(), b"\0B\0", "GETRANGE");
    let reply = p.run(&["SUBSTR", BINARY, "1", "3"]).await;
    bulk(reply.value(), b"\0B\0", "SUBSTR");
    let reply = p.run(&["GETRANGE", BINARY, "-2", "-1"]).await;
    bulk(reply.value(), b"\0C", "GETRANGE negative indexes");

    p.status(&["SET", RANGE, "A"], "OK").await;
    p.integer(&["SETRANGE", RANGE, "4", "Z"], 5).await;
    let reply = p.run(&["GET", RANGE]).await;
    bulk(reply.value(), b"A\0\0\0Z", "SETRANGE gap fill");
    p.integer(&["SETRANGE", RANGE, "2", "xy"], 5).await;
    let reply = p.run(&["GETRANGE", RANGE, "0", "-1"]).await;
    bulk(reply.value(), b"A\0xyZ", "GETRANGE after SETRANGE");
    let reply = p
        .run(&["GETRANGE", "semantics:strings:missing-range", "0", "8"])
        .await;
    bulk(reply.value(), b"", "GETRANGE missing key");
}

async fn check_common_subsequence(p: &mut Probe<'_>) {
    let left = "semantics:strings:lcs-left";
    let right = "semantics:strings:lcs-right";
    p.status(&["MSET", left, "ab\0cd", right, "ab\0Zcd"], "OK")
        .await;
    p.bulk(&["LCS", left, right], "ab\0cd").await;
    p.integer(&["LCS", left, right, "LEN"], 5).await;
    // The shorter "cd" run disappears from the match list, but counts
    // toward the total length. Ranges are inclusive byte offsets.
    let reply = p
        .run(&[
            "LCS",
            left,
            right,
            "IDX",
            "MINMATCHLEN",
            "3",
            "WITHMATCHLEN",
        ])
        .await;
    let fields = array(reply.value(), "LCS IDX");
    assert!(matches!(
        fields.as_slice(),
        [
            Value::Bulk(b"matches"),
            Value::Array(_),
            Value::Bulk(b"len"),
            Value::Integer(5)
        ]
    ));
    let matches = array(fields[1], "LCS matches");
    assert_eq!(matches.len(), 1);
    let found = array(matches[0], "LCS match");
    assert_eq!(found.len(), 3);
    for span in &found[..2] {
        integers(*span, &[Some(0), Some(2)], "LCS span");
    }
    integer(found[2], 3, "LCS match length");
    p.server_error(&["LCS", left, right, "IDX", "LEN"], "ERR")
        .await;
    p.bulk(&["LCS", left, "semantics:strings:lcs-absent"], "")
        .await;
}

async fn check_bitmaps(p: &mut Probe<'_>) {
    let first = "semantics:strings:bits:first";
    let second = "semantics:strings:bits:second";
    let result = "semantics:strings:bits:result";

    p.integer(&["SETBIT", first, "0", "1"], 0).await;
    p.integer(&["SETBIT", first, "7", "1"], 0).await;
    p.integer(&["SETBIT", second, "6", "1"], 0).await;
    p.integer(&["SETBIT", second, "7", "1"], 0).await;
    p.integer(&["SETBIT", first, "0", "1"], 1).await;
    p.integer(&["GETBIT", first, "0"], 1).await;
    p.integer(&["GETBIT", first, "1"], 0).await;
    p.integer(&["GETBIT", first, "7"], 1).await;
    p.integer(&["GETBIT", "semantics:strings:bits:missing", "0"], 0)
        .await;
    p.integer(&["BITCOUNT", first], 2).await;
    p.integer(&["BITCOUNT", first, "0", "0"], 2).await;
    p.integer(&["BITCOUNT", first, "0", "7", "BIT"], 2).await;
    p.integer(&["BITCOUNT", first, "1", "6", "BIT"], 0).await;
    p.integer(&["BITPOS", first, "1"], 0).await;
    p.integer(&["BITPOS", first, "1", "1", "7", "BIT"], 7).await;
    p.integer(&["BITPOS", first, "0", "0", "0", "BIT"], -1)
        .await;
    p.integer(&["BITPOS", first, "0", "0", "7", "BIT"], 1).await;
    p.integer(&["BITPOS", "semantics:strings:bits:missing", "1"], -1)
        .await;

    p.integer(&["BITOP", "OR", result, first, second], 1).await;
    let reply = p.run(&["GET", result]).await;
    bulk(reply.value(), b"\x83", "BITOP OR");
    p.integer(&["BITOP", "XOR", result, first, second], 1).await;
    let reply = p.run(&["GET", result]).await;
    bulk(reply.value(), b"\x82", "BITOP XOR");
    p.integer(&["BITOP", "AND", result, first, second], 1).await;
    let reply = p.run(&["GET", result]).await;
    bulk(reply.value(), b"\x01", "BITOP AND");
    p.integer(&["BITOP", "NOT", result, second], 1).await;
    let reply = p.run(&["GET", result]).await;
    bulk(reply.value(), b"\xfc", "BITOP NOT");

    let third = "semantics:strings:bits:third";
    let missing = "semantics:strings:bits:missing";
    p.status(&["SET", third, "Ae"], "OK").await;
    p.integer(&["BITOP", "OR", result, first, second, missing, third], 2)
        .await;
    let reply = p.run(&["GET", result]).await;
    bulk(reply.value(), b"\xc3e", "BITOP OR with unequal lengths");

    if p.capabilities.supports_extended_bitop() {
        for (operation, expected) in [
            ("DIFF", b"\x80\0"),
            ("DIFF1", b"\x42e"),
            ("ANDOR", b"\x01\0"),
            ("ONE", b"\xc2e"),
        ] {
            p.integer(
                &["BITOP", operation, result, first, second, missing, third],
                2,
            )
            .await;
            let reply = p.run(&["GET", result]).await;
            bulk(reply.value(), expected, operation);
        }
    }

    p.status(&["SET", result, "unchanged"], "OK").await;
    p.server_error(&["BITOP", "NOT", result, first, second], "ERR")
        .await;
    p.bulk(&["GET", result], "unchanged").await;

    let wrong = "semantics:strings:bits:wrong-type";
    p.integer(&["RPUSH", wrong, "value"], 1).await;
    p.server_error(&["GETBIT", wrong, "0"], "WRONGTYPE").await;
    p.server_error(&["BITOP", "OR", result, first, wrong], "WRONGTYPE")
        .await;
    p.bulk(&["GET", result], "unchanged").await;
    p.array(&["LRANGE", wrong, "0", "-1"], &["value"]).await;

    let field = "semantics:strings:bits:field";
    let reply = p.run(&["BITFIELD", field, "SET", "i8", "0", "127"]).await;
    integers(reply.value(), &[Some(0)], "BITFIELD SET i8");
    let reply = p
        .run(&[
            "BITFIELD", field, "OVERFLOW", "SAT", "INCRBY", "i8", "0", "1",
        ])
        .await;
    integers(reply.value(), &[Some(127)], "BITFIELD SAT");
    let reply = p
        .run(&[
            "BITFIELD", field, "OVERFLOW", "FAIL", "INCRBY", "i8", "0", "1",
        ])
        .await;
    integers(reply.value(), &[None], "BITFIELD FAIL");
    let reply = p
        .run(&[
            "BITFIELD", field, "OVERFLOW", "WRAP", "INCRBY", "i8", "0", "1",
        ])
        .await;
    integers(reply.value(), &[Some(-128)], "BITFIELD WRAP");

    let reply = p.run(&["BITFIELD", field, "SET", "u8", "8", "255"]).await;
    integers(reply.value(), &[Some(0)], "BITFIELD SET u8");
    let reply = p
        .run(&[
            "BITFIELD", field, "OVERFLOW", "SAT", "INCRBY", "u8", "8", "1",
        ])
        .await;
    integers(reply.value(), &[Some(255)], "BITFIELD unsigned SAT");
    let reply = p
        .run(&[
            "BITFIELD", field, "OVERFLOW", "FAIL", "INCRBY", "u8", "8", "1",
        ])
        .await;
    integers(reply.value(), &[None], "BITFIELD unsigned FAIL");
    let reply = p
        .run(&[
            "BITFIELD", field, "OVERFLOW", "WRAP", "INCRBY", "u8", "8", "1",
        ])
        .await;
    integers(reply.value(), &[Some(0)], "BITFIELD unsigned WRAP");

    let reply = p
        .run(&["BITFIELD_RO", field, "GET", "i8", "0", "GET", "u8", "8"])
        .await;
    integers(reply.value(), &[Some(-128), Some(0)], "BITFIELD_RO");
    p.server_error(&["BITFIELD_RO", field, "SET", "u8", "16", "1"], "ERR")
        .await;
    let reply = p.run(&["BITFIELD_RO", field, "GET", "u8", "16"]).await;
    integers(
        reply.value(),
        &[Some(0)],
        "BITFIELD_RO after rejected write",
    );
}

async fn check_conditional_strings(p: &mut Probe<'_>) {
    let key = "semantics:strings:delete";
    if p.supports("DELEX") {
        p.status(&["SET", key, "equal"], "OK").await;
        p.integer(&["DELEX", key, "IFEQ", "other"], 0).await;
        p.bulk(&["GET", key], "equal").await;
        p.integer(&["DELEX", key, "IFEQ", "equal"], 1).await;
        p.null(&["GET", key]).await;
    }
    if p.supports("DELIFEQ") {
        p.status(&["SET", key, "equal"], "OK").await;
        p.integer(&["DELIFEQ", key, "other"], 0).await;
        p.bulk(&["GET", key], "equal").await;
        p.integer(&["DELIFEQ", key, "equal"], 1).await;
        p.null(&["GET", key]).await;
    }
    if p.supports("DIGEST") {
        p.null(&["DIGEST", key]).await;
        p.status(&["SET", key, "payload"], "OK").await;
        p.bulk(&["DIGEST", key], "32fe61f05b2d8d7b").await;
        if p.supports("DELEX") {
            p.integer(&["DELEX", key, "IFDEQ", "0000000000000000"], 0)
                .await;
            p.bulk(&["GET", key], "payload").await;
            p.integer(&["DELEX", key, "IFDEQ", "32fe61f05b2d8d7b"], 1)
                .await;
            p.null(&["GET", key]).await;
        }
    }
    if p.supports("MSETEX") {
        check_msetex(p).await;
    }
}

async fn check_msetex(p: &mut Probe<'_>) {
    let (first, second, missing) = (
        "semantics:strings:msetex:first",
        "semantics:strings:msetex:second",
        "semantics:strings:msetex:missing",
    );
    p.integer(
        &[
            "MSETEX", "2", first, "one", second, "two", "NX", "PX", "600000",
        ],
        1,
    )
    .await;
    p.integer(
        &["MSETEX", "2", first, "changed", missing, "added", "NX"],
        0,
    )
    .await;
    let reply = p.run(&["MGET", first, second, missing]).await;
    mget(reply.value(), &[Some(b"one"), Some(b"two"), None]);
    let expiry = integer_reply(p.run(&["PEXPIRETIME", first]).await.value(), "PEXPIRETIME");
    assert!(expiry > 0);
    p.integer(
        &[
            "MSETEX", "2", first, "new-one", second, "new-two", "XX", "KEEPTTL",
        ],
        1,
    )
    .await;
    let reply = p.run(&["MGET", first, second]).await;
    mget(reply.value(), &[Some(b"new-one"), Some(b"new-two")]);
    p.integer(&["PEXPIRETIME", first], expiry).await;
    p.integer(&["PEXPIRETIME", second], expiry).await;
}

async fn check_bounded_increment(p: &mut Probe<'_>) {
    let key = "semantics:strings:bounded-increment";
    p.status(&["SET", key, "5"], "OK").await;
    let reply = p.run(&["INCREX", key, "BYINT", "3", "UBOUND", "6"]).await;
    integers(reply.value(), &[Some(5), Some(0)], "INCREX beyond bound");
    p.bulk(&["GET", key], "5").await;
    let reply = p
        .run(&["INCREX", key, "BYINT", "3", "UBOUND", "6", "SATURATE"])
        .await;
    integers(reply.value(), &[Some(6), Some(1)], "INCREX saturated");
    p.array(&["INCREX", key, "BYFLOAT", "0.25"], &["6.25", "0.25"])
        .await;
    p.bulk(&["GET", key], "6.25").await;
}
