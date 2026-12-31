use super::{Probe, array, bulk};

use redis_transport::Value;

const READ_KEY: &str = "semantics:scripting:read";
const WRITE_KEY: &str = "semantics:scripting:write";
const FUNCTION_READ_KEY: &str = "semantics:scripting:function-read";
const FUNCTION_WRITE_KEY: &str = "semantics:scripting:function-write";
const FUNCTION_ERROR_KEY: &str = "semantics:scripting:function-error";

const MISSING_SHA: &str = "0000000000000000000000000000000000000000";
const LIBRARY: &str = "semantics_scripting";

const READ_SCRIPT: &str =
    "return {KEYS[1], ARGV[1], redis.call('GET', KEYS[1]), tonumber(ARGV[2])}";
const WRITE_SCRIPT: &str = "redis.call('SET', KEYS[1], ARGV[1]); return {KEYS[1], ARGV[1], redis.call('GET', KEYS[1])}";

// This fixed library is loaded only into the disposable test server. Its
// callbacks use only their declared synthetic keys and arguments.
const FUNCTION_LIBRARY: &str = r"#!lua name=semantics_scripting
redis.register_function('semantics_read', function(keys, args)
    return {keys[1], args[1], redis.call('GET', keys[1]), tonumber(args[2])}
end)
redis.register_function('semantics_write', function(keys, args)
    redis.call('SET', keys[1], args[1])
    return {keys[1], args[1], redis.call('GET', keys[1])}
end)
redis.register_function('semantics_fail', function(keys, args)
    return redis.call('INCR', keys[1])
end)
";

pub(super) async fn check(p: &mut Probe<'_>) {
    p.status(&["SET", READ_KEY, "script-seed"], "OK").await;

    let read_sha = loaded_script(p, READ_SCRIPT).await;
    let write_sha = loaded_script(p, WRITE_SCRIPT).await;
    let exists = p
        .run(&["SCRIPT", "EXISTS", &read_sha, &write_sha, MISSING_SHA])
        .await;
    integer_array(exists.value(), &[1, 1, 0], "SCRIPT EXISTS");

    let reply = p
        .run(&["EVAL_RO", READ_SCRIPT, "1", READ_KEY, "eval-ro", "41"])
        .await;
    read_result(
        reply.value(),
        "EVAL_RO",
        READ_KEY,
        "eval-ro",
        "script-seed",
        41,
    );

    let reply = p
        .run(&["EVALSHA_RO", &read_sha, "1", READ_KEY, "evalsha-ro", "42"])
        .await;
    read_result(
        reply.value(),
        "EVALSHA_RO",
        READ_KEY,
        "evalsha-ro",
        "script-seed",
        42,
    );

    let reply = p
        .run(&["EVAL", READ_SCRIPT, "1", READ_KEY, "eval", "43"])
        .await;
    read_result(reply.value(), "EVAL", READ_KEY, "eval", "script-seed", 43);

    let reply = p
        .run(&["EVALSHA", &read_sha, "1", READ_KEY, "evalsha", "44"])
        .await;
    read_result(
        reply.value(),
        "EVALSHA",
        READ_KEY,
        "evalsha",
        "script-seed",
        44,
    );

    p.server_error(
        &["EVAL_RO", WRITE_SCRIPT, "1", WRITE_KEY, "must-not-write"],
        "ERR",
    )
    .await;
    p.null(&["GET", WRITE_KEY]).await;

    let reply = p
        .run(&["EVAL", WRITE_SCRIPT, "1", WRITE_KEY, "eval-write"])
        .await;
    triplet(
        reply.value(),
        "EVAL write",
        &[WRITE_KEY, "eval-write", "eval-write"],
    );

    let reply = p
        .run(&["EVALSHA", &write_sha, "1", WRITE_KEY, "evalsha-write"])
        .await;
    triplet(
        reply.value(),
        "EVALSHA write",
        &[WRITE_KEY, "evalsha-write", "evalsha-write"],
    );

    p.server_error(&["EVALSHA", MISSING_SHA, "0"], "NOSCRIPT")
        .await;
    p.status(&["PING"], "PONG").await;
    // Repeating the loaded digest after an answered NOSCRIPT must still
    // return the reply belonging to this call on the same lane.
    let reply = p
        .run(&["EVALSHA_RO", &read_sha, "1", READ_KEY, "after-error", "45"])
        .await;
    read_result(
        reply.value(),
        "EVALSHA_RO after NOSCRIPT",
        READ_KEY,
        "after-error",
        "script-seed",
        45,
    );

    p.status(&["SET", FUNCTION_READ_KEY, "function-seed"], "OK")
        .await;
    p.status(&["SET", FUNCTION_ERROR_KEY, "not-an-integer"], "OK")
        .await;
    p.bulk(&["FUNCTION", "LOAD", FUNCTION_LIBRARY], LIBRARY)
        .await;
    check_function_list(p).await;

    let reply = p
        .run(&[
            "FCALL_RO",
            "semantics_read",
            "1",
            FUNCTION_READ_KEY,
            "fcall-ro",
            "46",
        ])
        .await;
    read_result(
        reply.value(),
        "FCALL_RO",
        FUNCTION_READ_KEY,
        "fcall-ro",
        "function-seed",
        46,
    );

    let reply = p
        .run(&[
            "FCALL",
            "semantics_read",
            "1",
            FUNCTION_READ_KEY,
            "fcall",
            "47",
        ])
        .await;
    read_result(
        reply.value(),
        "FCALL",
        FUNCTION_READ_KEY,
        "fcall",
        "function-seed",
        47,
    );

    let reply = p
        .run(&[
            "FCALL",
            "semantics_write",
            "1",
            FUNCTION_WRITE_KEY,
            "function-write",
        ])
        .await;
    triplet(
        reply.value(),
        "FCALL write",
        &[FUNCTION_WRITE_KEY, "function-write", "function-write"],
    );

    p.server_error(
        &["FCALL", "semantics_fail", "1", FUNCTION_ERROR_KEY],
        "ERR",
    )
    .await;
    p.bulk(&["GET", FUNCTION_ERROR_KEY], "not-an-integer")
        .await;
    let reply = p
        .run(&[
            "FCALL_RO",
            "semantics_read",
            "1",
            FUNCTION_READ_KEY,
            "after-function-error",
            "48",
        ])
        .await;
    read_result(
        reply.value(),
        "FCALL_RO after function error",
        FUNCTION_READ_KEY,
        "after-function-error",
        "function-seed",
        48,
    );

    // Functions are removable by library; scripts are not. Leave the loaded
    // scripts in this disposable server rather than globally flushing cache.
    p.status(&["FUNCTION", "DELETE", LIBRARY], "OK").await;
    let reply = p
        .run(&["FUNCTION", "LIST", "LIBRARYNAME", LIBRARY])
        .await;
    assert!(
        array(reply.value(), "FUNCTION LIST after DELETE").is_empty(),
        "FUNCTION DELETE should remove the owned library"
    );
    p.server_error(
        &[
            "FCALL",
            "semantics_read",
            "1",
            FUNCTION_READ_KEY,
            "gone",
            "1",
        ],
        "ERR",
    )
    .await;
    p.status(&["PING"], "PONG").await;

    p.integer(
        &[
            "DEL",
            READ_KEY,
            WRITE_KEY,
            FUNCTION_READ_KEY,
            FUNCTION_WRITE_KEY,
            FUNCTION_ERROR_KEY,
        ],
        5,
    )
    .await;
}

async fn loaded_script(p: &mut Probe<'_>, source: &str) -> String {
    let reply = p.run(&["SCRIPT", "LOAD", source]).await;
    let Value::Bulk(digest) = reply.value() else {
        panic!("SCRIPT LOAD should return a RESP2 bulk SHA-1");
    };
    assert_eq!(digest.len(), 40, "SCRIPT LOAD SHA-1 length");
    assert!(
        digest.iter().all(|byte| byte.is_ascii_hexdigit()),
        "SCRIPT LOAD SHA-1 should be hexadecimal"
    );
    String::from_utf8(digest.to_vec()).expect("SCRIPT LOAD SHA-1 should be ASCII")
}

fn read_result(
    value: Value<'_>,
    command: &str,
    key: &str,
    argument: &str,
    stored: &str,
    integer: i64,
) {
    let values = array(value, command);
    assert_eq!(values.len(), 4, "{command} result count");
    for (value, expected) in values[..3].iter().copied().zip([key, argument, stored]) {
        assert_eq!(bulk(value, command), expected.as_bytes(), "{command} bulk");
    }
    assert!(
        matches!(values[3], Value::Integer(actual) if actual == integer),
        "{command} integer argument result"
    );
}

fn triplet(value: Value<'_>, command: &str, expected: &[&str]) {
    let values = array(value, command);
    assert_eq!(values.len(), expected.len(), "{command} result count");
    for (value, expected) in values.into_iter().zip(expected) {
        assert_eq!(bulk(value, command), expected.as_bytes(), "{command} bulk");
    }
}

fn integer_array(value: Value<'_>, expected: &[i64], command: &str) {
    let values = array(value, command);
    assert_eq!(values.len(), expected.len(), "{command} result count");
    for (value, expected) in values.into_iter().zip(expected) {
        assert!(
            matches!(value, Value::Integer(actual) if actual == *expected),
            "{command} integer array value"
        );
    }
}

async fn check_function_list(p: &mut Probe<'_>) {
    let reply = p
        .run(&["FUNCTION", "LIST", "LIBRARYNAME", LIBRARY])
        .await;
    let libraries = array(reply.value(), "FUNCTION LIST");
    assert_eq!(libraries.len(), 1, "FUNCTION LIST library count");

    let fields = array(libraries[0], "FUNCTION LIST library");
    assert_eq!(fields.len(), 6, "FUNCTION LIST library map shape");
    assert_eq!(
        bulk(named(&fields, b"library_name", "FUNCTION LIST"), "FUNCTION LIST"),
        LIBRARY.as_bytes()
    );
    assert_eq!(
        bulk(named(&fields, b"engine", "FUNCTION LIST"), "FUNCTION LIST"),
        b"LUA"
    );
    let functions = array(
        named(&fields, b"functions", "FUNCTION LIST"),
        "FUNCTION LIST functions",
    );
    assert_eq!(functions.len(), 3, "FUNCTION LIST function count");

    let mut names = Vec::with_capacity(functions.len());
    for function in functions {
        let fields = array(function, "FUNCTION LIST function");
        assert_eq!(fields.len(), 6, "FUNCTION LIST function map shape");
        names.push(bulk(
            named(&fields, b"name", "FUNCTION LIST function"),
            "FUNCTION LIST function name",
        ));
        // These fields are part of the RESP2 map shape; descriptions and
        // flags are server metadata and need not have fixed contents.
        let _ = named(&fields, b"description", "FUNCTION LIST function");
        let _ = named(&fields, b"flags", "FUNCTION LIST function");
    }
    names.sort_unstable();
    assert_eq!(
        names.as_slice(),
        &[
            b"semantics_fail".as_slice(),
            b"semantics_read".as_slice(),
            b"semantics_write".as_slice(),
        ]
    );
}

fn named<'a>(fields: &[Value<'a>], name: &[u8], command: &str) -> Value<'a> {
    assert_eq!(fields.len() % 2, 0, "{command} should encode RESP2 map pairs");
    let mut found = None;
    for pair in fields.chunks_exact(2) {
        if matches!(pair[0], Value::Bulk(key) if key == name) {
            assert!(found.is_none(), "{command} repeated map field");
            found = Some(pair[1]);
        }
    }
    found.unwrap_or_else(|| panic!("{command} is missing a map field"))
}
