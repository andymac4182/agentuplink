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
const WRITE_SCRIPT: &str =
    "redis.call('SET', KEYS[1], ARGV[1]); return {KEYS[1], ARGV[1], redis.call('GET', KEYS[1])}";

// This fixed library is loaded only into the disposable test server. Its
// callbacks use only their declared synthetic keys and arguments.
const FUNCTION_LIBRARY: &str = r"#!lua name=semantics_scripting
redis.register_function{function_name='semantics_read', callback=function(keys, args)
    return {keys[1], args[1], redis.call('GET', keys[1]), tonumber(args[2])}
end, flags={'no-writes'}}
redis.register_function('semantics_write', function(keys, args)
    redis.call('SET', keys[1], args[1])
    return {keys[1], args[1], redis.call('GET', keys[1])}
end)
redis.register_function('semantics_fail', function(keys, args)
    return redis.call('INCR', keys[1])
end)
";

pub(super) async fn check(p: &mut Probe<'_>) {
    scripts(p).await;
    functions(p).await;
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

async fn scripts(p: &mut Probe<'_>) {
    p.status(&["SET", READ_KEY, "script-seed"], "OK").await;
    let read_sha = loaded_script(p, READ_SCRIPT).await;
    let write_sha = loaded_script(p, WRITE_SCRIPT).await;
    let exists = p
        .run(&["SCRIPT", "EXISTS", &read_sha, &write_sha, MISSING_SHA])
        .await;
    integer_array(exists.value(), &[1, 1, 0], "SCRIPT EXISTS");

    for (command, source, number) in [
        ("EVAL_RO", READ_SCRIPT, 41),
        ("EVALSHA_RO", read_sha.as_str(), 42),
        ("EVAL", READ_SCRIPT, 43),
        ("EVALSHA", read_sha.as_str(), 44),
    ] {
        read(p, command, source, READ_KEY, "script-seed", number).await;
    }
    for (readonly, source) in [
        ("EVAL_RO", WRITE_SCRIPT),
        ("EVALSHA_RO", write_sha.as_str()),
    ] {
        p.server_error(&[readonly, source, "1", WRITE_KEY, "must-not-write"], "ERR")
            .await;
        p.null(&["GET", WRITE_KEY]).await;
    }
    write(p, "EVAL", WRITE_SCRIPT, WRITE_KEY, "eval-write").await;
    write(p, "EVALSHA", &write_sha, WRITE_KEY, "evalsha-write").await;
    for command in ["EVALSHA", "EVALSHA_RO"] {
        p.server_error(&[command, MISSING_SHA, "0"], "NOSCRIPT")
            .await;
        p.status(&["PING"], "PONG").await;
    }
    // The next call must still get its own reply on the same lane.
    read(p, "EVALSHA_RO", &read_sha, READ_KEY, "script-seed", 45).await;
}

async fn functions(p: &mut Probe<'_>) {
    p.status(&["SET", FUNCTION_READ_KEY, "function-seed"], "OK")
        .await;
    p.status(&["SET", FUNCTION_ERROR_KEY, "not-an-integer"], "OK")
        .await;
    p.bulk(&["FUNCTION", "LOAD", FUNCTION_LIBRARY], LIBRARY)
        .await;
    check_function_list(p).await;
    for (command, number) in [("FCALL_RO", 46), ("FCALL", 47)] {
        read(
            p,
            command,
            "semantics_read",
            FUNCTION_READ_KEY,
            "function-seed",
            number,
        )
        .await;
    }
    p.server_error(
        &[
            "FCALL_RO",
            "semantics_write",
            "1",
            FUNCTION_WRITE_KEY,
            "must-not-write",
        ],
        "ERR",
    )
    .await;
    p.null(&["GET", FUNCTION_WRITE_KEY]).await;
    write(
        p,
        "FCALL",
        "semantics_write",
        FUNCTION_WRITE_KEY,
        "function-write",
    )
    .await;
    p.server_error(&["FCALL", "semantics_fail", "1", FUNCTION_ERROR_KEY], "ERR")
        .await;
    p.bulk(&["GET", FUNCTION_ERROR_KEY], "not-an-integer").await;
    read(
        p,
        "FCALL_RO",
        "semantics_read",
        FUNCTION_READ_KEY,
        "function-seed",
        48,
    )
    .await;

    // Only remove the library loaded by this test on the disposable server.
    p.status(&["FUNCTION", "DELETE", LIBRARY], "OK").await;
    let removed = p.run(&["FUNCTION", "LIST", "LIBRARYNAME", LIBRARY]).await;
    assert!(array(removed.value(), "FUNCTION LIST after DELETE").is_empty());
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
}

async fn read(
    p: &mut Probe<'_>,
    command: &str,
    source: &str,
    key: &str,
    stored: &str,
    number: i64,
) {
    let argument = format!("arg-{number}");
    let result = p
        .run(&[command, source, "1", key, &argument, &number.to_string()])
        .await;
    let fields = array(result.value(), command);
    assert_eq!(fields.len(), 4, "{command} result count");
    for (value, expected) in fields[..3].iter().copied().zip([key, &argument, stored]) {
        assert_eq!(bulk(value, command), expected.as_bytes(), "{command} bulk");
    }
    assert!(
        matches!(fields[3], Value::Integer(actual) if actual == number),
        "{command} integer argument result"
    );
}

async fn write(p: &mut Probe<'_>, command: &str, source: &str, key: &str, argument: &str) {
    p.array(
        &[command, source, "1", key, argument],
        &[key, argument, argument],
    )
    .await;
    p.bulk(&["GET", key], argument).await;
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
    let reply = p.run(&["FUNCTION", "LIST", "LIBRARYNAME", LIBRARY]).await;
    let libraries = array(reply.value(), "FUNCTION LIST");
    assert_eq!(libraries.len(), 1, "FUNCTION LIST library count");

    let fields = array(libraries[0], "FUNCTION LIST library");
    assert_eq!(fields.len(), 6, "FUNCTION LIST library map shape");
    assert_eq!(
        bulk(
            named(&fields, b"library_name", "FUNCTION LIST"),
            "FUNCTION LIST"
        ),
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
        let name = bulk(named(&fields, b"name", "FUNCTION LIST"), "function name");
        names.push(name);
        assert!(matches!(
            named(&fields, b"description", "FUNCTION LIST"),
            Value::Null
        ));
        // FUNCTION LIST uses RESP2 status strings for flags, even though
        // the function name and the map keys are bulk strings.
        let flags = array(named(&fields, b"flags", "FUNCTION LIST"), "function flags");
        if name == b"semantics_read" {
            assert!(matches!(flags.as_slice(), [Value::Status(b"no-writes")]));
        } else {
            assert!(flags.is_empty(), "unexpected flags on a writable function");
        }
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
    let (pairs, trailing) = fields.as_chunks::<2>();
    assert!(
        trailing.is_empty(),
        "{command} should encode RESP2 map pairs"
    );
    let mut found = None;
    for &[key, value] in pairs {
        if matches!(key, Value::Bulk(key) if key == name) {
            assert!(found.is_none(), "{command} repeated map field");
            found = Some(value);
        }
    }
    found.unwrap_or_else(|| panic!("{command} is missing a map field"))
}
