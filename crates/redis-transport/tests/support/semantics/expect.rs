//! Strict RESP2 reply shapes shared by the real-server probes.

use redis_transport::Value;

pub(super) fn array<'a>(value: Value<'a>, command: &str) -> Vec<Value<'a>> {
    match value {
        Value::Array(values) => values.collect(),
        _ => panic!("{command} should return a RESP2 array"),
    }
}

pub(super) fn bulk<'a>(value: Value<'a>, command: &str) -> &'a [u8] {
    match value {
        Value::Bulk(bytes) => bytes,
        _ => panic!("{command} array item should be a RESP2 bulk string"),
    }
}

pub(super) fn bulks(value: Value<'_>, command: &str, expected: &[&str]) {
    let values = array(value, command);
    assert_eq!(values.len(), expected.len(), "{command} array length");
    for (value, expected) in values.into_iter().zip(expected) {
        assert_eq!(
            bulk(value, command),
            expected.as_bytes(),
            "{command} array value"
        );
    }
}

pub(super) fn integer(value: Value<'_>, command: &str) -> i64 {
    match value {
        Value::Integer(number) => number,
        _ => panic!("{command} should return a RESP2 integer"),
    }
}

pub(super) fn optional_bulks(value: Value<'_>, command: &str, expected: &[Option<&str>]) {
    let actual = array(value, command);
    assert_eq!(actual.len(), expected.len(), "{command} result count");
    for (actual, expected) in actual.into_iter().zip(expected) {
        match (actual, expected) {
            (Value::Bulk(actual), Some(expected)) => {
                assert!(actual == expected.as_bytes(), "{command} bulk value")
            }
            (Value::Null, None) => {}
            _ => panic!("{command} should return the expected RESP2 bulk or null items"),
        }
    }
}

/// Require each named counter exactly once. VINFO uses simple strings
/// for its keys, while ARINFO uses bulk strings.
pub(super) fn info_counters(value: Value<'_>, command: &str, expected: &[(&str, i64)]) {
    let fields = array(value, command);
    let (pairs, rest) = fields.as_chunks::<2>();
    assert!(rest.is_empty(), "{command} metadata arity");
    for &(name, count) in expected {
        let mut matching = pairs.iter().filter_map(|&[key, value]| {
            let field = match (command, key) {
                ("VINFO", Value::Status(key)) | ("ARINFO", Value::Bulk(key)) => key,
                _ => panic!("{command} metadata key type"),
            };
            (field == name.as_bytes()).then_some(value)
        });
        let value = matching
            .next()
            .unwrap_or_else(|| panic!("{command} missing {name}"));
        assert_eq!(integer(value, command), count, "{command} field {name}");
        assert!(matching.next().is_none(), "{command} duplicate {name}");
    }
}
