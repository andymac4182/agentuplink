//! Independent RESP2 equivalents of the pinned redis-rs cases. See
//! ../../upstream/README.md for counts, limitations and third-party notices.
#![forbid(unsafe_code)]

#[path = "../../src/adapter.rs"]
mod adapter;

#[cfg(feature = "transport")]
mod acl;
#[cfg(feature = "transport")]
mod bloom;
mod collections;
#[cfg(feature = "transport")]
mod fields;
#[cfg(feature = "transport")]
mod geo;
mod group;
#[cfg(feature = "transport")]
mod hotkeys;
#[cfg(feature = "transport")]
mod json;
#[cfg(feature = "transport")]
mod publisher;
mod runtime;
#[cfg(feature = "transport")]
mod scan;
mod scripts;
#[cfg(feature = "transport")]
mod search;
mod server;
mod setup;
mod sorted;
mod streams;
mod strings;
mod transaction;
mod types;
#[cfg(feature = "transport")]
mod vectors;
mod wire;

use Value::{Array, Bulk, Integer as Int, NullArray, Simple};
#[cfg(feature = "transport")]
use adapter::Lane;
use adapter::{Error, Value, open};
#[cfg(not(feature = "transport"))]
use fixture::Lane;
use server::Redis;
use std::time::Duration;
use tokio::time::Instant;

fn end() -> Instant {
    Instant::now() + Duration::from_secs(3)
}

fn bulk(bytes: impl AsRef<[u8]>) -> Value {
    Bulk(Some(bytes.as_ref().to_vec()))
}

fn ok() -> Value {
    Simple(b"OK".to_vec())
}

fn rejected(code: &str) -> Value {
    Value::Rejected(code.into())
}

fn args(line: &str) -> Vec<Vec<u8>> {
    line.split_ascii_whitespace()
        .map(|s| s.as_bytes().to_vec())
        .collect()
}

async fn command(lane: &Lane, line: &str) -> Result<Value, Error> {
    lane.query_before(&args(line), end()).await
}

async fn check(lane: &Lane, steps: &[(&str, Value)]) {
    for (line, expected) in steps {
        let answer = command(lane, line).await.unwrap();
        assert_eq!(&answer, expected, "{}", line.split(' ').next().unwrap());
    }
}

#[tokio::test]
async fn binary_round_trip() {
    let redis = Redis::start().await;
    let lane = redis.lane().await;
    let key = b"\0key \xFE\r\n";
    for value in [vec![], b"\0x\r\n-ERR \xff".to_vec(), (0u8..=255).collect()] {
        assert_eq!(raw(&lane, &[b"SET", key, &value]).await, Ok(ok()));
        assert_eq!(raw(&lane, &[b"GET", key]).await, Ok(bulk(value)));
    }
    check(
        &lane,
        &[
            ("PING", Simple(b"PONG".to_vec())),
            ("GET absent", Bulk(None)),
        ],
    )
    .await;
}

#[cfg(not(feature = "transport"))]
async fn pipeline(lane: &Lane, commands: &[Vec<Vec<u8>>]) -> Result<Vec<Value>, Error> {
    lane.pipeline_before(commands, end()).await
}

#[cfg(feature = "transport")]
fn failure(err: transport::Error) -> Error {
    match err.sent() {
        transport::Sent::Unknown => Error::OutcomeUnknown,
        transport::Sent::No => Error::NotDispatched,
        transport::Sent::Answered => {
            Error::Server(err.server().unwrap().code().unwrap().to_owned())
        }
    }
}

#[cfg(feature = "transport")]
fn request(commands: &[Vec<Vec<u8>>]) -> transport::Request {
    let first = &commands[0];
    let mut request =
        transport::Request::new(std::str::from_utf8(&first[0]).unwrap()).args(&first[1..]);
    for row in &commands[1..] {
        request = request
            .and(std::str::from_utf8(&row[0]).unwrap())
            .args(&row[1..]);
    }
    request
}

#[cfg(feature = "transport")]
async fn pipeline(lane: &Lane, commands: &[Vec<Vec<u8>>]) -> Result<Vec<Value>, Error> {
    let result = lane
        .0
        .run(request(commands), end())
        .await
        .map_err(failure)?;
    Ok(result.values().map(adapter::owned).collect())
}

async fn run(lane: &Lane, line: &str) -> Value {
    command(lane, line).await.unwrap()
}

async fn group(lane: &Lane, commands: &[&str]) -> Vec<Value> {
    let requests: Vec<_> = commands.iter().map(|s| args(s)).collect();
    pipeline(lane, &requests).await.unwrap()
}

async fn raw(lane: &Lane, fields: &[&[u8]]) -> Result<Value, Error> {
    let owned: Vec<_> = fields.iter().map(|b| b.to_vec()).collect();
    lane.query_before(&owned, end()).await
}

async fn expect_error(lane: &Lane, line: &str, code: &str) {
    assert_eq!(command(lane, line).await, Err(Error::Server(code.into())));
}

fn list(values: &[&str]) -> Value {
    Array(values.iter().map(bulk).collect())
}

#[cfg(feature = "transport")]
fn now_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
}

#[cfg(feature = "transport")]
async fn eventually(lane: &Lane, line: &str, want: Value) {
    tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            let got = run(lane, line).await;
            if got == want {
                break;
            }
            tokio::time::sleep(Duration::from_millis(12)).await;
        }
    })
    .await
    .expect("Redis state did not converge");
}

#[cfg(feature = "transport")]
async fn error_line(lane: &Lane, line: &str, want: &str) {
    let Err(error) = lane.0.run(request(&[args(line)]), end()).await else {
        panic!("expected a Redis error");
    };
    assert_eq!(error.sent(), transport::Sent::Answered);
    let server = error.server().unwrap();
    assert_eq!(server.code(), want.split(' ').next());
    assert!(
        server.line().text() == want.as_bytes(),
        "unexpected Redis error detail"
    );
}

fn array(value: Value) -> Vec<Value> {
    let Array(values) = value else {
        panic!("expected an array");
    };
    values
}

fn bytes(value: Value) -> Vec<u8> {
    let Bulk(Some(values)) = value else {
        panic!("expected a non-null bulk string");
    };
    values
}

#[cfg(feature = "transport")]
fn field<'a>(map: &'a Value, key: &str) -> &'a Value {
    find_field(map, &bulk(key)).unwrap_or_else(|| panic!("missing field {key}"))
}

#[cfg(feature = "transport")]
fn find_field<'a>(map: &'a Value, key: &Value) -> Option<&'a Value> {
    let Array(entries) = map else {
        panic!("expected field list")
    };
    let (pairs, rest) = entries.as_chunks::<2>();
    assert!(rest.is_empty(), "odd field list");
    let mut values = pairs
        .iter()
        .filter_map(|[name, value]| (name == key).then_some(value));
    let value = values.next();
    assert!(values.next().is_none(), "repeated field {key:?}");
    value
}

#[cfg(feature = "transport")]
fn number(value: &Value) -> f64 {
    let Bulk(Some(text)) = value else {
        panic!("expected text number")
    };
    std::str::from_utf8(text).unwrap().parse::<f64>().unwrap()
}

#[cfg(feature = "transport")]
fn close(value: &Value, expected: f64, tolerance: f64) {
    let actual = number(value);
    assert!(
        (actual - expected).abs() < tolerance,
        "{actual} vs {expected}"
    );
}
