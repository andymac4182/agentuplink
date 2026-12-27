//! Independent RESP2 equivalents of the pinned redis-rs cases. See
//! ../../upstream/README.md for counts, limitations and third-party notices.
#![forbid(unsafe_code)]

#[path = "../../src/adapter.rs"]
mod adapter;

mod server;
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
    let key = b"\0key \xFE\r\n".to_vec();
    for value in [vec![], b"\0x\r\n-ERR \xff".to_vec(), (0u8..=255).collect()] {
        let set = [b"SET".to_vec(), key.clone(), value.clone()];
        assert_eq!(lane.query_before(&set, end()).await, Ok(ok()));
        let get = [b"GET".to_vec(), key.clone()];
        assert_eq!(lane.query_before(&get, end()).await, Ok(bulk(value)));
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
