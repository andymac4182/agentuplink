use redis_transport::{Error, Kind, Place, Reply, Request, Sent, Shared, Stage, Value};

use super::LiveLease;
use tokio::time::Instant;

mod capabilities;
mod collections;
mod hash_expiry;
mod keyspace;
mod ranked;
mod streams;
mod strings;

use capabilities::{Capabilities, Version};

enum Client<'a> {
    Shared(&'a Shared),
    Leased(&'a mut LiveLease),
}

pub(super) async fn shared(client: &Shared) {
    run(Client::Shared(client), "shared").await;
}

pub(super) async fn leased(client: &mut LiveLease) {
    run(Client::Leased(client), "leased").await;
}

async fn run(mut client: Client<'_>, lane: &str) {
    let capabilities = Capabilities::discover(&mut client).await;
    let probe = &mut Probe {
        client,
        capabilities,
    };
    println!(
        "RESP2 semantic probe: {} {} on {lane} lane",
        probe.capabilities.flavor, probe.capabilities.version,
    );
    streams::check(probe).await;
    ranked::check(probe).await;
    collections::check(probe).await;
    hash_expiry::check(probe).await;
    // BIT ranges, expiry conditions and SORT_RO require Redis 7.
    if probe.capabilities.version >= Version(7, 0, 0) {
        strings::check(probe).await;
        keyspace::check(probe).await;
    } else {
        println!("Skipping Redis 7 strings and keyspace cases on {lane} lane");
    }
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

#[derive(Clone, Copy)]
struct ServerTime {
    seconds: i64,
    milliseconds: i64,
}

async fn server_time(p: &mut Probe<'_>) -> ServerTime {
    let reply = p.run(&["TIME"]).await;
    let parts = array(reply.value(), "TIME");
    assert_eq!(parts.len(), 2, "TIME result fields");
    let seconds = std::str::from_utf8(bulk(parts[0], "TIME seconds"))
        .expect("TIME seconds should be UTF-8")
        .parse::<i64>()
        .expect("TIME seconds should be decimal");
    let microseconds = std::str::from_utf8(bulk(parts[1], "TIME microseconds"))
        .expect("TIME microseconds should be UTF-8")
        .parse::<i64>()
        .expect("TIME microseconds should be decimal");
    assert!((0..1_000_000).contains(&microseconds));
    ServerTime {
        seconds,
        milliseconds: seconds * 1_000 + microseconds / 1_000,
    }
}

struct Probe<'a> {
    client: Client<'a>,
    capabilities: Capabilities,
}

impl Client<'_> {
    async fn run(&mut self, words: &[&str]) -> Reply {
        let (command, arguments) = words.split_first().expect("command name");
        self.execute(command, arguments)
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

    async fn execute(&mut self, command: &str, arguments: &[&str]) -> Result<Reply, Error> {
        let request = Request::new(command).args(arguments.iter().copied());
        assert_eq!(
            request.place(),
            Place::Shared,
            "semantic command {command} unexpectedly requires a leased or exclusive path"
        );
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        match self {
            Client::Shared(client) => client.run(request, deadline).await,
            Client::Leased(client) => client.run(request, deadline).await,
        }
    }
}

impl Probe<'_> {
    fn supports(&self, name: &str) -> bool {
        self.capabilities.supports(name)
    }

    async fn run(&mut self, words: &[&str]) -> Reply {
        self.client.run(words).await
    }

    async fn server_error(&mut self, words: &[&str], expected: &str) {
        let error = self
            .client
            .execute(words[0], &words[1..])
            .await
            .expect_err("server rejection");
        assert_eq!(
            (error.stage(), error.sent()),
            (Stage::Reply, Sent::Answered)
        );
        assert!(
            matches!(error.kind(), Kind::Server(server) if server.code() == Some(expected)),
            "{} should return a {expected} server error",
            words[0]
        );
    }

    async fn integer(&mut self, words: &[&str], expected: i64) {
        let reply = self.run(words).await;
        let Value::Integer(actual) = reply.value() else {
            panic!("{} should return a RESP2 integer", words[0]);
        };
        assert_eq!(actual, expected, "{} integer reply", words[0]);
    }

    async fn bulk(&mut self, words: &[&str], expected: &str) {
        let reply = self.run(words).await;
        assert!(
            matches!(reply.value(), Value::Bulk(value) if value == expected.as_bytes()),
            "{} reply shape or value",
            words[0]
        );
    }

    async fn status(&mut self, words: &[&str], expected: &str) {
        let reply = self.run(words).await;
        assert!(
            matches!(reply.value(), Value::Status(value) if value == expected.as_bytes()),
            "{} reply shape or value",
            words[0]
        );
    }

    async fn null(&mut self, words: &[&str]) {
        let reply = self.run(words).await;
        assert!(
            matches!(reply.value(), Value::Null),
            "{} should return a RESP2 null bulk string",
            words[0]
        );
    }

    async fn null_array(&mut self, words: &[&str]) {
        let reply = self.run(words).await;
        assert!(
            matches!(reply.value(), Value::NullArray),
            "{} should return a RESP2 null array",
            words[0]
        );
    }

    async fn array(&mut self, words: &[&str], expected: &[&str]) {
        let reply = self.run(words).await;
        let Value::Array(values) = reply.value() else {
            panic!("{} should return a RESP2 array", words[0]);
        };
        let values = values.collect::<Vec<_>>();
        assert_eq!(values.len(), expected.len(), "{} array length", words[0]);
        for (value, expected) in values.into_iter().zip(expected) {
            assert!(
                matches!(value, Value::Bulk(bytes) if bytes == expected.as_bytes()),
                "{} array value shape or contents",
                words[0]
            );
        }
    }
}
