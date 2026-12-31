use redis_transport::{Error, Kind, Place, Reply, Request, Sent, Shared, Stage, Value};

use super::LiveLease;
use tokio::time::Instant;

mod arrays;
mod capabilities;
mod collections;
mod expect;
mod hash_expiry;
mod keyspace;
mod leased;
mod path_hash;
mod ranked;
mod scan;
mod scripting;
mod streams;
mod strings;
mod vector_set;

use capabilities::{Capabilities, Version};
use expect::{array, bulk, bulks, integer, optional_bulks};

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
    for command in ["ZRANDMEMBER", "SDIFFCARD", "SUNIONCARD"] {
        if probe.supports(command) {
            println!("RESP2 {command} passed on {lane} lane");
        }
    }
    hash_expiry::check(probe).await;
    if probe.capabilities.supports_all(capabilities::ARRAYS) {
        arrays::check(probe).await;
        println!("RESP2 arrays passed on {lane} lane");
    }
    if probe.capabilities.supports_all(capabilities::PATH_HASHES) {
        path_hash::check(probe).await;
        println!("RESP2 path hashes passed on {lane} lane");
    }
    if probe.capabilities.supports_all(capabilities::VECTOR_SETS) {
        vector_set::check(probe).await;
        println!("RESP2 vector sets passed on {lane} lane");
    }
    // Read-only script variants, functions and blocking multi-pop require Redis 7.
    if probe.capabilities.version >= Version(7, 0, 0) {
        strings::check(probe).await;
        if probe.capabilities.supports_extended_bitop() {
            println!("RESP2 BITOP DIFF DIFF1 ANDOR ONE passed on {lane} lane");
        }
        for command in [
            "DELEX",
            "DELIFEQ",
            "DIGEST",
            "INCREX",
            "MSETEX",
            "XCFGSET",
            "XIDMPRECORD",
            "XNACK",
        ] {
            if probe.supports(command) {
                println!("RESP2 {command} passed on {lane} lane");
            }
        }
        println!("RESP2 SUBSTR and XSETID passed on {lane} lane");
        keyspace::check(probe).await;
        println!("RESP2 keyspace and binary DUMP/RESTORE passed on {lane} lane");
        scripting::check(probe).await;
        if matches!(probe.client, Client::Leased(_)) {
            leased::check(probe).await;
        }
    } else {
        println!("Skipping Redis 7 strings, keyspace, scripts and blocking cases on {lane} lane");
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
        self.run_placed(words, Place::Shared).await
    }

    async fn run_placed(&mut self, words: &[&str], expected: Place) -> Reply {
        let (command, arguments) = words.split_first().expect("command name");
        self.execute(command, arguments, expected)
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

    async fn execute(
        &mut self,
        command: &str,
        arguments: &[&str],
        expected: Place,
    ) -> Result<Reply, Error> {
        let request = Request::new(command).args(arguments.iter().copied());
        self.execute_request(command, request, expected).await
    }

    async fn execute_request(
        &mut self,
        command: &str,
        request: Request,
        expected: Place,
    ) -> Result<Reply, Error> {
        assert_eq!(
            request.place(),
            expected,
            "semantic command {command} requires the wrong connection type"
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
            .execute(words[0], &words[1..], Place::Shared)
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
        assert_eq!(
            integer(reply.value(), words[0]),
            expected,
            "{} integer reply",
            words[0]
        );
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
        bulks(reply.value(), words[0], expected);
    }
}
