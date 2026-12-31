use std::collections::{HashMap, HashSet};

use redis_transport::{Error, Kind, Place, Reply, Request, Sent, Shared, Stage, Value};

use super::LiveLease;
use tokio::time::Instant;

mod collections;
mod keyspace;
mod ranked;
mod streams;
mod strings;

const COMMANDS: &[&str] = &[
    // Fixed metadata allowlist for cases below; server inventories never
    // supply command bytes to this probe.
    "XINFO",
    "XGROUP",
    "XAUTOCLAIM",
    "XACKDEL",
    "XDELEX",
    "ZMSCORE",
    "ZRANGE",
    "ZRANGESTORE",
    "ZUNION",
    "ZINTER",
    "ZDIFF",
    "ZDIFFSTORE",
    "ZINTERCARD",
    "ZMPOP",
    "GEOSEARCH",
    "GEOSEARCHSTORE",
];

enum Client<'a> {
    Shared(&'a Shared),
    Leased(&'a mut LiveLease),
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Version(u16, u16, u16);

impl std::fmt::Display for Version {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(output, "{}.{}.{}", self.0, self.1, self.2)
    }
}

struct Capabilities {
    flavor: &'static str,
    version: Version,
    commands: HashSet<String>,
    contexts: HashMap<String, HashSet<String>>,
}

struct Capability {
    name: &'static str,
    command: &'static str,
    context: Option<&'static str>,
    minimum: Version,
}

const CAPABILITIES: &[Capability] = &[
    Capability {
        name: "XINFO|STREAM",
        command: "XINFO",
        context: Some("STREAM"),
        minimum: Version(5, 0, 0),
    },
    Capability {
        name: "XINFO|GROUPS",
        command: "XINFO",
        context: Some("GROUPS"),
        minimum: Version(5, 0, 0),
    },
    Capability {
        name: "XINFO|CONSUMERS",
        command: "XINFO",
        context: Some("CONSUMERS"),
        minimum: Version(5, 0, 0),
    },
    Capability {
        name: "XGROUP|CREATECONSUMER",
        command: "XGROUP",
        context: Some("CREATECONSUMER"),
        minimum: Version(6, 2, 0),
    },
    Capability {
        name: "XAUTOCLAIM",
        command: "XAUTOCLAIM",
        context: None,
        minimum: Version(6, 2, 0),
    },
    Capability {
        name: "XACKDEL",
        command: "XACKDEL",
        context: None,
        minimum: Version(8, 2, 0),
    },
    Capability {
        name: "XDELEX",
        command: "XDELEX",
        context: None,
        minimum: Version(8, 2, 0),
    },
    Capability {
        name: "ZMSCORE",
        command: "ZMSCORE",
        context: None,
        minimum: Version(6, 2, 0),
    },
    Capability {
        name: "ZRANGE|BYSCORE",
        command: "ZRANGE",
        context: None,
        minimum: Version(6, 2, 0),
    },
    Capability {
        name: "ZRANGE|BYLEX",
        command: "ZRANGE",
        context: None,
        minimum: Version(6, 2, 0),
    },
    Capability {
        name: "ZRANGESTORE",
        command: "ZRANGESTORE",
        context: None,
        minimum: Version(6, 2, 0),
    },
    Capability {
        name: "ZUNION",
        command: "ZUNION",
        context: None,
        minimum: Version(6, 2, 0),
    },
    Capability {
        name: "ZINTER",
        command: "ZINTER",
        context: None,
        minimum: Version(6, 2, 0),
    },
    Capability {
        name: "ZDIFF",
        command: "ZDIFF",
        context: None,
        minimum: Version(6, 2, 0),
    },
    Capability {
        name: "ZDIFFSTORE",
        command: "ZDIFFSTORE",
        context: None,
        minimum: Version(6, 2, 0),
    },
    Capability {
        name: "ZINTERCARD",
        command: "ZINTERCARD",
        context: None,
        minimum: Version(7, 0, 0),
    },
    Capability {
        name: "ZMPOP",
        command: "ZMPOP",
        context: None,
        minimum: Version(7, 0, 0),
    },
    Capability {
        name: "GEOSEARCH",
        command: "GEOSEARCH",
        context: None,
        minimum: Version(6, 2, 0),
    },
    Capability {
        name: "GEOSEARCHSTORE",
        command: "GEOSEARCHSTORE",
        context: None,
        minimum: Version(6, 2, 0),
    },
];

pub(super) async fn shared(client: &Shared) {
    let mut probe = Probe::new(Client::Shared(client)).await;
    run(&mut probe, "shared").await;
}

pub(super) async fn leased(client: &mut LiveLease) {
    let mut probe = Probe::new(Client::Leased(client)).await;
    run(&mut probe, "leased").await;
}

async fn run(probe: &mut Probe<'_>, lane: &str) {
    println!(
        "RESP2 semantic probe: {} {} on {lane} lane",
        probe.capabilities.flavor, probe.capabilities.version,
    );
    streams::check(probe).await;
    ranked::check(probe).await;
    collections::check(probe).await;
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

struct Probe<'a> {
    client: Client<'a>,
    capabilities: Capabilities,
}

impl<'a> Probe<'a> {
    async fn new(client: Client<'a>) -> Self {
        let mut probe = Self {
            client,
            capabilities: Capabilities {
                flavor: "Redis-compatible",
                version: Version(0, 0, 0),
                commands: HashSet::new(),
                contexts: HashMap::new(),
            },
        };

        let server = probe.run(&["INFO", "server"]).await;
        let Value::Bulk(info) = server.value() else {
            panic!("INFO server should return a RESP2 bulk string");
        };
        let (flavor, version) = server_version(info);
        assert!(
            version >= Version(5, 0, 0),
            "stream probe requires Redis 5.0 or later; server reports {flavor} {version}"
        );

        let mut args = Vec::with_capacity(COMMANDS.len() + 1);
        args.push("INFO");
        args.extend(COMMANDS.iter().copied());
        let command_info = probe.run_args("COMMAND", &args).await;
        probe.capabilities = command_capabilities(flavor, version, command_info.value());
        probe
    }

    fn supports(&self, name: &str) -> bool {
        let capability = CAPABILITIES
            .iter()
            .find(|capability| capability.name == name)
            .unwrap_or_else(|| panic!("unlisted semantic capability {name}"));
        if self.capabilities.version < capability.minimum
            || !self
                .capabilities
                .commands
                .contains(&capability.command.to_ascii_lowercase())
        {
            return false;
        }
        let Some(context) = capability.context else {
            return true;
        };
        let Some(advertised) = self
            .capabilities
            .contexts
            .get(&capability.command.to_ascii_lowercase())
        else {
            // Redis 5 and 6 expose XINFO and XGROUP only as top-level
            // commands. Their documented contexts are selected by version.
            return self.capabilities.version < Version(7, 0, 0);
        };
        advertised.contains(&format!(
            "{}|{}",
            capability.command.to_ascii_lowercase(),
            context.to_ascii_lowercase()
        ))
    }

    async fn run(&mut self, words: &[&str]) -> Reply {
        self.run_args(words[0], &words[1..]).await
    }

    async fn run_args(&mut self, command: &str, arguments: &[&str]) -> Reply {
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
        match &mut self.client {
            Client::Shared(client) => client.run(request, deadline).await,
            Client::Leased(client) => client.run(request, deadline).await,
        }
    }

    async fn server_error(&mut self, words: &[&str], expected: &str) {
        let error = self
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
            matches!(reply.value(), Value::NullArray | Value::Null),
            "{} should return a RESP2 null",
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

fn server_version(info: &[u8]) -> (&'static str, Version) {
    let info = std::str::from_utf8(info).expect("INFO server should be UTF-8");
    let field = |name: &str| {
        info.lines()
            .find_map(|line| line.strip_prefix(name))
            .filter(|value| !value.is_empty())
    };
    let (flavor, raw) = match field("valkey_version:") {
        Some(version) => ("Valkey", version),
        None => (
            "Redis-compatible",
            field("redis_version:").expect("INFO server should name the server version"),
        ),
    };
    (flavor, parse_version(raw))
}

fn parse_version(raw: &str) -> Version {
    fn component(raw: &str) -> u16 {
        let digits = raw.bytes().take_while(u8::is_ascii_digit).count();
        assert!(digits > 0, "invalid server version component");
        raw[..digits]
            .parse()
            .expect("server version component exceeds u16")
    }

    let mut parts = raw.split('.');
    let major = component(parts.next().expect("server version has a major number"));
    let minor = component(parts.next().expect("server version has a minor number"));
    let patch = parts.next().map_or(0, component);
    Version(major, minor, patch)
}

fn command_capabilities(flavor: &'static str, version: Version, value: Value<'_>) -> Capabilities {
    let Value::Array(rows) = value else {
        panic!("COMMAND INFO allowlist should return a RESP2 array");
    };
    let rows = rows.collect::<Vec<_>>();
    assert_eq!(rows.len(), COMMANDS.len(), "COMMAND INFO result count");

    let mut commands = HashSet::new();
    let mut contexts = HashMap::new();
    for (expected, row) in COMMANDS.iter().zip(rows) {
        match row {
            Value::Null | Value::NullArray => {}
            Value::Array(fields) => {
                let fields = fields.collect::<Vec<_>>();
                let Some(Value::Bulk(actual)) = fields.first().copied() else {
                    panic!("COMMAND INFO row should begin with a command name");
                };
                let actual = std::str::from_utf8(actual)
                    .expect("COMMAND INFO command name should be UTF-8")
                    .to_ascii_lowercase();
                assert_eq!(actual, expected.to_ascii_lowercase());
                commands.insert(actual.clone());
                if let Some(Value::Array(subcommands)) = fields.get(9).copied() {
                    let subcommands = subcommands.collect::<Vec<_>>();
                    let names = subcommands
                        .into_iter()
                        .map(|subcommand| {
                            let Value::Array(fields) = subcommand else {
                                panic!("COMMAND INFO subcommand should be an array");
                            };
                            let Some(Value::Bulk(name)) = fields.into_iter().next() else {
                                panic!("COMMAND INFO subcommand should have a name");
                            };
                            std::str::from_utf8(name)
                                .expect("COMMAND INFO subcommand name should be UTF-8")
                                .to_ascii_lowercase()
                        })
                        .collect();
                    contexts.insert(actual, names);
                }
            }
            _ => panic!("COMMAND INFO returned an invalid RESP2 row"),
        }
    }
    Capabilities {
        flavor,
        version,
        commands,
        contexts,
    }
}
