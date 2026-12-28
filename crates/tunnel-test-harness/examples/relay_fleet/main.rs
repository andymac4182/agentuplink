//! A whole relay's worth of exits on one computer, over every transport.
//!
//! `scripts/relay-fleet.py` runs it: `prepare` writes the credentials, the
//! relay's configuration and the catalog of a disposable Redis; the relay is
//! the real `tunnel-relay serve`; `exits` holds many real exits of one kind in
//! this process; `origin` is the service behind them; `call` asks them things
//! at a fixed rate.  `docs/relay-capacity.md` has the results.
//!
//! Everything it makes is synthetic and only on loopback.

mod call;
mod exits;
mod hostile;
mod origin;
mod post;
mod prepare;

use std::{collections::HashMap, path::PathBuf, str::FromStr};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub type Failure = Box<dyn std::error::Error + Send + Sync>;

/// Below which every public address of the fleet is.
pub const DOMAIN: &str = "fleet.test";
pub const TENANT: &str = "home";

/// How an exit reaches the relay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// A WebSocket pair with a client certificate.
    WebSocket,
    /// MASQUE over one HTTP/2 connection.
    MasqueH2,
    /// MASQUE over HTTP/3.
    Masque,
    /// A machine with T3 Code: it joins by itself, proves its key and serves
    /// one loopback address under a public name.
    T3,
}

impl Kind {
    pub const ALL: [Self; 4] = [Self::WebSocket, Self::MasqueH2, Self::Masque, Self::T3];

    pub fn name(self) -> &'static str {
        match self {
            Self::WebSocket => "ws",
            Self::MasqueH2 => "h2",
            Self::Masque => "h3",
            Self::T3 => "t3",
        }
    }
}

impl FromStr for Kind {
    type Err = Failure;

    fn from_str(text: &str) -> Result<Self, Failure> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.name() == text)
            .ok_or_else(|| format!("no such kind of exit: {text}").into())
    }
}

/// Where everything is.
#[derive(Debug, Deserialize, Serialize)]
pub struct Fleet {
    pub consumer_port: u16,
    pub device_port: u16,
    pub public_port: u16,
    pub origin_port: u16,
    /// The caller's bearer token.
    pub token: String,
}

/// One exit, as `prepare` wrote it.
#[derive(Debug, Deserialize, Serialize)]
#[serde(untagged)]
pub enum Exit {
    Own {
        device: Uuid,
        service: Uuid,
        certificate: String,
        key: String,
    },
    T3 {
        name: String,
        token: String,
    },
}

/// `--name value` pairs after a command.
pub struct Arguments {
    pub directory: PathBuf,
    values: HashMap<String, String>,
    verify_posts: bool,
}

impl Arguments {
    fn parse(words: impl Iterator<Item = String>) -> Result<Self, Failure> {
        Self::parse_with_mode(words, std::env::var_os("RELAY_FLEET_VERIFY_POSTS"))
    }

    fn parse_with_mode(
        mut words: impl Iterator<Item = String>,
        inherited: Option<std::ffi::OsString>,
    ) -> Result<Self, Failure> {
        let mut values = HashMap::new();
        while let Some(word) = words.next() {
            let name = word
                .strip_prefix("--")
                .ok_or("expected --name value pairs")?;
            let value = words.next().ok_or("expected --name value pairs")?;
            values.insert(name.to_owned(), value);
        }
        let directory = values.remove("dir").ok_or("--dir is required")?.into();
        // The driver passes its environment to the origin, exits and callers.
        let verify_posts = match values.remove("verify-posts") {
            Some(value) => value.parse()?,
            None => match inherited {
                None => false,
                Some(value) if value == "0" => false,
                Some(value) if value == "1" => true,
                _ => return Err("RELAY_FLEET_VERIFY_POSTS must be 0 or 1".into()),
            },
        };
        let arguments = Self {
            directory,
            values,
            verify_posts,
        };
        if verify_posts {
            // Reject oversized offers before the caller allocates its upload.
            post::check_sizes(arguments.get("up", 256)?, arguments.get("down", 256)?)?;
        }
        Ok(arguments)
    }

    pub fn get<T>(&self, name: &str, default: T) -> Result<T, Failure>
    where
        T: FromStr<Err: Into<Failure>>,
    {
        self.values
            .get(name)
            .map_or(Ok(default), |value| value.parse().map_err(Into::into))
    }

    pub fn fleet(&self) -> Result<Fleet, Failure> {
        let text = std::fs::read(self.directory.join("fleet.json"))?;
        Ok(serde_json::from_slice(&text)?)
    }

    /// The exits of a kind, from the `from`th up to `most` of them.
    pub fn exits(&self, kind: Kind, from: usize, most: usize) -> Result<Vec<Exit>, Failure> {
        let text = std::fs::read_to_string(self.directory.join(exits_file(kind)))?;
        text.lines()
            .skip(from)
            .take(most)
            .map(|line| Ok(serde_json::from_str(line)?))
            .collect()
    }
}

pub fn exits_file(kind: Kind) -> String {
    format!("exits-{}.jsonl", kind.name())
}

#[tokio::main]
async fn main() -> Result<(), Failure> {
    let _ = tunnel_identity::install_process_crypto_provider();
    let mut words = std::env::args().skip(1);
    let command = words.next().unwrap_or_default();
    let arguments = Arguments::parse(words)?;
    match command.as_str() {
        "prepare" => prepare::run(&arguments).await,
        "exits" => exits::run(&arguments).await,
        "hostile" => hostile::run(&arguments).await,
        "origin" => origin::run(&arguments).await,
        "call" => call::run(&arguments).await,
        _ => Err("usage: relay_fleet prepare|exits|hostile|origin|call --dir DIR ...".into()),
    }
}
