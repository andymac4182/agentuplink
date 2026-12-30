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
}

impl Arguments {
    fn parse(mut words: impl Iterator<Item = String>) -> Result<Self, Failure> {
        let mut values = HashMap::new();
        while let Some(word) = words.next() {
            let name = word
                .strip_prefix("--")
                .ok_or("expected --name value pairs")?;
            let value = words.next().ok_or("expected --name value pairs")?;
            values.insert(name.to_owned(), value);
        }
        let directory = values.remove("dir").ok_or("--dir is required")?.into();
        Ok(Self { directory, values })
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

    /// Stream one worker's slice. Each row includes a certificate chain
    /// and key, so reading the entire manifest in every worker can cost
    /// several times as much memory as the connected fleet.
    fn exits(
        &self,
        kind: Kind,
        from: usize,
        most: usize,
    ) -> Result<impl Iterator<Item = Result<Exit, Failure>> + use<>, Failure> {
        use std::io::{BufRead, BufReader};
        let file = std::fs::File::open(self.directory.join(exits_file(kind)))?;
        let mut input = BufReader::new(file);
        for _ in 0..from {
            if input.skip_until(b'\n')? == 0 {
                return Err("exit manifest shorter than requested start".into());
            }
        }
        Ok(input
            .lines()
            .take(most)
            .map(|line| Ok(serde_json::from_str(&line?)?)))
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
    if command == "exits" && arguments.get("loopback-ports", false)? {
        if arguments.get("kind", Kind::WebSocket)? != Kind::WebSocket {
            return Err("--loopback-ports needs WebSocket exits".into());
        }
        let first = arguments
            .get("port-offset", 0_usize)?
            .checked_add(arguments.get("from", 0_usize)?)
            .ok_or("invalid worker port offset")?;
        tunnel_exit_node::fleet_loopback::configure(arguments.fleet()?.device_port, first)?;
    }
    match command.as_str() {
        "prepare" => prepare::run(&arguments).await,
        "exits" => exits::run(&arguments).await,
        "hostile" => hostile::run(&arguments).await,
        "origin" => origin::run(&arguments).await,
        "call" => call::run(&arguments).await,
        _ => Err("usage: relay_fleet prepare|exits|hostile|origin|call --dir DIR ...".into()),
    }
}
