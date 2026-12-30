//! The same work for this crate and for today's client.

use std::{future::Future, sync::Arc, time::Duration};

use redis_transport::{
    ConnectConfig, Dial, Error, Factory, Fresh, LeaseConfig, Leased, Leases, Login, Request,
    Shared, SharedConfig, Value, Verify,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::Instant,
};

mod lookup_counts;

pub mod canned;
pub mod live;

mod today;
mod twin;

pub use today::Today;
pub use twin::Twin;

pub const WAIT: Duration = Duration::from_secs(2);

/// One command and what its answer has.
#[derive(Clone)]
pub struct Case {
    pub name: &'static str,
    pub words: Vec<Vec<u8>>,
    /// How often it goes in one request.
    pub times: usize,
    /// All values and all their bytes, integers counting as one.
    pub values: usize,
    pub bytes: usize,
    pub wire: Vec<u8>,
}

fn bulk(wire: &mut Vec<u8>, bytes: &[u8]) {
    wire.extend_from_slice(format!("${}\r\n", bytes.len()).as_bytes());
    wire.extend_from_slice(bytes);
    wire.extend_from_slice(b"\r\n");
}

impl Case {
    /// The command as it goes on the wire.
    pub fn command(&self) -> Vec<u8> {
        let mut wire = format!("*{}\r\n", self.words.len()).into_bytes();
        for word in &self.words {
            bulk(&mut wire, word);
        }
        wire.repeat(self.times)
    }

    pub fn all() -> Vec<Self> {
        let key = |number: usize| format!("measure:item:{number:08}").into_bytes();
        let body = [b'v'; 256];
        let lookup = |name, keys: usize, found: &dyn Fn(usize) -> bool| {
            let mut wire = format!("*{keys}\r\n").into_bytes();
            let hits = (0..keys).filter(|index| found(*index)).count();
            for index in 0..keys {
                if found(index) {
                    bulk(&mut wire, &body);
                } else {
                    wire.extend_from_slice(b"$-1\r\n");
                }
            }
            let answer = lookup_counts::lookup_counts(keys, hits, body.len());
            Self {
                name,
                words: [b"MGET".to_vec()]
                    .into_iter()
                    .chain((0..keys).map(key))
                    .collect(),
                times: 1,
                values: answer.values,
                bytes: answer.bytes,
                wire,
            }
        };
        let mut get = Vec::new();
        bulk(&mut get, &body);
        let mut script = b"*3\r\n".to_vec();
        for _ in 0..3 {
            bulk(&mut script, &body);
        }
        let mut large = Vec::new();
        bulk(&mut large, &[b'v'; 65_536]);
        vec![
            Self {
                name: "GET 256 B",
                words: vec![b"GET".to_vec(), key(0)],
                times: 1,
                values: 1,
                bytes: 256,
                wire: get.clone(),
            },
            Self {
                name: "script, 3 x 256 B",
                words: vec![
                    b"EVALSHA".to_vec(),
                    vec![b'a'; 40],
                    b"3".to_vec(),
                    key(0),
                    key(1),
                    key(2),
                ],
                times: 1,
                values: 3,
                bytes: 768,
                wire: script,
            },
            Self {
                name: "32 pairs of integers",
                words: vec![b"EVALSHA".to_vec(), vec![b'b'; 40], b"1".to_vec(), key(0)],
                times: 1,
                values: 64,
                bytes: 64,
                wire: [
                    b"*32\r\n".as_slice(),
                    &b"*2\r\n:1\r\n:-70000\r\n".repeat(32),
                ]
                .concat(),
            },
            lookup("MGET 16, none there", 16, &|_| false),
            lookup("MGET 16, half there", 16, &|index| index % 2 == 0),
            lookup("MGET 128 x 256 B", 128, &|_| true),
            lookup("MGET 257, half there", 257, &|index| index % 2 == 0),
            lookup("MGET 257, all there", 257, &|_| true),
            Self {
                name: "GET 64 KiB",
                words: vec![b"GET".to_vec(), b"measure:large".to_vec()],
                times: 1,
                values: 1,
                bytes: 65_536,
                wire: large,
            },
            Self {
                name: "SET 4 KiB",
                words: vec![b"SET".to_vec(), b"measure:set".to_vec(), vec![b's'; 4096]],
                times: 1,
                values: 1,
                bytes: 2,
                wire: b"+OK\r\n".to_vec(),
            },
            Self {
                name: "64 x GET 256 B in one request",
                words: vec![b"GET".to_vec(), key(0)],
                times: 64,
                values: 64,
                bytes: 64 * 256,
                wire: get.repeat(64),
            },
        ]
    }
}

/// A client that runs a case and looks at every value of the answer.
pub trait Client: Clone + Send + 'static {
    const NAME: &'static str;

    fn run(&mut self, case: &Case) -> impl Future<Output = (usize, usize)> + Send;
}

#[derive(Clone)]
pub struct Ours(pub Shared);

impl Ours {
    pub fn new<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(stream: S) -> Self {
        Self(redis_transport::share_verified(
            stream,
            SharedConfig::default(),
        ))
    }
}

/// A connection of one's own, kept from command to command or, as each short
/// use does it, leased anew for each.
pub struct Alone<S, const KEPT: bool> {
    leases: Leases<S, ()>,
    mine: Option<Leased<S, ()>>,
}

impl<S, const KEPT: bool> Clone for Alone<S, KEPT> {
    fn clone(&self) -> Self {
        Self {
            leases: self.leases.clone(),
            mine: None,
        }
    }
}

/// Every server is the right one.
pub struct Any;

impl Verify for Any {
    type Identity = ();

    async fn verify(&self, _: &mut Fresh<'_>) -> Result<(), Error> {
        Ok(())
    }
}

impl<S: AsyncRead + AsyncWrite + Send + Unpin + 'static, const KEPT: bool> Alone<S, KEPT> {
    pub fn new(dial: impl Dial<Stream = S>) -> Self {
        let config = ConnectConfig::default();
        let factory = Factory::new(dial, Login::default(), Any, config);
        Self {
            leases: Leases::new(Arc::new(factory), LeaseConfig::default()),
            mine: None,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Send + Unpin + 'static, const KEPT: bool> Client
    for Alone<S, KEPT>
{
    const NAME: &'static str = if KEPT {
        "leased once"
    } else {
        "leased for each"
    };

    async fn run(&mut self, case: &Case) -> (usize, usize) {
        let deadline = Instant::now() + WAIT;
        let mine = match &mut self.mine {
            Some(mine) => mine,
            none => none.insert(self.leases.lease(deadline).await.unwrap()),
        };
        let reply = mine.run(request(case), deadline).await.unwrap();
        if !KEPT {
            self.mine = None;
        }
        reply.values().map(weigh).fold((0, 0), add)
    }
}

fn request(case: &Case) -> Request {
    let name = std::str::from_utf8(&case.words[0]).unwrap();
    let mut request = Request::new(name).args(&case.words[1..]);
    for _ in 1..case.times {
        request = request.and(name).args(&case.words[1..]);
    }
    request
}

fn weigh(value: Value<'_>) -> (usize, usize) {
    match value {
        Value::Array(values) => values.map(weigh).fold((0, 0), add),
        Value::Bulk(bytes) | Value::Status(bytes) => (1, bytes.len()),
        Value::Integer(_) => (1, 1),
        Value::Null | Value::NullArray => (1, 0),
        Value::Error(error) => panic!("{error:?}"),
    }
}

fn add(one: (usize, usize), other: (usize, usize)) -> (usize, usize) {
    (one.0 + other.0, one.1 + other.1)
}

impl Client for Ours {
    const NAME: &'static str = "this crate";

    async fn run(&mut self, case: &Case) -> (usize, usize) {
        let deadline = Instant::now() + WAIT;
        let reply = self.0.run(request(case), deadline).await.unwrap();
        reply.values().map(weigh).fold((0, 0), add)
    }
}

fn weigh_redis(value: &redis::Value) -> (usize, usize) {
    match value {
        redis::Value::Array(values) => values.iter().map(weigh_redis).fold((0, 0), add),
        redis::Value::BulkString(bytes) => (1, bytes.len()),
        redis::Value::Okay => (1, 2),
        redis::Value::Int(_) => (1, 1),
        redis::Value::Nil => (1, 0),
        other => panic!("{other:?}"),
    }
}

/// The case's answers through any of redis-rs's connections.
pub(crate) async fn query(
    case: &Case,
    connection: &mut (impl redis::aio::ConnectionLike + Send),
) -> redis::RedisResult<(usize, usize)> {
    let command = redis_command(case);
    if case.times == 1 {
        return Ok(weigh_redis(&command.query_async(connection).await?));
    }
    let mut pipeline = redis::pipe();
    for _ in 0..case.times {
        pipeline.add_command(command.clone());
    }
    let values: Vec<redis::Value> = pipeline.query_async(connection).await?;
    Ok(values.iter().map(weigh_redis).fold((0, 0), add))
}

fn redis_command(case: &Case) -> redis::Cmd {
    let mut command = redis::cmd(std::str::from_utf8(&case.words[0]).unwrap());
    for word in &case.words[1..] {
        command.arg(word);
    }
    command
}

#[derive(Clone)]
pub struct Plain(pub redis::aio::MultiplexedConnection);

impl Client for Plain {
    const NAME: &'static str = "redis-rs alone";

    async fn run(&mut self, case: &Case) -> (usize, usize) {
        query(case, &mut self.0.clone()).await.unwrap()
    }
}

/// redis-rs on a stream that is ready to use.
pub async fn multiplexed<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
    stream: S,
) -> redis::aio::MultiplexedConnection {
    let (opened, connection) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        // It keeps the information borrowed as long as it runs.
        let info = redis::RedisConnectionInfo::default().set_skip_set_lib_name();
        let (connection, driver) = redis::aio::MultiplexedConnection::new(&info, stream)
            .await
            .unwrap();
        assert!(opened.send(connection).is_ok());
        driver.await;
    });
    connection.await.unwrap()
}
