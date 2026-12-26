//! Optional baseline against an external batcher over the same duplex.
//! Only successful command paths are timed. Keep the enclosing interface small.
use crate::duplex::Client;
use redis::{AsyncConnectionConfig, RedisConnectionInfo, Value, aio::MultiplexedConnection};
use std::time::Duration;
use tokio::{io::DuplexStream, time::Instant};

include!(concat!(env!("OUT_DIR"), "/comparison.rs"));

const REDIS_OPERATION_TIMEOUT: Duration = Duration::from_secs(2);

mod lane {
    pub(super) fn lane_lost(error: &redis::RedisError) -> bool {
        error.is_io_error()
            || error.is_connection_dropped()
            || error.kind() == redis::ErrorKind::Parse
    }
}

fn redis_timeout() -> redis::RedisError {
    std::io::Error::from(std::io::ErrorKind::TimedOut).into()
}

pub struct Uplink(batch::BatchedConnection);

impl Uplink {
    pub(crate) async fn array(&self, args: &[Vec<u8>]) -> Vec<Value> {
        let mut connection = self.sender();
        let mut cmd = redis::cmd(std::str::from_utf8(&args[0]).unwrap());
        for arg in &args[1..] {
            cmd.arg(arg);
        }
        let Value::Array(rows) = cmd.query_async(&mut connection).await.unwrap() else {
            panic!("missing array")
        };
        rows
    }

    fn sender(&self) -> batch::BatchedConnection {
        let mut connection = self.0.clone();
        connection.send_before(Instant::now() + REDIS_OPERATION_TIMEOUT);
        connection
    }
}

impl Client for Uplink {
    const LABEL: &'static str = "uplink";
    const GATE: bool = false;
    type Data = Vec<u8>;
    async fn open(io: DuplexStream) -> Self {
        let info = RedisConnectionInfo::default().set_skip_set_lib_name();
        let (connection, driver) =
            MultiplexedConnection::new_with_config(&info, io, AsyncConnectionConfig::default())
                .await
                .unwrap();
        tokio::spawn(driver);
        Self(batch::BatchedConnection::new(connection))
    }
    async fn get(&self, args: &[Vec<u8>]) -> Vec<u8> {
        let mut connection = self.sender();
        let mut cmd = redis::cmd(std::str::from_utf8(&args[0]).unwrap());
        cmd.arg(&args[1]);
        let Value::BulkString(value) = cmd.query_async(&mut connection).await.unwrap() else {
            panic!("missing GET")
        };
        value
    }
    async fn pipeline_check(&self, queries: &[Vec<Vec<u8>>]) {
        let mut connection = self.sender();
        let mut pipeline = redis::Pipeline::with_capacity(queries.len());
        for args in queries {
            pipeline
                .cmd(std::str::from_utf8(&args[0]).unwrap())
                .arg(&args[1]);
        }
        let answers: Vec<Value> = pipeline.query_async(&mut connection).await.unwrap();
        assert_eq!(answers.len(), queries.len());
        for (id, value) in answers.into_iter().enumerate() {
            let Value::BulkString(bytes) = value else {
                panic!("missing pipeline reply")
            };
            assert_eq!(bytes.as_slice(), &[id as u8; 256]);
        }
    }
}
