//! Today's batches, from the catalog's own source, with what that finds in
//! the module around it.

use std::time::Duration;

use tokio::time::Instant;

use crate::{Case, Client, WAIT, query};
use batch::BatchedConnection;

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

#[allow(dead_code)]
#[path = "../../../tunnel-catalog/src/redis/batch.rs"]
mod batch;
#[cfg(test)]
#[path = "../../../tunnel-catalog/src/redis/carriers.rs"]
mod carriers;
#[allow(dead_code)]
#[path = "../../../tunnel-catalog/src/redis/transport.rs"]
mod transport;

#[derive(Clone)]
pub struct Today(BatchedConnection);

impl Today {
    /// Must be called inside a Tokio runtime.
    pub fn over(connection: redis::aio::MultiplexedConnection) -> Self {
        Self(BatchedConnection::new(connection))
    }
}

impl Client for Today {
    const NAME: &'static str = "today's batches";

    async fn run(&mut self, case: &Case) -> (usize, usize) {
        // As a lane does it: each command on a handle of its own.
        let mut connection = self.0.clone();
        let deadline = Instant::now() + WAIT;
        connection.send_before(deadline);
        tokio::time::timeout_at(deadline, query(case, &mut connection))
            .await
            .unwrap()
            .unwrap()
    }
}
