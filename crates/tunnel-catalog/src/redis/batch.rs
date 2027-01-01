//! A catalog lane handle backed by one `redis-transport::Shared` connection.

use redis_transport::{Error, PreparedScript, Reply, Request, Shared};
use tokio::time::Instant;

#[derive(Clone)]
pub(super) struct BatchedConnection {
    shared: Shared,
}

impl BatchedConnection {
    pub(super) fn new(shared: Shared) -> Self {
        Self { shared }
    }

    pub(super) async fn run(
        &mut self,
        request: Request,
        deadline: Instant,
    ) -> Result<Reply, Error> {
        self.shared.run(request, deadline).await
    }

    pub(super) async fn prepared_script<K: AsRef<[u8]>, A: AsRef<[u8]>>(
        &mut self,
        script: &PreparedScript,
        keys: &[K],
        arguments: &[A],
        deadline: Instant,
    ) -> Result<Reply, Error> {
        self.shared
            .prepared_script(script, keys, arguments, deadline)
            .await
    }

    pub(super) fn is_lost(&self) -> bool {
        self.shared.is_lost()
    }

    pub(super) fn transport_diagnostics(&self) -> redis_transport::Diagnostics {
        self.shared.diagnostics()
    }
}
