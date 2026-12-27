//! One child per live test. No URL, existing database or shared directory.
use super::{Lane, open};
use tokio::net::TcpStream;

#[path = "../../../../crates/redis-transport/tests/support/disposable.rs"]
mod disposable;
pub use disposable::Redis;

impl Redis {
    pub async fn start() -> Self {
        Self::with(&[]).await
    }

    pub async fn with(options: &[&str]) -> Self {
        Self::launch(options, None).await
    }

    pub async fn stream(&self) -> TcpStream {
        let stream = TcpStream::connect(self.addr).await.unwrap();
        stream.set_nodelay(true).unwrap();
        stream
    }

    pub async fn lane(&self) -> Lane {
        open(self.stream().await)
    }
}
