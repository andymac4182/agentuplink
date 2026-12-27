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

#[tokio::test]
async fn occupied_port() {
    let held = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let conflict = Redis::launch_on(&[], None, held.try_clone().unwrap()).await;
    assert!(conflict.is_none());
    held.set_nonblocking(true).unwrap();
    assert_eq!(
        held.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let available = Redis::start().await;
    assert_ne!(available.addr, held.local_addr().unwrap());
    assert_eq!(
        super::run(&available.lane().await, "PING").await,
        super::Simple(b"PONG".to_vec())
    );
}
