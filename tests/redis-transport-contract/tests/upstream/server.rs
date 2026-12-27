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

    /// Only load explicitly selected modules from a user-designated trusted
    /// install. Never discover or download a library from the current checkout.
    #[cfg(feature = "transport")]
    pub async fn modules(names: &[&str]) -> Self {
        let directory = std::path::PathBuf::from(
            std::env::var_os("REDIS_CONTRACT_MODULES")
                .expect("set REDIS_CONTRACT_MODULES to the trusted local Redis module directory"),
        );
        assert!(
            directory.is_absolute(),
            "expected an absolute Redis module directory"
        );
        let files: Vec<_> = names
            .iter()
            .map(|name| {
                assert!(matches!(*name, "redisbloom" | "rejson" | "redisearch"));
                let file = directory.join(format!("{name}.so"));
                assert!(file.is_file(), "missing required Redis module {name}");
                file
            })
            .collect();
        let options: Vec<_> = files
            .iter()
            .flat_map(|file| ["--loadmodule", file.to_str().unwrap()])
            .collect();
        Self::with(&options).await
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

// Control traffic establishes fixture state or observes the effect of a
// client command. It cannot submit an operation to either client.
pub(super) struct Control(TcpStream);

impl Redis {
    pub(super) async fn control(&self) -> Control {
        Control(self.stream().await)
    }
}

impl Control {
    pub(super) async fn send(&mut self, line: &str) {
        use tokio::io::AsyncWriteExt;
        let mut bytes = Vec::new();
        let words = super::args(line).iter().map(super::bulk).collect();
        super::wire::encode(&super::Array(words), &mut bytes);
        tokio::time::timeout_at(super::end(), self.0.write_all(&bytes))
            .await
            .unwrap()
            .unwrap();
    }

    pub(super) async fn expect(&mut self, value: super::Value) {
        use tokio::io::AsyncReadExt;
        let mut expected = Vec::new();
        super::wire::encode(&value, &mut expected);
        let mut observed = vec![0; expected.len()];
        tokio::time::timeout_at(super::end(), self.0.read_exact(&mut observed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(observed, expected);
    }

    pub(super) async fn check(&mut self, line: &str, value: super::Value) {
        self.send(line).await;
        self.expect(value).await;
    }

    #[cfg(feature = "transport")]
    pub(super) fn into_lane(self) -> Lane {
        open(self.0)
    }
}

impl Redis {
    /// A single Redis owns every slot. The bus binds only to loopback.
    /// No second node, slot discovery or client-side retry is involved.
    pub(super) async fn single_node() -> Self {
        use super::{Bulk, Error, command, ok};
        let redis = Self::with(&[
            "--cluster-enabled",
            "yes",
            "--cluster-announce-ip",
            "127.0.0.1",
        ])
        .await;
        redis
            .control()
            .await
            .check("CLUSTER ADDSLOTSRANGE 0 16383", ok())
            .await;
        let lane = redis.lane().await;
        tokio::time::timeout(std::time::Duration::from_secs(6), async {
            loop {
                match command(&lane, "GET readiness").await {
                    Ok(Bulk(None)) => break,
                    Err(Error::Server(code)) if code == "CLUSTERDOWN" => {
                        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
                    }
                    other => panic!("unexpected slot readiness response: {other:?}"),
                }
            }
        })
        .await
        .expect("single Redis node never served its assigned slots");
        redis
    }
}
