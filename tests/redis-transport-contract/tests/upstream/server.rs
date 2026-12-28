//! One child per live test. No URL, existing database or shared directory.
use super::{Lane, adapter, end};
use tokio::net::TcpStream;

#[path = "../../../../crates/redis-transport/tests/support/disposable.rs"]
mod disposable;
pub(super) use disposable::Owner;
pub use disposable::Redis;
#[cfg(feature = "transport")]
pub(super) use factory::{BeforeAuth, LoggedIn};

#[cfg(feature = "transport")]
use transport as redis_transport;
#[cfg(feature = "transport")]
#[path = "../../../../crates/redis-transport/tests/support/owned.rs"]
mod owned;

#[cfg(feature = "transport")]
mod factory {
    use super::{
        Redis,
        disposable::Owner,
        owned::{OwnedEndpoint, child_run},
    };
    use crate::transaction::Ping;
    use tokio::time::Instant;
    use transport::{Dial, Error, Factory, Fresh, Login, Stream, Verify};

    pub(crate) struct LoggedIn(pub(crate) Owner);

    impl Verify for LoggedIn {
        type Identity = ();
        async fn verify(&self, connection: &mut Fresh<'_>) -> Result<(), Error> {
            // Keep the no-PING user's NOPERM at Verify(0). A successful
            // login still has to prove which child answered on this socket.
            Ping.verify(connection).await?;
            child_run(&self.0, connection).await?;
            Ok(())
        }
    }

    // The ACL metadata case specifically denies INFO to its worker. The
    // default account can verify this same stream before AUTH changes it.
    pub(crate) struct BeforeAuth<D> {
        pub(crate) dial: D,
        pub(crate) owner: Owner,
    }
    impl<D: Dial> Dial for BeforeAuth<D> {
        type Stream = D::Stream;
        async fn dial(&self, deadline: Instant) -> Result<Self::Stream, Error> {
            let mut socket = self.dial.dial(deadline).await?;
            self.owner
                .verify_stream(&mut socket, deadline)
                .await
                .map_err(|_| Error::refused("unverified Redis child"))?;
            Ok(socket)
        }
    }

    impl Redis {
        fn guarded(&self) -> OwnedEndpoint {
            OwnedEndpoint {
                owner: self.owner.clone(),
                endpoint: self.plain(),
            }
        }

        pub(crate) fn factory(
            &self,
            login: Login,
        ) -> Factory<LoggedIn, impl Dial<Stream = Stream>> {
            Factory::new(
                self.guarded(),
                login,
                LoggedIn(self.owner.clone()),
                Default::default(),
            )
        }

        pub(crate) fn before_auth(
            &self,
            login: Login,
        ) -> Factory<Ping, impl Dial<Stream = Stream>> {
            let dial = BeforeAuth {
                dial: self.guarded(),
                owner: self.owner.clone(),
            };
            Factory::new(dial, login, Ping, Default::default())
        }
    }
}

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
        self.checked_stream(end())
            .await
            .expect("unverified Redis fixture")
    }

    pub async fn lane(&self) -> Lane {
        self.control().await.into_lane()
    }
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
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
    available.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn replacement() {
    use super::{Error, setup, transaction::Exclusive};
    use std::net::TcpListener;

    let server = Redis::start().await;
    let mut original = Exclusive::new(&server).await;
    original.expect("MULTI", super::ok()).await;
    let pool = original.pool.clone();
    drop(original);
    server.kill_child().await;
    let held = TcpListener::bind(server.addr).unwrap();
    assert!(server.checked_stream(end()).await.is_err());
    assert!(matches!(
        setup::connect(&server, "reader", "synthetic", 5).await,
        Err(Error::NotDispatched)
    ));
    // A retained Transport pool must guard the redial after MULTI. Twin
    // has no factory and retires the only unusable session.
    #[cfg(feature = "transport")]
    assert_eq!(
        pool.lease(end()).await.unwrap_err().kind(),
        &transport::Kind::Refused("Redis child unavailable")
    );
    #[cfg(not(feature = "transport"))]
    assert!(matches!(pool.lease(end()).await, Err(Error::NotDispatched)));
    held.set_nonblocking(true).unwrap();
    assert_eq!(
        held.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let other = Redis::launch_on(&[], None, held).await.unwrap();
    assert_eq!(other.addr, server.addr);
    assert!(matches!(
        setup::connect(&server, "", "", 0).await,
        Err(Error::NotDispatched)
    ));
    assert_eq!(
        super::run(&other.lane().await, "PING").await,
        super::Simple(b"PONG".to_vec())
    );
    drop(pool);
    other.close().unwrap();
    server.close().unwrap();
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

    pub(super) fn into_lane(self) -> Lane {
        adapter::open(self.0)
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
