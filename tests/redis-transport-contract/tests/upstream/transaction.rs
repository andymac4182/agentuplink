use super::*;

#[cfg(feature = "transport")]
pub struct Ping;

#[cfg(feature = "transport")]
impl transport::Verify for Ping {
    type Identity = ();
    async fn verify(&self, c: &mut transport::Fresh<'_>) -> Result<(), transport::Error> {
        match c.run(transport::Request::new("PING")).await?.value() {
            transport::Value::Status(b"PONG") => Ok(()),
            _ => Err(transport::Error::refused("unexpected ping reply")),
        }
    }
}

mod cancellation;

#[cfg(feature = "transport")]
pub(super) type LivePool = transport::Leases<transport::Stream, ()>;
#[cfg(not(feature = "transport"))]
pub(super) type LivePool = fixture::Pool;

pub struct Exclusive {
    pub(super) pool: LivePool,
    #[cfg(feature = "transport")]
    pub(super) lease: transport::Leased<transport::Stream, ()>,
    #[cfg(not(feature = "transport"))]
    lease: fixture::Lease,
}

impl Exclusive {
    pub async fn new(server: &Redis) -> Self {
        #[cfg(feature = "transport")]
        let pool = {
            let factory = server.factory(Default::default());
            transport::Leases::new(
                std::sync::Arc::new(factory),
                transport::LeaseConfig {
                    connections: 1,
                    ..Default::default()
                },
            )
        };
        #[cfg(not(feature = "transport"))]
        let pool = fixture::Pool::new(vec![fixture::Session::new(server.stream().await)]).unwrap();
        Self {
            lease: pool.lease(end()).await.unwrap(),
            pool,
        }
    }

    pub async fn send(&mut self, line: &str) -> Result<Value, Error> {
        #[cfg(feature = "transport")]
        return self
            .lease
            .run(request(&[args(line)]), end())
            .await
            .map(|r| adapter::owned(r.value()))
            .map_err(failure);
        #[cfg(not(feature = "transport"))]
        self.lease.execute(&args(line), end()).await
    }

    pub async fn expect(&mut self, line: &str, want: Value) {
        assert_eq!(
            self.send(line).await,
            Ok(want),
            "{}",
            line.split(' ').next().unwrap()
        );
    }

    pub async fn exec(&mut self, lines: &[&str]) -> Value {
        self.expect("MULTI", ok()).await;
        for line in lines {
            self.expect(line, Simple(b"QUEUED".to_vec())).await;
        }
        self.send("EXEC").await.unwrap()
    }
}

// The caller keeps this exact one-slot pool alive during cancellation.
// A new Transport checkout must reconnect. Twin has no connection factory.
pub(super) async fn after_discard(pool: &LivePool) {
    #[cfg(feature = "transport")]
    {
        let mut next = pool.lease(end()).await.unwrap();
        let reply = next
            .run(transport::Request::new("PING"), end())
            .await
            .unwrap();
        assert!(matches!(reply.value(), transport::Value::Status(b"PONG")));
    }
    #[cfg(not(feature = "transport"))]
    {
        assert_eq!((pool.capacity(), pool.available()), (0, 0));
        assert!(matches!(pool.lease(end()).await, Err(Error::NotDispatched)));
    }
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn blocked_timeout() {
    let server = Redis::start().await;
    let mut owner = Exclusive::new(&server).await;
    let deadline = Instant::now() + Duration::from_millis(150);
    #[cfg(feature = "transport")]
    {
        let Err(error) = owner
            .lease
            .run(request(&[args("BLPOP missing 0")]), deadline)
            .await
        else {
            panic!("unexpected answer to indefinite BLPOP")
        };
        assert_eq!(error.sent(), transport::Sent::Unknown);
        assert!(error.timed_out());
    }
    #[cfg(not(feature = "transport"))]
    assert_eq!(
        owner
            .lease
            .execute(&args("XREAD BLOCK 0 STREAMS missing 0"), deadline)
            .await,
        Err(Error::OutcomeUnknown)
    );
    assert!(Instant::now() >= deadline);
    assert_eq!(owner.send("PING").await, Err(Error::NotDispatched));
    let Exclusive { pool, lease } = owner;
    drop(lease);
    after_discard(&pool).await;
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn watched_pair() {
    let server = Redis::start().await;
    let other = server.lane().await;
    let mut c = Exclusive::new(&server).await;
    let id = c.send("CLIENT ID").await.unwrap();
    assert!(matches!(id,Int(n) if n>0));
    c.expect("WATCH x y", ok()).await;
    let result = c
        .exec(&["SET x 42", "SET y 21", "GET x", "GET y", "MGET x y"])
        .await;
    assert_eq!(
        result,
        Array(vec![
            ok(),
            ok(),
            bulk("42"),
            bulk("21"),
            Array(vec![bulk("42"), bulk("21")])
        ])
    );
    // EXEC clears the watch. Changing x now cannot abort the next block.
    assert_eq!(run(&other, "SET x 99").await, ok());
    assert_eq!(
        c.exec(&["GET x", "GET y"]).await,
        Array(vec![bulk("99"), bulk("21")])
    );
    c.expect("CLIENT ID", id).await;
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn commit_expiry() {
    let server = Redis::start().await;
    let mut c = Exclusive::new(&server).await;
    assert_eq!(
        c.exec(&["SET k value", "EXPIRE k 60"]).await,
        Array(vec![ok(), Int(1)])
    );
    assert!(matches!(c.send("TTL k").await, Ok(Int(1..=60))));
    c.expect("GET k", bulk("value")).await;
    #[cfg(feature = "transport")]
    {
        let commands = ["MULTI", "SET packed 42", "GET packed", "EXEC"].map(args);
        let raw = c.lease.run(request(&commands), end()).await.unwrap();
        let queued = Simple(b"QUEUED".to_vec());
        assert_eq!(
            raw.values().map(adapter::owned).collect::<Vec<_>>(),
            [ok(), queued.clone(), queued, Array(vec![ok(), bulk("42")])]
        );
    }
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn conflict() {
    let server = Redis::start().await;
    let mut c = Exclusive::new(&server).await;
    let writer = server.lane().await;
    c.expect("SET k 40", ok()).await;
    c.expect("WATCH k", ok()).await;
    c.expect("GET k", bulk("40")).await;
    assert_eq!(run(&writer, "SET k 42").await, ok());
    assert_eq!(c.exec(&["SET k 41", "GET k"]).await, NullArray);
    c.expect("GET k", bulk("42")).await;
    c.expect("WATCH k", ok()).await;
    assert_eq!(
        c.exec(&["SET k 43", "GET k"]).await,
        Array(vec![ok(), bulk("43")])
    );
    assert_eq!(run(&writer, "GET k").await, bulk("43"));
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn unwatch() {
    let server = Redis::start().await;
    let other = server.lane().await;
    let mut c = Exclusive::new(&server).await;
    c.expect("WATCH k", ok()).await;
    c.expect("UNWATCH", ok()).await;
    assert_eq!(run(&other, "SET k first").await, ok());
    assert_eq!(c.exec(&["GET k"]).await, Array(vec![bulk("first")]));
    c.expect("MULTI", ok()).await;
    c.expect("SET k second", Simple(b"QUEUED".to_vec())).await;
    c.expect("DISCARD", ok()).await;
    c.expect("GET k", bulk("first")).await;
    assert_eq!(c.send("EXEC").await, Err(Error::Server("ERR".into())));
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn errors_inside_exec() {
    let server = Redis::start().await;
    let mut c = Exclusive::new(&server).await;
    let result = c
        .exec(&[
            "SET k 4",
            "HSET k f v",
            "GET k",
            "EVALSHA absent 0",
            "EVALSHA absent 0",
        ])
        .await;
    assert_eq!(
        result,
        Array(vec![
            ok(),
            rejected("WRONGTYPE"),
            bulk("4"),
            rejected("NOSCRIPT"),
            rejected("NOSCRIPT")
        ])
    );
    c.expect("SMEMBERS absent", Array(vec![])).await;
    c.expect("GET k", bulk("4")).await;
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn read_only() {
    // Use two owned loopback children. Wait for replication before inspecting
    // the exact positions of queued and rejected replies.
    let primary = Redis::with(&["--repl-diskless-sync-delay", "0"]).await;
    let first = primary.lane().await;
    check(&first, &[("SET x 42", ok()), ("SET y other", ok())]).await;
    let copy = primary
        .replica(&["--repl-diskless-load", "on-empty-db"])
        .await;
    let lane = copy.lane().await;
    tokio::time::timeout(Duration::from_secs(4), async {
        while command(&lane, "GET y").await != Ok(bulk("other")) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("replica did not catch up");
    assert_eq!(
        group(&lane, &["SET x 93", "GET y"]).await,
        [rejected("READONLY"), bulk("other")]
    );
    assert_eq!(run(&lane, "GET x").await, bulk("42"));
    let mut c = Exclusive::new(&copy).await;
    c.expect("MULTI", ok()).await;
    let queued = Simple(b"QUEUED".to_vec());
    c.expect("PING", queued.clone()).await;
    assert_eq!(
        c.send("SET x 142").await,
        Err(Error::Server("READONLY".into()))
    );
    c.expect("GET x", queued).await;
    assert_eq!(
        c.send("SET x 143").await,
        Err(Error::Server("READONLY".into()))
    );
    assert_eq!(c.send("EXEC").await, Err(Error::Server("EXECABORT".into())));
    c.expect("GET x", bulk("42")).await;
    assert_eq!(run(&first, "GET x").await, bulk("42"));
    copy.close().unwrap();
    primary.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn competing_transactions() {
    let server = Redis::start().await;
    // One lease per competing writer. Reuse each connection for 20 commits.
    let go = std::sync::Arc::new(tokio::sync::Barrier::new(5));
    let mut tasks = tokio::task::JoinSet::new();
    for writer in 0..5 {
        let mut c = Exclusive::new(&server).await;
        let go = go.clone();
        tasks.spawn(async move {
            for round in 0..20 {
                let n = writer + 5 * round;
                go.wait().await;
                let got = c
                    .exec(&[
                        &format!("SET a {n}"),
                        &format!("SET b value{n}"),
                        "MGET a b",
                    ])
                    .await;
                assert_eq!(
                    got,
                    Array(vec![
                        ok(),
                        ok(),
                        list(&[&n.to_string(), &format!("value{n}")])
                    ])
                );
            }
            20
        });
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut commits = 0;
        while let Some(done) = tasks.join_next().await {
            commits += done.unwrap();
        }
        assert_eq!(commits, 100);
    })
    .await
    .unwrap();
    server.close().unwrap();
}
