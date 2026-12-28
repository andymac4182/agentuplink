use super::*;

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn ordered_updates() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    assert_eq!(group(&lane, &["PING"]).await, [Simple(b"PONG".to_vec())]);
    assert_eq!(group(&lane, &["SET one 42"]).await, [ok()]);
    assert_eq!(
        group(
            &lane,
            &["SET a 42", "SET b 43", "GET a", "GET b", "MGET a b"]
        )
        .await,
        [
            ok(),
            ok(),
            bulk("42"),
            bulk("43"),
            Array(vec![bulk("42"), bulk("43")])
        ]
    );
    assert_eq!(
        group(&lane, &["HSET h f value", "ZADD z 3 member"]).await,
        [Int(1), Int(1)]
    );
    assert_eq!(
        group(&lane, &["HGET h f", "ZCARD z"]).await,
        [bulk("value"), Int(1)]
    );
    assert_eq!(
        group(&lane, &["ZRANGE missing 0 0", "ZRANGE missing 0 0"]).await,
        [Array(vec![]), Array(vec![])]
    );
    let writes: Vec<_> = (0..100).map(|i| args(&format!("SET k{i} v{i}"))).collect();
    let reads: Vec<_> = (0..100).map(|i| args(&format!("GET k{i}"))).collect();
    // The default Twin limit applies to an entire explicit group.
    #[cfg(not(feature = "transport"))]
    let lane = {
        assert_eq!(pipeline(&lane, &writes).await, Err(Error::NotDispatched));
        assert_eq!(run(&lane, "EXISTS k0 k99").await, Int(0));
        fixture::Session::with_config(
            server.stream().await,
            fixture::Config {
                batch_commands: 100,
                ..Default::default()
            },
        )
        .unwrap()
        .into_lane()
        .unwrap()
    };
    assert_eq!(pipeline(&lane, &writes).await.unwrap(), vec![ok(); 100]);
    let values: Vec<_> = (0..100).map(|i| bulk(format!("v{i}"))).collect();
    assert_eq!(pipeline(&lane, &reads).await.unwrap(), values);
    assert_eq!(run(&lane, "GET k99").await, bulk("v99"));
    server.close().unwrap();
}

#[tokio::test(start_paused = true)]
async fn hundred_reads() {
    #[cfg(not(feature = "transport"))]
    use tokio::io::AsyncReadExt;
    use tokio::io::{AsyncWriteExt, duplex};
    let commands: Vec<_> = (0..100).map(|i| args(&format!("GET k{i}"))).collect();
    let values: Vec<_> = (0..100).map(|i| bulk(format!("v{i}"))).collect();
    let (io, mut peer) = duplex(4096);
    let lane = open(io);
    #[cfg(not(feature = "transport"))]
    let (lane, mut peer) = {
        assert_eq!(pipeline(&lane, &commands).await, Err(Error::NotDispatched));
        assert!(
            tokio::time::timeout(Duration::from_millis(20), peer.read_u8())
                .await
                .is_err()
        );
        let (pong, ()) = tokio::join!(command(&lane, "PING"), async {
            wire::receive(&mut peer, wire::PING).await;
            peer.write_all(b"+PONG\r\n").await.unwrap();
        });
        assert_eq!(pong, Ok(Simple(b"PONG".to_vec())));
        let (io, peer) = duplex(4096);
        let lane = fixture::Session::with_config(
            io,
            fixture::Config {
                batch_commands: 100,
                ..Default::default()
            },
        )
        .unwrap()
        .into_lane()
        .unwrap();
        (lane, peer)
    };
    let mut request = Vec::new();
    let mut replies = Vec::new();
    for (cmd, value) in commands.iter().zip(&values) {
        wire::encode(&Array(cmd.iter().map(bulk).collect()), &mut request);
        wire::encode(value, &mut replies);
    }
    let (got, ()) = tokio::join!(pipeline(&lane, &commands), async {
        tokio::time::timeout(
            Duration::from_millis(50),
            wire::receive(&mut peer, &request),
        )
        .await
        .unwrap();
        peer.write_all(&replies).await.unwrap();
    });
    assert_eq!(got.unwrap(), values);
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn reuse() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    let mut requests = vec![args("SET a 42"), args("MGET a")];
    assert_eq!(
        pipeline(&lane, &requests).await.unwrap(),
        [ok(), Array(vec![bulk("42")])]
    );
    assert_eq!(run(&lane, "DEL a").await, Int(1));
    requests.extend([args("SET b 43"), args("MGET a b")]);
    let result = pipeline(&lane, &requests).await.unwrap();
    assert_eq!(
        result,
        [
            ok(),
            Array(vec![bulk("42")]),
            ok(),
            Array(vec![bulk("42"), bulk("43")])
        ]
    );
    requests.clear();
    assert_eq!(run(&lane, "DEL a").await, Int(1));
    requests.extend([args("SET b 45"), args("MGET a b")]);
    assert_eq!(
        pipeline(&lane, &requests).await.unwrap(),
        [ok(), Array(vec![Bulk(None), bulk("45")])]
    );
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn middle_failure() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    let writes: Vec<_> = (0..10)
        .map(|i| {
            if i == 5 {
                args("HSET oops")
            } else {
                args(&format!("SET k{i} v{i}"))
            }
        })
        .collect();
    let mut expected = vec![ok(); 10];
    expected[5] = rejected("ERR");
    assert_eq!(pipeline(&lane, &writes).await.unwrap(), expected);
    let gets: Vec<_> = (0..10).map(|i| args(&format!("GET k{i}"))).collect();
    let mut expected: Vec<_> = (0..10).map(|i| bulk(format!("v{i}"))).collect();
    expected[5] = Bulk(None);
    assert_eq!(pipeline(&lane, &gets).await.unwrap(), expected);
    assert_eq!(
        group(&lane, &["SET x value", "HSET x f v", "GET x", "INCR x"]).await,
        [ok(), rejected("WRONGTYPE"), bulk("value"), rejected("ERR")]
    );
    assert_eq!(run(&lane, "GET x").await, bulk("value"));
    #[cfg(feature = "transport")]
    {
        assert_eq!(run(&lane, "LPUSH items x").await, Int(1));
        assert_eq!(
            group(&lane, &["GET items", "LLEN items"]).await,
            [rejected("WRONGTYPE"), Int(1)]
        );
        assert_eq!(
            run(&lane, "LRANGE items 0 -1").await,
            Array(vec![bulk("x")])
        );
    }
    #[cfg(not(feature = "transport"))]
    {
        assert_eq!(run(&lane, "SADD members x").await, Int(1));
        assert_eq!(
            group(&lane, &["GET members", "SCARD members"]).await,
            [rejected("WRONGTYPE"), Int(1)]
        );
        assert_eq!(run(&lane, "SMEMBERS members").await, Array(vec![bulk("x")]));
    }
    server.close().unwrap();
}

#[tokio::test(start_paused = true)]
async fn crossslot_error() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (io, mut peer) = tokio::io::duplex(256);
    let lane = open(io);
    let (got, ()) = tokio::join!(group(&lane, &["SET a v", "GET b"]), async {
        let wire = b"*3\r\n$3\r\nSET\r\n$1\r\na\r\n$1\r\nv\r\n*2\r\n$3\r\nGET\r\n$1\r\nb\r\n";
        let mut bytes = vec![0; wire.len()];
        peer.read_exact(&mut bytes).await.unwrap();
        assert_eq!(bytes, wire);
        peer.write_all(b"-CROSSSLOT keys\r\n+OK\r\n").await.unwrap();
    });
    assert_eq!(got, [rejected("CROSSSLOT"), ok()]);
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn concurrent_pairs() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    let mut callers = tokio::task::JoinSet::new();
    for index in 0..100 {
        let handle = lane.clone();
        callers.spawn(async move {
            let value = format!("item-{index}");
            check(
                &handle,
                &[
                    (&format!("SET a{index} {value}"), ok()),
                    (&format!("SET b{index} tail"), ok()),
                    (&format!("MGET a{index} b{index}"), list(&[&value, "tail"])),
                ],
            )
            .await;
        });
    }
    assert_eq!(callers.join_all().await.len(), 100);
    server.close().unwrap();
}

// A single primary still enforces the slot boundary. Observe both server
// errors exactly where they occurred. Neither client splits or resubmits.
#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn direct_slots() {
    let server = Redis::single_node().await;
    let lane = server.lane().await;
    let replies = group(
        &lane,
        &[
            "SET {red}one first",
            "MGET {red}one {blue}two",
            "SET {red}two second",
            "DEL {red}one {blue}two",
            "MGET {red}two {red}one",
        ],
    )
    .await;
    assert_eq!(
        replies,
        [
            ok(),
            rejected("CROSSSLOT"),
            ok(),
            rejected("CROSSSLOT"),
            list(&["second", "first"])
        ]
    );
    #[cfg(feature = "transport")]
    {
        expect_error(&lane, "MSET {red}one bad {blue}two new", "CROSSSLOT").await;
        assert_eq!(run(&lane, "GET {blue}two").await, Bulk(None));
    }
    assert_eq!(run(&lane, "GET {red}one").await, bulk("first"));
    assert_eq!(run(&lane, "GET {red}two").await, bulk("second"));
    server.close().unwrap();
}
