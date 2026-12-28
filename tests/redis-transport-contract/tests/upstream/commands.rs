//! Local command coverage beyond the pinned upstream test bodies. Each of
//! these checks runs for both clients and earns no upstream case credit.
use super::*;

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn set_removal() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    check(
        &lane,
        &[
            ("SREM colors red", Int(0)),
            ("SADD colors red blue green", Int(3)),
            ("SREM colors red red absent green", Int(2)),
            ("SREM colors green", Int(0)),
            ("SCARD colors", Int(1)),
            ("SMEMBERS colors", list(&["blue"])),
            ("SREM colors blue", Int(1)),
            ("EXISTS colors", Int(0)),
            ("SET colors string", ok()),
        ],
    )
    .await;
    expect_error(&lane, "SREM colors string", "WRONGTYPE").await;
    assert_eq!(run(&lane, "GET colors").await, bulk("string"));
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn sorted_counts_and_removal() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    check(
        &lane,
        &[
            ("ZCOUNT rank -inf +inf", Int(0)),
            ("ZREM rank a", Int(0)),
            ("ZADD rank -2 a 1 b 1 c 1.5 d", Int(4)),
            ("ZCOUNT rank -inf +inf", Int(4)),
            ("ZCOUNT rank 1 1", Int(2)),
            ("ZCOUNT rank (1 1.5", Int(1)),
            ("ZCOUNT rank -2 (1", Int(1)),
            ("ZCOUNT rank 2 -2", Int(0)),
            ("ZREM rank c c absent a", Int(2)),
            ("ZREM rank c", Int(0)),
            ("ZCOUNT rank 1 +inf", Int(2)),
            ("ZCARD rank", Int(2)),
        ],
    )
    .await;
    expect_error(&lane, "ZCOUNT rank invalid +inf", "ERR").await;
    check(
        &lane,
        &[
            ("ZRANGE rank 0 -1 WITHSCORES", list(&["b", "1", "d", "1.5"])),
            ("ZREM rank b d", Int(2)),
            ("EXISTS rank", Int(0)),
            ("SET rank string", ok()),
        ],
    )
    .await;
    expect_error(&lane, "ZCOUNT rank 0 10", "WRONGTYPE").await;
    expect_error(&lane, "ZREM rank string", "WRONGTYPE").await;
    assert_eq!(run(&lane, "GET rank").await, bulk("string"));
    server.close().unwrap();
}

async fn expire_and_reject(lane: &Lane) {
    check(
        lane,
        &[
            ("EXPIRE x 60", Int(0)),
            ("SET x value", ok()),
            ("EXPIRE x 60", Int(1)),
        ],
    )
    .await;
    expect_error(lane, "EXPIRE x invalid", "ERR").await;
    let answer = pipeline(lane, &[args("HSET x f v")]).await;
    #[cfg(feature = "transport")]
    assert_eq!(answer, Err(Error::Server("WRONGTYPE".into())));
    #[cfg(not(feature = "transport"))]
    assert_eq!(answer, Ok(vec![rejected("WRONGTYPE")]));
    check(
        lane,
        &[
            ("GET x", bulk("value")),
            ("EXPIRE x 0", Int(1)),
            ("GET x", Bulk(None)),
        ],
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn shared_expire_and_single_error() {
    use tokio::io::AsyncWriteExt;
    let (io, mut peer) = tokio::io::duplex(128);
    let lane = open(io);
    let script = async {
        for (cmd, reply) in [
            ("EXPIRE x 60", ":0\r\n"),
            ("SET x value", "+OK\r\n"),
            ("EXPIRE x 60", ":1\r\n"),
            ("EXPIRE x invalid", "-ERR invalid expiry\r\n"),
            ("HSET x f v", "-WRONGTYPE string\r\n"),
            ("GET x", "$5\r\nvalue\r\n"),
            ("EXPIRE x 0", ":1\r\n"),
            ("GET x", "$-1\r\n"),
        ] {
            let mut bytes = Vec::new();
            wire::encode(&Array(args(cmd).iter().map(bulk).collect()), &mut bytes);
            wire::receive(&mut peer, &bytes).await;
            peer.write_all(reply.as_bytes()).await.unwrap();
        }
    };
    tokio::time::timeout(Duration::from_millis(50), async {
        tokio::join!(expire_and_reject(&lane), script);
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn milliseconds() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    expire_and_reject(&lane).await;
    check(
        &lane,
        &[
            ("PEXPIRE k 1000", Int(0)),
            ("PTTL k", Int(-2)),
            ("SET k first", ok()),
            ("PEXPIRE k 40000 XX", Int(0)),
            ("PTTL k", Int(-1)),
            ("PEXPIRE k 30000 NX", Int(1)),
            ("PEXPIRE k 5000 NX", Int(0)),
            ("PEXPIRE k 60000 GT", Int(1)),
            ("PEXPIRE k 120000 LT", Int(0)),
        ],
    )
    .await;
    assert!(matches!(run(&lane, "PTTL k").await, Int(30001..=60000)));
    expect_error(&lane, "PEXPIRE k nope", "ERR").await;
    expect_error(&lane, "PEXPIRE k 1 NX XX", "ERR").await;
    check(
        &lane,
        &[
            ("GET k", bulk("first")),
            ("PEXPIRE k 40000 LT", Int(1)),
            ("PEXPIRE k 0 XX", Int(1)),
            ("PTTL k", Int(-2)),
            ("GET k", Bulk(None)),
        ],
    )
    .await;
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn server_time() {
    use std::time::{SystemTime, UNIX_EPOCH};
    let server = Redis::start().await;
    let lane = server.lane().await;
    let now = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_micros()
    };
    let start = now();
    let result = run(&lane, "TIME").await;
    let finish = now();
    let [seconds, micros]: [Value; 2] = array(result).try_into().unwrap();
    let number = |v| {
        let b = bytes(v);
        assert!(b.iter().all(u8::is_ascii_digit));
        std::str::from_utf8(&b).unwrap().parse::<u128>().unwrap()
    };
    let fraction = number(micros);
    assert!(fraction < 1_000_000);
    let server_now = number(seconds) * 1_000_000 + fraction;
    assert!((start..=finish).contains(&server_now));
    expect_error(&lane, "TIME extra", "ERR").await;
    assert_eq!(run(&lane, "PING").await, Simple(b"PONG".to_vec()));
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn leased_wait() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    for op in ["WAIT 0 10", "WAITAOF 0 0 10"] {
        assert_eq!(command(&lane, op).await, Err(Error::NotDispatched));
        assert_eq!(
            pipeline(&lane, &[args("SET ghost 1"), args(op)]).await,
            Err(Error::NotDispatched)
        );
        assert_eq!(run(&lane, "GET ghost").await, Bulk(None));
    }

    let mut lease = transaction::Exclusive::new(&server).await;
    let id = lease.send("CLIENT ID").await.unwrap();
    assert!(matches!(id, Int(1..)));
    lease.expect("SET k written", ok()).await;
    // The dedicated child has no replica and no append-only file.
    lease.expect("WAIT 0 10", Int(0)).await;
    lease.expect("WAIT 1 5", Int(0)).await;
    assert_eq!(
        lease.send("WAIT bad 1").await,
        Err(Error::Server("ERR".into()))
    );
    #[cfg(feature = "transport")]
    {
        lease
            .expect("WAITAOF 0 0 10", Array(vec![Int(0), Int(0)]))
            .await;
        assert_eq!(
            lease.send("WAITAOF 1 0 5").await,
            Err(Error::Server("ERR".into()))
        );
    }
    #[cfg(not(feature = "transport"))]
    assert_eq!(
        lease.send("WAITAOF 0 0 10").await,
        Err(Error::NotDispatched)
    );
    lease.expect("CLIENT ID", id).await;
    assert_eq!(run(&lane, "GET k").await, bulk("written"));
    server.close().unwrap();
}
