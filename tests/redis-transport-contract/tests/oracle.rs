//! The two live tests each launch their own disposable Redis child.
#![forbid(unsafe_code)]

#[path = "../../../crates/redis-transport/tests/support/disposable.rs"]
mod disposable;

use disposable::Redis;
use redis_contract_probe::{Config, Error, Pool, Session, Value, wire::Frame};
use std::time::Duration;
use tokio::{task::JoinSet, time::Instant};

async fn connect(server: &Redis) -> Session {
    assert!(server.addr.ip().is_loopback());
    let socket = server.checked_stream(deadline()).await.unwrap();
    Session::with_config(
        socket,
        Config {
            timeout: Duration::from_secs(10),
            watchdog: Duration::from_secs(5),
            ..Config::default()
        },
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires redis-server"]
async fn saturated_lane_matches_binary_echoes_and_orders_pipeline_rejections() {
    let server = Redis::launch(&[], None).await;
    let lane = connect(&server).await.into_lane().unwrap();
    let mut tasks = JoinSet::new();
    for id in 0..1024u64 {
        let client = lane.clone();
        tasks.spawn(async move {
            let mut payload = [0u8; 256];
            payload[..8].copy_from_slice(&id.to_le_bytes());
            payload[8..12].copy_from_slice(b"\r\n\0$");
            for turn in 0..4 {
                payload[12] = turn;
                let answer = client
                    .query_view(&[b"ECHO".as_slice(), &payload])
                    .await
                    .unwrap();
                assert_eq!(answer.view(), Frame::Bulk(Some(&payload)));
            }
        });
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }

    let replies = lane
        .pipeline(&[
            vec![b"ECHO".as_slice(), b"first"],
            vec![b"GET"],
            vec![b"ECHO", b"last"],
        ])
        .await
        .unwrap();
    assert_eq!(
        replies,
        vec![
            Value::Bulk(Some(b"first".to_vec())),
            Value::Rejected("ERR".into()),
            Value::Bulk(Some(b"last".to_vec())),
        ]
    );
    assert_eq!(
        lane.query_args(&[b"GET"]).await,
        Err(Error::Server("ERR".into()))
    );
    assert_eq!(
        lane.query_args(&[b"PING"]).await,
        Ok(Value::Simple(b"PONG".to_vec()))
    );
    drop(lane);
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires redis-server"]
async fn script_projection_and_wait_use_the_leased_connection() {
    let server = Redis::launch(&[], None).await;
    let pool = Pool::new(vec![connect(&server).await, connect(&server).await]).unwrap();
    let mut lease = pool.lease(deadline()).await.unwrap();
    let other = pool.lease(deadline()).await.unwrap();
    let id: [&[u8]; 2] = [b"CLIENT", b"ID"];
    let original = lease.execute_args(&id, deadline()).await.unwrap();
    assert!(matches!(original, Value::Integer(_)));
    let script: [&[u8]; 4] = [b"EVAL", b"return {ARGV[1],false,17}", b"0", b"a\0b"];
    let ok = lease
        .execute_with(&script, deadline(), |frame| {
            let Frame::Array(mut items) = frame else {
                return false;
            };
            items.next() == Some(Frame::Bulk(Some(b"a\0b")))
                && items.next() == Some(Frame::Bulk(None))
                && items.next() == Some(Frame::Integer(17))
                && items.next().is_none()
        })
        .await
        .unwrap();
    assert!(ok);
    let wait: [&[u8]; 3] = [b"WAIT", b"0", b"10"];
    assert!(matches!(
        lease.execute_args(&wait, deadline()).await,
        Ok(Value::Integer(_))
    ));
    assert_eq!(lease.execute_args(&id, deadline()).await.unwrap(), original);
    drop((lease, other));
    assert_eq!(pool.available(), 2);
    drop(pool);
    server.close().unwrap();
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

#[tokio::test]
async fn coalesced_tail_is_processed_without_a_follow_up_read() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    const WIDTH: usize = 257;
    let (socket, mut peer) = duplex(8192);
    let lane = Session::with_config(
        socket,
        Config {
            batch_commands: WIDTH,
            ..Config::default()
        },
    )
    .unwrap()
    .into_lane()
    .unwrap();
    let queries = vec![vec![b"PING".to_vec()]; WIDTH];
    let (response, ()) = tokio::join!(lane.pipeline(&queries), async {
        let wire = b"*1\r\n$4\r\nPING\r\n".repeat(WIDTH);
        let mut received = vec![0; wire.len()];
        peer.read_exact(&mut received).await.unwrap();
        assert_eq!(received, wire);
        // Keep the peer open but do not produce any further bytes.
        let answers = (0..WIDTH)
            .map(|id| format!(":{id}\r\n"))
            .collect::<String>();
        peer.write_all(answers.as_bytes()).await.unwrap();
    });
    assert_eq!(
        response.unwrap(),
        (0..WIDTH as i64).map(Value::Integer).collect::<Vec<_>>()
    );
    assert!(!lane.is_closed());
}
