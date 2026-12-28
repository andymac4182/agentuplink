//! Only the publisher and subscriber counts use the transport. The independent
//! RESP2 fixture is a witness, never a subscribed client lane.
use super::*;

fn ack(event: &str, channel: &str, count: i64) -> Value {
    Array(vec![bulk(event), bulk(channel), Int(count)])
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn ordered() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    let mut witness = server.control().await;
    let empty = Array(vec![bulk("alpha"), Int(0), bulk("beta"), Int(0)]);
    let counts = "PUBSUB NUMSUB alpha beta";
    assert_eq!(run(&lane, counts).await, empty);
    assert_eq!(run(&lane, "PUBLISH beta nobody").await, Int(0));

    witness
        .check("SUBSCRIBE alpha", ack("subscribe", "alpha", 1))
        .await;
    for i in 0..10 {
        assert_eq!(run(&lane, &format!("PUBLISH alpha {i}")).await, Int(1));
        witness
            .expect(list(&["message", "alpha", &i.to_string()]))
            .await;
        if i == 5 {
            witness
                .check("SUBSCRIBE beta", ack("subscribe", "beta", 2))
                .await;
        }
    }
    assert_eq!(
        run(&lane, counts).await,
        Array(vec![bulk("alpha"), Int(1), bulk("beta"), Int(1)])
    );
    let payload = b"end\0\r\n\xff";
    assert_eq!(
        raw(&lane, &[b"PUBLISH", b"beta", payload]).await,
        Ok(Int(1))
    );
    witness
        .expect(Array(vec![bulk("message"), bulk("beta"), bulk(payload)]))
        .await;

    // Leave the burst unread until the publisher has received every count.
    let replies = group(&lane, &["PUBLISH alpha red"; 7]).await;
    assert_eq!(replies, vec![Int(1); 7]);
    witness.send("PING queued").await;
    for _ in 0..7 {
        witness.expect(list(&["message", "alpha", "red"])).await;
    }
    witness.expect(list(&["pong", "queued"])).await;
    witness
        .check("UNSUBSCRIBE alpha", ack("unsubscribe", "alpha", 1))
        .await;
    assert_eq!(run(&lane, "PUBLISH alpha gone").await, Int(0));
    assert_eq!(run(&lane, "PUBLISH beta remaining").await, Int(1));
    witness
        .expect(list(&["message", "beta", "remaining"]))
        .await;
    drop(witness);
    eventually(&lane, counts, empty).await;
    assert_eq!(run(&lane, "PUBLISH beta after-close").await, Int(0));
    expect_error(&lane, "PUBLISH alpha", "ERR").await;
    assert_eq!(run(&lane, "PING").await, Simple(b"PONG".to_vec()));
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn channel_and_pattern() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    let mut witness = server.control().await;
    witness
        .check("SUBSCRIBE point", ack("subscribe", "point", 1))
        .await;
    witness
        .check("PSUBSCRIBE zone.*", ack("psubscribe", "zone.*", 2))
        .await;
    assert_eq!(
        group(
            &lane,
            &["PUBLISH point 42", "PUBLISH zone.a 23", "PUBLISH zone 77"]
        )
        .await,
        [Int(1), Int(1), Int(0)]
    );
    witness.expect(list(&["message", "point", "42"])).await;
    witness
        .expect(list(&["pmessage", "zone.*", "zone.a", "23"]))
        .await;
    assert_eq!(run(&lane, "PUBSUB NUMPAT").await, Int(1));
    witness
        .check("UNSUBSCRIBE point", ack("unsubscribe", "point", 1))
        .await;
    witness
        .check("PUNSUBSCRIBE zone.*", ack("punsubscribe", "zone.*", 0))
        .await;
    assert_eq!(
        group(
            &lane,
            &["PUBLISH point 23", "PUBLISH zone.a 42", "PUBSUB NUMPAT"]
        )
        .await,
        [Int(0), Int(0), Int(0)]
    );
    assert_eq!(
        run(&lane, "PUBSUB NUMSUB point").await,
        Array(vec![bulk("point"), Int(0)])
    );
    // A round trip orders the absence check without a sleep.
    witness.check("PING", Simple(b"PONG".to_vec())).await;
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn shard() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    let mut witness = server.control().await;
    witness
        .check("SSUBSCRIBE solo", ack("ssubscribe", "solo", 1))
        .await;
    let counts = "PUBSUB SHARDNUMSUB solo";
    assert_eq!(run(&lane, counts).await, Array(vec![bulk("solo"), Int(1)]));
    assert_eq!(run(&lane, "PUBLISH solo local").await, Int(0));
    assert_eq!(run(&lane, "SPUBLISH solo red").await, Int(1));
    witness.expect(list(&["smessage", "solo", "red"])).await;
    witness
        .check("SUNSUBSCRIBE solo", ack("sunsubscribe", "solo", 0))
        .await;
    assert_eq!(run(&lane, counts).await, Array(vec![bulk("solo"), Int(0)]));
    assert_eq!(run(&lane, "SPUBLISH solo blue").await, Int(0));
    witness.check("PING", Simple(b"PONG".to_vec())).await;
    server.close().unwrap();
}
