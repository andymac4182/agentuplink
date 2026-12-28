use super::*;

async fn counter(l: &Lane, key: &str, owner: &str, count: i64) {
    let rows = array(run(l, &format!("XPENDING {key} g - + 10")).await);
    assert_eq!(rows.len(), 3);
    for (i, row) in rows.into_iter().enumerate() {
        let parts = array(row);
        assert_eq!(parts[0], bulk(format!("10-{i}")));
        assert_eq!(parts[1], bulk(owner));
        assert_eq!(parts[3], Int(count));
    }
}

fn rows(reply: Value) -> Vec<Value> {
    let mut streams = array(reply);
    assert_eq!(streams.len(), 1);
    let mut pair = array(streams.pop().unwrap());
    assert_eq!(pair.len(), 2);
    array(pair.pop().unwrap())
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn modes() {
    let server = Redis::start().await;
    let l = server.lane().await;
    for (mode, nacked, redelivered) in [
        ("SILENT", 0, 1),
        ("FAIL", 1, 2),
        ("FATAL", i64::MAX, i64::MAX),
    ] {
        claims::initial(&l, mode, 3).await;
        counter(&l, mode, "a", 1).await;
        let cmd = format!("XNACK {mode} g {mode} IDS 3 10-0 10-1 10-2");
        assert_eq!(run(&l, &cmd).await, Int(3));
        counter(&l, mode, "", nacked).await;
        let claimed = rows(
            run(
                &l,
                &format!("XREADGROUP GROUP g b CLAIM 0 STREAMS {mode} >"),
            )
            .await,
        );
        assert_eq!(claimed.len(), 3);
        for (i, v) in claimed.into_iter().enumerate() {
            let fields = array(v);
            assert_eq!(fields[0], bulk(format!("10-{i}")));
            assert_eq!(fields[3], Int(nacked));
        }
        counter(&l, mode, "b", redelivered).await;
    }
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn absent_and_repeated() {
    let server = Redis::start().await;
    let l = server.lane().await;
    expect_error(&l, "XNACK s g FAIL IDS 1 10-0", "NOGROUP").await;
    claims::initial(&l, "s", 3).await;
    expect_error(&l, "XNACK s missing FAIL IDS 1 10-0", "NOGROUP").await;
    check(
        &l,
        &[
            ("XNACK s g FAIL IDS 1 99-0", Int(0)),
            ("XNACK s g FAIL IDS 3 10-0 99-0 10-1", Int(2)),
            ("XNACK s g FAIL IDS 1 10-2", Int(1)),
            ("XNACK s g FAIL IDS 1 10-2", Int(1)),
        ],
    )
    .await;
    counter(&l, "s", "", 1).await;
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn priority() {
    let server = Redis::start().await;
    let l = server.lane().await;
    for (key, delivered, nack, order) in [
        ("one", 4, vec![2], [2, 0, 1, 3]),
        ("two", 4, vec![2, 0], [2, 0, 1, 3]),
        ("tiers", 2, vec![0], [0, 1, 2, 3]),
    ] {
        claims::initial(&l, key, delivered).await;
        for i in nack {
            assert_eq!(
                run(&l, &format!("XNACK {key} g FAIL IDS 1 10-{i}")).await,
                Int(1)
            );
        }
        if delivered == 2 {
            fill(&l, key, 2, 2).await;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        let entries = rows(
            run(
                &l,
                &format!("XREADGROUP GROUP g b CLAIM 3 COUNT 4 STREAMS {key} >"),
            )
            .await,
        );
        assert_eq!(entries.len(), 4);
        for (row, i) in entries.into_iter().zip(order) {
            let values = array(row);
            assert_eq!(values[0], bulk(format!("10-{i}")));
            assert_eq!(values[1], list(&["k", "data"]));
            assert_eq!(values[3], Int(i64::from(i < delivered)));
        }
    }
    server.close().unwrap();
}
