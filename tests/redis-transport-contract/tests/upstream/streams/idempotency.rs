use super::*;

#[cfg(feature = "transport")]
async fn counters(l: &Lane, key: &str, pids: i64, tracked: i64, added: i64, duplicates: i64) {
    let info = run(l, &format!("XINFO STREAM {key}")).await;
    for (name, count) in [
        ("pids-tracked", pids),
        ("iids-tracked", tracked),
        ("iids-added", added),
        ("iids-duplicates", duplicates),
    ] {
        assert_eq!(field(&info, name), &Int(count), "{name}");
    }
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn deduplicate() {
    let redis = Redis::start().await;
    let l = redis.lane().await;
    for automatic in [false, true] {
        let key = if automatic { "auto" } else { "manual" };
        let scope = |who: &str, id: &str| {
            if automatic {
                format!("IDMPAUTO {who}")
            } else {
                format!("IDMP {who} {id}")
            }
        };
        let first = format!("XADD {key} {} * field one", scope("worker", "i"));
        let id = added(&l, &first).await;
        #[cfg(feature = "transport")]
        counters(&l, key, 1, 1, 1, 0).await;
        assert_eq!(added(&l, &first).await, id);
        assert_eq!(run(&l, &format!("XLEN {key}")).await, Int(1));
        #[cfg(feature = "transport")]
        counters(&l, key, 1, 1, 1, 1).await;
        if !automatic {
            assert_eq!(
                added(&l, "XADD manual IDMP worker i * other changed").await,
                id
            );
            assert_eq!(run(&l, "XLEN manual").await, Int(1));
            #[cfg(feature = "transport")]
            counters(&l, key, 1, 1, 1, 2).await;
        }
        assert_eq!(
            run(&l, &format!("XRANGE {key} - +")).await,
            Array(vec![entry(&id, "field one")])
        );
        let other = added(
            &l,
            &format!("XADD {key} {} * other two", scope("worker", "j")),
        )
        .await;
        assert_ne!(id, other);
        assert_eq!(run(&l, &format!("XLEN {key}")).await, Int(2));
        #[cfg(feature = "transport")]
        counters(&l, key, 1, 2, 2, if automatic { 1 } else { 2 }).await;
        let different = added(
            &l,
            &format!("XADD {key} {} * field one", scope("another", "i")),
        )
        .await;
        assert_ne!(id, different);
        assert_ne!(other, different);
        assert_eq!(run(&l, &format!("XLEN {key}")).await, Int(3));
        #[cfg(feature = "transport")]
        counters(&l, key, 2, 3, 3, if automatic { 1 } else { 2 }).await;
    }
    redis.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn combined() {
    let redis = Redis::start().await;
    let l = redis.lane().await;
    assert_eq!(
        run(&l, "XADD s NOMKSTREAM IDMP worker i * k data").await,
        Bulk(None)
    );
    assert_eq!(run(&l, "EXISTS s").await, Int(0));
    #[cfg(feature = "transport")]
    error_line(&l, "XINFO STREAM s", "ERR no such key").await;
    fill(&l, "s", 0, 3).await;
    #[cfg(feature = "transport")]
    {
        counters(&l, "s", 0, 0, 0, 0).await;
        check(
            &l,
            &[
                ("XGROUP CREATE s jobs 0", ok()),
                (
                    "XREADGROUP GROUP jobs client STREAMS s >",
                    Array(vec![stream("s", entries(&["10-0", "10-1", "10-2"]))]),
                ),
            ],
        )
        .await;
    }
    let request = "XADD s NOMKSTREAM KEEPREF IDMP a i MAXLEN = 3 * k data";
    let fourth = added(&l, request).await;
    for again in [false, true] {
        if again {
            assert_eq!(added(&l, request).await, fourth);
        }
        check(
            &l,
            &[
                ("XLEN s", Int(3)),
                ("XRANGE s - +", entries(&["10-1", "10-2", &fourth])),
            ],
        )
        .await;
        #[cfg(feature = "transport")]
        {
            counters(&l, "s", 1, 1, 1, i64::from(again)).await;
            assert_eq!(array(run(&l, "XPENDING s jobs").await)[0], Int(3));
            assert_eq!(
                field(&run(&l, "XINFO STREAM s").await, "last-generated-id"),
                &bulk(&fourth)
            );
        }
    }
    let fifth = added(
        &l,
        "XADD s NOMKSTREAM KEEPREF IDMPAUTO a MAXLEN = 3 * k data",
    )
    .await;
    assert_ne!(fourth, fifth);
    assert_eq!(
        run(&l, "XRANGE s - +").await,
        entries(&["10-2", &fourth, &fifth])
    );
    #[cfg(feature = "transport")]
    {
        counters(&l, "s", 1, 2, 2, 1).await;
        assert_eq!(
            field(&run(&l, "XINFO STREAM s").await, "last-generated-id"),
            &bulk(&fifth)
        );
    }
    added(
        &l,
        "XADD s NOMKSTREAM KEEPREF IDMP a j MAXLEN ~ 100 * k data",
    )
    .await;
    added(
        &l,
        "XADD s NOMKSTREAM DELREF IDMPAUTO b MINID = 10-3 * k data",
    )
    .await;
    redis.close().unwrap();
}

#[cfg(feature = "transport")]
async fn config(l: &Lane, duration: i64, cap: i64) {
    let info = run(l, "XINFO STREAM s").await;
    assert_eq!(field(&info, "idmp-duration"), &Int(duration));
    assert_eq!(field(&info, "idmp-maxsize"), &Int(cap));
}

#[cfg(feature = "transport")]
#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn settings() {
    let redis = Redis::start().await;
    let l = redis.lane().await;
    error_line(&l, "XCFGSET s IDMP-DURATION 300", "ERR no such key").await;
    assert_eq!(run(&l, "SET s value").await, ok());
    expect_error(&l, "XCFGSET s IDMP-DURATION 300", "WRONGTYPE").await;
    check(
        &l,
        &[("DEL s", Int(1)), ("XGROUP CREATE s jobs $ MKSTREAM", ok())],
    )
    .await;
    config(&l, 100, 100).await;
    for (opts, seconds, limit) in [
        ("IDMP-DURATION 300", 300, 100),
        ("IDMP-MAXSIZE 1000", 300, 1000),
        ("IDMP-DURATION 600 IDMP-MAXSIZE 2000", 600, 2000),
        ("IDMP-MAXSIZE 1000 IDMP-DURATION 300", 300, 1000),
        ("IDMP-DURATION 86400 IDMP-MAXSIZE 10000", 86400, 10000),
        ("IDMP-DURATION 1 IDMP-MAXSIZE 1", 1, 1),
    ] {
        assert_eq!(run(&l, &format!("XCFGSET s {opts}")).await, ok());
        config(&l, seconds, limit).await;
    }
    for opts in [
        "IDMP-DURATION 0",
        "IDMP-DURATION 86401",
        "IDMP-MAXSIZE 5 IDMP-DURATION 0",
    ] {
        error_line(
            &l,
            &format!("XCFGSET s {opts}"),
            "ERR IDMP-DURATION must be between 1 and 86400 seconds",
        )
        .await;
        config(&l, 1, 1).await;
    }
    for opts in [
        "IDMP-MAXSIZE 0",
        "IDMP-MAXSIZE 10001",
        "IDMP-DURATION 5 IDMP-MAXSIZE 10001",
    ] {
        error_line(
            &l,
            &format!("XCFGSET s {opts}"),
            "ERR IDMP-MAXSIZE must be between 1 and 10000 entries",
        )
        .await;
        config(&l, 1, 1).await;
    }
    redis.close().unwrap();
}

#[cfg(feature = "transport")]
const FIRST: &str = "XADD s IDMP x first * k data";

#[cfg(feature = "transport")]
#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn reset() {
    let redis = Redis::start().await;
    let l = redis.lane().await;
    let original = added(&l, FIRST).await;
    added(&l, "XADD s IDMP x second * k more").await;
    counters(&l, "s", 1, 2, 2, 0).await;
    assert_eq!(added(&l, FIRST).await, original);
    counters(&l, "s", 1, 2, 2, 1).await;
    assert_eq!(run(&l, "XCFGSET s IDMP-DURATION 300").await, ok());
    config(&l, 300, 100).await;
    counters(&l, "s", 0, 0, 2, 1).await;
    let fresh = added(&l, FIRST).await;
    assert_ne!(original, fresh);
    counters(&l, "s", 1, 1, 3, 1).await;
    assert_eq!(added(&l, FIRST).await, fresh);
    counters(&l, "s", 1, 1, 3, 2).await;
    assert_eq!(run(&l, "XCFGSET s IDMP-MAXSIZE 1000").await, ok());
    config(&l, 300, 1000).await;
    counters(&l, "s", 0, 0, 3, 2).await;
    redis.close().unwrap();
}

#[cfg(feature = "transport")]
#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn eviction() {
    let redis = Redis::start().await;
    let l = redis.lane().await;
    check(
        &l,
        &[
            ("XGROUP CREATE s jobs $ MKSTREAM", ok()),
            ("XCFGSET s IDMP-MAXSIZE 2", ok()),
        ],
    )
    .await;
    config(&l, 100, 2).await;
    let one = added(&l, FIRST).await;
    added(&l, "XADD s IDMP x second * k more").await;
    counters(&l, "s", 1, 2, 2, 0).await;
    let third = "XADD s IDMP x third * k last";
    let three = added(&l, third).await;
    counters(&l, "s", 1, 2, 3, 0).await;
    assert_ne!(added(&l, FIRST).await, one);
    counters(&l, "s", 1, 2, 4, 0).await;
    assert_eq!(added(&l, third).await, three);
    counters(&l, "s", 1, 2, 4, 1).await;
    check(
        &l,
        &[
            ("DEL s", Int(1)),
            ("XGROUP CREATE s jobs $ MKSTREAM", ok()),
            ("XCFGSET s IDMP-DURATION 1", ok()),
        ],
    )
    .await;
    config(&l, 1, 100).await;
    let fresh = added(&l, FIRST).await;
    assert_eq!(added(&l, FIRST).await, fresh);
    counters(&l, "s", 1, 1, 1, 1).await;
    // Expiration runs periodically on the server, independently of lookup.
    tokio::time::timeout(Duration::from_secs(6), async {
        while field(&run(&l, "XINFO STREAM s").await, "iids-tracked") != &Int(0) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    assert_ne!(added(&l, FIRST).await, fresh);
    counters(&l, "s", 1, 1, 2, 1).await;
    redis.close().unwrap();
}

// Twin can observe a server policy change through XADD and XLEN. Only the
// separate fixture socket may issue XCFGSET. It never performs the append.
#[cfg(not(feature = "transport"))]
#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn configured_history() {
    let server = Redis::start().await;
    let mut fixture = server.control().await;
    let lane = server.lane().await;
    let write = "XADD s IDMP client one * k first";
    let first = added(&lane, write).await;
    assert_eq!(added(&lane, write).await, first);
    fixture.check("XCFGSET s IDMP-DURATION 300", ok()).await;
    let second = added(&lane, write).await;
    assert_ne!(first, second);
    assert_eq!(added(&lane, write).await, second);
    fixture.check("XCFGSET s IDMP-MAXSIZE 2", ok()).await;
    let third = added(&lane, write).await;
    assert_ne!(second, third);
    added(&lane, "XADD s IDMP client two * k 2").await;
    let newest = "XADD s IDMP client three * k 3";
    let retained = added(&lane, newest).await;
    assert_ne!(added(&lane, write).await, third);
    assert_eq!(added(&lane, newest).await, retained);
    assert_eq!(run(&lane, "XLEN s").await, Int(6));

    fixture.check("XCFGSET s IDMP-DURATION 1", ok()).await;
    let fresh = added(&lane, write).await;
    assert_eq!(added(&lane, write).await, fresh);
    assert_eq!(run(&lane, "XLEN s").await, Int(7));
    tokio::time::timeout(Duration::from_secs(6), async {
        // Check the first distinct ID after the server expires the entry.
        tokio::time::sleep(Duration::from_secs(1)).await;
        while added(&lane, write).await == fresh {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(run(&lane, "XLEN s").await, Int(8));
    server.close().unwrap();
}
