use super::*;

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn updates() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    for (args, reply, score) in [
        ("NX 1 a", Int(1), "1"),
        ("NX 100 a", Int(0), "1"),
        ("XX 5 a", Int(0), "5"),
        ("XX 5 b", Int(0), "5"),
        ("XX CH 6 a", Int(1), "6"),
        ("XX CH 5 b", Int(0), "6"),
        ("XX LT 10 a", Int(0), "6"),
        ("XX LT 1 a", Int(0), "1"),
        ("XX GT 0 a", Int(0), "1"),
        ("XX GT 5 a", Int(0), "5"),
        ("10 a", Int(0), "10"),
        ("CH 5 a", Int(1), "5"),
    ] {
        assert_eq!(run(&lane, &format!("ZADD z {args}")).await, reply);
        assert_eq!(
            run(&lane, "ZRANGE z 0 -1 WITHSCORES").await,
            list(&["a", score])
        );
        #[cfg(feature = "transport")]
        check(
            &lane,
            &[("ZSCORE z a", bulk(score)), ("ZSCORE z b", Bulk(None))],
        )
        .await;
    }
    check(
        &lane,
        &[
            ("ZADD new 5 a", Int(1)),
            ("ZADD new 10 a", Int(0)),
            ("ZRANGE new 0 -1 WITHSCORES", list(&["a", "10"])),
            ("ZADD incr INCR CH 6 n", bulk("6")),
            ("ZRANGE incr 0 -1 WITHSCORES", list(&["n", "6"])),
            ("ZADD incr INCR CH 6 n", bulk("12")),
            ("ZRANGE incr 0 -1 WITHSCORES", list(&["n", "12"])),
        ],
    )
    .await;
    expect_error(&lane, "ZADD z NX XX 7 a", "ERR").await;
    assert_eq!(
        run(&lane, "ZRANGE z 0 -1 WITHSCORES").await,
        list(&["a", "5"])
    );
    server.close().unwrap();
}

const ITEMS: &str = "-inf floor -2 down -0.5 dip 1 up 1.5 rise 5 high";
#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn ranges() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    assert_eq!(
        run(&lane, &format!("ZADD z {ITEMS} +inf ceiling")).await,
        Int(7)
    );
    let all = [
        "floor", "-inf", "down", "-2", "dip", "-0.5", "up", "1", "rise", "1.5", "high", "5",
        "ceiling", "inf",
    ];
    let descending = [
        "ceiling", "inf", "high", "5", "rise", "1.5", "up", "1", "dip", "-0.5", "down", "-2",
        "floor", "-inf",
    ];
    for (query, rows) in [
        ("ZRANGE z -inf +inf BYSCORE", &all[..]),
        ("ZRANGE z -3 2 BYSCORE", &all[2..10]),
        ("ZRANGE z -3 2 BYSCORE LIMIT 1 2", &all[4..8]),
        ("ZRANGE z 0 -1 REV", &descending[..]),
        ("ZRANGE z 2 -3 BYSCORE REV", &descending[4..12]),
        ("ZRANGE z 2 -3 BYSCORE REV LIMIT 1 2", &descending[6..10]),
        #[cfg(feature = "transport")]
        ("ZRANGEBYSCORE z -inf +inf", &all[..]),
        #[cfg(feature = "transport")]
        ("ZRANGEBYSCORE z -3 2", &all[2..10]),
        #[cfg(feature = "transport")]
        ("ZRANGEBYSCORE z -3 2 LIMIT 1 2", &all[4..8]),
        #[cfg(feature = "transport")]
        ("ZREVRANGE z 0 -1", &descending[..]),
        #[cfg(feature = "transport")]
        ("ZREVRANGEBYSCORE z 2 -3", &descending[4..12]),
        #[cfg(feature = "transport")]
        ("ZREVRANGEBYSCORE z 2 -3 LIMIT 1 2", &descending[6..10]),
    ] {
        assert_eq!(
            run(&lane, &format!("{query} WITHSCORES")).await,
            list(rows),
            "{query}"
        );
    }
    check(
        &lane,
        &[
            ("ZADD pair 1 one 2 two", Int(2)),
            (
                "ZRANGE pair 0 10 BYSCORE WITHSCORES",
                list(&["one", "1", "two", "2"]),
            ),
            ("DEL pair", Int(1)),
            ("ZRANGE pair 0 10 BYSCORE WITHSCORES", Array(vec![])),
        ],
    )
    .await;
    server.close().unwrap();
}

#[cfg(feature = "transport")]
#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn pop() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    check(
        &lane,
        &[
            (&format!("ZADD a {ITEMS}"), Int(6)),
            (&format!("ZADD b {ITEMS}"), Int(6)),
            (
                "ZPOPMIN a 4",
                list(&["floor", "-inf", "down", "-2", "dip", "-0.5", "up", "1"]),
            ),
            ("ZCARD a", Int(2)),
            (
                "ZPOPMAX b 3",
                list(&["high", "5", "rise", "1.5", "up", "1"]),
            ),
            ("ZCARD b", Int(3)),
            ("ZPOPMIN absent 3", Array(vec![])),
        ],
    )
    .await;
    let mut lease = transaction::Exclusive::new(&server).await;
    for (line, expected) in [
        ("ZADD p 2 low 6 high", Int(2)),
        ("ZADD q 1 min 5 max", Int(2)),
        ("ZADD r 3 x 7 y", Int(2)),
        ("ZADD s 4 x 8 y", Int(2)),
        ("BZPOPMIN p 0", list(&["p", "low", "2"])),
        ("BZPOPMAX p 0", list(&["p", "high", "6"])),
        (
            "BZMPOP 0 4 p q r s MIN COUNT 1",
            Array(vec![bulk("q"), Array(vec![list(&["min", "1"])])]),
        ),
        (
            "BZMPOP 0 4 p q r s MAX COUNT 1",
            Array(vec![bulk("q"), Array(vec![list(&["max", "5"])])]),
        ),
        ("BZPOPMIN p q 0.01", NullArray),
    ] {
        lease.expect(line, expected).await;
    }
    server.close().unwrap();
}

#[cfg(feature = "transport")]
#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn scores_and_sampling() {
    use std::collections::BTreeSet;
    let server = Redis::start().await;
    let lane = server.lane().await;
    check(
        &lane,
        &[
            ("ZADD z 1.5 a 2.5 b", Int(2)),
            ("ZMSCORE z a b", list(&["1.5", "2.5"])),
            ("ZMSCORE z a x", Array(vec![bulk("1.5"), Bulk(None)])),
            ("ZMSCORE absent a x", Array(vec![Bulk(None), Bulk(None)])),
            ("ZADD lex 0 a 0 b 0 c 0 d 0 e 0 f", Int(6)),
            ("ZREMRANGEBYLEX lex [b [e", Int(4)),
            ("ZRANGE lex 0 -1", list(&["a", "f"])),
            ("ZADD draw 1 a", Int(1)),
            ("ZRANDMEMBER draw", bulk("a")),
            ("ZRANDMEMBER draw 1", list(&["a"])),
            ("ZRANDMEMBER draw 2", list(&["a"])),
            ("ZADD draw 2 b 3 c 4 d 5 e", Int(4)),
        ],
    )
    .await;
    for count in [5, -5] {
        for (flags, width) in [("", 1), ("WITHSCORES", 2)] {
            let values = array(run(&lane, &format!("ZRANDMEMBER draw {count} {flags}")).await);
            assert_eq!(values.len(), width * 5);
            let mut seen = BTreeSet::new();
            for entry in values.chunks_exact(width) {
                let member = bytes(entry[0].clone());
                assert!(matches!(&member[..], [b'a'..=b'e']));
                if width == 2 {
                    assert_eq!(entry[1], bulk([b'1' + (member[0] - b'a')]));
                }
                seen.insert(member);
            }
            if count > 0 {
                assert_eq!(seen.len(), 5);
            }
        }
    }
    server.close().unwrap();
}

#[cfg(feature = "transport")]
#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn aggregate() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    check(
        &lane,
        &[
            ("ZADD l -2 x 5 y 9 u", Int(3)),
            ("ZADD r 4 x 6 y 7 v", Int(3)),
            ("ZADD t 8 x", Int(1)),
        ],
    )
    .await;
    // Independent expected scores, including a tie broken by member bytes.
    for (parameters, common, all) in [
        ("2 l r", "x 2 y 11", "x 2 v 7 u 9 y 11"),
        ("2 l r AGGREGATE MIN", "x -2 y 5", "x -2 y 5 v 7 u 9"),
        ("2 l r AGGREGATE MAX", "x 4 y 6", "x 4 y 6 v 7 u 9"),
        (
            "2 l r WEIGHTS 2 3 AGGREGATE SUM",
            "x 8 y 28",
            "x 8 u 18 v 21 y 28",
        ),
        (
            "2 l r WEIGHTS 2 3 AGGREGATE MIN",
            "x -4 y 10",
            "x -4 y 10 u 18 v 21",
        ),
        (
            "2 l r WEIGHTS 2 3 AGGREGATE MAX",
            "x 12 y 18",
            "x 12 u 18 y 18 v 21",
        ),
        ("3 l r t AGGREGATE COUNT", "x 3", "u 1 v 1 y 2 x 3"),
        (
            "3 l r t WEIGHTS 10 5 3 AGGREGATE COUNT",
            "x 18",
            "v 5 u 10 y 15 x 18",
        ),
    ] {
        for (operation, expected) in [("ZINTER", common), ("ZUNION", all)] {
            let with_scores = Array(expected.split_whitespace().map(bulk).collect());
            let names = expected
                .split_whitespace()
                .step_by(2)
                .map(bulk)
                .collect::<Vec<_>>();
            let size = names.len() as i64;
            check(
                &lane,
                &[
                    (&format!("{operation} {parameters}"), Array(names)),
                    (
                        &format!("{operation} {parameters} WITHSCORES"),
                        with_scores.clone(),
                    ),
                    (&format!("{operation}STORE dst {parameters}"), Int(size)),
                    ("ZRANGE dst 0 -1 WITHSCORES", with_scores),
                ],
            )
            .await;
        }
    }
    server.close().unwrap();
}
