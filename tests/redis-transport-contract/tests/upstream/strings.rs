use super::*;

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn ordered_keys() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    check(
        &lane,
        &[
            ("PING", Simple(b"PONG".to_vec())),
            ("PING marker", bulk("marker")),
            ("EXISTS missing", Int(0)),
            ("GET missing", Bulk(None)),
            ("SET key 42", ok()),
            ("GET key", bulk("42")),
            ("INCR key", Int(43)),
            ("SET other word", ok()),
            ("GET other", bulk("word")),
            ("SET {g}one first", ok()),
            ("SET {g}two second", ok()),
            ("MGET {g}one {g}two", list(&["first", "second"])),
            ("MGET key", list(&["43"])),
            ("MGET missing", Array(vec![Bulk(None)])),
            (
                "MGET other missing key other",
                Array(vec![bulk("word"), Bulk(None), bulk("43"), bulk("word")]),
            ),
            ("UNLINK key", Int(1)),
            ("GET key", Bulk(None)),
            ("UNLINK {g}one {g}two other", Int(3)),
            ("EXISTS {g}one {g}two other", Int(0)),
        ],
    )
    .await;
    #[cfg(feature = "transport")]
    check(
        &lane,
        &[
            ("MSET a one b two c three", ok()),
            ("MGET c a b", list(&["three", "one", "two"])),
        ],
    )
    .await;
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn conditional_set() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    check(
        &lane,
        &[
            ("SET a fresh GET", Bulk(None)),
            ("SET a pear GET", bulk("fresh")),
            ("SET a other NX GET PX 30000", bulk("pear")),
            ("GET a", bulk("pear")),
            ("TTL a", Int(-1)),
            ("SET a abc XX GET PX 30000", bulk("pear")),
            ("GET a", bulk("abc")),
            ("SET a next XX KEEPTTL", ok()),
            ("SET b absent XX", Bulk(None)),
            ("EXISTS b", Int(0)),
            ("SET b present NX EX 100", ok()),
            ("SET b expired XX EXAT 100", ok()),
            ("GET b", Bulk(None)),
        ],
    )
    .await;
    assert!(matches!(run(&lane, "PTTL a").await, Int(1..=30000)));
    // DIGEST values for "pear" and "abc" from an independent redis-cli fixture.
    for (condition, same, different, equal) in [
        ("IFEQ", "pear", "abc", true),
        ("IFNE", "pear", "abc", false),
        ("IFDEQ", "05957f35653ec60d", "78af5f94892f3950", true),
        ("IFDNE", "05957f35653ec60d", "78af5f94892f3950", false),
    ] {
        let (pass, fail) = if equal {
            (same, different)
        } else {
            (different, same)
        };
        check(
            &lane,
            &[
                ("SET k pear", ok()),
                (
                    &format!("SET k refused {condition} {fail} GET"),
                    bulk("pear"),
                ),
                ("GET k", bulk("pear")),
                (
                    &format!("SET k updated {condition} {pass} GET"),
                    bulk("pear"),
                ),
                ("GET k", bulk("updated")),
                (
                    &format!("SET new created {condition} {same} GET"),
                    Bulk(None),
                ),
                ("GET new", if equal { Bulk(None) } else { bulk("created") }),
                ("DEL new", Int(i64::from(!equal))),
            ],
        )
        .await;
    }
    expect_error(&lane, "SET k bad NX XX", "ERR").await;
    assert_eq!(run(&lane, "GET k").await, bulk("updated"));
    server.close().unwrap();
}

#[cfg(feature = "transport")]
#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn digest_and_conditional_delete() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    assert_eq!(run(&lane, "DIGEST none").await, Bulk(None));
    for (bytes, want) in [
        // Four-zero fixture from redis-rs test_basic.rs:3619, BSD-3-Clause.
        (b"v8lf0c11xh8ymlqztfd3eeq16kfn4sspw7fqmnuuq3k3t75em5wdizgcdw7uc26nnf961u2jkfzkjytls2kwlj7626sd".to_vec(), "00006c38adf31777"),
        (b"pear".to_vec(), "05957f35653ec60d"),
        (vec![], "2d06800538d394c2"),
        ((0u8..=255).cycle().take(1024).collect(), "a870f92984398d22"),
        (b"42".to_vec(), "1217cb28c0ef2191"),
    ] {
        assert_eq!(raw(&lane, &[b"SET", b"bytes", &bytes]).await, Ok(ok()));
        for _ in 0..2 {
            assert_eq!(run(&lane, "DIGEST bytes").await, bulk(want));
        }
    }
    expect_error(&lane, "HSET bytes f value", "WRONGTYPE").await;
    assert_eq!(run(&lane, "HSET h a b").await, Int(1));
    for (condition, pass, fail) in [
        ("IFEQ", "pear", "abc"),
        ("IFNE", "abc", "pear"),
        ("IFDEQ", "05957f35653ec60d", "78af5f94892f3950"),
        ("IFDNE", "78af5f94892f3950", "05957f35653ec60d"),
    ] {
        check(
            &lane,
            &[
                ("SET key pear", ok()),
                (&format!("DELEX key {condition} {fail}"), Int(0)),
                ("EXISTS key", Int(1)),
                (&format!("DELEX key {condition} {pass}"), Int(1)),
                ("EXISTS key", Int(0)),
                (&format!("DELEX key {condition} {pass}"), Int(0)),
            ],
        )
        .await;
        error_line(
            &lane,
            &format!("DELEX h {condition} {pass}"),
            "ERR Key should be of string type if conditions are specified",
        )
        .await;
        assert_eq!(run(&lane, "HGET h a").await, bulk("b"));
    }
    server.close().unwrap();
}

#[cfg(feature = "transport")]
#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn copy_and_type() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    assert_eq!(run(&lane, "TYPE src").await, Simple(b"none".to_vec()));
    for (line, want, key, kind) in [
        ("SET src blue", ok(), "src", "string"),
        ("LPUSH l blue", Int(1), "l", "list"),
        ("SADD s blue", Int(1), "s", "set"),
        ("ZADD z 1 blue", Int(1), "z", "zset"),
        ("HSET h tag blue", Int(1), "h", "hash"),
    ] {
        assert_eq!(run(&lane, line).await, want);
        assert_eq!(
            run(&lane, &format!("TYPE {key}")).await,
            Simple(kind.as_bytes().to_vec())
        );
    }
    check(
        &lane,
        &[
            ("COPY src dst", Int(1)),
            ("GET dst", bulk("blue")),
            ("COPY absent other", Int(0)),
            ("GET other", Bulk(None)),
            ("SET taken red", ok()),
            ("COPY src taken", Int(0)),
            ("GET taken", bulk("red")),
            ("COPY src taken DB 0 REPLACE", Int(1)),
            ("GET taken", bulk("blue")),
            ("GETDEL dst", bulk("blue")),
            ("GET dst", Bulk(None)),
            ("GETDEL dst", Bulk(None)),
            ("GET src", bulk("blue")),
        ],
    )
    .await;
    server.close().unwrap();
}

#[cfg(feature = "transport")]
#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn expiration() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    let now = i64::try_from(now_ms()).unwrap();
    let seconds = now / 1000 + 10;
    let millis = now + 12000;
    check(
        &lane,
        &[
            ("EXPIRETIME k", Int(-2)),
            ("SET k 42", ok()),
            ("PEXPIRETIME k", Int(-1)),
            ("GETEX k EX 1", bulk("42")),
            ("GET k", bulk("42")),
            (&format!("SET e 420 EXAT {seconds}"), ok()),
            ("EXPIRETIME e", Int(seconds)),
            (&format!("SET e 420 PXAT {millis}"), ok()),
            ("PEXPIRETIME e", Int(millis)),
            ("GETEX e PERSIST", bulk("420")),
            ("TTL e", Int(-1)),
        ],
    )
    .await;
    assert!(matches!(run(&lane, "PTTL k").await, Int(1..=1000)));
    eventually(&lane, "GET k", Bulk(None)).await;
    assert_eq!(run(&lane, "GET e").await, bulk("420"));
    server.close().unwrap();
}

#[cfg(feature = "transport")]
#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn atomic_mset() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    check(
        &lane,
        &[
            ("MSETEX 2 a red b blue XX", Int(0)),
            ("EXISTS a b", Int(0)),
            ("MSETEX 2 a red b blue NX", Int(1)),
            ("MGET a b", list(&["red", "blue"])),
            ("MSETEX 2 a new b new NX", Int(0)),
            ("MGET a b", list(&["red", "blue"])),
            ("MSETEX 2 a new c new NX", Int(0)),
            ("GET c", Bulk(None)),
            ("MSETEX 2 a pink b tan XX", Int(1)),
            ("MGET a b", list(&["pink", "tan"])),
            ("MSETEX 2 a new c new XX", Int(0)),
            ("GET c", Bulk(None)),
            ("GET a", bulk("pink")),
        ],
    )
    .await;
    let now = now_ms();
    for (i, exp) in [
        "EX 1".into(),
        "PX 1000".into(),
        format!("EXAT {}", now / 1000 + 2),
        format!("PXAT {}", now + 1000),
        "EX 1".into(),
    ]
    .iter()
    .enumerate()
    {
        check(
            &lane,
            &[
                (&format!("MSETEX 2 a{i} 3 b{i} 5 NX {exp}"), Int(1)),
                (&format!("MGET a{i} b{i}"), list(&["3", "5"])),
            ],
        )
        .await;
    }
    let before = run(&lane, "PEXPIRETIME a4").await;
    assert!(matches!(before,Int(n) if n > 0));
    check(
        &lane,
        &[
            ("MSETEX 2 a4 6 b4 7 XX KEEPTTL", Int(1)),
            ("MGET a4 b4", list(&["6", "7"])),
            ("PEXPIRETIME a4", before),
        ],
    )
    .await;
    eventually(&lane, "EXISTS a0 b0 a1 b1 a2 b2 a3 b3 a4 b4", Int(0)).await;
    server.close().unwrap();
}

#[cfg(feature = "transport")]
#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn increments() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    let ints = |n, d| Array(vec![Int(n), Int(d)]);
    check(
        &lane,
        &[
            ("INCREX v BYINT 5", ints(5, 5)),
            ("INCREX v BYINT 100 UBOUND 10", ints(5, 0)),
            ("INCREX v BYINT 100 UBOUND 10 SATURATE", ints(10, 5)),
            ("SET v 5", ok()),
            ("INCREX v BYINT -100 LBOUND -10 SATURATE", ints(-10, -15)),
            (&format!("SET hi {}", i64::MAX - 100), ok()),
            ("INCREX hi BYINT 200 SATURATE", ints(i64::MAX, 100)),
            (&format!("SET lo {}", i64::MIN + 100), ok()),
            ("INCREX lo BYINT -200 SATURATE", ints(i64::MIN, -100)),
            ("INCREX f BYFLOAT 2.5", list(&["2.5", "2.5"])),
            (
                "INCREX f BYFLOAT 5.5 UBOUND 4 SATURATE",
                list(&["4", "1.5"]),
            ),
            ("INCREX f BYFLOAT 5.5 UBOUND 4", list(&["4", "0"])),
            (
                "INCREX debt BYFLOAT -5.5 LBOUND -1.5 SATURATE",
                list(&["-1.5", "-1.5"]),
            ),
        ],
    )
    .await;
    for by in ["BYINT", "BYFLOAT"] {
        let pair = |n, d| {
            if by == "BYINT" {
                ints(n, d)
            } else {
                Array(vec![bulk(n.to_string()), bulk(d.to_string())])
            }
        };
        assert_eq!(
            run(&lane, &format!("INCREX k {by} 1 EX 100")).await,
            pair(1, 1)
        );
        assert!(matches!(run(&lane, "TTL k").await, Int(1..=100)));
        for (start, flags, expiration) in [("5", "", "EX 999"), ("10", "SATURATE", "EX 999 ENX")] {
            assert_eq!(run(&lane, &format!("SETEX k 100 {start}")).await, ok());
            expect_error(&lane, "SETEX k 0 invalid", "ERR").await;
            assert_eq!(run(&lane, "GET k").await, bulk(start));
            let before = run(&lane, "PEXPIRETIME k").await;
            check(
                &lane,
                &[
                    (
                        &format!("INCREX k {by} 100 UBOUND 10 {flags} {expiration}"),
                        pair(start.parse().unwrap(), 0),
                    ),
                    ("GET k", bulk(start)),
                    ("PEXPIRETIME k", before),
                ],
            )
            .await;
            assert!(matches!(run(&lane, "TTL k").await, Int(1..=100)));
        }
        check(
            &lane,
            &[
                ("SET k 10", ok()),
                (
                    &format!("INCREX k {by} 100 UBOUND 10 SATURATE EX 500"),
                    pair(10, 0),
                ),
            ],
        )
        .await;
        assert!(matches!(run(&lane, "TTL k").await, Int(499..=500)));
        assert_eq!(run(&lane, "DEL k").await, Int(1));
    }
    check(&lane, &[("RPUSH wrong x", Int(1)), ("SET word blue", ok())]).await;
    for (line, error) in [
        (
            "INCREX wrong BYINT 1",
            "WRONGTYPE Operation against a key holding the wrong kind of value",
        ),
        (
            "INCREX word BYINT 1",
            "ERR value is not an integer or out of range",
        ),
        ("INCREX word BYFLOAT 1.5", "ERR value is not a valid float"),
        (
            "INCREX unused BYINT 1 ENX",
            "ERR ENX flag requires an expiration",
        ),
    ] {
        error_line(&lane, line, error).await;
    }
    assert_eq!(run(&lane, "GET word").await, bulk("blue"));
    server.close().unwrap();
}
