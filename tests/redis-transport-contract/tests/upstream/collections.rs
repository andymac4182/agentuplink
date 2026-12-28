use super::*;

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn hashes() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    check(
        &lane,
        &[
            ("HSET card a 1", Int(1)),
            ("HSET card b 2", Int(1)),
            ("HGETALL card", list(&["a", "1", "b", "2"])),
            ("HGET card a", bulk("1")),
            ("HGET card b", bulk("2")),
            ("HMGET card a", list(&["1"])),
            ("HMGET card a b", list(&["1", "2"])),
            ("HMGET card unknown", Array(vec![Bulk(None)])),
            ("HMGET card b unknown", Array(vec![bulk("2"), Bulk(None)])),
            ("HMGET unknown a b", Array(vec![Bulk(None), Bulk(None)])),
            ("HSET card a 1 b 2 c 4 d 8", Int(2)),
            ("HMGET card b d", list(&["2", "8"])),
        ],
    )
    .await;
    let expected = list(&["a", "1", "b", "2", "c", "4", "d", "8"]);
    assert_eq!(run(&lane, "HGETALL card").await, expected);
    assert_eq!(group(&lane, &["HGETALL card"]).await, [expected]);
    #[cfg(feature = "transport")]
    check(
        &lane,
        &[
            ("HMSET legacy x 42 y 23", ok()),
            ("HGET legacy x", bulk("42")),
            ("HGET legacy y", bulk("23")),
            ("HINCRBY card a 1", Int(2)),
            ("HINCRBYFLOAT card b 1.5", bulk("3.5")),
        ],
    )
    .await;
    check(
        &lane,
        &[
            ("HEXISTS card b", Int(1)),
            ("HDEL card a b", Int(2)),
            ("HEXISTS card b", Int(0)),
            ("HGETALL card", list(&["c", "4", "d", "8"])),
        ],
    )
    .await;
    #[cfg(feature = "transport")]
    {
        assert_eq!(
            run(&lane, "HSCAN card 0").await,
            Array(vec![bulk("0"), list(&["c", "4", "d", "8"])])
        );
        let mut fields: Vec<_> = array(run(&lane, "HKEYS card").await)
            .into_iter()
            .map(bytes)
            .collect();
        fields.sort();
        assert_eq!(fields, [b"c", b"d"]);
        assert_eq!(run(&lane, "HKEYS absent").await, Array(vec![]));
        assert_eq!(run(&lane, "SET scalar s").await, ok());
        expect_error(&lane, "HKEYS scalar", "WRONGTYPE").await;
        assert_eq!(run(&lane, "GET scalar").await, bulk("s"));
    }
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn sets() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    assert_eq!(run(&lane, "SADD numbers 1 2 3").await, Int(3));
    assert_eq!(run(&lane, "SADD numbers 2").await, Int(0));
    let mut members: Vec<_> = array(run(&lane, "SMEMBERS numbers").await)
        .into_iter()
        .map(bytes)
        .collect();
    members.sort();
    assert_eq!(members, [b"1", b"2", b"3"]);
    check(
        &lane,
        &[
            ("SADD left 5 42", Int(2)),
            ("SADD 999 42 123", Int(2)),
            ("SADD letters a b c", Int(3)),
            ("SCARD letters", Int(3)),
        ],
    )
    .await;
    #[cfg(feature = "transport")]
    check(
        &lane,
        &[
            ("SISMEMBER letters a", Int(1)),
            ("SISMEMBER letters x", Int(0)),
            (
                "SMISMEMBER letters 0 a b c x",
                Array(vec![Int(0), Int(1), Int(1), Int(1), Int(0)]),
            ),
            ("RENAME 999 right", ok()),
            ("SUNIONSTORE result left right", Int(3)),
            ("SCARD result", Int(3)),
        ],
    )
    .await;
    check(
        &lane,
        &[
            ("SREM letters a b", Int(2)),
            ("SMEMBERS letters", list(&["c"])),
        ],
    )
    .await;
    server.close().unwrap();
}

#[cfg(feature = "transport")]
#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn lists() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    assert_eq!(
        group(
            &lane,
            &[
                "RPUSH recent red green blue",
                "LTRIM recent -2 -1",
                "EXPIRE recent 60"
            ]
        )
        .await,
        [Int(3), ok(), Int(1)]
    );
    assert!(matches!(run(&lane, "TTL recent").await, Int(1..=60)));
    check(
        &lane,
        &[
            ("LRANGE recent 0 -1", list(&["green", "blue"])),
            ("RPUSH l 1 2 3 4", Int(4)),
            ("RPUSH l 5 6 7 8", Int(8)),
            ("LLEN l", Int(8)),
            ("LPOP l", bulk("1")),
            ("LLEN l", Int(7)),
            ("LRANGE l 0 2", list(&["2", "3", "4"])),
            ("LSET l 0 4", ok()),
            ("LRANGE l 0 2", list(&["4", "3", "4"])),
        ],
    )
    .await;
    assert_eq!(
        run(&lane, "LPOS l 4 RANK 2 COUNT 2 MAXLEN 4").await,
        Array(vec![Int(2)])
    );
    let remaining = run(&lane, "LRANGE l 0 10").await;
    assert_eq!(remaining, list(&["4", "3", "4", "5", "6", "7", "8"]));
    assert_eq!(run(&lane, "LPOP l 10").await, remaining);
    expect_error(&lane, "LSET l 1 absent", "ERR").await;
    server.close().unwrap();
}

#[cfg(feature = "transport")]
#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn blocking_lists() {
    let server = Redis::start().await;
    let mut lease = transaction::Exclusive::new(&server).await;
    let popped = |name: &str, values: &[&str]| Array(vec![bulk(name), list(values)]);
    for (line, expected) in [
        ("RPUSH queue one two three", Int(3)),
        (
            "BLMPOP 0 1 queue LEFT COUNT 2",
            popped("queue", &["one", "two"]),
        ),
        ("BLMPOP 0.01 1 empty LEFT COUNT 1", NullArray),
        ("LMOVE queue dest LEFT RIGHT", bulk("three")),
        ("LMOVE queue dest LEFT RIGHT", Bulk(None)),
        ("RPUSH a a1 a2 a3", Int(3)),
        ("RPUSH b b1 b2", Int(2)),
        (
            "LMPOP 3 absent a b LEFT COUNT 2",
            popped("a", &["a1", "a2"]),
        ),
        ("BLMPOP 0 3 absent a b RIGHT COUNT 5", popped("a", &["a3"])),
        ("LRANGE b 0 -1", list(&["b1", "b2"])),
        ("LMPOP 3 absent a b RIGHT COUNT 1", popped("b", &["b2"])),
        ("BLMPOP 0 3 absent a b LEFT COUNT 1", popped("b", &["b1"])),
        ("LMPOP 3 absent a b LEFT COUNT 1", NullArray),
        ("BLMPOP 0.01 3 absent a b LEFT COUNT 1", NullArray),
        ("PING", Simple(b"PONG".to_vec())),
    ] {
        lease.expect(line, expected).await;
    }
    server.close().unwrap();
}

#[cfg(feature = "transport")]
#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn bits() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    check(
        &lane,
        &[
            ("SETBIT mask 10 1", Int(0)),
            ("GETBIT mask 10", Int(1)),
            ("SETBIT mask 10 0", Int(1)),
            ("GETBIT mask 10", Int(0)),
        ],
    )
    .await;
    for (key, data) in [
        ("a", [0x0f, 0x91]),
        ("b", [0xf0, 0x17]),
        ("c", [0xff, 0x20]),
    ] {
        assert_eq!(raw(&lane, &[b"SET", key.as_bytes(), &data]).await, Ok(ok()));
    }
    for (operation, want) in [
        ("AND dst a b", [0, 0x11]),
        ("OR dst a b", [0xff, 0x97]),
        ("XOR dst a b", [0xff, 0x86]),
        ("AND dst a b c", [0, 0]),
        ("OR dst a b c", [0xff, 0xb7]),
        ("XOR dst a b c", [0, 0xa6]),
        ("NOT dst a", [0xf0, 0x6e]),
        ("DIFF dst a b c", [0, 0x80]),
        ("DIFF1 dst a b c", [0xf0, 0x26]),
        ("ANDOR dst a b c", [0x0f, 0x11]),
        ("ONE dst a b c", [0, 0xa6]),
    ] {
        assert_eq!(run(&lane, &format!("BITOP {operation}")).await, Int(2));
        assert_eq!(run(&lane, "GET dst").await, bulk(want), "{operation}");
    }
    for op in ["DIFF", "DIFF1", "ANDOR"] {
        expect_error(&lane, &format!("BITOP {op} dst a"), "ERR").await;
    }
    server.close().unwrap();
}

#[cfg(feature = "transport")]
#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn object_details() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    check(
        &lane,
        &[
            ("SET text example", ok()),
            ("SET number 42", ok()),
            ("OBJECT ENCODING text", bulk("embstr")),
            ("OBJECT ENCODING number", bulk("int")),
            ("OBJECT REFCOUNT text", Int(1)),
        ],
    )
    .await;
    assert!(matches!(
        run(&lane, "OBJECT IDLETIME text").await,
        Int(0..=1)
    ));
    assert_eq!(
        raw(&lane, &[b"MEMORY USAGE", b"text"]).await,
        Err(Error::Server("ERR".into()))
    );
    assert!(matches!(run(&lane,"MEMORY USAGE text").await,Int(n) if n>0));
    check(
        &lane,
        &[("FLUSHALL SYNC", ok()), ("EXISTS text number", Int(0))],
    )
    .await;
    check(
        &lane,
        &[
            ("CONFIG SET maxmemory-policy allkeys-lfu", ok()),
            (
                "CONFIG GET maxmemory-policy",
                list(&["maxmemory-policy", "allkeys-lfu"]),
            ),
            ("SET text example", ok()),
            ("OBJECT FREQ text", Int(5)),
            ("GET text", bulk("example")),
            ("OBJECT FREQ text", Int(6)),
        ],
    )
    .await;
    server.close().unwrap();
}
