use super::Probe;

pub(super) async fn check(p: &mut Probe<'_>) {
    p.integer(
        &[
            "ZADD",
            "ranked:zset",
            "1",
            "alpha",
            "2",
            "beta",
            "3",
            "charlie",
            "4",
            "delta",
        ],
        4,
    )
    .await;
    p.integer(&["ZADD", "ranked:zset", "NX", "9", "alpha"], 0)
        .await;
    p.integer(&["ZCARD", "ranked:zset"], 4).await;
    p.bulk(&["ZSCORE", "ranked:zset", "alpha"], "1").await;
    p.integer(&["ZCOUNT", "ranked:zset", "(1", "3"], 2).await;
    p.bulk(&["ZINCRBY", "ranked:zset", "1", "beta"], "3").await;
    p.integer(&["ZRANK", "ranked:zset", "beta"], 1).await;
    p.integer(&["ZREVRANK", "ranked:zset", "beta"], 2).await;

    if p.supports("ZMSCORE") {
        let scores = p
            .run(&["ZMSCORE", "ranked:zset", "alpha", "missing", "delta"])
            .await;
        let redis_transport::Value::Array(mut scores) = scores.value() else {
            panic!("ZMSCORE should return a RESP2 array");
        };
        assert_eq!(scores.len(), 3);
        assert!(matches!(
            scores.next(),
            Some(redis_transport::Value::Bulk(b"1"))
        ));
        assert!(matches!(scores.next(), Some(redis_transport::Value::Null)));
        assert!(matches!(
            scores.next(),
            Some(redis_transport::Value::Bulk(b"4"))
        ));
        assert!(scores.next().is_none());
    }

    p.array(
        &["ZRANGE", "ranked:zset", "0", "-1", "WITHSCORES"],
        &["alpha", "1", "beta", "3", "charlie", "3", "delta", "4"],
    )
    .await;
    p.array(
        &["ZREVRANGE", "ranked:zset", "0", "1", "WITHSCORES"],
        &["delta", "4", "charlie", "3"],
    )
    .await;
    p.array(
        &["ZRANGEBYSCORE", "ranked:zset", "(1", "3", "LIMIT", "0", "2"],
        &["beta", "charlie"],
    )
    .await;
    if p.supports("ZRANGE") {
        p.array(
            &[
                "ZRANGE",
                "ranked:zset",
                "(1",
                "3",
                "BYSCORE",
                "LIMIT",
                "0",
                "2",
            ],
            &["beta", "charlie"],
        )
        .await;
    }
    p.array(
        &["ZREVRANGEBYSCORE", "ranked:zset", "4", "3", "WITHSCORES"],
        &["delta", "4", "charlie", "3", "beta", "3"],
    )
    .await;
    if p.supports("ZRANGESTORE") {
        p.integer(&["ZRANGESTORE", "ranked:range", "ranked:zset", "1", "2"], 2)
            .await;
        p.array(&["ZRANGE", "ranked:range", "0", "-1"], &["beta", "charlie"])
            .await;
    }
    p.integer(&["ZREMRANGEBYRANK", "ranked:zset", "0", "0"], 1)
        .await;
    p.integer(&["ZREMRANGEBYSCORE", "ranked:zset", "4", "4"], 1)
        .await;
    p.integer(&["ZREM", "ranked:zset", "charlie"], 1).await;
    p.array(&["ZRANGE", "ranked:zset", "0", "-1"], &["beta"])
        .await;
    p.null(&["ZSCORE", "ranked:zset", "charlie"]).await;

    p.integer(
        &[
            "ZADD",
            "ranked:lex",
            "0",
            "alpha",
            "0",
            "bravo",
            "0",
            "charlie",
            "0",
            "delta",
        ],
        4,
    )
    .await;
    p.integer(&["ZLEXCOUNT", "ranked:lex", "[bravo", "[delta"], 3)
        .await;
    p.array(
        &["ZRANGEBYLEX", "ranked:lex", "[bravo", "[charlie"],
        &["bravo", "charlie"],
    )
    .await;
    if p.supports("ZRANGE") {
        p.array(
            &["ZRANGE", "ranked:lex", "[bravo", "[charlie", "BYLEX"],
            &["bravo", "charlie"],
        )
        .await;
    }
    p.array(
        &["ZREVRANGEBYLEX", "ranked:lex", "[delta", "[bravo"],
        &["delta", "charlie", "bravo"],
    )
    .await;
    p.integer(&["ZREMRANGEBYLEX", "ranked:lex", "[bravo", "[bravo"], 1)
        .await;
    p.array(
        &["ZRANGE", "ranked:lex", "0", "-1"],
        &["alpha", "charlie", "delta"],
    )
    .await;
    p.integer(&["ZREM", "ranked:lex", "alpha", "delta"], 2)
        .await;
    p.integer(&["ZCARD", "ranked:lex"], 1).await;

    if p.supports("ZRANDMEMBER") {
        let key = "ranked:random";
        p.integer(
            &["ZADD", key, "1", "alpha", "2", "bravo", "3", "charlie"],
            3,
        )
        .await;
        let reply = p.run(&["ZRANDMEMBER", key, "3", "WITHSCORES"]).await;
        let redis_transport::Value::Array(mut entries) = reply.value() else {
            panic!("ZRANDMEMBER WITHSCORES should return a RESP2 array");
        };
        assert_eq!(entries.len(), 6, "ZRANDMEMBER WITHSCORES pair count");
        let mut scored = Vec::with_capacity(3);
        while let Some(member) = entries.next() {
            let Some(score) = entries.next() else {
                panic!("ZRANDMEMBER WITHSCORES should return member-score pairs");
            };
            let redis_transport::Value::Bulk(member) = member else {
                panic!("ZRANDMEMBER member should be a RESP2 bulk string");
            };
            let redis_transport::Value::Bulk(score) = score else {
                panic!("ZRANDMEMBER score should be a RESP2 bulk string");
            };
            scored.push((member, score));
        }
        scored.sort_unstable();
        assert_eq!(
            scored,
            vec![
                (b"alpha".as_slice(), b"1".as_slice()),
                (b"bravo".as_slice(), b"2".as_slice()),
                (b"charlie".as_slice(), b"3".as_slice()),
            ],
            "ZRANDMEMBER WITHSCORES contents"
        );
        p.status(&["SET", "ranked:random:wrongtype", "string"], "OK")
            .await;
        p.server_error(&["ZRANDMEMBER", "ranked:random:wrongtype"], "WRONGTYPE")
            .await;
    }

    p.integer(&["ZADD", "ranked:union:a", "1", "a", "2", "shared"], 2)
        .await;
    p.integer(&["ZADD", "ranked:union:b", "3", "b", "4", "shared"], 2)
        .await;
    if p.supports("ZUNION") {
        p.array(
            &[
                "ZUNION",
                "2",
                "ranked:union:a",
                "ranked:union:b",
                "WITHSCORES",
            ],
            &["a", "1", "b", "3", "shared", "6"],
        )
        .await;
    }
    if p.supports("ZINTER") {
        p.array(
            &[
                "ZINTER",
                "2",
                "ranked:union:a",
                "ranked:union:b",
                "WITHSCORES",
            ],
            &["shared", "6"],
        )
        .await;
    }
    if p.supports("ZDIFF") {
        p.array(&["ZDIFF", "2", "ranked:union:a", "ranked:union:b"], &["a"])
            .await;
    }
    p.integer(
        &[
            "ZUNIONSTORE",
            "ranked:union:stored",
            "2",
            "ranked:union:a",
            "ranked:union:b",
            "WEIGHTS",
            "2",
            "1",
            "AGGREGATE",
            "MAX",
        ],
        3,
    )
    .await;
    p.array(
        &["ZRANGE", "ranked:union:stored", "0", "-1", "WITHSCORES"],
        &["a", "2", "b", "3", "shared", "4"],
    )
    .await;
    p.integer(
        &[
            "ZINTERSTORE",
            "ranked:inter:stored",
            "2",
            "ranked:union:a",
            "ranked:union:b",
            "WEIGHTS",
            "2",
            "1",
        ],
        1,
    )
    .await;
    p.bulk(&["ZSCORE", "ranked:inter:stored", "shared"], "8")
        .await;
    if p.supports("ZDIFFSTORE") {
        p.integer(
            &[
                "ZDIFFSTORE",
                "ranked:diff:stored",
                "2",
                "ranked:union:b",
                "ranked:union:a",
            ],
            1,
        )
        .await;
        p.array(&["ZRANGE", "ranked:diff:stored", "0", "-1"], &["b"])
            .await;
    }

    if p.supports("ZINTERCARD") {
        p.integer(&["ZINTERCARD", "2", "ranked:union:a", "ranked:union:b"], 1)
            .await;
        p.integer(
            &[
                "ZINTERCARD",
                "2",
                "ranked:union:a",
                "ranked:union:b",
                "LIMIT",
                "1",
            ],
            1,
        )
        .await;
    }

    p.integer(
        &["ZADD", "ranked:pop", "1", "a", "2", "b", "3", "c", "4", "d"],
        4,
    )
    .await;
    p.array(&["ZPOPMIN", "ranked:pop", "2"], &["a", "1", "b", "2"])
        .await;
    p.array(&["ZPOPMAX", "ranked:pop"], &["d", "4"]).await;
    p.array(&["ZRANGE", "ranked:pop", "0", "-1"], &["c"]).await;

    if p.supports("ZMPOP") {
        p.integer(&["ZADD", "ranked:zmpop", "1", "a", "2", "b", "3", "c"], 3)
            .await;
        let reply = p
            .run(&[
                "ZMPOP",
                "2",
                "ranked:zmpop:empty",
                "ranked:zmpop",
                "MIN",
                "COUNT",
                "2",
            ])
            .await;
        let redis_transport::Value::Array(mut result) = reply.value() else {
            panic!("ZMPOP should return a nested RESP2 array");
        };
        assert_eq!(result.len(), 2);
        assert!(matches!(
            result.next(),
            Some(redis_transport::Value::Bulk(b"ranked:zmpop"))
        ));
        let Some(redis_transport::Value::Array(mut entries)) = result.next() else {
            panic!("ZMPOP should return the popped member-score pairs");
        };
        assert_eq!(entries.len(), 2);
        for (member, score) in [(b"a", b"1"), (b"b", b"2")] {
            let Some(redis_transport::Value::Array(mut pair)) = entries.next() else {
                panic!("ZMPOP should return a nested array for each member and score");
            };
            assert_eq!(pair.len(), 2);
            assert!(
                matches!(pair.next(), Some(redis_transport::Value::Bulk(value)) if value == member)
            );
            assert!(
                matches!(pair.next(), Some(redis_transport::Value::Bulk(value)) if value == score)
            );
        }
        assert!(entries.next().is_none());
        assert!(result.next().is_none());
        p.array(&["ZRANGE", "ranked:zmpop", "0", "-1"], &["c"])
            .await;
    }

    p.integer(
        &[
            "GEOADD",
            "ranked:geo",
            "13.361389",
            "38.115556",
            "Palermo",
            "15.087269",
            "37.502669",
            "Catania",
        ],
        2,
    )
    .await;
    p.array(
        &["GEOHASH", "ranked:geo", "Palermo", "Catania"],
        &["sqc8b49rny0", "sqdtr74hyu0"],
    )
    .await;

    let positions = p.run(&["GEOPOS", "ranked:geo", "Palermo"]).await;
    let redis_transport::Value::Array(mut positions) = positions.value() else {
        panic!("GEOPOS should return a RESP2 array");
    };
    assert_eq!(positions.len(), 1);
    let Some(redis_transport::Value::Array(mut palermo)) = positions.next() else {
        panic!("GEOPOS should return a nested coordinate pair");
    };
    assert_eq!(palermo.len(), 2);
    let Some(redis_transport::Value::Bulk(longitude)) = palermo.next() else {
        panic!("GEOPOS longitude should be a bulk string");
    };
    let longitude: f64 = std::str::from_utf8(longitude)
        .expect("GEOPOS longitude should be UTF-8")
        .parse()
        .expect("GEOPOS longitude should be numeric");
    let Some(redis_transport::Value::Bulk(latitude)) = palermo.next() else {
        panic!("GEOPOS latitude should be a bulk string");
    };
    let latitude: f64 = std::str::from_utf8(latitude)
        .expect("GEOPOS latitude should be UTF-8")
        .parse()
        .expect("GEOPOS latitude should be numeric");
    assert!((13.36..13.37).contains(&longitude));
    assert!((38.11..38.12).contains(&latitude));
    assert!(palermo.next().is_none());

    let distance = p
        .run(&["GEODIST", "ranked:geo", "Palermo", "Catania", "km"])
        .await;
    let redis_transport::Value::Bulk(distance) = distance.value() else {
        panic!("GEODIST should return a RESP2 bulk string");
    };
    let distance: f64 = std::str::from_utf8(distance)
        .expect("GEODIST should be UTF-8")
        .parse()
        .expect("GEODIST should be numeric");
    assert!((166.0..167.0).contains(&distance));

    p.array(
        &[
            "GEORADIUSBYMEMBER",
            "ranked:geo",
            "Palermo",
            "200",
            "km",
            "ASC",
        ],
        &["Palermo", "Catania"],
    )
    .await;
    p.array(
        &[
            "GEORADIUS",
            "ranked:geo",
            "13.361389",
            "38.115556",
            "200",
            "km",
            "ASC",
        ],
        &["Palermo", "Catania"],
    )
    .await;
    p.array(
        &[
            "GEORADIUS_RO",
            "ranked:geo",
            "13.361389",
            "38.115556",
            "200",
            "km",
            "COUNT",
            "1",
            "ASC",
        ],
        &["Palermo"],
    )
    .await;
    p.array(
        &[
            "GEORADIUSBYMEMBER_RO",
            "ranked:geo",
            "Palermo",
            "200",
            "km",
            "COUNT",
            "1",
            "ASC",
        ],
        &["Palermo"],
    )
    .await;
    p.integer(&["ZCARD", "ranked:geo"], 2).await;
    p.status(&["SET", "ranked:geo:wrongtype", "string"], "OK")
        .await;
    p.server_error(
        &[
            "GEORADIUS_RO",
            "ranked:geo:wrongtype",
            "13.361389",
            "38.115556",
            "200",
            "km",
        ],
        "WRONGTYPE",
    )
    .await;
    p.server_error(
        &[
            "GEORADIUSBYMEMBER_RO",
            "ranked:geo:wrongtype",
            "Palermo",
            "200",
            "km",
        ],
        "WRONGTYPE",
    )
    .await;

    if p.supports("GEOSEARCH") {
        let search = p
            .run(&[
                "GEOSEARCH",
                "ranked:geo",
                "FROMMEMBER",
                "Palermo",
                "BYRADIUS",
                "200",
                "km",
                "ASC",
                "WITHDIST",
            ])
            .await;
        let redis_transport::Value::Array(mut matches) = search.value() else {
            panic!("GEOSEARCH should return a RESP2 array");
        };
        assert_eq!(matches.len(), 2);
        let Some(redis_transport::Value::Array(mut first)) = matches.next() else {
            panic!("GEOSEARCH entries should be nested arrays");
        };
        assert!(matches!(
            first.next(),
            Some(redis_transport::Value::Bulk(b"Palermo"))
        ));
        let Some(redis_transport::Value::Bulk(near_distance)) = first.next() else {
            panic!("GEOSEARCH distance should be a bulk string");
        };
        let near_distance: f64 = std::str::from_utf8(near_distance)
            .expect("GEOSEARCH distance should be UTF-8")
            .parse()
            .expect("GEOSEARCH distance should be numeric");
        assert!((0.0..0.01).contains(&near_distance));
        assert!(first.next().is_none());
        let Some(redis_transport::Value::Array(mut second)) = matches.next() else {
            panic!("GEOSEARCH entries should be nested arrays");
        };
        assert!(matches!(
            second.next(),
            Some(redis_transport::Value::Bulk(b"Catania"))
        ));
        let Some(redis_transport::Value::Bulk(far_distance)) = second.next() else {
            panic!("GEOSEARCH distance should be a bulk string");
        };
        let far_distance: f64 = std::str::from_utf8(far_distance)
            .expect("GEOSEARCH distance should be UTF-8")
            .parse()
            .expect("GEOSEARCH distance should be numeric");
        assert!((166.0..167.0).contains(&far_distance));
        assert!(second.next().is_none());
        assert!(matches.next().is_none());
    }

    if p.supports("GEOSEARCHSTORE") {
        p.integer(
            &[
                "GEOSEARCHSTORE",
                "ranked:geo:stored",
                "ranked:geo",
                "FROMMEMBER",
                "Palermo",
                "BYRADIUS",
                "200",
                "km",
                "ASC",
                "STOREDIST",
            ],
            2,
        )
        .await;
        p.array(
            &["ZRANGE", "ranked:geo:stored", "0", "-1"],
            &["Palermo", "Catania"],
        )
        .await;
        let stored_distance = p.run(&["ZSCORE", "ranked:geo:stored", "Catania"]).await;
        let redis_transport::Value::Bulk(stored_distance) = stored_distance.value() else {
            panic!("stored geospatial distance should be a bulk string");
        };
        let stored_distance: f64 = std::str::from_utf8(stored_distance)
            .expect("stored geospatial distance should be UTF-8")
            .parse()
            .expect("stored geospatial distance should be numeric");
        assert!((166.0..167.0).contains(&stored_distance));
    }

    p.integer(&["PFADD", "ranked:hll:a", "one", "two", "three"], 1)
        .await;
    p.integer(&["PFADD", "ranked:hll:a", "two", "three"], 0)
        .await;
    p.integer(&["PFCOUNT", "ranked:hll:a"], 3).await;
    p.integer(&["PFADD", "ranked:hll:b", "three", "four"], 1)
        .await;
    p.integer(&["PFCOUNT", "ranked:hll:a", "ranked:hll:b"], 4)
        .await;
    p.integer(&["PFADD", "ranked:hll:merged", "stale"], 1).await;
    p.status(
        &[
            "PFMERGE",
            "ranked:hll:merged",
            "ranked:hll:a",
            "ranked:hll:b",
        ],
        "OK",
    )
    .await;
    // PFMERGE includes the destination's existing registers.
    p.integer(&["PFCOUNT", "ranked:hll:merged"], 5).await;
    p.integer(&["PFADD", "ranked:hll:merged", "four"], 0).await;
    p.integer(&["PFADD", "ranked:hll:merged", "five"], 1).await;
    p.integer(&["PFCOUNT", "ranked:hll:merged"], 6).await;
}
