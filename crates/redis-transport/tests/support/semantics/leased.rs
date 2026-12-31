//! Real blocking commands on one lease. Every setup and follow-up request
//! must remain shared-compatible. The blocking request itself must not.

use super::{Probe, array, bulk, bulks, streams};
use redis_transport::{Kind, Place, Reply, Sent, Stage, Value};

const READY: &str = "0.05";
const EMPTY: &str = "0.001";

async fn blocking(p: &mut Probe<'_>, words: &[&str]) -> Reply {
    p.client.run_placed(words, Place::Leased).await
}

async fn expired(p: &mut Probe<'_>, words: &[&str]) {
    let reply = blocking(p, words).await;
    match words[0] {
        "BRPOPLPUSH" | "BLMOVE" => assert!(
            matches!(reply.value(), Value::Null),
            "{} timeout should return a null bulk string",
            words[0]
        ),
        command => assert!(
            matches!(reply.value(), Value::NullArray),
            "{command} timeout should return a null array"
        ),
    }
}

pub(super) async fn check(p: &mut Probe<'_>) {
    blocking_lists(p).await;
    blocking_sorted_sets(p).await;
    blocking_streams(p).await;
    // A refused request must leave this same lease aligned.
    let error = p
        .client
        .execute("MONITOR", &[], Place::Refused)
        .await
        .expect_err("MONITOR must be refused before dispatch");
    assert!(matches!(error.kind(), Kind::Refused(_)));
    assert_eq!((error.stage(), error.sent()), (Stage::Check, Sent::No));
    p.status(&["PING"], "PONG").await;
}

async fn blocking_lists(p: &mut Probe<'_>) {
    let other = "leased:pop:other";
    p.integer(&["RPUSH", other, "untouched"], 1).await;
    for (command, key, popped, left) in [
        ("BLPOP", "leased:blpop", "a", "b"),
        ("BRPOP", "leased:brpop", "b", "a"),
    ] {
        p.integer(&["RPUSH", key, "a", "b"], 2).await;
        let reply = blocking(p, &[command, key, other, READY]).await;
        bulks(reply.value(), command, &[key, popped]);
        p.array(&["LRANGE", key, "0", "-1"], &[left]).await;
        p.array(&["LRANGE", other, "0", "-1"], &["untouched"]).await;
        expired(p, &[command, "leased:missing", EMPTY]).await;
    }

    let (from, to) = ("leased:move:from", "leased:move:to");
    p.integer(&["RPUSH", from, "a", "b"], 2).await;
    p.integer(&["RPUSH", to, "existing"], 1).await;
    let reply = blocking(p, &["BRPOPLPUSH", from, to, READY]).await;
    assert_eq!(bulk(reply.value(), "BRPOPLPUSH"), b"b");
    p.array(&["LRANGE", from, "0", "-1"], &["a"]).await;
    p.array(&["LRANGE", to, "0", "-1"], &["b", "existing"])
        .await;
    p.integer(&["RPUSH", from, "c"], 2).await;
    let reply = blocking(p, &["BLMOVE", from, to, "LEFT", "RIGHT", READY]).await;
    assert_eq!(bulk(reply.value(), "BLMOVE"), b"a");
    p.array(&["LRANGE", from, "0", "-1"], &["c"]).await;
    p.array(&["LRANGE", to, "0", "-1"], &["b", "existing", "a"])
        .await;
    expired(p, &["BRPOPLPUSH", "leased:missing", to, EMPTY]).await;
    expired(p, &["BLMOVE", "leased:missing", to, "LEFT", "RIGHT", EMPTY]).await;
    p.array(&["LRANGE", to, "0", "-1"], &["b", "existing", "a"])
        .await;

    let list = "leased:mpop";
    p.integer(&["RPUSH", list, "one", "two", "three"], 3).await;
    let reply = blocking(
        p,
        &[
            "BLMPOP",
            READY,
            "2",
            "leased:missing",
            list,
            "LEFT",
            "COUNT",
            "2",
        ],
    )
    .await;
    let parts = array(reply.value(), "BLMPOP");
    assert_eq!(parts.len(), 2);
    assert_eq!(bulk(parts[0], "BLMPOP"), list.as_bytes());
    bulks(parts[1], "BLMPOP", &["one", "two"]);
    p.array(&["LRANGE", list, "0", "-1"], &["three"]).await;
    expired(
        p,
        &[
            "BLMPOP",
            EMPTY,
            "2",
            "leased:missing",
            "leased:none",
            "LEFT",
            "COUNT",
            "2",
        ],
    )
    .await;

    if p.supports("BLMOVEM") {
        let (from, to) = ("leased:movem:from", "leased:movem:to");
        p.integer(&["RPUSH", from, "one", "two", "three"], 3).await;
        p.integer(&["RPUSH", to, "existing"], 1).await;
        let reply = blocking(
            p,
            &[
                "BLMOVEM", from, to, "LEFT", "RIGHT", READY, "COUNT", "2", "OBO",
            ],
        )
        .await;
        bulks(reply.value(), "BLMOVEM", &["one", "two"]);
        p.array(&["LRANGE", from, "0", "-1"], &["three"]).await;
        expired(
            p,
            &[
                "BLMOVEM",
                "leased:missing",
                to,
                "LEFT",
                "RIGHT",
                EMPTY,
                "COUNT",
                "2",
                "OBO",
            ],
        )
        .await;
        p.array(&["LRANGE", to, "0", "-1"], &["existing", "one", "two"])
            .await;
    }
}

async fn blocking_sorted_sets(p: &mut Probe<'_>) {
    for (command, key, item, score, remaining) in [
        ("BZPOPMIN", "leased:zmin", "a", "1", ["b", "2"]),
        ("BZPOPMAX", "leased:zmax", "b", "2", ["a", "1"]),
    ] {
        p.integer(&["ZADD", key, "1", "a", "2", "b"], 2).await;
        let reply = blocking(p, &[command, key, READY]).await;
        bulks(reply.value(), command, &[key, item, score]);
        p.array(&["ZRANGE", key, "0", "-1", "WITHSCORES"], &remaining)
            .await;
        expired(p, &[command, "leased:missing", EMPTY]).await;
    }
    let key = "leased:zmpop";
    p.integer(
        &[
            "ZADD", key, "1", "low", "2", "mid", "4", "other", "5", "top",
        ],
        4,
    )
    .await;
    for (direction, expected) in [
        ("MIN", &[["low", "1"], ["mid", "2"]][..]),
        ("MAX", &[["top", "5"]][..]),
    ] {
        let count = expected.len().to_string();
        let reply = blocking(
            p,
            &[
                "BZMPOP",
                READY,
                "2",
                "leased:missing",
                key,
                direction,
                "COUNT",
                &count,
            ],
        )
        .await;
        let parts = array(reply.value(), "BZMPOP");
        assert_eq!(parts.len(), 2);
        assert_eq!(bulk(parts[0], "BZMPOP"), key.as_bytes());
        let entries = array(parts[1], "BZMPOP");
        assert_eq!(entries.len(), expected.len());
        for (entry, pair) in entries.into_iter().zip(expected) {
            bulks(entry, "BZMPOP", pair);
        }
    }
    expired(
        p,
        &["BZMPOP", EMPTY, "2", "leased:missing", "leased:none", "MIN"],
    )
    .await;
    p.array(&["ZRANGE", key, "0", "-1", "WITHSCORES"], &["other", "4"])
        .await;
}

async fn blocking_streams(p: &mut Probe<'_>) {
    // BLOCK on streams is measured in milliseconds.
    let key = "leased:stream";
    let fields = &["kind", "created", "owner", "one"];
    p.bulk(
        &["XADD", key, "1-0", "kind", "created", "owner", "one"],
        "1-0",
    )
    .await;
    let reply = blocking(
        p,
        &["XREAD", "COUNT", "1", "BLOCK", "50", "STREAMS", key, "0-0"],
    )
    .await;
    streams::stream(reply.value(), key, &[("1-0", fields)]);
    expired(p, &["XREAD", "BLOCK", "1", "STREAMS", key, "$"]).await;

    let group = "leased-workers";
    let worker = "worker-a";
    p.status(&["XGROUP", "CREATE", key, group, "0-0"], "OK")
        .await;
    let reply = blocking(
        p,
        &[
            "XREADGROUP",
            "GROUP",
            group,
            worker,
            "COUNT",
            "1",
            "BLOCK",
            "50",
            "STREAMS",
            key,
            ">",
        ],
    )
    .await;
    streams::stream(reply.value(), key, &[("1-0", fields)]);
    expired(
        p,
        &[
            "XREADGROUP",
            "GROUP",
            group,
            worker,
            "BLOCK",
            "1",
            "STREAMS",
            key,
            ">",
        ],
    )
    .await;
    let pending = p.run(&["XPENDING", key, group]).await;
    streams::pending_summary(pending.value(), 1, Some("1-0"), Some("1-0"), &[(worker, 1)]);
    p.integer(&["XACK", key, group, "1-0"], 1).await;
}
