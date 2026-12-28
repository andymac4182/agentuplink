use super::*;

fn repeated(value: i64, count: usize) -> Value {
    Array(vec![Int(value); count])
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn deadlines() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    check(
        &lane,
        &[
            ("HMSET h left a right b", ok()),
            ("HEXPIRE h 10 FIELDS 2 left right", repeated(1, 2)),
        ],
    )
    .await;
    for (what, range) in [("HTTL", 7..=10), ("HPTTL", 7000..=10000)] {
        let ttls = array(run(&lane, &format!("{what} h FIELDS 2 left right")).await);
        assert_eq!(ttls.len(), 2);
        assert!(ttls.iter().all(|v| matches!(v,Int(n) if range.contains(n))));
    }
    let at = (now_ms() / 1000) as i64 + 10;
    check(
        &lane,
        &[
            ("HEXPIRE h 10 NX FIELDS 2 left right", repeated(0, 2)),
            ("HEXPIRE h 10 XX FIELDS 2 left right", repeated(1, 2)),
            ("HPEXPIRE h 1000 GT FIELDS 2 left right", repeated(0, 2)),
            ("HPEXPIRE h 1000 LT FIELDS 2 left right", repeated(1, 2)),
            (
                &format!("HEXPIREAT h {at} GT FIELDS 2 left right"),
                repeated(1, 2),
            ),
            ("HEXPIRETIME h FIELDS 2 left right", repeated(at, 2)),
            ("HPEXPIRETIME h FIELDS 2 left right", repeated(at * 1000, 2)),
            ("HPERSIST h FIELDS 2 left right", repeated(1, 2)),
            ("HPTTL h FIELDS 2 left right", repeated(-1, 2)),
            (
                "HTTL h FIELDS 2 left missing",
                Array(vec![Int(-1), Int(-2)]),
            ),
            ("UNLINK h", Int(1)),
        ],
    )
    .await;
    server.close().unwrap();
}

const INITIAL: &str = "HSET h a 1 b 2 c 3 d 4 e 5";
const ALL: &str = "HMGET h a b c d e";
const TTLS: &str = "HTTL h FIELDS 5 a b c d e";

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn remove() {
    let server = Redis::start().await;
    check(
        &server.lane().await,
        &[
            (INITIAL, Int(5)),
            ("HGETDEL h FIELDS 1 a", list(&["1"])),
            ("HGETALL h", list(&["b", "2", "c", "3", "d", "4", "e", "5"])),
            ("HGETDEL h FIELDS 1 a", Array(vec![Bulk(None)])),
            ("HGETDEL h FIELDS 3 d b c", list(&["4", "2", "3"])),
            ("HGETALL h", list(&["e", "5"])),
            ("HGETDEL h FIELDS 1 e", list(&["5"])),
            ("EXISTS h", Int(0)),
            ("HGETDEL h FIELDS 1 e", Array(vec![Bulk(None)])),
        ],
    )
    .await;
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn conditional_updates() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    let initial = || list(&["1", "2", "3", "4", "5"]);
    check(
        &lane,
        &[
            ("HSETEX h FNX FIELDS 5 a 1 b 2 c 3 d 4 e 5", Int(1)),
            (ALL, initial()),
            ("HSETEX h FNX FIELDS 2 a 6 f 8", Int(0)),
            (ALL, initial()),
            ("HSETEX h FXX FIELDS 2 a 6 f 8", Int(0)),
            (ALL, initial()),
            ("HLEN h", Int(5)),
            ("HEXISTS h f", Int(0)),
            ("HSETEX h FXX FIELDS 1 a 2", Int(1)),
            (ALL, list(&["2", "2", "3", "4", "5"])),
            ("HTTL h FIELDS 1 a", repeated(-1, 1)),
            ("HSETEX h FXX FIELDS 5 a 2 b 4 c 6 d 8 e 10", Int(1)),
            (ALL, list(&["2", "4", "6", "8", "10"])),
            (TTLS, repeated(-1, 5)),
            ("HSETEX h FXX EX 10 FIELDS 1 a 3", Int(1)),
            (ALL, list(&["3", "4", "6", "8", "10"])),
            ("HTTL h FIELDS 1 a", repeated(10, 1)),
            ("HSETEX h FXX EX 1 FIELDS 5 a 3 b 6 c 9 d 12 e 15", Int(1)),
            (ALL, list(&["3", "6", "9", "12", "15"])),
            (TTLS, repeated(1, 5)),
        ],
    )
    .await;
    eventually(&lane, "HGETALL h", Array(vec![])).await;
    // Redis may filter the expired fields before reclaiming the key.
    eventually(&lane, "EXISTS h", Int(0)).await;
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn read_and_refresh() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    check(
        &lane,
        &[
            (INITIAL, Int(5)),
            ("HGETEX h PERSIST FIELDS 1 a", list(&["1"])),
            ("HGETEX h PERSIST FIELDS 2 b c", list(&["2", "3"])),
            (TTLS, repeated(-1, 5)),
            ("HGETEX h EX 1 FIELDS 1 a", list(&["1"])),
            ("HGETEX h EX 1 FIELDS 2 b c", list(&["2", "3"])),
            (ALL, list(&["1", "2", "3", "4", "5"])),
            ("HTTL h FIELDS 3 a b c", repeated(1, 3)),
            ("HSETEX h FXX EX 1 FIELDS 1 d 4", Int(1)),
            ("HSETEX h FXX EX 2 FIELDS 1 d 4", Int(1)),
            ("HTTL h FIELDS 1 d", repeated(2, 1)),
        ],
    )
    .await;
    eventually(&lane, "HMGET h a b c", Array(vec![Bulk(None); 3])).await;
    check(
        &lane,
        &[
            ("HLEN h", Int(2)),
            ("HMGET h d e", list(&["4", "5"])),
            ("HGETEX h EX 1 FIELDS 1 a", Array(vec![Bulk(None)])),
            ("HGETEX absent EX 1 FIELDS 1 a", Array(vec![Bulk(None)])),
        ],
    )
    .await;
    eventually(&lane, "HGETALL h", list(&["e", "5"])).await;
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn expiry_modes() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    check(
        &lane,
        &[(INITIAL, Int(5)), ("HSET k a 1 b 2 c 3 d 4 e 5", Int(5))],
    )
    .await;
    let now = now_ms();
    for (field, value, mode) in [
        ("a", "1", "EX 1".to_owned()),
        ("b", "2", "PX 1000".to_owned()),
        ("c", "3", format!("EXAT {}", now / 1000 + 2)),
        ("d", "4", format!("PXAT {}", now + 1000)),
        ("e", "5", "EX 1".to_owned()),
    ] {
        check(
            &lane,
            &[
                (
                    &format!("HSETEX h FXX {mode} FIELDS 1 {field} {value}"),
                    Int(1),
                ),
                (&format!("HGETEX k {mode} FIELDS 1 {field}"), list(&[value])),
            ],
        )
        .await;
    }
    let before = run(&lane, "HPEXPIRETIME h FIELDS 1 e").await;
    assert!(matches!(&array(before.clone())[..],[Int(n)] if *n>0));
    check(
        &lane,
        &[
            ("HSETEX h FXX KEEPTTL FIELDS 1 e 6", Int(1)),
            ("HPEXPIRETIME h FIELDS 1 e", before),
            ("HGETEX k PERSIST FIELDS 1 e", list(&["5"])),
            ("HTTL k FIELDS 1 e", repeated(-1, 1)),
        ],
    )
    .await;
    eventually(&lane, "EXISTS h", Int(0)).await;
    eventually(&lane, "HGETALL k", list(&["e", "5"])).await;
    assert_eq!(run(&lane, "DEL k").await, Int(1));
    server.close().unwrap();
}
