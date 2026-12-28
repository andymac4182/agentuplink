use super::*;
use transaction::Exclusive;
#[cfg(feature = "transport")]
mod claims;
#[cfg(feature = "transport")]
mod groups;
mod idempotency;
#[cfg(feature = "transport")]
mod nack;
mod retention;

fn entry(id: &str, fields: &str) -> Value {
    Array(vec![
        bulk(id),
        list(&fields.split_ascii_whitespace().collect::<Vec<_>>()),
    ])
}

fn entries(ids: &[&str]) -> Value {
    Array(ids.iter().map(|id| entry(id, "k data")).collect())
}

fn stream(name: &str, results: Value) -> Value {
    Array(vec![bulk(name), results])
}

async fn fill(l: &Lane, key: &str, first: u32, n: u32) {
    // Stay inside both clients' default group limits.
    let mut offset = first;
    while offset < first + n {
        let finish = (offset + 20).min(first + n);
        let writes: Vec<_> = (offset..finish)
            .map(|i| args(&format!("XADD {key} 10-{i} k data")))
            .collect();
        let ids: Vec<_> = (offset..finish).map(|i| bulk(format!("10-{i}"))).collect();
        assert_eq!(pipeline(l, &writes).await, Ok(ids));
        offset = finish;
    }
}

async fn added(l: &Lane, line: &str) -> String {
    let id = String::from_utf8(bytes(run(l, line).await)).unwrap();
    let (stamp, sequence) = id.split_once('-').unwrap();
    assert!(stamp.parse::<u64>().unwrap() > 0);
    sequence.parse::<u64>().unwrap();
    id
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn read() {
    let server = Redis::start().await;
    let l = server.lane().await;
    check(
        &l,
        &[
            ("XADD colors 1-0 r red b blue", bulk("1-0")),
            ("XADD colors 1-1 g green", bulk("1-1")),
            ("XADD names 2-0 f fern", bulk("2-0")),
            ("XADD names 2-1 f fig", bulk("2-1")),
        ],
    )
    .await;
    let first = entry("1-0", "r red b blue");
    let second = entry("1-1", "g green");
    let a = Array(vec![first.clone(), second.clone()]);
    let b = Array(vec![entry("2-0", "f fern"), entry("2-1", "f fig")]);
    let mut reader = Exclusive::new(&server).await;
    reader
        .expect(
            "XREAD STREAMS colors names absent 0 0 0",
            Array(vec![stream("colors", a.clone()), stream("names", b)]),
        )
        .await;
    reader
        .expect(
            "XREAD BLOCK 100 COUNT 1 STREAMS colors 0",
            Array(vec![stream("colors", Array(vec![first.clone()]))]),
        )
        .await;
    reader
        .expect("XREAD BLOCK 5 STREAMS colors 1-1", NullArray)
        .await;
    check(
        &l,
        &[
            ("XRANGE colors - +", a),
            ("XRANGE colors 1-1 +", Array(vec![second.clone()])),
            ("XRANGE colors - 1-0", Array(vec![first.clone()])),
            ("XRANGE colors - + COUNT 1", Array(vec![first.clone()])),
            ("XADD more 3-0 f alpha g beta h gamma", bulk("3-0")),
            (
                "XRANGE more - +",
                Array(vec![entry("3-0", "f alpha g beta h gamma")]),
            ),
        ],
    )
    .await;
    #[cfg(feature = "transport")]
    {
        let descending = Array(vec![second.clone(), first]);
        check(
            &l,
            &[
                ("XREVRANGE colors + -", descending.clone()),
                ("XREVRANGE colors 1-1 -", descending),
                ("XREVRANGE colors + 1-1", Array(vec![second.clone()])),
                ("XREVRANGE colors + - COUNT 1", Array(vec![second])),
            ],
        )
        .await;
    }
    fill(&l, "full", 0, 100).await;
    assert_eq!(run(&l, "XLEN full").await, Int(100));
    added(&l, "XADD full MAXLEN = 10 * k more").await;
    assert_eq!(run(&l, "XLEN full").await, Int(10));
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn add_options() {
    let server = Redis::start().await;
    let l = server.lane().await;
    check(
        &l,
        &[
            ("XADD s NOMKSTREAM * f v", Bulk(None)),
            ("EXISTS s", Int(0)),
        ],
    )
    .await;
    #[cfg(feature = "transport")]
    error_line(&l, "XINFO STREAM s", "ERR no such key").await;
    let mut all = Vec::new();
    for i in 0..10 {
        let fields = format!("index {i}");
        let id = added(&l, &format!("XADD s MAXLEN = 3 * {fields}")).await;
        all.push(entry(&id, &fields));
    }
    assert_eq!(run(&l, "XLEN s").await, Int(3));
    assert_eq!(run(&l, "XRANGE s - +").await, Array(all.split_off(7)));
    for (option, first, length) in [("MAXLEN = 4", "10-7", 4), ("MINID = 10-5", "10-5", 6)] {
        assert_eq!(run(&l, "DEL s").await, Int(1));
        fill(&l, "s", 0, 10).await;
        check(
            &l,
            &[
                (
                    &format!("XADD s NOMKSTREAM {option} 20-0 k data"),
                    bulk("20-0"),
                ),
                ("XLEN s", Int(length)),
                ("XRANGE s - + COUNT 1", entries(&[first])),
                ("XADD s 21-0 a 1 b 2 c 3", bulk("21-0")),
                ("XLEN s", Int(length + 1)),
                ("XRANGE s 21-0 +", Array(vec![entry("21-0", "a 1 b 2 c 3")])),
            ],
        )
        .await;
        #[cfg(feature = "transport")]
        {
            let info = run(&l, "XINFO STREAM s").await;
            assert_eq!(field(&info, "length"), &Int(length + 1));
            assert_eq!(field(&info, "first-entry"), &entry(first, "k data"));
            assert_eq!(field(&info, "last-entry"), &entry("21-0", "a 1 b 2 c 3"));
        }
    }
    check(
        &l,
        &[
            ("XADD s MAXLEN ~ 10 22-0 x t", bulk("22-0")),
            ("XADD s MAXLEN ~ 10 LIMIT 5 23-0 x t", bulk("23-0")),
        ],
    )
    .await;
    expect_error(&l, "XADD s MINID = 10-5 LIMIT 5 24-0 x t", "ERR").await;
    expect_error(&l, "XADD s 23-0 x duplicate", "ERR").await;
    server.close().unwrap();
}

#[cfg(feature = "transport")]
#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn trim_and_delete() {
    let server = Redis::start().await;
    let l = server.lane().await;
    fill(&l, "size", 0, 100).await;
    fill(&l, "ids", 1, 99).await;
    check(
        &l,
        &[
            ("XTRIM size MAXLEN = 50", Int(50)),
            ("XTRIM size MAXLEN = 10", Int(40)),
            ("XLEN size", Int(10)),
            ("XTRIM ids MINID = 10-26", Int(25)),
            ("XTRIM ids MINID = 10-76", Int(50)),
            ("XDEL size 10-90", Int(1)),
            ("XDEL ids 10-76 10-77 10-200", Int(2)),
            ("XDEL ids 10-76", Int(0)),
            ("XRANGE ids - + COUNT 1", entries(&["10-78"])),
        ],
    )
    .await;
    server.close().unwrap();
}
