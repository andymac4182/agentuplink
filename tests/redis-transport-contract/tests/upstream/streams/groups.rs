use super::*;

async fn only(l: &Lane, line: &str) -> Value {
    let mut results = array(run(l, line).await);
    assert_eq!(results.len(), 1);
    results.pop().unwrap()
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn metadata() {
    let server = Redis::start().await;
    let l = server.lane().await;
    error_line(&l, "XINFO STREAM missing", "ERR no such key").await;
    check(
        &l,
        &[
            ("XADD s 10-0 k data x extra", bulk("10-0")),
            ("XADD s 10-1 k next", bulk("10-1")),
        ],
    )
    .await;
    let info = run(&l, "XINFO STREAM s").await;
    assert_eq!(field(&info, "length"), &Int(2));
    assert_eq!(
        field(&info, "first-entry"),
        &entry("10-0", "k data x extra")
    );
    assert_eq!(field(&info, "last-entry"), &entry("10-1", "k next"));
    assert_eq!(field(&info, "last-generated-id"), &bulk("10-1"));
    assert_eq!(field(&info, "radix-tree-keys"), &Int(1));
    assert!(matches!(field(&info, "radix-tree-nodes"), Int(1..)));
    assert_eq!(run(&l, "XGROUP CREATE s g $").await, ok());
    let group = only(&l, "XINFO GROUPS s").await;
    assert_eq!(field(&group, "name"), &bulk("g"));
    assert_eq!(field(&group, "last-delivered-id"), &bulk("10-1"));
    assert_eq!(run(&l, "XINFO CONSUMERS s g").await, Array(vec![]));
    for added in [1, 0] {
        assert_eq!(run(&l, "XGROUP CREATECONSUMER s g a").await, Int(added));
        let consumer = only(&l, "XINFO CONSUMERS s g").await;
        assert_eq!(field(&consumer, "name"), &bulk("a"));
    }
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn deliver() {
    let server = Redis::start().await;
    let l = server.lane().await;
    assert_eq!(run(&l, "XGROUP CREATE s g 0 MKSTREAM").await, ok());
    let group = only(&l, "XINFO GROUPS s").await;
    assert_eq!(field(&group, "name"), &bulk("g"));
    assert_eq!(field(&group, "last-delivered-id"), &bulk("0-0"));
    assert_eq!(field(&group, "lag"), &Int(0));
    fill(&l, "s", 0, 2).await;
    assert_eq!(field(&only(&l, "XINFO GROUPS s").await, "lag"), &Int(2));
    check(
        &l,
        &[
            (
                "XPENDING s g",
                Array(vec![Int(0), Bulk(None), Bulk(None), NullArray]),
            ),
            (
                "XREADGROUP GROUP g a STREAMS s >",
                Array(vec![stream("s", entries(&["10-0", "10-1"]))]),
            ),
        ],
    )
    .await;
    assert_eq!(
        field(&only(&l, "XINFO CONSUMERS s g").await, "pending"),
        &Int(2)
    );
    check(
        &l,
        &[
            ("XACK s g 10-0", Int(1)),
            (
                "XREADGROUP GROUP g a STREAMS s 0",
                Array(vec![stream("s", entries(&["10-1"]))]),
            ),
        ],
    )
    .await;
    assert_eq!(
        field(&only(&l, "XINFO CONSUMERS s g").await, "pending"),
        &Int(1)
    );
    fill(&l, "s", 2, 2).await;
    check(
        &l,
        &[
            (
                "XREADGROUP GROUP g a STREAMS s >",
                Array(vec![stream("s", entries(&["10-2", "10-3"]))]),
            ),
            (
                "XPENDING s g",
                Array(vec![
                    Int(3),
                    bulk("10-1"),
                    bulk("10-3"),
                    Array(vec![list(&["a", "3"])]),
                ]),
            ),
        ],
    )
    .await;
    for request in ["XPENDING s g - + 10", "XPENDING s g - + 10 a"] {
        let pending = array(run(&l, request).await);
        assert_eq!(pending.len(), 3);
        for (idx, record) in pending.into_iter().enumerate() {
            let values = array(record);
            assert_eq!(values.len(), 4);
            assert_eq!(values[0], bulk(format!("10-{}", idx + 1)));
            assert_eq!(values[1], bulk("a"));
            assert!(matches!(values[2], Int(0..)));
            assert_eq!(values[3], Int(if idx == 0 { 2 } else { 1 }));
        }
    }
    check(
        &l,
        &[
            ("XGROUP DESTROY s g", Int(1)),
            ("XGROUP CREATE s g 0", ok()),
            (
                "XREADGROUP GROUP g b COUNT 2 STREAMS s >",
                Array(vec![stream("s", entries(&["10-0", "10-1"]))]),
            ),
            ("XGROUP DELCONSUMER s g b", Int(2)),
            ("XGROUP DESTROY s g", Int(1)),
            ("XGROUP DESTROY s g", Int(0)),
        ],
    )
    .await;
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn trimmed_pending() {
    let server = Redis::start().await;
    let l = server.lane().await;
    check(
        &l,
        &[
            ("XGROUP CREATE s g $ MKSTREAM", ok()),
            ("XADD s MAXLEN = 1 10-0 k data", bulk("10-0")),
            (
                "XREADGROUP GROUP g a STREAMS s >",
                Array(vec![stream("s", entries(&["10-0"]))]),
            ),
            ("XADD s MAXLEN = 1 10-1 k data", bulk("10-1")),
            (
                "XREADGROUP GROUP g a STREAMS s 0",
                Array(vec![stream(
                    "s",
                    Array(vec![Array(vec![bulk("10-0"), NullArray])]),
                )]),
            ),
        ],
    )
    .await;
    let mut reader = Exclusive::new(&server).await;
    reader
        .expect(
            "XREADGROUP GROUP g b BLOCK 100 COUNT 200 NOACK STREAMS s >",
            Array(vec![stream("s", entries(&["10-1"]))]),
        )
        .await;
    assert_eq!(run(&l, "XPENDING s g - + 10 b").await, Array(vec![]));
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn competing_readers() {
    let server = Redis::start().await;
    let l = server.lane().await;
    for key in ["p", "q", "r"] {
        assert_eq!(
            run(&l, &format!("XGROUP CREATE {key} g $ MKSTREAM")).await,
            ok()
        );
        fill(&l, key, 0, 3).await;
    }
    let readers = [
        server.lane().await,
        server.lane().await,
        server.lane().await,
    ];
    let read = |i: usize| {
        let reader = &readers[i];
        async move {
            let reply = run(
                reader,
                &format!("XREADGROUP GROUP g c{i} COUNT 1 STREAMS p q r > > >"),
            )
            .await;
            array(reply)
        }
    };
    let (a, b, c) = tokio::join!(read(0), read(1), read(2));
    for replies in [&a, &b, &c] {
        assert_eq!(replies.len(), 3);
    }
    for (index, key) in ["p", "q", "r"].into_iter().enumerate() {
        let mut ids = vec![];
        for replies in [&a, &b, &c] {
            let item = array(replies[index].clone());
            assert_eq!(item[0], bulk(key));
            let data = array(item[1].clone());
            assert_eq!(data.len(), 1);
            let row = array(data[0].clone());
            assert_eq!(row[1], list(&["k", "data"]));
            let id = String::from_utf8(bytes(row[0].clone())).unwrap();
            assert_eq!(run(&l, &format!("XACK {key} g {id}")).await, Int(1));
            ids.push(id);
        }
        ids.sort();
        assert_eq!(ids, ["10-0", "10-1", "10-2"]);
        assert_eq!(
            array(run(&l, &format!("XPENDING {key} g")).await)[0],
            Int(0)
        );
    }
    server.close().unwrap();
}
