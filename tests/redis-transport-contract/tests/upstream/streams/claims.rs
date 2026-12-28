use super::*;

pub(super) async fn initial(l: &Lane, key: &str, n: u32) {
    assert_eq!(
        run(l, &format!("XGROUP CREATE {key} g 0 MKSTREAM")).await,
        ok()
    );
    fill(l, key, 0, n).await;
    let result = Array(
        (0..n)
            .map(|i| entry(&format!("10-{i}"), "k data"))
            .collect(),
    );
    let expected = Array(vec![stream(key, result)]);
    assert_eq!(
        run(l, &format!("XREADGROUP GROUP g a STREAMS {key} >")).await,
        expected
    );
    let pending = array(run(l, &format!("XPENDING {key} g")).await);
    assert_eq!(pending[0], Int(i64::from(n)));
    assert_eq!(pending[3], Array(vec![list(&["a", &n.to_string()])]));
}

async fn idle() {
    tokio::time::sleep(Duration::from_millis(10)).await;
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn auto() {
    let server = Redis::start().await;
    let l = server.lane().await;
    initial(&l, "s", 10).await;
    idle().await;
    check(
        &l,
        &[
            (
                "XAUTOCLAIM s g b 4 10-0 COUNT 2",
                Array(vec![
                    bulk("10-2"),
                    entries(&["10-0", "10-1"]),
                    Array(vec![]),
                ]),
            ),
            (
                "XAUTOCLAIM s g b 0 11-0",
                Array(vec![bulk("0-0"), Array(vec![]), Array(vec![])]),
            ),
        ],
    )
    .await;
    idle().await;
    assert_eq!(
        run(&l, "XAUTOCLAIM s g c 4 10-0 COUNT 5 JUSTID").await,
        Array(vec![
            bulk("10-5"),
            list(&["10-0", "10-1", "10-2", "10-3", "10-4"]),
            Array(vec![])
        ])
    );
    assert_eq!(run(&l, "XDEL s 10-0 10-1").await, Int(2));
    idle().await;
    assert_eq!(
        run(&l, "XAUTOCLAIM s g d 1 10-0 COUNT 4").await,
        Array(vec![
            bulk("10-4"),
            entries(&["10-2", "10-3"]),
            list(&["10-0", "10-1"])
        ])
    );
    assert_eq!(run(&l, "XDEL s 10-2 10-3").await, Int(2));
    idle().await;
    assert_eq!(
        run(&l, "XAUTOCLAIM s g e 1 10-2 COUNT 4 JUSTID").await,
        Array(vec![
            bulk("10-6"),
            list(&["10-4", "10-5"]),
            list(&["10-2", "10-3"])
        ])
    );
    assert_eq!(array(run(&l, "XPENDING s g").await)[0], Int(6));
    server.close().unwrap();
}

#[tokio::test(start_paused = true)]
async fn legacy() {
    use tokio::io::{AsyncWriteExt, duplex};
    let (io, mut peer) = duplex(4096);
    let l = open(io);
    // Redis 6 did not send a third deleted-ID list. A short, structurally
    // valid array remains a short array for the application to validate.
    for (suffix, result) in [
        ("", vec![bulk("10-4"), entries(&["10-2", "10-3"])]),
        (" JUSTID", vec![bulk("10-4"), list(&["10-2", "10-3"])]),
        (
            "",
            vec![
                bulk("10-4"),
                Array(vec![
                    Bulk(None),
                    Bulk(None),
                    entry("10-2", "k data"),
                    entry("10-3", "k data"),
                ]),
            ],
        ),
        (
            " JUSTID",
            vec![bulk("10-4"), list(&["10-0", "10-1", "10-2", "10-3"])],
        ),
        ("", vec![bulk("10-4")]),
    ] {
        let line = format!("XAUTOCLAIM s g b 1 10-0 COUNT 4{suffix}");
        let mut request = Vec::new();
        wire::encode(&Array(args(&line).iter().map(bulk).collect()), &mut request);
        let expected = Array(result);
        let mut data = Vec::new();
        wire::encode(&expected, &mut data);
        let (reply, ()) = tokio::join!(run(&l, &line), async {
            wire::receive(&mut peer, &request).await;
            peer.write_all(&data).await.unwrap();
        });
        assert_eq!(reply, expected);
    }
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn transfer() {
    let server = Redis::start().await;
    let l = server.lane().await;
    initial(&l, "s", 10).await;
    for (owner, option) in [("b", ""), ("c", " FORCE")] {
        idle().await;
        assert_eq!(
            run(&l, &format!("XCLAIM s g {owner} 4 10-0{option}")).await,
            entries(&["10-0"])
        );
        let owners = Array(vec![list(&["a", "9"]), list(&[owner, "1"])]);
        assert_eq!(array(run(&l, "XPENDING s g").await)[3], owners);
    }
    idle().await;
    let ids = "10-0 10-1 10-2 10-3 10-4 10-5 10-6 10-7 10-8 10-9";
    assert_eq!(
        run(&l, &format!("XCLAIM s g d 4 {ids} FORCE JUSTID")).await,
        list(&ids.split_whitespace().collect::<Vec<_>>())
    );
    assert_eq!(
        run(
            &l,
            "XCLAIM s g e 0 10-0 IDLE 50 TIME 500 RETRYCOUNT 3 FORCE JUSTID"
        )
        .await,
        list(&["10-0"])
    );
    let row = array(run(&l, "XPENDING s g 10-0 10-0 1").await);
    assert!(
        matches!(&row[..], [Array(values)] if matches!(&values[..],[id,name,Int(50..),Int(3)] if *id==bulk("10-0") && *name==bulk("e")))
    );
    assert_eq!(
        run(&l, "XCLAIM s g f 0 10-0 RETRYCOUNT 2 FORCE").await,
        entries(&["10-0"])
    );
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn last_id() {
    let server = Redis::start().await;
    let l = server.lane().await;
    assert_eq!(run(&l, "XGROUP CREATE s g $ MKSTREAM").await, ok());
    fill(&l, "s", 0, 10).await;
    for (query, count) in [
        ("XREAD STREAMS s 0", 10),
        ("XREADGROUP GROUP g a COUNT 6 STREAMS s >", 6),
    ] {
        let values = Array(
            (0..count)
                .map(|i| entry(&format!("10-{i}"), "k data"))
                .collect(),
        );
        assert_eq!(run(&l, query).await, Array(vec![stream("s", values)]));
    }
    for (cmd, last) in [
        ("", "10-5"),
        ("XCLAIM s g b 4 10-5 JUSTID LASTID 10-3", "10-5"),
        ("XCLAIM s g a 4 10-5 JUSTID LASTID 10-8", "10-8"),
    ] {
        if !cmd.is_empty() {
            idle().await;
            assert_eq!(run(&l, cmd).await, list(&["10-5"]));
        }
        let groups = array(run(&l, "XINFO GROUPS s").await);
        assert_eq!(field(&groups[0], "last-delivered-id"), &bulk(last));
    }
    server.close().unwrap();
}

fn claimed(key_and_rows: Value, key: &str, previous: usize, count: usize) {
    let parts = array(key_and_rows);
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0], bulk(key));
    let Array(rows) = &parts[1] else {
        panic!("expected entries")
    };
    assert_eq!(rows.len(), count);
    for (i, item) in rows.iter().enumerate() {
        let Array(values) = item else {
            panic!("missing claimed entry")
        };
        assert_eq!(values.len(), 4);
        assert_eq!(values[0], bulk(format!("10-{i}")));
        assert_eq!(values[1], list(&["k", "data"]));
        if i < previous {
            assert!(matches!(values[2], Int(5..)));
            assert!(matches!(values[3], Int(1..)));
        } else {
            assert_eq!(&values[2..], &[Int(0), Int(0)]);
        }
    }
}

async fn pending(l: &Lane, key: &str, a: usize, b: usize) {
    let rows = array(run(l, &format!("XPENDING {key} g - + 30")).await);
    assert_eq!(rows.len(), a + b);
    for (owner, count) in [("a", a), ("b", b)] {
        let selected: Vec<_> = rows
            .iter()
            .filter(|v| matches!(v,Array(row) if row[1]==bulk(owner)))
            .cloned()
            .collect();
        assert_eq!(selected.len(), count);
        // Idle times tick between calls. Compare stable IDs instead.
        let by_owner = array(run(l, &format!("XPENDING {key} g - + 30 {owner}")).await);
        assert_eq!(by_owner.len(), count);
        for (one, two) in selected.into_iter().zip(by_owner) {
            assert_eq!(array(one)[..2], array(two)[..2]);
        }
    }
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn mixed() {
    let server = Redis::start().await;
    let l = server.lane().await;
    initial(&l, "limited", 10).await;
    initial(&l, "s", 2).await;
    idle().await;
    let mut one = array(run(&l, "XREADGROUP GROUP g b COUNT 5 CLAIM 5 STREAMS limited >").await);
    assert_eq!(one.len(), 1);
    claimed(one.pop().unwrap(), "limited", 5, 5);
    pending(&l, "limited", 5, 5).await;
    fill(&l, "s", 2, 20).await;
    let mut mix = array(run(&l, "XREADGROUP GROUP g b CLAIM 5 COUNT 10 STREAMS s >").await);
    assert_eq!(mix.len(), 1);
    claimed(mix.pop().unwrap(), "s", 2, 10);
    pending(&l, "s", 0, 10).await;
    idle().await;
    let mut rest = array(run(&l, "XREADGROUP GROUP g a CLAIM 5 STREAMS s >").await);
    assert_eq!(rest.len(), 1);
    claimed(rest.pop().unwrap(), "s", 10, 22);
    pending(&l, "s", 22, 0).await;
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn several() {
    let server = Redis::start().await;
    let l = server.lane().await;
    for key in ["p", "q", "r"] {
        assert_eq!(
            run(&l, &format!("XGROUP CREATE {key} g $ MKSTREAM")).await,
            ok()
        );
        fill(&l, key, 0, 5).await;
    }
    let first = array(run(&l, "XREADGROUP GROUP g a COUNT 15 STREAMS p q r > > >").await);
    assert_eq!(first.len(), 3);
    idle().await;
    let second = array(run(&l, "XREADGROUP GROUP g b CLAIM 5 STREAMS p q r > > >").await);
    assert_eq!(second.len(), 3);
    for (pair, key) in second.into_iter().zip(["p", "q", "r"]) {
        claimed(pair, key, 5, 5);
        pending(&l, key, 0, 5).await;
    }
    server.close().unwrap();
}
