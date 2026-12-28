use super::*;

#[cfg(feature = "transport")]
#[tokio::test(start_paused = true)]
async fn status_shapes() {
    use tokio::io::{AsyncWriteExt, duplex};
    let (io, mut peer) = duplex(512);
    let lane = open(io);
    // These are scripted application-level inconsistencies. Transport has
    // no status enum, so it must preserve the unexpected slot unchanged.
    for (line, reply, expected) in [
        (
            "XACKDEL s g IDS 3 1-0 2-0 3-0",
            b"*3\r\n:-1\r\n:3\r\n:2\r\n".as_slice(),
            Array(vec![Int(-1), Int(3), Int(2)]),
        ),
        (
            "XDELEX s IDS 3 1-0 2-0 3-0",
            b"*3\r\n:1\r\n$-1\r\n:-1\r\n",
            Array(vec![Int(1), Bulk(None), Int(-1)]),
        ),
        ("PING", b"+PONG\r\n", Simple(b"PONG".to_vec())),
    ] {
        let mut request = Vec::new();
        wire::encode(&Array(args(line).iter().map(bulk).collect()), &mut request);
        let (answer, ()) = tokio::join!(command(&lane, line), async {
            wire::receive(&mut peer, &request).await;
            peer.write_all(reply).await.unwrap();
        });
        assert_eq!(answer, Ok(expected));
    }
}

#[cfg(feature = "transport")]
async fn fixture_command(server: &Redis, line: &str, want: Value) {
    assert_eq!(run(&server.lane().await, line).await, want);
}

// Prepare and inspect pending references independently when testing Twin's
// XADD. This control socket cannot grant Twin any consumer group operations.
#[cfg(not(feature = "transport"))]
async fn fixture_command(server: &Redis, line: &str, want: Value) {
    server.control().await.check(line, want).await;
}

async fn policy(append: bool, which: &str) {
    let server = Redis::start().await;
    let l = server.lane().await;
    fill(&l, "s", 0, 3).await;
    fixture_command(&server, "XGROUP CREATE s g 0", ok()).await;
    let original = ["10-0", "10-1", "10-2"];
    fixture_command(
        &server,
        "XREADGROUP GROUP g a STREAMS s >",
        Array(vec![stream("s", entries(&original))]),
    )
    .await;
    let hold = which == "ACKED";
    if append {
        assert_eq!(
            run(&l, &format!("XADD s {which} MAXLEN = 3 10-3 k data")).await,
            bulk("10-3")
        );
    } else {
        assert_eq!(
            run(&l, &format!("XTRIM s MAXLEN = 2 {which}")).await,
            Int(i64::from(!hold))
        );
    }
    let mut retained = original[usize::from(!hold)..].to_vec();
    if append {
        retained.push("10-3");
    }
    assert_eq!(run(&l, "XLEN s").await, Int(retained.len() as i64));
    assert_eq!(run(&l, "XRANGE s - +").await, entries(&retained));
    let expected = if which == "DELREF" {
        entries(&original[1..])
    } else if which == "KEEPREF" {
        Array(vec![
            Array(vec![bulk("10-0"), NullArray]),
            entry("10-1", "k data"),
            entry("10-2", "k data"),
        ])
    } else {
        entries(&original)
    };
    fixture_command(
        &server,
        "XREADGROUP GROUP g a STREAMS s 0",
        Array(vec![stream("s", expected)]),
    )
    .await;
    #[cfg(feature = "transport")]
    {
        let info = run(&l, "XINFO STREAM s").await;
        assert_eq!(field(&info, "first-entry"), &entry(retained[0], "k data"));
        assert_eq!(
            field(&info, "last-generated-id"),
            &bulk(retained.last().unwrap())
        );
        let pending = array(run(&l, "XPENDING s g - + 10 a").await);
        let ids = &original[usize::from(which == "DELREF")..];
        assert_eq!(pending.len(), ids.len());
        for (row, id) in pending.into_iter().zip(ids) {
            assert_eq!(array(row)[0], bulk(id));
        }
    }
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn on_add() {
    for which in ["KEEPREF", "DELREF", "ACKED"] {
        policy(true, which).await;
    }
}

#[cfg(feature = "transport")]
#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn on_trim() {
    for which in ["KEEPREF", "DELREF", "ACKED"] {
        policy(false, which).await;
    }
}

#[cfg(feature = "transport")]
fn statuses(codes: &[i64]) -> Value {
    Array(codes.iter().copied().map(Int).collect())
}

#[cfg(feature = "transport")]
async fn state(l: &Lane, length: i64, pending: i64, other: Option<i64>) {
    assert_eq!(run(l, "XLEN s").await, Int(length));
    assert_eq!(array(run(l, "XPENDING s g").await)[0], Int(pending));
    if let Some(n) = other {
        assert_eq!(array(run(l, "XPENDING s h").await)[0], Int(n));
    }
}

#[cfg(feature = "transport")]
#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn delete() {
    let server = Redis::start().await;
    let l = server.lane().await;
    fill(&l, "s", 0, 3).await;
    check(
        &l,
        &[
            ("XGROUP CREATE s g 0", ok()),
            (
                "XREADGROUP GROUP g a COUNT 1 STREAMS s >",
                Array(vec![stream("s", entries(&["10-0"]))]),
            ),
            (
                "XREADGROUP GROUP g b COUNT 1 STREAMS s >",
                Array(vec![stream("s", entries(&["10-1"]))]),
            ),
            ("XDELEX s ACKED IDS 1 10-0", statuses(&[2])),
        ],
    )
    .await;
    state(&l, 3, 2, None).await;
    check(
        &l,
        &[
            ("XACK s g 10-0", Int(1)),
            ("XDELEX s ACKED IDS 1 10-0", statuses(&[1])),
        ],
    )
    .await;
    state(&l, 2, 1, None).await;
    check(
        &l,
        &[
            ("XDELEX s KEEPREF IDS 1 10-1", statuses(&[1])),
            ("XDELEX s ACKED IDS 1 10-1", statuses(&[2])),
            ("XRANGE s - +", entries(&["10-2"])),
        ],
    )
    .await;
    state(&l, 1, 1, None).await;
    fill(&l, "s", 3, 1).await;
    assert_eq!(run(&l, "XDELEX s ACKED IDS 1 10-3").await, statuses(&[2]));
    state(&l, 2, 1, None).await;
    assert_eq!(run(&l, "XDELEX s DELREF IDS 1 10-3").await, statuses(&[1]));
    state(&l, 1, 1, None).await;
    assert_eq!(
        run(&l, "XREADGROUP GROUP g c STREAMS s >").await,
        Array(vec![stream("s", entries(&["10-2"]))])
    );
    state(&l, 1, 2, None).await;
    assert_eq!(run(&l, "XDELEX s DELREF IDS 1 10-1").await, statuses(&[-1]));
    state(&l, 1, 1, None).await;
    assert_eq!(run(&l, "XDELEX s DELREF IDS 1 10-2").await, statuses(&[1]));
    state(&l, 0, 0, None).await;
    fill(&l, "s", 4, 2).await;
    check(
        &l,
        &[
            (
                "XDELEX s DELREF IDS 3 10-4 10-5 99-0",
                statuses(&[1, 1, -1]),
            ),
            ("XDELEX s DELREF IDS 1 99-0", statuses(&[-1])),
        ],
    )
    .await;
    error_line(
        &l,
        "XDELEX s DELREF IDS 1 invalid-0",
        "ERR Invalid stream ID specified as stream command argument",
    )
    .await;
    server.close().unwrap();
}

#[cfg(feature = "transport")]
#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn acknowledge_and_delete() {
    let server = Redis::start().await;
    let l = server.lane().await;
    fill(&l, "s", 0, 3).await;
    assert_eq!(run(&l, "XGROUP CREATE s g 0").await, ok());
    for i in 0..3 {
        let id = format!("10-{i}");
        assert_eq!(
            run(&l, &format!("XREADGROUP GROUP g c{i} COUNT 1 STREAMS s >")).await,
            Array(vec![stream("s", entries(&[&id]))])
        );
    }
    state(&l, 3, 3, None).await;
    for (i, policy) in ["KEEPREF", "DELREF", "ACKED"].iter().enumerate() {
        assert_eq!(
            run(&l, &format!("XACKDEL s g {policy} IDS 1 10-{i}")).await,
            statuses(&[1])
        );
        let remaining = 2 - i as i64;
        state(&l, remaining, remaining, None).await;
    }
    fill(&l, "s", 3, 1).await;
    check(
        &l,
        &[
            ("XGROUP CREATE s h 0", ok()),
            ("XACKDEL s g ACKED IDS 1 10-3", statuses(&[-1])),
        ],
    )
    .await;
    for name in ["g", "h"] {
        assert_eq!(
            run(&l, &format!("XREADGROUP GROUP {name} reader STREAMS s >")).await,
            Array(vec![stream("s", entries(&["10-3"]))])
        );
    }
    state(&l, 1, 1, Some(1)).await;
    assert_eq!(
        run(&l, "XACKDEL s g KEEPREF IDS 1 10-3").await,
        statuses(&[1])
    );
    state(&l, 0, 0, Some(1)).await;
    assert_eq!(
        run(&l, "XACKDEL s h DELREF IDS 1 10-3").await,
        statuses(&[1])
    );
    state(&l, 0, 0, Some(0)).await;
    for (i, policy) in [(4, "DELREF"), (6, "ACKED")] {
        fill(&l, "s", i, 2).await;
        let ids = format!("10-{i} 10-{}", i + 1);
        for name in ["g", "h"] {
            assert_eq!(
                run(&l, &format!("XREADGROUP GROUP {name} reader STREAMS s >")).await,
                Array(vec![stream(
                    "s",
                    entries(&ids.split_whitespace().collect::<Vec<_>>())
                )])
            );
        }
        state(&l, 2, 2, Some(2)).await;
        let first = format!("XACKDEL s g {policy} IDS 2 {ids}");
        if policy == "DELREF" {
            assert_eq!(run(&l, &first).await, statuses(&[1, 1]));
            state(&l, 0, 0, Some(0)).await;
            assert_eq!(run(&l, &first).await, statuses(&[-1, -1]));
        } else {
            assert_eq!(run(&l, &first).await, statuses(&[2, 2]));
            state(&l, 2, 0, Some(2)).await;
            assert_eq!(
                run(&l, &format!("XACKDEL s h ACKED IDS 2 {ids}")).await,
                statuses(&[1, 1])
            );
        }
        state(&l, 0, 0, Some(0)).await;
    }
    assert_eq!(
        run(&l, "XACKDEL s g DELREF IDS 1 99-0").await,
        statuses(&[-1])
    );
    error_line(
        &l,
        "XACKDEL s g DELREF IDS 1 invalid-0",
        "ERR Invalid stream ID specified as stream command argument",
    )
    .await;
    server.close().unwrap();
}
