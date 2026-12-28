use super::*;

fn bits(outcomes: &[i64]) -> Value {
    Array(outcomes.iter().copied().map(Int).collect())
}

#[tokio::test]
#[ignore = "requires disposable redis-server and trusted local modules"]
async fn membership() {
    let server = Redis::modules(&["redisbloom"]).await;
    let l = server.lane().await;
    check(
        &l,
        &[
            ("BF.CARD f", Int(0)),
            ("TYPE f", Simple(b"none".to_vec())),
            ("BF.EXISTS f red", Int(0)),
            ("BF.MEXISTS f red green blue", bits(&[0, 0, 0])),
        ],
    )
    .await;
    for query in ["BF.INFO f", "BF.INFO f ITEMS"] {
        error_line(&l, query, "ERR not found").await;
    }
    for (item, added, count, answers) in [
        ("red", 1, 1, [1, 0, 0]),
        ("green", 1, 2, [1, 1, 0]),
        ("red", 0, 2, [1, 1, 0]),
    ] {
        check(
            &l,
            &[
                (&format!("BF.ADD f {item}"), Int(added)),
                ("BF.CARD f", Int(count)),
                ("TYPE f", Simple(b"MBbloom--".to_vec())),
                ("BF.INFO f ITEMS", bits(&[count])),
                ("BF.MEXISTS f red green blue", bits(&answers)),
            ],
        )
        .await;
        let info = run(&l, "BF.INFO f").await;
        let label = Simple(b"Number of items inserted".to_vec());
        assert_eq!(find_field(&info, &label), Some(&Int(count)));
        for (name, want) in ["red", "green", "blue"].into_iter().zip(answers) {
            assert_eq!(run(&l, &format!("BF.EXISTS f {name}")).await, Int(want));
        }
    }
    assert_eq!(run(&l, "SET text keep").await, ok());
    for command in [
        "BF.ADD text red",
        "BF.CARD text",
        "BF.INFO text",
        "BF.INFO text ITEMS",
        "BF.RESERVE text 0.01 32",
    ] {
        expect_error(&l, command, "WRONGTYPE").await;
    }
    check(
        &l,
        &[
            ("BF.EXISTS text red", Int(0)),
            ("BF.MEXISTS text red green blue", bits(&[0, 0, 0])),
            ("GET text", bulk("keep")),
        ],
    )
    .await;
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server and trusted local modules"]
async fn insert() {
    let server = Redis::modules(&["redisbloom"]).await;
    let l = server.lane().await;
    check(
        &l,
        &[
            ("BF.MADD f red red green", bits(&[1, 0, 1])),
            ("BF.MEXISTS f red green", bits(&[1, 1])),
            ("BF.INSERT f ITEMS green blue", bits(&[0, 1])),
            ("BF.MEXISTS f red green blue", bits(&[1, 1, 1])),
            ("BF.RESERVE small 0.01 32", ok()),
            ("BF.INFO small CAPACITY", bits(&[32])),
            ("BF.RESERVE grow 0.01 32 EXPANSION 7", ok()),
            ("BF.INFO grow CAPACITY", bits(&[32])),
            ("BF.INFO grow EXPANSION", bits(&[7])),
            (
                "BF.INSERT fixed CAPACITY 2 NONSCALING ITEMS red green",
                bits(&[1, 1]),
            ),
        ],
    )
    .await;
    error_line(&l, "BF.RESERVE grow 0.01 32", "ERR item exists").await;
    error_line(&l, "BF.INSERT absent NOCREATE ITEMS red", "ERR not found").await;
    // A non-scaling filter reports the failure inside an array, not as
    // a top-level error. Check the complete error through the raw reply.
    let result =
        l.0.run(request(&[args("BF.MADD fixed blue")]), end())
            .await
            .unwrap();
    let transport::Value::Array(mut items) = result.value() else {
        panic!("expected item replies")
    };
    let Some(transport::Value::Error(line)) = items.next() else {
        panic!("expected rejection")
    };
    assert_eq!(line.text(), b"ERR non scaling filter is full");
    assert!(items.next().is_none());
    assert_eq!(
        run(&l, "BF.MEXISTS fixed red green blue").await,
        bits(&[1, 1, 0])
    );
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server and trusted local modules"]
async fn dump() {
    let server = Redis::modules(&["redisbloom"]).await;
    let l = server.lane().await;
    assert_eq!(
        run(
            &l,
            "BF.INSERT source CAPACITY 32 ERROR 0.0001 EXPANSION 7 ITEMS red green"
        )
        .await,
        bits(&[1, 1])
    );
    let before = run(&l, "BF.INFO source").await;
    let mut cursor = 0;
    let mut chunks = Vec::new();
    loop {
        let mut chunk = array(run(&l, &format!("BF.SCANDUMP source {cursor}")).await);
        assert_eq!(chunk.len(), 2);
        let bytes = bytes(chunk.pop().unwrap());
        let Int(next) = chunk[0] else {
            panic!("missing cursor")
        };
        if next == 0 {
            assert!(bytes.is_empty());
            break;
        }
        assert!(next > cursor);
        assert!(chunks.len() < 16);
        assert!(!bytes.is_empty());
        chunks.push((next, bytes));
        cursor = next;
    }
    assert!(chunks.len() >= 2);
    assert_eq!(run(&l, "DEL source").await, Int(1));
    for key in ["dest", "source"] {
        for (position, chunk) in &chunks {
            assert_eq!(
                raw(
                    &l,
                    &[
                        b"BF.LOADCHUNK",
                        key.as_bytes(),
                        position.to_string().as_bytes(),
                        chunk
                    ]
                )
                .await,
                Ok(ok())
            );
        }
        assert_eq!(run(&l, &format!("BF.INFO {key}")).await, before);
        assert_eq!(
            run(&l, &format!("BF.MEXISTS {key} red green")).await,
            bits(&[1, 1])
        );
        assert_eq!(run(&l, &format!("DEL {key}")).await, Int(1));
    }
    server.close().unwrap();
}

#[tokio::test(start_paused = true)]
async fn untyped() {
    // Shape checks only. The clients have no BF.INFO coercion or typed dump
    // validation and must not silently drop, invent or convert any field.
    for v in [
        Simple(b"invalid".to_vec()),
        Array(vec![]),
        bits(&[7, 3]),
        Array(vec![ok()]),
        bits(&[7]),
        Int(7),
        Simple(b"7.125".to_vec()),
        Bulk(None),
        Array(vec![ok(), bulk("body")]),
        Array(vec![Int(7), ok()]),
        Array(vec![Int(7), bulk("body"), ok()]),
        Array(vec![Int(7), bulk("body")]),
    ] {
        types::compare(v).await;
    }
}
