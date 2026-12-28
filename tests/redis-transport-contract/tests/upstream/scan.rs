use super::*;
use std::collections::BTreeSet;

/// RESP2 returns a decimal bulk cursor and one array, including empty pages.
async fn scan(lane: &Lane, command: &str, flags: &str) -> Vec<Vec<u8>> {
    let mut cursor = 0u64;
    let mut found = vec![];
    let mut seen = BTreeSet::new();
    for _ in 0..4096 {
        assert!(seen.insert(cursor), "cursor repeated");
        let reply = run(lane, &format!("{command} {cursor} {flags}")).await;
        let [next, page]: [Value; 2] = array(reply).try_into().unwrap();
        cursor = std::str::from_utf8(&bytes(next)).unwrap().parse().unwrap();
        found.extend(array(page).into_iter().map(bytes));
        if cursor == 0 {
            return found;
        }
    }
    panic!("cursor did not return to zero")
}

async fn keys(lane: &Lane, prefix: &str, count: u32) -> Vec<Vec<u8>> {
    let names: Vec<_> = (0..count).map(|i| format!("{prefix}{i}")).collect();
    for chunk in names.chunks(100) {
        let lines: Vec<_> = chunk
            .iter()
            .map(|name| args(&format!("SET {name} value")))
            .collect();
        assert_eq!(
            pipeline(lane, &lines).await.unwrap(),
            vec![ok(); chunk.len()]
        );
    }
    let mut expected: Vec<_> = names.into_iter().map(String::into_bytes).collect();
    expected.sort();
    expected
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn options() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    for i in 0..20 {
        for prefix in ["yes", "no"] {
            assert_eq!(
                run(&lane, &format!("APPEND {prefix}/{i} {i}")).await,
                Int(if i < 10 { 1 } else { 2 })
            );
        }
    }
    let yes = scan(&lane, "SCAN", "MATCH yes/* COUNT 20").await;
    assert_eq!(yes.len(), 20);
    assert!(yes.iter().all(|k| k.starts_with(b"yes/")));
    assert_eq!(scan(&lane, "SCAN", "").await.len(), 40);
    assert_eq!(run(&lane, "HSET record a b").await, Int(1));
    assert_eq!(scan(&lane, "SCAN", "").await.len(), 41);
    assert_eq!(scan(&lane, "SCAN", "TYPE string").await.len(), 40);
    assert_eq!(scan(&lane, "SCAN", "TYPE hash").await, [b"record"]);
    assert!(scan(&lane, "SCAN", "COUNT 1 MATCH never*").await.is_empty());
    expect_error(&lane, "SCAN invalid", "ERR").await;
    expect_error(&lane, "SSCAN record 0", "WRONGTYPE").await;
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn values() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    check(
        &lane,
        &[
            ("SADD small 1 2 3", Int(3)),
            (
                "SSCAN small 0",
                Array(vec![bulk("0"), list(&["1", "2", "3"])]),
            ),
        ],
    )
    .await;
    for start in (0..1000).step_by(100) {
        let values = (start..start + 100)
            .map(|i| i.to_string())
            .collect::<Vec<_>>();
        assert_eq!(
            run(&lane, &format!("SADD big {}", values.join(" "))).await,
            Int(100)
        );
    }
    let mut seen: BTreeSet<_> = (0..1000).map(|v| v.to_string().into_bytes()).collect();
    for member in scan(&lane, "SSCAN big", "").await {
        assert!(seen.remove(&member));
    }
    assert!(seen.is_empty());
    for start in (0..3000).step_by(50) {
        let pairs = (start..start + 50)
            .map(|i| format!("field:{}:{i} {i}", i % 100))
            .collect::<Vec<_>>();
        assert_eq!(
            run(&lane, &format!("HSET all {}", pairs.join(" "))).await,
            Int(50)
        );
    }
    let page = scan(&lane, "HSCAN all", "MATCH field:0:* COUNT 10").await;
    assert_eq!(page.len(), 60);
    let mut expected: BTreeSet<_> = (0..3000)
        .step_by(100)
        .map(|i| {
            (
                format!("field:0:{i}").into_bytes(),
                i.to_string().into_bytes(),
            )
        })
        .collect();
    for pair in page.as_chunks::<2>().0 {
        assert!(expected.remove(&(pair[0].clone(), pair[1].clone())));
    }
    assert!(expected.is_empty());
    assert_eq!(run(&lane, "DEL all").await, Int(1));
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn key_bytes() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    let expected = keys(&lane, "key.", 1000).await;
    let invalid = b"\xf8\x80";
    assert_eq!(raw(&lane, &[b"SET", invalid, b"v"]).await, Ok(ok()));
    let mut matches = scan(&lane, "SCAN", "COUNT 1 MATCH key.*").await;
    matches.sort();
    assert_eq!(matches, expected);
    // The client returns bytes. A single failed caller-side conversion must
    // leave every other key observable, even across cursor boundaries.
    let (mut valid, bad): (Vec<_>, Vec<_>) = scan(&lane, "SCAN", "COUNT 1")
        .await
        .into_iter()
        .partition(|key| std::str::from_utf8(key).is_ok());
    assert_eq!(bad, [invalid]);
    valid.sort();
    assert_eq!(valid, expected);
    assert_eq!(raw(&lane, &[b"GET", invalid]).await, Ok(bulk("v")));
    server.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn custom_decoding() {
    let server = Redis::start().await;
    let lane = server.lane().await;
    let expected = keys(&lane, "case.", 100).await;
    let mut observed = scan(&lane, "SCAN", "").await;
    observed.sort();
    assert_eq!(observed, expected);
    assert_eq!(run(&lane, "RENAME case.50 other").await, ok());
    let (valid, rejected): (Vec<_>, Vec<_>) = scan(&lane, "SCAN", "")
        .await
        .into_iter()
        .partition(|k| k.starts_with(b"case."));
    assert_eq!(valid.len(), 99);
    assert_eq!(rejected, [b"other"]);
    server.close().unwrap();
}
