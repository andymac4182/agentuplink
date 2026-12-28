use super::*;

const CPU: &str = "by-cpu-time-us";
const NET: &str = "by-net-bytes";

async fn snapshot(l: &Lane) -> Value {
    let mut envelope = array(run(l, "HOTKEYS GET").await);
    assert_eq!(envelope.len(), 1);
    envelope.pop().unwrap()
}

async fn traffic(l: &Lane) {
    let operations = ["SET hit data", "SET another data", "SET last data"];
    assert_eq!(group(l, &operations).await, vec![ok(); 3]);
    assert_eq!(group(l, &["GET hit"; 50]).await, vec![bulk("data"); 50]);

    // A single tiny SET often accounts for zero microseconds and leaves no
    // CPU sample. Give three different candidates measurable work before
    // asking Redis to retain only two. Each value is data, zeroes, then x.
    for key in ["hit", "another", "last"] {
        assert_eq!(run(l, &format!("SETRANGE {key} 65535 x")).await, Int(65536));
        assert_eq!(run(l, &format!("BITCOUNT {key}")).await, Int(17));
    }
    assert_eq!(group(l, &["BITCOUNT hit"; 8]).await, vec![Int(17); 8]);
    assert_eq!(group(l, &["BITCOUNT another"; 4]).await, vec![Int(17); 4]);
    tokio::time::sleep(Duration::from_millis(5)).await;
}

fn metrics(report: &Value, cpu: bool, net: bool) {
    for (name, expected) in [(CPU, cpu), (NET, net)] {
        let entries = find_field(report, &bulk(name));
        assert_eq!(entries.is_some(), expected);
        if let Some(data) = entries {
            assert!(matches!(field(data, "hit"), Int(0..)));
        }
    }
    for (name, expected) in [
        ("total-cpu-time-user-ms", cpu),
        ("total-cpu-time-sys-ms", cpu),
        ("total-net-bytes", net),
        ("all-commands-all-slots-us", true),
        ("net-bytes-all-commands-all-slots", true),
    ] {
        let v = find_field(report, &bulk(name));
        assert_eq!(v.is_some(), expected);
        if let Some(value) = v {
            assert!(matches!(value, Int(0..)));
        }
    }
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn lifecycle() {
    let redis = Redis::start().await;
    let l = redis.lane().await;
    check(
        &l,
        &[
            ("HOTKEYS STOP", Bulk(None)),
            ("HOTKEYS RESET", ok()),
            ("HOTKEYS GET", Bulk(None)),
            ("HOTKEYS START METRICS 1 CPU", ok()),
        ],
    )
    .await;
    expect_error(&l, "HOTKEYS START METRICS 1 NET", "ERR").await;
    traffic(&l).await;
    let active = snapshot(&l).await;
    assert_eq!(field(&active, "tracking-active"), &Int(1));
    metrics(&active, true, false);
    expect_error(&l, "HOTKEYS RESET", "ERR").await;
    check(&l, &[("HOTKEYS STOP", ok()), ("HOTKEYS STOP", Bulk(None))]).await;
    let after = snapshot(&l).await;
    assert_eq!(field(&after, "tracking-active"), &Int(0));
    metrics(&after, true, false);
    assert_eq!(field(&after, CPU), field(&active, CPU));
    assert_eq!(run(&l, "HOTKEYS START METRICS 1 CPU").await, ok());
    let new = snapshot(&l).await;
    assert_eq!(field(&new, "tracking-active"), &Int(1));
    assert_eq!(field(&new, CPU), &Array(vec![]));
    assert!(find_field(&new, &bulk(NET)).is_none());
    check(
        &l,
        &[
            ("HOTKEYS STOP", ok()),
            ("HOTKEYS RESET", ok()),
            ("HOTKEYS GET", Bulk(None)),
        ],
    )
    .await;
    redis.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn selection() {
    let redis = Redis::start().await;
    let l = redis.lane().await;
    for (options, cpu, net) in [
        ("1 CPU DURATION 60", true, false),
        ("1 NET", false, true),
        ("2 CPU NET DURATION 60", true, true),
    ] {
        assert_eq!(
            run(&l, &format!("HOTKEYS START METRICS {options}")).await,
            ok()
        );
        traffic(&l).await;
        let current = snapshot(&l).await;
        assert_eq!(
            field(&current, "selected-slots"),
            &Array(vec![Array(vec![Int(0), Int(16383)])])
        );
        assert_eq!(field(&current, "tracking-active"), &Int(1));
        assert_eq!(field(&current, "sample-ratio"), &Int(1));
        assert!(matches!(
            field(&current, "collection-start-time-unix-ms"),
            Int(1..)
        ));
        assert!(matches!(
            field(&current, "collection-duration-ms"),
            Int(1..)
        ));
        metrics(&current, cpu, net);
        assert_eq!(run(&l, "HOTKEYS STOP").await, ok());
        let saved = snapshot(&l).await;
        assert_eq!(field(&saved, "tracking-active"), &Int(0));
        metrics(&saved, cpu, net);
    }
    redis.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn options() {
    let redis = Redis::start().await;
    let l = redis.lane().await;
    for n in [0, 65] {
        error_line(
            &l,
            &format!("HOTKEYS START METRICS 1 CPU COUNT {n}"),
            "ERR COUNT must be between 1 and 64",
        )
        .await;
    }
    for slots in ["1 100", "3 0 100 200"] {
        error_line(
            &l,
            &format!("HOTKEYS START METRICS 1 CPU SLOTS {slots}"),
            "ERR SLOTS parameter cannot be used in non-cluster mode",
        )
        .await;
        assert_eq!(run(&l, "HOTKEYS GET").await, Bulk(None));
    }
    for (options, sample) in [
        ("1 CPU COUNT 1", 1),
        ("1 CPU COUNT 64", 1),
        ("1 CPU COUNT 50", 1),
        ("1 CPU SAMPLE 100", 100),
        ("1 CPU SAMPLE 1000", 1000),
        ("2 CPU NET COUNT 50 DURATION 120 SAMPLE 500", 500),
    ] {
        assert_eq!(
            run(&l, &format!("HOTKEYS START METRICS {options}")).await,
            ok()
        );
        let record = snapshot(&l).await;
        assert_eq!(field(&record, "tracking-active"), &Int(1));
        assert_eq!(field(&record, "sample-ratio"), &Int(sample));
        assert_eq!(run(&l, "HOTKEYS STOP").await, ok());
    }
    redis.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn automatic_stop() {
    let redis = Redis::start().await;
    let l = redis.lane().await;
    assert_eq!(
        run(&l, "HOTKEYS START METRICS 1 CPU COUNT 2 DURATION 1").await,
        ok()
    );
    traffic(&l).await;
    let active = snapshot(&l).await;
    assert_eq!(field(&active, "tracking-active"), &Int(1));
    let Array(ranked) = field(&active, CPU) else {
        panic!("expected a CPU ranking");
    };
    let [first, Int(1..), second, Int(1..)] = ranked.as_slice() else {
        panic!("expected exactly two key and positive CPU time pairs");
    };
    assert_ne!(first, second);
    let candidates = [bulk("hit"), bulk("another"), bulk("last")];
    assert!(candidates.contains(first) && candidates.contains(second));
    tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            let report = snapshot(&l).await;
            if field(&report, "tracking-active") == &Int(0) {
                assert_eq!(field(&report, CPU), field(&active, CPU));
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .unwrap();
    redis.close().unwrap();
}

#[tokio::test]
#[ignore = "requires disposable redis-server"]
async fn selected_slot() {
    let redis = Redis::single_node().await;
    let l = redis.lane().await;
    assert!(bytes(run(&l, "CLUSTER INFO").await).starts_with(b"cluster_state:ok\r\n"));
    let Int(slot) = run(&l, "CLUSTER KEYSLOT hit").await else {
        panic!("missing slot")
    };
    assert_eq!(
        run(
            &l,
            &format!("HOTKEYS START METRICS 2 CPU NET SLOTS 1 {slot}")
        )
        .await,
        ok()
    );
    traffic(&l).await;
    let record = snapshot(&l).await;
    assert_eq!(field(&record, "tracking-active"), &Int(1));
    assert_eq!(
        field(&record, "selected-slots"),
        &Array(vec![Array(vec![Int(slot)])])
    );
    for key in [
        "all-commands-selected-slots-us",
        "net-bytes-all-commands-selected-slots",
    ] {
        assert!(matches!(field(&record, key), Int(0..)));
    }
    metrics(&record, true, true);
    assert_eq!(run(&l, "HOTKEYS STOP").await, ok());
    redis.close().unwrap();
}
