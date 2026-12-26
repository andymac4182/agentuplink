//! The store against a real Redis named by `TUNNEL_CATALOG_REDIS_URL`.
//! Every test uses a namespace of its own.

use chrono::{DateTime, Duration, SubsecRound, Utc};
use tunnel_public::{
    Store, StoreTls,
    store::{HeldRequest, HoldOutcome},
};
use uuid::Uuid;

async fn store() -> Store {
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL")
        .expect("store tests require TUNNEL_CATALOG_REDIS_URL");
    let namespace = format!("test-{}", Uuid::new_v4().simple());
    Store::connect(&url, &namespace, StoreTls::default())
        .await
        .expect("connect")
}

fn now() -> DateTime<Utc> {
    Utc::now().trunc_subsecs(3)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_token_id_is_consumed_once_and_rates_are_counted() {
    let store = store().await;
    let at = now().timestamp();
    let tries = [(); 8].map(|()| {
        let store = store.clone();
        tokio::spawn(async move { store.consume("dpop", "jti", at + 60, at).await.unwrap() })
    });
    let mut won = 0;
    for attempt in tries {
        won += usize::from(attempt.await.unwrap());
    }
    assert_eq!(won, 1);
    assert!(store.consume("other", "jti", at + 60, at).await.unwrap());
    for expected in [true, true, false] {
        assert_eq!(
            store.within_rate("test", "one", 2, 60).await.unwrap(),
            expected
        );
    }
    assert!(store.within_rate("test", "two", 2, 60).await.unwrap());
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn held_webhooks_leave_in_order_and_are_bounded() {
    let store = store().await;
    let hook = |id: usize, body: String| HeldRequest {
        owner: "device".into(),
        delivery_id: id.to_string(),
        received_at: now(),
        method: "POST".into(),
        path_and_query: "/h/t".into(),
        group: "h".into(),
        headers: vec![],
        body,
    };
    for id in 0..100 {
        assert_eq!(
            store.hold("e", &hook(id, String::new())).await.unwrap(),
            HoldOutcome::Held
        );
    }
    assert_eq!(
        store.hold("e", &hook(100, String::new())).await.unwrap(),
        HoldOutcome::Full
    );
    // Another webhook of the same address has its own hundred.
    let mut other = hook(100, String::new());
    other.group = "other".into();
    other.received_at = now() + Duration::hours(1);
    assert_eq!(store.hold("e", &other).await.unwrap(), HoldOutcome::Held);
    let later = store.held_at("e", 100, now()).await.unwrap().unwrap();
    assert_eq!(later.request.group, "other");
    store.held_done("e", &later).await.unwrap();
    assert_eq!(store.holding().await.unwrap(), ["e"]);
    for id in 0..100 {
        let next = store.held_at("e", 0, now()).await.unwrap().unwrap();
        assert_eq!(next.request.delivery_id, id.to_string());
        store.held_done("e", &next).await.unwrap();
    }
    assert!(store.held_at("e", 0, now()).await.unwrap().is_none());
    assert!(store.holding().await.unwrap().is_empty());

    // Of two that would deliver a request one may, until it gives it back.
    store.hold("c", &hook(0, String::new())).await.unwrap();
    store.hold("c", &hook(1, String::new())).await.unwrap();
    let first = store.held_at("c", 0, now()).await.unwrap().unwrap();
    let second = store.held_at("c", 1, now()).await.unwrap().unwrap();
    assert!(store.claim_held("c", &first).await.unwrap());
    assert!(!store.claim_held("c", &first).await.unwrap());
    assert!(store.claim_held("c", &second).await.unwrap());
    store.unclaim_held("c", &first).await.unwrap();
    assert!(store.claim_held("c", &first).await.unwrap());
    store.held_done("c", &first).await.unwrap();
    assert!(!store.claim_held("c", &first).await.unwrap());

    // A day later it is gone, however recent the ones behind it are.
    store.hold("g", &hook(0, String::new())).await.unwrap();
    store.hold("g", &other).await.unwrap();
    let day_later = now() + Duration::hours(24) + Duration::minutes(1);
    let left = store.held_at("g", 0, day_later).await.unwrap().unwrap();
    assert_eq!(left.request.group, "other");

    let megabyte = "a".repeat(4 * 1024 * 1024);
    assert_eq!(
        store.hold("f", &hook(0, megabyte.clone())).await.unwrap(),
        HoldOutcome::Held
    );
    assert_eq!(
        store.hold("f", &hook(1, megabyte.clone())).await.unwrap(),
        HoldOutcome::Held
    );
    assert_eq!(
        store.hold("f", &hook(2, megabyte)).await.unwrap(),
        HoldOutcome::Full
    );
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn paired_documents_keep_their_positions_exact_text_and_errors() {
    use tunnel_public::{StoreError, store::Batch};

    let store = store().await;
    let left = store.singleton("left");
    let right = store.singleton("right");
    let read = || store.load_pair::<u32, String>((&left, "count"), (&right, "label"));

    let mut initial = Batch::default();
    initial.set_for(&left, " 7 ", 60);
    assert!(store.commit(initial).await.unwrap());
    let (count, missing) = read().await.unwrap();
    assert_eq!(count.value, Some(7));
    assert_eq!(count.raw.as_deref(), Some(" 7 "));
    assert!(missing.value.is_none() && missing.raw.is_none());

    let mut write = Batch::default();
    write.unchanged(&left, &count);
    write.unchanged(&right, &missing);
    write.set_for(&right, r#""next""#, 60);
    assert!(store.commit(write.clone()).await.unwrap());
    assert!(!store.commit(write).await.unwrap());

    let (count, label) = read().await.unwrap();
    assert_eq!(label.value.as_deref(), Some("next"));
    let mut stale = Batch::default();
    stale.unchanged(&left, &count);
    stale.unchanged(&right, &label);
    stale.delete(&right);
    let mut edited = Batch::default();
    edited.set_for(&left, "7", 60);
    assert!(store.commit(edited).await.unwrap());
    // Same decoded number, different stored text.
    assert!(!store.commit(stale).await.unwrap());
    assert_eq!(read().await.unwrap().1.value.as_deref(), Some("next"));

    let mut bad = Batch::default();
    bad.set_for(&left, "invalid", 60);
    bad.delete(&right);
    bad.set_field(&right, "field", "value");
    bad.expire(&right, 60);
    assert!(store.commit(bad).await.unwrap());
    assert!(matches!(read().await, Err(StoreError::Corrupt("count"))));
    let mut clear = Batch::default();
    clear.delete(&left);
    assert!(store.commit(clear).await.unwrap());
    assert!(matches!(read().await, Err(StoreError::Redis(_))));
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn copy_and_paste_keep_each_kind_and_the_absolute_expiry() {
    let primary = store().await;
    let source = primary.of_tenant(Uuid::new_v4());
    let target = primary.of_tenant(Uuid::new_v4());
    assert!(source.copy().await.unwrap().is_empty());
    let mut seed = redis::pipe();
    seed.cmd("SET")
        .arg(source.singleton("alpha"))
        .arg("a\0b\r\n")
        .ignore()
        .cmd("RPUSH")
        .arg(source.singleton("list"))
        .arg(&["x", "x", "", "é"])
        .ignore()
        .cmd("SADD")
        .arg(source.singleton("set"))
        .arg(&["β", "a"])
        .ignore()
        .cmd("HSET")
        .arg(source.singleton("map"))
        .arg(&["field", "v", "", "n\0m"])
        .ignore();
    source.query_all::<()>(&seed).await.unwrap();
    let data = source.copy().await.unwrap();
    assert_eq!(data.len(), 4);
    target.paste(&data).await.unwrap();
    target.paste(&data).await.unwrap();
    assert_eq!(target.copy().await.unwrap(), data);

    let ttl_key = source.singleton("ttl");
    source
        .query::<()>(
            redis::cmd("SET")
                .arg(&ttl_key)
                .arg("e")
                .arg("PX")
                .arg(60_000),
        )
        .await
        .unwrap();
    let deadline: i64 = source
        .query(redis::cmd("PEXPIRETIME").arg(&ttl_key))
        .await
        .unwrap();
    assert!(deadline > 0);
    let data = source.copy().await.unwrap();
    assert_eq!(data.len(), 5);
    target.paste(&data).await.unwrap();
    let restored: i64 = target
        .query(redis::cmd("PEXPIRETIME").arg(target.singleton("ttl")))
        .await
        .unwrap();
    assert_eq!(restored, deadline);
    assert_eq!(target.copy().await.unwrap(), data);
    source.erase().await.unwrap();
    target.erase().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn ignored_transaction_replies_still_report_a_failed_command() {
    let store = store().await;
    let key = store.singleton("transaction");
    let mut change = redis::pipe();
    // Like paste, ignore each result individually. EXEC contains a
    // successful SET, a failing list operation and a successful EXPIRE.
    change
        .atomic()
        .cmd("SET")
        .arg(&key)
        .arg("value")
        .ignore()
        .cmd("RPUSH")
        .arg(&key)
        .arg("item")
        .ignore()
        .cmd("EXPIRE")
        .arg(&key)
        .arg(60)
        .ignore();
    assert!(matches!(
        store.query_all::<()>(&change).await,
        Err(tunnel_public::StoreError::Redis(_))
    ));
    let value: String = store.query(redis::cmd("GET").arg(&key)).await.unwrap();
    let ttl: i64 = store.query(redis::cmd("TTL").arg(&key)).await.unwrap();
    assert_eq!(value, "value");
    assert!((1..=60).contains(&ttl));
}
