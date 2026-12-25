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
