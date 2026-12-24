//! The store against a real Redis named by `TUNNEL_CATALOG_REDIS_URL`.
//! Every test uses a namespace of its own.

use chrono::{DateTime, Duration, SubsecRound, Utc};
use serde_json::json;
use t3_connect_core::wire::{
    AgentActivityState, HostRequestStatus, LinkCapabilities, ManagedEndpoint, Origin, ReportedHost,
};
use t3_connect_store::{
    CreateOutcome, Credential, EnvironmentIdentity, HeldHook, HoldOutcome, LinkChange, LinkOutcome,
    LinkTunnel, NewHostRequest, Store, StoreTls, TransitionOutcome,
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

struct Host {
    environment_id: &'static str,
    public_key: &'static str,
    endpoint_key: &'static str,
}

const LAPTOP: Host = Host {
    environment_id: "env-1",
    public_key: "key-1",
    endpoint_key: "aaaaaaaaaaaaaaaa",
};

async fn link(store: &Store, user: &str, host: &Host, tunnel: bool, max: u32) -> LinkOutcome {
    let endpoint = ManagedEndpoint::for_hostname(&format!("{}.example.test", host.endpoint_key))
        .expect("endpoint");
    let origin: Origin =
        serde_json::from_value(json!({"localHttpHost": "127.0.0.1", "localHttpPort": 3773}))
            .expect("origin");
    store
        .link(&LinkChange {
            user_id: user,
            identity: EnvironmentIdentity {
                environment_id: host.environment_id,
                public_key: host.public_key,
            },
            label: "Laptop",
            capabilities: LinkCapabilities {
                notifications_enabled: true,
                live_activities_enabled: false,
                managed_tunnels_enabled: tunnel,
            },
            own_endpoint: &endpoint,
            tunnel: tunnel.then_some(LinkTunnel {
                endpoint_key: host.endpoint_key,
                endpoint: &endpoint,
                origin: &origin,
            }),
            credential: Credential(format!("credential of {user}")),
            now: now(),
            max_tunnels: max,
        })
        .await
        .expect("link")
}

fn tunnel_id(outcome: &LinkOutcome) -> Uuid {
    match outcome {
        LinkOutcome::Linked(environment) => environment.tunnel.as_ref().expect("tunnel").id,
        other => panic!("expected a link, got {other:?}"),
    }
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn linking_again_keeps_the_tunnel_and_unlinking_ends_it() {
    let store = store().await;
    let first = tunnel_id(&link(&store, "ann", &LAPTOP, true, 1).await);
    let again = tunnel_id(&link(&store, "ann", &LAPTOP, true, 1).await);
    assert_eq!(first, again);
    let (owner, environment) = store
        .environment_at(LAPTOP.endpoint_key)
        .await
        .unwrap()
        .expect("the hostname leads to the environment");
    assert_eq!(owner.user_id, "ann");
    assert_eq!(environment.tunnel.unwrap().id, first);

    assert!(store.unlink("ann", "env-1").await.unwrap().is_some());
    assert!(store.unlink("ann", "env-1").await.unwrap().is_none());
    assert!(
        store
            .environment_at(LAPTOP.endpoint_key)
            .await
            .unwrap()
            .is_none()
    );
    assert!(store.environment_of_tunnel(first).await.unwrap().is_none());
    assert_eq!(store.teardowns().await.unwrap(), [first]);
    store.teardown_done(first).await.unwrap();
    assert!(store.teardowns().await.unwrap().is_empty());

    let relinked = tunnel_id(&link(&store, "ann", &LAPTOP, true, 1).await);
    assert_ne!(first, relinked, "a revoked device id is never used again");
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_machine_that_switches_accounts_leaves_the_first_one() {
    let store = store().await;
    let first = tunnel_id(&link(&store, "ann", &LAPTOP, true, 3).await);
    let elsewhere = Host {
        endpoint_key: "bbbbbbbbbbbbbbbb",
        ..LAPTOP
    };
    link(&store, "bob", &elsewhere, true, 3).await;
    assert!(store.account("ann").await.unwrap().environments.is_empty());
    assert_eq!(store.teardowns().await.unwrap(), [first]);
    let identity = EnvironmentIdentity {
        environment_id: "env-1",
        public_key: "key-1",
    };
    let owner = store
        .environment_owner(&identity.digest())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(owner.user_id, "bob");
    assert_eq!(owner.credential.0, "credential of bob");
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn the_same_id_under_another_key_is_another_machine() {
    let store = store().await;
    link(&store, "ann", &LAPTOP, true, 3).await;
    let impostor = Host {
        public_key: "key-2",
        endpoint_key: "cccccccccccccccc",
        ..LAPTOP
    };
    assert!(matches!(
        link(&store, "ann", &impostor, true, 3).await,
        LinkOutcome::OtherKey
    ));
    // Someone else may use the id with their own key; Ann's link stays.
    link(&store, "bob", &impostor, true, 3).await;
    assert_eq!(store.account("ann").await.unwrap().environments.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn the_tunnel_limit_holds_against_concurrent_links() {
    let store = store().await;
    let hosts = [
        ("a", "1111111111111111"),
        ("b", "2222222222222222"),
        ("c", "3333333333333333"),
        ("d", "4444444444444444"),
        ("e", "5555555555555555"),
    ];
    let tasks = hosts.map(|(environment_id, endpoint_key)| {
        let store = store.clone();
        tokio::spawn(async move {
            let host = Host {
                environment_id,
                public_key: environment_id,
                endpoint_key,
            };
            link(&store, "ann", &host, true, 2).await
        })
    });
    let mut linked = 0;
    for task in tasks {
        match task.await.unwrap() {
            LinkOutcome::Linked(_) => linked += 1,
            LinkOutcome::TunnelLimit => {}
            LinkOutcome::OtherKey => panic!("unexpected key conflict"),
        }
    }
    assert_eq!(linked, 2);
    let publish_only = Host {
        environment_id: "f",
        public_key: "f",
        endpoint_key: "6666666666666666",
    };
    assert!(matches!(
        link(&store, "ann", &publish_only, false, 2).await,
        LinkOutcome::Linked(_)
    ));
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

fn request(id: &str, address: &str, network: &str, key: &'static str) -> NewHostRequest<'static> {
    NewHostRequest {
        request_id: id.to_owned(),
        environment_id: "env-1",
        environment_public_key: key,
        key_thumbprint: key.to_owned(),
        address_digest: address.to_owned(),
        network_digest: network.to_owned(),
        managed_tunnels: true,
        reported: serde_json::from_value::<ReportedHost>(
            json!({"hostName": "box", "platform": "linux", "arch": "x64", "version": "1"}),
        )
        .unwrap(),
    }
}

async fn create(store: &Store, request: NewHostRequest<'_>, at: DateTime<Utc>) -> Option<String> {
    match store.create_host_request(&request, at).await.unwrap() {
        CreateOutcome::Request(request) => Some(request.request_id),
        CreateOutcome::RateLimited => None,
    }
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_host_request_is_reused_replaced_and_decided_once() {
    let store = store().await;
    let at = now();
    assert_eq!(
        create(&store, request("one", "ann", "net", "k1"), at).await,
        Some("one".into())
    );
    assert_eq!(
        create(&store, request("two", "ann", "net", "k1"), at).await,
        Some("one".into())
    );
    // The same key asks someone else: the first request is withdrawn.
    assert_eq!(
        create(&store, request("three", "bob", "net", "k1"), at).await,
        Some("three".into())
    );
    let first = store.host_request("one").await.unwrap().unwrap();
    assert_eq!(first.status, HostRequestStatus::Cancelled);
    assert!(
        store
            .active_host_requests(&[String::from("ann")], at)
            .await
            .unwrap()
            .is_empty()
    );

    let approve = |request: &mut t3_connect_store::HostRequest| {
        if request.status != HostRequestStatus::Pending {
            return false;
        }
        request.status = HostRequestStatus::Approved;
        true
    };
    assert!(matches!(
        store.change_host_request("three", at, approve).await,
        Ok(TransitionOutcome::Moved(_))
    ));
    assert!(matches!(
        store.change_host_request("three", at, approve).await,
        Ok(TransitionOutcome::Refused(_))
    ));
    assert!(matches!(
        store.change_host_request("none", at, approve).await,
        Ok(TransitionOutcome::NotFound)
    ));
    let late = at + Duration::days(8);
    let expired = store.host_request("three").await.unwrap().unwrap();
    assert_eq!(expired.status_at(late), HostRequestStatus::Expired);
    assert!(matches!(
        store.change_host_request("three", late, |_| true).await,
        Ok(TransitionOutcome::Refused(_))
    ));
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn one_network_cannot_fill_an_address() {
    const KEYS: [&str; 12] = [
        "k0", "k1", "k2", "k3", "k4", "k5", "k6", "k7", "k8", "k9", "k10", "k11",
    ];
    let store = store().await;
    let at = now();
    for (n, key) in KEYS.iter().enumerate().take(5) {
        assert!(
            create(&store, request(&format!("a{n}"), "ann", "loud", key), at)
                .await
                .is_some()
        );
    }
    assert_eq!(
        create(&store, request("a5", "ann", "loud", "k5"), at).await,
        None
    );
    for (n, key) in KEYS.iter().enumerate().skip(5) {
        let id = format!("b{n}");
        let network = format!("quiet-{n}");
        assert!(
            create(&store, request(&id, "ann", &network, key), at)
                .await
                .is_some()
        );
    }
    let active = store
        .active_host_requests(&[String::from("ann")], at)
        .await
        .unwrap();
    assert_eq!(active.len(), 10);
    let loud = active.iter().filter(|r| r.network_digest == "loud").count();
    assert_eq!(loud, 3, "the loud network made room for the quiet ones");
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn activity_is_replaced_removed_and_never_replayed() {
    let store = store().await;
    let at = now();
    let identity = EnvironmentIdentity {
        environment_id: "env-1",
        public_key: "key-1",
    };
    let state: AgentActivityState = serde_json::from_value(json!({
        "environmentId": "env-1", "threadId": "t", "projectTitle": "p", "threadTitle": "t",
        "phase": "running", "headline": "h", "modelTitle": "m",
        "updatedAt": "2026-12-24T00:00:00.000Z", "deepLink": "/t"
    }))
    .unwrap();
    let expires = at.timestamp() + 60;
    let publish = |state, jti| store.publish_activity(identity, "t", state, jti, expires, at);
    assert!(publish(Some(&state), "one").await.unwrap());
    assert!(!publish(None, "one").await.unwrap());
    assert_eq!(
        store.activity(identity).await.unwrap(),
        std::slice::from_ref(&state)
    );
    assert!(publish(None, "two").await.unwrap());
    assert!(store.activity(identity).await.unwrap().is_empty());
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn held_webhooks_leave_in_order_and_are_bounded() {
    let store = store().await;
    let hook = |id: usize, body: String| HeldHook {
        delivery_id: id.to_string(),
        received_at: now(),
        method: "POST".into(),
        path_and_query: "h/t".into(),
        hook_id: "h".into(),
        headers: vec![],
        body,
    };
    for id in 0..100 {
        assert_eq!(
            store
                .hold_hook("e", &hook(id, String::new()))
                .await
                .unwrap(),
            HoldOutcome::Held
        );
    }
    assert_eq!(
        store
            .hold_hook("e", &hook(100, String::new()))
            .await
            .unwrap(),
        HoldOutcome::Full
    );
    // Another webhook of the same environment has its own hundred.
    let mut other = hook(100, String::new());
    other.hook_id = "other".into();
    other.received_at = now() + Duration::hours(1);
    assert_eq!(
        store.hold_hook("e", &other).await.unwrap(),
        HoldOutcome::Held
    );
    let later = store.held_hook("e", 100, now()).await.unwrap().unwrap();
    assert_eq!(later.hook.hook_id, "other");
    store.hook_done("e", &later).await.unwrap();
    assert_eq!(store.holding().await.unwrap(), ["e"]);
    for id in 0..100 {
        let next = store.held_hook("e", 0, now()).await.unwrap().unwrap();
        assert_eq!(next.hook.delivery_id, id.to_string());
        store.hook_done("e", &next).await.unwrap();
    }
    assert!(store.held_hook("e", 0, now()).await.unwrap().is_none());
    assert!(store.holding().await.unwrap().is_empty());

    // A day later it is gone, however recent the ones behind it are.
    store.hold_hook("g", &hook(0, String::new())).await.unwrap();
    store.hold_hook("g", &other).await.unwrap();
    let day_later = now() + Duration::hours(24) + Duration::minutes(1);
    let left = store.held_hook("g", 0, day_later).await.unwrap().unwrap();
    assert_eq!(left.hook.hook_id, "other");

    let megabyte = "a".repeat(4 * 1024 * 1024);
    assert_eq!(
        store
            .hold_hook("f", &hook(0, megabyte.clone()))
            .await
            .unwrap(),
        HoldOutcome::Held
    );
    assert_eq!(
        store
            .hold_hook("f", &hook(1, megabyte.clone()))
            .await
            .unwrap(),
        HoldOutcome::Held
    );
    assert_eq!(
        store.hold_hook("f", &hook(2, megabyte)).await.unwrap(),
        HoldOutcome::Full
    );
}
