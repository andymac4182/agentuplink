//! The store against a real Redis named by `TUNNEL_CATALOG_REDIS_URL`.
//! Every test uses a namespace of its own.

use chrono::{DateTime, Duration, SubsecRound, Utc};
use serde_json::json;
use t3_connect::contract::time::iso;
use t3_connect::contract::wire::{
    AgentActivityState, HostRequestStatus, LinkCapabilities, ManagedEndpoint, ReportedHost,
};
use t3_connect::records::{
    CreateOutcome, Credential, EnvironmentIdentity, LinkChange, LinkMode, LinkOutcome,
    NewHostRequest, Records, TransitionOutcome, UnlinkOutcome,
};
use tunnel_public::{Store, StoreTls};
use uuid::Uuid;

async fn store() -> Records {
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL")
        .expect("store tests require TUNNEL_CATALOG_REDIS_URL");
    let namespace = format!("test-{}", Uuid::new_v4().simple());
    let store = Store::connect(&url, &namespace, StoreTls::default());
    Records(store.await.expect("connect"))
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

async fn link(store: &Records, user: &str, host: &Host) -> LinkOutcome {
    link_at(store, user, host, LinkMode::Ordinary, now()).await
}

async fn link_at(
    store: &Records,
    user: &str,
    host: &Host,
    mode: LinkMode,
    at: DateTime<Utc>,
) -> LinkOutcome {
    let endpoint = ManagedEndpoint::for_hostname(&format!("{}.example.test", host.endpoint_key))
        .expect("endpoint");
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
                managed_tunnels_enabled: true,
            },
            endpoint: &endpoint,
            endpoint_key: Some(host.endpoint_key),
            machine: None,
            credential: Credential(format!("credential of {user}")),
            now: at,
            mode,
        })
        .await
        .expect("link")
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn ordinary_linking_creates_an_absent_environment() {
    let store = store().await;
    let at = now();
    let LinkOutcome::Linked { environment, .. } =
        link_at(&store, "ann", &LAPTOP, LinkMode::Ordinary, at).await
    else {
        panic!("ordinary linking creates the environment");
    };
    assert_eq!(environment.linked_at, at);
    assert_eq!(
        store
            .environment("ann", LAPTOP.environment_id)
            .await
            .unwrap()
            .unwrap()
            .public_key,
        LAPTOP.public_key
    );
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_current_renewal_keeps_the_link_generation() {
    let store = store().await;
    let linked_at = now();
    let LinkOutcome::Linked {
        environment: first, ..
    } = link_at(&store, "ann", &LAPTOP, LinkMode::Ordinary, linked_at).await
    else {
        panic!("ordinary linking creates the environment");
    };
    let renewed_at = linked_at + Duration::seconds(1);
    let LinkOutcome::Linked {
        environment: renewed,
        ..
    } = link_at(
        &store,
        "ann",
        &LAPTOP,
        LinkMode::Renew {
            linked_at: first.linked_at,
        },
        renewed_at,
    )
    .await
    else {
        panic!("the current link generation renews");
    };
    assert_eq!(renewed.linked_at, first.linked_at);
    assert_eq!(renewed.updated_at, renewed_at);
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn renewal_after_removal_does_not_recreate_the_link() {
    let store = store().await;
    let linked_at = now();
    let LinkOutcome::Linked { environment, .. } =
        link_at(&store, "ann", &LAPTOP, LinkMode::Ordinary, linked_at).await
    else {
        panic!("ordinary linking creates the environment");
    };
    assert!(matches!(
        store
            .unlink("ann", LAPTOP.environment_id, None)
            .await
            .unwrap(),
        UnlinkOutcome::Unlinked(_)
    ));

    let outcome = link_at(
        &store,
        "ann",
        &LAPTOP,
        LinkMode::Renew {
            linked_at: environment.linked_at,
        },
        linked_at + Duration::seconds(1),
    )
    .await;
    assert!(matches!(outcome, LinkOutcome::LinkRemoved));
    assert!(
        store
            .environment("ann", LAPTOP.environment_id)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_renewal_racing_unlink_cannot_leave_the_link_present() {
    let store = store().await;
    let linked_at = now();
    let LinkOutcome::Linked { environment, .. } =
        link_at(&store, "ann", &LAPTOP, LinkMode::Ordinary, linked_at).await
    else {
        panic!("ordinary linking creates the environment");
    };
    let expected = iso(environment.linked_at);
    let renewal_expected = environment.linked_at;
    let start = std::sync::Arc::new(tokio::sync::Barrier::new(3));

    let renewal_store = store.clone();
    let renewal_start = start.clone();
    let renewal = tokio::spawn(async move {
        renewal_start.wait().await;
        link_at(
            &renewal_store,
            "ann",
            &LAPTOP,
            LinkMode::Renew {
                linked_at: renewal_expected,
            },
            linked_at + Duration::seconds(1),
        )
        .await
    });
    let unlink_store = store.clone();
    let unlink_start = start.clone();
    let unlink = tokio::spawn(async move {
        unlink_start.wait().await;
        unlink_store
            .unlink("ann", LAPTOP.environment_id, Some(&expected))
            .await
    });

    start.wait().await;
    let (renewal, unlinked) = tokio::join!(renewal, unlink);
    let renewal = renewal.expect("renewal task");
    assert!(matches!(
        renewal,
        LinkOutcome::Linked { .. } | LinkOutcome::LinkRemoved
    ));
    assert!(matches!(
        unlinked.expect("unlink task").expect("unlink store"),
        UnlinkOutcome::Unlinked(_)
    ));
    assert!(
        store
            .environment("ann", LAPTOP.environment_id)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn stale_renewal_cannot_replace_a_same_key_relink() {
    let store = store().await;
    let linked_at = now();
    let LinkOutcome::Linked {
        environment: removed,
        ..
    } = link_at(&store, "ann", &LAPTOP, LinkMode::Ordinary, linked_at).await
    else {
        panic!("ordinary linking creates the environment");
    };
    assert!(matches!(
        store
            .unlink("ann", LAPTOP.environment_id, None)
            .await
            .unwrap(),
        UnlinkOutcome::Unlinked(_)
    ));
    let relinked_at = linked_at;
    let LinkOutcome::Linked {
        environment: relinked,
        ..
    } = link_at(&store, "ann", &LAPTOP, LinkMode::Ordinary, relinked_at).await
    else {
        panic!("ordinary linking can add the environment again");
    };

    let outcome = link_at(
        &store,
        "ann",
        &LAPTOP,
        LinkMode::Renew {
            linked_at: removed.linked_at,
        },
        relinked_at + Duration::seconds(1),
    )
    .await;
    assert!(matches!(outcome, LinkOutcome::LinkRemoved));
    let current = store
        .environment("ann", LAPTOP.environment_id)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(iso(removed.linked_at), iso(relinked.linked_at));
    assert_eq!(current.linked_at, relinked.linked_at);
    assert_eq!(current.updated_at, relinked.updated_at);
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn stale_unlink_does_not_remove_a_same_key_relink() {
    let store = store().await;
    let linked_at = now();
    let LinkOutcome::Linked {
        environment: removed,
        ..
    } = link_at(&store, "ann", &LAPTOP, LinkMode::Ordinary, linked_at).await
    else {
        panic!("ordinary linking creates the environment");
    };
    assert!(matches!(
        store
            .unlink("ann", LAPTOP.environment_id, None)
            .await
            .unwrap(),
        UnlinkOutcome::Unlinked(_)
    ));
    let relinked_at = linked_at + Duration::seconds(1);
    let LinkOutcome::Linked {
        environment: relinked,
        ..
    } = link_at(&store, "ann", &LAPTOP, LinkMode::Ordinary, relinked_at).await
    else {
        panic!("ordinary linking can add the environment again");
    };

    let expected = iso(removed.linked_at);
    assert!(matches!(
        store
            .unlink("ann", LAPTOP.environment_id, Some(&expected))
            .await
            .unwrap(),
        UnlinkOutcome::Stale
    ));
    let current = store
        .environment("ann", LAPTOP.environment_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(current.linked_at, relinked.linked_at);
    assert_eq!(current.updated_at, relinked.updated_at);
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_name_leads_to_its_environment_until_it_is_unlinked() {
    let store = store().await;
    let at = |key: &'static str| store.environment_at(key);
    for _ in 0..2 {
        link(&store, "ann", &LAPTOP).await;
        let (owner, environment) = at(LAPTOP.endpoint_key).await.unwrap().expect("linked");
        assert_eq!(owner.user_id, "ann");
        assert_eq!(environment.label, "Laptop");
    }
    assert!(matches!(
        store.unlink("ann", "env-1", None).await.unwrap(),
        UnlinkOutcome::Unlinked(_)
    ));
    assert!(matches!(
        store.unlink("ann", "env-1", None).await.unwrap(),
        UnlinkOutcome::NotLinked
    ));
    assert!(at(LAPTOP.endpoint_key).await.unwrap().is_none());
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_machine_that_switches_accounts_leaves_the_first_one() {
    let store = store().await;
    link(&store, "ann", &LAPTOP).await;
    let elsewhere = Host {
        endpoint_key: "bbbbbbbbbbbbbbbb",
        ..LAPTOP
    };
    let LinkOutcome::Linked { taken_from, .. } = link(&store, "bob", &elsewhere).await else {
        panic!("Bob has no other machine");
    };
    assert_eq!(taken_from.as_deref(), Some("ann"));
    assert!(store.account("ann").await.unwrap().environments.is_empty());
    let old = store.environment_at(LAPTOP.endpoint_key).await.unwrap();
    assert!(old.is_none());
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
    link(&store, "ann", &LAPTOP).await;
    let impostor = Host {
        public_key: "key-2",
        endpoint_key: "cccccccccccccccc",
        ..LAPTOP
    };
    assert!(matches!(
        link(&store, "ann", &impostor).await,
        LinkOutcome::OtherKey
    ));
    // Someone else may use the id with their own key; Ann's link stays.
    link(&store, "bob", &impostor).await;
    assert_eq!(store.account("ann").await.unwrap().environments.len(), 1);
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

async fn create(store: &Records, request: NewHostRequest<'_>, at: DateTime<Utc>) -> Option<String> {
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

    let approve = |request: &mut t3_connect::records::HostRequest| {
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
        store.activity([identity]).await.unwrap(),
        std::slice::from_ref(&state)
    );
    assert!(publish(None, "two").await.unwrap());
    assert!(store.activity([identity]).await.unwrap().is_empty());
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn records_that_are_read_together_are_all_there_or_an_error() {
    let store = store().await;
    let at = now();
    let environments: Vec<_> = (0..3).map(|n| format!("env-{n}")).collect();
    let identities = || {
        environments.iter().map(|id| EnvironmentIdentity {
            environment_id: id,
            public_key: "key",
        })
    };
    assert!(store.activity(identities()).await.unwrap().is_empty());
    assert!(store.activity([]).await.unwrap().is_empty());
    // The one in the middle shows nothing.
    for (n, identity) in identities().enumerate().filter(|(n, _)| *n != 1) {
        let state: AgentActivityState = serde_json::from_value(json!({
            "environmentId": environments[n], "threadId": "t", "projectTitle": "p",
            "threadTitle": "t", "phase": "running", "headline": "h", "modelTitle": "m",
            "updatedAt": "2026-12-24T00:00:00.000Z", "deepLink": "/t"
        }))
        .unwrap();
        let (jti, expires) = (format!("jti-{n}"), at.timestamp() + 60);
        let published = store.publish_activity(identity, "t", Some(&state), &jti, expires, at);
        assert!(published.await.unwrap());
    }
    let shown = store.activity(identities()).await.unwrap();
    let shown: Vec<_> = shown.iter().map(|it| it.environment_id.as_str()).collect();
    assert_eq!(shown, ["env-0", "env-2"]);

    // More addresses than one round trip asks for, and most have no mailbox.
    for (n, address) in ["address-0", "address-150"].iter().enumerate() {
        let id = format!("r{n}");
        let new = request(&id, address, "net", if n == 0 { "k0" } else { "k1" });
        assert!(create(&store, new, at).await.is_some());
    }
    let addresses: Vec<_> = (0..201).map(|n| format!("address-{n}")).collect();
    let active = store.active_host_requests(&addresses, at).await.unwrap();
    assert_eq!(active.len(), 2);
    assert!(
        store
            .active_host_requests(&[], at)
            .await
            .unwrap()
            .is_empty()
    );
}

// Commit another write between the first read and its compare-and-set.
// These callbacks are synchronous, so let Tokio run the connection driver
// while we wait for the competing edit. No sleeps or timing assumptions.
fn interleave<T>(write: impl Future<Output = T>) -> T {
    tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(write))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn an_environment_edit_retries_on_a_concurrent_link() {
    let store = store().await;
    link(&store, "ann", &LAPTOP).await;
    let other = Host {
        environment_id: "env-2",
        public_key: "key-2",
        endpoint_key: "bbbbbbbbbbbbbbbb",
    };
    let mut attempts = 0;
    let changed = store
        .update_environment("ann", "env-1", |environment| {
            attempts += 1;
            if attempts == 1 {
                interleave(link(&store, "ann", &other));
            }
            environment.label.push('!');
            true
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(attempts, 2);
    assert_eq!(changed.label, "Laptop!");

    // Even an edit made before returning false stays local.
    store
        .update_environment("ann", "env-1", |environment| {
            environment.label.clear();
            false
        })
        .await
        .unwrap()
        .unwrap();
    let account = store.account("ann").await.unwrap();
    assert_eq!(account.environments["env-1"].label, "Laptop!");
    assert_eq!(account.environments["env-2"].public_key, other.public_key);
    assert!(matches!(
        store.unlink("ann", "env-1", None).await.unwrap(),
        UnlinkOutcome::Unlinked(_)
    ));
    assert!(store.environment("ann", "env-2").await.unwrap().is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_host_poll_retries_on_a_concurrent_request() {
    let store = store().await;
    let at = now();
    let add =
        |id: &'static str, key: &'static str| create(&store, request(id, "ann", "net", key), at);
    assert_eq!(add("one", "k1").await.as_deref(), Some("one"));
    let mut attempts = 0;
    let outcome = store
        .change_host_request("one", at, |current| {
            attempts += 1;
            if attempts == 1 {
                assert_eq!(interleave(add("two", "k2")).as_deref(), Some("two"));
            }
            current.last_seen_at += Duration::seconds(1);
            true
        })
        .await
        .unwrap();
    assert_eq!(attempts, 2);
    let TransitionOutcome::Moved(changed) = outcome else {
        panic!("the first request remains pending");
    };
    assert_eq!(changed.last_seen_at, at + Duration::seconds(1));

    let refused = store
        .change_host_request("one", at, |current| {
            current.status = HostRequestStatus::Rejected;
            false
        })
        .await
        .unwrap();
    assert!(matches!(refused, TransitionOutcome::Refused(_)));
    let saved = store.host_request("one").await.unwrap().unwrap();
    assert_eq!(saved.status, HostRequestStatus::Pending);
    assert_eq!(saved.last_seen_at, changed.last_seen_at);
    assert!(store.host_request("two").await.unwrap().is_some());
}
