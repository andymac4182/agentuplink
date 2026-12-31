use super::{Batch, Records, RunsOn, StoreError, Uuid};
use crate::{
    contract::{
        time::iso,
        wire::{LinkCapabilities, ManagedEndpoint},
    },
    records::{
        Credential, EnvironmentIdentity, LinkChange, LinkMode, LinkOutcome, Removal, UnlinkOutcome,
    },
};
use chrono::Utc;
use tunnel_public::{Store, StoreTls};

const ID: EnvironmentIdentity<'static> = EnvironmentIdentity {
    environment_id: "env",
    public_key: "key",
};
const USER: &str = "ann";

async fn store() -> Records {
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL").unwrap();
    let namespace = format!("test-{}", Uuid::new_v4().simple());
    Records(
        Store::connect(&url, &namespace, StoreTls::default())
            .await
            .unwrap(),
    )
}

async fn associate(store: &Records, join: &RunsOn) {
    store.save(&ID.digest(), join, None).await.unwrap();
}

async fn current(store: &Records) -> Option<RunsOn> {
    store.read(&ID.digest()).await.unwrap()
}

async fn link(store: &Records, mode: LinkMode) -> chrono::DateTime<Utc> {
    let endpoint = ManagedEndpoint::for_hostname("machine.example.test").unwrap();
    let mut batch = Batch::default();
    let join = store
        .watch_machine(&ID.digest(), &mut batch)
        .await
        .unwrap()
        .unwrap();
    let change = LinkChange {
        user_id: USER,
        identity: ID,
        label: "test",
        capabilities: LinkCapabilities {
            notifications_enabled: true,
            live_activities_enabled: false,
            managed_tunnels_enabled: false,
        },
        endpoint: &endpoint,
        endpoint_key: None,
        machine: Some(join.machine),
        credential: Credential(Uuid::new_v4().to_string()),
        now: Utc::now(),
        mode,
    };
    let LinkOutcome::Linked { environment, .. } = store
        .link_in(&change, Some(batch), join.generation)
        .await
        .unwrap()
    else {
        panic!("link lost")
    };
    environment.linked_at
}

async fn ended(store: &Records, machine: &str) -> UnlinkOutcome {
    store
        .unlink_in(
            USER,
            ID.environment_id,
            Removal::Machine(machine),
            Some(Batch::default()),
        )
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn same_machine_rejoin_before_unlink_survives_renewal_and_cleanup() {
    let store = store().await;
    let original = RunsOn::join("a".into());
    associate(&store, &original).await;
    let linked_at = link(&store, LinkMode::Ordinary).await;
    let replacement = RunsOn::join(original.machine.clone());
    assert_ne!(replacement, original);
    associate(&store, &replacement).await;
    assert_eq!(link(&store, LinkMode::Renew { linked_at }).await, linked_at);
    assert!(matches!(ended(&store, "a").await, UnlinkOutcome::Stale));
    assert!(
        store
            .environment_owner(&ID.digest())
            .await
            .unwrap()
            .is_some()
    );
    assert!(matches!(
        store
            .unlink(USER, ID.environment_id, Some(&iso(linked_at)))
            .await
            .unwrap(),
        UnlinkOutcome::Unlinked(_)
    ));
    assert_eq!(current(&store).await.as_ref(), Some(&replacement));
    link(&store, LinkMode::Ordinary).await;
    assert!(matches!(ended(&store, "wrong").await, UnlinkOutcome::Stale));
    assert!(matches!(
        ended(&store, "a").await,
        UnlinkOutcome::Unlinked(_)
    ));
    assert!(current(&store).await.is_none());
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn join_between_observation_and_commit_aborts_the_whole_batch() {
    let store = store().await;
    let first = RunsOn::join("first".into());
    let mut absent = Batch::default();
    assert!(
        store
            .watch_machine(&ID.digest(), &mut absent)
            .await
            .unwrap()
            .is_none()
    );
    associate(&store, &first).await;
    assert!(!store.commit(absent).await.unwrap());
    let at = link(&store, LinkMode::Ordinary).await;
    let mut held = Batch::default();
    assert!(
        store
            .forget_machine(&ID.digest(), &first.machine, first.generation, &mut held)
            .await
            .unwrap()
    );
    let next = RunsOn::join("next".into());
    associate(&store, &next).await;
    assert!(matches!(
        store
            .unlink_in(
                USER,
                ID.environment_id,
                Removal::User(Some(&iso(at))),
                Some(held)
            )
            .await,
        Err(StoreError::Contended)
    ));
    assert_eq!(current(&store).await, Some(next));
    assert!(
        store
            .environment_owner(&ID.digest())
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        store
            .environment(USER, ID.environment_id)
            .await
            .unwrap()
            .unwrap()
            .linked_at,
        at
    );
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn legacy_links_clean_up_only_legacy_joins_and_leave_later_joins_alone() {
    let store = store().await;
    let legacy: RunsOn = serde_json::from_str(r#"{"machine":"a"}"#).unwrap();
    assert_eq!(legacy.generation, None);
    associate(&store, &legacy).await;
    link(&store, LinkMode::Ordinary).await;
    assert!(matches!(
        ended(&store, "a").await,
        UnlinkOutcome::Unlinked(_)
    ));
    assert!(current(&store).await.is_none());
    associate(&store, &legacy).await;
    link(&store, LinkMode::Ordinary).await;
    let fresh = RunsOn::join("a".into());
    associate(&store, &fresh).await;
    assert!(matches!(
        store.unlink(USER, ID.environment_id, None).await.unwrap(),
        UnlinkOutcome::Unlinked(_)
    ));
    assert_eq!(current(&store).await, Some(fresh));
}
