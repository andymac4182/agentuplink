//! Hold each operation at a specific boundary by retaining the actual batch
//! or the catalog device ID. No sleeps or racing tasks are needed.

use super::{Allocation, Batch, Endpoint, Records, StoreError, Uuid};
use crate::{
    contract::{
        time::iso,
        wire::{LinkCapabilities, ManagedEndpoint},
    },
    records::{
        Credential, Environment, EnvironmentIdentity, LinkChange, LinkMode, LinkOutcome,
        UnlinkOutcome,
    },
};
use chrono::Utc;
use tunnel_catalog::{
    AddressAccess, AddressAddition, Catalog, CatalogFixture, PublicAddress, RedisCatalog,
    TenantRecord,
};
use tunnel_public::{Store, StoreTls, tunnels};

const USER: &str = "ann";
const NAME: &str = "0123456789abcdef";
const HOST: EnvironmentIdentity<'static> = EnvironmentIdentity {
    environment_id: "test-laptop",
    public_key: "test-public-key",
};

struct Fixture {
    store: Records,
    catalog: RedisCatalog,
    tenant: Uuid,
}

impl Fixture {
    async fn new() -> Self {
        let url = std::env::var("TUNNEL_CATALOG_REDIS_URL").unwrap();
        let tenant = Uuid::new_v4();
        let namespace = format!("test-t3-{}", tenant.simple());
        let store = Store::connect(&url, &namespace, StoreTls::default())
            .await
            .unwrap();
        let catalog = RedisCatalog::connect_for_recovery(&url, &namespace, "endpoints")
            .await
            .unwrap();
        catalog.activate_deployment_incarnation().await.unwrap();
        catalog
            .seed_fixture(&CatalogFixture {
                tenants: vec![TenantRecord {
                    tenant_id: tenant,
                    display_name: "test".into(),
                    active: true,
                }],
                ..CatalogFixture::default()
            })
            .await
            .unwrap();
        Self {
            store: Records(store.of_tenant(tenant)),
            catalog,
            tenant,
        }
    }

    async fn observe(&self) -> Endpoint {
        self.store
            .endpoint(USER, HOST.environment_id, NAME.into())
            .await
            .unwrap()
    }

    async fn address(&self) -> Option<PublicAddress> {
        self.catalog
            .public_address_named(self.tenant, NAME)
            .await
            .unwrap()
    }

    async fn reserve(&self, id: Uuid, port: u16) {
        let address = PublicAddress {
            tenant_id: self.tenant,
            device_id: id,
            name: NAME.into(),
            account: USER.into(),
            origin_host: "127.0.0.1".into(),
            origin_port: port,
            access: AddressAccess::Service,
            hold: String::new(),
            generation: 1,
        };
        assert_eq!(
            self.catalog.add_public_address(&address, 1).await.unwrap(),
            AddressAddition::Added
        );
    }

    async fn end(&self, device: Uuid) {
        tunnels::revoke(&self.catalog, self.tenant, device)
            .await
            .unwrap();
    }

    async fn publish(
        &self,
        batch: Option<Batch>,
        mode: LinkMode,
        managed: bool,
    ) -> Result<LinkOutcome, StoreError> {
        let endpoint = ManagedEndpoint::for_hostname(&format!("{NAME}.example.test")).unwrap();
        self.store
            .link_in(
                &LinkChange {
                    user_id: USER,
                    identity: HOST,
                    label: "test",
                    capabilities: LinkCapabilities {
                        notifications_enabled: true,
                        live_activities_enabled: false,
                        managed_tunnels_enabled: managed,
                    },
                    endpoint: &endpoint,
                    endpoint_key: managed.then_some(NAME),
                    machine: None,
                    credential: Credential(Uuid::new_v4().to_string()),
                    now: Utc::now(),
                    mode,
                },
                batch,
            )
            .await
    }

    async fn create(&self, port: u16) -> (Uuid, Box<Environment>) {
        let mut observed = self.observe().await;
        let old = self.address().await;
        let mut batch = Batch::default();
        let Allocation::Fresh {
            device: fresh,
            retire,
        } = observed
            .allocate(&self.store, &batch, old, 1)
            .await
            .unwrap()
        else {
            panic!("a new link must never adopt an existing address")
        };
        if let Some(old) = retire {
            self.end(old).await;
        }
        self.reserve(fresh, port).await;
        observed.assign(&mut batch, Some(fresh)).unwrap();
        let LinkOutcome::Linked { environment, .. } = self
            .publish(Some(batch), LinkMode::Ordinary, true)
            .await
            .unwrap()
        else {
            panic!("new link lost")
        };
        (fresh, environment)
    }

    async fn unlink_before_cleanup(&self) -> Uuid {
        let endpoint = self.observe().await;
        let id = self.address().await.unwrap().device_id;
        let mut batch = Batch::default();
        endpoint.forget(&mut batch);
        let at = iso(endpoint.link.unwrap().linked_at);
        assert!(matches!(
            self.store
                .unlink_in(USER, HOST.environment_id, Some(&at), Some(batch))
                .await
                .unwrap(),
            UnlinkOutcome::Unlinked(_)
        ));
        id
    }
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn delayed_cleanup_cannot_end_a_same_name_relink() {
    let f = Fixture::new().await;
    let (first, before) = f.create(3001).await;
    let captured = f.unlink_before_cleanup().await;
    assert_eq!(first, captured);
    assert!(!f.observe().await.owns(captured));
    let (second, after) = f.create(3002).await;
    assert_ne!(iso(before.linked_at), iso(after.linked_at));
    assert_ne!(first, second);
    f.end(captured).await;
    let address = f.address().await.unwrap();
    assert_eq!((address.device_id, address.origin_port), (second, 3002));
    let live = f.observe().await;
    assert!(live.owns(second));
    assert!(!live.owns(first));
    assert_eq!(live.link.unwrap().linked_at, after.linked_at);
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn stale_renewal_can_neither_move_nor_end_the_replacement() {
    let f = Fixture::new().await;
    let (id, before) = f.create(3010).await;
    let mut old = f.observe().await;
    let mut move_origin = Batch::default();
    old.assign(&mut move_origin, Some(id)).unwrap();
    let mut disable = Batch::default();
    old.forget(&mut disable);
    let _held = f.unlink_before_cleanup().await;
    let (successor, after) = f.create(3011).await;
    let owner = f
        .store
        .environment_owner(&HOST.digest())
        .await
        .unwrap()
        .unwrap();
    for (batch, enabled) in [(move_origin, true), (disable, false)] {
        let mode = LinkMode::Renew {
            linked_at: before.linked_at,
        };
        assert!(matches!(
            f.publish(Some(batch), mode, enabled).await.unwrap(),
            LinkOutcome::LinkRemoved
        ));
    }
    assert!(matches!(
        old.allocate(&f.store, &Batch::default(), f.address().await, 1)
            .await,
        Err(StoreError::Contended)
    ));
    let address = f.address().await.unwrap();
    assert_eq!((address.device_id, address.origin_port), (successor, 3011));
    assert_eq!(f.observe().await.link.unwrap().linked_at, after.linked_at);
    assert_eq!(
        f.store
            .environment_owner(&HOST.digest())
            .await
            .unwrap()
            .unwrap()
            .credential,
        owner.credential
    );
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn an_abandoned_reservation_can_be_replaced_but_never_published_or_cancelled_late() {
    let f = Fixture::new().await;
    let mut old = f.observe().await;
    let mut stale = Batch::default();
    let Allocation::Fresh {
        device,
        retire: None,
    } = old.allocate(&f.store, &stale, None, 1).await.unwrap()
    else {
        panic!("first allocation")
    };
    f.reserve(device, 3091).await;
    old.assign(&mut stale, Some(device)).unwrap();
    let observed = f.observe().await;
    assert!(observed.link.is_none());
    assert!(!observed.owns(device));
    let (successor, _) = f.create(3092).await;
    assert_ne!(device, successor);
    assert!(matches!(
        f.publish(Some(stale), LinkMode::Ordinary, true).await,
        Err(StoreError::Contended)
    ));
    f.end(device).await;
    old.cancel(&f.store).await.unwrap();
    let current = f.observe().await;
    assert!(current.owns(successor));
    assert!(!current.owns(device));
    assert_eq!(f.address().await.unwrap().device_id, successor);
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn legacy_address_is_reused_until_release_then_recovery_chooses_a_distinct_device() {
    let f = Fixture::new().await;
    let legacy = Uuid::new_v4();
    f.reserve(legacy, 3070).await;
    assert!(matches!(
        f.publish(None, LinkMode::Ordinary, true).await.unwrap(),
        LinkOutcome::Linked { .. }
    ));
    let mut endpoint = f.observe().await;
    let mut register = Batch::default();
    assert!(matches!(
        endpoint.allocate(&f.store, &register, f.address().await, 1).await.unwrap(),
        Allocation::Existing(address) if address.device_id == legacy
    ));
    endpoint.assign(&mut register, Some(legacy)).unwrap();
    assert!(f.store.commit(register).await.unwrap());
    let known = f.observe().await;
    let first_generation = known.link.as_ref().unwrap().linked_at;
    let mut release = Batch::default();
    known.assign(&mut release, None).unwrap();
    assert!(f.store.commit(release).await.unwrap());

    // Pause the release before catalog cleanup. Recovery must retire the
    // exact old device, then keep the same name with a new connector.
    let mut recovering = f.observe().await;
    let mut recovery = Batch::default();
    let Allocation::Fresh { device, retire } = recovering
        .allocate(&f.store, &recovery, f.address().await, 1)
        .await
        .unwrap()
    else {
        panic!("recovery adopted a releasing device")
    };
    assert_eq!(retire, Some(legacy));
    f.end(legacy).await;
    f.reserve(device, 3071).await;
    recovering.assign(&mut recovery, Some(device)).unwrap();
    assert!(f.store.commit(recovery).await.unwrap());
    f.end(legacy).await;
    let live = f.observe().await;
    assert!(live.owns(device));
    assert!(!live.owns(legacy));
    assert_eq!(live.link.unwrap().linked_at, first_generation);
    assert_eq!(f.address().await.unwrap().device_id, device);
}
