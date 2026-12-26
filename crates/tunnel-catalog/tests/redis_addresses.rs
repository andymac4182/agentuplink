//! Public addresses against a real Redis: one name and one address for each
//! device, and both gone in the script that revokes the device.

use chrono::Utc;
use tunnel_catalog::{
    AddressAccess, AddressAddition, Catalog, CatalogError, CatalogFixture, FixtureDevice,
    MembershipRecord, MembershipRole, PrincipalIdentity, PublicAddress, RedisCatalog, TenantRecord,
    UserRecord,
};
use uuid::Uuid;

struct Fixture {
    catalog: RedisCatalog,
    tenant: Uuid,
    /// One that has joined.
    device: Uuid,
}

async fn fixture() -> Fixture {
    let (tenant_id, user_id, device_id) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL").expect("TUNNEL_CATALOG_REDIS_URL");
    let namespace = format!("test-addresses-{}", Uuid::new_v4().simple());
    let catalog = RedisCatalog::connect_for_recovery(&url, &namespace, "addresses")
        .await
        .expect("connect to Redis");
    catalog
        .activate_deployment_incarnation()
        .await
        .expect("activate");
    catalog
        .seed_fixture(&CatalogFixture {
            tenants: vec![TenantRecord {
                tenant_id,
                display_name: "tenant".into(),
                active: true,
            }],
            users: vec![UserRecord {
                user_id,
                display_name: "owner".into(),
            }],
            identities: vec![PrincipalIdentity {
                issuer: "https://addresses.invalid/".into(),
                subject: "owner".into(),
                user_id,
            }],
            memberships: vec![MembershipRecord {
                tenant_id,
                user_id,
                role: MembershipRole::Member,
                active: true,
            }],
            devices: vec![FixtureDevice {
                tenant_id,
                device_id,
                owner_user_id: user_id,
                display_name: "device".into(),
                active: true,
                last_seen_at: None,
            }],
            credentials: Vec::new(),
            services: Vec::new(),
            grants: Vec::new(),
        })
        .await
        .expect("seed");
    Fixture {
        catalog,
        tenant: tenant_id,
        device: device_id,
    }
}

fn address(tenant_id: Uuid, device_id: Uuid, name: &str) -> PublicAddress {
    PublicAddress {
        tenant_id,
        device_id,
        name: name.into(),
        account: "someone@example.test".into(),
        origin_host: "127.0.0.1".into(),
        origin_port: 3773,
        access: AddressAccess::Service,
        hold: String::new(),
        generation: 1,
    }
}

const MOST: u32 = 2;

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL"]
async fn an_address_has_one_device_and_ends_with_it() {
    let Fixture {
        catalog,
        tenant,
        device: known,
    } = fixture().await;
    let add = async |device, name| {
        catalog
            .add_public_address(&address(tenant, device, name), MOST)
            .await
    };
    let named = async |tenant, name| {
        catalog
            .public_address_named(tenant, name)
            .await
            .expect("read")
    };
    // Whoever asks for an address cannot name a device that is there.
    assert!(matches!(
        add(known, "laptop").await,
        Err(CatalogError::Conflict(_))
    ));

    let (first, second, third) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    assert_eq!(add(first, "laptop").await.unwrap(), AddressAddition::Added);
    let laptop = address(tenant, first, "laptop");
    assert_eq!(named(tenant, "laptop").await, Some(laptop.clone()));
    assert_eq!(named(Uuid::new_v4(), "laptop").await, None);
    assert_eq!(
        add(second, "laptop").await.unwrap(),
        AddressAddition::NameTaken(first)
    );
    assert!(matches!(
        add(first, "desktop").await,
        Err(CatalogError::Conflict(_))
    ));
    assert_eq!(
        add(second, "desktop").await.unwrap(),
        AddressAddition::Added
    );
    assert_eq!(add(third, "server").await.unwrap(), AddressAddition::Limit);

    let to = ("127.0.0.1", 4000);
    let moved = async |device| {
        catalog
            .move_public_address(tenant, device, to)
            .await
            .expect("move")
    };
    assert!(moved(first).await);
    assert_eq!(
        catalog.public_address(tenant, first).await.expect("read"),
        Some(PublicAddress {
            origin_port: 4000,
            ..laptop
        })
    );

    // It ends with its device, joined or not, once, and the name is free.
    let revoke = async || catalog.revoke_device(tenant, first, Utc::now()).await;
    assert_eq!(revoke().await.expect("revoke"), 0);
    assert!(matches!(revoke().await, Err(CatalogError::NotFound)));
    assert_eq!(named(tenant, "laptop").await, None);
    assert!(!moved(first).await);
    assert_eq!(
        catalog.public_addresses(tenant).await.expect("list"),
        [second]
    );
    assert_eq!(add(third, "laptop").await.unwrap(), AddressAddition::Added);
    catalog.cleanup_fixture_namespace().await.expect("clean up");
}

/// A relay reads the log of changed identities in place of asking about every
/// device, so whatever ends one has to be in it.
#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn the_log_of_changes_names_a_device_that_was_put_out() {
    let Fixture {
        catalog,
        tenant,
        device,
    } = fixture().await;
    // At first anything may have changed, and later only what did.
    let first = catalog.identity_changes(None).await.expect("read");
    assert_eq!(first.devices, None);
    let since = |after| catalog.identity_changes(Some(after));
    let quiet = since(first.read_at).await.expect("read");
    assert_eq!(quiet.devices, Some(Vec::new()));
    assert!(quiet.read_at > first.read_at);

    catalog.end_session(tenant, device).await.expect("end");
    let ended = since(quiet.read_at).await.expect("read");
    assert_eq!(ended.devices, Some(vec![(tenant, device)]));
    assert_eq!(
        since(ended.read_at).await.expect("read").devices,
        Some(vec![])
    );

    let at = Utc::now();
    catalog
        .revoke_device(tenant, device, at)
        .await
        .expect("revoke");
    let revoked = since(ended.read_at).await.expect("read");
    assert_eq!(revoked.devices, Some(vec![(tenant, device)]));

    // The log goes back a minute, and nobody can have read it in the future.
    for unknown in [revoked.read_at - 61_000_000, revoked.read_at + 60_000_000] {
        assert_eq!(since(unknown).await.expect("read").devices, None);
    }
}
