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

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL"]
async fn all_addresses_of_a_tenant_come_together() {
    let Fixture {
        catalog, tenant, ..
    } = fixture().await;
    let all = async || {
        let read = catalog.public_address_records(tenant).await;
        let mut names: Vec<_> = read.expect("read").into_iter().map(|it| it.name).collect();
        names.sort();
        names
    };
    assert!(all().await.is_empty());
    let mut names = Vec::new();
    let mut last = Uuid::nil();
    // More than one round trip asks for.
    for n in 0..130 {
        let (device, name) = (Uuid::new_v4(), format!("machine-{n:03}"));
        let mut new = address(tenant, device, &name);
        new.account = format!("someone-{n}@example.test");
        let added = catalog.add_public_address(&new, MOST).await;
        added.expect("add an address");
        let named = catalog.public_address_named(tenant, &name).await;
        assert_eq!(named.expect("read").as_ref(), Some(&new));
        names.push(name);
        last = device;
    }
    assert_eq!(all().await, names);
    let revoked = catalog.revoke_device(tenant, last, Utc::now()).await;
    revoked.expect("revoke");
    let gone = names.pop().unwrap();
    let gone = catalog.public_address_named(tenant, &gone).await;
    assert_eq!(gone.expect("read"), None);
    assert_eq!(all().await, names);
    catalog.cleanup_fixture_namespace().await.expect("clean up");
}
