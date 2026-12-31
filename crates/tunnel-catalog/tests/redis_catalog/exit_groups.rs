use super::*;
use crate::support::redis::{self as redis, AsyncCommands};
use chrono::{Duration, Utc};
use std::collections::BTreeSet;
use tunnel_catalog::{
    Catalog, CatalogError, CredentialRecord, FixtureDevice, OwnerClaimRequest, ServiceOwnerQuery,
    ServiceQuery, ServiceRead,
};
use uuid::Uuid;

const INCARNATION: &str = "exit-groups-incarnation";

fn redis_url() -> String {
    std::env::var("TUNNEL_CATALOG_REDIS_URL")
        .expect("exit-group tests require TUNNEL_CATALOG_REDIS_URL")
}

async fn redis_connection() -> redis::aio::MultiplexedConnection {
    redis::Client::open(redis_url())
        .expect("open Redis")
        .get_multiplexed_async_connection()
        .await
        .expect("connect Redis")
}

fn prefix(namespace: &str) -> String {
    format!("tunnel-catalog:{namespace}:")
}

fn group_key(namespace: &str, tenant: Uuid, service: Uuid, group: Uuid) -> String {
    format!(
        "{}idx:exit_node_group:{tenant}:{service}:{group}",
        prefix(namespace)
    )
}

fn devices_key(namespace: &str, tenant: Uuid) -> String {
    format!("{}idx:devices:{tenant}", prefix(namespace))
}

fn services_key(namespace: &str, tenant: Uuid, device: Uuid) -> String {
    format!("{}idx:services:{tenant}:{device}", prefix(namespace))
}

fn generation_key(namespace: &str) -> String {
    format!("{}meta:catalog_generation", prefix(namespace))
}

fn group_marker_key(namespace: &str) -> String {
    format!("{}meta:exit_node_group_index", prefix(namespace))
}

fn group_capabilities(group: Uuid) -> serde_json::Value {
    serde_json::json!({
        "operations": ["echo:invoke"],
        "exit_node_group_id": group.to_string(),
    })
}

fn http_group_capabilities(group: Uuid) -> serde_json::Value {
    serde_json::json!({
        "operations": ["http:invoke"],
        "http_forward_profile": "http-proxy-v1",
        "exit_node_group_id": group.to_string(),
    })
}

fn indexed_http_fixture() -> (CatalogFixture, Uuid, Uuid, Uuid, Uuid) {
    let mut records = fixture();
    let tenant = records.tenants[0].tenant_id;
    let device = records.devices[0].device_id;
    let service = records.services[0].service_id;
    let group = Uuid::new_v4();
    records.services[0].service_type = "http-forward".into();
    records.services[0].capabilities = http_group_capabilities(group);
    records.grants[0].permissions = PermissionSet {
        operations: BTreeSet::from(["http:invoke".into()]),
    };
    (records, tenant, device, service, group)
}

fn noncanonical_group_capabilities(group: Uuid) -> serde_json::Value {
    serde_json::json!({
        "operations": ["echo:invoke"],
        "exit_node_group_id": format!("{{{group}}}"),
    })
}

async fn seeded(records: CatalogFixture, label: &str) -> (RedisCatalog, String) {
    let namespace = format!("test-exit-groups-{label}-{}", Uuid::new_v4().simple());
    let catalog = RedisCatalog::connect_for_recovery(&redis_url(), &namespace, INCARNATION)
        .await
        .expect("connect Redis catalog");
    catalog
        .activate_deployment_incarnation()
        .await
        .expect("activate fixture incarnation");
    catalog.seed_fixture(&records).await.expect("seed fixture");
    (catalog, namespace)
}

#[cfg(feature = "fleet-fixture")]
#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn fleet_pages_are_disposable_bounded_and_preserve_visibility_and_group_generation() {
    let (records, tenant_id, _, service_id, _) = indexed_http_fixture();
    let caller = AuthenticatedConsumer {
        tenant_id,
        principal_id: records.users[0].user_id,
    };
    let group = Uuid::new_v4();
    let owner = fixture();
    let user = &owner.users[0];
    let identity = &owner.identities[0];
    let mut membership = owner.memberships[0].clone();
    membership.tenant_id = tenant_id;
    let mut rows = Vec::new();
    for index in 0..16 {
        let device_id = Uuid::new_v4();
        let device = FixtureDevice {
            device_id,
            owner_user_id: user.user_id,
            last_seen_at: None,
            ..records.devices[0].clone()
        };
        let credential = CredentialRecord {
            device_id,
            credential_id: Uuid::new_v4(),
            spki_fingerprint: format!("{:064x}", device_id.as_u128()),
            ..records.credentials[0].clone()
        };
        let mut service = ServiceSpec {
            device_id,
            ..records.services[0].clone()
        };
        service.capabilities = http_group_capabilities(group);
        if index % 2 == 1 {
            service
                .capabilities
                .as_object_mut()
                .unwrap()
                .remove("exit_node_group_id");
        }
        let grant = GrantSpec {
            device_id,
            expires_at: None,
            ..records.grants[0].clone()
        };
        rows.push((device, credential, service, grant));
    }

    let (other, _) = seeded(fixture(), "unrelated").await;
    assert!(matches!(
        other
            .add_fleet_fixture_page(user, identity, &membership, &rows)
            .await,
        Err(CatalogError::InvalidInput(_))
    ));
    cleanup(&other).await;

    let suffix = Uuid::new_v4().simple();
    let namespace = format!("test-http-fleet-{suffix}");
    let catalog =
        RedisCatalog::connect_for_recovery(&redis_url(), &namespace, &format!("fleet-{suffix}"))
            .await
            .unwrap();
    catalog.activate_deployment_incarnation().await.unwrap();
    assert!(matches!(
        catalog
            .add_fleet_fixture_page(user, identity, &membership, &rows)
            .await,
        Err(CatalogError::Conflict(_))
    ));
    catalog.seed_fixture(&records).await.unwrap();
    let mut connection = redis_connection().await;
    let generation: u64 = connection.get(generation_key(&namespace)).await.unwrap();

    let mut invalid = rows.clone();
    invalid[15].3.tenant_id = Uuid::new_v4();
    let mut oversized = rows.clone();
    oversized[15].2.display_name = "x".repeat(512 * 1024);
    let mut duplicate = rows.clone();
    duplicate[15].1.spki_fingerprint = duplicate[0].1.spki_fingerprint.clone();
    let mut too_many = rows.clone();
    too_many.push(rows[0].clone());
    for bad in [&[][..], &invalid, &oversized, &duplicate, &too_many] {
        assert!(matches!(
            catalog
                .add_fleet_fixture_page(user, identity, &membership, bad)
                .await,
            Err(CatalogError::InvalidInput(_))
        ));
    }
    assert_eq!(
        connection
            .get::<_, u64>(generation_key(&namespace))
            .await
            .unwrap(),
        generation
    );

    catalog
        .add_fleet_fixture_page(user, identity, &membership, &rows)
        .await
        .unwrap();
    assert!(matches!(
        catalog
            .add_fleet_fixture_page(user, identity, &membership, &rows)
            .await,
        Err(CatalogError::Conflict(_))
    ));
    for key in [generation_key(&namespace), group_marker_key(&namespace)] {
        assert_eq!(
            connection.get::<_, u64>(key).await.unwrap(),
            generation + 1 + 3 * 16
        );
    }
    let members = catalog
        .exit_group_candidates(&caller, service_id, group, Utc::now())
        .await
        .unwrap();
    let expected = rows
        .iter()
        .step_by(2)
        .map(|row| row.0.device_id)
        .collect::<BTreeSet<_>>();
    assert_eq!(
        members
            .into_iter()
            .map(|m| m.device_id)
            .collect::<BTreeSet<_>>(),
        expected
    );
    let visible = catalog
        .list_devices_filtered(&caller, &DeviceListFilter::default(), Utc::now())
        .await
        .unwrap();
    assert_eq!(visible.len(), rows.len() + 1);
    cleanup(&catalog).await;
}

async fn cleanup(catalog: &RedisCatalog) {
    catalog
        .cleanup_fixture_namespace()
        .await
        .expect("cleanup Redis namespace");
}

async fn claim_owner(catalog: &RedisCatalog, tenant: Uuid, device: Uuid, label: &str) {
    catalog
        .claim_owner(&OwnerClaimRequest {
            deployment_incarnation: INCARNATION.to_owned(),
            tenant_id: tenant,
            device_id: device,
            node_id: format!("exit-group-node-{label}"),
            boot_id: format!("exit-group-boot-{label}"),
            session_id: format!("exit-group-session-{label}"),
            lease_expires_at: Utc::now() + Duration::seconds(20),
        })
        .await
        .expect("claim fresh device owner");
}

fn principal(records: &CatalogFixture, tenant: Uuid) -> AuthenticatedConsumer {
    let user = records
        .memberships
        .iter()
        .find(|membership| membership.tenant_id == tenant && membership.active)
        .expect("active tenant membership")
        .user_id;
    AuthenticatedConsumer {
        tenant_id: tenant,
        principal_id: user,
    }
}

async fn combined_group_read(
    catalog: &RedisCatalog,
    records: &CatalogFixture,
    who: &AuthenticatedConsumer,
    service_id: Uuid,
    group_id: Uuid,
    capabilities: &[serde_json::Value],
) -> tunnel_catalog::ServiceCandidates {
    let identity = records
        .identities
        .iter()
        .find(|identity| identity.user_id == who.principal_id)
        .expect("principal identity");
    let query = ServiceOwnerQuery {
        group_id: Some(group_id),
        service_id,
        service_type: "echo",
        operation: "echo:invoke",
        capabilities,
    };
    let (resolved, snapshot) = catalog
        .resolve_consumer_for_service(
            &identity.issuer,
            &identity.subject,
            Some(who.tenant_id),
            ServiceQuery::Group(query),
            Utc::now(),
        )
        .await
        .expect("combined group lookup")
        .expect("consumer resolved");
    assert_eq!(resolved, *who);
    match snapshot {
        Some(ServiceRead::Group(candidates)) => candidates,
        other => panic!("expected group candidates, got {other:?}"),
    }
}

fn device_ids(devices: &[FixtureDevice]) -> BTreeSet<Uuid> {
    devices.iter().map(|device| device.device_id).collect()
}

fn candidate_ids(candidates: &[tunnel_catalog::DeviceSummary]) -> BTreeSet<Uuid> {
    candidates.iter().map(|device| device.device_id).collect()
}

fn day2_device(records: &CatalogFixture, seed: u128) -> (FixtureDevice, CredentialRecord) {
    let tenant_id = records.tenants[0].tenant_id;
    let owner_user_id = records.users[0].user_id;
    let device_id = Uuid::new_v4();
    let now = Utc::now();
    (
        FixtureDevice {
            tenant_id,
            device_id,
            owner_user_id,
            display_name: format!("day2-{seed}"),
            active: true,
            last_seen_at: None,
        },
        CredentialRecord {
            tenant_id,
            device_id,
            credential_id: Uuid::new_v4(),
            spki_fingerprint: format!("{seed:064x}"),
            serial: Some(format!("day2-serial-{seed}")),
            not_before: now - Duration::seconds(1),
            expires_at: now + Duration::hours(1),
            revoked_at: None,
            active: true,
        },
    )
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn redis_exit_group_seed_and_day2_index_select_the_tenant_scoped_pair() {
    let mut records = fixture();
    let tenant = records.tenants[0].tenant_id;
    let service = records.services[0].service_id;
    let group_a = Uuid::new_v4();
    let group_b = Uuid::new_v4();
    records.services[0].capabilities = group_capabilities(group_a);
    let first_a = records.devices[0].device_id;
    let second_a = sibling(&mut records);
    let third_b = sibling(&mut records);
    records.services[2].capabilities = group_capabilities(group_b);

    let (foreign_principal, foreign_device) = add_second_tenant(&mut records);
    let foreign_service = records.services.last_mut().expect("foreign service");
    foreign_service.service_id = service;
    foreign_service.capabilities = group_capabilities(group_a);
    records.grants.last_mut().expect("foreign grant").service_id = service;

    let (catalog, namespace) = seeded(records.clone(), "seed-day2").await;
    let mut connection = redis_connection().await;
    let group_a_members: BTreeSet<String> = [first_a, second_a]
        .into_iter()
        .map(|id| id.to_string())
        .collect();
    let group_a_key = group_key(&namespace, tenant, service, group_a);
    let actual: BTreeSet<String> = connection
        .smembers(&group_a_key)
        .await
        .expect("read seeded group reverse index");
    assert_eq!(actual, group_a_members);
    let other: Vec<String> = connection
        .smembers(group_key(&namespace, tenant, service, group_b))
        .await
        .expect("read independent group");
    assert_eq!(other, vec![third_b.to_string()]);
    let foreign_key = group_key(&namespace, foreign_principal.tenant_id, service, group_a);
    let foreign_members: Vec<String> = connection.smembers(&foreign_key).await.unwrap();
    assert_eq!(foreign_members, vec![foreign_device.to_string()]);
    let marker: String = connection
        .get(group_marker_key(&namespace))
        .await
        .expect("read group index marker");
    let generation: String = connection
        .get(generation_key(&namespace))
        .await
        .expect("read catalog generation");
    assert_eq!(marker, generation);

    // Add a real day-2 device/service carrying a group hint. The edge is
    // added atomically with the service and the generation marker advances.
    let (new_device, credential) = day2_device(&records, 11);
    let new_service_id = Uuid::new_v4();
    catalog
        .add_device(&new_device, &credential)
        .await
        .expect("add day2 device");
    catalog
        .add_service(&ServiceSpec {
            tenant_id: tenant,
            device_id: new_device.device_id,
            service_id: new_service_id,
            service_type: "echo".into(),
            display_name: "day2 echo".into(),
            capabilities: group_capabilities(group_a),
            version: 1,
            active: true,
        })
        .await
        .expect("add day2 grouped service");
    let who = principal(&records, tenant);
    catalog
        .upsert_grant(&GrantSpec {
            tenant_id: tenant,
            principal_id: who.principal_id,
            device_id: new_device.device_id,
            service_id: new_service_id,
            permissions: PermissionSet {
                operations: BTreeSet::from(["echo:invoke".into()]),
            },
            constraints: serde_json::json!({"max_bytes": 4096}),
            expires_at: Some(Utc::now() + Duration::hours(1)),
            active: true,
        })
        .await
        .expect("add fresh day2 grant");
    claim_owner(&catalog, tenant, new_device.device_id, "day2").await;
    let day2_key = group_key(&namespace, tenant, new_service_id, group_a);
    let day2_members: Vec<String> = connection.smembers(&day2_key).await.unwrap();
    assert_eq!(day2_members, vec![new_device.device_id.to_string()]);
    let marker_after: String = connection
        .get(group_marker_key(&namespace))
        .await
        .expect("read updated group index marker");
    let generation_after: String = connection
        .get(generation_key(&namespace))
        .await
        .expect("read updated catalog generation");
    assert_eq!(marker_after, generation_after);

    let day2_caps = [group_capabilities(group_a)];
    let day2_read = combined_group_read(
        &catalog,
        &records,
        &who,
        new_service_id,
        group_a,
        &day2_caps,
    )
    .await;
    assert_eq!(
        candidate_ids(&day2_read.visible),
        BTreeSet::from([new_device.device_id])
    );
    assert_eq!(
        day2_read.authorized.as_ref().map(|owners| owners.len()),
        Some(1)
    );

    let small = catalog
        .clone()
        .with_max_list_items(2)
        .expect("small list bound");
    claim_owner(&catalog, tenant, first_a, "a").await;
    claim_owner(&catalog, tenant, second_a, "b").await;
    let raw_error = small
        .list_devices_filtered(
            &who,
            &DeviceListFilter {
                service_id: Some(service),
                ..DeviceListFilter::default()
            },
            Utc::now(),
        )
        .await
        .expect_err("raw tenant scan must exceed the two-device bound");
    assert!(matches!(
        raw_error,
        CatalogError::Conflict("Redis catalog list bound")
    ));
    let caps = [group_capabilities(group_a)];
    let combined = combined_group_read(&small, &records, &who, service, group_a, &caps).await;
    assert_eq!(
        combined
            .visible
            .iter()
            .map(|device| device.device_id)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([first_a, second_a])
    );
    assert_eq!(
        combined.authorized.as_ref().map(|owners| owners.len()),
        Some(2)
    );
    let local = small
        .exit_group_candidates(&who, service, group_a, Utc::now())
        .await
        .expect("local indexed group lookup");
    assert_eq!(candidate_ids(&local), BTreeSet::from([first_a, second_a]));
    assert_eq!(candidate_ids(&local).len(), 2);

    // The same service UUID in the other tenant never leaks into this pair.
    let foreign = small
        .exit_group_candidates(&foreign_principal, service, group_a, Utc::now())
        .await
        .expect("foreign tenant group lookup");
    assert_eq!(candidate_ids(&foreign), BTreeSet::from([foreign_device]));
    assert_eq!(device_ids(&records.devices).len(), 4);
    cleanup(&catalog).await;
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn redis_exit_group_filters_inactive_revoked_and_stale_reverse_members() {
    let mut records = fixture();
    let tenant = records.tenants[0].tenant_id;
    let service = records.services[0].service_id;
    let group_a = Uuid::new_v4();
    let group_b = Uuid::new_v4();
    records.services[0].capabilities = group_capabilities(group_a);
    let first_a = records.devices[0].device_id;
    let second_a = sibling(&mut records);
    let inactive_b = sibling(&mut records);
    records.services[2].capabilities = group_capabilities(group_b);
    records.devices[2].active = false;
    records.grants[2].active = false;
    let (catalog, namespace) = seeded(records.clone(), "filters").await;
    let who = principal(&records, tenant);
    claim_owner(&catalog, tenant, first_a, "filter-a").await;
    claim_owner(&catalog, tenant, second_a, "filter-b").await;
    let group_a_key = group_key(&namespace, tenant, service, group_a);
    let group_b_key = group_key(&namespace, tenant, service, group_b);
    let mut connection = redis_connection().await;
    assert_eq!(
        connection
            .smembers::<_, Vec<String>>(&group_a_key)
            .await
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        connection
            .smembers::<_, Vec<String>>(&group_b_key)
            .await
            .unwrap(),
        vec![inactive_b.to_string()]
    );

    let indexed = catalog
        .exit_group_candidates(&who, service, group_a, Utc::now())
        .await
        .expect("indexed active group lookup");
    assert_eq!(candidate_ids(&indexed), BTreeSet::from([first_a, second_a]));
    let inactive = catalog
        .exit_group_candidates(&who, service, group_b, Utc::now())
        .await
        .expect("inactive group lookup");
    assert!(inactive.is_empty(), "inactive device must not be visible");

    // A reverse-set member is not authoritative when the tenant/device index
    // or the per-device service index no longer names it.
    connection
        .srem::<_, _, usize>(devices_key(&namespace, tenant), first_a.to_string())
        .await
        .expect("remove tenant device membership");
    let after_device_srem = catalog
        .exit_group_candidates(&who, service, group_a, Utc::now())
        .await
        .expect("group lookup after device membership removal");
    assert_eq!(
        candidate_ids(&after_device_srem),
        BTreeSet::from([second_a])
    );
    connection
        .sadd::<_, _, usize>(devices_key(&namespace, tenant), first_a.to_string())
        .await
        .expect("restore tenant device membership");
    connection
        .srem::<_, _, usize>(
            services_key(&namespace, tenant, first_a),
            service.to_string(),
        )
        .await
        .expect("remove per-device service membership");
    let after_service_srem = catalog
        .exit_group_candidates(&who, service, group_a, Utc::now())
        .await
        .expect("group lookup after service membership removal");
    assert_eq!(
        candidate_ids(&after_service_srem),
        BTreeSet::from([second_a])
    );
    assert!(
        connection
            .sismember::<_, _, bool>(&group_a_key, first_a.to_string())
            .await
            .expect("stale reverse membership")
    );

    // Revoke the remaining grant and then the device. The reverse hint stays
    // present, but authoritative grant/device state removes both candidates.
    catalog
        .revoke_grant(tenant, who.principal_id, second_a, service, Utc::now())
        .await
        .expect("revoke remaining grant");
    let after_grant = catalog
        .exit_group_candidates(&who, service, group_a, Utc::now())
        .await
        .expect("group lookup after grant revocation");
    assert!(after_grant.is_empty());
    catalog
        .revoke_device(tenant, first_a, Utc::now())
        .await
        .expect("revoke device");
    let after_device = catalog
        .exit_group_candidates(&who, service, group_a, Utc::now())
        .await
        .expect("group lookup after device revocation");
    assert!(after_device.is_empty());
    cleanup(&catalog).await;
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn redis_exit_group_legacy_marker_and_noncanonical_hint_return_bounded_superset() {
    let mut records = fixture();
    let tenant = records.tenants[0].tenant_id;
    let service = records.services[0].service_id;
    let group = Uuid::new_v4();
    records.services[0].capabilities = group_capabilities(group);
    let canonical = records.devices[0].device_id;
    let noncanonical = sibling(&mut records);
    records.services[1].capabilities = noncanonical_group_capabilities(group);
    let (catalog, namespace) = seeded(records.clone(), "legacy").await;
    let who = principal(&records, tenant);
    let reverse_key = group_key(&namespace, tenant, service, group);
    let mut connection = redis_connection().await;
    let indexed: Vec<String> = connection.smembers(&reverse_key).await.unwrap();
    assert_eq!(indexed, vec![canonical.to_string()]);

    // With a current marker, only the canonical reverse edge is consulted.
    let current = catalog
        .exit_group_candidates(&who, service, group, Utc::now())
        .await
        .expect("canonical indexed lookup");
    assert_eq!(candidate_ids(&current), BTreeSet::from([canonical]));

    // A legacy namespace with a small tenant scan is compatible: it returns
    // a service-visible superset and leaves exact group validation to relay.
    connection
        .del::<_, usize>(group_marker_key(&namespace))
        .await
        .expect("remove legacy marker");
    let over_bound = catalog
        .clone()
        .with_max_list_items(1)
        .expect("one-item legacy list bound")
        .exit_group_candidates(&who, service, group, Utc::now())
        .await
        .expect_err("legacy fallback must reject a raw scan over the bound");
    assert!(matches!(
        over_bound,
        CatalogError::Conflict("exit node group index requires a rebuild")
    ));
    let fallback = catalog
        .clone()
        .with_max_list_items(2)
        .expect("small legacy list bound")
        .exit_group_candidates(&who, service, group, Utc::now())
        .await
        .expect("bounded legacy fallback");
    assert_eq!(
        candidate_ids(&fallback),
        BTreeSet::from([canonical, noncanonical])
    );
    cleanup(&catalog).await;
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn redis_exit_group_stale_generation_disables_later_index_hints_until_rebuild() {
    let mut records = fixture();
    let tenant = records.tenants[0].tenant_id;
    let service = records.services[0].service_id;
    let group = Uuid::new_v4();
    records.services[0].capabilities = group_capabilities(group);
    let first = records.devices[0].device_id;
    let second = sibling(&mut records);
    sibling(&mut records);
    records.services[2].capabilities = group_capabilities(Uuid::new_v4());
    let (catalog, namespace) = seeded(records.clone(), "stale-generation").await;
    let group_index_key = group_key(&namespace, tenant, service, group);
    let mut connection = redis_connection().await;
    let old_marker: String = connection.get(group_marker_key(&namespace)).await.unwrap();
    let old_generation: String = connection.get(generation_key(&namespace)).await.unwrap();
    assert_eq!(old_marker, old_generation);
    let incremented: i64 = connection
        .incr(generation_key(&namespace), 1)
        .await
        .unwrap();
    assert_ne!(incremented.to_string(), old_marker);

    // This later writer sees the old marker and advances the catalog without
    // re-validating or promoting the stale reverse index.
    let (new_device, credential) = day2_device(&records, 17);
    catalog
        .add_device(&new_device, &credential)
        .await
        .expect("later day2 device write");
    catalog
        .add_service(&ServiceSpec {
            tenant_id: tenant,
            device_id: new_device.device_id,
            service_id: service,
            service_type: "echo".into(),
            display_name: "stale-index service".into(),
            capabilities: group_capabilities(group),
            version: 1,
            active: true,
        })
        .await
        .expect("later grouped service write");
    let current_marker: String = connection.get(group_marker_key(&namespace)).await.unwrap();
    let current_generation: String = connection.get(generation_key(&namespace)).await.unwrap();
    assert_ne!(current_marker, current_generation);
    assert!(
        !connection
            .sismember::<_, _, bool>(&group_index_key, new_device.device_id.to_string())
            .await
            .unwrap()
    );

    let small = catalog
        .with_max_list_items(2)
        .expect("small stale-index list bound");
    let who = principal(&records, tenant);
    let error = small
        .exit_group_candidates(&who, service, group, Utc::now())
        .await
        .expect_err("stale marker must not serve a large raw scan");
    assert!(matches!(
        error,
        CatalogError::Conflict("exit node group index requires a rebuild")
    ));

    // The stale index never starts serving simply because the old members are
    // still present; this is the fence that forces an explicit rebuild.
    let retained: BTreeSet<String> = connection.smembers(&group_index_key).await.unwrap();
    assert_eq!(
        retained,
        BTreeSet::from([first.to_string(), second.to_string()])
    );
    cleanup(&small).await;
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn redis_exit_group_rebuild_refuses_live_owner_without_changing_published_index() {
    let mut records = fixture();
    let tenant = records.tenants[0].tenant_id;
    let service = records.services[0].service_id;
    let device = records.devices[0].device_id;
    let group = Uuid::new_v4();
    records.services[0].capabilities = group_capabilities(group);
    let (catalog, namespace) = seeded(records, "live-owner").await;
    claim_owner(&catalog, tenant, device, "live").await;
    let mut connection = redis_connection().await;
    let generation: String = connection.get(generation_key(&namespace)).await.unwrap();
    let marker: String = connection.get(group_marker_key(&namespace)).await.unwrap();
    assert_eq!(marker, generation);
    assert!(matches!(
        catalog.rebuild_exit_node_group_index().await,
        Err(CatalogError::Conflict(
            "exit-node group rebuild owner lease"
        ))
    ));
    let after: String = connection.get(generation_key(&namespace)).await.unwrap();
    let published: String = connection.get(group_marker_key(&namespace)).await.unwrap();
    let members: Vec<String> = connection
        .smembers(group_key(&namespace, tenant, service, group))
        .await
        .unwrap();
    assert_eq!(after, generation);
    assert_eq!(published, marker);
    assert_eq!(members, vec![device.to_string()]);
    assert!(
        catalog
            .current_owner(tenant, device, Utc::now())
            .await
            .unwrap()
            .is_some()
    );
    cleanup(&catalog).await;
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn redis_exit_group_rebuild_counts_edges_across_tenants_and_repairs_generation_marker() {
    let mut records = fixture();
    let tenant = records.tenants[0].tenant_id;
    let service = records.services[0].service_id;
    let group_a = Uuid::new_v4();
    let group_b = Uuid::new_v4();
    records.services[0].capabilities = group_capabilities(group_a);
    let first_a = records.devices[0].device_id;
    let second_a = sibling(&mut records);
    let third_b = sibling(&mut records);
    records.services[2].capabilities = group_capabilities(group_b);
    let (foreign_principal, foreign_device) = add_second_tenant(&mut records);
    records.services.last_mut().unwrap().service_id = service;
    records.services.last_mut().unwrap().capabilities = group_capabilities(group_a);
    records.grants.last_mut().unwrap().service_id = service;
    let (catalog, namespace) = seeded(records.clone(), "rebuild").await;
    let mut connection = redis_connection().await;
    for key in [
        group_key(&namespace, tenant, service, group_a),
        group_key(&namespace, tenant, service, group_b),
        group_key(&namespace, foreign_principal.tenant_id, service, group_a),
    ] {
        connection
            .del::<_, usize>(key)
            .await
            .expect("remove reverse index");
    }
    connection
        .del::<_, usize>(group_marker_key(&namespace))
        .await
        .expect("remove group marker");
    let bumped: i64 = connection
        .incr(generation_key(&namespace), 1)
        .await
        .unwrap();
    let rebuilt = catalog
        .rebuild_exit_node_group_index()
        .await
        .expect("rebuild group reverse index");
    assert_eq!(rebuilt, 4, "two A edges, one B edge and one foreign edge");
    let marker: String = connection.get(group_marker_key(&namespace)).await.unwrap();
    assert_eq!(
        marker,
        (bumped + 1).to_string(),
        "rebuild advances the generation once before publishing the marker"
    );
    let generation: String = connection.get(generation_key(&namespace)).await.unwrap();
    assert_eq!(marker, generation);
    let a_members: BTreeSet<String> = connection
        .smembers(group_key(&namespace, tenant, service, group_a))
        .await
        .unwrap();
    assert_eq!(
        a_members,
        BTreeSet::from([first_a.to_string(), second_a.to_string()])
    );
    let b_members: Vec<String> = connection
        .smembers(group_key(&namespace, tenant, service, group_b))
        .await
        .unwrap();
    assert_eq!(b_members, vec![third_b.to_string()]);
    let foreign_members: Vec<String> = connection
        .smembers(group_key(
            &namespace,
            foreign_principal.tenant_id,
            service,
            group_a,
        ))
        .await
        .unwrap();
    assert_eq!(foreign_members, vec![foreign_device.to_string()]);

    // A later old-writer increment fences the repaired marker again; callers
    // must rebuild rather than trust a marker from the previous generation.
    let next: i64 = connection
        .incr(generation_key(&namespace), 1)
        .await
        .unwrap();
    assert_ne!(
        connection
            .get::<_, String>(group_marker_key(&namespace))
            .await
            .unwrap(),
        next.to_string()
    );
    cleanup(&catalog).await;
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn redis_exit_group_rebuild_rejects_invalid_fixture_marker_without_mutation() {
    let (records, tenant, device, service, group) = indexed_http_fixture();
    let (catalog, namespace) = seeded(records, "rebuild-http-invalid-fixture-marker").await;
    let mut connection = redis_connection().await;
    let group_members: BTreeSet<String> = connection
        .smembers(group_key(&namespace, tenant, service, group))
        .await
        .expect("read indexed HTTP group");
    assert_eq!(group_members, BTreeSet::from([device.to_string()]));
    let generation_before: String = connection
        .get(generation_key(&namespace))
        .await
        .expect("read catalog generation before invalid marker");
    let marker_before: String = connection
        .get(group_marker_key(&namespace))
        .await
        .expect("read group marker before invalid marker");
    assert_eq!(marker_before, generation_before);

    let fixture_guard = format!("{}meta:fixture_seeded", prefix(&namespace));
    connection
        .set::<_, _, ()>(&fixture_guard, "0")
        .await
        .expect("write invalid fixture marker");
    catalog
        .rebuild_exit_node_group_index()
        .await
        .expect_err("invalid provisioned metadata must refuse before rebuild");
    let generation_after: String = connection
        .get(generation_key(&namespace))
        .await
        .expect("read catalog generation after invalid marker");
    let marker_after: String = connection
        .get(group_marker_key(&namespace))
        .await
        .expect("read group marker after invalid marker");
    assert_eq!(generation_after, generation_before);
    assert_eq!(marker_after, marker_before);

    connection
        .set::<_, _, ()>(&fixture_guard, "1")
        .await
        .expect("restore fixture marker");
    cleanup(&catalog).await;
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn redis_exit_group_rebuild_rejects_missing_http_source_edges_and_repairs_after_restore() {
    for (label, missing_edge) in [
        ("service", "service"),
        ("device", "device"),
        ("tenant", "tenant"),
    ] {
        let (records, tenant, device, service, group) = indexed_http_fixture();
        let (catalog, namespace) = seeded(records, &format!("rebuild-http-missing-{label}")).await;
        let mut connection = redis_connection().await;
        let group_index = group_key(&namespace, tenant, service, group);
        let initial_members: BTreeSet<String> = connection
            .smembers(&group_index)
            .await
            .expect("read indexed HTTP group before source-edge removal");
        assert_eq!(initial_members, BTreeSet::from([device.to_string()]));
        let generation_before: String = connection
            .get(generation_key(&namespace))
            .await
            .expect("read catalog generation before source-edge removal");
        let marker_before: String = connection
            .get(group_marker_key(&namespace))
            .await
            .expect("read group marker before source-edge removal");
        assert_eq!(marker_before, generation_before);

        let tenants_index = format!("{}idx:tenants", prefix(&namespace));
        match missing_edge {
            "service" => {
                connection
                    .srem::<_, _, usize>(
                        services_key(&namespace, tenant, device),
                        service.to_string(),
                    )
                    .await
                    .expect("remove service source edge");
            }
            "device" => {
                connection
                    .srem::<_, _, usize>(devices_key(&namespace, tenant), device.to_string())
                    .await
                    .expect("remove device source edge");
            }
            "tenant" => {
                connection
                    .srem::<_, _, usize>(&tenants_index, tenant.to_string())
                    .await
                    .expect("remove tenant source edge");
            }
            _ => unreachable!("test source edge"),
        }

        catalog
            .rebuild_exit_node_group_index()
            .await
            .expect_err("missing source edge must refuse rebuild");
        let generation_after_failure: String = connection
            .get(generation_key(&namespace))
            .await
            .expect("read catalog generation after failed rebuild");
        let marker_after_failure: Option<String> = connection
            .get(group_marker_key(&namespace))
            .await
            .expect("read group marker after failed rebuild");
        assert_ne!(generation_after_failure, generation_before);
        assert_ne!(
            marker_after_failure.as_deref(),
            Some(generation_after_failure.as_str()),
            "failed rebuild must not publish a current partial marker"
        );

        match missing_edge {
            "service" => {
                connection
                    .sadd::<_, _, usize>(
                        services_key(&namespace, tenant, device),
                        service.to_string(),
                    )
                    .await
                    .expect("restore service source edge");
            }
            "device" => {
                connection
                    .sadd::<_, _, usize>(devices_key(&namespace, tenant), device.to_string())
                    .await
                    .expect("restore device source edge");
            }
            "tenant" => {
                connection
                    .sadd::<_, _, usize>(&tenants_index, tenant.to_string())
                    .await
                    .expect("restore tenant source edge");
            }
            _ => unreachable!("test source edge"),
        }

        let rebuilt = catalog
            .rebuild_exit_node_group_index()
            .await
            .expect("rebuild after source-edge repair");
        assert_eq!(rebuilt, 1);
        let generation_after_repair: String = connection
            .get(generation_key(&namespace))
            .await
            .expect("read catalog generation after repair");
        let marker_after_repair: String = connection
            .get(group_marker_key(&namespace))
            .await
            .expect("read group marker after repair");
        assert_eq!(marker_after_repair, generation_after_repair);
        let repaired_members: BTreeSet<String> = connection
            .smembers(&group_index)
            .await
            .expect("read repaired indexed HTTP group");
        assert_eq!(repaired_members, BTreeSet::from([device.to_string()]));
        cleanup(&catalog).await;
    }
}

/// A group of 32 is read in one go, each member with its own grant and owner.
/// One more is listed only, and the relay refuses that group.
#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn redis_exit_group_of_32_is_read_together_and_33_are_only_listed() {
    let mut records = fixture();
    let tenant = records.tenants[0].tenant_id;
    let service = records.services[0].service_id;
    let group = Uuid::new_v4();
    // More options than a group needs, as WebSockets are.
    let mut capabilities = group_capabilities(group);
    capabilities["proxy_options"] = serde_json::json!({"websockets": true});
    records.services[0].capabilities = capabilities.clone();
    while records.devices.len() < 33 {
        sibling(&mut records);
    }
    for service in &mut records.services {
        service.capabilities = capabilities.clone();
    }
    let (catalog, _) = seeded(records.clone(), "whole").await;
    let who = principal(&records, tenant);
    let read = async || combined_group_read(&catalog, &records, &who, service, group, &[]).await;

    let listed = read().await;
    assert_eq!(listed.visible.len(), 33);
    assert!(listed.authorized.is_none());

    let [removed, denied, online] = [0, 1, 2].map(|n| records.devices[n].device_id);
    catalog
        .revoke_grant(tenant, who.principal_id, removed, service, Utc::now())
        .await
        .expect("take one member away");
    let grant = records.grants.iter().find(|it| it.device_id == denied);
    catalog
        .upsert_grant(&GrantSpec {
            permissions: PermissionSet {
                operations: BTreeSet::from(["other".into()]),
            },
            ..grant.expect("its grant").clone()
        })
        .await
        .expect("allow one member something else");
    claim_owner(&catalog, tenant, online, "a").await;
    let whole = read().await;
    assert_eq!(whole.visible.len(), 32);
    let authorized = whole.authorized.expect("read together");
    assert_eq!(authorized.len(), 31);
    assert!(!authorized.contains_key(&removed) && !authorized.contains_key(&denied));
    for (device, (grant, owner)) in &authorized {
        assert!(grant.permits(&who, *device, service, "echo:invoke", Utc::now()));
        assert_eq!(owner.is_some(), *device == online);
    }
    cleanup(&catalog).await;
}
