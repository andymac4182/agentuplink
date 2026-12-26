//! Redis authority integration coverage.
//!
//! The default workspace suite leaves this test ignored because Redis is an
//! external authority. The M1 harness runs it explicitly with a disposable
//! primary and a unique namespace; a missing URL is an error, never a pass.

use chrono::{Duration, Utc};
use std::collections::BTreeSet;
use tunnel_catalog::{
    AuthenticatedConsumer, Catalog, CatalogFixture, CredentialRecord, DeviceListFilter,
    FixtureDevice, GrantSpec, MembershipRecord, MembershipRole, OwnerClaimRequest, PermissionSet,
    PrincipalIdentity, RESOLVE_NOT_YET_VALID, RedisCatalog, ServiceSpec, TenantRecord, UserRecord,
};
use uuid::Uuid;

#[path = "redis_catalog/dates.rs"]
mod dates;
#[path = "redis_catalog/exit_groups.rs"]
mod exit_groups;

fn fixture() -> CatalogFixture {
    let tenant = Uuid::new_v4();
    let user = Uuid::new_v4();
    let device = Uuid::new_v4();
    let service = Uuid::new_v4();
    let now = Utc::now();
    CatalogFixture {
        tenants: vec![TenantRecord {
            tenant_id: tenant,
            display_name: "M1 Redis fixture".into(),
            active: true,
        }],
        users: vec![UserRecord {
            user_id: user,
            display_name: "fixture user".into(),
        }],
        identities: vec![PrincipalIdentity {
            issuer: "https://issuer.fixture.invalid".into(),
            subject: format!("subject-{user}"),
            user_id: user,
        }],
        memberships: vec![MembershipRecord {
            tenant_id: tenant,
            user_id: user,
            role: MembershipRole::Member,
            active: true,
        }],
        devices: vec![FixtureDevice {
            tenant_id: tenant,
            device_id: device,
            owner_user_id: user,
            display_name: "fixture device".into(),
            active: true,
            last_seen_at: Some(now),
        }],
        credentials: vec![CredentialRecord {
            tenant_id: tenant,
            device_id: device,
            credential_id: Uuid::new_v4(),
            spki_fingerprint: format!("{:064x}", user.as_u128()),
            serial: Some(format!("serial-{device}")),
            not_before: now - Duration::seconds(1),
            expires_at: now + Duration::hours(1),
            revoked_at: None,
            active: true,
        }],
        services: vec![ServiceSpec {
            tenant_id: tenant,
            device_id: device,
            service_id: service,
            service_type: "echo".into(),
            display_name: "fixture echo".into(),
            capabilities: serde_json::json!({"operations":["echo:invoke"]}),
            version: 1,
            active: true,
        }],
        grants: vec![GrantSpec {
            tenant_id: tenant,
            principal_id: user,
            device_id: device,
            service_id: service,
            permissions: PermissionSet {
                operations: BTreeSet::from(["echo:invoke".into()]),
            },
            constraints: serde_json::json!({"max_bytes":4096}),
            expires_at: Some(now + Duration::hours(1)),
            active: true,
        }],
    }
}

fn add_second_tenant(records: &mut CatalogFixture) -> (AuthenticatedConsumer, Uuid) {
    let other = fixture();
    let principal = AuthenticatedConsumer {
        tenant_id: other.tenants[0].tenant_id,
        principal_id: other.users[0].user_id,
    };
    let device_id = other.devices[0].device_id;
    records.tenants.extend(other.tenants);
    records.users.extend(other.users);
    records.identities.extend(other.identities);
    records.memberships.extend(other.memberships);
    records.devices.extend(other.devices);
    records.credentials.extend(other.credentials);
    records.services.extend(other.services);
    records.grants.extend(other.grants);
    (principal, device_id)
}

async fn challenge_at(
    catalog: &RedisCatalog,
    fixture: &CatalogFixture,
    at: chrono::DateTime<Utc>,
) -> Result<Option<tunnel_catalog::DeviceChallengeSnapshot>, tunnel_catalog::CatalogError> {
    catalog
        .authorize_device_challenge(
            &AuthenticatedConsumer {
                tenant_id: fixture.tenants[0].tenant_id,
                principal_id: fixture.users[0].user_id,
            },
            fixture.devices[0].device_id,
            fixture.services[0].service_id,
            &fixture.credentials[0].spki_fingerprint,
            at,
            at,
        )
        .await
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn redis_visible_device_matches_default_list_and_preserves_filters() {
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL")
        .expect("visible-device parity test requires TUNNEL_CATALOG_REDIS_URL");
    let namespace = format!("test-visible-device-parity-{}", Uuid::new_v4());
    let catalog = RedisCatalog::connect_for_recovery(&url, &namespace, "visible-device")
        .await
        .expect("connect Redis catalog");
    catalog
        .activate_deployment_incarnation()
        .await
        .expect("activate visible-device fixture incarnation");

    let mut records = fixture();
    let tenant_a = records.tenants[0].tenant_id;
    let user_a = records.users[0].user_id;
    let device_a = records.devices[0].device_id;
    let duplicate_service = Uuid::new_v4();
    records.services.push(ServiceSpec {
        service_id: duplicate_service,
        version: 2,
        ..records.services[0].clone()
    });
    records.grants.push(GrantSpec {
        service_id: duplicate_service,
        ..records.grants[0].clone()
    });
    let (principal_b, device_b) = add_second_tenant(&mut records);
    catalog.seed_fixture(&records).await.expect("seed fixture");

    let principal_a = AuthenticatedConsumer {
        tenant_id: tenant_a,
        principal_id: user_a,
    };
    let now = Utc::now();
    let listed = catalog
        .list_devices_filtered(&principal_a, &DeviceListFilter::default(), now)
        .await
        .expect("list visible devices");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].device_id, device_a);
    assert_eq!(listed[0].services.len(), 2);
    assert_eq!(
        listed[0]
            .services
            .iter()
            .filter(|service| service.service_type == "echo")
            .count(),
        2,
        "visible listing retains duplicate service labels for identifier selection"
    );

    let visible = catalog
        .visible_device(&principal_a, device_a, now)
        .await
        .expect("targeted visible-device lookup")
        .expect("fixture device is visible");
    assert_eq!(
        visible, listed[0],
        "targeted and default list results stay equal"
    );
    for service_id in [records.services[0].service_id, duplicate_service] {
        let started = Utc::now();
        let (summary, grant) = catalog
            .visible_device_and_grant(&principal_a, device_a, service_id, started)
            .await
            .expect("exact service lookup");
        assert_eq!(summary.as_ref(), Some(&visible));
        let grant = grant.expect("matching indexed service");
        assert_eq!(grant.tenant_id, tenant_a);
        assert_eq!(grant.principal_id, user_a);
        assert_eq!(grant.service_id, service_id);
        assert_eq!(grant.device_id, device_a);
        assert_eq!(grant.read_started_at, started);
        assert!(grant.valid_until <= started + Duration::seconds(5));
        assert!(grant.permissions.allows("echo:invoke"));
    }
    for (principal, device) in [(&principal_b, device_a), (&principal_a, device_b)] {
        assert_eq!(
            catalog
                .visible_device_and_grant(principal, device, duplicate_service, Utc::now())
                .await
                .expect("foreign device"),
            (None, None)
        );
    }
    let (summary, grant) = catalog
        .visible_device_and_grant(
            &principal_a,
            device_a,
            duplicate_service,
            Utc::now() - Duration::seconds(6),
        )
        .await
        .expect("elapsed read");
    assert_eq!(summary.as_ref(), Some(&visible));
    assert!(grant.is_none());

    let filtered = catalog
        .list_devices_filtered(
            &principal_a,
            &DeviceListFilter {
                service_id: Some(duplicate_service),
                owner_user_id: Some(user_a),
                include_inactive: false,
            },
            now,
        )
        .await
        .expect("filtered device list");
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].device_id, device_a);
    assert_eq!(filtered[0].services.len(), 1);
    assert_eq!(filtered[0].services[0].service_id, duplicate_service);
    assert!(
        catalog
            .list_devices_filtered(
                &principal_a,
                &DeviceListFilter {
                    service_id: None,
                    owner_user_id: Some(Uuid::new_v4()),
                    include_inactive: false,
                },
                now,
            )
            .await
            .expect("unmatched owner filter")
            .is_empty()
    );

    assert!(
        catalog
            .visible_device(&principal_a, device_b, now)
            .await
            .expect("cross-tenant targeted lookup")
            .is_none(),
        "a tenant-A principal cannot select the tenant-B device"
    );
    assert!(
        catalog
            .visible_device(&principal_b, device_a, now)
            .await
            .expect("reverse cross-tenant targeted lookup")
            .is_none(),
        "a tenant-B principal cannot select the tenant-A device"
    );

    // Leave the hashes and grants intact. A targeted lookup must honor the
    // indexes even when the identifier is already known to the caller.
    let mut connection = redis::Client::open(url.as_str())
        .expect("open fixture Redis")
        .get_multiplexed_async_connection()
        .await
        .expect("connect to fixture Redis");
    let prefix = format!("tunnel-catalog:{namespace}:idx");
    assert_eq!(
        redis::cmd("SREM")
            .arg(format!("{prefix}:services:{tenant_a}:{device_a}"))
            .arg(duplicate_service.to_string())
            .query_async::<u64>(&mut connection)
            .await
            .expect("remove service index entry"),
        1
    );
    let unindexed = DeviceListFilter {
        service_id: Some(duplicate_service),
        ..DeviceListFilter::default()
    };
    assert!(
        catalog
            .list_devices_filtered(&principal_a, &unindexed, Utc::now())
            .await
            .expect("list by service after index removal")
            .is_empty()
    );
    let selected = catalog
        .visible_device(&principal_a, device_a, Utc::now())
        .await
        .expect("targeted lookup after service removal")
        .expect("other service is still indexed");
    assert_eq!(selected.services.len(), 1);
    assert_eq!(
        selected.services[0].service_id,
        records.services[0].service_id
    );
    assert_eq!(
        catalog
            .visible_device_and_grant(&principal_a, device_a, duplicate_service, Utc::now())
            .await
            .expect("an unindexed service cannot expose its surviving grant"),
        (Some(selected.clone()), None)
    );
    // A stale unindexed record may have a completely different shape.
    // The exact lookup should never read that key.
    redis::cmd("SET")
        .arg(format!(
            "tunnel-catalog:{namespace}:grant:{tenant_a}:{user_a}:{device_a}:{duplicate_service}"
        ))
        .arg("unreadable")
        .query_async::<()>(&mut connection)
        .await
        .unwrap();
    assert_eq!(
        catalog
            .visible_device_and_grant(&principal_a, device_a, duplicate_service, Utc::now())
            .await
            .expect("unindexed record is not consulted"),
        (Some(selected), None)
    );

    assert_eq!(
        redis::cmd("SREM")
            .arg(format!("{prefix}:devices:{tenant_a}"))
            .arg(device_a.to_string())
            .query_async::<u64>(&mut connection)
            .await
            .expect("remove device index entry"),
        1
    );
    assert!(
        catalog
            .visible_device(&principal_a, device_a, Utc::now())
            .await
            .expect("targeted lookup after device index removal")
            .is_none()
    );
    assert_eq!(
        catalog
            .visible_device_and_grant(
                &principal_a,
                device_a,
                records.services[0].service_id,
                Utc::now()
            )
            .await
            .expect("device index is authoritative"),
        (None, None)
    );

    catalog
        .cleanup_fixture_namespace()
        .await
        .expect("cleanup visible-device parity namespace");
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn redis_visible_device_hides_a_deactivated_device() {
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL")
        .expect("visible-device deactivation test requires TUNNEL_CATALOG_REDIS_URL");
    let namespace = format!("test-visible-device-deactivated-{}", Uuid::new_v4());
    let catalog = RedisCatalog::connect_for_recovery(&url, &namespace, "visible-device")
        .await
        .expect("connect Redis catalog");
    catalog
        .activate_deployment_incarnation()
        .await
        .expect("activate deactivation fixture incarnation");
    let records = fixture();
    let principal = AuthenticatedConsumer {
        tenant_id: records.tenants[0].tenant_id,
        principal_id: records.users[0].user_id,
    };
    let device_id = records.devices[0].device_id;
    catalog.seed_fixture(&records).await.expect("seed fixture");
    catalog
        .revoke_device(principal.tenant_id, device_id, Utc::now())
        .await
        .expect("deactivate fixture device");

    assert!(
        catalog
            .visible_device(&principal, device_id, Utc::now())
            .await
            .expect("targeted lookup after deactivation")
            .is_none()
    );
    assert_eq!(
        catalog
            .visible_device_and_grant(
                &principal,
                device_id,
                records.services[0].service_id,
                Utc::now()
            )
            .await
            .expect("deactivated device"),
        (None, None)
    );
    assert!(
        catalog
            .list_devices_filtered(&principal, &DeviceListFilter::default(), Utc::now())
            .await
            .expect("default list after deactivation")
            .is_empty()
    );

    catalog
        .cleanup_fixture_namespace()
        .await
        .expect("cleanup deactivation namespace");
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn redis_visible_device_hides_an_expired_grant() {
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL")
        .expect("visible-device expiry test requires TUNNEL_CATALOG_REDIS_URL");
    let namespace = format!("test-visible-device-expiry-{}", Uuid::new_v4());
    let catalog = RedisCatalog::connect_for_recovery(&url, &namespace, "visible-device")
        .await
        .expect("connect Redis catalog");
    catalog
        .activate_deployment_incarnation()
        .await
        .expect("activate expiry fixture incarnation");
    let records = fixture();
    let principal = AuthenticatedConsumer {
        tenant_id: records.tenants[0].tenant_id,
        principal_id: records.users[0].user_id,
    };
    let device_id = records.devices[0].device_id;
    let service_id = records.services[0].service_id;
    catalog.seed_fixture(&records).await.expect("seed fixture");

    let client = redis::Client::open(url.as_str()).expect("open Redis client");
    let mut connection = client
        .get_multiplexed_async_connection()
        .await
        .expect("connect Redis client");
    let expired_at = (Utc::now() - Duration::seconds(1)).timestamp_micros();
    redis::cmd("HSET")
        .arg(format!(
            "tunnel-catalog:{namespace}:grant:{}:{}:{}:{}",
            principal.tenant_id, principal.principal_id, device_id, service_id
        ))
        .arg("expires_at_us")
        .arg(expired_at)
        .query_async::<()>(&mut connection)
        .await
        .expect("expire fixture grant in Redis");

    assert!(
        catalog
            .visible_device(&principal, device_id, Utc::now())
            .await
            .expect("targeted lookup after grant expiry")
            .is_none()
    );
    assert_eq!(
        catalog
            .visible_device_and_grant(&principal, device_id, service_id, Utc::now())
            .await
            .expect("expired grant"),
        (None, None)
    );
    assert!(
        catalog
            .list_devices_filtered(&principal, &DeviceListFilter::default(), Utc::now())
            .await
            .expect("default list after grant expiry")
            .is_empty()
    );

    catalog
        .cleanup_fixture_namespace()
        .await
        .expect("cleanup expiry namespace");
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn redis_catalog_enforces_authorization_and_owner_fencing() {
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL")
        .expect("M1 Redis harness must set TUNNEL_CATALOG_REDIS_URL");
    let namespace = format!("test-fixture-{}", Uuid::new_v4());
    let catalog = RedisCatalog::connect_for_recovery(&url, &namespace, "fixture-incarnation")
        .await
        .expect("connect Redis catalog");
    catalog
        .activate_deployment_incarnation()
        .await
        .expect("activate explicit fixture incarnation");
    let fixture = fixture();
    catalog.seed_fixture(&fixture).await.expect("seed fixture");

    let principal = AuthenticatedConsumer {
        tenant_id: fixture.tenants[0].tenant_id,
        principal_id: fixture.users[0].user_id,
    };
    let now = Utc::now();
    let device = fixture.devices[0].device_id;
    let service = fixture.services[0].service_id;
    let snapshot = catalog
        .authorize(&principal, device, service, now, now)
        .await
        .expect("authorize fixture")
        .expect("fixture grant visible");
    assert!(snapshot.permissions.allows("echo:invoke"));
    assert_eq!(
        catalog
            .list_devices_filtered(&principal, &DeviceListFilter::default(), now)
            .await
            .expect("list fixture devices")
            .len(),
        1
    );
    let resolved = catalog
        .resolve_device(&fixture.credentials[0].spki_fingerprint, now)
        .await
        .expect("resolve device")
        .expect("credential is live");
    assert_eq!(resolved.device_id, device);

    let first = catalog
        .claim_owner(&OwnerClaimRequest {
            deployment_incarnation: "fixture-incarnation".into(),
            tenant_id: principal.tenant_id,
            device_id: device,
            node_id: "node-a".into(),
            boot_id: "boot-a".into(),
            session_id: "session-a".into(),
            lease_expires_at: Utc::now() + Duration::seconds(10),
        })
        .await
        .expect("claim owner");
    assert!(matches!(
        catalog
            .claim_owner(&OwnerClaimRequest {
                deployment_incarnation: "fixture-incarnation".into(),
                tenant_id: principal.tenant_id,
                device_id: device,
                node_id: "node-b".into(),
                boot_id: "boot-b".into(),
                session_id: "session-b".into(),
                lease_expires_at: Utc::now() + Duration::seconds(10),
            })
            .await,
        Err(tunnel_catalog::CatalogError::OwnerBusy)
    ));
    assert!(
        catalog
            .release_owner(&first.token)
            .await
            .expect("release owner")
    );

    catalog
        .revoke_credential(
            principal.tenant_id,
            device,
            fixture.credentials[0].credential_id,
            Utc::now(),
        )
        .await
        .expect("revoke credential");
    assert!(
        catalog
            .resolve_device(&fixture.credentials[0].spki_fingerprint, Utc::now())
            .await
            .expect("recheck revoked credential")
            .is_none()
    );

    let owner = catalog
        .claim_owner(&OwnerClaimRequest {
            deployment_incarnation: "fixture-incarnation".into(),
            tenant_id: principal.tenant_id,
            device_id: device,
            node_id: "node-a".into(),
            boot_id: "boot-b".into(),
            session_id: "session-b".into(),
            lease_expires_at: Utc::now() + Duration::seconds(10),
        })
        .await
        .expect("claim before device revoke");
    let next_version = catalog
        .revoke_device(principal.tenant_id, device, Utc::now())
        .await
        .expect("revoke device");
    assert!(next_version > resolved.device_version);
    assert!(
        catalog
            .current_owner(principal.tenant_id, device, Utc::now())
            .await
            .expect("current owner")
            .is_none()
    );
    assert!(
        !catalog
            .renew_owner(&owner.token, Utc::now() + Duration::seconds(10))
            .await
            .expect("renew revoked owner")
    );
    assert!(
        catalog
            .claim_owner(&OwnerClaimRequest {
                deployment_incarnation: "fixture-incarnation".into(),
                tenant_id: principal.tenant_id,
                device_id: device,
                node_id: "node-c".into(),
                boot_id: "boot-c".into(),
                session_id: "session-c".into(),
                lease_expires_at: Utc::now() + Duration::seconds(10),
            })
            .await
            .is_err()
    );

    catalog
        .cleanup_fixture_namespace()
        .await
        .expect("cleanup fixture namespace");
}

/// M6-C464: the challenge read returns the grant, current owner and matching
/// credential from one authoritative Redis operation.  This is intentionally
/// opt-in: the shared Redis authority is never flushed by the test.
#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn redis_authorize_device_challenge_covers_warm_scope_and_revocation() {
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL")
        .expect("M6-C464 requires TUNNEL_CATALOG_REDIS_URL");
    let namespace = format!("test-device-challenge-{}", Uuid::new_v4());
    let catalog = RedisCatalog::connect_for_recovery(&url, &namespace, "fixture-incarnation")
        .await
        .expect("connect Redis catalog");
    catalog
        .activate_deployment_incarnation()
        .await
        .expect("activate explicit fixture incarnation");

    let mut records = fixture();
    let principal_a = AuthenticatedConsumer {
        tenant_id: records.tenants[0].tenant_id,
        principal_id: records.users[0].user_id,
    };
    let device_a = records.devices[0].device_id;
    let service_a = records.services[0].service_id;
    let credential_a = records.credentials[0].clone();
    let (principal_b, device_b) = add_second_tenant(&mut records);
    let service_b = records.services[1].service_id;
    let credential_b = records.credentials[1].clone();
    catalog.seed_fixture(&records).await.expect("seed fixture");

    let lookup = async |principal: &AuthenticatedConsumer, device, service, fingerprint: &str| {
        let now = Utc::now();
        catalog
            .authorize_device_challenge(principal, device, service, fingerprint, now, now)
            .await
            .expect("challenge lookup")
    };
    let read_a = async |fingerprint: &str| {
        lookup(&principal_a, device_a, service_a, fingerprint)
            .await
            .expect("live grant")
    };
    let spki = &credential_a.spki_fingerprint;
    let cold = read_a(spki).await;
    let presence = async |operation: &str| {
        catalog
            .authorized_owner(&principal_a, device_a, service_a, operation, Utc::now())
            .await
            .expect("selection grant")
    };
    let (grant, owner) = presence("echo:invoke")
        .await
        .expect("authorized offline member");
    assert_eq!(grant.revision, cold.grant.revision);
    assert!(owner.is_none());
    assert!(presence("fs:write").await.is_none());
    assert!(
        catalog
            .authorized_owner(&principal_b, device_a, service_a, "echo:invoke", Utc::now())
            .await
            .expect("foreign principal")
            .is_none()
    );
    assert!(cold.owner.is_none());
    assert_eq!(cold.grant.device_id, device_a);
    assert_eq!(cold.grant.service_id, service_a);
    assert!(cold.grant.permissions.allows("echo:invoke"));
    assert_eq!(
        cold.identity.as_ref().expect("credential").device_id,
        device_a
    );
    let warm = read_a(spki).await;
    assert_eq!(warm.grant.revision, cold.grant.revision);
    assert_eq!(warm.grant.permissions, cold.grant.permissions);
    assert_eq!(warm.grant.constraints, cold.grant.constraints);
    // Redis translates validity times to the caller clock on every read.
    // The interval remains fixed and the translated expiry can only shorten.
    for identity in [cold.identity, warm.identity] {
        let identity = identity.expect("credential");
        assert_eq!(identity.credential_id, credential_a.credential_id);
        assert_eq!(identity.spki_fingerprint, *spki);
        assert!(identity.expires_at <= credential_a.expires_at);
        assert_eq!(
            identity.expires_at - identity.credential_not_before,
            credential_a.expires_at - credential_a.not_before
        );
    }

    let claim = async |name: &str| {
        catalog
            .claim_owner(&OwnerClaimRequest {
                deployment_incarnation: "fixture-incarnation".into(),
                tenant_id: principal_a.tenant_id,
                device_id: device_a,
                node_id: format!("node-{name}"),
                boot_id: format!("boot-{name}"),
                session_id: format!("session-{name}"),
                lease_expires_at: Utc::now() + Duration::seconds(30),
            })
            .await
            .expect("claim owner")
    };
    let first = claim("a").await;
    assert_eq!(read_a(spki).await.owner.as_ref(), Some(&first));
    assert_eq!(
        presence("echo:invoke").await.unwrap().1.as_ref(),
        Some(&first)
    );
    assert!(
        catalog
            .release_owner(&first.token)
            .await
            .expect("release owner")
    );
    assert!(read_a(spki).await.owner.is_none());
    assert!(presence("echo:invoke").await.unwrap().1.is_none());
    let second = claim("b").await;
    assert!(second.token.epoch > first.token.epoch);
    let current = read_a(spki).await;
    assert_eq!(
        current.identity.expect("current credential").owner_epoch,
        second.token.epoch
    );
    assert_eq!(
        presence("echo:invoke").await.unwrap().1.as_ref(),
        Some(&second)
    );
    assert_eq!(current.owner, Some(second));

    let foreign = &credential_b.spki_fingerprint;
    assert!(
        lookup(&principal_b, device_b, service_b, foreign)
            .await
            .expect("grant B")
            .identity
            .is_some()
    );
    assert!(read_a(foreign).await.identity.is_none());
    assert!(read_a("invalid").await.identity.is_none());
    assert!(
        read_a(&format!("{:064x}", u128::MAX))
            .await
            .identity
            .is_none()
    );
    assert!(
        lookup(&principal_a, device_b, service_b, foreign)
            .await
            .is_none()
    );
    assert!(
        lookup(&principal_a, device_a, Uuid::new_v4(), spki)
            .await
            .is_none()
    );

    // A cached script identifier must not restart a stale read or cache a decision.
    let now = Utc::now();
    assert!(
        catalog
            .authorized_owner(
                &principal_a,
                device_a,
                service_a,
                "echo:invoke",
                now - Duration::seconds(6)
            )
            .await
            .expect("elapsed read")
            .is_none()
    );
    assert!(
        catalog
            .authorize_device_challenge(
                &principal_a,
                device_a,
                service_a,
                spki,
                now - Duration::seconds(6),
                now
            )
            .await
            .expect("elapsed read")
            .is_none()
    );
    catalog
        .revoke_credential(
            principal_a.tenant_id,
            device_a,
            credential_a.credential_id,
            Utc::now(),
        )
        .await
        .expect("revoke credential");
    assert!(read_a(spki).await.identity.is_none());
    catalog
        .revoke_grant(
            principal_b.tenant_id,
            principal_b.principal_id,
            device_b,
            service_b,
            Utc::now(),
        )
        .await
        .expect("revoke second grant");
    assert!(
        catalog
            .authorized_owner(&principal_b, device_b, service_b, "echo:invoke", Utc::now())
            .await
            .expect("revoked grant")
            .is_none()
    );
    assert!(
        lookup(&principal_b, device_b, service_b, foreign)
            .await
            .is_none()
    );

    // Presence is deliberately unreadable in this isolated fixture. A
    // denied operation must not touch the owner, even on a warm script.
    let mut connection = redis::Client::open(url.as_str())
        .unwrap()
        .get_multiplexed_async_connection()
        .await
        .unwrap();
    let owner_key = format!(
        "tunnel-catalog:{namespace}:coord:owner:fixture-incarnation:{}:{device_a}",
        principal_a.tenant_id
    );
    redis::cmd("SET")
        .arg(&owner_key)
        .arg("unreadable")
        .query_async::<()>(&mut connection)
        .await
        .unwrap();
    assert!(presence("fs:write").await.is_none());
    assert!(
        catalog
            .authorized_owner(&principal_a, device_a, service_a, "echo:invoke", Utc::now())
            .await
            .is_err()
    );
    let grant_key = format!(
        "tunnel-catalog:{namespace}:grant:{}:{}:{device_a}:{service_a}",
        principal_a.tenant_id, principal_a.principal_id
    );
    for malformed in ["bad", r#"{"operations":"echo:invoke"}"#] {
        redis::cmd("HSET")
            .arg(&grant_key)
            .arg("permissions")
            .arg(malformed)
            .query_async::<u64>(&mut connection)
            .await
            .unwrap();
        // A database error here would mean we read the wrong-type owner
        // before noticing that the operation list was unreadable.
        assert!(matches!(
            catalog
                .authorized_owner(&principal_a, device_a, service_a, "echo:invoke", Utc::now())
                .await,
            Err(tunnel_catalog::CatalogError::Serialization(_))
        ));
    }

    // The combined challenge path must fail closed when another grant field
    // is malformed too. Leave the owner absent so this specifically covers
    // grant decoding rather than depending on an owner error's ordering.
    redis::cmd("DEL")
        .arg(&owner_key)
        .query_async::<u64>(&mut connection)
        .await
        .unwrap();
    redis::cmd("HSET")
        .arg(&grant_key)
        .arg("permissions")
        .arg(r#"{"operations":["echo:invoke"]}"#)
        .arg("constraints")
        .arg("not-json")
        .query_async::<u64>(&mut connection)
        .await
        .unwrap();
    let now = Utc::now();
    assert!(
        catalog
            .authorize_device_challenge(&principal_a, device_a, service_a, spki, now, now)
            .await
            .is_err(),
        "a malformed grant must not produce a challenge decision"
    );
    catalog
        .cleanup_fixture_namespace()
        .await
        .expect("cleanup device challenge namespace");
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn redis_normal_startup_rejects_missing_or_partial_incarnation_metadata() {
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL")
        .expect("M1 Redis harness must set TUNNEL_CATALOG_REDIS_URL");
    let namespace = format!("test-bootstrap-{}", Uuid::new_v4());
    let catalog = RedisCatalog::connect(&url, &namespace)
        .await
        .expect("connect Redis catalog");
    let error =
        RedisCatalog::connect_with_deployment_incarnation(&url, &namespace, "fresh-incarnation")
            .await
            .expect_err("normal startup must not bootstrap metadata");
    assert!(matches!(
        error,
        tunnel_catalog::CatalogError::Conflict(
            "active deployment incarnation or Redis authority run"
        )
    ));

    // A partial restore can leave durable authorization records while losing
    // both authority markers. Existing records must never trigger bootstrap.
    let records = fixture();
    catalog
        .seed_fixture(&records)
        .await
        .expect("seed isolated catalog");
    assert!(matches!(
        RedisCatalog::connect_with_deployment_incarnation(&url, &namespace, "fresh-incarnation")
            .await,
        Err(tunnel_catalog::CatalogError::Conflict(
            "active deployment incarnation or Redis authority run"
        ))
    ));

    let client = redis::Client::open(url.as_str()).expect("open Redis client");
    let mut connection = client
        .get_multiplexed_async_connection()
        .await
        .expect("connect Redis client");
    redis::cmd("SET")
        .arg(format!(
            "tunnel-catalog:{namespace}:meta:active_incarnation"
        ))
        .arg("partial-incarnation")
        .query_async::<()>(&mut connection)
        .await
        .expect("write partial metadata");
    let error =
        RedisCatalog::connect_with_deployment_incarnation(&url, &namespace, "partial-incarnation")
            .await
            .expect_err("normal startup must reject one absent metadata key");
    assert!(matches!(
        error,
        tunnel_catalog::CatalogError::Conflict(
            "active deployment incarnation or Redis authority run"
        )
    ));
    redis::cmd("SET")
        .arg(format!("tunnel-catalog:{namespace}:meta:redis_run_id"))
        .arg(format!("old-run-{}", Uuid::new_v4()))
        .query_async::<()>(&mut connection)
        .await
        .expect("write stale Redis run metadata");
    let recovery = RedisCatalog::connect_for_recovery(&url, &namespace, "partial-incarnation")
        .await
        .expect("connect recovery catalog");
    assert!(matches!(
        challenge_at(&recovery, &records, Utc::now()).await,
        Err(tunnel_catalog::CatalogError::Conflict(
            "Redis authority run"
        ))
    ));
    let error = recovery
        .activate_deployment_incarnation()
        .await
        .expect_err("same incarnation cannot cross a Redis run change");
    assert!(matches!(
        error,
        tunnel_catalog::CatalogError::Conflict("active deployment incarnation")
    ));
    catalog
        .cleanup_fixture_namespace()
        .await
        .expect("cleanup bootstrap fixture namespace");
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn redis_fixture_seed_is_one_shot_and_cannot_resurrect_revocation() {
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL")
        .expect("M1 Redis harness must set TUNNEL_CATALOG_REDIS_URL");
    let namespace = format!("test-reseed-{}", Uuid::new_v4());
    let catalog = RedisCatalog::connect_for_recovery(&url, &namespace, "fixture-incarnation")
        .await
        .expect("connect Redis catalog");
    catalog
        .activate_deployment_incarnation()
        .await
        .expect("activate explicit fixture incarnation");
    let fixture = fixture();
    catalog.seed_fixture(&fixture).await.expect("seed fixture");
    let now = Utc::now();
    catalog
        .revoke_credential(
            fixture.tenants[0].tenant_id,
            fixture.devices[0].device_id,
            fixture.credentials[0].credential_id,
            now,
        )
        .await
        .expect("revoke fixture credential");
    assert!(
        catalog
            .resolve_device(&fixture.credentials[0].spki_fingerprint, Utc::now())
            .await
            .expect("resolve revoked credential")
            .is_none()
    );
    let principal = AuthenticatedConsumer {
        tenant_id: fixture.tenants[0].tenant_id,
        principal_id: fixture.users[0].user_id,
    };
    catalog
        .revoke_grant(
            principal.tenant_id,
            principal.principal_id,
            fixture.devices[0].device_id,
            fixture.services[0].service_id,
            now,
        )
        .await
        .expect("revoke fixture grant");
    let error = catalog
        .seed_fixture(&fixture)
        .await
        .expect_err("reseed must be rejected");
    assert!(matches!(
        error,
        tunnel_catalog::CatalogError::Conflict("fixture namespace already seeded")
    ));
    assert!(
        catalog
            .resolve_device(&fixture.credentials[0].spki_fingerprint, Utc::now())
            .await
            .expect("resolve after rejected reseed")
            .is_none()
    );
    assert!(
        catalog
            .authorize(
                &principal,
                fixture.devices[0].device_id,
                fixture.services[0].service_id,
                Utc::now(),
                Utc::now(),
            )
            .await
            .expect("authorize after rejected reseed")
            .is_none()
    );
    catalog
        .cleanup_fixture_namespace()
        .await
        .expect("cleanup reseed fixture namespace");
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn redis_fixture_seed_rejects_non_fixture_namespace() {
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL")
        .expect("M1 Redis harness must set TUNNEL_CATALOG_REDIS_URL");
    let namespace = format!("production-{}", Uuid::new_v4());
    let catalog = RedisCatalog::connect(&url, &namespace)
        .await
        .expect("connect Redis catalog");
    let error = catalog
        .seed_fixture(&fixture())
        .await
        .expect_err("production namespace fixture seed must be rejected");
    assert!(matches!(
        error,
        tunnel_catalog::CatalogError::InvalidInput("fixture namespace")
    ));
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn redis_authority_clock_bounds_expiry_checks() {
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL")
        .expect("M1 Redis harness must set TUNNEL_CATALOG_REDIS_URL");
    let namespace = format!("test-clock-{}", Uuid::new_v4());
    let catalog = RedisCatalog::connect_for_recovery(&url, &namespace, "fixture-incarnation")
        .await
        .expect("connect Redis catalog");
    catalog
        .activate_deployment_incarnation()
        .await
        .expect("activate explicit fixture incarnation");
    let fixture = fixture();
    catalog.seed_fixture(&fixture).await.expect("seed fixture");
    let principal = AuthenticatedConsumer {
        tenant_id: fixture.tenants[0].tenant_id,
        principal_id: fixture.users[0].user_id,
    };
    let device = fixture.devices[0].device_id;
    let service = fixture.services[0].service_id;
    // A caller clock behind the authority is tolerated up to the Redis
    // operation timeout (a slow reply must not be refused as skew), so the
    // refusal boundary is that lag bound (deadline plus skew), not the ahead
    // bound.
    // Thirty seconds is far beyond both and is immune to the sub-second
    // drift between the host clock and the containerised authority.
    let too_old = Utc::now() - Duration::seconds(30);
    assert!(matches!(
        challenge_at(&catalog, &fixture, too_old).await,
        Err(tunnel_catalog::CatalogError::Conflict(
            "authority clock skew"
        ))
    ));
    let skewed = catalog
        .resolve_device(&fixture.credentials[0].spki_fingerprint, too_old)
        .await;
    assert!(
        matches!(
            skewed,
            Err(tunnel_catalog::CatalogError::Conflict(
                "authority clock skew"
            ))
        ),
        "a caller clock far behind the authority must be refused as clock skew, observed {skewed:?}"
    );
    assert!(matches!(
        catalog
            .authorize(&principal, device, service, too_old, too_old)
            .await,
        Err(tunnel_catalog::CatalogError::Conflict(
            "authority clock skew"
        ))
    ));
    assert!(matches!(
        catalog
            .list_devices_filtered(&principal, &DeviceListFilter::default(), too_old)
            .await,
        Err(tunnel_catalog::CatalogError::Conflict(
            "authority clock skew"
        ))
    ));

    let base_now = Utc::now();
    let stale_but_bounded = base_now - Duration::milliseconds(500);
    let client = redis::Client::open(url.as_str()).expect("open Redis client");
    let mut connection = client
        .get_multiplexed_async_connection()
        .await
        .expect("connect Redis client");
    let soon_expired = (base_now + Duration::milliseconds(1200))
        .timestamp_micros()
        .to_string();
    redis::cmd("HSET")
        .arg(format!(
            "tunnel-catalog:{namespace}:grant:{}:{}:{}:{}",
            principal.tenant_id, principal.principal_id, device, service
        ))
        .arg("expires_at_us")
        .arg(&soon_expired)
        .query_async::<()>(&mut connection)
        .await
        .expect("set near-expiry grant in Redis");
    let snapshot = catalog
        .authorize(
            &principal,
            device,
            service,
            stale_but_bounded,
            stale_but_bounded,
        )
        .await
        .expect("authorize near-expiry grant")
        .expect("near-expiry grant remains live");
    let translated_deadline = snapshot.valid_until;
    assert!(translated_deadline > stale_but_bounded);
    assert!(translated_deadline <= stale_but_bounded + Duration::milliseconds(1500));
    let combined = challenge_at(&catalog, &fixture, stale_but_bounded)
        .await
        .expect("combined authorization")
        .expect("grant");
    assert!(combined.grant.valid_until <= translated_deadline);

    let already_expired = (base_now - Duration::milliseconds(100))
        .timestamp_micros()
        .to_string();
    redis::cmd("HSET")
        .arg(format!(
            "tunnel-catalog:{namespace}:credential:{}:{}:{}",
            fixture.tenants[0].tenant_id, device, fixture.credentials[0].credential_id
        ))
        .arg("expires_at_us")
        .arg(&already_expired)
        .query_async::<()>(&mut connection)
        .await
        .expect("expire credential in Redis");
    assert!(
        challenge_at(&catalog, &fixture, stale_but_bounded)
            .await
            .expect("expired credential lookup")
            .is_none_or(|state| state.identity.is_none())
    );
    redis::cmd("HSET")
        .arg(format!(
            "tunnel-catalog:{namespace}:grant:{}:{}:{}:{}",
            principal.tenant_id, principal.principal_id, device, service
        ))
        .arg("expires_at_us")
        .arg(&already_expired)
        .query_async::<()>(&mut connection)
        .await
        .expect("expire grant in Redis");
    assert!(
        challenge_at(&catalog, &fixture, stale_but_bounded)
            .await
            .expect("expired grant lookup")
            .is_none()
    );
    assert!(
        catalog
            .resolve_device(&fixture.credentials[0].spki_fingerprint, stale_but_bounded)
            .await
            .expect("resolve expired credential")
            .is_none()
    );
    assert!(
        catalog
            .authorize(
                &principal,
                device,
                service,
                stale_but_bounded,
                stale_but_bounded,
            )
            .await
            .expect("authorize expired grant")
            .is_none()
    );
    assert!(
        catalog
            .list_devices_filtered(&principal, &DeviceListFilter::default(), stale_but_bounded)
            .await
            .expect("list expired grant")
            .is_empty()
    );
    catalog
        .cleanup_fixture_namespace()
        .await
        .expect("cleanup clock fixture namespace");
}

/// Task row M7-C114: an owner whose lease has expired may not release the
/// hash it names, even in the window where Redis has not yet removed the key.
///
/// `current_owner` reports an owner absent once the authority's microsecond
/// clock reaches `lease_expires_at_us`, but the key's `PEXPIREAT` is at
/// millisecond granularity and Redis removes it only when its clock is
/// strictly past that, so for about a millisecond the hash of an expired owner
/// is still present.  A compare-and-release landing there used to delete it
/// and report success; the hosted `verify-m7-owner-lease-expiry` run failed
/// on exactly that (`stale_release_refused_after_expiry`).  The test builds
/// that state directly: the lease field in the past, the key's TTL ahead.
#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn redis_expired_owner_release_is_refused_while_the_key_is_still_present() {
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL")
        .expect("M1 Redis harness must set TUNNEL_CATALOG_REDIS_URL");
    let namespace = format!("test-expired-release-{}", Uuid::new_v4());
    let catalog = RedisCatalog::connect_for_recovery(&url, &namespace, "fixture-incarnation")
        .await
        .expect("connect Redis catalog");
    catalog
        .activate_deployment_incarnation()
        .await
        .expect("activate explicit fixture incarnation");
    let fixture = fixture();
    catalog.seed_fixture(&fixture).await.expect("seed fixture");
    let tenant_id = fixture.tenants[0].tenant_id;
    let device_id = fixture.devices[0].device_id;
    let claim = |session: &str| OwnerClaimRequest {
        deployment_incarnation: "fixture-incarnation".into(),
        tenant_id,
        device_id,
        node_id: "node-a".into(),
        boot_id: "boot-a".into(),
        session_id: session.into(),
        lease_expires_at: Utc::now() + Duration::seconds(30),
    };

    // Positive control: a live owner's exact release succeeds.
    let live = catalog.claim_owner(&claim("live")).await.expect("claim");
    assert!(catalog.release_owner(&live.token).await.expect("release"));

    let expired = catalog
        .claim_owner(&claim("expired"))
        .await
        .expect("reclaim");
    let client = redis::Client::open(url.as_str()).expect("open Redis client");
    let mut connection = client
        .get_multiplexed_async_connection()
        .await
        .expect("connect Redis client");
    let keys: Vec<String> = redis::cmd("KEYS")
        .arg(format!("tunnel-catalog:{namespace}:coord:owner:*"))
        .query_async(&mut connection)
        .await
        .expect("find owner hash");
    assert_eq!(keys.len(), 1, "one owner hash: {keys:?}");
    let past = (Utc::now() - Duration::milliseconds(100))
        .timestamp_micros()
        .to_string();
    redis::cmd("HSET")
        .arg(&keys[0])
        .arg("lease_expires_at_us")
        .arg(&past)
        .query_async::<()>(&mut connection)
        .await
        .expect("move the lease into the past");
    let ttl_ms: i64 = redis::cmd("PTTL")
        .arg(&keys[0])
        .query_async(&mut connection)
        .await
        .expect("read owner TTL");
    assert!(
        ttl_ms > 0,
        "the key itself must still be present, PTTL {ttl_ms}"
    );

    assert!(
        catalog
            .current_owner(tenant_id, device_id, Utc::now())
            .await
            .expect("read owner")
            .is_none(),
        "an owner past its lease is absent"
    );
    assert!(
        !catalog
            .release_owner(&expired.token)
            .await
            .expect("release an expired owner"),
        "an expired owner's compare-and-release was accepted"
    );
    catalog
        .cleanup_fixture_namespace()
        .await
        .expect("cleanup expired-release namespace");
}

/// A caller timestamp that lags the authority by more than the clock-skew
/// budget but still arrives inside the 2 second authority deadline must be
/// honoured, not rejected as clock skew.
///
/// The script cannot separate "the caller's clock is wrong" from "this command
/// spent time in flight": it only ever sees the timestamp the caller sampled
/// before dispatching. docs/cluster.md records the 2 second authority deadline
/// as the single boundary for a maintenance read, with a later reply reported
/// as the `timeout` category. A symmetric skew bound tighter than that deadline
/// creates a second, undocumented boundary in which a reply the transport
/// accepted is deterministically refused, and refused as a `conflict` rather
/// than a timeout. Lagging callers are already fail-closed without the
/// rejection: every script evaluates validity at `math.max(caller_at, now)` and
/// translates the returned windows back into the caller's frame, so a stale
/// caller timestamp can only shorten a validity window, never extend one.
///
/// M7-C173: the lag budget is the authority deadline plus the cluster
/// clock-skew bound (5 s), so a caller six seconds behind -- a clock lagging
/// Redis inside the skew, plus a second of flight -- is honoured, and a caller
/// ahead by three seconds (inside the skew) is too. Ahead by eight seconds is
/// refused.
#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn redis_authority_accepts_caller_lag_inside_the_authority_deadline() {
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL")
        .expect("M1 Redis harness must set TUNNEL_CATALOG_REDIS_URL");
    let namespace = format!("test-lag-{}", Uuid::new_v4());
    let catalog = RedisCatalog::connect_for_recovery(&url, &namespace, "fixture-incarnation")
        .await
        .expect("connect Redis catalog");
    catalog
        .activate_deployment_incarnation()
        .await
        .expect("activate explicit fixture incarnation");
    let fixture = fixture();
    catalog.seed_fixture(&fixture).await.expect("seed fixture");
    let principal = AuthenticatedConsumer {
        tenant_id: fixture.tenants[0].tenant_id,
        principal_id: fixture.users[0].user_id,
    };
    let device = fixture.devices[0].device_id;
    let service = fixture.services[0].service_id;

    // Six seconds: past the old two-second lag budget, inside the new
    // deadline-plus-skew budget of seven seconds.
    let lagging = Utc::now() - Duration::milliseconds(6_000);

    let identity = catalog
        .resolve_device(&fixture.credentials[0].spki_fingerprint, lagging)
        .await
        .expect("a reply inside the authority deadline must not be a clock-skew conflict")
        .expect("the seeded credential remains live");
    assert_eq!(identity.device_id, device);
    assert!(identity.device_active);
    assert!(identity.credential_active);
    // The window is translated into the lagging caller's frame, so it may only
    // shorten. It must never be reported as still valid past the real expiry.
    assert!(identity.expires_at <= fixture.credentials[0].expires_at);

    let grant = catalog
        .authorize(&principal, device, service, lagging, lagging)
        .await
        .expect("a reply inside the authority deadline must not be a clock-skew conflict")
        .expect("the seeded grant remains live");
    assert_eq!(grant.device_id, device);
    assert!(grant.valid_until > lagging);

    let devices = catalog
        .list_devices_filtered(&principal, &DeviceListFilter::default(), lagging)
        .await
        .expect("a reply inside the authority deadline must not be a clock-skew conflict");
    assert!(devices.iter().any(|summary| summary.device_id == device));

    // A caller ahead of the authority inside the five-second skew is
    // honoured.
    let ahead_inside = Utc::now() + Duration::milliseconds(3_000);
    catalog
        .resolve_device(&fixture.credentials[0].spki_fingerprint, ahead_inside)
        .await
        .expect("a caller ahead inside the skew must not be a clock-skew conflict")
        .expect("the seeded credential remains live");
    catalog
        .authorize(&principal, device, service, ahead_inside, ahead_inside)
        .await
        .expect("a caller ahead inside the skew must not be a clock-skew conflict")
        .expect("the seeded grant remains live");

    // A caller whose clock runs ahead of the authority beyond the skew stays
    // refused.
    let ahead = Utc::now() + Duration::milliseconds(8_000);
    assert!(matches!(
        catalog
            .resolve_device(&fixture.credentials[0].spki_fingerprint, ahead)
            .await,
        Err(tunnel_catalog::CatalogError::Conflict(
            "authority clock skew"
        ))
    ));

    catalog
        .cleanup_fixture_namespace()
        .await
        .expect("cleanup lag fixture namespace");
}

/// Review of M6-C32: `SCRIPT_RESOLVE_DEVICE` answers a credential that is not
/// valid *yet* with its own status, which `resolve_device` returns as a
/// retryable conflict.  Before, it shared `none` with a revoked, expired or
/// unknown credential, and the relay told the device its identity was
/// refused and that retrying would not help -- over seconds of clock skew.
#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn redis_resolve_reports_a_not_yet_valid_credential_as_a_conflict() {
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL")
        .expect("M1 Redis harness must set TUNNEL_CATALOG_REDIS_URL");
    let namespace = format!("test-fixture-{}", Uuid::new_v4());
    let catalog = RedisCatalog::connect_for_recovery(&url, &namespace, "fixture-incarnation")
        .await
        .expect("connect Redis catalog");
    catalog
        .activate_deployment_incarnation()
        .await
        .expect("activate explicit fixture incarnation");
    let now = Utc::now();
    let mut fixture = fixture();
    fixture.credentials[0].not_before = now + Duration::minutes(10);
    catalog.seed_fixture(&fixture).await.expect("seed fixture");
    assert!(matches!(
        challenge_at(&catalog, &fixture, Utc::now()).await,
        Err(tunnel_catalog::CatalogError::Conflict(
            RESOLVE_NOT_YET_VALID
        ))
    ));
    let resolved = catalog
        .resolve_device(&fixture.credentials[0].spki_fingerprint, Utc::now())
        .await;
    catalog
        .cleanup_fixture_namespace()
        .await
        .expect("cleanup fixture namespace");
    assert!(
        matches!(
            resolved,
            Err(tunnel_catalog::CatalogError::Conflict(
                RESOLVE_NOT_YET_VALID
            ))
        ),
        "a not-yet-valid credential must be a conflict, not a refused identity: {resolved:?}"
    );
}

/// M7-C175: `authority_time` answers the Redis server clock (`TIME`). The
/// shared Redis runs on this host, so its clock is within a second of ours.
#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn redis_authority_time_is_the_server_clock() {
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL")
        .expect("M1 Redis harness must set TUNNEL_CATALOG_REDIS_URL");
    let namespace = format!("test-time-{}", Uuid::new_v4());
    let catalog = RedisCatalog::connect_for_recovery(&url, &namespace, "fixture-incarnation")
        .await
        .expect("connect Redis catalog");
    let before = Utc::now();
    let server = catalog
        .authority_time()
        .await
        .expect("TIME")
        .expect("Redis has a server clock");
    let after = Utc::now();
    let midpoint = before + (after - before) / 2;
    let offset = (midpoint - server).num_milliseconds().abs();
    assert!(offset < 1_000, "Redis TIME is {offset} ms from this host");
}

/// Add a visible device sharing the same service ID and grant scope.
fn sibling(records: &mut CatalogFixture) -> Uuid {
    let device_id = Uuid::new_v4();
    records.devices.push(FixtureDevice {
        device_id,
        ..records.devices[0].clone()
    });
    records.services.push(ServiceSpec {
        device_id,
        ..records.services[0].clone()
    });
    records.grants.push(GrantSpec {
        device_id,
        ..records.grants[0].clone()
    });
    device_id
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn redis_service_candidates_keep_visibility_and_owner_checks_atomic() {
    use tunnel_catalog::ServiceOwnerQuery;
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL").unwrap();
    let namespace = format!("test-selection-{}", Uuid::new_v4());
    let catalog = RedisCatalog::connect_for_recovery(&url, &namespace, "fixture-incarnation")
        .await
        .unwrap();
    catalog.activate_deployment_incarnation().await.unwrap();
    let mut records = fixture();
    let principal = AuthenticatedConsumer {
        tenant_id: records.tenants[0].tenant_id,
        principal_id: records.users[0].user_id,
    };
    let a = records.devices[0].device_id;
    let b = sibling(&mut records);
    let c = sibling(&mut records);
    let service = records.services[0].service_id;
    let (other, _) = add_second_tenant(&mut records);
    // The same UUID pair is legal across tenants. Never inherit ownership.
    records.devices.last_mut().unwrap().device_id = a;
    records.credentials.last_mut().unwrap().device_id = a;
    let foreign_service = records.services.last_mut().unwrap();
    foreign_service.device_id = a;
    foreign_service.service_id = service;
    let foreign_grant = records.grants.last_mut().unwrap();
    foreign_grant.device_id = a;
    foreign_grant.service_id = service;
    catalog.seed_fixture(&records).await.unwrap();
    let caps = [
        records.services[0].capabilities.clone(),
        serde_json::json!({"custom":true}),
    ];
    let query = ServiceOwnerQuery {
        group_id: None,
        service_id: service,
        service_type: "echo",
        operation: "echo:invoke",
        capabilities: &caps,
    };
    let lookup = async |who: &AuthenticatedConsumer, q: ServiceOwnerQuery<'_>, at| {
        let identity = records
            .identities
            .iter()
            .find(|id| id.user_id == who.principal_id)
            .unwrap();
        let resolved = catalog
            .resolve_consumer_for_service(
                &identity.issuer,
                &identity.subject,
                Some(who.tenant_id),
                tunnel_catalog::ServiceQuery::Group(q),
                at,
            )
            .await?;
        Ok::<_, tunnel_catalog::CatalogError>(resolved.map(|(principal, snapshot)| {
            assert_eq!(principal, *who);
            let Some(tunnel_catalog::ServiceRead::Group(group)) = snapshot else {
                panic!("expected group selection")
            };
            group
        }))
    };
    let check = async |who: &AuthenticatedConsumer, q: ServiceOwnerQuery<'_>| {
        lookup(who, q, Utc::now()).await.unwrap().unwrap()
    };
    let listing = check(&principal, query).await;
    assert_eq!(listing.visible.len(), 3);
    assert_eq!(listing.authorized.unwrap().len(), 3);
    catalog
        .revoke_grant(
            principal.tenant_id,
            principal.principal_id,
            c,
            service,
            Utc::now(),
        )
        .await
        .unwrap();
    let started = Utc::now();
    let result = lookup(&principal, query, started).await.unwrap().unwrap();
    assert_eq!(result.visible.len(), 2);
    let offline = result.authorized.unwrap();
    assert_eq!(offline.len(), 2);
    for id in [a, b] {
        let (grant, owner) = &offline[&id];
        assert!(owner.is_none());
        assert!(grant.permits(&principal, id, service, query.operation, Utc::now()));
        assert_eq!(grant.read_started_at, started);
        assert!(grant.valid_until <= started + Duration::seconds(5));
    }
    let claim = async |name: &str| {
        catalog
            .claim_owner(&OwnerClaimRequest {
                deployment_incarnation: "fixture-incarnation".into(),
                tenant_id: principal.tenant_id,
                device_id: a,
                node_id: format!("node-{name}"),
                boot_id: format!("boot-{name}"),
                session_id: format!("session-{name}"),
                lease_expires_at: Utc::now() + Duration::seconds(30),
            })
            .await
            .unwrap()
    };
    let first = claim("first").await;
    let live = check(&principal, query).await.authorized.unwrap();
    assert_eq!(live[&a].1.as_ref(), Some(&first));
    assert!(live[&b].1.is_none());
    let foreign = check(&other, query).await.authorized.unwrap();
    assert_eq!(foreign.len(), 1);
    assert_eq!(foreign[&a].0.tenant_id, other.tenant_id);
    assert!(foreign[&a].1.is_none());
    let wrong = AuthenticatedConsumer {
        tenant_id: other.tenant_id,
        principal_id: principal.principal_id,
    };
    assert!(lookup(&wrong, query, Utc::now()).await.unwrap().is_none());
    assert!(catalog.release_owner(&first.token).await.unwrap());
    let replacement = claim("second").await;
    assert!(replacement.token.epoch > first.token.epoch);
    assert_eq!(
        check(&principal, query).await.authorized.unwrap()[&a]
            .1
            .as_ref(),
        Some(&replacement)
    );
    let old = Utc::now() - Duration::seconds(6);
    assert!(
        lookup(&principal, query, old)
            .await
            .unwrap()
            .unwrap()
            .authorized
            .unwrap()
            .is_empty()
    );
    // Make one owner unreadable. A malformed reply or failed read must
    // never permit a partial selection from the remaining visible members.
    let mut connection = redis::Client::open(url.as_str())
        .unwrap()
        .get_multiplexed_async_connection()
        .await
        .unwrap();
    let owner_key = format!(
        "tunnel-catalog:{namespace}:coord:owner:fixture-incarnation:{}:{a}",
        principal.tenant_id
    );
    redis::cmd("SET")
        .arg(&owner_key)
        .arg("unreadable")
        .query_async::<()>(&mut connection)
        .await
        .unwrap();
    let denied = ServiceOwnerQuery {
        operation: "other",
        ..query
    };
    assert!(
        check(&principal, denied)
            .await
            .authorized
            .unwrap()
            .is_empty()
    );
    // Unknown service metadata does not consult presence or lose visibility.
    for unmatched in [
        ServiceOwnerQuery {
            service_type: "other",
            ..query
        },
        ServiceOwnerQuery {
            capabilities: &caps[1..],
            ..query
        },
    ] {
        let actual = check(&principal, unmatched).await;
        assert!(actual.authorized.is_none());
        assert_eq!(actual.visible.len(), 2);
    }
    // B now differs even though A still matches. Looking up A alone
    // would fail on the unreadable owner above and lose the full list.
    let service_b = format!(
        "tunnel-catalog:{namespace}:service:{}:{b}:{service}",
        principal.tenant_id
    );
    let change_b = async |capabilities: &serde_json::Value| {
        let mut connection = connection.clone();
        redis::cmd("HSET")
            .arg(&service_b)
            .arg("capabilities")
            .arg(capabilities.to_string())
            .query_async::<()>(&mut connection)
            .await
            .unwrap();
    };
    change_b(&caps[1]).await;
    // Without a list the caller judges them, and every owner is read.
    let any = ServiceOwnerQuery {
        capabilities: &[],
        ..query
    };
    // The one it cannot read is named, and does not hide the others.
    let judged = check(&principal, any).await;
    assert_eq!(judged.unreadable, BTreeSet::from([a]));
    assert_eq!(judged.visible.len(), 2);
    assert!(judged.authorized.unwrap().keys().eq([&b]));
    let mixed = check(
        &principal,
        ServiceOwnerQuery {
            capabilities: &caps[..1],
            ..query
        },
    )
    .await;
    assert!(mixed.authorized.is_none());
    assert_eq!(mixed.visible.len(), 2);
    for member in &mixed.visible {
        let expected = if member.device_id == a {
            &caps[0]
        } else {
            assert_eq!(member.device_id, b);
            &caps[1]
        };
        assert_eq!(&member.services[0].capabilities, expected);
    }
    change_b(&caps[0]).await;

    // Unsupported queries resolve just the consumer. They must not
    // inspect current presence on another path or guess an incarnation.
    let unbound = RedisCatalog::connect(&url, &namespace).await.unwrap();
    let three = [caps[0].clone(), caps[1].clone(), serde_json::json!({})];
    let large = [serde_json::json!({"other":"x".repeat(2048)})];
    let identity = &records.identities[0];
    for (authority, profiles) in [
        (&unbound, &caps[..]),
        (&catalog, &three[..]),
        (&catalog, &large[..]),
    ] {
        let q = ServiceOwnerQuery {
            capabilities: profiles,
            ..query
        };
        let (consumer, snapshot) = authority
            .resolve_consumer_for_service(
                &identity.issuer,
                &identity.subject,
                None,
                tunnel_catalog::ServiceQuery::Group(q),
                Utc::now(),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(consumer, principal);
        assert!(snapshot.is_none());
    }
    assert!(lookup(&principal, query, Utc::now()).await.is_err());
    catalog
        .revoke_grant(
            principal.tenant_id,
            principal.principal_id,
            a,
            service,
            Utc::now(),
        )
        .await
        .unwrap();
    let still_allowed = check(&principal, query).await;
    assert_eq!(still_allowed.visible.len(), 1);
    assert_eq!(
        still_allowed
            .authorized
            .unwrap()
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        [b]
    );
    // The earlier read never authorizes the already selected service.
    let (listed, grant) = catalog
        .visible_device_and_grant(&principal, a, service, Utc::now())
        .await
        .unwrap();
    assert!(listed.is_none() && grant.is_none());
    catalog.cleanup_fixture_namespace().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn redis_service_resolution_follows_membership_changes_and_never_reuses_authority() {
    use tunnel_catalog::{CatalogError, ServiceOwnerQuery};
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL").unwrap();
    let namespace = format!("test-service-membership-{}", Uuid::new_v4());
    let catalog = RedisCatalog::connect_for_recovery(&url, &namespace, "fixture-incarnation")
        .await
        .unwrap();
    catalog.activate_deployment_incarnation().await.unwrap();
    let mut records = fixture();
    let (other, _) = add_second_tenant(&mut records);
    let tenant = records.tenants[0].tenant_id;
    let principal = records.users[0].user_id;
    let device = records.devices[0].device_id;
    let service = records.services[0].service_id;
    records.memberships.push(MembershipRecord {
        tenant_id: other.tenant_id,
        user_id: principal,
        role: MembershipRole::Member,
        active: false,
    });
    catalog.seed_fixture(&records).await.unwrap();
    let identity = &records.identities[0];
    let caps = [records.services[0].capabilities.clone()];
    let query = ServiceOwnerQuery {
        group_id: None,
        service_id: service,
        service_type: "echo",
        operation: "echo:invoke",
        capabilities: &caps,
    };
    let query = tunnel_catalog::ServiceQuery::Group(query);
    let resolve = async |requested: Option<Uuid>| {
        catalog
            .resolve_consumer_for_service(
                &identity.issuer,
                &identity.subject,
                requested,
                query,
                Utc::now(),
            )
            .await
    };
    let current = async |requested: Option<Uuid>| {
        let (who, snapshot) = resolve(requested).await.unwrap().unwrap();
        let Some(tunnel_catalog::ServiceRead::Group(actual)) = snapshot else {
            panic!("missing group snapshot")
        };
        (who, actual)
    };
    assert!(
        catalog
            .resolve_consumer_for_service(
                &identity.issuer,
                "unknown",
                Some(tenant),
                query,
                Utc::now()
            )
            .await
            .unwrap()
            .is_none()
    );
    assert!(resolve(Some(other.tenant_id)).await.unwrap().is_none());
    let (caller, initial) = current(None).await;
    assert_eq!(
        caller,
        AuthenticatedConsumer {
            tenant_id: tenant,
            principal_id: principal
        }
    );
    assert_eq!(initial.visible.len(), 1);
    assert!(initial.authorized.unwrap()[&device].1.is_none());
    assert!(resolve(None).await.unwrap().unwrap().1.is_some());
    let claim = async |name: &str| {
        catalog
            .claim_owner(&OwnerClaimRequest {
                deployment_incarnation: "fixture-incarnation".into(),
                tenant_id: tenant,
                device_id: device,
                node_id: format!("node-{name}"),
                boot_id: format!("boot-{name}"),
                session_id: format!("session-{name}"),
                lease_expires_at: Utc::now() + Duration::seconds(30),
            })
            .await
            .unwrap()
    };
    let first = claim("a").await;
    assert_eq!(
        current(None).await.1.authorized.unwrap()[&device]
            .1
            .as_ref(),
        Some(&first)
    );
    assert!(catalog.release_owner(&first.token).await.unwrap());
    let second = claim("b").await;
    assert_ne!(first.token, second.token);
    assert_eq!(
        current(None).await.1.authorized.unwrap()[&device]
            .1
            .as_ref(),
        Some(&second)
    );

    let mut connection = redis::Client::open(url.as_str())
        .unwrap()
        .get_multiplexed_async_connection()
        .await
        .unwrap();
    let base = format!("tunnel-catalog:{namespace}:");
    // This caller can now see two tenants. Neither the service nor a
    // previous successful request can resolve that ambiguity.
    let active = async |tenant_id: Uuid, enabled: bool| {
        let mut connection = connection.clone();
        redis::cmd("HSET")
            .arg(format!("{base}membership:{tenant_id}:{principal}"))
            .arg("active")
            .arg(u8::from(enabled))
            .query_async::<()>(&mut connection)
            .await
            .unwrap();
    };
    active(other.tenant_id, true).await;
    assert!(matches!(
        resolve(None).await,
        Err(CatalogError::Conflict(
            "consumer requires an explicit tenant selection"
        ))
    ));
    assert_eq!(current(Some(tenant)).await.0, caller);
    let (foreign, selection) = current(Some(other.tenant_id)).await;
    assert_eq!(foreign.tenant_id, other.tenant_id);
    assert_eq!(foreign.principal_id, principal);
    assert!(selection.visible.is_empty());
    active(tenant, false).await;
    assert!(resolve(Some(tenant)).await.unwrap().is_none());
    let (changed, selection) = current(None).await;
    assert_eq!(changed, foreign);
    assert!(selection.visible.is_empty());
    active(other.tenant_id, false).await;
    assert!(resolve(None).await.unwrap().is_none());
    active(tenant, true).await;
    assert_eq!(current(None).await.0, caller);

    // A changed run is an authority error. An old incarnation must
    // never supply a current owner, even while its lease is live.
    let replace = async |field: &str, value: &str| {
        let mut connection = connection.clone();
        redis::cmd("GETSET")
            .arg(format!("{base}meta:{field}"))
            .arg(value)
            .query_async::<String>(&mut connection)
            .await
            .unwrap()
    };
    let old = replace("redis_run_id", "fixture-replaced").await;
    assert!(matches!(
        resolve(None).await,
        Err(CatalogError::Conflict("Redis authority run"))
    ));
    replace("redis_run_id", &old).await;
    let old = replace("active_incarnation", "other-incarnation").await;
    assert!(
        current(None).await.1.authorized.unwrap()[&device]
            .1
            .is_none()
    );
    replace("active_incarnation", &old).await;
    assert!(
        current(None).await.1.authorized.unwrap()[&device]
            .1
            .is_some()
    );
    let elapsed = Utc::now() - Duration::seconds(6);
    let (_, selection) = catalog
        .resolve_consumer_for_service(&identity.issuer, &identity.subject, None, query, elapsed)
        .await
        .unwrap()
        .unwrap();
    let Some(tunnel_catalog::ServiceRead::Group(snapshot)) = selection else {
        panic!("missing stale snapshot")
    };
    assert!(snapshot.authorized.unwrap().is_empty());
    let grant = format!("{base}grant:{tenant}:{principal}:{device}:{service}");
    redis::cmd("HSET")
        .arg(&grant)
        .arg("expires_at_us")
        .arg((Utc::now() - Duration::seconds(1)).timestamp_micros())
        .query_async::<()>(&mut connection)
        .await
        .unwrap();
    assert!(current(None).await.1.visible.is_empty());
    catalog.upsert_grant(&records.grants[0]).await.unwrap();
    assert!(
        current(None).await.1.authorized.unwrap()[&device]
            .1
            .is_some()
    );
    catalog
        .revoke_grant(tenant, principal, device, service, Utc::now())
        .await
        .unwrap();
    assert!(current(None).await.1.visible.is_empty());
    catalog.cleanup_fixture_namespace().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn redis_pinned_service_lookup_preserves_indices_grant_and_tenant() {
    use tunnel_catalog::{ServiceQuery, ServiceRead};
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL").unwrap();
    let namespace = format!("test-consumer-pin-{}", Uuid::new_v4());
    let catalog = RedisCatalog::connect_for_recovery(&url, &namespace, "fixture-incarnation")
        .await
        .unwrap();
    catalog.activate_deployment_incarnation().await.unwrap();
    let mut records = fixture();
    let tenant = records.tenants[0].tenant_id;
    let id = records.identities[0].clone();
    let device = records.devices[0].device_id;
    let service = records.services[0].service_id;
    let other_service = Uuid::new_v4();
    records.services.push(ServiceSpec {
        service_id: other_service,
        ..records.services[0].clone()
    });
    records.grants.push(GrantSpec {
        service_id: other_service,
        ..records.grants[0].clone()
    });
    catalog.seed_fixture(&records).await.unwrap();
    let lookup_for = async |operation, requested, device_id, service_id, started| {
        catalog
            .resolve_consumer_for_service(
                &id.issuer,
                &id.subject,
                requested,
                ServiceQuery::Device {
                    device_id,
                    service_id,
                    operation,
                    owner: true,
                },
                started,
            )
            .await
    };
    let lookup = async |requested, device_id, service_id, started| {
        lookup_for("echo:invoke", requested, device_id, service_id, started).await
    };
    let read = async |device_id, service_id, started| {
        let (who, Some(ServiceRead::Device(exact))) = lookup(None, device_id, service_id, started)
            .await
            .unwrap()
            .unwrap()
        else {
            panic!("missing pinned snapshot")
        };
        assert_eq!(who.tenant_id, tenant);
        assert_eq!(who.principal_id, id.user_id);
        assert_eq!(exact.device_id, device_id);
        assert_eq!(exact.service_id, service_id);
        exact
    };
    assert!(
        lookup(Some(Uuid::new_v4()), device, service, Utc::now())
            .await
            .unwrap()
            .is_none()
    );
    let started = Utc::now();
    let pin = read(device, service, started).await;
    // The device is listed with the service that was asked for (M6-C952).
    let listed = pin.device.unwrap().services;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].service_id, service);
    let grant = pin.grant.unwrap();
    assert_eq!(
        (
            grant.tenant_id,
            grant.principal_id,
            grant.device_id,
            grant.service_id
        ),
        (tenant, id.user_id, device, service)
    );
    assert_eq!(grant.read_started_at, started);
    assert!(grant.valid_until <= started + Duration::seconds(5));
    // The owner comes with a live grant, as its own read would report it.
    assert_eq!(pin.owner, Some(tunnel_catalog::OwnerRead(None)));
    let claim = catalog
        .claim_owner(&tunnel_catalog::OwnerClaimRequest {
            deployment_incarnation: "fixture-incarnation".to_owned(),
            tenant_id: tenant,
            device_id: device,
            node_id: "relay-a".to_owned(),
            boot_id: "boot-a".to_owned(),
            session_id: "session-a".to_owned(),
            lease_expires_at: Utc::now() + Duration::seconds(30),
        })
        .await
        .unwrap();
    let owned = read(device, service, Utc::now()).await;
    let separate = catalog.current_owner(tenant, device, Utc::now()).await;
    assert_eq!(separate.unwrap().as_ref(), Some(&claim));
    assert_eq!(owned.owner, Some(tunnel_catalog::OwnerRead(Some(claim))));
    // A live grant for another operation does not show who owns the device.
    let (_, Some(ServiceRead::Device(other))) =
        lookup_for("fs:read", None, device, service, Utc::now())
            .await
            .unwrap()
            .unwrap()
    else {
        panic!("missing pinned snapshot")
    };
    assert!(other.grant.is_some());
    assert_eq!(other.owner, None, "presence needs the operation");
    let stale = read(device, service, Utc::now() - Duration::seconds(6)).await;
    assert!(stale.device.is_some() && stale.grant.is_none());
    assert_eq!(stale.owner, None, "presence is not read without a grant");
    let foreign = read(Uuid::new_v4(), service, Utc::now()).await;
    assert!(foreign.device.is_none() && foreign.grant.is_none());

    // Do not authorize service or device hashes missing from the indices.
    let mut connection = redis::Client::open(url.as_str())
        .unwrap()
        .get_multiplexed_async_connection()
        .await
        .unwrap();
    let prefix = format!("tunnel-catalog:{namespace}:idx:");
    let remove = async |index: String, value: Uuid| {
        let mut connection = connection.clone();
        assert_eq!(
            redis::cmd("SREM")
                .arg(index)
                .arg(value.to_string())
                .query_async::<u32>(&mut connection)
                .await
                .unwrap(),
            1
        );
    };
    remove(format!("{prefix}services:{tenant}:{device}"), service).await;
    let orphan = read(device, service, Utc::now()).await;
    assert_eq!(orphan.device.unwrap().services.len(), 1);
    assert!(orphan.grant.is_none());
    assert!(
        read(device, other_service, Utc::now())
            .await
            .grant
            .is_some()
    );
    remove(format!("{prefix}devices:{tenant}"), device).await;
    let absent = read(device, other_service, Utc::now()).await;
    assert!(absent.device.is_none() && absent.grant.is_none());
    // Restore fixture indices for ordinary cleanup.
    redis::pipe()
        .cmd("SADD")
        .arg(format!("{prefix}devices:{tenant}"))
        .arg(device.to_string())
        .ignore()
        .cmd("SADD")
        .arg(format!("{prefix}services:{tenant}:{device}"))
        .arg(service.to_string())
        .ignore()
        .query_async::<()>(&mut connection)
        .await
        .unwrap();
    catalog
        .revoke_grant(tenant, id.user_id, device, service, Utc::now())
        .await
        .unwrap();
    let revoked = read(device, service, Utc::now()).await;
    assert!(revoked.device.is_some() && revoked.grant.is_none());
    assert_eq!(revoked.owner, None);
    catalog.cleanup_fixture_namespace().await.unwrap();
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn redis_pinned_service_observes_current_memberships_and_device_revocation() {
    use tunnel_catalog::{CatalogError, ServiceQuery, ServiceRead};
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL").unwrap();
    let namespace = format!("test-pin-current-{}", Uuid::new_v4());
    let catalog = RedisCatalog::connect_for_recovery(&url, &namespace, "fixture-incarnation")
        .await
        .unwrap();
    catalog.activate_deployment_incarnation().await.unwrap();
    let mut records = fixture();
    let (other, _) = add_second_tenant(&mut records);
    let tenant = records.tenants[0].tenant_id;
    let id = &records.identities[0];
    let device_id = records.devices[0].device_id;
    let service_id = records.services[0].service_id;
    records.memberships.push(MembershipRecord {
        tenant_id: other.tenant_id,
        user_id: id.user_id,
        role: MembershipRole::Member,
        active: false,
    });
    catalog.seed_fixture(&records).await.unwrap();
    let lookup = async |requested| {
        catalog
            .resolve_consumer_for_service(
                &id.issuer,
                &id.subject,
                requested,
                ServiceQuery::Device {
                    device_id,
                    service_id,
                    operation: "echo:invoke",
                    owner: true,
                },
                Utc::now(),
            )
            .await
    };
    let pin = async |requested, expected| {
        let (who, Some(ServiceRead::Device(snapshot))) = lookup(requested).await.unwrap().unwrap()
        else {
            panic!("missing pinned snapshot")
        };
        assert_eq!(who.tenant_id, expected);
        assert_eq!(who.principal_id, id.user_id);
        snapshot
    };
    let connection = redis::Client::open(url.as_str())
        .unwrap()
        .get_multiplexed_async_connection()
        .await
        .unwrap();
    let toggle = async |key: &str, enabled: bool| {
        let mut connection = connection.clone();
        redis::cmd("HSET")
            .arg(format!("tunnel-catalog:{namespace}:{key}"))
            .arg("active")
            .arg(u8::from(enabled))
            .query_async::<()>(&mut connection)
            .await
            .unwrap();
    };
    let member = format!("membership:{tenant}:{}", id.user_id);
    let foreign = format!("membership:{}:{}", other.tenant_id, id.user_id);
    assert!(pin(None, tenant).await.grant.is_some());
    toggle(&foreign, true).await;
    assert!(matches!(
        lookup(None).await,
        Err(CatalogError::Conflict(
            "consumer requires an explicit tenant selection"
        ))
    ));
    assert!(pin(Some(tenant), tenant).await.grant.is_some());
    toggle(&member, false).await;
    assert!(lookup(Some(tenant)).await.unwrap().is_none());
    let changed = pin(None, other.tenant_id).await;
    assert!(changed.device.is_none() && changed.grant.is_none());
    toggle(&foreign, false).await;
    assert!(lookup(None).await.unwrap().is_none());
    toggle(&member, true).await;

    let service = format!("service:{tenant}:{device_id}:{service_id}");
    toggle(&service, false).await;
    let disabled = pin(None, tenant).await;
    assert!(disabled.device.is_none() && disabled.grant.is_none());
    toggle(&service, true).await;
    let before = pin(None, tenant).await;
    assert!(before.grant.is_some());
    assert!(
        challenge_at(&catalog, &records, Utc::now())
            .await
            .unwrap()
            .unwrap()
            .identity
            .is_some()
    );
    // A service grant obtained before revocation is never sufficient to
    // answer the independent device challenge.
    catalog
        .revoke_credential(
            tenant,
            device_id,
            records.credentials[0].credential_id,
            Utc::now(),
        )
        .await
        .unwrap();
    assert!(
        challenge_at(&catalog, &records, Utc::now())
            .await
            .unwrap()
            .unwrap()
            .identity
            .is_none()
    );
    catalog
        .revoke_device(tenant, device_id, Utc::now())
        .await
        .unwrap();
    let revoked = pin(None, tenant).await;
    assert!(revoked.device.is_none() && revoked.grant.is_none());
    catalog.cleanup_fixture_namespace().await.unwrap();
}

/// Renewals of open calls share scripts (M6-C937): each caller gets the answer
/// for its own permission, a record that cannot be read fails only the calls
/// that need it, and what is taken away is gone at the next renewal.
#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn redis_renewals_read_together_answer_each_call_for_itself() {
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL")
        .expect("M6-C937 requires TUNNEL_CATALOG_REDIS_URL");
    let namespace = format!("test-shared-renewals-{}", Uuid::new_v4());
    let catalog = RedisCatalog::connect_for_recovery(&url, &namespace, "fixture-incarnation")
        .await
        .expect("connect Redis catalog");
    catalog
        .activate_deployment_incarnation()
        .await
        .expect("activate explicit fixture incarnation");
    let mut records = fixture();
    let caller_a = AuthenticatedConsumer {
        tenant_id: records.tenants[0].tenant_id,
        principal_id: records.users[0].user_id,
    };
    let (device_a, service_a) = (records.devices[0].device_id, records.services[0].service_id);
    let spki_a = records.credentials[0].spki_fingerprint.clone();
    let (caller_b, device_b) = add_second_tenant(&mut records);
    let service_b = records.services[1].service_id;
    let spki_b = records.credentials[1].spki_fingerprint.clone();
    catalog.seed_fixture(&records).await.expect("seed fixture");

    // 200 calls at once: of both callers, of a caller at a device that is not
    // its own, and at 50 devices that nobody knows, so there is more than one
    // script.
    let unknown: Vec<Uuid> = (0..50).map(|_| Uuid::new_v4()).collect();
    let renew = |caller: AuthenticatedConsumer, device: Uuid, service: Uuid, spki: String| {
        let catalog = catalog.clone();
        async move {
            let now = Utc::now();
            catalog
                .renew_device_challenge(&caller, device, service, &spki, now, now)
                .await
        }
    };
    let all = async || {
        let calls = unknown.iter().flat_map(|&unknown| {
            [
                renew(caller_a.clone(), device_a, service_a, spki_a.clone()),
                renew(caller_b.clone(), device_b, service_b, spki_b.clone()),
                renew(caller_b.clone(), device_a, service_a, spki_a.clone()),
                renew(caller_a.clone(), unknown, service_a, spki_a.clone()),
            ]
        });
        let calls: Vec<_> = calls.map(tokio::spawn).collect();
        let mut answers = Vec::new();
        for call in calls {
            answers.push(call.await.expect("a renewal"));
        }
        answers
    };
    for (index, answer) in all().await.into_iter().enumerate() {
        let answer = answer.expect("an answer");
        let (caller, device, spki) = match index % 4 {
            0 => (&caller_a, device_a, &spki_a),
            1 => (&caller_b, device_b, &spki_b),
            _ => {
                assert!(answer.is_none(), "{index}: not permitted");
                continue;
            }
        };
        let answer = answer.expect("permitted");
        assert_eq!(answer.grant.tenant_id, caller.tenant_id);
        assert_eq!(answer.grant.principal_id, caller.principal_id);
        assert_eq!(answer.grant.device_id, device);
        assert!(answer.grant.valid_until <= answer.grant.read_started_at + Duration::seconds(5));
        let identity = answer.identity.expect("credential");
        assert_eq!(&identity.spki_fingerprint, spki);
    }

    // A record of another type makes Redis fail the script that reads it.
    let client = redis::Client::open(url.as_str()).expect("Redis client");
    let mut raw = client
        .get_multiplexed_async_connection()
        .await
        .expect("Redis connection");
    let broken = format!(
        "tunnel-catalog:{namespace}:service:{}:{device_b}:{service_b}",
        caller_b.tenant_id
    );
    let existed: i64 = redis::cmd("DEL")
        .arg(&broken)
        .query_async(&mut raw)
        .await
        .expect("remove the record");
    assert_eq!(existed, 1, "the key of a service record");
    let _: () = redis::cmd("SET")
        .arg(&broken)
        .arg("x")
        .query_async(&mut raw)
        .await
        .expect("replace the record");
    for (index, answer) in all().await.into_iter().enumerate() {
        match index % 4 {
            0 => assert!(answer.expect("an answer").is_some(), "{index}"),
            1 => assert!(answer.is_err(), "{index}: its record cannot be read"),
            _ => assert!(answer.expect("an answer").is_none(), "{index}"),
        }
    }

    catalog
        .revoke_grant(
            caller_a.tenant_id,
            caller_a.principal_id,
            device_a,
            service_a,
            Utc::now(),
        )
        .await
        .expect("revoke");
    let after = renew(caller_a.clone(), device_a, service_a, spki_a.clone()).await;
    assert!(after.expect("an answer").is_none());
    catalog
        .cleanup_fixture_namespace()
        .await
        .expect("cleanup fixture namespace");
}
