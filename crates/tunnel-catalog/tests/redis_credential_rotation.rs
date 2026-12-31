//! M6-C56 option (b): same-device new-key credential rotation.
//!
//! These tests intentionally use a real Redis primary.  They are ignored by
//! the ordinary workspace suite and run through the dedicated catalog Redis
//! command documented in the crate README.

#[path = "support/mod.rs"]
mod support;

use crate::support::redis::{self as redis, AsyncCommands};
use chrono::{Duration, Utc};
use tunnel_catalog::{
    Catalog, CatalogError, CatalogFixture, CredentialRecord, DeviceKeyReplacement, FixtureDevice,
    MembershipRecord, MembershipRole, PrincipalIdentity, RedisCatalog, TenantRecord, UserRecord,
};
use uuid::Uuid;

const INCARNATION: &str = "m6c56-credential-rotation";

fn url() -> String {
    std::env::var("TUNNEL_CATALOG_REDIS_URL")
        .expect("credential rotation tests require TUNNEL_CATALOG_REDIS_URL")
}

fn fingerprint(seed: u128) -> String {
    format!("{seed:064x}")
}

struct Fixture {
    catalog: RedisCatalog,
    namespace: String,
    tenant_id: Uuid,
    owner_user_id: Uuid,
    device_id: Uuid,
    previous: CredentialRecord,
}

async fn fixture() -> Fixture {
    let tenant_id = Uuid::new_v4();
    let owner_user_id = Uuid::new_v4();
    let device_id = Uuid::new_v4();
    let previous = CredentialRecord {
        tenant_id,
        device_id,
        credential_id: Uuid::new_v4(),
        spki_fingerprint: fingerprint(1),
        serial: Some("previous".to_owned()),
        not_before: Utc::now() - Duration::minutes(1),
        expires_at: Utc::now() + Duration::hours(2),
        revoked_at: None,
        active: true,
    };
    let fixture = CatalogFixture {
        tenants: vec![TenantRecord {
            tenant_id,
            display_name: "tenant".to_owned(),
            active: true,
        }],
        users: vec![UserRecord {
            user_id: owner_user_id,
            display_name: "owner".to_owned(),
        }],
        identities: vec![PrincipalIdentity {
            issuer: "https://m6c56.invalid/".to_owned(),
            subject: "owner".to_owned(),
            user_id: owner_user_id,
        }],
        memberships: vec![MembershipRecord {
            tenant_id,
            user_id: owner_user_id,
            role: MembershipRole::Member,
            active: true,
        }],
        devices: vec![FixtureDevice {
            tenant_id,
            device_id,
            owner_user_id,
            display_name: "device".to_owned(),
            active: true,
            last_seen_at: None,
        }],
        credentials: vec![previous.clone()],
        services: Vec::new(),
        grants: Vec::new(),
    };
    let namespace = format!("test-m6c56-{}", Uuid::new_v4().simple());
    let catalog = RedisCatalog::connect_for_recovery(&url(), &namespace, INCARNATION)
        .await
        .expect("connect to Redis");
    catalog
        .activate_deployment_incarnation()
        .await
        .expect("activate fixture incarnation");
    catalog.seed_fixture(&fixture).await.expect("seed fixture");
    Fixture {
        catalog,
        namespace,
        tenant_id,
        owner_user_id,
        device_id,
        previous,
    }
}

async fn redis_connection() -> redis::aio::MultiplexedConnection {
    redis::Client::open(url())
        .expect("open Redis")
        .get_multiplexed_async_connection()
        .await
        .expect("connect Redis")
}

async fn cleanup(fixture: &Fixture) {
    fixture
        .catalog
        .cleanup_fixture_namespace()
        .await
        .expect("cleanup namespace");
}

fn successor(fixture: &Fixture, expires_at: chrono::DateTime<Utc>, seed: u128) -> CredentialRecord {
    CredentialRecord {
        tenant_id: fixture.tenant_id,
        device_id: fixture.device_id,
        credential_id: Uuid::new_v4(),
        spki_fingerprint: fingerprint(seed),
        serial: Some(format!("successor-{seed}")),
        not_before: Utc::now() - Duration::seconds(1),
        expires_at,
        revoked_at: None,
        active: true,
    }
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn adds_one_successor_shortens_only_predecessor_and_preserves_scope_state() {
    let fixture = fixture().await;
    let mut connection = redis_connection().await;
    let prefix = format!("tunnel-catalog:{}:", fixture.namespace);
    let device_key = format!("{prefix}device:{}:{}", fixture.tenant_id, fixture.device_id);
    let epoch_key = format!(
        "{prefix}coord:epoch:{}:{}",
        fixture.tenant_id, fixture.device_id
    );
    let generation_key = format!("{prefix}meta:catalog_generation");
    let old_expiry_key = format!(
        "{prefix}credential:{}:{}:{}",
        fixture.tenant_id, fixture.device_id, fixture.previous.credential_id
    );
    let generation_before: String = connection
        .get(&generation_key)
        .await
        .expect("read generation");
    let epoch_before: Option<String> = connection.get(&epoch_key).await.expect("read epoch");
    let device_version_before: String = connection
        .hget(&device_key, "device_version")
        .await
        .expect("read device version");
    let overlap_until = Utc::now() + Duration::minutes(10);
    let replacement = successor(
        &fixture,
        fixture.previous.expires_at + Duration::hours(2),
        2,
    );

    fixture
        .catalog
        .add_credential(
            fixture.owner_user_id,
            fixture.previous.credential_id,
            &replacement,
            overlap_until,
        )
        .await
        .expect("add successor");

    let old_expiry: String = connection
        .hget(&old_expiry_key, "expires_at_us")
        .await
        .expect("read shortened expiry");
    assert_eq!(old_expiry, overlap_until.timestamp_micros().to_string());
    let replacement_key = format!(
        "{prefix}credential:{}:{}:{}",
        replacement.tenant_id, replacement.device_id, replacement.credential_id
    );
    let replacement_active: String = connection
        .hget(&replacement_key, "active")
        .await
        .expect("read replacement");
    assert_eq!(replacement_active, "1");
    let generation_after: String = connection
        .get(&generation_key)
        .await
        .expect("read next generation");
    assert_eq!(
        generation_after.parse::<u64>().expect("generation number"),
        generation_before.parse::<u64>().expect("generation number") + 1
    );
    let epoch_after: Option<String> = connection.get(&epoch_key).await.expect("read epoch");
    assert_eq!(epoch_after, epoch_before);
    let device_version_after: String = connection
        .hget(&device_key, "device_version")
        .await
        .expect("read device version");
    assert_eq!(device_version_after, device_version_before);

    assert!(
        fixture
            .catalog
            .resolve_device(&replacement.spki_fingerprint, Utc::now())
            .await
            .expect("resolve replacement")
            .is_some()
    );
    assert!(
        fixture
            .catalog
            .resolve_device(&fixture.previous.spki_fingerprint, Utc::now())
            .await
            .expect("resolve predecessor during overlap")
            .is_some()
    );
    cleanup(&fixture).await;
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn refuses_siblings_chains_invalid_deadlines_and_corrupt_predecessors_atomically() {
    let fixture = fixture().await;
    let bounded_catalog = fixture
        .catalog
        .clone()
        .with_max_list_items(1)
        .expect("configure credential bound");
    let bound_candidate = successor(
        &fixture,
        fixture.previous.expires_at + Duration::hours(2),
        20,
    );
    let bound = bounded_catalog
        .add_credential(
            fixture.owner_user_id,
            fixture.previous.credential_id,
            &bound_candidate,
            Utc::now() + Duration::minutes(5),
        )
        .await;
    assert!(matches!(bound, Err(CatalogError::Conflict(_))));

    let overlap_until = Utc::now() + Duration::minutes(10);
    let first = successor(
        &fixture,
        fixture.previous.expires_at + Duration::hours(2),
        3,
    );
    fixture
        .catalog
        .add_credential(
            fixture.owner_user_id,
            fixture.previous.credential_id,
            &first,
            overlap_until,
        )
        .await
        .expect("first successor");

    let second = successor(&fixture, first.expires_at + Duration::hours(2), 4);
    let sibling = fixture
        .catalog
        .add_credential(
            fixture.owner_user_id,
            fixture.previous.credential_id,
            &second,
            Utc::now() + Duration::minutes(5),
        )
        .await;
    assert!(matches!(sibling, Err(CatalogError::Conflict(_))));
    let chain = fixture
        .catalog
        .add_credential(
            fixture.owner_user_id,
            first.credential_id,
            &second,
            Utc::now() + Duration::minutes(5),
        )
        .await;
    assert!(matches!(chain, Err(CatalogError::Conflict(_))));

    let scoped_collision = CredentialRecord {
        credential_id: first.credential_id,
        spki_fingerprint: fingerprint(7),
        serial: Some("scoped-collision".to_owned()),
        ..successor(&fixture, first.expires_at + Duration::hours(2), 7)
    };
    let duplicate_id = fixture
        .catalog
        .add_credential(
            fixture.owner_user_id,
            fixture.previous.credential_id,
            &scoped_collision,
            Utc::now() + Duration::minutes(5),
        )
        .await;
    assert!(matches!(duplicate_id, Err(CatalogError::Conflict(_))));

    let too_far = successor(&fixture, first.expires_at + Duration::hours(3), 5);
    let invalid_deadline = fixture
        .catalog
        .add_credential(
            fixture.owner_user_id,
            fixture.previous.credential_id,
            &too_far,
            Utc::now() + Duration::hours(25),
        )
        .await;
    assert!(matches!(invalid_deadline, Err(CatalogError::Conflict(_))));

    let mut connection = redis_connection().await;
    let previous_key = format!(
        "tunnel-catalog:{}:credential:{}:{}:{}",
        fixture.namespace, fixture.tenant_id, fixture.device_id, fixture.previous.credential_id
    );
    let _: () = connection
        .hdel(&previous_key, "spki_fingerprint")
        .await
        .expect("corrupt predecessor for refusal control");
    let third = successor(&fixture, first.expires_at + Duration::hours(2), 6);
    let corrupt = fixture
        .catalog
        .add_credential(
            fixture.owner_user_id,
            fixture.previous.credential_id,
            &third,
            Utc::now() + Duration::minutes(5),
        )
        .await;
    assert!(matches!(corrupt, Err(CatalogError::Conflict(_))));
    let candidate_key = format!(
        "tunnel-catalog:{}:credential:{}:{}:{}",
        fixture.namespace, fixture.tenant_id, fixture.device_id, third.credential_id
    );
    assert!(
        !connection
            .exists::<_, bool>(candidate_key)
            .await
            .expect("candidate absent")
    );
    cleanup(&fixture).await;
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn rejects_wrong_scope_predecessors_tenant_device_duplicate_spki_and_stale_fences() {
    let fixture = fixture().await;
    let overlap_until = Utc::now() + Duration::minutes(10);

    let missing_predecessor = successor(
        &fixture,
        fixture.previous.expires_at + Duration::hours(2),
        40,
    );
    let missing = fixture
        .catalog
        .add_credential(
            fixture.owner_user_id,
            Uuid::new_v4(),
            &missing_predecessor,
            overlap_until,
        )
        .await;
    assert_conflict(missing, "predecessor");

    // The key is in the requested device namespace, but its record claims a
    // different device.  This is a scoped conflict, not malformed state:
    // callers must not be able to use a credential from another device as a
    // predecessor.
    let wrong_scope_id = Uuid::new_v4();
    let wrong_scope_key = format!(
        "tunnel-catalog:{}:credential:{}:{}:{}",
        fixture.namespace, fixture.tenant_id, fixture.device_id, wrong_scope_id
    );
    let mut connection = redis_connection().await;
    let _: () = redis::cmd("HSET")
        .arg(&wrong_scope_key)
        .arg("tenant_id")
        .arg(fixture.tenant_id.to_string())
        .arg("device_id")
        .arg(Uuid::new_v4().to_string())
        .arg("credential_id")
        .arg(wrong_scope_id.to_string())
        .arg("spki_fingerprint")
        .arg(fingerprint(41))
        .arg("serial")
        .arg("wrong-scope")
        .arg("not_before_us")
        .arg((Utc::now() - Duration::minutes(1)).timestamp_micros())
        .arg("expires_at_us")
        .arg((Utc::now() + Duration::hours(1)).timestamp_micros())
        .arg("revoked_at_us")
        .arg("")
        .arg("active")
        .arg("1")
        .query_async(&mut connection)
        .await
        .expect("seed scoped predecessor conflict");
    let wrong_scope_candidate = successor(
        &fixture,
        fixture.previous.expires_at + Duration::hours(2),
        42,
    );
    let wrong_scope = fixture
        .catalog
        .add_credential(
            fixture.owner_user_id,
            wrong_scope_id,
            &wrong_scope_candidate,
            overlap_until,
        )
        .await;
    assert_conflict(wrong_scope, "predecessor");

    let wrong_tenant = CredentialRecord {
        tenant_id: Uuid::new_v4(),
        ..successor(
            &fixture,
            fixture.previous.expires_at + Duration::hours(2),
            43,
        )
    };
    let wrong_tenant_result = fixture
        .catalog
        .add_credential(
            fixture.owner_user_id,
            fixture.previous.credential_id,
            &wrong_tenant,
            overlap_until,
        )
        .await;
    assert_conflict(wrong_tenant_result, "tenant");

    let wrong_device = CredentialRecord {
        device_id: Uuid::new_v4(),
        ..successor(
            &fixture,
            fixture.previous.expires_at + Duration::hours(2),
            44,
        )
    };
    let wrong_device_result = fixture
        .catalog
        .add_credential(
            fixture.owner_user_id,
            fixture.previous.credential_id,
            &wrong_device,
            overlap_until,
        )
        .await;
    assert_conflict(wrong_device_result, "device");

    let wrong_owner = successor(
        &fixture,
        fixture.previous.expires_at + Duration::hours(2),
        45,
    );
    let wrong_owner_result = fixture
        .catalog
        .add_credential(
            Uuid::new_v4(),
            fixture.previous.credential_id,
            &wrong_owner,
            overlap_until,
        )
        .await;
    assert_conflict(wrong_owner_result, "owner");

    let duplicate_spki = fingerprint(46);
    let other_device_id = Uuid::new_v4();
    let other_device = FixtureDevice {
        tenant_id: fixture.tenant_id,
        device_id: other_device_id,
        owner_user_id: fixture.owner_user_id,
        display_name: "second device".to_owned(),
        active: true,
        last_seen_at: None,
    };
    let other_credential = CredentialRecord {
        tenant_id: fixture.tenant_id,
        device_id: other_device_id,
        credential_id: Uuid::new_v4(),
        spki_fingerprint: duplicate_spki.clone(),
        serial: Some("other-device".to_owned()),
        not_before: Utc::now() - Duration::minutes(1),
        expires_at: Utc::now() + Duration::hours(2),
        revoked_at: None,
        active: true,
    };
    fixture
        .catalog
        .add_device(&other_device, &other_credential)
        .await
        .expect("seed duplicate SPKI on another device");
    let duplicate_candidate = CredentialRecord {
        spki_fingerprint: duplicate_spki,
        ..successor(
            &fixture,
            fixture.previous.expires_at + Duration::hours(2),
            47,
        )
    };
    let duplicate = fixture
        .catalog
        .add_credential(
            fixture.owner_user_id,
            fixture.previous.credential_id,
            &duplicate_candidate,
            overlap_until,
        )
        .await;
    assert_conflict(duplicate, "duplicate SPKI");

    let run_key = format!("tunnel-catalog:{}:meta:redis_run_id", fixture.namespace);
    let run_before: String = connection
        .get(&run_key)
        .await
        .expect("read Redis run fence");
    let _: () = connection
        .set(&run_key, Uuid::new_v4().to_string())
        .await
        .expect("write stale Redis run fence");
    let stale_run_candidate = successor(
        &fixture,
        fixture.previous.expires_at + Duration::hours(2),
        48,
    );
    let stale_run = fixture
        .catalog
        .add_credential(
            fixture.owner_user_id,
            fixture.previous.credential_id,
            &stale_run_candidate,
            overlap_until,
        )
        .await;
    assert_conflict(stale_run, "active deployment incarnation");
    let _: () = connection
        .set(&run_key, run_before)
        .await
        .expect("restore Redis run fence");

    let stale_incarnation =
        RedisCatalog::connect_for_recovery(&url(), &fixture.namespace, "m6c56-stale-incarnation")
            .await
            .expect("connect stale-incarnation caller");
    let stale_incarnation_candidate = successor(
        &fixture,
        fixture.previous.expires_at + Duration::hours(2),
        49,
    );
    let stale_incarnation_result = stale_incarnation
        .add_credential(
            fixture.owner_user_id,
            fixture.previous.credential_id,
            &stale_incarnation_candidate,
            overlap_until,
        )
        .await;
    assert_conflict(stale_incarnation_result, "active deployment incarnation");

    cleanup(&fixture).await;
}

fn assert_conflict(result: Result<(), CatalogError>, expected: &str) {
    match result {
        Err(CatalogError::Conflict(label)) => {
            assert!(
                label.contains(expected),
                "expected conflict containing {expected:?}, got {label:?}"
            );
        }
        other => panic!("expected conflict containing {expected:?}, got {other:?}"),
    }
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn concurrent_renewals_have_one_winner_and_resolve_by_spki_and_credential_id() {
    let fixture = fixture().await;
    let catalog_a =
        RedisCatalog::connect_with_deployment_incarnation(&url(), &fixture.namespace, INCARNATION)
            .await
            .expect("connect first rotation caller");
    let catalog_b =
        RedisCatalog::connect_with_deployment_incarnation(&url(), &fixture.namespace, INCARNATION)
            .await
            .expect("connect second rotation caller");
    let first = successor(
        &fixture,
        fixture.previous.expires_at + Duration::hours(2),
        30,
    );
    let second = successor(
        &fixture,
        fixture.previous.expires_at + Duration::hours(3),
        31,
    );
    let overlap_until = Utc::now() + Duration::minutes(10);
    let (first_result, second_result) = tokio::join!(
        catalog_a.add_credential(
            fixture.owner_user_id,
            fixture.previous.credential_id,
            &first,
            overlap_until,
        ),
        catalog_b.add_credential(
            fixture.owner_user_id,
            fixture.previous.credential_id,
            &second,
            overlap_until,
        ),
    );
    assert_ne!(first_result.is_ok(), second_result.is_ok());

    // `resolve_device` is the existing bounded catalog reader used by relay
    // admission.  It reconciles the caller-assigned SPKI back to the durable
    // credential UUID without a new unscoped lookup surface.
    let first_read = fixture
        .catalog
        .resolve_device(&first.spki_fingerprint, Utc::now())
        .await
        .expect("read first candidate");
    let second_read = fixture
        .catalog
        .resolve_device(&second.spki_fingerprint, Utc::now())
        .await
        .expect("read second candidate");
    let winner = match (first_read, second_read) {
        (Some(read), None) => read.credential_id,
        (None, Some(read)) => read.credential_id,
        (first, second) => panic!("expected exactly one resolved winner: {first:?}, {second:?}"),
    };
    assert_eq!(
        winner,
        if first_result.is_ok() {
            first.credential_id
        } else {
            second.credential_id
        }
    );
    cleanup(&fixture).await;
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_device_has_one_key_and_a_replaced_one_never_returns() {
    let fixture = fixture().await;
    let catalog = &fixture.catalog;
    let expires = Utc::now() + Duration::days(1);
    let usable = async |credential: &CredentialRecord| {
        let found = catalog
            .resolve_device(&credential.spki_fingerprint, Utc::now())
            .await
            .expect("resolve");
        found.is_some_and(|identity| {
            identity.credential_active && identity.credential_revoked_at.is_none()
        })
    };
    // The key it has, under whatever credential id it is presented.
    let mut same = fixture.previous.clone();
    same.credential_id = Uuid::new_v4();
    let replaced = async |credential: &CredentialRecord| {
        catalog
            .replace_device_key(credential)
            .await
            .expect("replace")
    };
    assert_eq!(replaced(&same).await, DeviceKeyReplacement::Unchanged);
    assert!(usable(&fixture.previous).await);

    let second = successor(&fixture, expires, 2);
    assert_eq!(replaced(&second).await, DeviceKeyReplacement::Replaced);
    assert!(usable(&second).await);
    assert!(!usable(&fixture.previous).await);
    assert_eq!(replaced(&same).await, DeviceKeyReplacement::Superseded);
    assert!(usable(&second).await);

    // Of many at once, one is left.
    let several = [3, 4, 5, 6].map(|seed| successor(&fixture, expires, seed));
    let [a, b, c, d] = &several;
    let results = tokio::join!(replaced(a), replaced(b), replaced(c), replaced(d));
    let all = DeviceKeyReplacement::Replaced;
    assert_eq!(results, (all, all, all, all));
    let mut left = 0;
    for credential in &several {
        left += u32::from(usable(credential).await);
    }
    assert_eq!(left, 1);

    // A key of another device, and a device that is gone.
    let mut foreign = successor(&fixture, expires, 20);
    foreign.device_id = Uuid::new_v4();
    assert!(matches!(
        catalog.replace_device_key(&foreign).await,
        Err(CatalogError::Conflict(_))
    ));
    catalog
        .revoke_device(fixture.tenant_id, fixture.device_id, Utc::now())
        .await
        .expect("revoke");
    let late = successor(&fixture, expires, 21);
    assert!(matches!(
        catalog.replace_device_key(&late).await,
        Err(CatalogError::Conflict(_))
    ));
    assert!(!usable(&late).await);
    cleanup(&fixture).await;
}

/// Task row M6-C953: a credential whose stored dates are none is damaged, and
/// no successor is added beside it.
#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn m6c953_a_predecessor_without_real_dates_takes_no_successor() {
    let fixture = fixture().await;
    let mut connection = redis_connection().await;
    let key = format!(
        "tunnel-catalog:{}:credential:{}:{}:{}",
        fixture.namespace, fixture.tenant_id, fixture.device_id, fixture.previous.credential_id
    );
    let next = successor(
        &fixture,
        fixture.previous.expires_at + Duration::hours(2),
        9,
    );
    let add = async || {
        fixture
            .catalog
            .add_credential(
                fixture.owner_user_id,
                fixture.previous.credential_id,
                &next,
                Utc::now() + Duration::minutes(5),
            )
            .await
    };
    for field in ["not_before_us", "expires_at_us"] {
        let before: String = connection.hget(&key, field).await.expect("read date");
        for value in ["nan", "-nan", "inf", "", " ", "1e300", "4000000000000000.5"] {
            let () = connection
                .hset(&key, field, value)
                .await
                .expect("damage date");
            assert!(add().await.is_err(), "{field} {value:?}");
        }
        let () = connection
            .hset(&key, field, before)
            .await
            .expect("restore date");
    }
    add().await.expect("a successor beside a whole credential");
    cleanup(&fixture).await;
}
