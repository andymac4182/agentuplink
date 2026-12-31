//! M7 coordination integration coverage.
//!
//! These tests are ignored in the ordinary workspace suite because they need
//! an operator-provided Redis primary.  The harness supplies
//! `TUNNEL_CATALOG_REDIS_URL`; every test uses a disposable namespace.

#[path = "support/mod.rs"]
mod support;

use crate::support::redis::{self as redis, AsyncCommands};
use chrono::{Duration, Utc};
use std::collections::BTreeSet;
use tunnel_catalog::{
    AttachmentTicketConsumeRequest, AttachmentTicketIssueRequest, Catalog, CatalogFixture,
    CredentialRecord, FixtureDevice, GrantSpec, MembershipRecord, MembershipRole, OwnerClaim,
    OwnerClaimRequest, PermissionSet, PrincipalIdentity, RedisCatalog, RedisMembershipPublisher,
    RelayBeacon, ServiceSpec, SignedMembershipRecord, TenantRecord, UserRecord,
};
use uuid::Uuid;

fn fixture() -> CatalogFixture {
    let tenant_id = Uuid::new_v4();
    let user_id = Uuid::new_v4();
    let device_id = Uuid::new_v4();
    let service_id = Uuid::new_v4();
    let now = Utc::now();
    CatalogFixture {
        tenants: vec![TenantRecord {
            tenant_id,
            display_name: "M7 tenant".into(),
            active: true,
        }],
        users: vec![UserRecord {
            user_id,
            display_name: "M7 user".into(),
        }],
        identities: vec![PrincipalIdentity {
            issuer: "https://issuer.m7.invalid".into(),
            subject: format!("subject-{user_id}"),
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
            display_name: "M7 device".into(),
            active: true,
            last_seen_at: Some(now),
        }],
        credentials: vec![CredentialRecord {
            tenant_id,
            device_id,
            credential_id: Uuid::new_v4(),
            spki_fingerprint: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .into(),
            serial: Some("m7".into()),
            not_before: now - Duration::seconds(1),
            expires_at: now + Duration::hours(1),
            revoked_at: None,
            active: true,
        }],
        services: vec![ServiceSpec {
            tenant_id,
            device_id,
            service_id,
            service_type: "echo".into(),
            display_name: "M7 echo".into(),
            capabilities: serde_json::json!({"operations":["echo:invoke"]}),
            version: 1,
            active: true,
        }],
        grants: vec![GrantSpec {
            tenant_id,
            principal_id: user_id,
            device_id,
            service_id,
            permissions: PermissionSet {
                operations: BTreeSet::from(["echo:invoke".into()]),
            },
            constraints: serde_json::json!({}),
            expires_at: Some(now + Duration::hours(1)),
            active: true,
        }],
    }
}

async fn catalog() -> (RedisCatalog, CatalogFixture, String) {
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL")
        .expect("M7 Redis tests require TUNNEL_CATALOG_REDIS_URL");
    let namespace = format!("test-cluster-{}", Uuid::new_v4());
    let incarnation = "m7-incarnation".to_owned();
    let catalog = RedisCatalog::connect_for_recovery(&url, &namespace, &incarnation)
        .await
        .expect("connect Redis catalog");
    catalog
        .activate_deployment_incarnation()
        .await
        .expect("activate M7 incarnation");
    let fixture = fixture();
    catalog.seed_fixture(&fixture).await.expect("seed fixture");
    (catalog, fixture, namespace)
}

fn claim_request(fixture: &CatalogFixture, incarnation: &str, node: &str) -> OwnerClaimRequest {
    OwnerClaimRequest {
        deployment_incarnation: incarnation.into(),
        tenant_id: fixture.devices[0].tenant_id,
        device_id: fixture.devices[0].device_id,
        node_id: node.into(),
        boot_id: format!("boot-{node}"),
        session_id: format!("session-{node}"),
        lease_expires_at: Utc::now() + Duration::seconds(10),
    }
}

async fn cleanup(catalog: &RedisCatalog) {
    catalog
        .cleanup_fixture_namespace()
        .await
        .expect("cleanup M7 namespace");
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn m7_owner_claims_are_atomic_and_stale_tokens_cannot_renew_or_release() {
    let (catalog, fixture, _namespace) = catalog().await;
    let first_request = claim_request(&fixture, "m7-incarnation", "node-a");
    let second_request = claim_request(&fixture, "m7-incarnation", "node-b");
    let (first, second) = tokio::join!(
        catalog.claim_owner(&first_request),
        catalog.claim_owner(&second_request)
    );
    let owner = match (first, second) {
        (Ok(owner), Err(tunnel_catalog::CatalogError::OwnerBusy))
        | (Err(tunnel_catalog::CatalogError::OwnerBusy), Ok(owner)) => owner,
        result => panic!("expected one owner and one conflict: {result:?}"),
    };
    let stale = OwnerClaim {
        token: tunnel_catalog::OwnerToken {
            node_id: "stale-node".into(),
            ..owner.token.clone()
        },
        ..owner.clone()
    };
    assert!(
        !catalog
            .renew_owner(&stale.token, Utc::now() + Duration::seconds(10))
            .await
            .expect("stale renew result")
    );
    assert!(
        !catalog
            .release_owner(&stale.token)
            .await
            .expect("stale release result")
    );
    assert!(
        catalog
            .release_owner(&owner.token)
            .await
            .expect("release owner")
    );
    cleanup(&catalog).await;
}

/// The caller supplies an absolute expiry. Neither a timestamp outside the
/// 30-second bound nor a valid timestamp paired with an old token may
/// change the live lease. No adjustment of the host clock is needed.
#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn m6c767_owner_renewal_bounds_leave_the_lease_unchanged() {
    let (catalog, fixture, _) = catalog().await;
    let owner = catalog
        .claim_owner(&boot_claim(&fixture, "node-a", "boot-old"))
        .await
        .expect("claim owner");
    let before = current(&catalog, &fixture).await.expect("live owner");
    assert_eq!(before, owner);

    for seconds in [-1, 60] {
        let expiry = Utc::now() + Duration::seconds(seconds);
        assert!(matches!(
            catalog.renew_owner(&owner.token, expiry).await,
            Err(tunnel_catalog::CatalogError::InvalidOwner)
        ));
        assert_eq!(current(&catalog, &fixture).await.as_ref(), Some(&before));
    }

    // Redis stores microseconds. Compare the exact persisted instant even
    // on systems where the original wall clock has finer resolution.
    let expiry = Utc::now() + Duration::seconds(25);
    assert!(
        catalog
            .renew_owner(&owner.token, expiry)
            .await
            .expect("bounded renewal")
    );
    let renewed = current(&catalog, &fixture).await.expect("renewed owner");
    assert_eq!(renewed.token, owner.token);
    assert_eq!(
        renewed.lease_expires_at.timestamp_micros(),
        expiry.timestamp_micros()
    );
    assert!(renewed.lease_expires_at > before.lease_expires_at);

    let successor = relay_beacon("m7-incarnation", "node-a", "boot-new");
    catalog
        .establish_node_fence(&successor, FENCE_TTL)
        .await
        .expect("successor fence");
    let replacement = catalog
        .claim_owner(&boot_claim(&fixture, "node-a", "boot-new"))
        .await
        .expect("fenced successor takeover");
    assert_eq!(replacement.token.epoch, owner.token.epoch + 1);
    assert!(is_node_fenced(
        &catalog
            .renew_owner(&owner.token, Utc::now() + Duration::seconds(15))
            .await
    ));
    assert_eq!(
        current(&catalog, &fixture).await.as_ref(),
        Some(&replacement)
    );
    assert!(
        catalog
            .release_owner(&replacement.token)
            .await
            .expect("release successor")
    );
    cleanup(&catalog).await;
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn m7_owner_lease_has_ttl_while_device_and_epoch_are_durable() {
    let (catalog, fixture, namespace) = catalog().await;
    let owner = catalog
        .claim_owner(&claim_request(&fixture, "m7-incarnation", "node-a"))
        .await
        .expect("claim owner");
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL").expect("Redis URL");
    let client = redis::Client::open(url).expect("Redis client");
    let mut connection = client
        .get_multiplexed_async_connection()
        .await
        .expect("Redis connection");
    let prefix = format!("tunnel-catalog:{namespace}:");
    let owner_key = format!(
        "{prefix}coord:owner:m7-incarnation:{}:{}",
        fixture.devices[0].tenant_id, fixture.devices[0].device_id
    );
    let device_key = format!(
        "{prefix}device:{}:{}",
        fixture.devices[0].tenant_id, fixture.devices[0].device_id
    );
    let epoch_key = format!(
        "{prefix}coord:epoch:{}:{}",
        fixture.devices[0].tenant_id, fixture.devices[0].device_id
    );
    let owner_ttl: i64 = connection.ttl(&owner_key).await.expect("owner TTL");
    let device_ttl: i64 = connection.ttl(&device_key).await.expect("device TTL");
    let epoch_ttl: i64 = connection.ttl(&epoch_key).await.expect("epoch TTL");
    assert!(owner_ttl > 0, "owner lease must be TTL-bound");
    assert_eq!(device_ttl, -1, "durable device must have no TTL");
    assert_eq!(epoch_ttl, -1, "epoch fence must have no TTL");
    assert!(
        catalog
            .release_owner(&owner.token)
            .await
            .expect("release owner")
    );
    cleanup(&catalog).await;
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn m7_recovery_new_incarnation_fences_old_owner_and_preserves_durable_revocation() {
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL")
        .expect("M7 Redis tests require TUNNEL_CATALOG_REDIS_URL");
    let namespace = format!("test-cluster-recovery-{}", Uuid::new_v4());
    let old_incarnation = "m7-recovery-old";
    let new_incarnation = "m7-recovery-new";
    let old = RedisCatalog::connect_for_recovery(&url, &namespace, old_incarnation)
        .await
        .expect("connect old recovery catalog");
    old.activate_deployment_incarnation()
        .await
        .expect("activate old incarnation");
    let fixture = fixture();
    old.seed_fixture(&fixture)
        .await
        .expect("seed recovery fixture");

    let owner = old
        .claim_owner(&claim_request(&fixture, old_incarnation, "old-relay"))
        .await
        .expect("claim old owner");
    let principal = old
        .resolve_consumer(
            &fixture.identities[0].issuer,
            &fixture.identities[0].subject,
            Some(fixture.tenants[0].tenant_id),
        )
        .await
        .expect("resolve durable consumer")
        .expect("durable membership remains active");
    let now = Utc::now();
    assert!(
        old.authorize(
            &principal,
            fixture.devices[0].device_id,
            fixture.services[0].service_id,
            now,
            now,
        )
        .await
        .expect("authorize before revocation")
        .is_some()
    );
    let revoked_revision = old
        .revoke_grant(
            fixture.tenants[0].tenant_id,
            fixture.users[0].user_id,
            fixture.devices[0].device_id,
            fixture.services[0].service_id,
            Utc::now(),
        )
        .await
        .expect("revoke durable grant");
    assert!(
        revoked_revision > 1,
        "revocation must advance the grant revision"
    );
    assert!(
        old.authorize(
            &principal,
            fixture.devices[0].device_id,
            fixture.services[0].service_id,
            Utc::now(),
            Utc::now(),
        )
        .await
        .expect("authorize after revocation")
        .is_none()
    );

    let new = RedisCatalog::connect_for_recovery(&url, &namespace, new_incarnation)
        .await
        .expect("connect new recovery catalog");
    assert!(matches!(
        new.activate_deployment_incarnation().await,
        Err(tunnel_catalog::CatalogError::OwnerBusy)
    ));
    assert!(
        old.release_owner(&owner.token)
            .await
            .expect("release old owner before handoff")
    );
    new.activate_deployment_incarnation()
        .await
        .expect("activate approved new incarnation");

    assert!(
        !old.renew_owner(&owner.token, Utc::now() + Duration::seconds(10))
            .await
            .expect("old owner renew result")
    );
    assert!(matches!(
        old.claim_owner(&claim_request(&fixture, old_incarnation, "old-relay-2"))
            .await,
        Err(tunnel_catalog::CatalogError::Conflict(
            "active deployment incarnation"
        ))
    ));
    assert!(matches!(
        RedisCatalog::connect_with_deployment_incarnation(&url, &namespace, old_incarnation).await,
        Err(tunnel_catalog::CatalogError::Conflict(
            "active deployment incarnation or Redis authority run"
        ))
    ));

    let new_principal = new
        .resolve_consumer(
            &fixture.identities[0].issuer,
            &fixture.identities[0].subject,
            Some(fixture.tenants[0].tenant_id),
        )
        .await
        .expect("read durable consumer after recovery")
        .expect("tenant membership survives incarnation change");
    assert_eq!(new_principal, principal);
    assert!(
        new.authorize(
            &new_principal,
            fixture.devices[0].device_id,
            fixture.services[0].service_id,
            Utc::now(),
            Utc::now(),
        )
        .await
        .expect("read durable revoked grant after recovery")
        .is_none()
    );
    let new_owner = new
        .claim_owner(&claim_request(&fixture, new_incarnation, "new-relay"))
        .await
        .expect("new incarnation claims owner");
    assert!(
        new.release_owner(&new_owner.token)
            .await
            .expect("release new owner")
    );

    // External checkpoint approval and backup/rollback verification are relay
    // recovery gates, not Redis catalog operations; this test intentionally
    // covers only the Redis-side owner/run fencing and durable record boundary.
    cleanup(&new).await;
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn m7_normal_startup_rejects_arbitrary_redis_run_identity_change() {
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL")
        .expect("M7 Redis tests require TUNNEL_CATALOG_REDIS_URL");
    let namespace = format!("test-cluster-run-identity-{}", Uuid::new_v4());
    let catalog = RedisCatalog::connect_for_recovery(&url, &namespace, "m7-run-incarnation")
        .await
        .expect("connect recovery catalog");
    catalog
        .activate_deployment_incarnation()
        .await
        .expect("activate run identity fixture");

    let client = redis::Client::open(url.as_str()).expect("open Redis client");
    let mut connection = client
        .get_multiplexed_async_connection()
        .await
        .expect("connect Redis client");
    redis::cmd("SET")
        .arg(format!("tunnel-catalog:{namespace}:meta:redis_run_id"))
        .arg(format!("arbitrary-run-{}", Uuid::new_v4()))
        .query_async::<()>(&mut connection)
        .await
        .expect("write arbitrary run identity");

    assert!(matches!(
        RedisCatalog::connect_with_deployment_incarnation(&url, &namespace, "m7-run-incarnation")
            .await,
        Err(tunnel_catalog::CatalogError::Conflict(
            "active deployment incarnation or Redis authority run"
        ))
    ));
    cleanup(&catalog).await;
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn m7_attachment_tickets_are_one_use_owner_and_binding_bound() {
    let (catalog, fixture, _namespace) = catalog().await;
    let owner = catalog
        .claim_owner(&claim_request(&fixture, "m7-incarnation", "node-a"))
        .await
        .expect("claim owner");
    let credential = &fixture.credentials[0];
    let request = AttachmentTicketIssueRequest {
        tenant_id: fixture.devices[0].tenant_id,
        device_id: fixture.devices[0].device_id,
        spki_fingerprint: credential.spki_fingerprint.clone(),
        owner: owner.token.clone(),
        generation: 1,
        connection_id: "connection-a".into(),
        purpose: "initial".into(),
        binding_digest: "binding-a".into(),
        expires_at: Utc::now() + Duration::seconds(5),
    };
    let ticket = catalog
        .issue_attachment_ticket(&request)
        .await
        .expect("issue ticket");
    assert!(!ticket.locator.digest.contains(&ticket.ticket));
    let consume = AttachmentTicketConsumeRequest {
        ticket: ticket.ticket.clone(),
        tenant_id: request.tenant_id,
        device_id: request.device_id,
        spki_fingerprint: request.spki_fingerprint.clone(),
        owner: request.owner.clone(),
        generation: request.generation,
        connection_id: request.connection_id.clone(),
        purpose: request.purpose.clone(),
        binding_digest: request.binding_digest.clone(),
    };
    catalog
        .consume_attachment_ticket(&consume)
        .await
        .expect("consume ticket");
    assert!(catalog.consume_attachment_ticket(&consume).await.is_err());
    cleanup(&catalog).await;
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn m7_recovery_keeps_longer_tickets_indexed_when_shorter_tickets_expire() {
    let (catalog, fixture, namespace) = catalog().await;
    let owner = catalog
        .claim_owner(&claim_request(&fixture, "m7-incarnation", "node-a"))
        .await
        .expect("claim owner");
    let long = AttachmentTicketIssueRequest {
        tenant_id: fixture.devices[0].tenant_id,
        device_id: fixture.devices[0].device_id,
        spki_fingerprint: fixture.credentials[0].spki_fingerprint.clone(),
        owner: owner.token.clone(),
        generation: 1,
        connection_id: "long".into(),
        purpose: "initial".into(),
        binding_digest: "binding-a".into(),
        expires_at: Utc::now() + Duration::seconds(20),
    };
    let index = format!(
        "tunnel-catalog:{namespace}:coord:tickets:m7-incarnation:{}:{}",
        long.tenant_id, long.device_id
    );
    let mut raw = raw_connection().await;
    catalog
        .issue_attachment_ticket(&AttachmentTicketIssueRequest {
            connection_id: "first".into(),
            expires_at: Utc::now() + Duration::seconds(4),
            ..long.clone()
        })
        .await
        .expect("earlier ticket");
    let ticket = catalog
        .issue_attachment_ticket(&long)
        .await
        .expect("long ticket");
    let short = AttachmentTicketIssueRequest {
        connection_id: "short".into(),
        expires_at: Utc::now() + Duration::seconds(1),
        ..long.clone()
    };
    catalog
        .issue_attachment_ticket(&short)
        .await
        .expect("short ticket");
    let ttl_ms: i64 = redis::cmd("PTTL")
        .arg(&index)
        .query_async(&mut raw)
        .await
        .expect("shared deadline");
    assert!(
        ttl_ms > 4_000 && ttl_ms <= 20_000,
        "index must cover the longest deadline"
    );
    tokio::time::sleep(std::time::Duration::from_millis(1_050)).await;
    let members: usize = redis::cmd("ZCARD")
        .arg(&index)
        .query_async(&mut raw)
        .await
        .expect("live and lazily pruned members");
    assert_eq!(members, 3);
    catalog
        .observe_durable_catalog()
        .await
        .expect("expired member is harmless");
    let consume = AttachmentTicketConsumeRequest {
        ticket: ticket.ticket,
        tenant_id: long.tenant_id,
        device_id: long.device_id,
        spki_fingerprint: long.spki_fingerprint,
        owner: long.owner,
        generation: long.generation,
        connection_id: long.connection_id,
        purpose: long.purpose,
        binding_digest: long.binding_digest,
    };
    catalog
        .consume_attachment_ticket(&consume)
        .await
        .expect("live ticket");
    catalog
        .observe_durable_catalog()
        .await
        .expect("replay record is harmless");
    assert!(catalog.consume_attachment_ticket(&consume).await.is_err());
    cleanup(&catalog).await;
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn m7_ticket_is_fenced_when_the_bound_credential_is_revoked() {
    let (catalog, fixture, _namespace) = catalog().await;
    let owner = catalog
        .claim_owner(&claim_request(&fixture, "m7-incarnation", "node-a"))
        .await
        .expect("claim owner");
    let credential = &fixture.credentials[0];
    let issue = AttachmentTicketIssueRequest {
        tenant_id: fixture.devices[0].tenant_id,
        device_id: fixture.devices[0].device_id,
        spki_fingerprint: credential.spki_fingerprint.clone(),
        owner: owner.token.clone(),
        generation: 2,
        connection_id: "connection-revocation".into(),
        purpose: "rotation_candidate".into(),
        binding_digest: "binding-revocation".into(),
        expires_at: Utc::now() + Duration::seconds(5),
    };
    let ticket = catalog
        .issue_attachment_ticket(&issue)
        .await
        .expect("issue ticket");
    catalog
        .revoke_credential(
            issue.tenant_id,
            issue.device_id,
            credential.credential_id,
            Utc::now(),
        )
        .await
        .expect("revoke credential");
    let consume = AttachmentTicketConsumeRequest {
        ticket: ticket.ticket,
        tenant_id: issue.tenant_id,
        device_id: issue.device_id,
        spki_fingerprint: issue.spki_fingerprint.clone(),
        owner: issue.owner.clone(),
        generation: issue.generation,
        connection_id: issue.connection_id.clone(),
        purpose: issue.purpose.clone(),
        binding_digest: issue.binding_digest.clone(),
    };
    assert!(catalog.consume_attachment_ticket(&consume).await.is_err());
    cleanup(&catalog).await;
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn m7_concurrent_ticket_consumers_have_one_winner_and_expired_owner_rejects() {
    let (catalog, fixture, _namespace) = catalog().await;
    let mut owner_request = claim_request(&fixture, "m7-incarnation", "node-a");
    owner_request.lease_expires_at = Utc::now() + Duration::milliseconds(250);
    let owner = catalog
        .claim_owner(&owner_request)
        .await
        .expect("claim short owner lease");
    let credential = &fixture.credentials[0];
    let issue = AttachmentTicketIssueRequest {
        tenant_id: fixture.devices[0].tenant_id,
        device_id: fixture.devices[0].device_id,
        spki_fingerprint: credential.spki_fingerprint.clone(),
        owner: owner.token.clone(),
        generation: 3,
        connection_id: "connection-race".into(),
        purpose: "recovery".into(),
        binding_digest: "binding-race".into(),
        expires_at: Utc::now() + Duration::seconds(5),
    };
    let ticket = catalog
        .issue_attachment_ticket(&issue)
        .await
        .expect("issue ticket");
    let consume = AttachmentTicketConsumeRequest {
        ticket: ticket.ticket,
        tenant_id: issue.tenant_id,
        device_id: issue.device_id,
        spki_fingerprint: issue.spki_fingerprint.clone(),
        owner: issue.owner.clone(),
        generation: issue.generation,
        connection_id: issue.connection_id.clone(),
        purpose: issue.purpose.clone(),
        binding_digest: issue.binding_digest.clone(),
    };
    let (first, second) = tokio::join!(
        catalog.consume_attachment_ticket(&consume),
        catalog.consume_attachment_ticket(&consume),
    );
    assert_eq!(first.is_ok() as u8 + second.is_ok() as u8, 1);

    // The spent marker is independent from the lease.  A fresh ticket issued
    // before the lease deadline must still fail after Redis expires the owner.
    let mut long_ticket_owner = claim_request(&fixture, "m7-incarnation", "node-a");
    long_ticket_owner.lease_expires_at = Utc::now() + Duration::milliseconds(200);
    let owner = catalog
        .claim_owner(&long_ticket_owner)
        .await
        .expect("reclaim after short lease");
    let issue = AttachmentTicketIssueRequest {
        owner: owner.token.clone(),
        generation: 4,
        connection_id: "connection-expired".into(),
        binding_digest: "binding-expired".into(),
        expires_at: Utc::now() + Duration::seconds(5),
        ..issue
    };
    let ticket = catalog
        .issue_attachment_ticket(&issue)
        .await
        .expect("issue expiry ticket");
    tokio::time::sleep(std::time::Duration::from_millis(450)).await;
    let consume = AttachmentTicketConsumeRequest {
        ticket: ticket.ticket,
        tenant_id: issue.tenant_id,
        device_id: issue.device_id,
        spki_fingerprint: issue.spki_fingerprint,
        owner: issue.owner,
        generation: issue.generation,
        connection_id: issue.connection_id,
        purpose: issue.purpose,
        binding_digest: issue.binding_digest,
    };
    assert!(catalog.consume_attachment_ticket(&consume).await.is_err());
    cleanup(&catalog).await;
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn m7_membership_publisher_is_separate_and_reads_opaque_bytes() {
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL")
        .expect("M7 Redis tests require TUNNEL_CATALOG_REDIS_URL");
    let namespace = format!("test-cluster-membership-{}", Uuid::new_v4());
    let catalog = RedisCatalog::connect(&url, &namespace)
        .await
        .expect("connect catalog");
    let publisher = RedisMembershipPublisher::connect(&url, &namespace)
        .await
        .expect("connect publisher");
    // Opaque but for the node id, which only chooses the directory entry.
    let bytes = br#"{"node_id":"relay-a","signed":"any bytes"}"#.to_vec();
    publisher
        .publish_signed_membership_for_node(
            "relay-a",
            &SignedMembershipRecord {
                version: 1,
                bytes: bytes.clone(),
            },
        )
        .await
        .expect("publish membership");
    assert_eq!(
        catalog
            .read_signed_membership()
            .await
            .unwrap()
            .unwrap()
            .bytes,
        bytes
    );
    assert!(matches!(
        publisher
            .publish_signed_membership_for_node(
                "relay-a",
                &SignedMembershipRecord {
                    version: 1,
                    bytes: br#"{"node_id":"relay-a","signed":"other bytes"}"#.to_vec(),
                }
            )
            .await,
        Err(tunnel_catalog::CatalogError::Conflict(
            "signed membership contents"
        ))
    ));
    // Bytes that name no node have no entry to go to: nothing is written.
    assert!(
        publisher
            .publish_signed_membership_for_node(
                "relay-b",
                &SignedMembershipRecord {
                    version: 1,
                    bytes: vec![0, 1, 2, 0xff, 4],
                }
            )
            .await
            .is_err()
    );
    assert_eq!(catalog.read_signed_memberships().await.unwrap().len(), 1);
    catalog.cleanup_fixture_namespace().await.ok();
}

/// The single-slot record that the directory replaced.  Recovery still accepts
/// its key, so a store can hold it: it is never read as a membership, alone or
/// beside the directory, and publishing leaves it as it is.
#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn the_replaced_single_slot_membership_is_never_read() {
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL")
        .expect("M7 Redis tests require TUNNEL_CATALOG_REDIS_URL");
    let namespace = format!("test-cluster-membership-slot-{}", Uuid::new_v4());
    let catalog = RedisCatalog::connect(&url, &namespace)
        .await
        .expect("connect catalog");
    let publisher = RedisMembershipPublisher::connect(&url, &namespace)
        .await
        .expect("connect publisher");
    let mut connection = redis::Client::open(url)
        .expect("Redis client")
        .get_multiplexed_async_connection()
        .await
        .expect("Redis connection");
    let slot = format!("tunnel-catalog:{namespace}:membership:operator:current");
    let old = br#"{"node_id":"relay-old"}"#.to_vec();
    let _: () = redis::pipe()
        .cmd("HSET")
        .arg(&slot)
        .arg("version")
        .arg("9")
        .arg("bytes")
        .arg(&old)
        .ignore()
        .cmd("EXPIRE")
        .arg(&slot)
        .arg(60)
        .ignore()
        .query_async(&mut connection)
        .await
        .expect("write the old record");

    assert_eq!(catalog.read_signed_membership().await.unwrap(), None);
    assert_eq!(catalog.read_signed_memberships().await.unwrap(), []);

    // An older version than the slot's: the slot takes no part in ordering.
    let record = SignedMembershipRecord {
        version: 1,
        bytes: br#"{"node_id":"relay-a"}"#.to_vec(),
    };
    publisher
        .publish_signed_membership_for_node("relay-a", &record)
        .await
        .expect("publish beside the old record");
    assert_eq!(
        catalog.read_signed_membership().await.unwrap().as_ref(),
        Some(&record)
    );
    assert_eq!(catalog.read_signed_memberships().await.unwrap(), [record]);
    let kept: Vec<u8> = redis::cmd("HGET")
        .arg(&slot)
        .arg("bytes")
        .query_async(&mut connection)
        .await
        .expect("read the old record");
    assert_eq!(kept, old);
    let _: () = redis::cmd("DEL")
        .arg(&slot)
        .query_async(&mut connection)
        .await
        .expect("remove the old record");
    catalog.cleanup_fixture_namespace().await.ok();
}

#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn m7_membership_directory_reads_all_nodes_with_per_node_versions() {
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL")
        .expect("M7 Redis tests require TUNNEL_CATALOG_REDIS_URL");
    let namespace = format!("test-cluster-membership-directory-{}", Uuid::new_v4());
    let catalog = RedisCatalog::connect(&url, &namespace)
        .await
        .expect("connect catalog");
    let publisher = RedisMembershipPublisher::connect(&url, &namespace)
        .await
        .expect("connect publisher");
    for (node_id, version) in [("relay-a", 4_u64), ("relay-b", 2_u64), ("relay-c", 9_u64)] {
        publisher
            .publish_signed_membership_for_node(
                node_id,
                &SignedMembershipRecord {
                    version,
                    bytes: format!(r#"{{"node_id":"{node_id}"}}"#).into_bytes(),
                },
            )
            .await
            .expect("publish directory record");
    }
    let records = catalog
        .read_signed_memberships()
        .await
        .expect("read directory");
    assert_eq!(records.len(), 3);
    let versions = records
        .into_iter()
        .map(|record| {
            let value: serde_json::Value = serde_json::from_slice(&record.bytes).unwrap();
            (
                value["node_id"].as_str().unwrap().to_owned(),
                record.version,
            )
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    assert_eq!(
        versions,
        std::collections::BTreeMap::from([
            ("relay-a".to_owned(), 4),
            ("relay-b".to_owned(), 2),
            ("relay-c".to_owned(), 9),
        ])
    );
    assert!(matches!(
        publisher
            .publish_signed_membership_for_node(
                "relay-a",
                &SignedMembershipRecord {
                    version: 3,
                    bytes: br#"{"node_id":"relay-a"}"#.to_vec(),
                }
            )
            .await,
        Err(tunnel_catalog::CatalogError::Conflict(
            "signed membership version"
        ))
    ));
    assert!(matches!(
        publisher
            .publish_signed_membership_for_node(
                "relay-a",
                &SignedMembershipRecord {
                    version: 4,
                    bytes: br#"{"node_id":"relay-a","changed":true}"#.to_vec(),
                }
            )
            .await,
        Err(tunnel_catalog::CatalogError::Conflict(
            "signed membership contents"
        ))
    ));
    assert!(matches!(
        publisher
            .publish_signed_membership_for_node(
                "relay-other",
                &SignedMembershipRecord {
                    version: 1,
                    bytes: br#"{"node_id":"relay-a"}"#.to_vec(),
                },
            )
            .await,
        Err(tunnel_catalog::CatalogError::InvalidInput(
            "signed membership node id"
        ))
    ));
    for index in 3..32 {
        publisher
            .publish_signed_membership_for_node(
                &format!("relay-{index}"),
                &SignedMembershipRecord {
                    version: 1,
                    bytes: format!(r#"{{"node_id":"relay-{index}"}}"#).into_bytes(),
                },
            )
            .await
            .expect("publish bounded directory record");
    }
    assert!(matches!(
        publisher
            .publish_signed_membership_for_node(
                "relay-overflow",
                &SignedMembershipRecord {
                    version: 1,
                    bytes: br#"{"node_id":"relay-overflow"}"#.to_vec(),
                }
            )
            .await,
        Err(tunnel_catalog::CatalogError::Conflict(
            "signed membership directory bound"
        ))
    ));
    catalog.cleanup_fixture_namespace().await.ok();
}

fn relay_beacon(incarnation: &str, node: &str, boot: &str) -> RelayBeacon {
    RelayBeacon {
        deployment_incarnation: incarnation.into(),
        node_id: node.into(),
        boot_id: boot.into(),
    }
}

/// E1-33: the graceful-departure marker against real Redis.
#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn e1_33_relay_departure_marker_is_ttl_bound_and_never_resurrects_its_boot() {
    let (catalog, _fixture, namespace) = catalog().await;
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL").expect("Redis URL");
    let client = redis::Client::open(url).expect("Redis client");
    let mut connection = client
        .get_multiplexed_async_connection()
        .await
        .expect("Redis connection");
    let boot = |boot: &str| relay_beacon("m7-incarnation", "node-d", boot);
    let ttl = std::time::Duration::from_secs(2);
    let presence = |beacon: Option<&str>, departed: Option<&str>| tunnel_catalog::RelayPresence {
        beacon: beacon.map(str::to_owned),
        departed: departed.map(str::to_owned),
    };
    assert_eq!(
        catalog
            .read_relay_presence("m7-incarnation", "node-d")
            .await
            .unwrap(),
        presence(None, None),
        "control: nothing before the first write"
    );
    catalog
        .refresh_relay_beacon(&boot("boot-1"), ttl)
        .await
        .unwrap();
    assert_eq!(
        catalog
            .read_relay_presence("m7-incarnation", "node-d")
            .await
            .unwrap(),
        presence(Some("boot-1"), None)
    );
    // Departure: the marker is written and this boot's beacon deleted
    // in one step.
    catalog
        .publish_relay_departure(&boot("boot-1"), ttl)
        .await
        .unwrap();
    assert_eq!(
        catalog
            .read_relay_presence("m7-incarnation", "node-d")
            .await
            .unwrap(),
        presence(None, Some("boot-1"))
    );
    assert_eq!(
        catalog
            .read_relay_presence("m7-incarnation", "node-e")
            .await
            .unwrap(),
        presence(None, None),
        "the marker is scoped to its node"
    );
    // A late refresh by the departed boot cannot resurrect its beacon.
    assert!(matches!(
        catalog.refresh_relay_beacon(&boot("boot-1"), ttl).await,
        Err(tunnel_catalog::CatalogError::Conflict(
            tunnel_catalog::RELAY_DEPARTED
        ))
    ));
    assert_eq!(
        catalog
            .read_relay_presence("m7-incarnation", "node-d")
            .await
            .unwrap(),
        presence(None, Some("boot-1"))
    );
    // A restart (another boot) clears the marker as it writes its beacon.
    catalog
        .refresh_relay_beacon(&boot("boot-2"), ttl)
        .await
        .unwrap();
    assert_eq!(
        catalog
            .read_relay_presence("m7-incarnation", "node-d")
            .await
            .unwrap(),
        presence(Some("boot-2"), None)
    );
    // A departure by a superseded boot leaves the successor's beacon:
    // the marker is there, and the live beacon wins for every reader.
    catalog
        .publish_relay_departure(&boot("boot-1"), ttl)
        .await
        .unwrap();
    assert_eq!(
        catalog
            .read_relay_presence("m7-incarnation", "node-d")
            .await
            .unwrap(),
        presence(Some("boot-2"), Some("boot-1"))
    );
    // A starting relay deletes its node's marker, whatever boot wrote it.
    assert!(
        catalog
            .clear_relay_departure("m7-incarnation", "node-d")
            .await
            .unwrap()
    );
    assert!(
        !catalog
            .clear_relay_departure("m7-incarnation", "node-d")
            .await
            .unwrap()
    );
    assert_eq!(
        catalog
            .read_relay_presence("m7-incarnation", "node-d")
            .await
            .unwrap(),
        presence(Some("boot-2"), None)
    );
    // The marker is never permanent: it lapses by its lifetime alone.
    catalog
        .publish_relay_departure(&boot("boot-2"), tunnel_catalog::MIN_RELAY_BEACON_TTL)
        .await
        .unwrap();
    tokio::time::sleep(
        tunnel_catalog::MIN_RELAY_BEACON_TTL + std::time::Duration::from_millis(150),
    )
    .await;
    assert_eq!(
        catalog
            .read_relay_presence("m7-incarnation", "node-d")
            .await
            .unwrap(),
        presence(None, None)
    );
    // A lifetime outside the beacon bounds is refused.
    assert!(
        catalog
            .publish_relay_departure(
                &boot("boot-2"),
                tunnel_catalog::MAX_RELAY_BEACON_TTL + std::time::Duration::from_millis(1)
            )
            .await
            .is_err()
    );
    // The marker sits in the beacon's key family and carries a TTL.
    catalog
        .publish_relay_departure(&boot("boot-2"), ttl)
        .await
        .unwrap();
    let key = format!("tunnel-catalog:{namespace}:coord:beacon:m7-incarnation:node-d:departed");
    let ttl_ms: i64 = connection.pttl(&key).await.expect("marker PTTL");
    assert!(
        (1..=2_000).contains(&ttl_ms),
        "marker TTL, observed {ttl_ms} ms"
    );
    let value: String = connection.get(&key).await.expect("marker value");
    assert_eq!(value, "boot-2", "the marker holds the boot identifier only");
    catalog.cleanup_fixture_namespace().await.ok();
}

/// E1-14: the relay liveness beacon is a TTL-bound, incarnation-scoped
/// coordination key.  A refresh extends it, a successor boot overwrites it,
/// only the exact boot can delete it, and it lapses by its TTL alone.
#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn e1_relay_beacon_has_a_ttl_refreshes_clears_by_boot_and_lapses() {
    let (catalog, _fixture, namespace) = catalog().await;
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL").expect("Redis URL");
    let client = redis::Client::open(url).expect("Redis client");
    let mut connection = client
        .get_multiplexed_async_connection()
        .await
        .expect("Redis connection");
    let key = format!("tunnel-catalog:{namespace}:coord:beacon:m7-incarnation:node-a");

    assert_eq!(
        catalog
            .read_relay_beacon("m7-incarnation", "node-a")
            .await
            .expect("read before any write"),
        None,
        "control: no beacon before the first write"
    );
    let first = relay_beacon("m7-incarnation", "node-a", "boot-1");
    catalog
        .refresh_relay_beacon(&first, std::time::Duration::from_secs(2))
        .await
        .expect("first beacon write");
    assert_eq!(
        catalog
            .read_relay_beacon("m7-incarnation", "node-a")
            .await
            .expect("read live beacon")
            .as_deref(),
        Some("boot-1")
    );
    let ttl_ms: i64 = connection.pttl(&key).await.expect("beacon PTTL");
    assert!(
        (1..=2_000).contains(&ttl_ms),
        "the beacon must carry its TTL, observed {ttl_ms} ms"
    );
    let value: String = connection.get(&key).await.expect("beacon value");
    assert_eq!(value, "boot-1", "the beacon holds the boot identifier only");

    // A refresh with a longer lifetime extends the same key.
    catalog
        .refresh_relay_beacon(&first, std::time::Duration::from_secs(30))
        .await
        .expect("beacon refresh");
    let extended_ms: i64 = connection.pttl(&key).await.expect("extended PTTL");
    assert!(
        extended_ms > 2_000 && extended_ms <= 30_000,
        "a refresh must extend the TTL, observed {extended_ms} ms"
    );

    // Another node's beacon is a separate key and is not visible here.
    assert_eq!(
        catalog
            .read_relay_beacon("m7-incarnation", "node-b")
            .await
            .expect("read another node"),
        None
    );

    // A successor boot overwrites; the predecessor can no longer delete it.
    let successor = relay_beacon("m7-incarnation", "node-a", "boot-2");
    catalog
        .refresh_relay_beacon(&successor, std::time::Duration::from_secs(30))
        .await
        .expect("successor beacon");
    assert!(
        !catalog
            .clear_relay_beacon(&first)
            .await
            .expect("stale clear result"),
        "a predecessor boot must not delete its successor's beacon"
    );
    assert_eq!(
        catalog
            .read_relay_beacon("m7-incarnation", "node-a")
            .await
            .expect("read after stale clear")
            .as_deref(),
        Some("boot-2")
    );
    assert!(
        catalog
            .clear_relay_beacon(&successor)
            .await
            .expect("exact clear result")
    );
    assert_eq!(
        catalog
            .read_relay_beacon("m7-incarnation", "node-a")
            .await
            .expect("read after clear"),
        None
    );

    // Lapse: nothing but the TTL removes an unrefreshed beacon.
    catalog
        .refresh_relay_beacon(&first, std::time::Duration::from_secs(1))
        .await
        .expect("short beacon");
    tokio::time::sleep(std::time::Duration::from_millis(1_300)).await;
    assert_eq!(
        catalog
            .read_relay_beacon("m7-incarnation", "node-a")
            .await
            .expect("read after lapse"),
        None,
        "an unrefreshed beacon must lapse by its TTL"
    );

    // Lifetimes outside the accepted bound are refused before any write.
    for ttl in [
        std::time::Duration::from_millis(999),
        std::time::Duration::from_secs(301),
    ] {
        assert!(matches!(
            catalog.refresh_relay_beacon(&first, ttl).await,
            Err(tunnel_catalog::CatalogError::InvalidInput(_))
        ));
    }
    let exists: bool = connection.exists(&key).await.expect("beacon exists");
    assert!(!exists, "a refused lifetime must not write the beacon");
    cleanup(&catalog).await;
}

/// E1-14: a beacon is scoped by deployment incarnation, and a catalog that
/// cannot speak for the active incarnation reports an error -- never
/// "absent", which is the only answer that can excuse a peer.
#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn e1_relay_beacon_is_incarnation_scoped_and_errors_are_not_absence() {
    let (catalog, _fixture, namespace) = catalog().await;
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL").expect("Redis URL");
    let beacon = relay_beacon("m7-incarnation", "node-a", "boot-1");
    catalog
        .refresh_relay_beacon(&beacon, std::time::Duration::from_secs(30))
        .await
        .expect("beacon write");

    // The same handle asked about another incarnation refuses.
    assert!(matches!(
        catalog
            .read_relay_beacon("other-incarnation", "node-a")
            .await,
        Err(tunnel_catalog::CatalogError::Conflict(_))
    ));
    assert!(matches!(
        catalog
            .refresh_relay_beacon(
                &relay_beacon("other-incarnation", "node-a", "boot-1"),
                std::time::Duration::from_secs(30),
            )
            .await,
        Err(tunnel_catalog::CatalogError::Conflict(_))
    ));

    // A handle configured for an incarnation that is not the active one is
    // refused by the authority itself, for reads and writes alike.
    let inactive = RedisCatalog::connect_for_recovery(&url, &namespace, "inactive-incarnation")
        .await
        .expect("connect inactive-incarnation handle");
    assert!(
        matches!(
            inactive
                .read_relay_beacon("inactive-incarnation", "node-a")
                .await,
            Err(tunnel_catalog::CatalogError::Conflict(_))
        ),
        "an inactive incarnation's read must be an error, not an absent beacon"
    );
    assert!(matches!(
        inactive
            .refresh_relay_beacon(
                &relay_beacon("inactive-incarnation", "node-a", "boot-9"),
                std::time::Duration::from_secs(30),
            )
            .await,
        Err(tunnel_catalog::CatalogError::Conflict(_))
    ));
    assert!(
        !inactive
            .clear_relay_beacon(&relay_beacon("inactive-incarnation", "node-a", "boot-1"))
            .await
            .expect("inactive clear result")
    );
    let client = redis::Client::open(url).expect("Redis client");
    let mut connection = client
        .get_multiplexed_async_connection()
        .await
        .expect("Redis connection");
    let keys: Vec<String> = redis::cmd("KEYS")
        .arg(format!("tunnel-catalog:{namespace}:coord:beacon:*"))
        .query_async(&mut connection)
        .await
        .expect("beacon keys");
    assert_eq!(
        keys,
        vec![format!(
            "tunnel-catalog:{namespace}:coord:beacon:m7-incarnation:node-a"
        )],
        "only the active incarnation's beacon may exist"
    );
    // The active handle still reads its own beacon.
    assert_eq!(
        catalog
            .read_relay_beacon("m7-incarnation", "node-a")
            .await
            .expect("active read")
            .as_deref(),
        Some("boot-1")
    );
    cleanup(&catalog).await;
}

// ---------------------------------------------------------------------------
// Task row M6-C40: the node boot fence (docs/cluster.md, "Node boot fence").
// ---------------------------------------------------------------------------

const FENCE_TTL: std::time::Duration = std::time::Duration::from_secs(60);

fn boot_claim(fixture: &CatalogFixture, node: &str, boot: &str) -> OwnerClaimRequest {
    OwnerClaimRequest {
        deployment_incarnation: "m7-incarnation".into(),
        tenant_id: fixture.devices[0].tenant_id,
        device_id: fixture.devices[0].device_id,
        node_id: node.into(),
        boot_id: boot.into(),
        session_id: format!("session-{}", Uuid::new_v4().simple()),
        lease_expires_at: Utc::now() + Duration::seconds(20),
    }
}

fn is_node_fenced<T: std::fmt::Debug>(result: &Result<T, tunnel_catalog::CatalogError>) -> bool {
    matches!(result, Err(error) if error.is_node_fenced())
}

async fn raw_connection() -> redis::aio::MultiplexedConnection {
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL").expect("Redis URL");
    redis::Client::open(url)
        .expect("Redis client")
        .get_multiplexed_async_connection()
        .await
        .expect("Redis connection")
}

async fn current(catalog: &RedisCatalog, fixture: &CatalogFixture) -> Option<OwnerClaim> {
    catalog
        .current_owner(
            fixture.devices[0].tenant_id,
            fixture.devices[0].device_id,
            Utc::now(),
        )
        .await
        .expect("current owner")
}

/// A live record is taken over in exactly one case: it was written by an
/// earlier boot of the claimant's node, in the claimant's incarnation, and
/// the node fence names the claimant.  Every neighbouring case keeps its
/// refusal and leaves the record as it was.
#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn m6c40_only_the_fence_holder_reclaims_and_only_its_own_nodes_earlier_boot() {
    let (catalog, fixture, namespace) = catalog().await;
    let first = catalog
        .claim_owner(&boot_claim(&fixture, "node-a", "boot-1"))
        .await
        .expect("boot-1 claims with no fence in place");

    // Fence absent: a later boot of the same node is refused as before.
    assert!(
        matches!(
            catalog
                .claim_owner(&boot_claim(&fixture, "node-a", "boot-2"))
                .await,
            Err(tunnel_catalog::CatalogError::OwnerBusy)
        ),
        "without a fence a later boot must wait out the lease"
    );

    // Another node, holding its own node's fence: never reclaimable.
    catalog
        .establish_node_fence(
            &relay_beacon("m7-incarnation", "node-b", "boot-9"),
            FENCE_TTL,
        )
        .await
        .expect("node-b fence");
    assert!(
        matches!(
            catalog
                .claim_owner(&boot_claim(&fixture, "node-b", "boot-9"))
                .await,
            Err(tunnel_catalog::CatalogError::OwnerBusy)
        ),
        "a record of another node is never reclaimable"
    );

    // The record's own boot, holding the fence, with another session: busy.
    catalog
        .establish_node_fence(
            &relay_beacon("m7-incarnation", "node-a", "boot-1"),
            FENCE_TTL,
        )
        .await
        .expect("boot-1 fence");
    assert!(
        matches!(
            catalog
                .claim_owner(&boot_claim(&fixture, "node-a", "boot-1"))
                .await,
            Err(tunnel_catalog::CatalogError::OwnerBusy)
        ),
        "the same boot never reclaims its own live record"
    );

    // The fence names a third boot: the claimant is itself fenced.
    catalog
        .establish_node_fence(
            &relay_beacon("m7-incarnation", "node-a", "boot-3"),
            FENCE_TTL,
        )
        .await
        .expect("boot-3 fence");
    assert!(
        is_node_fenced(
            &catalog
                .claim_owner(&boot_claim(&fixture, "node-a", "boot-2"))
                .await
        ),
        "a claimant the fence does not name is refused as fenced"
    );
    assert_eq!(
        current(&catalog, &fixture).await.map(|claim| claim.token),
        Some(first.token.clone()),
        "no refused claim may have changed the record"
    );

    // A record that names another incarnation is not reclaimable either.
    // The owner key is incarnation-scoped, so only a hand-edited record can
    // say so; the script must still compare the field.
    let owner_key = format!(
        "tunnel-catalog:{namespace}:coord:owner:m7-incarnation:{}:{}",
        fixture.devices[0].tenant_id, fixture.devices[0].device_id
    );
    let mut raw = raw_connection().await;
    let exists: bool = raw.exists(&owner_key).await.expect("owner key lookup");
    assert!(exists, "the test must be editing the real owner record");
    let _: () = raw
        .hset(&owner_key, "deployment_incarnation", "older-incarnation")
        .await
        .expect("edit incarnation field");
    assert!(
        matches!(
            catalog
                .claim_owner(&boot_claim(&fixture, "node-a", "boot-3"))
                .await,
            Err(tunnel_catalog::CatalogError::OwnerBusy)
        ),
        "a record of another incarnation is never reclaimable"
    );
    let _: () = raw
        .hset(&owner_key, "deployment_incarnation", "m7-incarnation")
        .await
        .expect("restore incarnation field");

    // The exact case: the fence holder takes over its node's earlier boot.
    let reclaimed = catalog
        .claim_owner(&boot_claim(&fixture, "node-a", "boot-3"))
        .await
        .expect("the fence holder reclaims its predecessor's live record");
    assert_eq!(reclaimed.token.boot_id, "boot-3");
    assert_eq!(
        reclaimed.token.epoch,
        first.token.epoch + 1,
        "a reclaim is a fresh claim with the next epoch"
    );
    assert_eq!(
        current(&catalog, &fixture).await.map(|claim| claim.token),
        Some(reclaimed.token.clone())
    );

    // The reclaimed record cannot be renewed or released by its old boot.
    assert!(is_node_fenced(
        &catalog
            .renew_owner(&first.token, Utc::now() + Duration::seconds(20))
            .await
    ));
    assert!(is_node_fenced(&catalog.release_owner(&first.token).await));
    assert_eq!(
        current(&catalog, &fixture).await.map(|claim| claim.token),
        Some(reclaimed.token.clone()),
        "the successor's record survives its predecessor's writes"
    );
    assert!(
        catalog
            .renew_owner(&reclaimed.token, Utc::now() + Duration::seconds(20))
            .await
            .expect("the fence holder renews"),
    );
    assert!(
        catalog
            .release_owner(&reclaimed.token)
            .await
            .expect("the fence holder releases")
    );
    cleanup(&catalog).await;
}

/// From the fence swap on, the earlier boot writes no owner record at all,
/// whether or not its successor has claimed anything yet, and it can never
/// take the fence back by refreshing.
#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn m6c40_a_fenced_boot_cannot_renew_release_claim_or_retake_the_fence() {
    let (catalog, fixture, namespace) = catalog().await;
    let boot_1 = relay_beacon("m7-incarnation", "node-a", "boot-1");
    let boot_2 = relay_beacon("m7-incarnation", "node-a", "boot-2");
    catalog
        .establish_node_fence(&boot_1, FENCE_TTL)
        .await
        .expect("boot-1 fence");
    let first = catalog
        .claim_owner(&boot_claim(&fixture, "node-a", "boot-1"))
        .await
        .expect("boot-1 claims");
    assert_eq!(
        catalog
            .refresh_node_fence(&boot_1, FENCE_TTL)
            .await
            .expect("holder refresh"),
        tunnel_catalog::NodeFenceState::Held
    );
    assert!(
        catalog
            .renew_owner(&first.token, Utc::now() + Duration::seconds(20))
            .await
            .expect("the holder renews")
    );
    let before = current(&catalog, &fixture).await.expect("live owner");

    catalog
        .establish_node_fence(&boot_2, FENCE_TTL)
        .await
        .expect("boot-2 takes the fence");

    assert!(is_node_fenced(
        &catalog
            .renew_owner(&first.token, Utc::now() + Duration::seconds(25))
            .await
    ));
    assert!(is_node_fenced(&catalog.release_owner(&first.token).await));
    assert!(is_node_fenced(
        &catalog
            .claim_owner(&boot_claim(&fixture, "node-a", "boot-1"))
            .await
    ));
    assert_eq!(
        current(&catalog, &fixture).await,
        Some(before),
        "a fenced boot's refused writes leave the record and its lease untouched"
    );
    assert_eq!(
        catalog
            .refresh_node_fence(&boot_1, FENCE_TTL)
            .await
            .expect("fenced refresh"),
        tunnel_catalog::NodeFenceState::Fenced
    );
    let fence_key = format!("tunnel-catalog:{namespace}:coord:fence:m7-incarnation:node-a");
    let mut raw = raw_connection().await;
    let value: Option<String> = raw.get(&fence_key).await.expect("fence value");
    assert_eq!(
        value.as_deref(),
        Some("boot-2"),
        "a fenced boot's refresh must not rewrite the fence"
    );
    let ttl_ms: i64 = raw.pttl(&fence_key).await.expect("fence ttl");
    assert!(
        ttl_ms > 0 && ttl_ms <= 60_000,
        "the fence always carries a TTL: {ttl_ms}"
    );
    assert_eq!(
        catalog
            .refresh_node_fence(&boot_2, FENCE_TTL)
            .await
            .expect("holder refresh"),
        tunnel_catalog::NodeFenceState::Held
    );

    // A fenced boot is not the node's process any more: it writes no
    // liveness beacon and announces no departure; the holder does both.
    let beacon_ttl = std::time::Duration::from_secs(15);
    assert!(is_node_fenced(
        &catalog.refresh_relay_beacon(&boot_1, beacon_ttl).await
    ));
    assert!(is_node_fenced(
        &catalog.publish_relay_departure(&boot_1, beacon_ttl).await
    ));
    let presence = catalog
        .read_relay_presence("m7-incarnation", "node-a")
        .await
        .expect("presence");
    assert_eq!((presence.beacon, presence.departed), (None, None));
    catalog
        .refresh_relay_beacon(&boot_2, beacon_ttl)
        .await
        .expect("the holder's beacon");
    catalog
        .publish_relay_departure(&boot_2, beacon_ttl)
        .await
        .expect("the holder's departure");

    // A fence is scoped to its incarnation, like every coordination key.
    assert!(matches!(
        catalog
            .establish_node_fence(
                &relay_beacon("other-incarnation", "node-a", "boot-7"),
                FENCE_TTL
            )
            .await,
        Err(tunnel_catalog::CatalogError::Conflict(_))
    ));
    cleanup(&catalog).await;
}

/// A fence that lapsed refuses nothing and is restored by the next refresh
/// of a boot that was never told it is fenced.
#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn m6c40_a_lapsed_fence_refuses_nothing_and_is_restored_by_a_refresh() {
    let (catalog, fixture, namespace) = catalog().await;
    let boot_1 = relay_beacon("m7-incarnation", "node-a", "boot-1");
    catalog
        .establish_node_fence(
            &relay_beacon("m7-incarnation", "node-a", "boot-2"),
            tunnel_catalog::MIN_NODE_FENCE_TTL,
        )
        .await
        .expect("short fence");
    assert!(is_node_fenced(
        &catalog
            .claim_owner(&boot_claim(&fixture, "node-a", "boot-1"))
            .await
    ));
    tokio::time::sleep(tunnel_catalog::MIN_NODE_FENCE_TTL + std::time::Duration::from_millis(200))
        .await;
    let claim = catalog
        .claim_owner(&boot_claim(&fixture, "node-a", "boot-1"))
        .await
        .expect("an absent fence refuses nothing");
    assert_eq!(
        catalog
            .refresh_node_fence(&boot_1, FENCE_TTL)
            .await
            .expect("refresh"),
        tunnel_catalog::NodeFenceState::Held
    );
    let fence_key = format!("tunnel-catalog:{namespace}:coord:fence:m7-incarnation:node-a");
    let mut raw = raw_connection().await;
    let value: Option<String> = raw.get(&fence_key).await.expect("fence value");
    assert_eq!(value.as_deref(), Some("boot-1"));
    assert!(
        catalog
            .release_owner(&claim.token)
            .await
            .expect("holder release")
    );
    for ttl in [
        tunnel_catalog::MIN_NODE_FENCE_TTL - std::time::Duration::from_millis(1),
        tunnel_catalog::MAX_NODE_FENCE_TTL + std::time::Duration::from_millis(1),
    ] {
        assert!(matches!(
            catalog.establish_node_fence(&boot_1, ttl).await,
            Err(tunnel_catalog::CatalogError::InvalidInput(_))
        ));
    }
    cleanup(&catalog).await;
}

/// The fence swap, the successor's claim and the predecessor's renewal and
/// release race on separate connections.  Whatever order the authority runs
/// them in, there is one owner record, the predecessor's writes stop at the
/// swap, and a successful reclaim is never undone or extended by it.
#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn m6c40_the_fence_swap_is_atomic_with_a_concurrent_claim_renew_and_release() {
    let (catalog, fixture, namespace) = catalog().await;
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL").expect("Redis URL");
    let successor = RedisCatalog::connect_for_recovery(&url, &namespace, "m7-incarnation")
        .await
        .expect("second handle");
    let swapper = RedisCatalog::connect_for_recovery(&url, &namespace, "m7-incarnation")
        .await
        .expect("third handle");
    let mut reclaimed_rounds = 0_u32;
    let mut refused_rounds = 0_u32;
    // Each operation starts after its own small, round-dependent delay, so
    // the rounds cover the claim landing on either side of the swap; the
    // test fails if it did not see both.
    let stagger = |round: u32, slot: u32| {
        std::time::Duration::from_micros(u64::from((round / 4_u32.pow(slot)) % 4) * 250)
    };
    for round in 0..128_u32 {
        let old_boot = format!("boot-{round}-old");
        let new_boot = format!("boot-{round}-new");
        let old = relay_beacon("m7-incarnation", "node-a", &old_boot);
        let new = relay_beacon("m7-incarnation", "node-a", &new_boot);
        catalog
            .establish_node_fence(&old, FENCE_TTL)
            .await
            .expect("old fence");
        let first = catalog
            .claim_owner(&boot_claim(&fixture, "node-a", &old_boot))
            .await
            .expect("old boot claims");
        let new_request = boot_claim(&fixture, "node-a", &new_boot);
        let release_first = round % 2 == 1;
        let (swap, claimed, renewed, released) = tokio::join!(
            async {
                tokio::time::sleep(stagger(round, 0)).await;
                swapper.establish_node_fence(&new, FENCE_TTL).await
            },
            async {
                tokio::time::sleep(stagger(round, 1)).await;
                successor.claim_owner(&new_request).await
            },
            async {
                tokio::time::sleep(stagger(round, 2)).await;
                catalog
                    .renew_owner(&first.token, Utc::now() + Duration::seconds(20))
                    .await
            },
            async {
                if release_first {
                    Some(catalog.release_owner(&first.token).await)
                } else {
                    None
                }
            },
        );
        swap.expect("fence swap");
        let owner = current(&catalog, &fixture).await.map(|claim| claim.token);
        match &claimed {
            Ok(claim) => {
                reclaimed_rounds += 1;
                assert_eq!(claim.token.boot_id, new_boot);
                assert_eq!(
                    owner.as_ref(),
                    Some(&claim.token),
                    "round {round}: a claim that succeeded is the one owner, \
                     whatever the old boot's renew ({renewed:?}) and release ({released:?}) did"
                );
            }
            // The claim ran before the swap, while the fence still named the
            // old boot: the claimant itself was the fenced one then.  The
            // record is the old boot's, unless its own release ran first.
            Err(error) if error.is_node_fenced() => {
                refused_rounds += 1;
                assert!(
                    owner.as_ref() == Some(&first.token) || owner.is_none(),
                    "round {round}: a refused claim must not have replaced the record"
                );
            }
            Err(error) => panic!("round {round}: unexpected claim result {error:?}"),
        }
        // After the swap the old boot can do nothing, in every round.
        assert!(
            is_node_fenced(
                &catalog
                    .renew_owner(&first.token, Utc::now() + Duration::seconds(20))
                    .await
            ),
            "round {round}: the old boot renewed after the fence swap"
        );
        assert!(
            is_node_fenced(&catalog.release_owner(&first.token).await),
            "round {round}: the old boot released after the fence swap"
        );
        assert_eq!(
            current(&catalog, &fixture).await.map(|claim| claim.token),
            owner,
            "round {round}: the old boot's refused writes changed the record"
        );
        // The successor always ends as the owner: by reclaim if the old
        // record is still live, by an ordinary claim if it was released.
        let settled = successor
            .claim_owner(&boot_claim(&fixture, "node-a", &new_boot))
            .await;
        match (&claimed, settled) {
            // Its own live record under another session: busy, unchanged.
            (Ok(_), Err(tunnel_catalog::CatalogError::OwnerBusy)) => {}
            (Err(_), Ok(claim)) => assert_eq!(claim.token.boot_id, new_boot),
            (claimed, settled) => {
                panic!("round {round}: unexpected settle {claimed:?} then {settled:?}")
            }
        }
        let last = current(&catalog, &fixture)
            .await
            .expect("the successor owns the device")
            .token;
        assert_eq!(last.boot_id, new_boot);
        assert!(
            successor
                .release_owner(&last)
                .await
                .expect("successor release")
        );
    }
    assert!(
        reclaimed_rounds > 0 && refused_rounds > 0,
        "the race must have landed the claim on both sides of the swap: \
         reclaimed={reclaimed_rounds} refused_before_swap={refused_rounds}"
    );
    println!(
        "m6c40-fence-race ok rounds=128 reclaimed={reclaimed_rounds} refused_before_swap={refused_rounds}"
    );
    cleanup(&catalog).await;
}

/// Task row M6-C40: how a fenced relay finds the fence free again.  A read
/// writes nothing.  Only the boot a fence names deletes it.  A refresh takes
/// an absent fence and never another boot's, in one script: of three boots
/// that find the fence absent at once, on three connections, exactly one
/// holds it afterwards and the other two read `fenced`, in every round.
#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn m6c40_an_absent_fence_has_exactly_one_taker_and_only_its_holder_deletes_it() {
    use tunnel_catalog::NodeFenceState::{Fenced, Held};
    let (catalog, _fixture, namespace) = catalog().await;
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL").expect("Redis URL");
    let second = RedisCatalog::connect_for_recovery(&url, &namespace, "m7-incarnation")
        .await
        .expect("second handle");
    let third = RedisCatalog::connect_for_recovery(&url, &namespace, "m7-incarnation")
        .await
        .expect("third handle");
    let fence_key = format!("tunnel-catalog:{namespace}:coord:fence:m7-incarnation:node-a");
    let mut raw = raw_connection().await;
    let boot = |name: &str| relay_beacon("m7-incarnation", "node-a", name);

    // No fence: every boot reads held, and the read wrote nothing.
    assert_eq!(
        catalog
            .read_node_fence(&boot("boot-1"))
            .await
            .expect("read"),
        Held
    );
    let value: Option<String> = raw.get(&fence_key).await.expect("fence value");
    assert_eq!(value, None, "a read wrote the fence");
    assert!(
        !catalog
            .clear_node_fence(&boot("boot-1"))
            .await
            .expect("clear")
    );

    // Held by boot-2: boot-1 reads fenced however often, deletes nothing,
    // and its refresh neither takes nor extends it.
    catalog
        .establish_node_fence(&boot("boot-2"), FENCE_TTL)
        .await
        .expect("establish");
    for _ in 0..3 {
        assert_eq!(
            catalog
                .read_node_fence(&boot("boot-1"))
                .await
                .expect("read"),
            Fenced
        );
        assert_eq!(
            catalog
                .refresh_node_fence(&boot("boot-1"), FENCE_TTL)
                .await
                .expect("refresh"),
            Fenced
        );
        assert!(
            !catalog
                .clear_node_fence(&boot("boot-1"))
                .await
                .expect("clear")
        );
    }
    let value: Option<String> = raw.get(&fence_key).await.expect("fence value");
    assert_eq!(value.as_deref(), Some("boot-2"));
    assert_eq!(
        catalog
            .read_node_fence(&boot("boot-2"))
            .await
            .expect("read"),
        Held
    );

    // The holder stops: it deletes its own fence, once.
    assert!(
        catalog
            .clear_node_fence(&boot("boot-2"))
            .await
            .expect("clear")
    );
    assert!(
        !catalog
            .clear_node_fence(&boot("boot-2"))
            .await
            .expect("clear")
    );
    let value: Option<String> = raw.get(&fence_key).await.expect("fence value");
    assert_eq!(value, None);

    // Three boots find it absent at once.
    let mut winners = [0_u32; 3];
    for round in 0..96_u32 {
        let names = [
            format!("boot-{round}-a"),
            format!("boot-{round}-b"),
            format!("boot-{round}-c"),
        ];
        let boots = [boot(&names[0]), boot(&names[1]), boot(&names[2])];
        // Each call starts after its own round-dependent delay, so the
        // rounds cover different orders of arrival; the test fails if one
        // boot won them all.
        let stagger = |slot: u32| {
            std::time::Duration::from_micros(u64::from((round / 3_u32.pow(slot)) % 3) * 1_500)
        };
        let (a, b, c) = tokio::join!(
            async {
                tokio::time::sleep(stagger(0)).await;
                catalog.refresh_node_fence(&boots[0], FENCE_TTL).await
            },
            async {
                tokio::time::sleep(stagger(1)).await;
                second.refresh_node_fence(&boots[1], FENCE_TTL).await
            },
            async {
                tokio::time::sleep(stagger(2)).await;
                third.refresh_node_fence(&boots[2], FENCE_TTL).await
            },
        );
        let answers = [
            a.expect("refresh"),
            b.expect("refresh"),
            c.expect("refresh"),
        ];
        let held: Vec<usize> = (0..3).filter(|index| answers[*index] == Held).collect();
        assert_eq!(held.len(), 1, "round {round}: {answers:?}");
        let winner = held[0];
        winners[winner] += 1;
        let value: Option<String> = raw.get(&fence_key).await.expect("fence value");
        assert_eq!(
            value.as_deref(),
            Some(names[winner].as_str()),
            "round {round}"
        );
        for (index, candidate) in boots.iter().enumerate() {
            assert_eq!(
                catalog.read_node_fence(candidate).await.expect("read"),
                if index == winner { Held } else { Fenced },
                "round {round}"
            );
        }
        // The losers delete nothing; then the winner deletes its own.
        for (index, candidate) in boots.iter().enumerate() {
            if index != winner {
                assert!(
                    !catalog.clear_node_fence(candidate).await.expect("clear"),
                    "round {round}"
                );
            }
        }
        assert!(
            catalog
                .clear_node_fence(&boots[winner])
                .await
                .expect("clear"),
            "round {round}"
        );
    }
    assert!(
        winners.iter().filter(|count| **count > 0).count() >= 2,
        "the race never varied: {winners:?}"
    );
    println!("m6c40-fence-absent-race ok rounds=96 winners={winners:?}");
}
