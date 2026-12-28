//! Focused coverage for the actor-owned per-tenant/per-user session counter.

use chrono::{Duration, Utc};
use tunnel_catalog::DeviceIdentity;
use uuid::Uuid;

use super::stream_identity_tests::admitted_control_actor;
use super::{DeviceScope, RelayActor, SessionKey};

fn identity(
    tenant_id: Uuid,
    device_id: Uuid,
    owner_user_id: Uuid,
    credential_id: Uuid,
    spki_fingerprint: &str,
) -> DeviceIdentity {
    let now = Utc::now();
    DeviceIdentity {
        tenant_id,
        device_id,
        owner_user_id,
        credential_id,
        spki_fingerprint: spki_fingerprint.to_owned(),
        credential_not_before: now - Duration::minutes(1),
        expires_at: now + Duration::minutes(1),
        credential_revoked_at: None,
        device_active: true,
        credential_active: true,
        device_version: 1,
        owner_epoch: 1,
        last_seen_at: Some(now),
    }
}

fn key(tenant_id: Uuid, device_id: Uuid, session_id: &str) -> SessionKey {
    SessionKey {
        tenant_id,
        device_id,
        session_id: session_id.to_owned(),
        epoch: 1,
    }
}

fn take_session(identity: DeviceIdentity, key: &SessionKey) -> Box<super::DeviceSession> {
    let (mut actor, _registration) = admitted_control_actor(identity, key.clone());
    actor
        .sessions
        .remove(&key.scope())
        .expect("fixture actor has the requested session")
}

fn empty_actor() -> RelayActor {
    let tenant_id = Uuid::from_u128(1);
    let device_id = Uuid::from_u128(2);
    let user_id = Uuid::from_u128(3);
    let key = key(tenant_id, device_id, "counter-seed");
    let (mut actor, _registration) = admitted_control_actor(
        identity(
            tenant_id,
            device_id,
            user_id,
            Uuid::from_u128(4),
            "counter-seed-spki",
        ),
        key.clone(),
    );
    drop(actor.sessions.remove(&key.scope()));
    actor.active_sessions_by_user.clear();
    actor
}

#[test]
fn counts_are_qualified_by_tenant_and_owner_user_not_credential() {
    let tenant_a = Uuid::from_u128(10);
    let tenant_b = Uuid::from_u128(11);
    let shared_user = Uuid::from_u128(12);
    let other_user = Uuid::from_u128(13);
    let shared_device = Uuid::from_u128(14);
    let mut actor = empty_actor();

    let identity_a1 = identity(
        tenant_a,
        shared_device,
        shared_user,
        Uuid::from_u128(15),
        "tenant-a-device-1",
    );
    let key_a1 = key(tenant_a, shared_device, "counter-a1");
    actor.insert_session(key_a1.scope(), take_session(identity_a1.clone(), &key_a1));

    // A different device and credential for the same tenant/user consume the
    // same per-user allowance.
    let identity_a2 = identity(
        tenant_a,
        Uuid::from_u128(16),
        shared_user,
        Uuid::from_u128(17),
        "tenant-a-device-2",
    );
    let key_a2 = key(tenant_a, identity_a2.device_id, "counter-a2");
    actor.insert_session(key_a2.scope(), take_session(identity_a2.clone(), &key_a2));
    assert_eq!(actor.active_sessions_for_user(&identity_a1), 2);

    // The same UUID in another tenant is isolated.
    let identity_b = identity(
        tenant_b,
        shared_device,
        shared_user,
        Uuid::from_u128(18),
        "tenant-b-device-1",
    );
    let key_b = key(tenant_b, shared_device, "counter-b1");
    actor.insert_session(key_b.scope(), take_session(identity_b.clone(), &key_b));
    assert_eq!(actor.active_sessions_for_user(&identity_b), 1);
    assert_eq!(actor.active_sessions_for_user(&identity_a1), 2);

    let identity_other = identity(
        tenant_a,
        Uuid::from_u128(19),
        other_user,
        Uuid::from_u128(20),
        "tenant-a-device-3",
    );
    let key_other = key(tenant_a, identity_other.device_id, "counter-other");
    actor.insert_session(
        key_other.scope(),
        take_session(identity_other.clone(), &key_other),
    );
    assert_eq!(actor.active_sessions_for_user(&identity_other), 1);
    assert_eq!(actor.active_sessions_by_user.len(), 3);
}

/// M6-C984. Freeing a slot must only rearm that tenant and owner's warning.
#[cfg(feature = "exit-limit-diagnostics")]
#[test]
fn a_user_at_the_limit_is_logged_once_until_a_device_leaves() {
    let a = (Uuid::from_u128(40), Uuid::from_u128(42));
    let other_tenant = (Uuid::from_u128(41), a.1);
    let other_user = (a.0, Uuid::from_u128(43));
    let device = |(tenant, user), id| {
        identity(
            tenant,
            Uuid::from_u128(id),
            user,
            Uuid::from_u128(100 + id),
            "synthetic-spki-marker",
        )
    };
    let fill = |actor: &mut RelayActor, scope, id| {
        let live = device(scope, id);
        let key = key(live.tenant_id, live.device_id, "counter-limit");
        actor.insert_session(key.scope(), take_session(live, &key));
        key.scope()
    };
    let mut actor = empty_actor();
    actor.options.limits.max_devices_per_user = 1;
    let mut log = super::CapturedLog::default();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_writer(log.writer())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let first = fill(&mut actor, a, 44);
    let second = fill(&mut actor, other_tenant, 44);
    let third = fill(&mut actor, other_user, 54);
    for (scope, id) in [(a, 45), (other_tenant, 45), (other_user, 55)] {
        actor.log_user_device_limit(&device(scope, id));
        actor.log_user_device_limit(&device(scope, id + 1));
    }
    actor.remove_session(&first).expect("one slot freed");
    fill(&mut actor, a, 44);
    actor.log_user_device_limit(&device(a, 47));
    actor.log_user_device_limit(&device(other_tenant, 47));
    actor.log_user_device_limit(&device(other_user, 57));
    for key in [first, second, third] {
        actor.remove_session(&key).expect("live session");
    }
    assert!(actor.reported_user_limits.is_empty());

    let text = log.text();
    assert!(!text.contains("synthetic-spki-marker"));
    let events: Vec<_> = text
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("JSON log"))
        .filter(|line| line["fields"]["phase"] == "user_device_limit")
        .collect();
    let expected = [(a, 45), (other_tenant, 45), (other_user, 55), (a, 47)];
    assert_eq!(events.len(), expected.len());
    for (event, ((tenant, user), id)) in events.iter().zip(expected) {
        assert_eq!(event["level"], "WARN");
        let fields = &event["fields"];
        assert_eq!(fields.as_object().expect("warning fields").len(), 6);
        assert!(
            fields["message"]
                .as_str()
                .expect("message")
                .contains("max_devices_per_user")
        );
        assert_eq!(fields["tenant_id"], tenant.to_string());
        assert_eq!(fields["user_id"], user.to_string());
        assert_eq!(fields["device_id"], Uuid::from_u128(id).to_string());
        assert_eq!(fields["max_devices_per_user"], 1);
    }
}

#[tokio::test]
async fn teardown_decrements_once_and_replacement_rekeys_the_count() {
    let tenant_id = Uuid::from_u128(30);
    let device_id = Uuid::from_u128(31);
    let first_user = Uuid::from_u128(32);
    let second_user = Uuid::from_u128(33);
    let first = identity(
        tenant_id,
        device_id,
        first_user,
        Uuid::from_u128(34),
        "counter-replacement-first",
    );
    let first_key = key(tenant_id, device_id, "counter-replacement");
    let mut actor = empty_actor();
    actor.insert_session(first_key.scope(), take_session(first.clone(), &first_key));
    assert_eq!(actor.active_sessions_for_user(&first), 1);

    // Replacing a scope is the identity-refresh shape: old accounting is
    // removed before the new tenant/user key is admitted.
    let refreshed = identity(
        tenant_id,
        device_id,
        second_user,
        Uuid::from_u128(35),
        "counter-replacement-refreshed",
    );
    actor.insert_session(
        first_key.scope(),
        take_session(refreshed.clone(), &first_key),
    );
    assert_eq!(actor.active_sessions_for_user(&first), 0);
    assert_eq!(actor.active_sessions_for_user(&refreshed), 1);

    actor.close_session(&first_key, "TEST_TEARDOWN").await;
    assert_eq!(actor.active_sessions_for_user(&refreshed), 0);
    actor.close_session(&first_key, "TEST_TEARDOWN_AGAIN").await;
    assert_eq!(actor.active_sessions_by_user.len(), 0);

    // A fixture that inserts directly bypasses admission accounting; its
    // teardown remains harmless and cannot underflow another user's count.
    let direct_key = key(tenant_id, Uuid::from_u128(36), "counter-direct");
    let direct = identity(
        tenant_id,
        direct_key.device_id,
        first_user,
        Uuid::from_u128(37),
        "counter-direct-spki",
    );
    let direct_session = take_session(direct.clone(), &direct_key);
    assert!(
        actor
            .sessions
            .insert(direct_key.scope(), direct_session)
            .is_none()
    );
    actor
        .close_session(&direct_key, "TEST_DIRECT_TEARDOWN")
        .await;
    assert_eq!(actor.active_sessions_for_user(&direct), 0);
}

#[test]
fn device_scope_is_tenant_qualified_for_counter_removal() {
    let tenant_a = Uuid::from_u128(40);
    let tenant_b = Uuid::from_u128(41);
    let device_id = Uuid::from_u128(42);
    let user_id = Uuid::from_u128(43);
    let mut actor = empty_actor();
    let identity_a = identity(
        tenant_a,
        device_id,
        user_id,
        Uuid::from_u128(44),
        "counter-same-device-a",
    );
    let identity_b = identity(
        tenant_b,
        device_id,
        user_id,
        Uuid::from_u128(45),
        "counter-same-device-b",
    );
    let key_a = key(tenant_a, device_id, "counter-same-device-a");
    let key_b = key(tenant_b, device_id, "counter-same-device-b");
    actor.insert_session(key_a.scope(), take_session(identity_a.clone(), &key_a));
    actor.insert_session(key_b.scope(), take_session(identity_b.clone(), &key_b));

    drop(actor.remove_session(&DeviceScope::new(tenant_a, device_id)));
    assert_eq!(actor.active_sessions_for_user(&identity_a), 0);
    assert_eq!(actor.active_sessions_for_user(&identity_b), 1);
}
