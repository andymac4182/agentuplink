use std::time::{Duration, Instant};

use tunnel_catalog::OwnerToken;
use tunnel_protocol::OwnerFenced;
use uuid::Uuid;

use super::{OwnerFenceAccepted, OwnerFenceRefusal, OwnerFencing, SessionIdentity, SessionKey};

fn key_and_owner() -> (SessionKey, OwnerToken) {
    let key = SessionKey::new(SessionIdentity {
        tenant_id: Uuid::from_u128(1),
        device_id: Uuid::from_u128(2),
        session_id: "owner-fencing".to_owned(),
        epoch: 3,
    });
    let owner = OwnerToken {
        deployment_incarnation: "test-incarnation".to_owned(),
        tenant_id: key.tenant_id,
        device_id: key.device_id,
        node_id: "test-node".to_owned(),
        boot_id: "test-boot".to_owned(),
        session_id: key.session_id.clone(),
        epoch: key.epoch,
    };
    (key, owner)
}

fn awaiting(deadline: Instant) -> (OwnerFencing, OwnerFenced) {
    let (key, owner) = key_and_owner();
    let fence = OwnerFencing::fence_for_test(&key, &owner);
    let ack = OwnerFenced::from_fence("ack-1", &fence);
    (OwnerFencing::AwaitingAck { fence, deadline }, ack)
}

fn never() -> Instant {
    panic!("the clock is read only when the deadline decides")
}

#[test]
fn a_session_with_no_fence_refuses_every_acknowledgement() {
    let (_, ack) = awaiting(Instant::now());
    let mut state = OwnerFencing::NotRequired;
    assert_eq!(
        state.on_owner_fenced(ack, never),
        Err(OwnerFenceRefusal::Unexpected)
    );
    assert_eq!(state, OwnerFencing::NotRequired);
    assert!(!state.is_cluster() && state.is_settled());
    assert!(!state.is_acknowledged() && !state.is_awaiting_ack());
    assert!(!state.handshake_expired(Instant::now()));
    assert_eq!(
        OwnerFenceRefusal::Unexpected.code(),
        "UNEXPECTED_OWNER_FENCED"
    );
}

#[test]
fn the_exact_acknowledgement_before_the_deadline_fences_the_session() {
    let now = Instant::now();
    let deadline = now + Duration::from_secs(1);
    let (mut state, ack) = awaiting(deadline);
    assert!(state.is_cluster() && state.is_awaiting_ack());
    assert!(!state.is_settled() && !state.is_acknowledged());
    assert!(!state.handshake_expired(now));
    assert!(state.handshake_expired(deadline));

    assert_eq!(
        state.on_owner_fenced(ack.clone(), || now),
        Ok(OwnerFenceAccepted::Committed)
    );
    assert!(matches!(&state, OwnerFencing::Fenced { ack: kept, .. } if *kept == ack));
    assert!(state.is_cluster() && state.is_settled() && state.is_acknowledged());
    assert!(!state.is_awaiting_ack());
    // A fenced session has no handshake deadline left to pass.
    assert!(!state.handshake_expired(deadline + Duration::from_secs(60)));
}

#[test]
fn an_acknowledgement_at_or_after_the_deadline_is_refused_and_changes_nothing() {
    let deadline = Instant::now();
    let (mut state, ack) = awaiting(deadline);
    let before = state.clone();
    assert_eq!(
        state.on_owner_fenced(ack.clone(), || deadline),
        Err(OwnerFenceRefusal::Deadline)
    );
    assert_eq!(
        state.on_owner_fenced(ack, || deadline + Duration::from_millis(1)),
        Err(OwnerFenceRefusal::Deadline)
    );
    assert_eq!(state, before);
    assert_eq!(OwnerFenceRefusal::Deadline.code(), "OWNER_FENCE_DEADLINE");
}

#[test]
fn an_acknowledgement_of_another_fence_is_refused_in_either_cluster_state() {
    let (mut state, ack) = awaiting(Instant::now() + Duration::from_secs(1));
    let mut wrong = ack.clone();
    wrong.nonce = "another-nonce".to_owned();
    let before = state.clone();
    // The context is checked before the deadline: the clock is not read.
    assert_eq!(
        state.on_owner_fenced(wrong.clone(), never),
        Err(OwnerFenceRefusal::Context)
    );
    assert_eq!(state, before);

    assert_eq!(
        state.on_owner_fenced(ack, Instant::now),
        Ok(OwnerFenceAccepted::Committed)
    );
    let fenced = state.clone();
    assert_eq!(
        state.on_owner_fenced(wrong, never),
        Err(OwnerFenceRefusal::Context)
    );
    assert_eq!(state, fenced);
    assert_eq!(OwnerFenceRefusal::Context.code(), "OWNER_FENCE_CONTEXT");
}

#[test]
fn a_fenced_session_accepts_only_an_exact_repeat_of_its_acknowledgement() {
    let (mut state, ack) = awaiting(Instant::now() + Duration::from_secs(1));
    assert_eq!(
        state.on_owner_fenced(ack.clone(), Instant::now),
        Ok(OwnerFenceAccepted::Committed)
    );
    let fenced = state.clone();
    assert_eq!(
        state.on_owner_fenced(ack.clone(), never),
        Ok(OwnerFenceAccepted::Repeated)
    );
    // The same fence acknowledged under another message id.
    let mut other = ack;
    other.message_id = "ack-2".to_owned();
    assert_eq!(
        state.on_owner_fenced(other, never),
        Err(OwnerFenceRefusal::Duplicate)
    );
    assert_eq!(state, fenced);
    assert_eq!(OwnerFenceRefusal::Duplicate.code(), "OWNER_FENCE_DUPLICATE");
}
