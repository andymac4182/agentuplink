//! Group calls whose exits were read together with the caller. The ingress
//! then asks nothing more before it sends the call to another relay, and a
//! call that waited reads everything afresh.

use super::*;

/// An ingress whose exit, at another relay, is in a group. It reads groups
/// together.
async fn grouped(label: &str) -> (ProxyIngress, String) {
    let ingress = ProxyIngress::start(label, Duration::from_secs(5)).await;
    let group = Uuid::new_v4();
    ingress.join(group).await;
    ingress.gate.read_groups_together();
    (ingress, format!("x-exit-node-group-id: {group}"))
}

/// What the ingress read of grants and of owners, apart from the common read.
fn reads(ingress: &ProxyIngress) -> (usize, usize) {
    (ingress.gate.grant_reads(), ingress.gate.owner_reads())
}

#[tokio::test]
async fn a_group_call_to_another_relay_reads_nothing_after_the_common_read() {
    let (mut ingress, selector) = grouped("peer-group-one-read").await;
    ingress.slots.clear();
    let before = reads(&ingress);
    let call = answer(ingress.send(&selector, 0).await);
    let refusal = tunnel_protocol::open_refusal::EXPORT_NOT_ALLOWLISTED;
    ingress.relays.refuse_open(refusal, false).await;
    let reply = call.await.expect("an answer");
    assert_refused(&reply, 503, "DEVICE_REJECTED", "");
    assert_eq!(reads(&ingress), before);
    ingress.relays.shutdown().await;
}

#[tokio::test]
async fn a_group_whose_only_grant_is_withdrawn_is_unknown_to_the_caller() {
    let (mut ingress, selector) = grouped("peer-group-no-grant").await;
    ingress.slots.clear();
    revoke(&ingress).await;
    let (status, body) = answer(ingress.send(&selector, 0).await)
        .await
        .expect("an answer");
    assert_eq!(status, 404, "{body}");
    assert!(ingress.refusals().await.is_empty(), "nothing was sent");
    ingress.relays.shutdown().await;
}

/// The call waits with a grant from its common read, which is then withdrawn.
#[tokio::test]
async fn a_group_call_that_waited_does_not_use_what_it_read_before() {
    let (mut ingress, selector) = grouped("peer-group-waited").await;
    let call = answer(ingress.send(&selector, 1).await);
    revoke(&ingress).await;
    let before = reads(&ingress);
    ingress.slots.clear();
    let (status, body) = call.await.expect("an answer");
    assert!(matches!(status, 403 | 404), "{status} {body}");
    assert!(reads(&ingress).0 > before.0, "it read the grant again");
    assert!(ingress.refusals().await.is_empty(), "nothing was sent");
    ingress.finish(WaitOutcome::AccessWithdrawn).await;
}

async fn revoke(ingress: &ProxyIngress) {
    ingress
        .relays
        .fixture
        .catalog
        .revoke_grant(
            tenant_id(),
            user_id(),
            device_id(),
            proxy_service_id(),
            Utc::now(),
        )
        .await
        .expect("revoke");
}
