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

/// With `local-first` at both relays, the owner says how busy its exit is when
/// it takes a call. The ingress takes its own calls out of that.
#[tokio::test]
async fn an_owner_says_how_busy_its_exit_is_only_when_both_relays_count() {
    use crate::config::ExitGroups::{Even, LocalFirst};
    for (kind, name) in [(LocalFirst, "peer-group-busy"), (Even, "peer-group-even")] {
        let limits = crate::RelayLimits {
            exit_groups: kind,
            ..crate::RelayLimits::default()
        };
        let permits = Arc::new(Semaphore::new(limits.max_pending_operations));
        let counts = ScopedAdmission::for_limits(&limits, permits);
        let mut ingress = ProxyIngress::build(name, Duration::from_secs(5), 1, limits).await;
        let group = Uuid::new_v4();
        ingress.join(group).await;
        ingress.gate.read_groups_together();
        ingress.slots.clear();
        let exit = crate::http::exit_load::Behind {
            exit: OwnerScope::new(tenant_id(), device_id()),
            service: proxy_service_id(),
        };
        let owner = ingress.relays.fixture.handle.clone();
        let set = owner.exit_counts().set(Arc::clone(&counts));
        assert!(set.is_ok(), "the owner has no counts yet");
        // Two calls of the owner's callers, and one more of the ingress.
        let own = (counts.watch(exit).await, counts.watch(exit).await);
        assert_eq!(own.0.is_some(), kind == LocalFirst);
        let mine = ingress.scoped.watch(exit).await;

        let selector = format!("x-exit-node-group-id: {group}");
        let call = answer(ingress.send(&selector, 0).await);
        let open = ingress.relays.next_open().await;
        assert!(
            !open.metadata.keys().any(|name| name.contains("load")),
            "the exit is told nothing: {:?}",
            open.metadata
        );
        let key = ingress.relays.key.clone();
        let opened = tunnel_protocol::Opened::new(
            "taken",
            &open.message_id,
            &key.session_id,
            key.epoch,
            open.stream_id,
            &open.operation_id,
            open.initial_receive_window,
            open.initial_send_window,
        );
        owner
            .inbound_control(key, tunnel_protocol::ControlMessage::Opened(opened))
            .await
            .expect("OPENED is delivered");
        if kind == LocalFirst {
            let mine = mine.expect("it counts");
            until(|| async {
                let heard = mine.heard();
                heard.is_some_and(|others| (others.unanswered, others.open) == (1, 1))
            })
            .await;
        } else {
            assert!(mine.is_none());
        }
        call.abort();
        drop(own);
        ingress.relays.shutdown().await;
    }
}

/// The common read may bring exits of other groups, from an index that is not
/// ready, and exits that can't take this call's workload. One of those that
/// cannot be read stops no call, but one that could have taken it does.
#[tokio::test]
async fn an_exit_that_cannot_be_read_stops_only_the_calls_it_could_have_taken() {
    let (mut ingress, selector) = grouped("peer-group-unreadable").await;
    ingress.slots.clear();
    let group = selector.rsplit(' ').next().expect("a group");
    let group = Uuid::parse_str(group).expect("a group");
    let [_, forwarding] = group_capabilities(group, crate::http::exit_node_group::Ask::Http);
    let other = ingress.second_exit(Uuid::new_v4(), Uuid::new_v4()).await;
    let other = other.key.device_id;
    ingress.gate.cannot_read(other);
    let refusal = tunnel_protocol::open_refusal::EXPORT_NOT_ALLOWLISTED;
    // It is in another group.
    let call = answer(ingress.send(&selector, 0).await);
    ingress.relays.refuse_open(refusal, false).await;
    assert_refused(&call.await.expect("an answer"), 503, "DEVICE_REJECTED", "");
    // It is in this group, without the capability that the call needs.
    let services = [
        member(other, group),
        ServiceSpec {
            capabilities: forwarding,
            ..member(device_id(), group)
        },
    ];
    for service in services {
        ingress
            .seed(CatalogFixture {
                services: vec![service],
                ..CatalogFixture::default()
            })
            .await;
    }
    let workload = format!("{selector}\r\nx-authorization: Bearer workload.test");
    let call = answer(ingress.send(&workload, 0).await);
    ingress.relays.refuse_open(refusal, false).await;
    assert_refused(&call.await.expect("an answer"), 503, "DEVICE_REJECTED", "");
    // A call without a workload could have gone to it.
    let before = ingress.refusals().await.len();
    let reply = answer(ingress.send(&selector, 0).await).await;
    let reply = reply.expect("an answer");
    assert_refused(&reply, 503, "AUTHORIZATION_UNAVAILABLE", "");
    assert_eq!(ingress.refusals().await.len(), before, "nothing was sent");
    ingress.relays.shutdown().await;
}

/// Neither read takes the whole time that a call has to choose an exit, but
/// both together do. The first brings no group, as from an older catalog.
#[tokio::test]
async fn identifying_the_caller_and_choosing_an_exit_share_one_deadline() {
    let limits = crate::RelayLimits {
        operation_timeout: Duration::from_secs(1),
        ..crate::RelayLimits::default()
    };
    let wait = Duration::from_secs(5);
    let mut ingress = ProxyIngress::build("peer-group-deadline", wait, 1, limits).await;
    let group = Uuid::new_v4();
    ingress.join(group).await;
    ingress.slots.clear();
    ingress.gate.delay(Duration::from_millis(600));
    let selector = format!("x-exit-node-group-id: {group}");
    let reply = answer(ingress.send(&selector, 0).await).await;
    let reply = reply.expect("an answer");
    assert_refused(&reply, 503, "AUTHORIZATION_UNAVAILABLE", "");
    assert!(ingress.refusals().await.is_empty(), "nothing was sent");
    ingress.relays.shutdown().await;
}
