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
        let mut ingress = ProxyIngress::build(name, Duration::from_secs(5), 1, limits).await;
        let group = Uuid::new_v4();
        ingress.join(group).await;
        ingress.gate.read_groups_together();
        ingress.slots.clear();
        let exit = crate::http::exit_load::Behind {
            exit: OwnerScope::new(tenant_id(), device_id()),
            service: proxy_service_id(),
        };
        let counts = ScopedAdmission::for_limits(&crate::RelayLimits {
            exit_groups: kind,
            ..crate::RelayLimits::default()
        });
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

/// As [`grouped`], with two exits at the other relay. The ingress chooses from
/// a list that it keeps for a second.
async fn listed(label: &str) -> (ProxyIngress, Uuid, Exit, String) {
    let limits = crate::RelayLimits {
        exit_group_list: crate::config::MAX_EXIT_GROUP_LIST,
        ..crate::RelayLimits::default()
    };
    let mut ingress = ProxyIngress::build(label, Duration::from_secs(5), 1, limits).await;
    let [group, second] = [Uuid::new_v4(), Uuid::new_v4()];
    let other = ingress.second_exit(second, group).await;
    ingress.gate.read_groups_together();
    ingress.slots.clear();
    let selector = format!("x-exit-node-group-id: {group}");
    (ingress, group, other, selector)
}

/// One call that the second exit takes, and what it cost.
async fn to_the_second(ingress: &ProxyIngress, selector: &str, other: &mut Exit) -> (usize, usize) {
    let before = (ingress.gate.common_reads(), reads(ingress));
    let call = answer(ingress.send(selector, 0).await);
    other.answer_open().await;
    let reply = call.await.expect("an answer");
    assert_refused(&reply, 503, "DEVICE_REJECTED", "");
    assert_eq!(reads(ingress), before.1, "nothing is read twice");
    let (groups, exits) = ingress.gate.common_reads();
    (groups - before.0.0, exits - before.0.1)
}

#[tokio::test]
async fn with_a_kept_list_a_call_reads_the_exit_it_goes_to_and_no_other() {
    let (ingress, _, mut other, selector) = listed("peer-group-list").await;
    let started = Instant::now();
    assert_eq!(to_the_second(&ingress, &selector, &mut other).await, (1, 0));
    let next = to_the_second(&ingress, &selector, &mut other).await;
    // A slow computer may have used up the first half second.
    if started.elapsed() < Duration::from_millis(500) {
        assert_eq!(next, (0, 1));
    }
    // The list is too old after a second.
    tokio::time::sleep(crate::config::MAX_EXIT_GROUP_LIST).await;
    assert_eq!(to_the_second(&ingress, &selector, &mut other).await, (1, 0));
    ingress.relays.shutdown().await;
}

/// The list still names it. Whichever exit the turn begins with, one of the two
/// calls after the change would have gone there.
#[tokio::test]
async fn an_exit_withdrawn_from_its_group_gets_no_call_from_a_kept_list() {
    let (mut ingress, group, mut other, selector) = listed("peer-group-list-left").await;
    ingress.join(group).await;
    let call = answer(ingress.send(&selector, 0).await);
    let refusal = tunnel_protocol::open_refusal::EXPORT_NOT_ALLOWLISTED;
    tokio::select! {
        _ = other.answer_open() => {}
        _ = ingress.relays.refuse_open(refusal, false) => {}
    }
    call.await.expect("an answer");
    ingress.join(Uuid::new_v4()).await;
    let first = to_the_second(&ingress, &selector, &mut other).await;
    let next = to_the_second(&ingress, &selector, &mut other).await;
    assert_eq!(first.0 + next.0, 1, "the group is read again once");
    ingress.relays.shutdown().await;
}

#[tokio::test]
async fn a_grant_withdrawn_while_a_list_is_kept_holds_for_the_next_call() {
    let (ingress, _, mut other, selector) = listed("peer-group-list-grant").await;
    to_the_second(&ingress, &selector, &mut other).await;
    let catalog = &ingress.relays.fixture.catalog;
    catalog
        .revoke_grant(
            tenant_id(),
            user_id(),
            other.key.device_id,
            proxy_service_id(),
            Utc::now(),
        )
        .await
        .expect("revoke");
    let (status, body) = answer(ingress.send(&selector, 0).await)
        .await
        .expect("an answer");
    assert_eq!(status, 404, "{body}");
    assert!(other.open_within(QUIET).await.is_none(), "nothing was sent");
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
    let [_, forwarding] = group_capabilities(group);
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

/// The caller is withdrawn, and its token is still signed and in time. Many of
/// its calls at once pick an exit from the kept list and are then refused. None
/// of them holds a place meanwhile, not even the only one of each exit.
#[tokio::test]
async fn a_withdrawn_caller_holds_no_place_while_its_calls_are_refused() {
    let (ingress, _, mut other, selector) = listed("peer-group-list-caller").await;
    assert_eq!(to_the_second(&ingress, &selector, &mut other).await, (1, 0));
    ingress
        .seed(CatalogFixture {
            memberships: vec![tunnel_catalog::MembershipRecord {
                tenant_id: tenant_id(),
                user_id: user_id(),
                role: tunnel_catalog::MembershipRole::Member,
                active: false,
            }],
            ..CatalogFixture::default()
        })
        .await;
    ingress.gate.delay(Duration::from_millis(300));
    let mut calls = Vec::new();
    // Below the permits of the whole relay, which any call may take.
    for _ in 0..PERMITS - 1 {
        calls.push(answer(ingress.send(&selector, 0).await));
    }
    let mut looks = 0;
    while !calls.iter().any(JoinHandle::is_finished) {
        let place = hold_slots(&ingress.scoped, other.key.device_id, 1).await;
        looks += 1;
        drop(place);
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert!(
        looks > 10,
        "{looks} looks while the calls were being refused"
    );
    for call in calls {
        let (status, body) = call.await.expect("an answer");
        assert!(matches!(status, 401 | 403 | 404), "{status} {body}");
    }
    assert!(other.open_within(QUIET).await.is_none(), "nothing was sent");
    assert_eq!(ingress.scoped.tracked_scopes().await, 0);
    ingress.relays.shutdown().await;
}
