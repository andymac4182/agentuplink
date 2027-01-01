//! Group calls whose exits were read together with the caller. The ingress
//! then asks nothing more before it sends the call to another relay, and a
//! call that waited reads everything afresh.

use super::*;
use crate::peer_runtime::peer_readiness::PeerProbeState;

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

/// A live claim that the ingress cannot bind. A node from an older directory
/// and a wrong boot of a current node must have different consequences.
async fn unbound_member(ingress: &ProxyIngress, group: Uuid, node: &str) -> OwnerToken {
    let exit = Uuid::from_u128(1);
    let other = ingress.second_exit(exit, group).await;
    ingress.disconnect(other, exit).await;
    ingress
        .relays
        .fixture
        .catalog
        .claim_owner(&OwnerClaimRequest {
            deployment_incarnation: DEPLOYMENT_INCARNATION.into(),
            tenant_id: tenant_id(),
            device_id: exit,
            node_id: node.into(),
            boot_id: "previous-boot".into(),
            session_id: "previous-session".into(),
            lease_expires_at: Utc::now() + ChronoDuration::minutes(5),
        })
        .await
        .expect("a live owner")
        .token
}

/// Use the real fixed group mount and its optional discovery budget.
fn mounted_post(ingress: &ProxyIngress, group: Uuid, wait: Duration) -> JoinHandle<Reply> {
    use crate::http::embedded_mount::{EmbeddedHttpMount, add_routes};
    let mut mount = EmbeddedHttpMount::new_group_with_caller_auth(
        "/group",
        group,
        proxy_service_id(),
        Arc::clone(&ingress.relays.caller_auth),
    )
    .expect("group mount");
    if !wait.is_zero() {
        mount = mount.with_owner_discovery_wait(wait).expect("bounded wait");
    }
    let state = &ingress.state;
    let router: axum::Router =
        add_routes(axum::Router::new(), state, &[mount]).with_state(state.clone());
    let request = Request::post("/group/upload")
        .header("host", "localhost")
        .header("authorization", format!("Bearer {}", ingress.relays.token))
        .body(axum::body::Body::from([0, 255, 1].as_slice()))
        .expect("request");
    tokio::spawn(async move {
        let reply = tower::ServiceExt::oneshot(router, request)
            .await
            .expect("reply");
        let status = reply.status().as_u16();
        let body = axum::body::to_bytes(reply.into_body(), 4096)
            .await
            .expect("body");
        (status, serde_json::from_slice(&body).expect("JSON"))
    })
}

#[tokio::test]
async fn a_group_serves_during_directory_handoff_without_waiting_for_the_old_owner() {
    use crate::config::ExitGroups::{Even, LocalFirst};
    for (kind, together) in [(Even, false), (LocalFirst, true)] {
        let limits = crate::RelayLimits {
            exit_groups: kind,
            exit_group_list: crate::config::MAX_EXIT_GROUP_LIST,
            ..crate::RelayLimits::default()
        };
        let mut ingress =
            ProxyIngress::build("peer-handoff", Duration::from_secs(5), 1, limits).await;
        ingress.slots.clear();
        let group = Uuid::new_v4();
        let old = unbound_member(&ingress, group, "previous-relay").await;
        let relay = if together {
            &ingress.relays.ingress
        } else {
            &ingress.relays.fixture.handle
        };
        let mut active = ingress.exit_at(relay, Uuid::new_v4(), group).await;
        if together {
            ingress.gate.read_groups_together();
        }
        for wait in [Duration::ZERO, Duration::from_secs(5)] {
            let mut call = mounted_post(&ingress, group, wait);
            tokio::select! {
                reply = &mut call => panic!("healthy exit received no OPEN: {reply:?}"),
                _ = active.answer_open() => {}
            }
            assert_refused(&call.await.expect("reply"), 503, "DEVICE_REJECTED", "");
        }
        assert!(active.open_within(QUIET).await.is_none(), "no replay");
        let catalog = &ingress.relays.fixture.catalog;
        catalog
            .revoke_grant(
                tenant_id(),
                user_id(),
                active.key.device_id,
                proxy_service_id(),
                Utc::now(),
            )
            .await
            .expect("revoke");
        let refused = mounted_post(&ingress, group, Duration::ZERO)
            .await
            .expect("reply");
        assert_refused(&refused, 503, "PEER_UNTRUSTED", "");
        assert!(active.open_within(QUIET).await.is_none(), "revoked sibling");
        let retained = catalog
            .current_owner(tenant_id(), old.device_id, Utc::now())
            .await
            .expect("claim")
            .expect("still owned");
        assert_eq!(retained.token, old);
        ingress.relays.shutdown().await;
    }
}

#[tokio::test]
async fn a_group_waiting_for_directory_handoff_uses_the_first_verified_owner() {
    let ingress = ProxyIngress::start("peer-handoff-wait", Duration::from_secs(5)).await;
    let group = Uuid::new_v4();
    let old = unbound_member(&ingress, group, "previous-relay").await;
    ingress.gate.read_groups_together();
    let call = mounted_post(&ingress, group, Duration::from_secs(5));
    until(|| async {
        ingress.gate.common_reads().0 > 0 && ingress.admission.available_permits() == PERMITS
    })
    .await;
    assert!(!call.is_finished(), "no healthy alternative yet");
    let catalog = &ingress.relays.fixture.catalog;
    assert!(catalog.release_owner(&old).await.expect("release"));
    let mut active = ingress.reconnect(old.device_id).await;
    arrive_once(&mut active, vec![call]).await;
    ingress.relays.shutdown().await;
}

#[tokio::test]
async fn a_group_refuses_a_wrong_boot_even_with_a_healthy_sibling() {
    let ingress = ProxyIngress::start("peer-handoff-trust", Duration::from_secs(5)).await;
    let group = Uuid::new_v4();
    unbound_member(&ingress, group, DESTINATION_NODE).await;
    let mut active = ingress.second_exit(Uuid::new_v4(), group).await;
    ingress.gate.read_groups_together();
    let call = mounted_post(&ingress, group, Duration::from_secs(5));
    let refused = timeout(Duration::from_secs(2), call)
        .await
        .expect("no discovery wait")
        .expect("reply");
    assert_refused(&refused, 503, "PEER_UNTRUSTED", "");
    assert!(active.open_within(QUIET).await.is_none(), "trust failure");
    ingress.relays.shutdown().await;
}

#[tokio::test]
async fn a_directory_handoff_never_bypasses_the_owner_fence_or_changes_a_direct_route() {
    let ingress = ProxyIngress::start("peer-handoff-fence", Duration::from_secs(5)).await;
    let token = unbound_member(&ingress, Uuid::new_v4(), "previous-relay").await;
    let exit = OwnerScope::new(tenant_id(), token.device_id);
    let runtime = &ingress.relays.fixture.runtime;
    assert!(matches!(
        runtime.resolve_fresh(exit, Utc::now()).await,
        Err(PeerRuntimeError::Membership(_))
    ));
    let read = |token| {
        let claim = OwnerClaim {
            token,
            lease_expires_at: Utc::now() + ChronoDuration::seconds(30),
        };
        (
            tunnel_catalog::OwnerRead(Some(claim)),
            crate::routing::AuthorityReadStart::here(),
        )
    };
    let [mut foreign, mut wrong, mut stale, mut malformed] = [(); 4].map(|()| token.clone());
    foreign.deployment_incarnation = "foreign".into();
    wrong.device_id = Uuid::new_v4();
    stale.epoch = 0;
    malformed.boot_id = "bad boot".into();
    for invalid in [foreign, wrong, stale, malformed] {
        assert!(matches!(
            runtime
                .resolve_group_member(exit, Some(read(invalid)))
                .await,
            Err(PeerRuntimeError::Routing(_))
        ));
    }
    ingress.relays.shutdown().await;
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

async fn accept_open(relays: &TwoRelays, open: &tunnel_protocol::Open) {
    let key = relays.key.clone();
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
    relays
        .fixture
        .handle
        .inbound_control(key, tunnel_protocol::ControlMessage::Opened(opened))
        .await
        .expect("OPENED is delivered");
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
        accept_open(&ingress.relays, &open).await;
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

/// Two callers with the same grants take turns within a list's first half
/// second. Each reads the group once and then goes by its own list. If they
/// shared one, each would find the other's and read the group again.
#[tokio::test]
async fn a_kept_list_belongs_to_one_caller() {
    let (mut ingress, _, mut other, selector) = listed("peer-group-list-callers").await;
    ingress.relays.seed_a_member_without_a_grant().await;
    ingress
        .seed(CatalogFixture {
            grants: vec![GrantSpec {
                principal_id: stranger_id(),
                ..proxy_grant(other.key.device_id)
            }],
            ..CatalogFixture::default()
        })
        .await;
    let mut tokens = [SUBJECT, STRANGER].map(|who| ingress.relays.token_for(who));
    let mut costs = Vec::new();
    // Until a slow computer has done it in time.
    for _ in 0..20 {
        tokio::time::sleep(crate::config::MAX_EXIT_GROUP_LIST).await;
        let started = Instant::now();
        costs.clear();
        for _ in 0..4 {
            std::mem::swap(&mut ingress.relays.token, &mut tokens[0]);
            costs.push(to_the_second(&ingress, &selector, &mut other).await);
            std::mem::swap(&mut ingress.relays.token, &mut tokens[0]);
            tokens.swap(0, 1);
        }
        if started.elapsed() < Duration::from_millis(500) {
            break;
        }
    }
    assert_eq!(costs, [(1, 0), (1, 0), (0, 1), (0, 1)]);
    ingress.relays.shutdown().await;
}

/// What one call came to: its status, the exit that got it, and what it read.
type Went = (u16, Option<Uuid>, (usize, usize));

/// One call that either exit may get, a request or a CONNECT.
async fn to_either(
    ingress: &mut ProxyIngress,
    selector: &str,
    other: &mut Exit,
    connects: bool,
) -> Went {
    let before = (ingress.gate.common_reads(), reads(ingress));
    let mut call = answer(if connects {
        let path = "/.well-known/masque/tcp/localhost/5900/";
        let connection = "Connection: Upgrade\r\nUpgrade: connect-tcp";
        ingress.send_to(path, connection, selector, 0).await
    } else {
        ingress.send(selector, 0).await
    });
    let refusal = tunnel_protocol::open_refusal::EXPORT_NOT_ALLOWLISTED;
    let (reply, exit) = tokio::select! {
        reply = &mut call => (reply, None),
        _ = other.answer_open() => (call.await, Some(other.key.device_id)),
        _ = ingress.relays.refuse_open(refusal, false) => (call.await, Some(device_id())),
    };
    assert_eq!(reads(ingress), before.1, "nothing is read twice");
    let (groups, exits) = ingress.gate.common_reads();
    let cost = (groups - before.0.0, exits - before.0.1);
    (reply.expect("an answer").0, exit, cost)
}

/// Requests and CONNECTs of one caller take turns within a list's first half
/// second. A list read for one never serves the other: only the second exit
/// takes connections, and a caller may be allowed requests alone, by its grant
/// or by its token.
#[tokio::test]
async fn a_kept_list_for_requests_serves_no_connect() {
    let (mut ingress, group, mut other, selector) = listed("peer-group-list-connect").await;
    ingress.relays.seed_a_member_without_a_grant().await;
    let (requests, connects) = (crate::HTTP_FORWARD_OPERATION, crate::HTTP_CONNECT_OPERATION);
    let second = other.key.device_id;
    let mut takes_both = member(second, group);
    takes_both.capabilities["operations"] = serde_json::json!([requests, connects]);
    takes_both.capabilities[crate::service_capabilities::PROXY_OPTIONS_CAPABILITY] =
        serde_json::json!({ "connect": true });
    let may = |principal_id, exit, operations: &[&str]| GrantSpec {
        principal_id,
        permissions: PermissionSet {
            operations: operations.iter().map(|&it| it.to_owned()).collect(),
        },
        ..proxy_grant(exit)
    };
    // The first exit's grant names CONNECT too, so its service alone decides.
    let grants = [device_id(), second].into_iter().flat_map(|exit| {
        [
            may(user_id(), exit, &[requests, connects]),
            may(stranger_id(), exit, &[requests]),
        ]
    });
    ingress
        .seed(CatalogFixture {
            services: vec![member(device_id(), group), takes_both],
            grants: grants.collect(),
            ..CatalogFixture::default()
        })
        .await;
    let relays = &ingress.relays;
    let both = relays.token_naming(SUBJECT, &[requests, connects]);
    let token_for_requests = relays.token_naming(SUBJECT, &[requests]);
    let grant_for_requests = relays.token_naming(STRANGER, &[requests, connects]);
    let calls = [
        (&both, false),
        (&both, true),
        (&token_for_requests, true),
        (&grant_for_requests, false),
        (&grant_for_requests, true),
    ];
    let mut went: Vec<[Went; 2]> = Vec::new();
    // Until a slow computer has done it in time.
    for _ in 0..20 {
        tokio::time::sleep(crate::config::MAX_EXIT_GROUP_LIST).await;
        let started = Instant::now();
        let mut rounds = [Vec::new(), Vec::new()];
        for round in &mut rounds {
            for (token, connects) in calls {
                ingress.relays.token.clone_from(token);
                round.push(to_either(&mut ingress, &selector, &mut other, connects).await);
            }
        }
        let [first, next] = rounds;
        went = first.into_iter().zip(next).map(<[Went; 2]>::from).collect();
        if started.elapsed() < Duration::from_millis(500) {
            break;
        }
    }
    let whole = |[first, next]: [Went; 2]| (first.0, first.1, next.0, next.1);
    // The two exits take requests in turn.
    for requests in [went[0], went[3]] {
        assert_eq!(requests.map(|it| it.0), [503; 2]);
        assert!(requests[0].1.is_some() && requests[1].1.is_some());
        assert_ne!(requests[0].1, requests[1].1);
    }
    // Every CONNECT goes to the only exit that takes them.
    assert_eq!(whole(went[1]), (503, Some(second), 503, Some(second)));
    // Nothing is sent for those who may only send requests.
    assert_eq!(whole(went[2]), (403, None, 403, None));
    assert_eq!(whole(went[4]), (404, None, 404, None));
    // Each kind reads the group for itself, once. A caller without an exit
    // keeps no list, and a token that doesn't name CONNECT reads nothing.
    let costs = [0, 1, 3, 2, 4].map(|it: usize| went[it].map(|it| it.2));
    let kept = [(1, 0), (0, 1)];
    assert_eq!(costs, [kept, kept, kept, [(0, 0); 2], [(1, 0); 2]]);
    ingress.relays.shutdown().await;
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

/// Two exits of a group: one here, one at the other relay. The ingress knows
/// whether that relay answers, and a third one that always does.
struct Watched {
    ingress: ProxyIngress,
    selector: String,
    readiness: Arc<PeerReadiness>,
    other: PeerRouteTarget,
    here: Exit,
    there: Exit,
}

impl Watched {
    async fn start(label: &str, limits: crate::RelayLimits, tolerated: usize) -> Self {
        let readiness = PeerReadiness::new(1)
            .expect("a table")
            .tolerating(tolerated);
        let readiness = Arc::new(readiness);
        let wait = Duration::from_secs(5);
        let watching = Some(Arc::clone(&readiness));
        let mut ingress = ProxyIngress::build_watching(label, wait, 1, limits, watching).await;
        let [group, near, far] = [(); 3].map(|()| Uuid::new_v4());
        let relay = ingress.relays.ingress.clone();
        let here = ingress.exit_at(&relay, near, group).await;
        let there = ingress.second_exit(far, group).await;
        ingress.gate.read_groups_together();
        ingress.slots.clear();

        let runtime = &ingress.relays.fixture.runtime;
        let exit = OwnerScope::new(tenant_id(), far);
        let route = runtime.resolve_fresh(exit, Utc::now()).await;
        let Ok(OwnerRoute::Remote {
            peer: Some(binding),
            ..
        }) = route
        else {
            panic!("the exit is at the other relay");
        };
        let other = PeerRouteTarget::from_verified_binding(&binding);
        let third = other.clone().named("a-third-relay");
        let routes = [other.clone(), third.clone()];
        let known = readiness.replace_required_routes(routes).await;
        known.expect("the routes");
        readiness.set_available_capacity(1).await;
        readiness.set_listener_state(PeerListenerState::Bound);
        let watched = Self {
            ingress,
            selector: format!("x-exit-node-group-id: {group}"),
            readiness,
            other,
            here,
            there,
        };
        watched.probed(&third, PeerProbeState::Reachable).await;
        watched.answers(true).await;
        watched
    }

    async fn probed(&self, relay: &PeerRouteTarget, state: PeerProbeState) {
        let recorded = self.readiness.record_probe(relay, state).await;
        recorded.expect("a known route");
    }

    /// What the other relay's last probe says.
    async fn answers(&self, yes: bool) {
        let state = if yes {
            PeerProbeState::Reachable
        } else {
            PeerProbeState::Unreachable
        };
        self.probed(&self.other, state).await;
        assert!(self.readiness.is_ready());
    }

    /// Where so many calls to the group went: here, and to the other relay.
    async fn spread(&mut self, calls: usize) -> (usize, usize) {
        let (mut here, mut there) = (0, 0);
        for _ in 0..calls {
            let call = answer(self.ingress.send(&self.selector, 0).await);
            tokio::select! {
                _ = self.here.answer_open() => here += 1,
                _ = self.there.answer_open() => there += 1,
            }
            assert_refused(&call.await.expect("an answer"), 503, "DEVICE_REJECTED", "");
        }
        (here, there)
    }
}

/// Also with a kept list: it says who is in the group, not who can be reached.
#[tokio::test]
async fn calls_pass_over_an_exit_while_its_relay_does_not_answer() {
    for (name, exit_group_list) in [
        ("peer-group-lost", Duration::ZERO),
        ("peer-group-lost-list", crate::config::MAX_EXIT_GROUP_LIST),
    ] {
        let limits = crate::RelayLimits {
            exit_group_list,
            ..crate::RelayLimits::default()
        };
        let mut group = Watched::start(name, limits, 1).await;
        assert_eq!(group.spread(4).await, (2, 2), "in turn");
        group.answers(false).await;
        assert_eq!(group.spread(4).await, (4, 0), "nothing goes there");
        group.answers(true).await;
        let (here, there) = group.spread(4).await;
        assert_eq!((here, there), (2, 2), "in turn again at once");
        group.ingress.relays.shutdown().await;
    }
}

/// A full exit here is worth waiting for. One that can't be reached is not.
#[tokio::test]
async fn a_call_waits_for_an_exit_here_and_not_for_one_at_a_lost_relay() {
    let mut group = Watched::start("peer-group-lost-wait", crate::RelayLimits::default(), 1).await;
    group.answers(false).await;
    let device = group.here.key.device_id;
    let place = hold_slots(&group.ingress.scoped, device, 1).await;
    let call = answer(group.ingress.send(&group.selector, 1).await);
    drop(place);
    group.here.answer_open().await;
    assert_refused(&call.await.expect("an answer"), 503, "DEVICE_REJECTED", "");
    assert!(group.there.open_within(QUIET).await.is_none());
    group.ingress.finish(WaitOutcome::Admitted).await;
}

/// With no other exit left the caller hears what it heard before, and so does
/// one that names the exit.
#[tokio::test]
async fn a_group_with_only_lost_relays_answers_that_its_relay_is_gone() {
    let limits = crate::RelayLimits::default();
    let mut group = Watched::start("peer-group-all-lost", limits, 1).await;
    group.answers(false).await;
    let near = group.here.key.device_id;
    let named = format!("x-exit-node-id: {}", group.there.key.device_id);
    let relay = group.ingress.relays.ingress.clone();
    assert!(relay.disconnect_control(group.here.key.clone()).await);
    let catalog = &group.ingress.relays.fixture.catalog;
    until(|| async {
        let owner = catalog.current_owner(tenant_id(), near, Utc::now()).await;
        owner.expect("read the claim").is_none()
    })
    .await;
    for selector in [&group.selector, &named] {
        let reply = answer(group.ingress.send(selector, 0).await).await;
        let reply = reply.expect("an answer");
        assert_refused(
            &reply,
            503,
            "PEER_UNAVAILABLE",
            "owner relay is not running",
        );
        assert_eq!(reply.1["retryable"], true, "{}", reply.1);
    }
    assert!(
        group.there.open_within(QUIET).await.is_none(),
        "nothing was sent"
    );
    group.ingress.relays.shutdown().await;
}

impl Watched {
    /// With `exit_group_move`, and the next call's turn at the other relay.
    async fn moving(label: &str, tolerated: usize) -> Self {
        let limits = crate::RelayLimits {
            exit_group_move: true,
            ..crate::RelayLimits::default()
        };
        let mut group = Self::start(label, limits, tolerated).await;
        group.turn_there().await;
        group
    }

    async fn turn_there(&mut self) {
        while self.spread(1).await != (1, 0) {}
    }

    async fn call(&self) -> JoinHandle<Reply> {
        answer(self.ingress.send(&self.selector, 0).await)
    }

    /// Every place and permit is back.
    async fn settled(&self) {
        until(|| async {
            self.ingress.admission.available_permits() == PERMITS
                && self.ingress.scoped.tracked_scopes().await == 0
        })
        .await;
    }
}

/// The first call finds out that the other relay is gone, and still arrives,
/// once. The switch is off by default, and a call that names its exit stays.
#[tokio::test]
async fn a_call_whose_way_failed_goes_to_another_exit_once() {
    let mut group = Watched::moving("peer-group-moves", 1).await;
    group.ingress.relays.fixture.stop_server().await;
    let call = group.call().await;
    group.here.answer_open().await;
    assert_refused(&call.await.expect("an answer"), 503, "DEVICE_REJECTED", "");
    assert!(group.here.open_within(QUIET).await.is_none(), "once");
    assert_eq!(group.spread(3).await, (3, 0));
    let named = format!("x-exit-node-id: {}", group.there.key.device_id);
    let reply = answer(group.ingress.send(&named, 0).await).await;
    assert_refused(&reply.expect("an answer"), 503, "PEER_UNAVAILABLE", "");
    group.settled().await;
    group.ingress.relays.shutdown().await;

    let mut off = Watched::start("peer-group-stays", crate::RelayLimits::default(), 1).await;
    off.turn_there().await;
    off.ingress.relays.fixture.stop_server().await;
    let (status, body) = off.call().await.await.expect("an answer");
    assert_eq!((status, &body["code"]), (503, &"PEER_UNAVAILABLE".into()));
    assert!(off.here.open_within(QUIET).await.is_none());
    off.ingress.relays.shutdown().await;
}

/// Two exits are at the relay that is gone, and this one does not watch that
/// relay, so nothing says so. The call finds out twice, and does not go on to
/// the exit here, which has a place.
#[tokio::test]
async fn a_call_moves_no_second_time() {
    let mut group = Watched::moving("peer-group-moves-once", 1).await;
    let id = group.selector.rsplit(' ').next().expect("the group");
    let id = Uuid::parse_str(id).expect("the group");
    let mut third = group.ingress.second_exit(Uuid::new_v4(), id).await;
    // The next turns are those of the two there, whichever comes first.
    loop {
        let call = group.call().await;
        let here = tokio::select! {
            _ = group.here.answer_open() => true,
            _ = group.there.answer_open() => false,
            _ = third.answer_open() => false,
        };
        call.await.expect("an answer");
        if here {
            break;
        }
    }
    let watched = [group.other.clone().named("a-third-relay")];
    let known = group.readiness.replace_required_routes(watched).await;
    known.expect("the routes");
    group.ingress.relays.fixture.stop_server().await;
    let call = group.call().await;
    let reached = group.here.open_within(Duration::from_secs(5)).await;
    assert!(reached.is_none(), "a second move");
    let (status, body) = call.await.expect("an answer");
    assert_eq!((status, &body["code"]), (503, &"PEER_UNAVAILABLE".into()));
    // Both had their turn: the next call begins with the exit here.
    let call = group.call().await;
    group.here.answer_open().await;
    assert_refused(&call.await.expect("an answer"), 503, "DEVICE_REJECTED", "");
    group.settled().await;
    group.ingress.relays.shutdown().await;
}

/// The other relay takes the call and resets it before any answer. The request
/// went with it, so nobody may send it again, whatever the reset says.
#[tokio::test]
async fn a_call_that_has_begun_to_go_out_stays_where_it_is() {
    use h3::error::Code;
    for (name, code) in [
        ("peer-group-reset", Code::H3_INTERNAL_ERROR),
        ("peer-group-rejected", Code::H3_REQUEST_REJECTED),
    ] {
        let mut group = Watched::moving(name, 1).await;
        let fixture = &mut group.ingress.relays.fixture;
        let taken = fixture.reset_the_next_request(code).await;
        let (status, body) = group.call().await.await.expect("an answer");
        assert_eq!((status, &body["code"]), (503, &"PEER_UNAVAILABLE".into()));
        taken.await.expect("the request was taken");
        assert!(group.here.open_within(QUIET).await.is_none(), "{code:?}");
        group.settled().await;
        group.ingress.relays.shutdown().await;
    }
}

/// A call that waited for a place sends its request only once the owner has
/// answered. The owner here takes the envelope and is gone.
#[tokio::test]
async fn a_call_whose_envelope_alone_went_may_still_move() {
    let mut group = Watched::moving("peer-group-envelope", 1).await;
    let code = h3::error::Code::H3_INTERNAL_ERROR;
    let fixture = &mut group.ingress.relays.fixture;
    let taken = fixture.reset_the_next_request(code).await;
    let [near, far] = [&group.here, &group.there].map(|exit| exit.key.device_id);
    let near = hold_slots(&group.ingress.scoped, near, 1).await;
    let far = hold_slots(&group.ingress.scoped, far, 1).await;
    let call = answer(group.ingress.send(&group.selector, 1).await);
    drop(far);
    until(|| async { group.ingress.scoped.waiting().await == 0 }).await;
    drop(near);
    group.here.answer_open().await;
    assert_refused(&call.await.expect("an answer"), 503, "DEVICE_REJECTED", "");
    taken.await.expect("the envelope was taken");
    assert!(group.here.open_within(QUIET).await.is_none(), "once");
    group.ingress.finish(WaitOutcome::Admitted).await;
}

/// While the call finds out, its caller loses the grant for the exit here, or
/// that exit's only place is taken, or this relay is itself no longer ready.
#[tokio::test]
async fn a_call_moves_only_to_where_it_may_go_now() {
    enum Meanwhile {
        Revoked,
        Full,
        Unready,
    }
    use Meanwhile::{Full, Revoked, Unready};
    for (name, meanwhile, tolerated, code) in [
        ("peer-group-move-revoked", Revoked, 1, "PEER_UNAVAILABLE"),
        ("peer-group-move-full", Full, 1, "PEER_UNAVAILABLE"),
        ("peer-group-move-unready", Unready, 0, "CLUSTER_UNREADY"),
    ] {
        let mut group = Watched::moving(name, tolerated).await;
        group.ingress.relays.fixture.stop_server().await;
        let near = group.here.key.device_id;
        let call = group.call().await;
        let mut place = Vec::new();
        match meanwhile {
            Revoked => {
                let catalog = &group.ingress.relays.fixture.catalog;
                let service = proxy_service_id();
                let revoked =
                    catalog.revoke_grant(tenant_id(), user_id(), near, service, Utc::now());
                revoked.await.expect("revoke");
            }
            Full => place = hold_slots(&group.ingress.scoped, near, 1).await,
            Unready => {}
        }
        assert!(!call.is_finished(), "{name}: it still looks for the relay");
        let (status, body) = call.await.expect("an answer");
        assert_eq!((status, &body["code"]), (503, &code.into()), "{name}");
        assert!(group.here.open_within(QUIET).await.is_none(), "{name}");
        drop(place);
        group.settled().await;
        group.ingress.relays.shutdown().await;
    }
}

#[cfg(feature = "rolling-update")]
async fn add_joining_pool(ways: &Ways) -> [PeerRouteTarget; 3] {
    let new = ["joining-a", "joining-b", "joining-c"].map(|node| {
        PeerRouteTarget::for_test(node, "127.0.0.1:2", "localhost", vec!["b".repeat(64)])
    });
    let routes = [ways.owner.clone(), ways.other.clone()]
        .into_iter()
        .chain(new.clone());
    ways.readiness
        .replace_required_routes(routes)
        .await
        .expect("routes");
    new
}

/// A new pool can need longer than movement of one exit. The host already
/// opted this group into a longer, bounded search for its first usable route.
#[cfg(feature = "rolling-update")]
#[tokio::test]
async fn a_fixed_group_waits_for_a_joining_pool_before_its_first_open() {
    let ways = Ways::new(true).await;
    ways.back().await;
    let ingress = ProxyIngress::with_ways("peer-group-join", &ways.readiness).await;
    let group = Uuid::new_v4();
    let mut active = ingress.second_exit(Uuid::new_v4(), group).await;
    let new = add_joining_pool(&ways).await;
    assert!(!ways.readiness.is_ready());
    let call = mounted_post(&ingress, group, Duration::from_secs(10));
    let default = mounted_post(&ingress, group, Duration::ZERO);
    assert!(
        active
            .open_within(Duration::from_millis(2500))
            .await
            .is_none()
    );
    assert_refused(&default.await.expect("reply"), 503, "CLUSTER_UNREADY", "");
    assert!(
        !call.is_finished(),
        "configured discovery time still remains"
    );
    ways.found(&new[0], PeerProbeState::Reachable).await;
    ways.found(&new[1], PeerProbeState::Reachable).await;
    assert!(ways.readiness.is_ready());
    arrive_once(&mut active, vec![call]).await;
    ingress.relays.shutdown().await;
}

/// An established owner can finish a binary POST during join grace. None
/// of the newcomers answers a probe or becomes eligible for forwarding.
#[cfg(feature = "rolling-update")]
#[tokio::test]
async fn a_fixed_group_serves_once_on_a_proven_route_during_join_grace() {
    use crate::peer_runtime::peer_readiness::RouteRefusal;

    let readiness = PeerReadiness::new(1)
        .expect("readiness")
        .tolerating(1)
        .with_join_grace();
    let ways = Ways::watching(readiness).await;
    ways.back().await;
    let mut ingress = ProxyIngress::with_ways("peer-group-join-grace", &ways.readiness).await;
    let group = Uuid::new_v4();
    ingress.join(group).await;
    ingress.gate.read_groups_together();
    let new = add_joining_pool(&ways).await;
    assert!(ways.readiness.is_ready());
    for peer in &new {
        assert_eq!(ways.readiness.route_refusal(peer), Some(RouteRefusal::Gone));
    }

    let call = mounted_post(&ingress, group, Duration::from_secs(10));
    let reply = timeout(Duration::from_secs(2), async {
        let open = ingress.relays.next_open().await;
        accept_open(&ingress.relays, &open).await;
        let (ack, request) = ingress.receive_request(&open).await;
        let mut body = Vec::new();
        tunnel_http_forward::encode_body(&[0, 255, 1], &mut body);
        body.extend_from_slice(&tunnel_http_forward::END_RECORD);
        assert!(request.ends_with(&body));
        ingress.answer_read(&open, ack).await;
        call.await.expect("reply")
    })
    .await
    .expect("the established owner does not wait for joining peers");
    assert_eq!(reply, (200, serde_json::json!({"survived": true})));
    let record = ingress.relays.recorded().await;
    assert_eq!(record.role, "ingress_remote");
    assert_eq!(record.response_outcome, "complete");
    assert_eq!(ingress.relays.more_opens(), 0, "no replay");
    assert_eq!(ways.readiness.snapshot().reachable_routes, 2);
    ingress.finish_all(WaitOutcome::Admitted, 0).await;
}
