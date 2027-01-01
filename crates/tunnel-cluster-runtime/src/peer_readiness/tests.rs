use super::*;

fn target_with_pins(name: &str, pins: &[&str]) -> PeerRouteTarget {
    PeerRouteTarget {
        node_id: name.to_owned(),
        peer_endpoint: format!("10.0.0.{}:8443", name.len()),
        server_name: format!("10.0.0.{}", name.len()),
        approved_spki_sha256: pins.iter().map(|pin| (*pin).to_owned()).collect(),
    }
}

async fn ready_with_one_route(proven: bool) -> (PeerReadiness, PeerRouteTarget) {
    let readiness = PeerReadiness::new(1).expect("capacity floor");
    readiness.set_listener_state(PeerListenerState::Bound);
    readiness.set_available_capacity(1).await;
    let old = target_with_pins("relay-a", &["aa"]);
    let revision = readiness
        .replace_required_routes_with_revision([old.clone()])
        .await
        .expect("route set");
    if proven {
        readiness
            .record_probe_proven_at(revision, &old, "aa")
            .await
            .expect("proven probe");
    } else {
        readiness
            .record_probe_at(revision, &old, PeerProbeState::Reachable)
            .await
            .expect("probe");
    }
    assert!(
        readiness.is_ready(),
        "control: ready after a successful probe"
    );
    (readiness, old)
}

/// A failed probe or admitted request can recover in 100 ms. The
/// one-second rebalancer must still see that it lost a count (M7-C269).
#[tokio::test]
async fn even_out_observes_a_probe_lapse_between_ticks() {
    use crate::even_out::{EvenOut, LOOK, RelayLoad};

    for tolerance in [0, 1] {
        let readiness = PeerReadiness::new(1)
            .expect("capacity floor")
            .tolerating(tolerance);
        readiness.set_listener_state(PeerListenerState::Bound);
        readiness.set_available_capacity(1).await;
        let first = target_with_pins("relay-a", &["aa"]);
        let second = target_with_pins("relay-b", &["aa"]);
        let revision = readiness
            .replace_required_routes_with_revision([first.clone(), second.clone()])
            .await
            .expect("two routes");
        let loads = || readiness.peer_loads(vec![first.clone(), second.clone()]);
        let report = async |route: &PeerRouteTarget, held, at| {
            let count = RelayLoad {
                held,
                ready_for: 60,
            };
            assert!(
                readiness
                    .record_probe_with_load_at(revision, route, "aa", Some((count, at)))
                    .await
                    .expect("probe result")
            );
        };
        for failure in ["probe", "open", "cancelled open"] {
            let mut even = EvenOut::new(10);
            even.went(100, 0);
            let now = Instant::now();
            let start = now.checked_sub(Duration::from_secs(31)).expect("settled");
            report(&first, 100, now).await;
            report(&second, 0, now).await;
            let original = loads();
            assert_eq!(even.may_go_for(start, true, &original), 0);
            assert_eq!(even.may_go_for(now, true, &loads()), 10);
            even.went(90, 10);

            match failure {
                "probe" => readiness
                    .record_probe(&second, PeerProbeState::Unreachable)
                    .await
                    .expect("failed probe"),
                "open" => assert!(readiness.mark_route_unreachable(&second).await),
                _ => {
                    // The recovery command itself folds the mark.
                    assert_eq!(readiness.issue_unreachable_mark(&second), Some(true));
                }
            }
            let tolerated = tolerance == 1;
            assert_eq!(readiness.is_ready(), tolerated, "{failure}");
            report(&second, 100, now + Duration::from_millis(100)).await;
            assert!(readiness.is_ready());
            let recovered = loads();
            assert_ne!(recovered.generation, original.generation);
            assert_eq!(recovered.ready_period == original.ready_period, tolerated);
            assert_eq!(even.may_go_for(now + LOOK, true, &recovered), 0);
            assert_eq!(
                even.load(now + LOOK).expect("ready").ready_for,
                if tolerated { 32 } else { 0 }
            );
            assert_eq!(even.keep(), 90, "the old allowance is gone");

            // An ordinary refresh keeps the new generation. Until the
            // first peer also answers again, the old 100 must not count.
            let restored = loads().generation;
            report(&second, 0, now + LOOK * 2).await;
            assert_eq!(even.may_go_for(now + LOOK * 2, true, &loads()), 0);
            report(&first, 100, now + LOOK * 3).await;
            assert_eq!(loads().generation, restored);
            let allowed = even.may_go_for(now + LOOK * 3, true, &loads());
            if tolerated {
                assert_eq!(allowed, 10);
                continue;
            }
            assert_eq!(allowed, 0);
            for seconds in [29, 30] {
                let at = now + LOOK * (1 + seconds);
                report(&first, 100, at).await;
                report(&second, 0, at).await;
                assert_eq!(
                    even.may_go_for(at, true, &loads()),
                    if seconds == 30 { 10 } else { 0 }
                );
                assert_eq!(even.load(at).expect("ready").ready_for, seconds);
            }
        }
    }
}

#[tokio::test]
async fn even_out_rejects_a_cached_decision_after_a_listener_interruption() {
    let (readiness, route) = ready_with_one_route(true).await;
    assert_eq!(readiness.shared.withdrawals.ready_period.load(SeqCst), 0);
    let sample = (
        crate::even_out::RelayLoad {
            held: 3,
            ready_for: 30,
        },
        Instant::now(),
    );
    readiness
        .record_probe_with_load_at(readiness.current_revision(), &route, "aa", Some(sample))
        .await
        .expect("probe");
    let before = readiness.peer_loads(vec![route.clone()]);
    assert!(readiness.confirms_loads(&before));
    readiness.set_listener_state(PeerListenerState::Unbound);
    readiness.set_listener_state(PeerListenerState::Bound);
    let after = readiness.peer_loads(vec![route]);
    assert_eq!(before.generation, after.generation);
    assert_eq!(before.samples, after.samples);
    assert!(!readiness.confirms_loads(&before));
    assert!(readiness.confirms_loads(&after));
}

#[tokio::test]
async fn a_load_is_published_and_invalidated_with_its_exact_route_proof() {
    let (readiness, route) = ready_with_one_route(true).await;
    let revision = readiness.current_revision();
    let sample = (
        crate::even_out::RelayLoad {
            held: 14,
            ready_for: 63,
        },
        Instant::now(),
    );
    let loads = || readiness.peer_loads(vec![route.clone()]).samples;
    assert!(
        readiness
            .record_probe_with_load_at(revision, &route, "aa", Some(sample))
            .await
            .expect("current")
    );
    assert_eq!(loads(), [Some(sample)]);
    let overlap = target_with_pins("relay-a", &["aa", "bb"]);
    assert_eq!(
        readiness.peer_loads(vec![overlap.clone()]).samples,
        [None],
        "signed target changed"
    );
    readiness
        .replace_required_routes([overlap.clone()])
        .await
        .expect("key added");
    assert!(
        readiness.is_ready(),
        "the approved proof remains valid for routing"
    );
    assert_eq!(
        readiness.peer_loads(vec![overlap]).samples,
        [None],
        "wait for a fresh count"
    );
    assert!(
        !readiness
            .record_probe_with_load_at(revision, &route, "aa", Some(sample))
            .await
            .expect("stale")
    );
    assert_eq!(loads(), [None], "stale probe cannot republish the load");
}

/// **M8-C30.** A signed record that only *adds* a key to a peer -- a
/// staged rotation overlap -- must not withdraw the route's proven
/// reachability: the key the probe authenticated is still approved.
#[tokio::test]
async fn a_pin_addition_keeps_a_route_proven_with_a_still_approved_key() {
    let (readiness, _) = ready_with_one_route(true).await;
    readiness
        .replace_required_routes([target_with_pins("relay-a", &["aa", "bb"])])
        .await
        .expect("overlap route set");
    assert!(
        readiness.is_ready(),
        "M8-C30: staging an overlap key reset a proven route to Pending and \
         withdrew public readiness until the next probe pass"
    );
    // Retiring a key the peer was not presenting keeps it too.
    readiness
        .replace_required_routes([target_with_pins("relay-a", &["aa"])])
        .await
        .expect("restored route set");
    assert!(readiness.is_ready());
}

/// The fail-closed side: once the proven key is no longer approved, the
/// route's evidence is gone and it must be re-probed.
#[tokio::test]
async fn retiring_the_proven_key_resets_the_route() {
    let (readiness, _) = ready_with_one_route(true).await;
    readiness
        .replace_required_routes([target_with_pins("relay-a", &["bb"])])
        .await
        .expect("replacement route set");
    assert!(!readiness.is_ready(), "the proven key was retired");
}

/// **E1-43.** Readiness judged against the route set signed membership
/// requires *now* is false wherever installing that set would reset a
/// route to `Pending`, and true wherever it would keep the proof.  The
/// table is never touched: no refresh pass has run.
#[tokio::test]
async fn readiness_is_withheld_where_the_next_install_would_reset_a_route() {
    let (readiness, old) = ready_with_one_route(true).await;
    let cases: [(&str, Vec<PeerRouteTarget>, bool); 6] = [
        ("the installed set", vec![old.clone()], true),
        (
            "a key added beside the proven one",
            vec![target_with_pins("relay-a", &["aa", "bb"])],
            true,
        ),
        (
            "the proven key withdrawn",
            vec![target_with_pins("relay-a", &["bb"])],
            false,
        ),
        (
            "a route not installed yet",
            vec![old.clone(), target_with_pins("relay-bb", &["cc"])],
            false,
        ),
        (
            "the same node at another endpoint",
            vec![PeerRouteTarget {
                peer_endpoint: "10.0.0.99:8443".to_owned(),
                ..old.clone()
            }],
            false,
        ),
        ("an installed route no longer required", Vec::new(), true),
    ];
    for (case, targets, expected) in cases {
        assert_eq!(
            readiness.is_ready_for(&targets),
            expected,
            "E1-43: ready against {case}"
        );
        assert_eq!(
            readiness.evidence_covers(&targets),
            expected,
            "E1-43: evidence current against {case}"
        );
        // The decision is the install's own: installing the set on a
        // copy of this table leaves it ready exactly when it was covered.
        let copy = ready_with_one_route(true).await.0;
        copy.replace_required_routes(targets.clone())
            .await
            .expect("route set");
        let reset = copy
            .current_table()
            .routes
            .values()
            .any(|route| route.state == PeerProbeState::Pending);
        assert_eq!(!reset, expected, "E1-43: install of {case}");
    }
    assert!(readiness.is_ready(), "the table itself was never changed");

    // Without a recorded proof any pin change resets, as the install does.
    let (unproven, _) = ready_with_one_route(false).await;
    assert!(!unproven.is_ready_for(&[target_with_pins("relay-a", &["aa", "bb"])]));

    // Coverage never makes an unready table ready.
    readiness.mark_route_unreachable(&old).await;
    assert!(!readiness.is_ready_for(&[old]));
}

/// **M7-C243.** Where lost peers are tolerated, one that gets another key
/// or address, or joins, costs only its own devices until it is reached:
/// neither readiness nor `/readyz` waits for its probe.  A relay that is
/// starting still tries every peer first.
#[tokio::test]
async fn a_replaced_peer_costs_only_its_own_devices() {
    for tolerated in [0, 1] {
        for (case, replaced) in [
            ("another key", target_with_pins("peer-bb", &["other"])),
            (
                "another address",
                PeerRouteTarget {
                    peer_endpoint: "10.0.0.99:8443".to_owned(),
                    ..target("peer-bb", "b")
                },
            ),
        ] {
            let (readiness, alive, dead) =
                ready_with_two_routes_tolerating(DEFAULT_PEER_PROBE_TTL, tolerated).await;
            let next = [alive.clone(), replaced.clone()];
            assert_eq!(readiness.is_ready_for(&next), tolerated == 1, "{case}");
            assert_eq!(readiness.route_refusal(&replaced), None, "{case}");
            readiness.mark_route_unreachable(&dead).await;
            let gone = (tolerated == 1).then_some(RouteRefusal::Gone);
            assert_eq!(readiness.route_refusal(&replaced), gone, "{case}");
            let revision = readiness
                .replace_required_routes_with_revision(next.clone())
                .await
                .expect("route set");
            assert_eq!(readiness.is_ready(), tolerated == 1, "{case}");
            assert_eq!(readiness.is_ready_for(&next), tolerated == 1, "{case}");
            assert_eq!(readiness.route_refusal(&replaced), gone, "{case}");
            assert_eq!(readiness.route_refusal(&alive), None, "{case}");
            readiness
                .record_probe_at(revision, &replaced, PeerProbeState::Reachable)
                .await
                .expect("probe");
            assert!(readiness.is_ready() && readiness.route_refusal(&replaced).is_none());
        }
    }
}

/// Whether any installed route still carries a probe proof. The proof is
/// internal state, deliberately absent from every public snapshot.
fn route_carries_proof(readiness: &PeerReadiness) -> bool {
    readiness
        .current_table()
        .routes
        .values()
        .any(|route| route.proven_spki.is_some())
}

/// An unreachable mark withdraws the proof with the reachability: a
/// later overlap record must not resurrect the route.
#[tokio::test]
async fn an_unreachable_route_is_not_revived_by_an_overlap_record() {
    let (readiness, old) = ready_with_one_route(true).await;
    readiness.mark_route_unreachable(&old).await;
    assert!(!readiness.is_ready());
    readiness
        .replace_required_routes([target_with_pins("relay-a", &["aa", "bb"])])
        .await
        .expect("overlap route set");
    assert!(
        !readiness.is_ready(),
        "M8-C30: an overlap record revived a route marked unreachable"
    );
    assert!(
        !route_carries_proof(&readiness),
        "M8-C30: an unreachable route kept its probe proof"
    );
}

/// A probe reset withdraws the proof too.
#[tokio::test]
async fn a_reset_route_is_not_revived_by_an_overlap_record() {
    let (readiness, _) = ready_with_one_route(true).await;
    readiness.reset_route_probes().await;
    readiness.set_available_capacity(1).await;
    readiness
        .replace_required_routes([target_with_pins("relay-a", &["aa", "bb"])])
        .await
        .expect("overlap route set");
    assert!(!readiness.is_ready(), "a reset route is not ready");
    assert!(
        !route_carries_proof(&readiness),
        "M8-C30: a reset route kept its probe proof"
    );
}

/// A proof binds to one route: a record that moves the peer's endpoint is
/// a different route and must be probed afresh.
#[tokio::test]
async fn an_endpoint_change_resets_a_proven_route() {
    let (readiness, _) = ready_with_one_route(true).await;
    let mut moved = target_with_pins("relay-a", &["aa"]);
    moved.peer_endpoint = "10.0.0.99:8443".to_owned();
    readiness
        .replace_required_routes([moved])
        .await
        .expect("moved route set");
    assert!(!readiness.is_ready(), "a moved endpoint kept the old proof");
}

/// Without a recorded proof the old rule stands: any pin change resets.
#[tokio::test]
async fn a_route_without_a_recorded_proof_still_resets_on_any_pin_change() {
    let (readiness, _) = ready_with_one_route(false).await;
    readiness
        .replace_required_routes([target_with_pins("relay-a", &["aa", "bb"])])
        .await
        .expect("overlap route set");
    assert!(!readiness.is_ready());
}

/// A proof must name one of the route's approved pins.
#[tokio::test]
async fn a_proof_for_an_unapproved_key_is_refused() {
    let readiness = PeerReadiness::new(1).expect("capacity floor");
    let route = target_with_pins("relay-a", &["aa"]);
    let revision = readiness
        .replace_required_routes_with_revision([route.clone()])
        .await
        .expect("route set");
    assert!(
        readiness
            .record_probe_proven_at(revision, &route, "cc")
            .await
            .is_err()
    );
}

fn target(name: &str, pin: &str) -> PeerRouteTarget {
    PeerRouteTarget {
        node_id: name.to_owned(),
        peer_endpoint: format!("10.0.0.{}:8443", name.len()),
        server_name: format!("10.0.0.{}", name.len()),
        approved_spki_sha256: vec![pin.to_owned()],
    }
}

#[tokio::test]
async fn bootstrap_requires_listener_routes_probes_and_capacity() {
    let readiness = PeerReadiness::new(1).expect("capacity floor");
    let route = target("peer-a", "a");
    readiness
        .replace_required_routes([route.clone()])
        .await
        .expect("bounded route set");
    readiness.set_available_capacity(1).await;
    assert!(!readiness.is_ready(), "unbound listener must fail closed");
    readiness.set_listener_state(PeerListenerState::Bound);
    assert!(!readiness.is_ready(), "unprobed route must fail closed");
    readiness
        .record_probe(&route, PeerProbeState::Reachable)
        .await
        .expect("required route");
    assert!(readiness.is_ready());
}

#[tokio::test]
async fn route_readiness_reports_node_state_without_route_identity_material() {
    let readiness = PeerReadiness::new(1).expect("capacity floor");
    let first = target("peer-a", "a");
    let second = target("peer-b", "b");
    readiness
        .replace_required_routes([first.clone(), second.clone()])
        .await
        .expect("bounded route set");
    readiness
        .record_probe(&first, PeerProbeState::Unreachable)
        .await
        .expect("first route");
    readiness
        .record_probe(&second, PeerProbeState::Reachable)
        .await
        .expect("second route");

    assert_eq!(
        readiness.route_readiness("peer-a"),
        Some(PeerRouteReadiness {
            node_id: "peer-a".to_owned(),
            state: PeerProbeState::Unreachable,
        })
    );
    assert_eq!(
        readiness.route_readiness("peer-b"),
        Some(PeerRouteReadiness {
            node_id: "peer-b".to_owned(),
            state: PeerProbeState::Reachable,
        })
    );
    assert_eq!(readiness.route_readiness("unknown"), None);
}

#[tokio::test]
async fn route_loss_and_capacity_exhaustion_withdraw_readiness_until_recovery() {
    let readiness = PeerReadiness::new(1).expect("capacity floor");
    let route = target("peer-a", "a");
    readiness
        .replace_required_routes([route.clone()])
        .await
        .expect("bounded route set");
    readiness.set_listener_state(PeerListenerState::Bound);
    readiness.set_available_capacity(1).await;
    readiness
        .record_probe(&route, PeerProbeState::Reachable)
        .await
        .expect("required route");
    assert!(readiness.is_ready());

    readiness
        .record_probe(&route, PeerProbeState::CapacityExhausted)
        .await
        .expect("required route");
    assert!(!readiness.is_ready());
    readiness.set_available_capacity(0).await;
    assert!(!readiness.is_ready());

    readiness.set_available_capacity(1).await;
    readiness
        .record_probe(&route, PeerProbeState::Reachable)
        .await
        .expect("fresh probe");
    assert!(readiness.is_ready());
}

#[tokio::test]
async fn explicit_empty_route_set_is_ready_only_after_installation() {
    let readiness = PeerReadiness::new(1).expect("capacity floor");
    readiness.set_listener_state(PeerListenerState::Bound);
    readiness.set_available_capacity(1).await;
    assert!(!readiness.is_ready(), "route set is not yet known");
    readiness
        .replace_required_routes([])
        .await
        .expect("empty one-node route set");
    assert!(readiness.is_ready());
}

#[tokio::test]
async fn route_refresh_resets_state_when_signed_pin_set_changes() {
    let readiness = PeerReadiness::new(1).expect("capacity floor");
    let old = target("peer-a", "a");
    let new = target("peer-a", "b");
    readiness
        .replace_required_routes([old.clone()])
        .await
        .expect("old route");
    readiness.set_listener_state(PeerListenerState::Bound);
    readiness.set_available_capacity(1).await;
    readiness
        .record_probe(&old, PeerProbeState::Reachable)
        .await
        .expect("old probe");
    assert!(readiness.is_ready());

    readiness
        .replace_required_routes([new.clone()])
        .await
        .expect("new route");
    assert!(
        !readiness.is_ready(),
        "key replacement requires a fresh probe"
    );
    readiness
        .record_probe(&new, PeerProbeState::Reachable)
        .await
        .expect("new probe");
    assert!(readiness.is_ready());
}

#[tokio::test]
async fn stale_probe_withdraws_readiness_without_a_refresh_task_tick() {
    // The probe is recorded by the owning task, so the control reading
    // below is a task hand-off after the probe instant: the freshness
    // bound has to outlast a hand-off on a loaded machine.
    let readiness = PeerReadiness::new_with_probe_ttl(1, Duration::from_millis(250))
        .expect("short probe freshness");
    let route = target("peer-a", "a");
    readiness
        .replace_required_routes([route.clone()])
        .await
        .expect("bounded route set");
    readiness.set_listener_state(PeerListenerState::Bound);
    readiness.set_available_capacity(1).await;
    readiness
        .record_probe(&route, PeerProbeState::Reachable)
        .await
        .expect("route probe");
    assert!(readiness.is_ready());
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        !readiness.is_ready(),
        "freshness must be monotonic and fail closed"
    );
}

#[tokio::test]
async fn route_bound_is_capped_without_growing_state() {
    let readiness = PeerReadiness::new(1).expect("capacity floor");
    let routes = (0..=MAX_REQUIRED_PEER_ROUTES)
        .map(|index| target(&format!("peer-{index}"), "a"))
        .collect::<Vec<_>>();
    let error = readiness
        .replace_required_routes(routes)
        .await
        .expect_err("route bound");
    assert_eq!(
        error,
        PeerReadinessError::TooManyRoutes {
            observed: MAX_REQUIRED_PEER_ROUTES + 1,
            maximum: MAX_REQUIRED_PEER_ROUTES,
        }
    );
    assert!(!readiness.snapshot().routes_known);
}

#[tokio::test]
async fn stale_probe_revision_cannot_republish_after_same_target_refresh() {
    let readiness = PeerReadiness::new(1).expect("capacity floor");
    let route = target("peer-a", "a");
    let first = readiness
        .replace_required_routes_with_revision([route.clone()])
        .await
        .expect("first route revision");
    readiness.set_listener_state(PeerListenerState::Bound);
    readiness.set_available_capacity(1).await;
    let second = readiness
        .replace_required_routes_with_revision([route.clone()])
        .await
        .expect("second route revision");
    assert!(second > first);
    assert!(
        !readiness
            .record_probe_at(first, &route, PeerProbeState::Reachable)
            .await
            .expect("stale result is handled")
    );
    assert!(!readiness.is_ready(), "stale success must not publish");
    assert!(
        readiness
            .record_probe_at(second, &route, PeerProbeState::Reachable)
            .await
            .expect("current result is handled")
    );
    assert!(readiness.is_ready());
}

#[tokio::test]
async fn route_capacity_failures_are_independent() {
    let readiness = PeerReadiness::new(1).expect("capacity floor");
    let first = target("peer-a", "a");
    let second = target("peer-b", "b");
    readiness
        .replace_required_routes([first.clone(), second.clone()])
        .await
        .expect("routes");
    readiness.set_listener_state(PeerListenerState::Bound);
    readiness.set_available_capacity(1).await;
    readiness
        .record_probe(&first, PeerProbeState::Reachable)
        .await
        .expect("first route");
    readiness
        .record_probe(&second, PeerProbeState::Reachable)
        .await
        .expect("second route");
    assert!(readiness.is_ready());

    readiness
        .record_probe(&second, PeerProbeState::CapacityExhausted)
        .await
        .expect("second capacity failure");
    readiness
        .record_probe(&first, PeerProbeState::Reachable)
        .await
        .expect("first route remains healthy");
    assert!(
        !readiness.is_ready(),
        "one route capacity failure must gate all"
    );
    assert_eq!(readiness.snapshot().capacity_ready_routes, 1);

    readiness
        .record_probe(&second, PeerProbeState::Reachable)
        .await
        .expect("second route recovers");
    assert!(readiness.is_ready());
}

#[tokio::test]
async fn rotating_pin_set_fences_old_probe_even_when_route_key_is_same() {
    let readiness = PeerReadiness::new(1).expect("capacity floor");
    let old = target("peer-a", "old");
    let new = target("peer-a", "new");
    let old_revision = readiness
        .replace_required_routes_with_revision([old.clone()])
        .await
        .expect("old route");
    let new_revision = readiness
        .replace_required_routes_with_revision([new.clone()])
        .await
        .expect("rotated route");
    readiness.set_listener_state(PeerListenerState::Bound);
    readiness.set_available_capacity(1).await;
    assert!(
        !readiness
            .record_probe_at(old_revision, &old, PeerProbeState::Reachable)
            .await
            .expect("old result is handled")
    );
    assert!(!readiness.is_ready());
    assert!(
        readiness
            .record_probe_at(new_revision, &new, PeerProbeState::Reachable)
            .await
            .expect("new result is handled")
    );
    assert!(readiness.is_ready());
}

#[tokio::test]
async fn binding_failure_matches_one_pin_inside_signed_overlap_without_accepting_wrong_pin() {
    let readiness = PeerReadiness::new(1).expect("capacity floor");
    let signed = PeerRouteTarget::for_test(
        "peer-a",
        "10.0.0.1:8443",
        "peer-a.internal",
        vec!["old-pin".to_owned(), "next-pin".to_owned()],
    );
    let observed_old = PeerRouteTarget::for_test(
        "peer-a",
        "10.0.0.1:8443",
        "peer-a.internal",
        vec!["old-pin".to_owned()],
    );
    let observed_wrong = PeerRouteTarget::for_test(
        "peer-a",
        "10.0.0.1:8443",
        "peer-a.internal",
        vec!["unapproved-pin".to_owned()],
    );
    readiness
        .replace_required_routes([signed.clone()])
        .await
        .expect("signed route");
    readiness.set_listener_state(PeerListenerState::Bound);
    readiness.set_available_capacity(1).await;
    readiness
        .record_probe(&signed, PeerProbeState::Reachable)
        .await
        .expect("signed route probe");
    assert!(readiness.is_ready());

    readiness.mark_route_unreachable(&observed_wrong).await;
    assert!(readiness.is_ready(), "wrong pin must not mark the route");
    readiness.mark_route_unreachable(&observed_old).await;
    assert!(
        !readiness.is_ready(),
        "overlap binding must mark route loss"
    );
}

/// Fill the owner's queue without letting the owner run: each change is
/// queued on its first poll, and nothing here yields to the runtime.
macro_rules! fill_owner_queue {
    ($readiness:expr) => {{
        let mut queued = Vec::new();
        for _ in 0..ROUTE_TABLE_QUEUE {
            let mut change = Box::pin($readiness.set_available_capacity(1));
            assert!(futures_util::poll!(change.as_mut()).is_pending());
            queued.push(change);
        }
        queued
    }};
}

/// A node lookup would find only the first endpoint and miss the mark
/// on the other. Scanning the installed routes grants no route identity.
#[tokio::test]
async fn recovery_scan_checks_each_endpoint_and_pending_withdrawals() {
    let readiness = PeerReadiness::new(1).expect("capacity").tolerating(1);
    readiness.set_listener_state(PeerListenerState::Bound);
    let first = target("peer", "a");
    let mut second = first.clone();
    second.peer_endpoint = "10.0.0.4:8444".to_owned();
    readiness
        .replace_required_routes([first.clone(), second.clone()])
        .await
        .expect("routes");
    for route in [&first, &second] {
        readiness
            .record_probe(route, PeerProbeState::Reachable)
            .await
            .expect("probe");
    }
    assert!(
        readiness.route_readiness(first.node_id()).is_none(),
        "ambiguous identity"
    );
    assert!(!readiness.lost_a_way_lately());
    let queued = fill_owner_queue!(readiness);
    assert_eq!(readiness.issue_unreachable_mark(&second), Some(true));
    assert!(readiness.lost_a_way_lately(), "second route is lost");
    assert_eq!(readiness.route_refusal(&first), None);
    assert_eq!(readiness.route_refusal(&second), Some(RouteRefusal::Gone));
    {
        let mut withdraw = Box::pin(readiness.withdraw_trust());
        assert!(futures_util::poll!(withdraw.as_mut()).is_pending());
    }
    assert!(
        !readiness.lost_a_way_lately(),
        "trust withdrawal applies immediately"
    );
    for change in queued {
        change.await;
    }
    assert!(!readiness.lost_a_way_lately());
}

#[tokio::test]
async fn recovery_scan_obeys_listener_tolerance_and_exact_expiry() {
    let ttl = Duration::from_secs(2);
    for tolerated in [0, 1] {
        let (readiness, _, peer) = ready_with_two_routes_tolerating(ttl, tolerated).await;
        assert!(readiness.mark_route_unreachable(&peer).await);
        assert_eq!(readiness.lost_a_way_lately(), tolerated == 1);
        if tolerated == 1 {
            assert_eq!(readiness.way_to(peer.node_id()), WayTo::LostLately);
            let table = readiness.current_table();
            let mut route = table.routes[&peer.key()].clone();
            let answered = route.answered.expect("answered");
            let expires = answered + WAY_LOST_LATELY;
            assert_eq!(
                table.way_at(&route, expires - Duration::from_nanos(1)),
                WayTo::LostLately
            );
            assert_eq!(table.way_at(&route, expires), WayTo::Lost);
            route.state = PeerProbeState::Absent;
            route.last_absence = Some(answered);
            assert_eq!(table.way_at(&route, answered + ttl), WayTo::Gone);
            assert_eq!(
                table.way_at(&route, answered + ttl + Duration::from_nanos(1)),
                WayTo::LostLately
            );
        }
        readiness.begin_ordered_stop();
        assert!(!readiness.lost_a_way_lately());
    }
}

/// The reviewed interleaving: the owner's queue is full, a failed open
/// marks its route, and the caller is cancelled while it waits for
/// room.  The mark must stand at once and after the queue drains.
#[tokio::test]
async fn a_mark_cancelled_behind_a_full_queue_still_withdraws_the_route() {
    let (readiness, route) = ready_with_one_route(true).await;
    let queued = fill_owner_queue!(readiness);
    {
        let mut mark = Box::pin(readiness.mark_route_unreachable(&route));
        assert!(
            futures_util::poll!(mark.as_mut()).is_pending(),
            "control: the mark is waiting for room in the full queue"
        );
        // The caller's request future is cancelled here.
    }
    assert!(
        !readiness.is_ready(),
        "a cancelled mark behind a full queue left the route ready"
    );
    assert_eq!(
        readiness
            .route_readiness("relay-a")
            .map(|route| route.state),
        Some(PeerProbeState::Unreachable)
    );
    assert_eq!(readiness.snapshot().reachable_routes, 0);
    for change in queued {
        change.await;
    }
    assert!(
        !readiness.is_ready(),
        "the queued changes issued before the mark erased it"
    );
    assert_eq!(readiness.snapshot().reachable_routes, 0);
    // A probe issued after the mark recovers the route as before.
    let revision = readiness.current_revision();
    assert!(
        readiness
            .record_probe_proven_at(revision, &route, "aa")
            .await
            .expect("fresh probe")
    );
    assert!(readiness.is_ready());
}

/// Task row E1-39: a relay stopping in order is unready, exactly as a
/// draining one is, and still answers an approved peer's probe; a plain
/// drain (a planned listener drain, a dropped relay) refuses probes as
/// before.  Trust is unchanged by either: an unapproved key is refused,
/// and a trust withdrawal still closes probe admission.
#[tokio::test]
async fn e1_39_an_ordered_stop_is_unready_and_still_answers_approved_probes() {
    let (draining, _) = ready_with_one_route(true).await;
    draining.set_listener_state(PeerListenerState::Draining);
    assert!(!draining.is_ready());
    assert!(
        !draining.accepts_probe("relay-a", "aa"),
        "a plain drain answered a probe"
    );

    let (stopping, _) = ready_with_one_route(true).await;
    assert!(stopping.is_ready(), "control: ready before the stop");
    stopping.begin_ordered_stop();
    assert_eq!(stopping.snapshot().listener, PeerListenerState::Draining);
    assert!(!stopping.is_ready(), "a stopping relay stayed ready");
    assert!(
        stopping.accepts_probe("relay-a", "aa"),
        "a relay stopping in order refused an approved peer's probe"
    );
    assert!(!stopping.accepts_probe("relay-a", "unapproved"));
    assert!(!stopping.accepts_probe("relay-b", "aa"));
    stopping.withdraw_trust().await;
    assert!(
        !stopping.accepts_probe("relay-a", "aa"),
        "an ordered stop answered a probe after its trust was withdrawn"
    );
}

/// Task row M6-C278 item 13: the combined trust withdrawal is one step.
/// Cancelled at its first await, it has already withdrawn both the
/// capacity evidence and the approved route and pin set.
#[tokio::test]
async fn a_cancelled_trust_withdrawal_leaves_neither_half_behind() {
    let (readiness, _) = ready_with_one_route(true).await;
    assert!(readiness.accepts_probe("relay-a", "aa"));
    let queued = fill_owner_queue!(readiness);
    drop({
        let mut withdraw = Box::pin(readiness.withdraw_trust());
        assert!(futures_util::poll!(withdraw.as_mut()).is_pending());
        withdraw
    });
    assert!(!readiness.is_ready(), "capacity withdrawal was lost");
    assert!(
        !readiness.accepts_probe("relay-a", "aa"),
        "a cancelled trust withdrawal left the route and pin set installed"
    );
    for change in queued {
        change.await;
    }
    assert!(!readiness.is_ready());
    assert!(!readiness.accepts_probe("relay-a", "aa"));
    let snapshot = readiness.snapshot();
    assert_eq!(snapshot.required_routes, 0);
    assert_eq!(snapshot.available_capacity, None);
}

/// Every other withdrawal survives the same cancellation: capacity,
/// the probe reset, and the trust (empty route set) withdrawal.
#[tokio::test]
async fn withdrawals_cancelled_behind_a_full_queue_still_withdraw() {
    let (readiness, _) = ready_with_one_route(true).await;
    let queued = fill_owner_queue!(readiness);
    drop({
        let mut clear = Box::pin(readiness.clear_available_capacity());
        assert!(futures_util::poll!(clear.as_mut()).is_pending());
        clear
    });
    assert!(!readiness.is_ready(), "capacity withdrawal was lost");
    for change in queued {
        change.await;
    }
    assert!(
        !readiness.is_ready(),
        "an older capacity observation erased a newer withdrawal"
    );
    assert_eq!(readiness.snapshot().available_capacity, None);

    let (readiness, _) = ready_with_one_route(true).await;
    let before = readiness.current_revision();
    let queued = fill_owner_queue!(readiness);
    drop({
        let mut reset = Box::pin(readiness.reset_route_probes());
        assert!(futures_util::poll!(reset.as_mut()).is_pending());
        reset
    });
    assert!(!readiness.is_ready(), "probe reset was lost");
    assert!(readiness.current_revision() > before);
    for change in queued {
        change.await;
    }
    assert!(!readiness.is_ready());
    assert!(!route_carries_proof(&readiness));

    let (readiness, _) = ready_with_one_route(true).await;
    assert!(readiness.accepts_probe("relay-a", "aa"));
    let queued = fill_owner_queue!(readiness);
    drop({
        let mut withdraw = Box::pin(readiness.replace_required_routes([]));
        assert!(futures_util::poll!(withdraw.as_mut()).is_pending());
        withdraw
    });
    assert!(
        !readiness.accepts_probe("relay-a", "aa"),
        "trust withdrawal was lost"
    );
    for change in queued {
        change.await;
    }
    assert!(!readiness.accepts_probe("relay-a", "aa"));
    assert_eq!(readiness.snapshot().required_routes, 0);
}

/// A success issued before a mark cannot clear it, and a mark issued
/// before a success cannot erase it, whatever order the owner gets to
/// them in.
#[tokio::test]
async fn marks_and_probes_keep_their_issue_order() {
    let (readiness, route) = ready_with_one_route(true).await;
    let revision = readiness.current_revision();
    let mut older_probe = Box::pin(readiness.record_probe_proven_at(revision, &route, "aa"));
    assert!(futures_util::poll!(older_probe.as_mut()).is_pending());
    readiness.mark_route_unreachable(&route).await;
    assert!(
        !older_probe.await.expect("older probe is handled"),
        "a success issued before the mark was published over it"
    );
    assert!(!readiness.is_ready());

    let mut older_mark = Box::pin(readiness.mark_route_unreachable(&route));
    assert!(futures_util::poll!(older_mark.as_mut()).is_pending());
    assert!(
        readiness
            .record_probe_proven_at(revision, &route, "aa")
            .await
            .expect("newer probe")
    );
    older_mark.await;
    assert!(
        readiness.is_ready(),
        "a mark issued before the success erased it"
    );
}

// ---- E1-33: a departure marker excuses on the pass that reads it ----

/// The route table's side of the decision table.  A departure marker
/// excuses at once only when it names the boot whose beacon this table
/// recorded while the route answered; a marker from any other boot, or
/// with no boot recorded, counts as one plain absence pass.  Plain
/// absence still needs every confirmation, and any other outcome ends
/// either.
#[tokio::test]
async fn e1_33_a_departure_excuses_at_once_only_for_the_boot_last_seen() {
    let (readiness, alive, dead) = ready_with_two_routes(Duration::from_secs(60)).await;
    let revision = readiness
        .replace_required_routes_with_revision([alive.clone(), dead.clone()])
        .await
        .expect("pass revision");
    readiness
        .record_probe_at(revision, &alive, PeerProbeState::Reachable)
        .await
        .expect("live probe");
    let restart = |readiness: &PeerReadiness| {
        let readiness = readiness.clone();
        let dead = dead.clone();
        async move {
            readiness
                .record_probe_at(revision, &dead, PeerProbeState::Unreachable)
                .await
                .unwrap();
        }
    };
    // No boot was ever recorded for the route: a marker is plain absence.
    assert!(
        readiness
            .record_departure_at(revision, &dead, "boot-1")
            .await
            .unwrap()
    );
    assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Unreachable);
    assert!(
        !readiness.is_ready(),
        "a marker from a boot never seen excused the peer on one pass"
    );
    assert!(!readiness.route_excused_by_departure(&dead));
    restart(&readiness).await;
    // The boot this relay saw running is boot-2; boot-1's marker is an
    // earlier boot's and proves nothing about boot-2.
    assert!(
        readiness
            .record_beacon_boot_at(revision, &dead, "boot-2")
            .await
            .unwrap()
    );
    readiness
        .record_departure_at(revision, &dead, "boot-1")
        .await
        .unwrap();
    assert!(
        !readiness.is_ready(),
        "an earlier boot's marker excused the boot last seen"
    );
    restart(&readiness).await;
    // An empty marker boot never matches.
    readiness
        .record_departure_at(revision, &dead, "")
        .await
        .unwrap();
    assert!(!readiness.is_ready());
    restart(&readiness).await;
    // No marker: one pass is not enough.
    assert!(readiness.record_absence_at(revision, &dead).await.unwrap());
    assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Unreachable);
    assert!(!readiness.is_ready(), "one unmarked pass excused the peer");
    restart(&readiness).await;
    // boot-2's own marker: excused on this pass.
    assert!(
        readiness
            .record_departure_at(revision, &dead, "boot-2")
            .await
            .unwrap()
    );
    assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Absent);
    assert!(readiness.is_ready(), "a departure did not excuse at once");
    assert!(readiness.route_excused_by_departure(&dead));
    let snapshot = readiness.snapshot();
    assert_eq!(snapshot.excused_routes, 1);
    assert_eq!(snapshot.excused_by_departure_routes, 1);
    assert_eq!(snapshot.reachable_routes, 1);
    // The marker lapses; plain absence keeps the same run excused.
    assert!(readiness.record_absence_at(revision, &dead).await.unwrap());
    assert_eq!(readiness.snapshot().excused_by_departure_routes, 1);
    assert!(readiness.is_ready());
    // A live beacon (recorded as the plain failure) ends the excuse, and
    // the next excuse by confirmations is not counted as a departure.
    restart(&readiness).await;
    assert!(!readiness.is_ready(), "a live beacon left the peer excused");
    assert_eq!(readiness.snapshot().excused_by_departure_routes, 0);
    // A mismatching marker counts as one confirmation, no more.
    readiness
        .record_departure_at(revision, &dead, "boot-9")
        .await
        .unwrap();
    assert!(!readiness.is_ready());
    readiness.record_absence_at(revision, &dead).await.unwrap();
    let snapshot = readiness.snapshot();
    assert_eq!(snapshot.excused_routes, 1);
    assert_eq!(snapshot.excused_by_departure_routes, 0);
    // A stale revision's departure or boot record is ignored.
    let (stale, alive, dead) = ready_with_two_routes(Duration::from_secs(60)).await;
    let old = stale.current_revision();
    stale
        .replace_required_routes_with_revision([alive, target("peer-bb", "c")])
        .await
        .expect("pin change");
    assert!(
        !stale
            .record_beacon_boot_at(old, &dead, "boot-2")
            .await
            .unwrap_or(false)
    );
    assert!(
        !stale
            .record_departure_at(old, &dead, "boot-2")
            .await
            .unwrap_or(false)
    );
    assert_ne!(state_of(&stale, "peer-bb"), PeerProbeState::Absent);
}

// ---- E1-14: a peer that shared evidence says is gone is excused ----

/// A relay with two required routes, both proven reachable.
async fn ready_with_two_routes(
    probe_ttl: Duration,
) -> (PeerReadiness, PeerRouteTarget, PeerRouteTarget) {
    ready_with_two_routes_tolerating(probe_ttl, 0).await
}

async fn ready_with_two_routes_tolerating(
    probe_ttl: Duration,
    tolerated: usize,
) -> (PeerReadiness, PeerRouteTarget, PeerRouteTarget) {
    let readiness = PeerReadiness::new_with_probe_ttl(1, probe_ttl)
        .expect("capacity floor")
        .tolerating(tolerated);
    prove_two_routes(readiness).await
}

async fn prove_two_routes(
    readiness: PeerReadiness,
) -> (PeerReadiness, PeerRouteTarget, PeerRouteTarget) {
    readiness.set_listener_state(PeerListenerState::Bound);
    readiness.set_available_capacity(1).await;
    let alive = target("peer-a", "a");
    let dead = target("peer-bb", "b");
    let revision = readiness
        .replace_required_routes_with_revision([alive.clone(), dead.clone()])
        .await
        .expect("route set");
    for route in [&alive, &dead] {
        readiness
            .record_probe_at(revision, route, PeerProbeState::Reachable)
            .await
            .expect("probe");
    }
    assert!(readiness.is_ready(), "control: ready with both reachable");
    assert_eq!(readiness.snapshot().excused_routes, 0);
    (readiness, alive, dead)
}

/// **M7-C225.** With a tolerance, one unreachable peer leaves the relay
/// ready and is itself refused at once; without one, neither holds.
#[tokio::test]
async fn a_tolerated_unreachable_peer_costs_only_its_own_devices() {
    for tolerated in [0, 1] {
        let (readiness, alive, dead) =
            ready_with_two_routes_tolerating(DEFAULT_PEER_PROBE_TTL, tolerated).await;
        readiness.mark_route_unreachable(&dead).await;
        assert_eq!(readiness.is_ready(), tolerated == 1);
        let gone = (tolerated == 1).then_some(RouteRefusal::Gone);
        assert_eq!(readiness.route_refusal(&dead), gone);
        assert_eq!(readiness.route_refusal(&alive), None);

        // Reached again: nothing is refused.
        let revision = readiness.current_revision();
        readiness
            .record_probe_at(revision, &dead, PeerProbeState::Reachable)
            .await
            .expect("probe");
        assert!(readiness.is_ready() && readiness.route_refusal(&dead).is_none());

        // A relay that reaches fewer peers than it misses is the one cut
        // off, whatever it tolerates.
        for route in [&alive, &dead] {
            readiness.mark_route_unreachable(route).await;
        }
        assert!(!readiness.is_ready());
    }
}

/// **M7-C243.** Of two relays, the one that is left serves on, also when
/// a third one is excused, unless nothing is tolerated.
#[tokio::test]
async fn the_last_of_two_relays_serves_on() {
    for tolerated in [0, 1] {
        let readiness = PeerReadiness::new_with_probe_ttl(1, DEFAULT_PEER_PROBE_TTL)
            .expect("capacity floor")
            .tolerating(tolerated);
        readiness.set_listener_state(PeerListenerState::Bound);
        readiness.set_available_capacity(1).await;
        let other = target("peer-a", "a");
        let revision = readiness
            .replace_required_routes_with_revision([other.clone()])
            .await
            .expect("route set");
        assert!(!readiness.is_ready(), "not tried yet");
        readiness
            .record_probe_at(revision, &other, PeerProbeState::Reachable)
            .await
            .expect("probe");
        readiness.mark_route_unreachable(&other).await;
        assert_eq!(readiness.is_ready(), tolerated == 1);

        let (readiness, alive, dead) =
            ready_with_two_routes_tolerating(DEFAULT_PEER_PROBE_TTL, tolerated).await;
        for _ in 0..ABSENT_PEER_CONFIRMATIONS {
            pass_with_absent_beacon(&readiness, &alive, &dead).await;
        }
        assert_eq!(readiness.snapshot().excused_routes, 1);
        readiness.mark_route_unreachable(&alive).await;
        assert_eq!(readiness.is_ready(), tolerated == 1);
    }
}

/// **M7-C225.** A relay that starts is ready only once it tried every
/// peer.  One that serves already refuses requests for a newcomer until
/// it reached that one (M7-C243).
#[tokio::test]
async fn a_relay_that_starts_tries_every_peer_before_it_is_ready() {
    let readiness = PeerReadiness::new_with_probe_ttl(1, DEFAULT_PEER_PROBE_TTL)
        .expect("capacity floor")
        .tolerating(1);
    readiness.set_listener_state(PeerListenerState::Bound);
    readiness.set_available_capacity(1).await;
    let (alive, dead) = (target("peer-a", "a"), target("peer-bb", "b"));
    let revision = readiness
        .replace_required_routes_with_revision([alive.clone(), dead.clone()])
        .await
        .expect("route set");
    assert!(!readiness.is_ready(), "nobody was tried");
    readiness
        .record_probe_at(revision, &alive, PeerProbeState::Reachable)
        .await
        .expect("probe");
    assert!(!readiness.is_ready(), "one is untried");
    readiness
        .record_probe_at(revision, &dead, PeerProbeState::Unreachable)
        .await
        .expect("probe");
    assert!(readiness.is_ready(), "tried, and one of two is missing");

    let (readiness, alive, other) =
        ready_with_two_routes_tolerating(DEFAULT_PEER_PROBE_TTL, 1).await;
    let newcomer = target("peer-ccc", "c");
    readiness
        .replace_required_routes([alive, other, newcomer.clone()])
        .await
        .expect("route set");
    assert!(readiness.is_ready());
    assert_eq!(readiness.route_refusal(&newcomer), Some(RouteRefusal::Gone));
}

/// **M7-C225.** A full link stops requests to that peer alone where
/// unreachable peers are tolerated, and the whole relay where they are not.
/// It is no missing peer: any number of them may be full.
#[tokio::test]
async fn a_full_link_costs_only_the_requests_for_that_peer() {
    for tolerated in [0, 1] {
        let (readiness, first, second) =
            ready_with_two_routes_tolerating(DEFAULT_PEER_PROBE_TTL, tolerated).await;
        let revision = readiness.current_revision();
        for full in [&first, &second] {
            readiness
                .record_probe_at(revision, full, PeerProbeState::CapacityExhausted)
                .await
                .expect("probe");
            let refusal = (tolerated == 1).then_some(RouteRefusal::Full);
            assert_eq!(readiness.route_refusal(full), refusal);
            assert_eq!(readiness.is_ready(), tolerated == 1);
        }
        // The full one shows that this relay is not the one cut off.
        readiness.mark_route_unreachable(&second).await;
        assert_eq!(readiness.is_ready(), tolerated == 1);
    }
}

/// **M7-C225.** A peer that still gets requests is never tolerated.
#[tokio::test]
async fn an_old_proof_is_never_tolerated() {
    let ttl = Duration::from_millis(40);
    let (readiness, alive, old) = ready_with_two_routes_tolerating(ttl, 1).await;
    tokio::time::sleep(ttl).await;
    let revision = readiness.current_revision();
    readiness
        .record_probe_at(revision, &alive, PeerProbeState::Reachable)
        .await
        .expect("probe");
    assert!(readiness.route_refusal(&old).is_none() && !readiness.is_ready());
    // Nor is an old look at a full link.
    for route in [&alive, &old] {
        readiness
            .record_probe_at(revision, route, PeerProbeState::CapacityExhausted)
            .await
            .expect("probe");
    }
    tokio::time::sleep(2 * ttl).await;
    assert!(!readiness.is_ready());
}

fn state_of(readiness: &PeerReadiness, node_id: &str) -> PeerProbeState {
    readiness
        .route_readiness(node_id)
        .map(|route| route.state)
        .expect("route state")
}

/// One refresh pass as the runtime performs it: a fresh revision, the
/// live peer proven again, and `dead` recorded by `record`.
async fn pass_with_absent_beacon(
    readiness: &PeerReadiness,
    alive: &PeerRouteTarget,
    dead: &PeerRouteTarget,
) {
    let revision = readiness
        .replace_required_routes_with_revision([alive.clone(), dead.clone()])
        .await
        .expect("pass revision");
    readiness
        .record_probe_at(revision, alive, PeerProbeState::Reachable)
        .await
        .expect("live probe");
    assert!(
        readiness
            .record_absence_at(revision, dead)
            .await
            .expect("absence"),
        "control: the absence observation was published"
    );
}

async fn pass_with_probe(
    readiness: &PeerReadiness,
    alive: &PeerRouteTarget,
    dead: &PeerRouteTarget,
    probe: PeerProbeState,
) {
    let revision = readiness
        .replace_required_routes_with_revision([alive.clone(), dead.clone()])
        .await
        .expect("pass revision");
    readiness
        .record_probe_at(revision, alive, PeerProbeState::Reachable)
        .await
        .expect("live probe");
    readiness
        .record_probe_at(revision, dead, probe)
        .await
        .expect("dead probe");
}

/// One confirmation is never enough; the second consecutive one excuses
/// the route, and the relay is ready again with the peer still gone.
#[tokio::test]
async fn e1_14_one_absent_confirmation_is_not_enough_and_two_excuse_the_route() {
    let (readiness, alive, dead) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
    // The dead peer's probe fails with its beacon still present.
    pass_with_probe(&readiness, &alive, &dead, PeerProbeState::Unreachable).await;
    assert!(!readiness.is_ready(), "control: an unreachable route gates");

    pass_with_absent_beacon(&readiness, &alive, &dead).await;
    assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Unreachable);
    assert!(
        !readiness.is_ready(),
        "a single absent-beacon pass excused the peer"
    );
    assert_eq!(readiness.snapshot().excused_routes, 0);

    pass_with_absent_beacon(&readiness, &alive, &dead).await;
    assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Absent);
    assert!(
        readiness.is_ready(),
        "two consecutive absent-beacon passes did not excuse the peer"
    );
    let snapshot = readiness.snapshot();
    assert_eq!(snapshot.required_routes, 2);
    assert_eq!(
        snapshot.reachable_routes, 1,
        "an absent route is not reachable"
    );
    assert_eq!(snapshot.capacity_ready_routes, 1, "nor capacity-ready");
    assert_eq!(snapshot.excused_routes, 1);
    assert!(!route_carries_any_proof(&readiness, "peer-bb"));
    // A third pass keeps it excused and refreshes the observation.
    pass_with_absent_beacon(&readiness, &alive, &dead).await;
    assert!(readiness.is_ready());
}

fn route_carries_any_proof(readiness: &PeerReadiness, node_id: &str) -> bool {
    readiness
        .current_table()
        .routes
        .values()
        .filter(|route| route.target.node_id() == node_id)
        .any(|route| {
            route.proven_spki.is_some()
                || route.last_probe.is_some()
                || route.available_capacity.is_some()
        })
}

/// The two confirmations must be consecutive: a present beacon or a
/// failed read between them (both arrive as a plain unreachable result)
/// restarts the count.
#[tokio::test]
async fn e1_14_a_present_beacon_or_failed_read_restarts_the_confirmations() {
    let (readiness, alive, dead) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
    pass_with_absent_beacon(&readiness, &alive, &dead).await;
    // Beacon present, or the beacon read failed: not excused, count reset.
    pass_with_probe(&readiness, &alive, &dead, PeerProbeState::Unreachable).await;
    assert!(!readiness.is_ready());
    pass_with_absent_beacon(&readiness, &alive, &dead).await;
    assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Unreachable);
    assert!(
        !readiness.is_ready(),
        "non-consecutive absent passes excused the peer"
    );
    // Any number of passes with the beacon present never excuses.
    for _ in 0..4 {
        pass_with_probe(&readiness, &alive, &dead, PeerProbeState::Unreachable).await;
        assert!(!readiness.is_ready(), "a live beacon excused the peer");
        assert_eq!(readiness.snapshot().excused_routes, 0);
    }
}

/// A beacon that reappears while the probe still fails withdraws the
/// excuse at once: the peer is alive, so the fault is here or on the path.
#[tokio::test]
async fn e1_14_a_reappearing_beacon_withdraws_the_excuse_at_once() {
    let (readiness, alive, dead) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
    pass_with_absent_beacon(&readiness, &alive, &dead).await;
    pass_with_absent_beacon(&readiness, &alive, &dead).await;
    assert!(readiness.is_ready(), "control: excused");

    pass_with_probe(&readiness, &alive, &dead, PeerProbeState::Unreachable).await;
    assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Unreachable);
    assert!(
        !readiness.is_ready(),
        "a present beacon left an unreachable peer excused"
    );
    // And the excuse needs two fresh confirmations again.
    pass_with_absent_beacon(&readiness, &alive, &dead).await;
    assert!(!readiness.is_ready());
    pass_with_absent_beacon(&readiness, &alive, &dead).await;
    assert!(readiness.is_ready());
}

/// A successful probe makes an excused route reachable again in the
/// ordinary way, with its proof.
#[tokio::test]
async fn e1_14_a_successful_probe_restores_an_absent_route_to_reachable() {
    let (readiness, alive, dead) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
    pass_with_absent_beacon(&readiness, &alive, &dead).await;
    pass_with_absent_beacon(&readiness, &alive, &dead).await;
    assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Absent);

    let revision = readiness
        .replace_required_routes_with_revision([alive.clone(), dead.clone()])
        .await
        .expect("pass revision");
    readiness
        .record_probe_at(revision, &alive, PeerProbeState::Reachable)
        .await
        .expect("live probe");
    assert!(
        readiness
            .record_probe_proven_at(revision, &dead, "b")
            .await
            .expect("returned peer probe")
    );
    assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Reachable);
    assert!(readiness.is_ready());
    let snapshot = readiness.snapshot();
    assert_eq!(snapshot.reachable_routes, 2);
    assert_eq!(snapshot.excused_routes, 0);
    // If it fails again the confirmations start from zero.
    pass_with_absent_beacon(&readiness, &alive, &dead).await;
    assert!(!readiness.is_ready());
}

/// A stale absence observation withdraws readiness at read time, with no
/// owner-task tick, exactly as a stale probe does.
#[tokio::test]
async fn e1_14_a_stale_absence_withdraws_readiness_without_a_tick() {
    // The bound is wide so the "still inside" control has 1.7 s of slack
    // on a slow runner (a 250 ms bound with a 120 ms sleep failed on a
    // hosted macOS job); the lapse itself needs no slack.
    let (readiness, alive, dead) = ready_with_two_routes(Duration::from_secs(2)).await;
    pass_with_absent_beacon(&readiness, &alive, &dead).await;
    pass_with_absent_beacon(&readiness, &alive, &dead).await;
    assert!(readiness.is_ready(), "control: excused while fresh");
    std::thread::sleep(Duration::from_millis(300));
    // Keep the live route fresh so only the absence can be what lapses.
    readiness
        .record_probe(&alive, PeerProbeState::Reachable)
        .await
        .expect("live probe stays fresh");
    assert!(readiness.is_ready(), "control: still inside the bound");
    std::thread::sleep(Duration::from_millis(1_900));
    readiness
        .record_probe(&alive, PeerProbeState::Reachable)
        .await
        .expect("live probe stays fresh");
    assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Absent);
    assert!(
        !readiness.is_ready(),
        "a stale absence observation kept the relay ready"
    );
    assert_eq!(
        readiness.snapshot().excused_routes,
        0,
        "a stale absence is not counted as excused"
    );
}

/// Capacity exhaustion and a pending probe are never excused, whatever
/// came before: they are recorded as probe results and restart the count.
#[tokio::test]
async fn e1_14_capacity_exhaustion_and_pending_are_never_excused() {
    let (readiness, alive, dead) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
    pass_with_absent_beacon(&readiness, &alive, &dead).await;
    pass_with_probe(&readiness, &alive, &dead, PeerProbeState::CapacityExhausted).await;
    assert_eq!(
        state_of(&readiness, "peer-bb"),
        PeerProbeState::CapacityExhausted
    );
    assert!(!readiness.is_ready());
    pass_with_absent_beacon(&readiness, &alive, &dead).await;
    assert!(
        !readiness.is_ready(),
        "capacity exhaustion did not restart the confirmations"
    );

    // A route-capacity failure on an excused route ends the excuse.
    pass_with_absent_beacon(&readiness, &alive, &dead).await;
    assert!(readiness.is_ready(), "control: excused");
    readiness
        .set_route_capacity(&dead, 0)
        .await
        .expect("route capacity");
    assert_eq!(
        state_of(&readiness, "peer-bb"),
        PeerProbeState::CapacityExhausted
    );
    assert!(!readiness.is_ready());

    // A probe reset (this relay's own prerequisites were lost) returns an
    // excused route to pending and forgets every confirmation.
    pass_with_absent_beacon(&readiness, &alive, &dead).await;
    pass_with_absent_beacon(&readiness, &alive, &dead).await;
    assert!(readiness.is_ready(), "control: excused");
    readiness.reset_route_probes().await;
    assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Pending);
    assert!(!readiness.is_ready());
    readiness.set_available_capacity(1).await;
    pass_with_absent_beacon(&readiness, &alive, &dead).await;
    assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Unreachable);
    assert!(
        !readiness.is_ready(),
        "a probe reset kept an earlier absence confirmation"
    );

    // A caller cannot name `Absent` as a probe result to skip the count.
    let (readiness, _alive, dead) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
    readiness
        .record_probe(&dead, PeerProbeState::Absent)
        .await
        .expect("probe");
    assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Unreachable);
    assert!(!readiness.is_ready());
}

/// The excuse never replaces this relay's own prerequisites: listener,
/// its own capacity floor, an installed route set and every other route.
#[tokio::test]
async fn e1_14_an_excused_route_does_not_replace_local_prerequisites() {
    let (readiness, alive, dead) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
    pass_with_absent_beacon(&readiness, &alive, &dead).await;
    pass_with_absent_beacon(&readiness, &alive, &dead).await;
    assert!(readiness.is_ready(), "control: excused");

    readiness.set_listener_state(PeerListenerState::Draining);
    assert!(!readiness.is_ready(), "a draining listener stayed ready");
    readiness.set_listener_state(PeerListenerState::Bound);
    assert!(readiness.is_ready());

    readiness.clear_available_capacity().await;
    assert!(!readiness.is_ready(), "no local capacity stayed ready");
    readiness.set_available_capacity(1).await;
    assert!(readiness.is_ready());

    // The other route failing is not excused by this one.
    readiness.mark_route_unreachable(&alive).await;
    assert!(
        !readiness.is_ready(),
        "an unrelated failed route was excused"
    );

    // An absent peer is not an approved-probe exemption either: the pin
    // set is untouched, so its certificate is still what admits a probe.
    assert!(readiness.accepts_probe("peer-bb", "b"));
    assert!(!readiness.accepts_probe("peer-bb", "unapproved"));
}

/// A failed open toward an excused peer is what its absence predicts.  It
/// neither ends the excuse nor gives the route any proof, in either order
/// of issue, and the withdrawal bookkeeping stays consistent.
fn begin_look(readiness: &PeerReadiness, route: &PeerRouteTarget) -> DepartureLook {
    readiness
        .begin_departure_look(route)
        .expect("no look is under way")
}

/// Whether a marker that `look` reads now could still excuse the route.
fn still_withdrawn(readiness: &PeerReadiness, look: &DepartureLook) -> bool {
    let table = readiness.current_table();
    table
        .routes
        .get(&look.target.key())
        .is_some_and(|required| {
            required.heard == look.heard && required.state == PeerProbeState::Unreachable
        })
}

/// MPATH-07: what a failed request read about its peer is older than what
/// a pass has found since, as when the peer restarts meanwhile.
#[tokio::test]
async fn mpath07_a_marker_read_before_the_peer_came_back_changes_nothing() {
    let (readiness, _alive, peer) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
    let revision = readiness.current_revision();
    readiness
        .record_beacon_boot_at(revision, &peer, "boot-1")
        .await
        .expect("boot");
    // Reachable: a marker says nothing about it.
    let look = begin_look(&readiness, &peer);
    assert!(!still_withdrawn(&readiness, &look));
    assert!(
        !readiness
            .record_departure_of_withdrawn(&look, "boot-1")
            .await
            .expect("reachable")
    );
    assert!(readiness.is_ready());

    readiness.mark_route_unreachable(&peer).await;
    assert!(still_withdrawn(&readiness, &look));
    // Another boot's marker neither excuses nor counts.
    for _ in 0..3 {
        let excused = readiness.record_departure_of_withdrawn(&look, "boot-0");
        assert!(!excused.await.expect("another boot"));
    }
    assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Unreachable);
    assert!(!readiness.is_ready());

    // The peer is back.  Its answer waits in the owner's queue when the
    // older marker is recorded, and is applied first.
    let mut answer = Box::pin(readiness.record_probe_proven_at(revision, &peer, "b"));
    assert!(futures_util::poll!(answer.as_mut()).is_pending());
    assert!(
        still_withdrawn(&readiness, &look),
        "control: not applied yet"
    );
    let mut older = Box::pin(readiness.record_departure_of_withdrawn(&look, "boot-1"));
    assert!(futures_util::poll!(older.as_mut()).is_pending());
    assert!(answer.await.expect("the peer is back"));
    assert!(!older.await.expect("older than the answer"));
    assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Reachable);
    assert!(readiness.is_ready());

    // Withdrawn again, before a pass has read the new boot: the marker is
    // still older than the answer.
    readiness.mark_route_unreachable(&peer).await;
    assert!(!still_withdrawn(&readiness, &look));
    assert!(
        !readiness
            .record_departure_of_withdrawn(&look, "boot-1")
            .await
            .expect("older than the answer")
    );
    assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Unreachable);
    drop(look);

    // The same with the boot of the new process queued before it.
    let look = begin_look(&readiness, &peer);
    let mut boot = Box::pin(readiness.record_beacon_boot_at(revision, &peer, "boot-2"));
    assert!(futures_util::poll!(boot.as_mut()).is_pending());
    for marker in ["boot-1", "boot-2"] {
        let excused = readiness.record_departure_of_withdrawn(&look, marker);
        assert!(!excused.await.expect("older than the boot"), "{marker}");
    }
    boot.await.expect("boot");
    assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Unreachable);
    drop(look);

    // Then that one stops, and nothing contradicts its marker.
    let look = begin_look(&readiness, &peer);
    assert!(
        readiness
            .record_departure_of_withdrawn(&look, "boot-2")
            .await
            .expect("departed")
    );
    assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Absent);
    assert!(readiness.is_ready());
    assert!(!route_carries_any_proof(&readiness, "peer-bb"));

    // An answer ends the excuse as it does after a pass.
    readiness
        .record_probe_proven_at(revision, &peer, "b")
        .await
        .expect("answered");
    assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Reachable);
    assert!(!readiness.route_excused_by_departure(&peer));
}

/// MPATH-07: a marker read before anything newer was learned about the
/// peer excuses nothing: a reset of all probes, a live beacon beside a
/// failed probe, or a route that left the required set and came back.
#[tokio::test]
async fn mpath07_a_marker_read_before_newer_news_of_the_peer_excuses_nothing() {
    for news in ["none", "reset", "live beacon", "removed", "trust"] {
        let (readiness, alive, peer) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
        let revision = readiness.current_revision();
        let boot = readiness.record_beacon_boot_at(revision, &peer, "boot-1");
        boot.await.expect("boot");
        readiness.mark_route_unreachable(&peer).await;
        let look = begin_look(&readiness, &peer);
        assert!(still_withdrawn(&readiness, &look));

        let both = [alive.clone(), peer.clone()];
        match news {
            "reset" => readiness.reset_route_probes().await,
            "live beacon" => {
                let probe = PeerProbeState::Unreachable;
                let failed = readiness.record_probe_at(revision, &peer, probe).await;
                assert!(failed.expect("failed beside a live beacon"));
            }
            "removed" | "trust" => {
                if news == "trust" {
                    readiness.withdraw_trust().await;
                } else {
                    let one = readiness.replace_required_routes([alive.clone()]);
                    one.await.expect("without the peer");
                }
                let again = readiness.replace_required_routes_with_revision(both);
                let revision = again.await.expect("with the peer");
                // As often as before the look began.
                let answered = readiness.record_probe_proven_at(revision, &peer, "b");
                assert!(answered.await.expect("answered"));
                let boot = readiness.record_beacon_boot_at(revision, &peer, "boot-1");
                boot.await.expect("boot");
            }
            _ => {}
        }
        readiness.mark_route_unreachable(&peer).await;
        let excused = readiness.record_departure_of_withdrawn(&look, "boot-1");
        assert_eq!(excused.await.expect("known"), news == "none", "{news}");
        assert_eq!(
            readiness.route_excused_by_departure(&peer),
            news == "none",
            "{news}"
        );
    }
}

/// MPATH-07: a pass and a failed request can find the same departure
/// together.  The excuse begins once, for whichever comes first.
#[tokio::test]
async fn mpath07_one_departure_found_twice_begins_one_excuse() {
    for request_first in [true, false] {
        let (readiness, _alive, peer) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
        let revision = readiness.current_revision();
        let boot = readiness.record_beacon_boot_at(revision, &peer, "boot-1");
        boot.await.expect("boot");
        readiness.mark_route_unreachable(&peer).await;
        let look = begin_look(&readiness, &peer);

        // Neither is answered before both are queued.
        let departed = ProbeFailure::Departed("boot-1");
        let mut pass = Box::pin(readiness.record_probe_failure(revision, &peer, departed));
        let mut request = Box::pin(readiness.record_departure_of_withdrawn(&look, "boot-1"));
        if request_first {
            assert!(futures_util::poll!(request.as_mut()).is_pending());
            assert!(futures_util::poll!(pass.as_mut()).is_pending());
        } else {
            assert!(futures_util::poll!(pass.as_mut()).is_pending());
            assert!(futures_util::poll!(request.as_mut()).is_pending());
        }
        let by_pass = pass.await.expect("pass");
        let began = AbsenceChange::Began { by_departure: true };
        assert_eq!(by_pass, (!request_first).then_some(began));
        assert_eq!(request.await.expect("request"), request_first);
        assert!(readiness.is_ready());

        // A live beacon ends it, once.
        let live = ProbeFailure::Other(PeerProbeState::Unreachable);
        for ended in [Some(AbsenceChange::Ended), None] {
            let change = readiness.record_probe_failure(revision, &peer, live).await;
            assert_eq!(change.expect("pass"), ended);
        }
        assert!(!readiness.is_ready());
    }
}

/// MPATH-07: a pass that still finds the beacon of a stopping peer makes
/// what a look has read so far too old, and the look reads on: with this
/// relay unready, no request would follow to begin another.
#[tokio::test(start_paused = true)]
async fn mpath07_a_look_reads_on_after_a_pass_found_the_peer_live() {
    use crate::{
        peer_runtime::{PeerRuntimeError, withdraw_failed_route},
        relay_beacon::tests::{SwitchableBeacons, liveness_for},
    };

    let (readiness, _one, peer) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
    let readiness = Arc::new(readiness);
    let revision = readiness.current_revision();
    let boot = readiness.record_beacon_boot_at(revision, &peer, "boot-1");
    boot.await.expect("boot");
    let beacons = SwitchableBeacons::new();
    let ttl = Duration::from_secs(60);
    beacons.publish(peer.node_id(), "boot-1", ttl).await;
    let liveness = liveness_for(&beacons, "survivor");
    let error = PeerRuntimeError::Transport(tunnel_transport::PeerTransportError::Timeout);

    beacons.gate_reads(true);
    withdraw_failed_route(&readiness, Some(&liveness), &peer, &error).await;
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert_eq!(beacons.reads_now_peak_and_all(), (1, 1, 1));
    // The pass read before the stop and is applied after it.
    beacons.depart(peer.node_id(), "boot-1", ttl).await;
    let live = ProbeFailure::Other(PeerProbeState::Unreachable);
    let pass = readiness.record_probe_failure(revision, &peer, live);
    assert_eq!(pass.await.expect("pass"), None);
    beacons.gate_reads(false);
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert!(!readiness.is_ready(), "that read is older than the pass");
    // The second read comes 50 ms after the first.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(readiness.route_excused_by_departure(&peer));
    assert!(readiness.is_ready());
    assert_eq!(beacons.reads_now_peak_and_all(), (0, 1, 2));
    assert_eq!(liveness.diagnostics().peer_departures_observed, 1);
}

/// MPATH-07: while a peer changes its key the signed route names two, and
/// the binding of a request one of them.
#[tokio::test]
async fn mpath07_a_request_that_knows_one_of_two_keys_settles_the_route() {
    let (readiness, alive, old) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
    let mut both = old.clone();
    both.approved_spki_sha256
        .extend(target("peer-bb", "c").approved_spki_sha256);
    both.approved_spki_sha256.sort();
    let revision = readiness
        .replace_required_routes_with_revision([alive, both.clone()])
        .await
        .expect("two keys");
    readiness
        .record_probe_proven_at(revision, &both, "b")
        .await
        .expect("probe");
    readiness
        .record_beacon_boot_at(revision, &both, "boot-1")
        .await
        .expect("boot");
    assert!(readiness.is_ready());

    readiness.mark_route_unreachable(&old).await;
    assert!(!readiness.is_ready());
    let look = begin_look(&readiness, &old);
    assert!(
        readiness
            .record_departure_of_withdrawn(&look, "boot-1")
            .await
            .expect("known by one key")
    );
    assert!(readiness.is_ready());
    assert!(readiness.route_excused_by_departure(&old));
}

/// MPATH-07: many requests that fail together at two peers start one look
/// for each, also when their callers have left, and a look that finds
/// nothing reads six times.
#[tokio::test(start_paused = true)]
async fn mpath07_each_peer_has_one_look_at_a_time_and_few_reads() {
    use crate::{
        peer_runtime::{PeerRuntimeError, withdraw_failed_route},
        relay_beacon::tests::{BeaconFault, SwitchableBeacons, liveness_for},
    };

    let (readiness, one, two) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
    let readiness = Arc::new(readiness);
    let revision = readiness.current_revision();
    let beacons = SwitchableBeacons::new();
    for route in [&one, &two] {
        let boot = format!("{}-boot-1", route.node_id());
        readiness
            .record_beacon_boot_at(revision, route, &boot)
            .await
            .expect("boot");
        beacons
            .publish(route.node_id(), &boot, Duration::from_secs(60))
            .await;
    }
    let liveness = liveness_for(&beacons, "survivor");
    let error = PeerRuntimeError::Transport(tunnel_transport::PeerTransportError::Timeout);
    let fail = |route: PeerRouteTarget| {
        let (readiness, liveness, error) = (&readiness, &liveness, &error);
        async move {
            withdraw_failed_route(readiness, Some(liveness), &route, error).await;
        }
    };

    // Their callers all leave while the withdrawal waits for the owner.
    beacons.gate_reads(true);
    for route in [&one, &two].repeat(50) {
        let mut caller = Box::pin(fail(route.clone()));
        assert!(futures_util::poll!(caller.as_mut()).is_pending());
    }
    assert!(!readiness.is_ready(), "withdrawn before anything waited");
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert_eq!(beacons.reads_now_peak_and_all(), (2, 2, 2));
    // Both stop.  The reads that wait see it.
    for route in [&one, &two] {
        let boot = format!("{}-boot-1", route.node_id());
        beacons
            .depart(route.node_id(), &boot, Duration::from_secs(60))
            .await;
    }
    beacons.gate_reads(false);
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert!(readiness.is_ready(), "both are excused");
    assert_eq!(readiness.snapshot().excused_by_departure_routes, 2);
    assert_eq!(beacons.reads_now_peak_and_all(), (0, 2, 2));

    // They come back, and then one of them fails without a word, for a
    // minute in which a request dials it every 0.6 s.
    for route in [&one, &two] {
        readiness
            .record_probe_at(revision, route, PeerProbeState::Reachable)
            .await
            .expect("back");
        let boot = format!("{}-boot-2", route.node_id());
        beacons
            .publish(route.node_id(), &boot, Duration::from_secs(60))
            .await;
    }
    for fault in [BeaconFault::None, BeaconFault::Fail] {
        beacons.set_reads(fault);
        // The last look has ended, with the pause after it.
        tokio::time::sleep(Duration::from_secs(5)).await;
        let (_, _, before) = beacons.reads_now_peak_and_all();
        for _ in 0..100 {
            fail(one.clone()).await;
            tokio::time::sleep(Duration::from_millis(600)).await;
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
        let (now, peak, after) = beacons.reads_now_peak_and_all();
        // A look and the pause after it take 1.75 s, so every third
        // request begins one.
        assert_eq!((now, peak, after - before), (0, 2, 34 * 6), "{fault:?}");
        assert!(!readiness.is_ready());
    }
}

/// MPATH-07: a look whose read is slow does not stand in the way of the
/// next one, once the peer has answered with a new boot and fails again.
#[tokio::test(start_paused = true)]
async fn mpath07_a_slow_look_does_not_hide_the_stop_of_the_next_boot() {
    use crate::{
        peer_runtime::{PeerRuntimeError, withdraw_failed_route},
        relay_beacon::tests::{SwitchableBeacons, liveness_for},
    };

    let (readiness, _one, peer) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
    let readiness = Arc::new(readiness);
    let revision = readiness.current_revision();
    let beacons = SwitchableBeacons::new();
    let liveness = liveness_for(&beacons, "survivor");
    let error = PeerRuntimeError::Transport(tunnel_transport::PeerTransportError::Timeout);
    let ttl = Duration::from_secs(60);
    let boot = |boot| readiness.record_beacon_boot_at(revision, &peer, boot);
    boot("boot-1").await.expect("boot");

    beacons.gate_reads(true);
    let fail = || withdraw_failed_route(&readiness, Some(&liveness), &peer, &error);
    fail().await;
    fail().await;
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert_eq!(beacons.reads_now_peak_and_all(), (1, 1, 1));

    // The next boot answers, and stops while that read still waits.
    boot("boot-2").await.expect("boot");
    readiness
        .record_probe_proven_at(revision, &peer, "b")
        .await
        .expect("back");
    assert!(readiness.is_ready());
    beacons.publish(peer.node_id(), "boot-2", ttl).await;
    beacons.depart(peer.node_id(), "boot-2", ttl).await;
    for _ in 0..3 {
        fail().await;
    }
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert_eq!(beacons.reads_now_peak_and_all(), (2, 2, 2), "one new look");
    assert!(!readiness.is_ready());

    beacons.gate_reads(false);
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert!(readiness.route_excused_by_departure(&peer));
    assert!(readiness.is_ready());
    // The slow look ended with that read.
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(beacons.reads_now_peak_and_all(), (0, 2, 2));
}

#[tokio::test]
async fn e1_14_marks_and_absence_keep_the_withdrawal_ordering() {
    let (readiness, alive, dead) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
    pass_with_absent_beacon(&readiness, &alive, &dead).await;
    pass_with_absent_beacon(&readiness, &alive, &dead).await;
    assert!(readiness.is_ready(), "control: excused");

    // A mark on the excused route: still absent, still no proof.
    readiness.mark_route_unreachable(&dead).await;
    assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Absent);
    assert!(readiness.is_ready(), "a failed open ended the excuse");
    assert!(!route_carries_any_proof(&readiness, "peer-bb"));
    assert_eq!(readiness.snapshot().reachable_routes, 1);

    // A success issued *before* that mark still cannot publish over it:
    // the mark fences an older reachable result exactly as before.
    let revision = readiness.current_revision();
    let mut older_success = Box::pin(readiness.record_probe_proven_at(revision, &dead, "b"));
    assert!(futures_util::poll!(older_success.as_mut()).is_pending());
    readiness.mark_route_unreachable(&dead).await;
    assert!(
        !older_success.await.expect("older success is handled"),
        "a success issued before a mark was published over it"
    );
    assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Absent);
    assert!(!route_carries_any_proof(&readiness, "peer-bb"));

    // A mark issued before an absence observation does not erase it.
    let (readiness, alive, dead) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
    pass_with_absent_beacon(&readiness, &alive, &dead).await;
    let revision = readiness.current_revision();
    let mut older_mark = Box::pin(readiness.mark_route_unreachable(&dead));
    assert!(futures_util::poll!(older_mark.as_mut()).is_pending());
    assert!(
        readiness
            .record_absence_at(revision, &dead)
            .await
            .expect("absence")
    );
    older_mark.await;
    assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Absent);
    assert!(readiness.is_ready());

    // A mark on a merely unreachable route (one confirmation) keeps it
    // unreachable and keeps the confirmation it already has.
    let (readiness, alive, dead) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
    pass_with_absent_beacon(&readiness, &alive, &dead).await;
    readiness.mark_route_unreachable(&dead).await;
    assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Unreachable);
    assert!(!readiness.is_ready());
    pass_with_absent_beacon(&readiness, &alive, &dead).await;
    assert!(readiness.is_ready());
}

/// Absence is fenced by revision, by the probe reset and by the trust
/// withdrawal exactly as a probe result is, and survives a full queue.
#[tokio::test]
async fn e1_14_absence_is_fenced_by_revision_and_table_withdrawals() {
    let (readiness, alive, dead) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
    pass_with_absent_beacon(&readiness, &alive, &dead).await;
    let stale = readiness.current_revision();
    let current = readiness
        .replace_required_routes_with_revision([alive.clone(), dead.clone()])
        .await
        .expect("newer pass");
    assert!(current > stale);
    assert!(
        !readiness
            .record_absence_at(stale, &dead)
            .await
            .expect("stale absence is handled"),
        "an absence from an older pass was published"
    );
    assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Unreachable);
    assert!(!readiness.is_ready());

    // An absence issued before a probe reset must not undo the reset.
    let mut older_absence = Box::pin(readiness.record_absence_at(current, &dead));
    let queued = fill_owner_queue!(readiness);
    assert!(futures_util::poll!(older_absence.as_mut()).is_pending());
    drop({
        let mut reset = Box::pin(readiness.reset_route_probes());
        assert!(futures_util::poll!(reset.as_mut()).is_pending());
        reset
    });
    for change in queued {
        change.await;
    }
    assert!(
        !older_absence.await.expect("older absence is handled"),
        "an absence issued before a probe reset was published after it"
    );
    assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Pending);
    assert!(!readiness.is_ready());

    // A pin change on an excused route restarts it: an absent route
    // holds no proof that could carry across a changed pin set.
    let (readiness, alive, dead) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
    pass_with_absent_beacon(&readiness, &alive, &dead).await;
    pass_with_absent_beacon(&readiness, &alive, &dead).await;
    assert!(readiness.is_ready(), "control: excused");
    let repinned = target("peer-bb", "c");
    readiness
        .replace_required_routes([alive.clone(), repinned.clone()])
        .await
        .expect("re-pinned route set");
    assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Pending);
    assert!(!readiness.is_ready());

    // The trust withdrawal removes excused routes with every other.
    let (readiness, alive, dead) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
    pass_with_absent_beacon(&readiness, &alive, &dead).await;
    pass_with_absent_beacon(&readiness, &alive, &dead).await;
    readiness
        .replace_required_routes([])
        .await
        .expect("trust withdrawal");
    assert_eq!(readiness.snapshot().required_routes, 0);
    assert_eq!(readiness.snapshot().excused_routes, 0);
    assert!(readiness.route_readiness("peer-bb").is_none());
}

/// Every peer absent leaves a lone survivor ready; nothing about the
/// excuse needs a reachable peer.
#[tokio::test]
async fn e1_14_a_lone_survivor_is_ready_when_every_peer_is_absent() {
    let (readiness, alive, dead) = ready_with_two_routes(DEFAULT_PEER_PROBE_TTL).await;
    for _ in 0..2 {
        let revision = readiness
            .replace_required_routes_with_revision([alive.clone(), dead.clone()])
            .await
            .expect("pass revision");
        for route in [&alive, &dead] {
            readiness
                .record_absence_at(revision, route)
                .await
                .expect("absence");
        }
    }
    assert!(readiness.is_ready());
    let snapshot = readiness.snapshot();
    assert_eq!(snapshot.reachable_routes, 0);
    assert_eq!(snapshot.excused_routes, 2);
}

/// The open path's check is the readiness check: only a fresh `Absent`
/// route that the binding's key belongs to is refused without a dial.
#[tokio::test]
async fn e1_14_only_a_fresh_absent_route_is_refused_without_a_dial() {
    let (readiness, alive, dead) = ready_with_two_routes(Duration::from_secs(1)).await;
    assert!(!readiness.route_excused(&dead), "a reachable route");
    pass_with_absent_beacon(&readiness, &alive, &dead).await;
    assert!(!readiness.route_excused(&dead), "one confirmation");
    pass_with_absent_beacon(&readiness, &alive, &dead).await;
    assert!(readiness.route_excused(&dead), "a fresh absent route");
    assert!(
        !readiness.route_excused(&alive),
        "the other, reachable route"
    );
    // A binding for the same node under a key the signed route does not
    // approve, and an unknown node, are not this route.
    assert!(!readiness.route_excused(&target("peer-bb", "unapproved")));
    assert!(!readiness.route_excused(&target("peer-zz", "b")));
    // The same freshness bound as readiness, measured at this read.
    std::thread::sleep(Duration::from_millis(1_100));
    assert_eq!(state_of(&readiness, "peer-bb"), PeerProbeState::Absent);
    assert!(!readiness.route_excused(&dead), "a stale absence");
    assert!(!readiness.is_ready(), "and readiness agrees");
    // Pending, unreachable and capacity-exhausted routes are dialled.
    for probe in [
        PeerProbeState::Unreachable,
        PeerProbeState::CapacityExhausted,
    ] {
        pass_with_probe(&readiness, &alive, &dead, probe).await;
        assert!(!readiness.route_excused(&dead), "{probe:?}");
    }
    readiness.reset_route_probes().await;
    assert!(!readiness.route_excused(&dead), "pending");
}

/// A join can buy an authenticated call a short wait, never a route or
/// probe. Refreshing membership cannot renew that allowance.
#[tokio::test]
async fn joining_peers_do_not_gain_proof_or_extend_the_wait_on_refresh() {
    let (ready, a, b) = ready_with_two_routes_tolerating(DEFAULT_PEER_PROBE_TTL, 1).await;
    let c = target("peer-ccc", "c");
    let d = target("peer-dddd", "d");
    let routes = [a, b, c.clone(), d];
    ready
        .replace_required_routes(routes.clone())
        .await
        .expect("join");
    assert!(!ready.is_ready());
    assert!(!ready.lost_a_way_lately());
    assert!(ready.can_wait_for_routes());
    assert_eq!(ready.way_to(c.node_id()), WayTo::Lost);
    assert_eq!(ready.route_refusal(&c), Some(RouteRefusal::Gone));
    let joined = ready.current_table().routes[&c.key()]
        .joined
        .expect("new peer");
    ready
        .record_probe(&c, PeerProbeState::Unreachable)
        .await
        .expect("probe failed");
    ready
        .replace_required_routes(routes)
        .await
        .expect("refresh");
    let table = ready.current_table();
    let route = &table.routes[&c.key()];
    assert_eq!(route.joined, Some(joined));
    assert!(route.joining_at(joined));
    assert!(!route.joining_at(joined + WAY_LOST_LATELY));
    ready.reset_route_probes().await;
    assert!(!ready.can_wait_for_routes());
    ready.withdraw_trust().await;
    assert!(!ready.can_wait_for_routes());
}

#[tokio::test]
async fn a_burst_of_joins_has_one_deadline_and_cannot_mask_established_loss() {
    let ready = PeerReadiness::new(1)
        .unwrap()
        .tolerating(1)
        .with_join_grace();
    let (ready, a, b) = prove_two_routes(ready).await;
    let c = target("peer-ccc", "c");
    let d = target("peer-dddd", "d");
    let mut routes = vec![a.clone(), b, c.clone()];
    ready.replace_required_routes(routes.clone()).await.unwrap();
    let JoinGrace::Started(first) = ready.current_table().join_grace else {
        panic!("missing deadline")
    };
    routes.push(d.clone());
    assert!(ready.is_ready_for(&routes));
    ready.replace_required_routes(routes.clone()).await.unwrap();
    ready
        .record_probe(&d, PeerProbeState::Unreachable)
        .await
        .unwrap();
    assert!(ready.is_ready());
    assert_eq!(ready.route_refusal(&d), Some(RouteRefusal::Gone));
    let mut expired = ready.current_table().as_ref().clone();
    assert!(matches!(expired.join_grace,JoinGrace::Started(at) if at == first));
    expired.join_grace = JoinGrace::Started(Instant::now() - WAY_LOST_LATELY);
    expired.replace_routes(routes.clone());
    assert!(!expired.routes_ready());
    ready.set_available_capacity(0).await;
    assert!(!ready.is_ready());
    ready.set_available_capacity(1).await;
    assert!(ready.is_ready());
    ready
        .record_probe(&a, PeerProbeState::Unreachable)
        .await
        .unwrap();
    assert!(!ready.is_ready());
    ready
        .record_probe(&a, PeerProbeState::Reachable)
        .await
        .unwrap();
    assert!(ready.is_ready());
    ready
        .record_probe(&c, PeerProbeState::Reachable)
        .await
        .unwrap();
    ready
        .record_probe(&c, PeerProbeState::Unreachable)
        .await
        .unwrap();
    assert!(!ready.is_ready(), "an answered peer is no longer joining");
}

#[tokio::test]
async fn join_grace_requires_a_proven_table_and_preserved_routes() {
    for tolerance in [0, 1] {
        let ready = PeerReadiness::new(1)
            .unwrap()
            .tolerating(tolerance)
            .with_join_grace();
        let (ready, a, b) = prove_two_routes(ready).await;
        let mut routes = vec![a, b, target("peer-ccc", "c"), target("peer-dddd", "d")];
        ready.replace_required_routes(routes.clone()).await.unwrap();
        assert_eq!(ready.is_ready(), tolerance > 0);
        let mut changed = ready.current_table().as_ref().clone();
        changed.replace_routes(routes[1..].to_vec());
        assert!(!changed.routes_ready());
        routes[0] = target("peer-a", "e");
        assert!(!ready.is_ready_for(&routes));
        ready.reset_route_probes().await;
        assert!(!ready.is_ready());
        assert!(matches!(ready.current_table().join_grace, JoinGrace::Idle));
        ready.withdraw_trust().await;
        assert!(!ready.is_ready());
        let cold = PeerReadiness::new(1)
            .unwrap()
            .tolerating(tolerance)
            .with_join_grace();
        cold.set_listener_state(PeerListenerState::Bound);
        cold.set_available_capacity(1).await;
        cold.replace_required_routes(routes.clone()).await.unwrap();
        for route in &routes[..2] {
            cold.record_probe(route, PeerProbeState::Reachable)
                .await
                .unwrap();
        }
        assert!(!cold.is_ready(), "first probes are mandatory at startup");
    }
}
