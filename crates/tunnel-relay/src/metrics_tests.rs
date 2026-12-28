//! Task row M6-C24: the metrics text carries aggregates and fixed labels only.

use std::collections::BTreeMap;

use uuid::Uuid;

use super::*;
use crate::{
    ConsumerIngressKind, ConsumerWriteScope, ConsumerWriteTimeoutSnapshot, PeerFaultCause,
    PeerFaultEventSnapshot, PeerFaultRole, PeerOpenDiagnosticStage, RelaySessionSnapshot,
    RelaySnapshot, RelayStreamSnapshot,
};

/// Synthetic canary identifiers, one per identifier field the snapshot
/// carries.  None of them may appear in a scrape.
const TENANT: &str = "c24c24c2-0000-4000-8000-00000000a001";
const DEVICE: &str = "c24c24c2-0000-4000-8000-00000000a002";
const SERVICE: &str = "c24c24c2-0000-4000-8000-00000000a003";
const SESSION: &str = "m6c24-canary-session";
const CONNECTION: &str = "m6c24-canary-connection";
const CANDIDATE: &str = "m6c24-canary-candidate";
const OPERATION: &str = "m6c24-canary-operation";
const OWNER_NODE: &str = "m6c24-canary-owner-node";
const REQUEST: &str = "m6c24-canary-request";

fn canary_snapshot() -> RelaySnapshot {
    let stream = RelayStreamSnapshot {
        stream_id: 7,
        operation_id: OPERATION.to_owned(),
        queue_bytes: 11,
        ..RelayStreamSnapshot::default()
    };
    let session = |phase: &str, unknown: Option<&'static str>| RelaySessionSnapshot {
        tenant_id: TENANT.to_owned(),
        device_id: DEVICE.to_owned(),
        session_id: SESSION.to_owned(),
        phase: phase.to_owned(),
        owner_write_unknown: unknown,
        active_connection_id: CONNECTION.to_owned(),
        candidate_connection_id: Some(CANDIDATE.to_owned()),
        sockets: if phase == "active" { 2 } else { 3 },
        attached_sockets: 2,
        queue_bytes: 100,
        replay_bytes: 40,
        streams: vec![stream.clone()],
        ..RelaySessionSnapshot::default()
    };
    let mut snapshot = RelaySnapshot {
        lifetime_application_dispatches: 5,
        control_registration_conflicts: 3,
        http_writer_parks: 11,
        http_writer_reparks: 12,
        http_initial_response_windows: [17, 9, 4, 2],
        http_openings: [8, 24, 21],
        http_open_refusals: [31, 29, 27, 25, 23],
        http_reclamation: [105, 9, 7],
        http_delayed_credit_bytes: [2048, 8192, 512],
        http_cancel_refusals: [8, 7, 6, 5],
        sessions: vec![
            session("active", None),
            session("draining", Some("reply_timeout")),
        ],
        ..RelaySnapshot::default()
    };
    snapshot.consumer_write_diagnostics.timeout_count = 2;
    // Distinct values so a field rendered under the wrong series is caught.
    snapshot.rotation_freeze_hold = crate::RotationFreezeHoldSnapshot {
        held: 35,
        currently_held: 2,
        admitted_after_hold: 17,
        released_on_commit: 13,
        released_on_abort: 3,
        released_on_recovery: 1,
        released_with_deferred_writes: 4,
        refused_after_bound: 5,
        refused_hold_full: 7,
        cancelled: 3,
        released_on_session_loss: 2,
        refused_on_revocation: 6,
        max_hold_wait_ms: 1_234,
    };
    snapshot.warm_candidates = crate::actor::WarmCandidateCounters {
        started: 61,
        both_done: 40,
        bound_expired: 14,
        ended_early: 6,
        skipped_not_negotiated: 71,
        skipped_forwarded: 72,
        skipped_carrier: 73,
        skipped_sample: 74,
        skipped_quiet: 75,
        skipped_time: 76,
        skipped_permits: 77,
        skipped_control_queue: 78,
        slow_ramps: 9,
        filler_bytes_sent: 65_536,
        filler_bytes_received: 32_768,
    };
    let part = |count, ms| crate::actor::FreezePartTotal { count, ms };
    snapshot.rotation_freeze_times = crate::actor::RotationFreezeTimes {
        fence: part(81, 91),
        drain: part(82, 92),
        commit: part(83, 93),
        first_reply: part(84, 94),
        aborted: part(85, 95),
        recovery: part(86, 96),
        session_ended: part(87, 97),
    };
    snapshot
        .consumer_write_diagnostics
        .recent_timeouts
        .push(ConsumerWriteTimeoutSnapshot {
            sequence: 1,
            scope: ConsumerWriteScope {
                device_id: Uuid::parse_str(DEVICE).expect("uuid"),
                service_id: Uuid::parse_str(SERVICE).expect("uuid"),
                ingress: ConsumerIngressKind::Forwarded,
            },
        });
    let faults = &mut snapshot.peer_fault_diagnostics;
    faults.fault_count = 4;
    faults.stage_counts.insert("head", 4);
    faults.cause_counts.insert("transport_timeout", 4);
    faults.recent.push(PeerFaultEventSnapshot {
        sequence: 1,
        observed_at_ms: 1,
        role: PeerFaultRole::Ingress,
        stage: PeerOpenDiagnosticStage::Validation,
        cause: PeerFaultCause::NoLiveOwner,
        tenant_id: Uuid::parse_str(TENANT).expect("uuid"),
        device_id: Uuid::parse_str(DEVICE).expect("uuid"),
        session_id: Some(SESSION.to_owned()),
        owner_epoch: Some(9),
        owner_node_id: Some(OWNER_NODE.to_owned()),
        service_id: Some(Uuid::parse_str(SERVICE).expect("uuid")),
        request_id: Some(REQUEST.to_owned()),
    });
    snapshot
}

fn rendered() -> String {
    rendered_with(&ActorMetrics::from(&canary_snapshot()))
}

fn rendered_with(snapshot: &ActorMetrics) -> String {
    render(&MetricsInput {
        ready: true,
        authority: Some(AuthorityMetrics {
            ready: false,
            checks: 12,
            failures: BTreeMap::from([("run_changed", 2), ("timeout", 1)]),
        }),
        clock: Some(ClockOffsetMetrics {
            ready: true,
            offset_ms: Some(-2_345),
            measurements: 7,
            failures: 1,
        }),
        node_fence: Some(crate::node_fence::NodeFenceDiagnostics {
            phase: crate::node_fence::NodeFencePhase::Fenced,
            refreshes: 41,
            refresh_failures: 3,
            recoveries: 2,
        }),
        membership: Some(crate::MembershipReadiness::Unready(
            crate::MembershipUnreadyReason::CatalogUnavailable,
        )),
        snapshot,
        local_proxy: crate::http_forward_diagnostics::LocalProxyTotals {
            heads: 2,
            stage_microseconds: [11, 22, 33, 44, 55, 66],
        },
        call_waits: LineTotals {
            current: 5,
            outcomes: [71, 72, 73, 74],
        },
        exit_waits: ExitWaitTotals {
            current: 4,
            outcomes: [51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61],
            buckets: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
            microseconds: 98_765_432,
        },
        body_zstd: tunnel_http_bridge::BodyZstdTotals {
            compress_raw_bytes: 901,
            compress_wire_bytes: 902,
            compress_records: 903,
            expand_raw_bytes: 904,
            expand_wire_bytes: 905,
            expand_records: 906,
            misses_little_saving: 907,
            misses_over_ratio: 961,
            misses_compressor_failed: 962,
            misses_unexpected_frame: 963,
            untried_short_bodies: 964,
            untried_compressed_types: 965,
            untried_short_chunks: 966,
            untried_private_bodies: 960,
            corrupt_failures: 908,
            local_failures: 909,
            header_failures: 967,
            not_negotiated_failures: 968,
        },
        body_zstd_outcomes: crate::body_zstd::OutcomeTotals {
            sessions: [911, 912, 913, 914, 915],
            streams: [921, 922, 923, 924, 925],
            hops: [931, 932, 933, 934, 935, 936, 937, 938, 939, 940],
        },
        consumer_refusals: BTreeMap::from([
            (("echo", "identity"), 6),
            (("echo", "grant"), 1),
            (("stream", "rotation_freeze"), 8),
        ]),
        #[cfg(feature = "tls-refusal-diagnostics")]
        tls_refusals: vec![
            ("device", "no_common_key_exchange", 4),
            ("consumer", "peer_handshake_alert", 7),
            ("a-fixture-name-canary", "client_certificate_missing", 999),
        ],
        managed_devices: vec![("enrolled", 3), ("token_used", 1)],
        late_resets: 3,
        public_edge: vec![("service_unreachable", 2), ("sent_again", 9)],
        public_refusals: vec![("sign_in", "not_let_in", 3), ("join", "no_address", 4)],
        actor_load: crate::actor::ActorLoadSnapshot {
            device_ingress_permits: 6,
            device_ingress_permits_high_water: 7,
            commands: 41,
            busy_nanos: 9_876_543,
            queue_depth: 3,
            queue_capacity: 64,
            policy_ticks: 17,
            policy_tick_nanos: 12_345_000,
            policy_tick_max_nanos: 6_789_000,
            maintenance_due_dispatches: 23,
            maintenance_identity_rechecks: 47,
            maintenance_identity_lookup_errors: 19,
            maintenance_identity_timeouts: 7,
            maintenance_renew_errors: 13,
            maintenance_unknown_owner_writes: 5,
            maintenance_unknown_owner_readbacks: 4,
            maintenance_authority_session_closures: 3,
            maintenance_oldest_confirmed_lease_age_millis: 29_000,
            maintenance_queued: 7,
            maintenance_in_flight: 5,
            pauses: 2,
            longest_pause_millis: 41_000,
            renewals_unanswered: 6,
            renewals_answered_late: 2,
        },
        listeners: vec![
            tunnel_transport::ListenerFairnessSnapshot {
                listener: "consumer",
                under_pressure: true,
                pressure_episodes: 2,
                capacity_refusals: 31,
                handoffs: 9,
                recycled: 17,
                made_room: 13,
                untaken_answers: 3,
            },
            tunnel_transport::ListenerFairnessSnapshot {
                listener: "a-fixture-name-canary",
                under_pressure: true,
                pressure_episodes: 5,
                capacity_refusals: 5,
                handoffs: 5,
                recycled: 5,
                made_room: 5,
                untaken_answers: 5,
            },
        ],
        tcp_start: Some(tunnel_tcp_start::Snapshot {
            results: std::array::from_fn(|at| (TCP_START_RESULTS[at], 971 + at as u64)),
            handovers: std::array::from_fn(|at| (TCP_START_HANDOVERS[at], 981 + at as u64)),
            undos: 985,
            active: 986,
            lookups_failed: 987,
            sets_failed: 988,
        }),
        peer_routes: Some(PeerRouteMetrics {
            connections: vec![("http2", 2), ("http3", 0)],
            required: 3,
            reachable: 2,
            excused: 1,
            excused_by_departure: 1,
            liveness: Some(crate::RelayLivenessDiagnostics {
                beacon_writes: 21,
                beacon_write_failures: 4,
                beacon_read_failures: 6,
                last_write_ok: true,
                departures_published: 1,
                departure_failures: 2,
                peer_departures_observed: 3,
            }),
        }),
    })
}

#[test]
fn shard_admission_count_is_absent_by_default() {
    assert!(!rendered().contains("tunnel_relay_shard_admission_ready_sessions"));
}

#[cfg(feature = "test-hooks")]
#[test]
fn shard_admission_count_is_distinct_from_connected_even_at_zero() {
    let mut snapshot = ActorMetrics::from(&canary_snapshot());
    for usable in [0, 1] {
        snapshot.sessions.shard_ready = Some(usable);
        let text = rendered_with(&snapshot);
        let expected = format!("tunnel_relay_shard_admission_ready_sessions {usable}");
        assert_eq!(text.lines().filter(|line| *line == expected).count(), 1);
        assert!(
            text.lines()
                .any(|line| line == "tunnel_relay_device_sessions 2")
        );
    }
}

/// M6-C193: the consumer listener's pressure and turnover are scraped under
/// the fixed `listener` label; a name outside the closed set is not rendered.
#[test]
fn m6c193_listener_pressure_and_turnover_are_scraped() {
    let text = rendered();
    for line in [
        "tunnel_relay_listener_under_pressure{listener=\"consumer\"} 1",
        "tunnel_relay_listener_pressure_episodes_total{listener=\"consumer\"} 2",
        "tunnel_relay_listener_capacity_refusals_total{listener=\"consumer\"} 31",
        "tunnel_relay_listener_fairness_handoffs_total{listener=\"consumer\"} 9",
        "tunnel_relay_listener_fairness_recycled_total{listener=\"consumer\"} 17",
        "tunnel_relay_listener_made_room_total{listener=\"consumer\"} 13",
        "tunnel_relay_listener_untaken_answers_total{listener=\"consumer\"} 3",
    ] {
        assert!(text.lines().any(|l| l == line), "missing {line}:\n{text}");
    }
    assert!(!text.contains("a-fixture-name-canary"), "{text}");
}

#[test]
fn tls_refusal_metrics_are_opt_in_and_only_name_public_listeners() {
    let text = rendered();
    let family = "tunnel_relay_tls_handshakes_refused_total";
    if cfg!(feature = "tls-refusal-diagnostics") {
        assert!(text.contains(&format!("# TYPE {family} counter")));
        let samples: Vec<_> = text
            .lines()
            .filter(|line| line.starts_with(family))
            .collect();
        assert_eq!(
            samples,
            [
                r#"tunnel_relay_tls_handshakes_refused_total{listener="device",reason="no_common_key_exchange"} 4"#,
                r#"tunnel_relay_tls_handshakes_refused_total{listener="consumer",reason="peer_handshake_alert"} 7"#,
            ]
        );
    } else {
        assert!(!text.contains(family));
    }
}

#[test]
fn m6c24_a_scrape_never_carries_an_identifier_from_the_snapshot() {
    let text = rendered();
    for canary in [
        TENANT, DEVICE, SERVICE, SESSION, CONNECTION, CANDIDATE, OPERATION, OWNER_NODE, REQUEST,
    ] {
        assert!(
            !text.contains(canary),
            "the scrape leaked the canary {canary}:\n{text}"
        );
    }
    // Any UUID-shaped or canary-shaped token at all.
    assert!(!text.contains("c24c24c2"), "{text}");
    assert!(!text.contains("m6c24-canary"), "{text}");
}

#[test]
fn m6c24_a_scrape_reports_the_aggregates() {
    let text = rendered();
    for line in [
        "tunnel_relay_ready 1",
        "tunnel_relay_authority_ready 0",
        "tunnel_relay_authority_checks_total 12",
        "tunnel_relay_authority_check_failures_total{class=\"run_changed\"} 2",
        "tunnel_relay_authority_check_failures_total{class=\"timeout\"} 1",
        "tunnel_relay_clock_offset_ready 1",
        "tunnel_relay_clock_offset_milliseconds -2345",
        "tunnel_relay_clock_offset_measurements_total 7",
        "tunnel_relay_clock_offset_measurement_failures_total 1",
        "tunnel_relay_device_sessions 2",
        "tunnel_relay_device_sockets 4",
        "tunnel_relay_device_socket_slots 5",
        "tunnel_relay_device_ingress_permits_in_use 6",
        "tunnel_relay_device_ingress_permits_high_water 7",
        "tunnel_relay_streams 2",
        "tunnel_relay_sessions_rotating 1",
        "tunnel_relay_sessions_by_rotation_phase{phase=\"active\"} 1",
        "tunnel_relay_sessions_by_rotation_phase{phase=\"draining\"} 1",
        "tunnel_relay_sessions_by_rotation_phase{phase=\"closed\"} 0",
        "tunnel_relay_sessions_owner_write_unknown 1",
        "tunnel_relay_queue_bytes 200",
        "tunnel_relay_replay_bytes 80",
        "tunnel_relay_application_dispatches_total 5",
        "tunnel_relay_control_registration_conflicts_total 3",
        "tunnel_relay_consumer_write_timeouts_total 2",
        "tunnel_relay_http_writer_parks_total 11",
        "tunnel_relay_http_writer_reparks_total 12",
        "tunnel_relay_http_openings_total{mode=\"ordinary\"} 8",
        "tunnel_relay_http_openings_total{mode=\"reserved\"} 24",
        "tunnel_relay_http_openings_total{mode=\"early_data\"} 21",
        "tunnel_relay_http_open_refusals_total{reason=\"authorization_window_expired\"} 31",
        "tunnel_relay_http_open_refusals_total{reason=\"stream_limit\"} 29",
        "tunnel_relay_http_open_refusals_total{reason=\"admission_full\"} 27",
        "tunnel_relay_http_open_refusals_total{reason=\"retention_full\"} 25",
        "tunnel_relay_http_open_refusals_total{reason=\"other\"} 23",
        "tunnel_relay_http_reclamation_total{event=\"released\"} 105",
        "tunnel_relay_http_reclamation_total{event=\"batches\"} 9",
        "tunnel_relay_http_reclamation_total{event=\"waits\"} 7",
        "tunnel_relay_http_initial_response_windows_total{window_kib=\"le128\"} 17",
        "tunnel_relay_http_initial_response_windows_total{window_kib=\"256\"} 9",
        "tunnel_relay_http_initial_response_windows_total{window_kib=\"512\"} 4",
        "tunnel_relay_http_initial_response_windows_total{window_kib=\"1024\"} 2",
        "tunnel_relay_http_delayed_credit_bytes_total{trigger=\"read\"} 2048",
        "tunnel_relay_http_delayed_credit_bytes_total{trigger=\"command\"} 8192",
        "tunnel_relay_http_delayed_credit_bytes_total{trigger=\"sweep\"} 512",
        "tunnel_relay_http_cancel_refusals_total{reason=\"encoding\"} 8",
        "tunnel_relay_http_cancel_refusals_total{reason=\"byte_budget\"} 7",
        "tunnel_relay_http_cancel_refusals_total{reason=\"writer_full\"} 6",
        "tunnel_relay_http_cancel_refusals_total{reason=\"writer_closed\"} 5",
        "tunnel_relay_http_proxy_local_heads_total 2",
        "tunnel_relay_http_proxy_local_stage_microseconds_total{stage=\"identity\"} 11",
        "tunnel_relay_http_proxy_local_stage_microseconds_total{stage=\"selection\"} 22",
        "tunnel_relay_http_proxy_local_stage_microseconds_total{stage=\"grant\"} 33",
        "tunnel_relay_http_proxy_local_stage_microseconds_total{stage=\"admission\"} 44",
        "tunnel_relay_http_proxy_local_stage_microseconds_total{stage=\"open\"} 55",
        "tunnel_relay_http_proxy_local_stage_microseconds_total{stage=\"head\"} 66",
        "tunnel_relay_http_body_zstd_raw_bytes_total{direction=\"compress\"} 901",
        "tunnel_relay_http_body_zstd_raw_bytes_total{direction=\"expand\"} 904",
        "tunnel_relay_http_body_zstd_wire_bytes_total{direction=\"compress\"} 902",
        "tunnel_relay_http_body_zstd_wire_bytes_total{direction=\"expand\"} 905",
        "tunnel_relay_http_body_zstd_records_total{direction=\"compress\"} 903",
        "tunnel_relay_http_body_zstd_records_total{direction=\"expand\"} 906",
        "tunnel_relay_http_body_zstd_misses_total{reason=\"little_saving\"} 907",
        "tunnel_relay_http_body_zstd_misses_total{reason=\"over_ratio\"} 961",
        "tunnel_relay_http_body_zstd_misses_total{reason=\"compressor_failed\"} 962",
        "tunnel_relay_http_body_zstd_misses_total{reason=\"unexpected_frame\"} 963",
        "tunnel_relay_http_body_zstd_untried_total{reason=\"short_body\"} 964",
        "tunnel_relay_http_body_zstd_untried_total{reason=\"compressed_type\"} 965",
        "tunnel_relay_http_body_zstd_untried_total{reason=\"short_chunk\"} 966",
        "tunnel_relay_http_body_zstd_untried_total{reason=\"private\"} 960",
        "tunnel_relay_http_body_zstd_failures_total{reason=\"header\"} 967",
        "tunnel_relay_http_body_zstd_failures_total{reason=\"not_negotiated\"} 968",
        "tunnel_relay_http_body_zstd_failures_total{reason=\"corrupt\"} 908",
        "tunnel_relay_http_body_zstd_failures_total{reason=\"local\"} 909",
        "tunnel_relay_http_body_zstd_sessions_total{outcome=\"selected\"} 911",
        "tunnel_relay_http_body_zstd_sessions_total{outcome=\"relay_off\"} 912",
        "tunnel_relay_http_body_zstd_sessions_total{outcome=\"no_rotation\"} 913",
        "tunnel_relay_http_body_zstd_sessions_total{outcome=\"not_offered\"} 914",
        "tunnel_relay_http_body_zstd_sessions_total{outcome=\"offered_twice\"} 915",
        "tunnel_relay_http_body_zstd_streams_total{outcome=\"selected\"} 921",
        "tunnel_relay_http_body_zstd_streams_total{outcome=\"not_allowed\"} 922",
        "tunnel_relay_http_body_zstd_streams_total{outcome=\"session_off\"} 923",
        "tunnel_relay_http_body_zstd_streams_total{outcome=\"near_exit\"} 924",
        "tunnel_relay_http_body_zstd_streams_total{outcome=\"busy_relay\"} 925",
        "tunnel_relay_http_body_zstd_hops_total{role=\"ingress\",outcome=\"selected\"} 931",
        "tunnel_relay_http_body_zstd_hops_total{role=\"ingress\",outcome=\"not_asked\"} 932",
        "tunnel_relay_http_body_zstd_hops_total{role=\"ingress\",outcome=\"busy_relay\"} 933",
        "tunnel_relay_http_body_zstd_hops_total{role=\"ingress\",outcome=\"declined\"} 934",
        "tunnel_relay_http_body_zstd_hops_total{role=\"ingress\",outcome=\"bad_header\"} 935",
        "tunnel_relay_http_body_zstd_hops_total{role=\"owner\",outcome=\"selected\"} 936",
        "tunnel_relay_http_body_zstd_hops_total{role=\"owner\",outcome=\"not_asked\"} 937",
        "tunnel_relay_http_body_zstd_hops_total{role=\"owner\",outcome=\"service_off\"} 938",
        "tunnel_relay_http_body_zstd_hops_total{role=\"owner\",outcome=\"session_off\"} 939",
        "tunnel_relay_http_body_zstd_hops_total{role=\"owner\",outcome=\"bad_header\"} 940",
        "tunnel_relay_consumer_refusals_total{route=\"echo\",stage=\"identity\"} 6",
        "tunnel_relay_consumer_refusals_total{route=\"echo\",stage=\"grant\"} 1",
        "tunnel_relay_consumer_refusals_total{route=\"stream\",stage=\"rotation_freeze\"} 8",
        "tunnel_relay_late_resets_total 3",
        "tunnel_relay_public_edge_total{outcome=\"service_unreachable\"} 2",
        "tunnel_relay_public_edge_total{outcome=\"sent_again\"} 9",
        "tunnel_relay_public_refusals_total{step=\"sign_in\",reason=\"not_let_in\"} 3",
        "tunnel_relay_public_refusals_total{step=\"join\",reason=\"no_address\"} 4",
        "tunnel_relay_public_managed_devices_total{outcome=\"enrolled\"} 3",
        "tunnel_relay_public_managed_devices_total{outcome=\"token_used\"} 1",
        "tunnel_relay_rotation_freeze_hold_held_total 35",
        "tunnel_relay_rotation_freeze_hold_current 2",
        "tunnel_relay_rotation_freeze_hold_admitted_total 17",
        "tunnel_relay_rotation_freeze_hold_released_total{outcome=\"commit\"} 13",
        "tunnel_relay_rotation_freeze_hold_released_total{outcome=\"abort\"} 3",
        "tunnel_relay_rotation_freeze_hold_released_total{outcome=\"recovery\"} 1",
        "tunnel_relay_rotation_freeze_hold_released_total{outcome=\"session_loss\"} 2",
        "tunnel_relay_rotation_freeze_hold_released_with_deferred_writes_total 4",
        "tunnel_relay_rotation_freeze_hold_refused_total{reason=\"after_bound\"} 5",
        "tunnel_relay_rotation_freeze_hold_refused_total{reason=\"hold_full\"} 7",
        "tunnel_relay_rotation_freeze_hold_refused_total{reason=\"revocation\"} 6",
        "tunnel_relay_rotation_freeze_hold_cancelled_total 3",
        "tunnel_relay_rotation_freeze_hold_max_wait_ms 1234",
        "tunnel_relay_peer_faults_total{stage=\"head\"} 4",
        "tunnel_relay_peer_fault_causes_total{cause=\"transport_timeout\"} 4",
        "tunnel_relay_actor_commands_total 41",
        "tunnel_relay_actor_busy_microseconds_total 9876",
        "tunnel_relay_actor_queue_depth 3",
        "tunnel_relay_actor_queue_capacity 64",
        "tunnel_relay_actor_policy_ticks_total 17",
        "tunnel_relay_actor_policy_tick_microseconds_total 12345",
        "tunnel_relay_actor_policy_tick_max_microseconds 6789",
        "tunnel_relay_actor_maintenance_due_dispatches_total 23",
        "tunnel_relay_actor_maintenance_identity_rechecks_total 47",
        "tunnel_relay_actor_maintenance_identity_lookup_errors_total 19",
        "tunnel_relay_actor_maintenance_identity_timeouts_total 7",
        "tunnel_relay_actor_maintenance_renew_errors_total 13",
        "tunnel_relay_actor_maintenance_unknown_owner_writes_total 5",
        "tunnel_relay_actor_maintenance_unknown_owner_readbacks_total 4",
        "tunnel_relay_actor_maintenance_authority_session_closures_total 3",
        "tunnel_relay_actor_maintenance_oldest_confirmed_lease_age_milliseconds 29000",
        "tunnel_relay_actor_maintenance_queued 7",
        "tunnel_relay_actor_maintenance_in_flight 5",
        "tunnel_relay_actor_pauses_total 2",
        "tunnel_relay_actor_longest_pause_milliseconds 41000",
        "tunnel_relay_actor_stream_renewals_unanswered_total 6",
        "tunnel_relay_actor_stream_renewals_answered_late_total 2",
    ] {
        assert!(
            text.lines().any(|candidate| candidate == line),
            "missing `{line}`:\n{text}"
        );
    }
}

/// M0-03 (coordinator decision under the owner's delegation, 2026-09-28):
/// a cluster relay's post-bootstrap readiness cause is administrative data on
/// the private listener, not a `/readyz` body. One sample per fixed code,
/// zeros included, so the series set never varies and exactly one is `1`.
#[test]
fn m0_03_the_membership_readiness_cause_is_scraped_under_a_closed_label() {
    let text = rendered();
    let samples: Vec<&str> = text
        .lines()
        .filter(|line| line.starts_with("tunnel_relay_membership_readiness{"))
        .collect();
    assert_eq!(
        samples.len(),
        crate::MembershipReadiness::CODES.len(),
        "one sample per fixed code:\n{text}"
    );
    for code in crate::MembershipReadiness::CODES {
        let value = u8::from(code == "catalog_unavailable");
        let line = format!("tunnel_relay_membership_readiness{{state=\"{code}\"}} {value}");
        assert!(
            samples.contains(&line.as_str()),
            "missing `{line}`:\n{text}"
        );
    }
    assert!(text.contains("# TYPE tunnel_relay_membership_readiness gauge"));
}

/// Every readiness state has a code in the closed label set, exactly once.
#[test]
fn m0_03_every_membership_readiness_state_has_a_fixed_label() {
    use crate::{MembershipReadiness as R, MembershipUnreadyReason as U};
    // An exhaustive successor chain over the reasons: a new reason does not
    // compile until it is placed here, and so in the list checked below.
    const fn next(reason: Option<U>) -> Option<U> {
        match reason {
            None => Some(U::UnknownAuthority),
            Some(U::UnknownAuthority) => Some(U::CheckpointExpired),
            Some(U::CheckpointExpired) => Some(U::CatalogUnavailable),
            Some(U::CatalogUnavailable) => Some(U::MembershipRejected),
            Some(U::MembershipRejected) => Some(U::MissingLocalMembership),
            Some(U::MissingLocalMembership) => Some(U::MissingLocalKey),
            Some(U::MissingLocalKey) => Some(U::PersistenceUnavailable),
            Some(U::PersistenceUnavailable) => Some(U::Cancelled),
            Some(U::Cancelled) => None,
        }
    }
    let mut states = vec![R::Starting, R::Ready];
    let mut reason = next(None);
    while let Some(current) = reason {
        states.push(R::Unready(current));
        reason = next(Some(current));
    }
    let codes: Vec<&str> = states.iter().map(R::code).collect();
    assert_eq!(
        codes,
        R::CODES,
        "CODES must list every state's code in order"
    );
}

const TCP_START_RESULTS: [&str; 8] = [
    "reno",
    "short_rtt",
    "not_cubic",
    "finite_ssthresh",
    "no_rtt",
    "unsupported",
    "lookup_failed",
    "set_failed",
];
const TCP_START_HANDOVERS: [&str; 4] = ["loss", "loss_slow", "sample_failed", "stale"];

#[test]
fn device_tcp_start_counters_are_rendered_by_fixed_label() {
    // The names of the crate are the label values.
    let names = tunnel_tcp_start::Snapshot::default();
    assert_eq!(names.results.map(|(name, _)| name), TCP_START_RESULTS);
    assert_eq!(names.handovers.map(|(name, _)| name), TCP_START_HANDOVERS);
    let text = rendered();
    let mut lines = Vec::new();
    for (at, name) in TCP_START_RESULTS.iter().enumerate() {
        lines.push(format!(
            "tunnel_relay_tcp_start_total{{result=\"{name}\"}} {}",
            971 + at
        ));
    }
    for (at, name) in TCP_START_HANDOVERS.iter().enumerate() {
        lines.push(format!(
            "tunnel_relay_tcp_start_handover_total{{reason=\"{name}\"}} {}",
            981 + at
        ));
    }
    lines.extend(
        [
            "tunnel_relay_tcp_start_undo_total 985",
            "tunnel_relay_tcp_start_active 986",
            "tunnel_relay_tcp_start_lookup_failed_total 987",
            "tunnel_relay_tcp_start_set_failed_total 988",
        ]
        .map(str::to_owned),
    );
    for line in lines {
        assert!(text.lines().any(|found| found == line), "{line} in {text}");
    }
}

/// A relay without signed membership renders no membership series at all,
/// rather than a `starting` that would never change.
#[test]
fn m0_03_a_relay_without_membership_renders_no_membership_series() {
    let snapshot = canary_snapshot();
    let text = render(&MetricsInput {
        ready: true,
        authority: None,
        clock: None,
        node_fence: None,
        membership: None,
        snapshot: &ActorMetrics::from(&snapshot),
        local_proxy: crate::http_forward_diagnostics::LocalProxyTotals {
            heads: 2,
            stage_microseconds: [11, 22, 33, 44, 55, 66],
        },
        call_waits: LineTotals {
            current: 5,
            outcomes: [71, 72, 73, 74],
        },
        exit_waits: ExitWaitTotals {
            current: 4,
            outcomes: [51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61],
            buckets: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
            microseconds: 98_765_432,
        },
        body_zstd: Default::default(),
        body_zstd_outcomes: Default::default(),
        consumer_refusals: BTreeMap::new(),
        #[cfg(feature = "tls-refusal-diagnostics")]
        tls_refusals: Vec::new(),
        managed_devices: Vec::new(),
        late_resets: 0,
        public_edge: Vec::new(),
        public_refusals: Vec::new(),
        actor_load: crate::actor::ActorLoadSnapshot {
            device_ingress_permits: 0,
            device_ingress_permits_high_water: 0,
            commands: 0,
            busy_nanos: 0,
            queue_depth: 0,
            queue_capacity: 1,
            policy_ticks: 0,
            policy_tick_nanos: 0,
            policy_tick_max_nanos: 0,
            maintenance_due_dispatches: 0,
            maintenance_identity_rechecks: 0,
            maintenance_identity_lookup_errors: 0,
            maintenance_identity_timeouts: 0,
            maintenance_renew_errors: 0,
            maintenance_unknown_owner_writes: 0,
            maintenance_unknown_owner_readbacks: 0,
            maintenance_authority_session_closures: 0,
            maintenance_oldest_confirmed_lease_age_millis: 0,
            maintenance_queued: 0,
            maintenance_in_flight: 0,
            pauses: 0,
            longest_pause_millis: 0,
            renewals_unanswered: 0,
            renewals_answered_late: 0,
        },
        listeners: Vec::new(),
        tcp_start: None,
        peer_routes: None,
    });
    assert!(!text.contains("tcp_start"), "{text}");
    assert!(
        !text.contains("tunnel_relay_membership_readiness"),
        "{text}"
    );
    // E1-14: a relay without peer readiness renders no peer-route or
    // liveness beacon series either.
    assert!(!text.contains("tunnel_relay_peer_routes"), "{text}");
    assert!(!text.contains("tunnel_relay_beacon"), "{text}");
}

/// E1-14: the required, reachable and excused peer route counts and the
/// liveness beacon counters are scraped as plain counts.
#[test]
fn e1_14_peer_route_and_beacon_counters_are_scraped() {
    let text = rendered();
    for line in [
        "tunnel_relay_peer_connections{transport=\"http2\"} 2",
        "tunnel_relay_peer_connections{transport=\"http3\"} 0",
        "tunnel_relay_peer_routes_required 3",
        "tunnel_relay_peer_routes_reachable 2",
        "tunnel_relay_peer_routes_excused 1",
        "tunnel_relay_peer_routes_excused_by_departure 1",
        "tunnel_relay_departures_published_total 1",
        "tunnel_relay_departure_failures_total 2",
        "tunnel_relay_peer_departures_observed_total 3",
        "tunnel_relay_beacon_writes_total 21",
        "tunnel_relay_beacon_write_failures_total 4",
        "tunnel_relay_beacon_read_failures_total 6",
    ] {
        assert!(
            text.lines().any(|candidate| candidate == line),
            "missing `{line}`:\n{text}"
        );
    }
}

/// The hold's partition (every held OPEN leaves exactly once) can be checked
/// from the scrape alone: `held_total == current + released_total (all
/// outcomes) + refused_total{after_bound} + cancelled_total`.
#[test]
fn m3_15_the_freeze_hold_partition_is_checkable_from_a_scrape() {
    let text = rendered();
    let value = |series: &str| -> u64 {
        text.lines()
            .find_map(|line| line.strip_prefix(series)?.strip_prefix(' '))
            .unwrap_or_else(|| panic!("missing {series}:\n{text}"))
            .parse()
            .expect("u64 sample")
    };
    let released: u64 = ["commit", "abort", "recovery", "session_loss"]
        .into_iter()
        .map(|outcome| {
            value(&format!(
                "tunnel_relay_rotation_freeze_hold_released_total{{outcome=\"{outcome}\"}}"
            ))
        })
        .sum();
    assert_eq!(
        value("tunnel_relay_rotation_freeze_hold_held_total"),
        value("tunnel_relay_rotation_freeze_hold_current")
            + released
            + value("tunnel_relay_rotation_freeze_hold_refused_total{reason=\"after_bound\"}")
            + value("tunnel_relay_rotation_freeze_hold_refused_total{reason=\"revocation\"}")
            + value("tunnel_relay_rotation_freeze_hold_cancelled_total"),
    );
}

#[test]
fn m6c24_every_line_is_a_comment_or_a_well_formed_sample() {
    for line in rendered().lines() {
        if line.starts_with("# HELP tunnel_relay_") || line.starts_with("# TYPE tunnel_relay_") {
            continue;
        }
        let (series, value) = line.rsplit_once(' ').expect("sample");
        assert!(series.starts_with("tunnel_relay_"), "{line}");
        // Every sample is an unsigned count or flag, except the one signed
        // gauge, the clock offset (M7-C175).
        if series == "tunnel_relay_clock_offset_milliseconds" {
            assert!(value.parse::<i64>().is_ok(), "{line}");
        } else {
            assert!(value.parse::<u64>().is_ok(), "{line}");
        }
        // Label values are fixed words: lowercase, digits, `_`, `-`, `.`.
        if let Some((_, labels)) = series.split_once('{') {
            for value in labels.trim_end_matches('}').split(',').filter_map(|pair| {
                pair.split_once('=')
                    .map(|(_, value)| value.trim_matches('"'))
            }) {
                // The one name Prometheus fixes for a histogram's last bucket.
                if value == "+Inf" {
                    continue;
                }
                assert!(
                    value.chars().all(|c| c.is_ascii_lowercase()
                        || c.is_ascii_digit()
                        || matches!(c, '_' | '-' | '.')),
                    "{line}"
                );
            }
        }
    }
}

#[test]
fn exit_waits_and_rotation_series_are_scraped() {
    let text = rendered();
    for line in [
        "tunnel_relay_exit_wait_current 4",
        "tunnel_relay_call_wait_current 5",
        "tunnel_relay_call_wait_total{outcome=\"admitted\"} 71",
        "tunnel_relay_call_wait_total{outcome=\"timed_out\"} 72",
        "tunnel_relay_call_wait_total{outcome=\"line_full\"} 73",
        "tunnel_relay_call_wait_total{outcome=\"caller_left\"} 74",
        "tunnel_relay_exit_wait_total{outcome=\"admitted\"} 51",
        "tunnel_relay_exit_wait_total{outcome=\"timed_out\"} 52",
        "tunnel_relay_exit_wait_total{outcome=\"exit_queue_full\"} 53",
        "tunnel_relay_exit_wait_total{outcome=\"tenant_queue_full\"} 54",
        "tunnel_relay_exit_wait_total{outcome=\"relay_queue_full\"} 55",
        "tunnel_relay_exit_wait_total{outcome=\"caller_left\"} 56",
        "tunnel_relay_exit_wait_total{outcome=\"access_withdrawn\"} 57",
        "tunnel_relay_exit_wait_total{outcome=\"waiting_off\"} 58",
        "tunnel_relay_exit_wait_total{outcome=\"unavailable\"} 59",
        "tunnel_relay_exit_wait_total{outcome=\"relay_full\"} 60",
        "tunnel_relay_exit_wait_total{outcome=\"exit_not_ready\"} 61",
        "# TYPE tunnel_relay_exit_wait_milliseconds histogram",
        "tunnel_relay_exit_wait_milliseconds_bucket{le=\"5\"} 1",
        "tunnel_relay_exit_wait_milliseconds_bucket{le=\"1000\"} 36",
        "tunnel_relay_exit_wait_milliseconds_bucket{le=\"5000\"} 55",
        "tunnel_relay_exit_wait_milliseconds_bucket{le=\"+Inf\"} 66",
        "tunnel_relay_exit_wait_milliseconds_sum 98765",
        "tunnel_relay_exit_wait_milliseconds_count 66",
        "tunnel_relay_warm_candidates_started_total 61",
        "tunnel_relay_warm_candidates_ended_total{outcome=\"both_done\"} 40",
        "tunnel_relay_warm_candidates_ended_total{outcome=\"bound_expired\"} 14",
        "tunnel_relay_warm_candidates_ended_total{outcome=\"ended_early\"} 6",
        "tunnel_relay_warm_candidates_skipped_total{reason=\"not_negotiated\"} 71",
        "tunnel_relay_warm_candidates_skipped_total{reason=\"forwarded\"} 72",
        "tunnel_relay_warm_candidates_skipped_total{reason=\"carrier\"} 73",
        "tunnel_relay_warm_candidates_skipped_total{reason=\"sample\"} 74",
        "tunnel_relay_warm_candidates_skipped_total{reason=\"quiet\"} 75",
        "tunnel_relay_warm_candidates_skipped_total{reason=\"time\"} 76",
        "tunnel_relay_warm_candidates_skipped_total{reason=\"permits\"} 77",
        "tunnel_relay_warm_candidates_skipped_total{reason=\"control_queue\"} 78",
        "tunnel_relay_warm_candidates_slow_ramps_total 9",
        "tunnel_relay_warm_candidates_filler_bytes_total{direction=\"sent\"} 65536",
        "tunnel_relay_warm_candidates_filler_bytes_total{direction=\"received\"} 32768",
        "tunnel_relay_rotation_freeze_ms_total{part=\"fence\"} 91",
        "tunnel_relay_rotation_freeze_ms_total{part=\"drain\"} 92",
        "tunnel_relay_rotation_freeze_ms_total{part=\"commit\"} 93",
        "tunnel_relay_rotation_freeze_ms_total{part=\"first_reply\"} 94",
        "tunnel_relay_rotation_freeze_parts_total{part=\"fence\"} 81",
        "tunnel_relay_rotation_freeze_parts_total{part=\"drain\"} 82",
        "tunnel_relay_rotation_freeze_parts_total{part=\"commit\"} 83",
        "tunnel_relay_rotation_freeze_parts_total{part=\"first_reply\"} 84",
        "tunnel_relay_rotation_freeze_unfinished_ms_total{outcome=\"aborted\"} 95",
        "tunnel_relay_rotation_freeze_unfinished_ms_total{outcome=\"recovery\"} 96",
        "tunnel_relay_rotation_freeze_unfinished_ms_total{outcome=\"session_ended\"} 97",
        "tunnel_relay_rotation_freeze_unfinished_total{outcome=\"aborted\"} 85",
        "tunnel_relay_rotation_freeze_unfinished_total{outcome=\"recovery\"} 86",
        "tunnel_relay_rotation_freeze_unfinished_total{outcome=\"session_ended\"} 87",
    ] {
        assert!(text.lines().any(|l| l == line), "missing {line}:\n{text}");
    }
}

#[test]
fn m6c24_an_unknown_grant_route_is_other() {
    assert_eq!(route_label("echo"), "echo");
    assert_eq!(route_label("m6c24-canary-service-type"), "other");
}

#[test]
fn http_proxy_local_stage_vocabulary_is_fixed_and_scrapeable() {
    assert_eq!(
        crate::http_forward_diagnostics::HTTP_PROXY_LOCAL_STAGES,
        [
            "identity",
            "selection",
            "grant",
            "admission",
            "open",
            "head"
        ]
    );
    let text = rendered();
    let stages = text
        .lines()
        .filter(|line| {
            line.starts_with("tunnel_relay_http_proxy_local_stage_microseconds_total{stage=")
        })
        .count();
    assert!(text.contains("# TYPE tunnel_relay_http_proxy_local_stage_microseconds_total counter"));
    for stage in crate::http_forward_diagnostics::HTTP_PROXY_LOCAL_STAGES {
        assert!(
            text.lines().any(|line| {
                line.starts_with(&format!(
                    "tunnel_relay_http_proxy_local_stage_microseconds_total{{stage=\"{stage}\"}}"
                ))
            }),
            "missing stage {stage}:\n{text}"
        );
    }
    assert_eq!(
        stages,
        crate::http_forward_diagnostics::HTTP_PROXY_LOCAL_STAGES.len()
    );
}

#[test]
fn local_proxy_timings_are_per_relay_and_never_wrap() {
    let first = crate::http_forward_diagnostics::HttpForwardDiagnostics::default();
    let second = crate::http_forward_diagnostics::HttpForwardDiagnostics::default();
    first.record_http_proxy_local_head([1, 2, 3, 4, 5, 6]);
    first.record_http_proxy_local_head([10, 20, 30, 40, 50, u64::MAX]);
    let totals = first.local_proxy_totals();
    assert_eq!(totals.heads, 2);
    assert_eq!(totals.stage_microseconds, [11, 22, 33, 44, 55, u64::MAX]);
    assert_eq!(second.local_proxy_totals().heads, 0);
    assert_eq!(second.local_proxy_totals().stage_microseconds, [0; 6]);
}

/// A router that answers `GET /metrics` with a fixed body, for the listener
/// bound tests below (no relay actor needed).
fn fixed_router() -> Router {
    Router::new().route("/metrics", get(|| async { "ok\n" }))
}

async fn bounded_listener() -> (
    std::net::SocketAddr,
    tokio_util::sync::CancellationToken,
    tokio::task::JoinHandle<Result<(), std::io::Error>>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("address");
    let cancel = tokio_util::sync::CancellationToken::new();
    let task = tokio::spawn(serve_bounded(listener, fixed_router(), cancel.clone()));
    (address, cancel, task)
}

/// Read until the peer closes; `true` when it closed within `within`.
async fn closed_within(stream: &mut tokio::net::TcpStream, within: Duration) -> bool {
    use tokio::io::AsyncReadExt as _;
    let mut buffer = [0_u8; 1024];
    let deadline = tokio::time::Instant::now() + within;
    loop {
        match tokio::time::timeout_at(deadline, stream.read(&mut buffer)).await {
            Ok(Ok(0)) | Ok(Err(_)) => return true,
            Ok(Ok(_)) => {}
            Err(_) => return false,
        }
    }
}

async fn scrape_status(address: std::net::SocketAddr) -> String {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut stream = tokio::net::TcpStream::connect(address)
        .await
        .expect("connect");
    stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: metrics\r\n\r\n")
        .await
        .expect("write");
    let mut reply = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut reply)).await;
    String::from_utf8_lossy(&reply)
        .lines()
        .next()
        .unwrap_or_default()
        .to_owned()
}

/// PR #158 review: a client that connects and sends nothing is closed after
/// the request-head deadline, not held open indefinitely.
#[tokio::test]
async fn m6c24_an_idle_metrics_connection_is_closed_after_the_head_deadline() {
    let (address, cancel, task) = bounded_listener().await;
    let mut idle = tokio::net::TcpStream::connect(address)
        .await
        .expect("connect");
    let started = std::time::Instant::now();
    assert!(
        closed_within(&mut idle, HEADER_TIMEOUT + Duration::from_secs(2)).await,
        "an idle metrics connection was still open after {:?}",
        started.elapsed()
    );
    assert!(scrape_status(address).await.contains("200"));
    cancel.cancel();
    task.await.expect("join").expect("serve");
}

/// PR #158 review: the listener holds at most `MAX_CONNECTIONS`; one more is
/// closed at once, and a scrape works again as soon as a slot frees.
#[tokio::test]
async fn m6c24_metrics_connections_beyond_the_cap_are_closed_at_accept() {
    let (address, cancel, task) = bounded_listener().await;
    let mut held = Vec::new();
    for _ in 0..MAX_CONNECTIONS {
        held.push(
            tokio::net::TcpStream::connect(address)
                .await
                .expect("connect"),
        );
    }
    // Let the listener accept and hold the first `MAX_CONNECTIONS`.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut extra = tokio::net::TcpStream::connect(address)
        .await
        .expect("connect");
    assert!(
        closed_within(&mut extra, Duration::from_millis(500)).await,
        "a connection beyond the cap of {MAX_CONNECTIONS} was held open"
    );
    drop(held);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(scrape_status(address).await.contains("200"));
    cancel.cancel();
    task.await.expect("join").expect("serve");
}

#[cfg(feature = "t3-connect")]
#[test]
fn encrypted_alerts_are_counted_by_outcome_and_timed() {
    let text = render_sealed_push(&t3_connect::SealedPushMetrics {
        outcomes: vec![("delivered", 5), ("gateway_unavailable", 1)],
        gateway_calls: vec![("50", 4), ("+Inf", 6)],
        gateway_milliseconds: 9_000,
    });
    let samples: Vec<_> = text.lines().filter(|line| !line.starts_with('#')).collect();
    assert_eq!(
        samples,
        [
            "tunnel_relay_t3_connect_sealed_push_total{outcome=\"delivered\"} 5",
            "tunnel_relay_t3_connect_sealed_push_total{outcome=\"gateway_unavailable\"} 1",
            "tunnel_relay_t3_connect_push_gateway_milliseconds_bucket{le=\"50\"} 4",
            "tunnel_relay_t3_connect_push_gateway_milliseconds_bucket{le=\"+Inf\"} 6",
            "tunnel_relay_t3_connect_push_gateway_milliseconds_sum 9000",
            "tunnel_relay_t3_connect_push_gateway_milliseconds_count 6",
        ]
    );
}
