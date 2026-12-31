"""Serial fixture review, separate from the two source-credit audits."""
import argparse
import os
import re
import signal

import audit
from inventory import require


def fixture(module, names):
    return {f"{module}::{name}" for name in names}


# Keep an explicit allowlist as well as checking the binary's ignored flags.
# Neither a new test nor an accidentally removed ignore may start a server.
SCRIPTED = set("""
    commands::shared_expire_and_single_error group::crossslot_error group::hundred_reads
    runtime::abandoned_watchdog runtime::batch_bound runtime::batch_byte_boundary
    runtime::big_duplex runtime::byte_status runtime::cancelled_rejection
    runtime::configured_batches runtime::cut_write runtime::drop_during_drain
    runtime::dropped_handles runtime::final_handle_watchdog runtime::group_bound
    runtime::oversized_group runtime::split_timeout runtime::unanswered runtime::unsupported_modes
    scripts::packed setup::auth_answers setup::guarded_login setup::stalled_setup
    transaction::cancellation::retained_pool types::integer_projection types::retained
    wire::absent_codes wire::aggregate_boundaries wire::alignment::empty_array_depth
    wire::alignment::malformed_after_dispatch wire::alignment::nested_loading
    wire::alignment::nested_loading_at_eof wire::completed_error_once
    wire::drain::heterogeneous wire::drain::reuse wire::error_boundaries
    wire::error_codes_are_answers wire::every_chunk_and_mixed_errors
    wire::generated_round_trips wire::incomplete_at_cap wire::incomplete_bulk_at_eof
    wire::length_forms wire::long_line_limit wire::malformed_element_is_terminal
    wire::nested_error_and_nulls wire::numeric_line_limit wire::packed_arguments
    wire::padded_integer_budget wire::padded_lengths wire::pipeline_at_cap
    wire::refuses_resp3 wire::signed_integers wire::truncated_or_clean_end wire::wide_arrays
""".split()) | fixture("server::disposable", audit.OFFLINE_FIXTURE)

SCRIPTED_TRANSPORT = {
    "bloom::untyped", "search::vector::distinct_schemas", "setup::urls",
    "streams::claims::legacy", "streams::retention::status_shapes",
}
CONTRACT_LIVE = {
    "server::occupied_port", "server::replacement", "setup::acl_login", "setup::database",
    "setup::removed_user", "transaction::read_only", "runtime::closed", "runtime::drop_blocked_lease",
    "server::disposable::forced_owner_exit_cleans_up_redis",
    "server::disposable::teardown_reports_a_deadline_and_a_missing_directory",
}
TRANSPORT_LIVE = {
    "acl::info", "setup::roles",
    "scripts::lua_debug_yes_sync_and_no_use_bounded_owned_sessions",
}
REAL_LIVE = {
    "occupied_plain_port_is_never_probed", "occupied_tls_port_is_never_probed",
    "replacement_before_login_or_reconnect_gets_no_connection",
    "tls_first_dial_and_reconnect_avoid_a_replacement_listener",
    "loss_during_dial_prevents_tls_and_login_bytes",
    "disposable::teardown_reports_a_deadline_and_a_missing_directory",
}
ORACLE_LIVE = fixture("disposable", audit.LIVE_FIXTURE) | {
    "saturated_lane_matches_binary_echoes_and_orders_pipeline_rejections",
    "script_projection_and_wait_use_the_leased_connection",
}


def oracle_options(*args):
    return ["--manifest-path", str(audit.MANIFEST), *args]


def contracts(mode, clients=(False, True)):
    for transport in clients:
        options = ["--manifest-path", str(audit.MANIFEST)]
        if transport:
            options += ["--features", "transport"]
        if mode == "offline":
            names = SCRIPTED | (SCRIPTED_TRANSPORT if transport else {"runtime::excluded_verbs"})
        elif mode == "live":
            names = CONTRACT_LIVE | (TRANSPORT_LIVE if transport else set())
        else:
            names = None
        audit.suite([*options, "--features", "upstream", "--test", "upstream"], {"upstream"},
                    mode=mode, selected=None if names is None else {"upstream": names})
        if mode == "offline":
            audit.probes(audit.cargo("run", *options))


def oracle_doctests():
    docs = ["cargo", "test", "--locked", "--offline", "-j", "1",
            *oracle_options("--doc", "--")]
    examples = audit.listed(docs)
    require(len(examples) == 2, "unexpected oracle doctest inventory")
    # Rustdoc can split a spaced --exact name and select zero tests. Check
    # both line suffixes against the complete listing before running either.
    filters = {}
    for name in sorted(examples):
        match = re.fullmatch(r"tests/redis-transport-contract/src/lib\.rs - \(line ([1-9][0-9]*)\)", name)
        require(match and sum(match[1] in other for other in examples) == 1,
                f"missing or ambiguous oracle doctest filter for {name}")
        filters[name] = match[1]
    for name, token in filters.items():
        audit.run_case(docs, name, token)


def transport_offline_suites():
    # Unit tests and stream-only binaries run in full. Each
    # executable with a fixture must match its entire scripted roster.
    regular = fixture("disposable", audit.OFFLINE_FIXTURE)
    # Local regressions belong in this trial without adding upstream source credit.
    targets = audit.TRANSPORT | {"monitor", "owner", "wave_3c_regressions"}
    selected = dict.fromkeys(targets)
    selected.update({
        "cluster_modes": regular,
        "real": regular | {audit.TLS_GUARD},
        "upstream_tls": fixture("tls_disposable", audit.OFFLINE_FIXTURE),
    })
    audit.suite(audit.transport_options(targets), targets, mode="offline", selected=selected)


def offline_transport():
    transport_offline_suites()
    contracts("offline", clients=(True,))
    repeat_offline()


def offline():
    transport_offline_suites()
    regular = fixture("disposable", audit.OFFLINE_FIXTURE)
    audit.suite(oracle_options("--lib"), {"redis_contract_probe"}, mode="offline")
    audit.suite(oracle_options("--test", "oracle"), {"oracle"}, mode="offline", selected={
        "oracle": regular | {"coalesced_tail_is_processed_without_a_follow_up_read"},
    }, strict_ignored={"oracle": ORACLE_LIVE})
    oracle_doctests()
    contracts("offline")
    repeat_offline()


def repeat_offline():
    repeat = {"disposable::stalled_close_defers_reaping", "disposable::simulated_owner_exits_on_parent_eof",
              "disposable::owner_exit_precedes_readiness_error", audit.TLS_GUARD}
    program = audit.binaries(["-p", "redis-transport", "--test", "real"], {"real"})["real"]
    names, ignored = audit.roster("real", program)
    require(repeat <= names - ignored, "missing or ignored offline repeat")
    for _ in range(3):
        audit.run_cases(program, repeat)


def transport_live_suites(extra_real=frozenset()):
    audit.suite(["-p", "redis-transport", "--test", "real", "--test", "upstream_tls"],
                {"real", "upstream_tls"}, mode="live", selected={
                    "real": REAL_LIVE | extra_real,
                    "upstream_tls": {"certificate_user_and_fallback",
                                     "tls_disposable::forced_owner_exit_cleans_up_redis"},
                })


def live_transport():
    contracts("live", clients=(True,))
    transport_live_suites({
        "issue_390_cancelled_incr_does_not_change_real_redis",
        "exclusive_resp2_subscriptions_deliver_binary_messages",
        "exclusive_resp2_subscriptions_mix_families_and_unsubscribe_all",
        "every_command_of_this_redis_has_a_place",
        "exclusive_resp2_monitor_observes_commands_on_a_separate_socket",
        "terminal_resp2_commands_acknowledge_and_retire_verified_sockets",
        "exclusive_resp2_reply_modes_preserve_reply_alignment",
        "exclusive_resp2_replication_reads_fixed_and_diskless_snapshots",
        "exclusive_resp2_tracking_redirects_key_and_flush_invalidations",
        "exclusive_resp2_tracking_default_mode_invalidates_reads_on_owned_redis",
        "exclusive_resp2_tracking_optout_caching_no_skips_only_one_owned_read",
        "exclusive_resp2_tracking_broadcast_prefix_filters_binary_keys_on_owned_redis",
        "exclusive_resp2_tracking_noloop_suppresses_own_writes_on_owned_redis",
        "exclusive_resp2_tracking_off_acknowledges_on_the_owned_socket",
        "exclusive_resp2_client_eviction_and_touch_modes_toggle_on_owned_redis",
        "exclusive_resp2_valkey_client_modes_are_socket_scoped",
    })
    audit.suite(["-p", "redis-transport", "--test", "cluster_modes"],
                {"cluster_modes"}, mode="live", selected={
                    "cluster_modes": {
                        "asking_readonly_and_readwrite_work_on_an_owned_cluster_node"
                    },
                })


def live():
    contracts("live")
    transport_live_suites()
    audit.suite(oracle_options("--test", "oracle"), {"oracle"}, mode="live",
                selected={"oracle": ORACLE_LIVE}, strict_ignored={"oracle": ORACLE_LIVE})


def repeat_live():
    # Historical two-client fault repeats. Keep these out of the short trial.
    shared = fixture("disposable", audit.LIVE_FIXTURE)
    real = REAL_LIVE | shared | {
        "another_live_redis_cannot_supply_the_first_run_id", "a_user_a_password_and_a_run_are_checked",
        "transactions_blocking_reads_and_replicas_work_on_leased_connections",
    }
    for _ in range(3):
        audit.suite(["-p", "redis-transport", "--test", "real"], {"real"},
                    mode="live", selected={"real": real})
        audit.suite(oracle_options("--test", "oracle"), {"oracle"}, mode="live",
                    selected={"oracle": shared}, strict_ignored={"oracle": ORACLE_LIVE})


def unseeded_live():
    # Standalone module checks when neither pinned archive is in use.
    contracts("full")
    audit.suite(audit.transport_options(), audit.TRANSPORT, mode="full")


if __name__ == "__main__":
    stages = {"doctests": oracle_doctests, "offline": offline, "offline-transport": offline_transport,
              "live": live, "live-transport": live_transport, "repeat-live": repeat_live,
              "unseeded-live": unseeded_live}
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=stages)
    args = parser.parse_args()
    require(os.name == "posix", "review plan requires Unix exit status checks")
    signal.signal(signal.SIGTERM, audit.interrupted)
    signal.signal(signal.SIGHUP, audit.interrupted)
    audit.clean_target()
    stages[args.stage]()
    audit.clean_target()
