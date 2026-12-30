#!/usr/bin/env python3
"""Render the fixed #373 mesh integration plan.

This command contains no user-supplied Cargo command surface. Cases are mapped
to exact test selectors or fixed mesh-qualify scenario identities. Generating
this plan grants no credit until the gate verifies the actual candidate runs.
"""

import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import sys


ROOT = Path(__file__).resolve().parent.parent
FEATURE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}")

CASE_IDS = (
    "issue-348-coordination",
    "issue-370-composed-cache",
    "issue-371-relay-forwarding",
    "issue-372-opt-in-catalog",
    *(f"issue-{issue}-fault" for issue in range(353, 361)),
    "issue-363-corrupt-cache",
    "issue-364-budget-pressure",
    "identity-isolation",
    "ownership-fencing",
    "payload-integrity",
    "dispatch-certainty",
)


def load_fixtures():
    path = Path(__file__).with_name("mesh-integration-fixtures.py")
    spec = importlib.util.spec_from_file_location("mesh_integration_fixtures", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load fixed mesh integration fixtures")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


FIXTURES = load_fixtures()
SCENARIO_CASES = {
    **{
        case_id: {
            "scenario": spec["scenario"],
            "report": spec["report_filename"],
            "scenario_features": spec["scenario_features"],
        }
        for case_id, spec in FIXTURES.CASE_SPECS.items()
    },
    "issue-348-coordination": {
        "scenario": "coordination-model",
        "report": "coordination-model.jsonl",
        "scenario_features": [],
    },
    "issue-370-composed-cache": {
        "scenario": "complete-cache-stack",
        "report": "complete-cache-stack.jsonl",
        "scenario_features": ["cache-stack-qualification"],
    },
    "issue-356-fault": {
        "scenario": "redis-restart",
        "report": "issue-356-redis-restart.jsonl",
        "scenario_features": ["redis"],
    },
    # This second, separately seeded receipt is not reused for issue-356.
    "ownership-fencing": {
        "scenario": "redis-restart",
        "report": "ownership-fencing-redis-restart.jsonl",
        "scenario_features": ["redis"],
    },
}


def live_relay(name):
    return {
        "manifest": "crates/tunnel-test-harness/Cargo.toml",
        "test_target": "mesh_relay_qualification",
        "test_name": name,
        "ignored": True,
    }


def carrier(name):
    return {
        "manifest": "crates/tunnel-transport/Cargo.toml",
        "test_target": "peer_carriers",
        "test_name": name,
        "ignored": False,
    }


def catalog(target, name):
    return {
        "manifest": "crates/tunnel-catalog/Cargo.toml",
        "test_target": target,
        "test_name": name,
        "ignored": True,
    }


CARGO_CASES = {
    "issue-359-fault": {
        "cargo_features": [],
        "tests": [
            carrier("a_transport_that_stops_after_its_handshake_is_not_chosen"),
            carrier("asymmetric_tcp_directions_hold_independently_and_heal"),
            carrier("a_cut_after_dispatch_is_not_replayed_on_another_carrier"),
            live_relay("one_way_recovery_and_owner_fencing"),
        ],
        "timeout_ms": 600_000,
    },
    "issue-371-relay-forwarding": {
        "cargo_features": [],
        "tests": [
            live_relay("production_forwarding"),
            live_relay("pin_withdrawal_during_rotation"),
            live_relay("cancellation_under_pressure"),
            carrier("a_list_reaches_each_relay_over_the_first_transport_that_works"),
            carrier("quic_that_never_gets_to_http3_is_not_chosen"),
            carrier("a_replaced_key_is_used_for_new_requests_while_old_ones_finish"),
            carrier("withdrawing_a_key_ends_its_streams_at_once"),
            carrier("a_write_that_is_dropped_part_way_ends_its_own_stream_alone"),
        ],
        "timeout_ms": 600_000,
    },
    "issue-372-opt-in-catalog": {
        "cargo_features": [],
        "mixed_version_report": "mixed-relay-versions.json",
        "tests": [
            catalog("redis_lane_reconnect", "default_and_opt_in_catalogs_share_the_authoritative_namespace"),
            catalog("redis_lane_reconnect", "lanes_change_to_the_transport_and_back_and_no_caller_fails"),
            catalog("redis_lane_reconnect", "m7_severed_redis_lanes_fail_once_then_reconnect_to_the_same_primary"),
            catalog("redis_authority_lost_reply", "one_lost_group_reply_requires_readback_for_every_renewal_without_replay"),
            catalog("redis_authority_lost_reply", "one_malformed_group_reply_cannot_confirm_or_reject_any_renewal"),
            catalog("redis_authority_lost_reply", "a_batch_of_claims_with_lost_replies_is_unknown_to_every_caller"),
            {
                "manifest": "crates/tunnel-relay/Cargo.toml",
                "test_target": "public",
                "cargo_features": ["t3-connect"],
                "test_name": "restart::redis_transport_switch_survives_restart_and_returns_to_default",
                "ignored": True,
            },
        ],
        "timeout_ms": 600_000,
    },
    "dispatch-certainty": {
        "cargo_features": [],
        "tests": [
            live_relay("admission_before_dispatch"),
            live_relay("owner_loss_after_effect"),
        ],
        "timeout_ms": 600_000,
    },
    "issue-353-fault": {
        "cargo_features": ["coordination", "redis"],
        "manifest": "crates/mesh-cache-distributed/Cargo.toml",
        "test_target": "coordination",
        "tests": [
            {
                "test_name": "origin_amplification_qualification_reports_memory_controls",
                "ignored": False,
            },
            {
                "test_name": "origin_amplification_qualification_reports_redis_controls",
                "ignored": True,
            },
        ],
        "timeout_ms": 300_000,
    },
    "issue-355-fault": {
        "cargo_features": ["coordination"],
        "manifest": "crates/mesh-cache-distributed/Cargo.toml",
        "test_target": "redis_outage_qualification",
        "tests": [
            {
                "test_name": "redis_owner_outage_qualification_reports_bounded_recovery",
                "ignored": False,
            }
        ],
        "timeout_ms": 300_000,
    },
    "issue-357-fault": {
        "cargo_features": ["coordination", "redis"],
        "manifest": "crates/mesh-cache-distributed/Cargo.toml",
        "test_target": "process_peer_crash_qualification",
        "tests": [
            {
                "test_name": "abrupt_peer_process_crash_recovers_bounded_work",
                "ignored": True,
            }
        ],
        "timeout_ms": 300_000,
    },
    "issue-360-fault": {
        "cargo_features": ["cache-cancellation-qualification"],
        "manifest": "crates/mesh-transport/Cargo.toml",
        "test_target": "cache_cancellation_qualification",
        "tests": [
            {
                "test_name": "http2_cache_transfer_cancellation_qualification",
                "ignored": False,
            },
            {
                "test_name": "http3_cache_transfer_cancellation_qualification",
                "ignored": False,
            },
        ],
        "timeout_ms": 300_000,
    },
    "issue-363-corrupt-cache": {
        "cargo_features": ["disk"],
        "manifest": "crates/mesh-cache-distributed/Cargo.toml",
        "test_target": "engine",
        "tests": [
            {
                "test_name": "corruption::corruption_qualification_joins_faults_fallback_cleanup_and_restart",
                "ignored": False,
            }
        ],
        "timeout_ms": 300_000,
    },
    "issue-364-budget-pressure": {
        # This test's own report is labeled all-features. Spell out every
        # manifest feature because the integration gate rejects --all-features.
        "cargo_features": ["disk", "pending", "store", "tables", "turn"],
        "manifest": "crates/mesh-cache/Cargo.toml",
        "test_target": "pressure_qualification",
        "tests": [
            {
                "test_name": "shared_memory_and_disk_pressure_emits_a_reproducible_report",
                "ignored": False,
            }
        ],
        "timeout_ms": 300_000,
    },
    "payload-integrity": {
        "cargo_features": ["cache-cancellation-qualification"],
        "manifest": "crates/mesh-transport/Cargo.toml",
        "test_target": "cache_cancellation_qualification",
        "tests": [
            {
                "test_name": "http3_large_reference_peer_disk_qualification",
                "ignored": False,
            }
        ],
        "timeout_ms": 300_000,
    },
}


def external_path(value, label):
    path = Path(value)
    if path.is_symlink():
        raise ValueError(f"{label} must not be a symbolic link")
    resolved = path.resolve()
    if resolved == ROOT or ROOT in resolved.parents:
        raise ValueError(f"{label} must be outside the candidate checkout")
    return resolved


def profile_features(values):
    if not values:
        raise ValueError("at least one --feature is required")
    if any(not FEATURE.fullmatch(value) for value in values):
        raise ValueError("features must be valid Cargo feature names")
    if len(values) != len(set(values)):
        raise ValueError("candidate profile features must be unique")
    return sorted(values)


def cargo_test_argv(spec, test):
    cargo_features = test.get("cargo_features", spec["cargo_features"])
    argv = [
        "cargo",
        "test",
        "--locked",
        "--no-default-features",
    ]
    if cargo_features:
        argv.extend(["--features", ",".join(cargo_features)])
    argv.extend(
        [
            "--manifest-path",
            test.get("manifest") or spec["manifest"],
            "--test",
            test.get("test_target") or spec["test_target"],
            "--",
            # With one test thread, --nocapture can interleave a JSON
            # observation with the harness's "test ... ok" status line.
            "--show-output",
        ]
    )
    if test["ignored"]:
        argv.append("--ignored")
    argv.extend(["--exact", test["test_name"]])
    return argv


def cargo_invocation(spec, test):
    return {
        "argv": cargo_test_argv(spec, test),
        "test_name": test["test_name"],
        "timeout_ms": spec["timeout_ms"],
    }


def cargo_case(case_id, spec, features):
    invocations = [cargo_invocation(spec, test) for test in spec["tests"]]
    case = {
        "case_id": case_id,
        "kind": "cargo-test",
        "feature_set": features,
        "cargo_features": spec["cargo_features"],
    }
    if "mixed_version_report" in spec:
        case["mixed_version_report"] = spec["mixed_version_report"]
    if len(invocations) == 1:
        case.update(invocations[0])
    else:
        case["test_invocations"] = invocations
    return case


def build_plan(features, report_dir, output_file):
    features = profile_features(features)
    report_dir = Path(report_dir).resolve()
    output_file = Path(output_file).resolve()
    if report_dir == output_file or report_dir in output_file.parents:
        raise ValueError("output plan must not be inside the report directory")
    cases = []
    for case_id in CASE_IDS:
        if case_id in SCENARIO_CASES:
            spec = SCENARIO_CASES[case_id]
            report = os.path.relpath(report_dir / spec["report"], output_file.parent)
            cases.append(
                {
                    "case_id": case_id,
                    "kind": "mesh-qualify",
                    "feature_set": features,
                    "scenario_features": spec["scenario_features"],
                    "report": report,
                    "scenario": spec["scenario"],
                }
            )
        elif case_id in CARGO_CASES:
            case = cargo_case(case_id, CARGO_CASES[case_id], features)
            if "mixed_version_report" in case:
                case["mixed_version_report"] = os.path.relpath(
                    report_dir / case["mixed_version_report"], output_file.parent
                )
            cases.append(case)
        else:
            raise ValueError(f"{case_id} has no qualification adapter")
    return {"schema": 1, "cases": cases}


def render(plan):
    return json.dumps(plan, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def write_plan(path, plan):
    if path.exists() and path.is_symlink():
        raise ValueError("output plan must not be a symbolic link")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render(plan), encoding="utf-8")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--feature", action="append", dest="features", required=True)
    parser.add_argument("--report-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        features = profile_features(args.features)
        report_dir = external_path(args.report_dir, "report directory")
        output = external_path(args.output, "output plan")
        if report_dir.exists() and not report_dir.is_dir():
            raise ValueError("report directory is not a directory")
        plan = build_plan(features, report_dir, output)
        write_plan(output, plan)
    except (OSError, ValueError) as error:
        print(f"mesh integration plan failed: {error}", file=sys.stderr)
        return 2

    print(f"wrote complete #373 plan to {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
