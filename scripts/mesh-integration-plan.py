#!/usr/bin/env python3
"""Render the fixed, evidence-backed portion of the #373 mesh integration plan.

This command contains no user-supplied Cargo command surface. Cases are mapped
to fixed, exact test selectors or fixed mesh-qualify scenario identities. A
scope without a matching adapter is omitted and reported; the generated file
is intentionally rejected by mesh-integration-gate.py until every fixed case
has an authentic adapter.
"""

import argparse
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


SCENARIO_CASES = {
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


CARGO_CASES = {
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


BLOCKED_CASES = {
    "issue-354-fault": (
        "The authentic hedge receipt is the custom mesh measurement output, which "
        "the gate does not accept as a mesh-qualify record or exact Cargo test. Add "
        "a fixed adapter that validates the paired first-byte and midstream cases, "
        "verified operations, discarded bytes, cancellation, and cleanup."
    ),
    "issue-358-fault": (
        "The authentic two-carrier identity-rotation fixture is a standalone cargo "
        "run with its own output format. Add a mesh-qualify adapter that binds the "
        "candidate revision and feature profile, retains H2/H3 withdrawal and "
        "resumption observations, and verifies teardown."
    ),
    "issue-359-fault": (
        "The existing directional partition evidence is multi-run measurement output, "
        "and its Redis-backed stale-owner fencing clause remains open. Add a fixed "
        "qualification adapter covering both loss directions, healing, stale-owner "
        "refusal, exact side-effect counts, and resource cleanup."
    ),
    "issue-371-relay-forwarding": (
        "The production multi-relay forwarding test in the pinned tree is ignored, "
        "and the current gate rejects that exact opt-in. The documented H3 witness "
        "still has a synthetic owner callback and leaves owner dispatch and send "
        "lifecycle scope open. Add a fixed real-relay scenario adapter with exact "
        "request/response bytes, per-owner dispatch counts, refusal/no-replay cases, "
        "and joined cleanup."
    ),
    "issue-372-opt-in-catalog": (
        "The catalog task still lacks one integrated managed-Redis receipt covering "
        "the relay lanes, a real restart, and two-version rollout plus rollback. Add "
        "a fixed adapter that runs those paths and records lane, version, fencing, "
        "side-effect, and cleanup evidence."
    ),
    "identity-isolation": (
        "The production identity-rotation receipt uses the separate cargo-run "
        "fixture. The available synthetic H3 membership test is not a substitute for "
        "the H2/H3 certificate rotation case. Add the fixed mesh-qualify adapter "
        "described for issue-358-fault."
    ),
    "dispatch-certainty": (
        "The fixed dispatch scope requires the real relay owner path and side-effect "
        "counts. Existing cache uncertainty tests and the boundary-only H3 witness "
        "do not prove production relay dispatch. Add the fixed real-relay adapter "
        "described for issue-371-relay-forwarding."
    ),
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
    cargo_features = spec["cargo_features"]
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
            spec["manifest"],
            "--test",
            spec["test_target"],
            "--",
            "--nocapture",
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
            cases.append(cargo_case(case_id, CARGO_CASES[case_id], features))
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

    mapped = {case["case_id"] for case in plan["cases"]}
    blockers = [case_id for case_id in CASE_IDS if case_id not in mapped]
    if blockers:
        print(
            f"wrote diagnostic plan with {len(mapped)} of {len(CASE_IDS)} fixed cases; "
            "the gate will reject its missing scopes",
            file=sys.stderr,
        )
        for case_id in blockers:
            print(f"BLOCKED {case_id}: {BLOCKED_CASES[case_id]}", file=sys.stderr)
        return 2
    print(f"wrote complete #373 plan to {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
