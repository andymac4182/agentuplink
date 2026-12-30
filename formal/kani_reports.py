"""Validate positive and mutation Kani 0.1.0 reports for both formal runners."""

import re

KANI = "0.69.0"

REQUIRED_CHECKS = (
    "memory_safety",
    "overflow",
    "unwinding",
    "undefined_function",
    "assertion_reach_checks",
)


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def check_harness(h, required, negative, allowed_assertions, allowed_panics):
    """Check both modes, including paths the pinned negative reader skips."""
    name = h["name"]
    outcome = h.get("outcome")
    kind = outcome.get("kind") if isinstance(outcome, dict) else None
    require(kind == "COMPLETED", f"Kani harness did not complete in {name}: {kind}")
    verdict = "SUCCESS" if negative is None else "FAILURE"
    require(outcome == {"kind": "COMPLETED", "verdict": verdict}, f"Unexpected verdict in {name}")
    check, cover = h["checks"], h["covers"]
    failed = h["failed_properties"]
    guards = h["unsupported_constructs"]
    require(isinstance(failed, list) and isinstance(guards, list), f"Invalid properties in {name}")
    require(h["attributes"]["kind"] == "Proof" and h["attributes"]["should_panic"] is False
            and h["has_refcount_caveat"] is False, f"Incomplete proof in {name}")
    require(h["warnings"] == [] and type(h["warnings_truncated"]) is int
            and h["warnings_truncated"] == 0, f"Verifier warning in {name}")
    require(all(p["class"] == "unsupported_construct" and p["status"] == "SUCCESS"
                for p in guards), f"Unsupported operation in {name}")
    require(all(type(n) is int and n >= 0 for n in
                (h["n_properties"], h["n_failed"], check["total"], check["success"], cover["total"])),
            f"Invalid property count in {name}")
    ids = [p["id"] for p in guards]
    for bucket, categories in ((check, ["failure", "unreachable"]),
                               (cover, ["satisfied", "unsatisfiable", "unreachable"])):
        # Accept only the known 0.1.0 buckets. Account for every ID exactly
        # once, including a failure recorded only in checks.failure.
        rest = {k: v for k, v in bucket.items() if k not in categories and k != "total"}
        empty = dict(unknown=[], other=[], undetermined=[], error=[])
        if bucket is check:
            empty["success"] = check["success"]
        require(rest == empty, f"Unresolved or unknown status in {name}")
        require(all(isinstance(bucket[k], list) for k in categories), f"Invalid IDs in {name}")
        ids.extend(i for k in categories for i in bucket[k])
        require(bucket["total"] == bucket.get("success", 0) + sum(len(bucket[k]) for k in categories),
                f"Incomplete result counts in {name}")
    require(all(isinstance(i, str) and i for i in ids) and len(set(ids)) == len(ids),
            f"Bad or repeated property ID in {name}")
    require(h["n_properties"] == check["total"] + cover["total"]
            and cover["total"] == required > 0 and check["success"] >= len(guards),
            f"Inconsistent property counts in {name}")
    require(h["n_failed"] == len(failed) == len(check["failure"]) == int(negative is not None)
            and [p["id"] for p in failed] == check["failure"], f"Missing or collateral failure in {name}")

    if negative is None:
        # A dead assertion could hide a vacuous proof. A dead panic endpoint
        # instead records that the corresponding panic path is impossible.
        # The runner may allow individual compiler-generated IDs for this harness.
        dead_assertions = [i for i in check["unreachable"]
                           if re.search(r"(?:^|\.)assertion\.\d+$", i)]
        other_dead = [i for i in check["unreachable"]
                      if not re.search(r"(?:^|\.)(?:panic|assertion)\.\d+$", i)]
        unclassified_assertions = [i for i in dead_assertions
                                   if i not in allowed_assertions]
        require(not unclassified_assertions,
                f"Unreachable assertion in {name}: {unclassified_assertions}")
        require(not other_dead, f"Unclassified dead diagnostic in {name}: {other_dead}")
        unreachable_harness = [i for i in check["unreachable"] if i.startswith(name + ".")]
        unallowed_harness = [i for i in unreachable_harness
                             if i not in allowed_panics]
        require(not unallowed_harness,
                f"Unreachable harness property in {name}: {unallowed_harness}")
        require(h["failure_kind"] == "NONE" and check["success"] > len(guards)
                and len(cover["satisfied"]) == required, f"Incomplete positive evidence in {name}")
        return

    # An intentional assertion failure can cut off later assertions and
    # covers. Give those no credit. Reject even an unreachable unwind guard.
    kinds = {"assertion": "OTHER", "panic": "PANICS_ONLY"}
    require(all(re.search(r"(?:^|\.)(?:assertion|panic)\.\d+$", i) for i in check["unreachable"]),
            f"Unclassified dead diagnostic in {name}")
    p, = failed
    kind = p["class"]
    require(kind in kinds and h["failure_kind"] == kinds[kind] and p["status"] == "FAILURE"
            and re.search(rf"(?:^|\.){kind}\.\d+$", p["id"])
            and p["description"] in (negative, f'"{negative}"', f"assertion failed: {negative}"),
            f"Wrong counterexample in {name}")


def validate(report, expected, negative=None, *, allowed_assertions=None, allowed_panics=()):
    """Require a complete inventory and consistent status, property and summary counts."""
    try:
        require(report["schema_version"] == "0.1.0", "Unexpected Kani report format")
        require(report["run_state"] == "COMPLETE" and report["outcome"]["kind"] == "COMPLETED",
                "Incomplete Kani run")
        tools = report["tools"]
        require(tools["kani"] == KANI and tools["cbmc"].startswith("6.11.0 ")
                and tools["rustc"] == "1.102.0-beta.1 (0330530c0 2026-12-21)",
                "Unexpected Kani tool versions")
        config = report["configuration"]
        flags = config["checks"]
        require(all(flags[k] is True for k in REQUIRED_CHECKS)
                and flags["prove_safety_only"] is False and config["cbmc_args"] == [],
                "Missing required verifier checks")
        hs = report["harnesses"]
        require(expected and all(type(n) is int and n > 0 for n in expected.values())
                and (negative is None or (negative and len(expected) == 1)),
                "Missing inventory or ambiguous mutation")
        require(isinstance(hs, list) and len(hs) == len(expected)
                and {h["name"] for h in hs} == set(expected), "Unexpected Kani harness inventory")
        for h in hs:
            name = h["name"]
            check_harness(h, expected[name], negative,
                          (allowed_assertions or {}).get(name, ()), allowed_panics)
        summary = report["summary"]
        require(all(type(n) is int for n in summary.values()) and summary == dict(
            total=len(hs), failed=int(negative is not None),
            successful=len(hs) if negative is None else 0,
            checks_total=sum(h["checks"]["total"] for h in hs),
            checks_success=sum(h["checks"]["success"] for h in hs),
            covers_total=sum(h["covers"]["total"] for h in hs),
            covers_satisfied=sum(len(h["covers"]["satisfied"]) for h in hs)),
            "Inconsistent Kani summary")
    except (KeyError, TypeError, AttributeError, ValueError) as exc:
        raise SystemExit(f"Malformed Kani report: {exc}") from exc
