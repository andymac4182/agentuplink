"""Extra checks for catalog reports from the pinned 541dd60d runner."""

from contextlib import redirect_stdout
from io import StringIO
import re


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def check_harness(h, required, negative):
    """Check both modes, including paths the pinned negative reader skips."""
    name = h["name"]
    check, cover = h["checks"], h["covers"]
    failed = h["failed_properties"]
    guards = h["unsupported_constructs"]
    require(isinstance(failed, list) and isinstance(guards, list), f"Invalid properties in {name}")
    require(h["attributes"]["kind"] == "Proof" and h["attributes"]["should_panic"] is False
            and h["has_refcount_caveat"] is False, f"Incomplete proof in {name}")
    require(h["warnings"] == [] and h["warnings_truncated"] == 0, f"Verifier warning in {name}")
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
        # Classify every property, including helpers and closures, without
        # relying on its name or module prefix.
        dead_assertions = [i for i in check["unreachable"]
                           if re.search(r"(?:^|\.)assertion\.\d+$", i)]
        other_dead = [i for i in check["unreachable"]
                      if not re.search(r"(?:^|\.)panic\.\d+$", i)]
        require(not dead_assertions, f"Unreachable assertion in {name}: {dead_assertions}")
        require(not other_dead, f"Unclassified dead diagnostic in {name}: {other_dead}")
        require(not any(i.startswith(name + ".") for i in check["unreachable"]),
                f"Unreachable harness property in {name}")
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


def install(runner):
    """Wrap validate only in this private module. Leave the pinned file intact."""
    pinned_validate = runner.validate

    def validate(report, expected, negative):
        try:
            hs = report["harnesses"]
            require(expected and (negative is None or (negative and len(expected) == 1)),
                    "Missing inventory or ambiguous mutation")
            config = report["configuration"]
            flags = config["checks"]
            require(all(flags[k] is True for k in ("memory_safety", "overflow", "unwinding",
                        "undefined_function", "assertion_reach_checks"))
                    and flags["prove_safety_only"] is False and config["cbmc_args"] == [],
                    "Missing required verifier checks")
            for h in hs:
                check_harness(h, expected[h["name"]], negative)
            require(report["summary"] == dict(
                total=len(hs), failed=int(negative is not None),
                successful=len(hs) if negative is None else 0,
                checks_total=sum(h["checks"]["total"] for h in hs),
                checks_success=sum(h["checks"]["success"] for h in hs),
                covers_total=sum(h["covers"]["total"] for h in hs),
                covers_satisfied=sum(len(h["covers"]["satisfied"]) for h in hs)),
                "Inconsistent Kani summary")
            # Keep tool pins, mode, completion, verdict and inventory checks.
            # Do not print partial credit if a later harness fails.
            output = StringIO()
            with redirect_stdout(output):
                pinned_validate(report, expected, negative)
            print(output.getvalue(), end="", flush=True)
        except (KeyError, TypeError, AttributeError, ValueError) as exc:
            raise SystemExit(f"Malformed Kani report: {exc}") from exc

    runner.validate = validate


def self_test(validate):
    """Exercise the same entry point with synthetic 0.1.0 reports."""
    name = "batch::proofs::atomic_pipeline"
    helper = "batch::MultiplexedConnection::send_packed_commands::{closure#0}"
    reason = "request pipeline offset"
    cases = 0

    def prop(kind, message, index=1, status="FAILURE"):
        return {"id": f"{helper}.{kind}.{index}", "description": message, "status": status, "class": kind}

    def trial(*failed, dead=(), edit=None, edit_report=None, reject=None):
        nonlocal cases
        common = dict(unknown=[], other=[], undetermined=[], error=[])
        checks = dict(common, success=3, total=3 + len(dead) + len(failed),
                      failure=[p["id"] for p in failed], unreachable=list(dead))
        covers = dict(common, total=2, satisfied=["same", "distinct"], unsatisfiable=[], unreachable=[])
        negative = bool(failed)
        h = dict(
            name=name, outcome=dict(kind="COMPLETED", verdict="FAILURE" if negative else "SUCCESS"),
            attributes=dict(kind="Proof", should_panic=False), warnings=[], warnings_truncated=0,
            n_properties=checks["total"] + 2, n_failed=len(failed), has_refcount_caveat=False,
            failure_kind=("PANICS_ONLY" if all(p["class"] == "panic" for p in failed) else "OTHER")
            if negative else "NONE",
            unsupported_constructs=[], failed_properties=list(failed), checks=checks, covers=covers,
        )
        report = dict(
            schema_version="0.1.0", run_state="COMPLETE", outcome=dict(kind="COMPLETED"),
            tools=dict(kani="0.69.0", cbmc="6.11.0 synthetic",
                       rustc="1.102.0-beta.1 (0330530c0 2026-12-21)"),
            configuration=dict(checks=dict(memory_safety=True, overflow=True, unwinding=True,
                                           undefined_function=True, assertion_reach_checks=True,
                                           prove_safety_only=False), cbmc_args=[]),
            harnesses=[h], summary=dict(total=1, successful=int(not negative), failed=int(negative),
                                       checks_total=checks["total"], checks_success=3,
                                       covers_total=2, covers_satisfied=2),
        )
        if edit:
            edit(h)
        if edit_report:
            edit_report(report)
        try:
            with redirect_stdout(StringIO()):
                validate(report, {name: 2}, reason if negative else None)
        except SystemExit as exc:
            require(reject and reject in str(exc), f"Unexpected report rejection: {exc}")
        else:
            require(reject is None, f"Expected rejection for {reject}")
        cases += 1

    named = prop("panic", f'"{reason}"')
    trial()
    trial(named)
    trial(prop("assertion", reason))
    # An unreachable panic endpoint proves that panic path cannot occur. It
    # stays in the property inventory and is allowed in positive results.
    trial(dead=(helper + ".panic.2",))
    trial(dead=(name + ".assertion.7",), reject="Unreachable assertion")
    trial(dead=(name + ".panic.7",), reject="Unreachable harness property")
    trial(dead=(name + ".unwind.7",), reject="Unclassified dead diagnostic")
    for owner in (helper, "batch::proofs::submission", "helper"):
        trial(dead=(f"{owner}.assertion.7",), reject="Unreachable assertion")
        trial(dead=(f"{owner}.panic.7",))
        trial(dead=(f"{owner}.unwind.7",), reject="Unclassified dead diagnostic")
    for kind in ("unwind", "recursion", "unsupported_construct", "missing_definition"):
        trial(named, prop(kind, "additional failure"), reject="collateral failure")
        trial(prop(kind, reason), reject="Wrong counterexample")
    trial(named, prop("assertion", "unwinding assertion loop 2"), reject="collateral failure")
    trial(named, prop("assertion", "another ordinary assertion"), reject="collateral failure")
    trial(prop("panic", reason + " extra"), reject="Wrong counterexample")
    trial(named, dead=("helper.unwind.7",), reject="Unclassified dead diagnostic")
    trial(named, edit=lambda h: h["checks"].update(failure=["helper.unwind.1"]),
          reject="collateral failure")
    trial(edit=lambda h: h["covers"].update(satisfied=["same", "same"]), reject="repeated property")
    for args in ((), (named,)):
        trial(*args, edit=lambda h: h.update(unsupported_constructs=[
            prop("unsupported_construct", "unsupported operation", status="SUCCESS")]))
        for status in ("FAILURE", "UNDETERMINED", "UNREACHABLE"):
            guard = prop("unsupported_construct", "unsupported operation", status=status)
            trial(*args, edit=lambda h: h.update(unsupported_constructs=[guard]),
                  reject="Unsupported operation")
        trial(*args, edit=lambda h: h["checks"].update(unknown=["helper.unwind.1"]),
              reject="Unresolved")
        trial(*args, edit=lambda h: h["covers"].update(undetermined=["other"]), reject="Unresolved")
        trial(*args, edit=lambda h: h.update(warnings=["unwind"]), reject="Verifier warning")
        trial(*args, edit=lambda h: h.update(n_properties=99), reject="Inconsistent property counts")
        trial(*args, edit=lambda h: h.update(has_refcount_caveat=True), reject="Incomplete proof")
        trial(*args, edit=lambda h: h["outcome"].update(kind="TIMEOUT"), reject="did not complete")
        trial(*args, edit_report=lambda r: r["summary"].update(failed=42), reject="Inconsistent Kani summary")
        for flag in ("unwinding", "assertion_reach_checks"):
            trial(*args, edit_report=lambda r: r["configuration"]["checks"].update({flag: False}),
                  reject="Missing required verifier checks")
    print(f"Checked {cases} synthetic Kani reports", flush=True)
