"""Synthetic report for the workspace and catalog verifier controls."""


def report(name, *, failed=(), dead=()):
    def unresolved():
        return dict(unknown=[], other=[], undetermined=[], error=[])

    checks = dict(unresolved(), success=3, total=3 + len(dead) + len(failed),
                  failure=[p["id"] for p in failed], unreachable=list(dead))
    covers = dict(unresolved(), total=2, satisfied=["same", "distinct"], unsatisfiable=[], unreachable=[])
    negative = bool(failed)
    h = dict(
        name=name, outcome=dict(kind="COMPLETED", verdict="FAILURE" if negative else "SUCCESS"),
        attributes=dict(kind="Proof", should_panic=False), warnings=[], warnings_truncated=0,
        n_properties=checks["total"] + 2, n_failed=len(failed), has_refcount_caveat=False,
        failure_kind=("PANICS_ONLY" if all(p["class"] == "panic" for p in failed) else "OTHER")
        if negative else "NONE",
        unsupported_constructs=[], failed_properties=list(failed), checks=checks, covers=covers,
    )
    return dict(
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
