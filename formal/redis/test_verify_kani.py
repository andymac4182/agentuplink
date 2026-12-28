"""Private in-memory Kani 0.69 report fixtures. No solver or Cargo needed."""

from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import runpy
import unittest


verify = runpy.run_path(str(Path(__file__).with_name("verify-kani.py")))
NAME = "shared::proofs::transport_collect"
HELPER = "shared::proofs::mailbox::collect"
REASON = "cancelled arrival kept queue credit"


def prop(kind, text, n=1, status="FAILURE"):
    return {"id": f"{HELPER}.{kind}.{n}", "class": kind, "status": status,
            "description": text, "file": "mailbox.rs", "line": "203", "trace_available": True}


def fixture(*failures, unreachable=()):
    """Keep all bucket counts consistent, including for mixed failures."""
    checks = {"total": 4 + len(failures) + len(unreachable), "success": 4,
              "failure": [p["id"] for p in failures], "unreachable": list(unreachable),
              "undetermined": [], "error": [], "unknown": [], "other": []}
    covers = {"total": 3, "satisfied": [f"{HELPER}.cover.{i}" for i in range(1, 4)],
              "unsatisfiable": [], "unreachable": [], "undetermined": [], "error": [],
              "unknown": [], "other": []}
    kind = "NONE"
    if failures:
        kind = "PANICS_ONLY" if all(p["class"] == "panic" for p in failures) else "OTHER"
    h = {
        "name": NAME, "attributes": {"kind": "Proof", "should_panic": False},
        "outcome": {"kind": "COMPLETED", "verdict": "FAILURE" if failures else "SUCCESS"},
        "n_properties": checks["total"] + covers["total"], "n_failed": len(failures),
        "failure_kind": kind, "failed_properties": list(failures),
        "unsupported_constructs": [p for p in failures if p["class"] == "unsupported_construct"],
        "has_refcount_caveat": False, "warnings": [], "warnings_truncated": 0,
        "checks": checks, "covers": covers,
    }
    return {
        "schema_version": "0.1.0", "run_state": "COMPLETE", "outcome": {"kind": "COMPLETED"},
        "tools": {"kani": "0.69.0", "cbmc": "6.11.0 (cbmc-6.11.0)",
                  "rustc": "1.102.0-beta.1 (0330530c0 2026-12-21)"},
        "configuration": {"checks": {"memory_safety": True, "overflow": True, "unwinding": True,
                                      "undefined_function": True, "assertion_reach_checks": True,
                                      "prove_safety_only": False}, "cbmc_args": []},
        "harnesses": [h],
        "summary": {"total": 1, "successful": int(not failures), "failed": int(bool(failures)),
                    "checks_total": checks["total"], "checks_success": checks["success"],
                    "covers_total": 3, "covers_satisfied": 3},
    }


def mutant(*extra):
    return fixture(prop("panic", f'"{REASON}"'), *extra)


def validate(report, negative=None):
    output = StringIO()
    with redirect_stdout(output):
        verify["validate"](report, {NAME: 3}, negative)
    return output.getvalue()


class ReportTests(unittest.TestCase):
    def test_valid_reports(self):
        self.assertIn(NAME, validate(fixture()))
        self.assertIn(NAME, validate(mutant(), REASON))
        self.assertIn(NAME, validate(fixture(prop("assertion", REASON)), REASON))

    def test_unreachable_oracles(self):
        for owner in (NAME, HELPER, "helper", "timers::expire", "crate::nested::f::{{closure}}"):
            for kind in ("assertion", "panic"):
                with self.subTest(owner=owner, kind=kind), self.assertRaisesRegex(SystemExit, "nreachable"):
                    validate(fixture(unreachable=[f"{owner}.{kind}.8"]))

    def test_wrong_failure(self):
        for failure in (prop("panic", "another assertion"), prop("panic", REASON + " suffix"),
                        prop("unsupported_construct", REASON), prop("unwind", REASON)):
            with self.subTest(failure=failure), self.assertRaises(SystemExit):
                validate(fixture(failure), REASON)

    def test_collateral_with_named_failure(self):
        for other in (prop("unwind", "unwinding assertion loop 2"),
                      prop("recursion", "recursion unwinding assertion"),
                      prop("unsupported_construct", "not currently supported by Kani"),
                      prop("missing_definition", "missing body"),
                      prop("assertion", "unwinding assertion loop 4"),
                      prop("panic", "not currently supported by Kani", 2)):
            with self.subTest(other=other), self.assertRaises(SystemExit):
                validate(mutant(other), REASON)

    def test_independent_unsupported_list(self):
        for status in ("FAILURE", "UNREACHABLE", "UNDETERMINED", "UNKNOWN", "ERROR"):
            for report, reason in ((fixture(), None), (mutant(), REASON)):
                report["harnesses"][0]["unsupported_constructs"] = [
                    prop("unsupported_construct", "unsupported operation", status=status)]
                with self.subTest(status=status, reason=reason), self.assertRaises(SystemExit):
                    validate(report, reason)

    def test_warning_only(self):
        for message in ("unwinding assertion loop 6", "unsupported operation",
                        "not currently supported by Kani"):
            for report, reason in ((fixture(), None), (mutant(), REASON)):
                report["harnesses"][0]["warnings"] = [
                    {"message": message, "truncated": False, "original_chars": None}]
                with self.subTest(message=message, reason=reason), self.assertRaises(SystemExit):
                    validate(report, reason)

    def test_unknown_in_either_bucket(self):
        for section in ("checks", "covers"):
            for field in ("unknown", "error", "undetermined", "other"):
                for report, reason in ((fixture(), None), (mutant(), REASON)):
                    report["harnesses"][0][section][field] = ["helper.unwind.1"]
                    with self.subTest(section=section, field=field, reason=reason), self.assertRaises(SystemExit):
                        validate(report, reason)

    def test_failure_in_checks_only(self):
        report = mutant()
        report["harnesses"][0]["checks"]["failure"].append("helper.unwind.2")
        with self.assertRaises(SystemExit):
            validate(report, REASON)

    def test_counts_and_caveats(self):
        for field, value in (("n_failed", 2), ("n_properties", 0), ("failure_kind", "ERROR"),
                             ("warnings_truncated", 1), ("has_refcount_caveat", True)):
            for report, reason in ((fixture(), None), (mutant(), REASON)):
                report["harnesses"][0][field] = value
                with self.subTest(field=field, reason=reason), self.assertRaises(SystemExit):
                    validate(report, reason)

    def test_mutation_is_not_positive_coverage(self):
        dead = f"{HELPER}.panic.3"
        report = fixture(prop("panic", REASON), unreachable=[dead])
        covers = report["harnesses"][0]["covers"]
        covers["unreachable"].append(covers["satisfied"].pop())
        report["summary"]["covers_satisfied"] -= 1
        output = validate(report, REASON)
        self.assertIn(dead, output)
        self.assertIn("not credited", output)
        self.assertNotIn("covers reached", output)
        with self.assertRaises(SystemExit):
            validate(fixture(prop("panic", REASON), unreachable=[f"{HELPER}.unwind.4"]), REASON)

    def test_distinct_ordinary_counterexamples(self):
        # A missing budget reset can also fail the next answer assertion.
        report = mutant(prop("assertion", "assertion failed: next_answer.is_ok()"))
        self.assertIn("Expected counterexample", validate(report, REASON))

    def test_unsupported_guard_is_not_itself_a_proof(self):
        report = fixture()
        h = report["harnesses"][0]
        guards = [prop("unsupported_construct", "unsupported operation", i, "SUCCESS")
                  for i in range(1, h["checks"]["success"] + 1)]
        h["unsupported_constructs"] = guards[:1]
        self.assertIn(guards[0]["id"], validate(report))
        h["unsupported_constructs"] = guards
        with self.assertRaises(SystemExit):
            validate(report)

    def test_failure_id_and_accounting_must_agree(self):
        report = mutant()
        report["harnesses"][0]["checks"]["failure"][0] = "helper.unwind.4"
        with self.assertRaises(SystemExit):
            validate(report, REASON)
        report = mutant()
        failure, = report["harnesses"][0]["failed_properties"]
        failure["class"] = "assertion"
        report["harnesses"][0]["failure_kind"] = "OTHER"
        with self.assertRaises(SystemExit):
            validate(report, REASON)

    def test_diagnostic_id_cannot_hide_in_another_bucket(self):
        for diagnostic in ("unwind", "unsupported_construct"):
            bad = f"driver::end.{diagnostic}.1"
            for report, reason in ((fixture(), None), (mutant(), REASON)):
                report["harnesses"][0]["covers"]["satisfied"][0] = bad
                with self.subTest(diagnostic=diagnostic, reason=reason), self.assertRaises(SystemExit):
                    validate(report, reason)
            report = mutant()
            covers = report["harnesses"][0]["covers"]
            covers["satisfied"].pop()
            covers["unreachable"].append(bad)
            report["summary"]["covers_satisfied"] -= 1
            with self.subTest(diagnostic=diagnostic), self.assertRaises(SystemExit):
                validate(report, REASON)

    def test_discharge_requires_a_real_guard_id(self):
        for report, reason in ((fixture(), None), (mutant(), REASON)):
            guard = prop("unsupported_construct", "unsupported operation", status="SUCCESS")
            guard["id"] = "driver::end.unwind.7"
            report["harnesses"][0]["unsupported_constructs"] = [guard]
            with self.subTest(reason=reason), self.assertRaises(SystemExit):
                validate(report, reason)

    def test_ill_formed_diagnostic_lists(self):
        for name in ("unsupported_constructs", "failed_properties"):
            for malformed in ("", {}):
                report = fixture()
                report["harnesses"][0][name] = malformed
                with self.subTest(name=name, malformed=malformed), self.assertRaises(SystemExit):
                    validate(report)

    def test_partial_or_inconsistent_run_produces_no_credit(self):
        for key in ("run_state", "summary", "mode", "disabled", "missing", "unexpected"):
            for report, reason in ((fixture(), None), (mutant(), REASON)):
                h = report["harnesses"][0]
                if key == "run_state":
                    report["run_state"] = "PARTIAL"
                elif key == "summary":
                    report["summary"]["failed"] += 1
                elif key == "mode":
                    h["attributes"]["should_panic"] = True
                elif key == "disabled":
                    report["configuration"]["checks"]["assertion_reach_checks"] = False
                elif key == "missing":
                    del h["unsupported_constructs"]
                else:
                    h["checks"]["unwind"] = ["helper.unwind.1"]
                output = StringIO()
                with self.subTest(key=key, reason=reason), redirect_stdout(output), self.assertRaises(SystemExit):
                    verify["validate"](report, {NAME: 3}, reason)
                self.assertEqual(output.getvalue(), "")

    def test_no_partial_credit_across_harnesses(self):
        report = fixture()
        other = fixture(unreachable=["second::helper.assertion.3"])["harnesses"][0]
        other["name"] = "second"
        report["harnesses"].append(other)
        report["summary"].update(total=2, successful=2, checks_total=9, checks_success=8,
                                 covers_total=6, covers_satisfied=6)
        output = StringIO()
        with redirect_stdout(output), self.assertRaisesRegex(SystemExit, "second::helper"):
            verify["validate"](report, {NAME: 3, "second": 3}, None)
        self.assertEqual(output.getvalue(), "")

    def test_duplicate_cover_is_not_an_extra_witness(self):
        report = fixture()
        covers = report["harnesses"][0]["covers"]
        covers["satisfied"].append(covers["satisfied"][0])
        with self.assertRaises(SystemExit):
            validate(report)


if __name__ == "__main__":
    unittest.main()
