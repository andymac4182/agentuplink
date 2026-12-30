"""Exercise the workspace report reader without running the solvers."""

from pathlib import Path
import runpy
import unittest

HERE = Path(__file__).resolve().parent
verify = runpy.run_path(str(HERE / "verify.py"))["verify_report"]
report = runpy.run_path(str(HERE.parent / "kani_fixtures.py"))["report"]


class WorkspaceReports(unittest.TestCase):
    def test_valid_report(self):
        verify(report("sample", dead=("helper.panic.3",)), {"sample": 2}, crate="sample")

    def test_inconsistent_reports(self):
        edits = {
            "summary": lambda r, h: r["summary"].update(failed=1),
            "boolean count": lambda r, h: r["summary"].update(successful=True),
            "expected panic": lambda r, h: h["attributes"].update(should_panic=True),
            "unresolved check": lambda r, h: h["checks"]["unknown"].append("unresolved"),
            "duplicate cover": lambda r, h: h["covers"]["satisfied"].append("same"),
            "truncated warning": lambda r, h: h.update(warnings_truncated=1),
            "disabled check": lambda r, h: r["configuration"]["checks"].update(unwinding="false"),
            "missed cover": lambda r, h: h["covers"].update(satisfied=["same"], unsatisfiable=["other"]),
            "incomplete proof": lambda r, h: h["outcome"].update(kind="TIMEOUT"),
            "error verdict": lambda r, h: h["outcome"].update(verdict="FAILURE"),
            "missing fields": lambda r, h: h.pop("failed_properties"),
            "unrecognized status": lambda r, h: h["covers"].update(skipped=[]),
            "version drift": lambda r, h: r["tools"].update(kani="0.70.0"),
            "duplicate harness": lambda r, h: r["harnesses"].append(h),
            "unsupported operation": lambda r, h: h["unsupported_constructs"].append(
                dict(id="guard", status="UNREACHABLE", **{"class": "unsupported_construct"})),
        }
        for case, edit in edits.items():
            with self.subTest(case=case), self.assertRaises(SystemExit):
                obj = report("sample")
                edit(obj, obj["harnesses"][0])
                verify(obj, {"sample": 2}, crate="sample")

    def test_unreachable_properties(self):
        for prop in ("helper.assertion.1", "sample.panic.1", "helper.unwind.1"):
            with self.subTest(prop=prop), self.assertRaises(SystemExit):
                verify(report("sample", dead=(prop,)), {"sample": 2}, crate="sample")

    def test_intrinsic_exceptions_are_scoped(self):
        byte = "kani::rustc_intrinsics::ptr_offset_from::<u8>.assertion.1"
        vector = "kani::rustc_intrinsics::ptr_offset_from::<std::vec::Vec<u8>>.assertion.1"
        for name, prop in (
            ("scanner_accepts_bulk", byte),
            ("pubsub_empty_family_consumes_exactly_one_null_acknowledgement", vector),
        ):
            obj = report(name, dead=(prop,))
            verify(obj, {name: 2}, crate="redis-transport")
            with self.assertRaises(SystemExit):
                verify(obj, {name: 2}, crate="mesh-transport")
            for wrong_name, wrong_prop in (("another", prop), (name, byte if prop == vector else vector),
                                           (name, prop + "0")):
                with self.subTest(name=wrong_name, prop=wrong_prop), self.assertRaises(SystemExit):
                    verify(report(wrong_name, dead=(wrong_prop,)), {wrong_name: 2}, crate="redis-transport")


if __name__ == "__main__":
    unittest.main()
