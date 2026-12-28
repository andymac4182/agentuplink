"""Failure modes of the redis-rs crosswalk and the local results reader."""
from contextlib import redirect_stderr, redirect_stdout
import csv
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import audit
from inventory import Case, STREAM_PIN


class Decisions(unittest.TestCase):
    case = Case("redis/src/parser.rs", 12, "test", "integer")
    row = "12 | wire::check | - wire::guard | The second client rejects this type."

    def parse(self, text):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "review.cases"
            path.write_text(f"[{self.case.path}]\n{text}\n")
            return audit.mapping([self.case], path.parent)

    def test_source_must_be_known_and_unique(self):
        with self.assertRaisesRegex(ValueError, "unknown or ambiguous"):
            self.parse(self.row.replace("12", "13"))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.parse(self.row + "\n" + self.row.replace("12", "integer"))

    def test_seeds_require_their_own_check_even_if_excluded(self):
        seed = Case("afl/parser/in/big-number", 1, "seed", "big-number")
        with TemporaryDirectory() as directory:
            path = Path(directory) / "seed.cases"
            for other in ("wire::seeds::array", "- wire::refuses_resp3", "-"):
                path.write_text("[afl/parser/in]\nbig-number | - wire::seeds::big_number | "
                                + other + " | No arbitrary precision number.\n")
                with self.assertRaisesRegex(ValueError, "missing exact seed"):
                    audit.mapping([seed], path.parent)

    def test_newer_pin_can_extend_but_cannot_replace_decisions(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            addition = root / STREAM_PIN[:8] / "check.cases"
            addition.parent.mkdir()
            addition.write_text(f"[{self.case.path}]\n{self.row}\n")
            self.assertFalse(audit.mapping([self.case], root))
            newer = Case(self.case.path, 12, "test", "integer", revision=STREAM_PIN)
            self.assertIn(STREAM_PIN, newer.url)
            self.assertEqual(audit.mapping([newer], root)[newer][3], "50ff1eb9/check.cases:2")
            (root / "both.cases").write_text(addition.read_text())
            with self.assertRaisesRegex(ValueError, "duplicate"):
                audit.mapping([newer], root)

    def test_missing_decision(self):
        with redirect_stderr(StringIO()), self.assertRaisesRegex(ValueError, "1 missing"):
            audit.audit([self.case], self.parse(""), False)

    def test_invalid_targets(self):
        for name in ("=", "probe/unknown", "a::", "wire::x wire::x", "x -", "crate/check | ="):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.parse(self.row.replace("wire::check | - wire::guard", name if "|" in name else name + " | ="))

    def test_exclusion_with_guard_does_not_count(self):
        rows = self.parse(self.row)
        for run, status in [(False, "adaptation_mapped"), (True, "local_checks_passed")]:
            with redirect_stdout(StringIO()) as result:
                audit.write([self.case], rows, run)
            item, = csv.DictReader(result.getvalue().splitlines(), delimiter="\t")
            self.assertEqual(item["upstream_execution"], "not_run")
            self.assertEqual(item["transport"], status)
            self.assertEqual(item["twin_check_result"], "passed" if run else "not_run")
            self.assertEqual(item["twin"], "excluded")
            self.assertEqual(item["twin_checks"], "wire::guard")
            self.assertEqual(item["decision"], "review.cases:2")
            self.assertEqual(item["source"], self.case.url)

    def test_local_extensions_are_required_but_never_credited(self):
        both = " ".join(sorted(audit.PROBE_NAMES))
        rows = self.parse(f"12 | wire::check {both} | = | Check the client boundary.")
        with patch.object(audit, "execute", return_value=({"wire::check"}, audit.PROBE_NAMES)):
            with self.assertRaisesRegex(ValueError, "missing transport local checks"):
                audit.audit([self.case], rows, True, {"commands::server_time"})
            with self.assertRaisesRegex(ValueError, "local-only checks linked"):
                audit.audit([self.case], rows, True, {"wire::check"})

    def test_each_link_and_each_local_check_is_required(self):
        both = " ".join(sorted(audit.PROBE_NAMES))
        rows = self.parse(f"12 | wire::check {both} | - wire::guard {both} | Check the client boundary.")
        actual = [({"wire::check"}, audit.PROBE_NAMES), (set(), audit.PROBE_NAMES)]
        with patch.object(audit, "execute", side_effect=actual), redirect_stderr(StringIO()):
            with self.assertRaisesRegex(ValueError, "missing twin checks"):
                audit.audit([self.case], rows, True)
        with patch.object(audit, "execute", return_value=({"wire::check", "extra"}, audit.PROBE_NAMES)):
            with self.assertRaisesRegex(ValueError, "unmapped transport checks"):
                audit.audit([self.case], rows, True)


class Results(unittest.TestCase):
    def test_incomplete_or_ambiguous_test_run(self):
        test = "test wire::check ... ok\n"
        summary = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n"
        ok = test + summary
        self.assertEqual(audit.passed(ok), {"wire::check"})
        for log in (test, summary, ok + ok, ok + summary.replace("0 ignored", "1 ignored"),
                    ok.replace("0 filtered", "1 filtered"), ok.replace("1 passed", "2 passed")):
            with self.subTest(log=log), self.assertRaises(ValueError):
                audit.passed(log)

    def test_probe_parameter_cannot_be_missing_repeated_or_failed(self):
        self.assertEqual(len(audit.PROBE_ROWS), 78)
        header = "case,parameter,virtual_ms,result\n"
        rows = [f"{name},{arg},0,pass\n" for name, arg in sorted(audit.PROBE_ROWS)]
        good = header + "".join(rows)
        self.assertEqual(audit.probes(good), audit.PROBE_NAMES)
        for log in (good.replace("pass", "fail", 1), good.replace(rows[0], rows[1]), good + rows[0],
                    good.replace(rows[0], "")):
            with self.assertRaises(ValueError):
                audit.probes(log)


if __name__ == "__main__":
    unittest.main()
