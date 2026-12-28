"""Deterministic staging checks. No compiler, Kani or server is invoked."""

import ast
import os
from pathlib import Path
import re
import runpy
import subprocess
import unittest
from unittest.mock import patch


v = runpy.run_path(str(Path(__file__).with_name("verify.py")))
item = v["item"]
files = v["stage"]()


# Run the exact report regressions from the same Git pin. Only intercept
# the fixture module's import so it sees the in-memory verifier we use.
fixture_path = v["HERE"].parent / "test_verify_kani.py"
fixtures = {"__name__": "redis_reports", "__file__": str(fixture_path)}
with patch.object(runpy, "run_path", return_value=v["support"]) as load:
    exec(compile(v["reference"](fixture_path.name), str(fixture_path), "exec"), fixtures)
    load.assert_called_once_with(str(fixture_path.with_name("verify-kani.py")))
ReportTests = fixtures["ReportTests"]


def original_reply(revision):
    return subprocess.check_output(
        ["git", "--no-replace-objects", "show", f"{revision}:crates/redis-transport/src/reply.rs"],
        cwd=v["ROOT"], env=dict(os.environ, GIT_NO_LAZY_FETCH="1"), text=True,
    )


def reads(ends, cap, slots, mask):
    at = 0
    for stop in range(1, ends[-1] + 1):
        if stop != ends[-1] and not mask & (1 << (stop - 1)):
            continue
        while at < stop:
            yield at, stop
            end = next(end for end in ends if end > at)
            at = min(stop, end)
            if at >= cap:
                return
            if at == end:
                completed = ends.index(end) + 1
                later = len(ends) - completed
                if slots - completed < later or cap - at < 3 * later:
                    return


class Budget(unittest.TestCase):
    def test_pipeline_cut_domain(self):
        # Check the composition argument independently of the scanner.
        # Every split mask produces a series of reads. A boundary inside
        # a read leaves the same read end for the next scan.
        pipeline = item(files["scanner.rs"], "fn pipeline() {")
        wire = ast.literal_eval(re.search(r'const WIRE: &\[u8\] = (b"[^"]+");', pipeline)[1])
        ends = [m.end() for m in re.finditer(b"\r\n", wire)]
        self.assertEqual(ends, [4, 9, 12])
        schedules = edges = 0
        for count, total in enumerate(ends, 1):
            for cap in range(1, total + 2):
                for slots in range(1, count + 2):
                    reached = set()
                    for mask in range(1 << (total - 1)):
                        schedules += 1
                        reached.update(reads(ends[:count], cap, slots, mask))
                    domain = {(i, j) for i in range(min(cap, total)) for j in range(i + 1, total + 1)
                              if (i < 4 or (slots >= count and cap >= 4 + 3 * (count - 1)))
                              and (i < 9 or cap >= 12)}
                    self.assertEqual(reached, domain, (count, cap, slots))
                    edges += len(domain)
        self.assertEqual((schedules, edges), (114256, 3188))

    def test_contract_inputs(self):
        wire = v["ROOT"] / "tests/redis-transport-contract/tests/upstream/wire.rs"
        case = item(wire.read_text(), "async fn pipeline_at_cap() {")
        self.assertIn("const LIMIT: usize = 9;", case)
        examples = re.findall(r'\((b"[^"]+")(?:\.as_slice\(\))?, (true|false)\)', case)
        self.assertEqual(len(examples), 8)
        self.assertEqual([b for b, ok in examples if ok == "true"], [r'b":2\r\n:30\r\n"'])
        for literal, _ in examples:
            self.assertIn(literal, files["scanner.rs"])

    def test_native_silent_peer_cases_fit_the_suffix_domain(self):
        native = (v["CLIENT"] / "reply/budget.rs").read_text()
        case = item(native, "async fn a_silent_peer_cannot_stall_an_impossible_pipeline_suffix() {")
        frames = dict(re.findall(r'const (ARRAY|PONG): &\[u8\] = (b"[^"]+");', case))
        suffix = item(files["scanner.rs"], "fn suffix() {")
        self.assertEqual(frames, {"ARRAY": r'b"*1\r\n$-1\r\n"', "PONG": r'b"+PONG\r\n"'})
        self.assertIn(r'const SHORTEST: &[u8] = b"+\r\n";', suffix)
        self.assertIn("which < 3 && later <= 2 && spare <= 2", suffix)
        self.assertIn("extra <= 6 || (which == 1 && extra == 23)", suffix)
        for index, key in enumerate(("PONG", "ARRAY")):
            self.assertIn(f"{index} => {frames[key]}", suffix)
        cases = re.findall(r"\((ARRAY|PONG), (\d+), (\d+), (\d+), (true|false)\)", case)
        self.assertEqual(len(cases), 10)
        for key, remaining, cap, values, fits in cases:
            later = int(remaining)
            extra = int(cap) - len(ast.literal_eval(frames[key]))
            spare = int(values) - (2 if key == "ARRAY" else 1)
            self.assertTrue(0 <= later <= 2 and 0 <= spare <= 2)
            self.assertTrue(0 <= extra <= 6 or (key == "ARRAY" and extra == 23))
            self.assertEqual(extra >= 3 * later and spare >= later, fits == "true")

    def test_old_whole_is_the_original_transition(self):
        original = original_reply("296627147b8e443671a7486ad0f69d300a04dfab")
        mutant = v["mutate"](files, "old_whole")["reply.rs"]
        old = item(original, "    fn whole(&mut self, at: usize) -> Result<Scan, Violation> {")
        new = item(mutant, "    fn whole(&mut self, at: usize, owed: usize) -> Result<Scan, Violation> {")
        # Ignore the new parameter, its unused binding and comments only.
        body = [s for s in new.splitlines()[1:] if not s.lstrip().startswith("//") and s.strip() != "let _ = owed;"]
        self.assertEqual(body, old.splitlines()[1:])
        single = item(files["scanner.rs"], "fn held_open() {")
        self.assertEqual(single.count(".scan("), 1)
        self.assertIn(r's.scan(b":123456\r\n", if single { 1 } else { 2 })', single)

    def test_old_values_is_the_byte_only_transition(self):
        original = original_reply("c5e60ea9008c08ea2d504d34d5a8267e60b315a3")
        mutant = v["mutate"](files, "old_values")["reply.rs"]
        header = "    fn whole(&mut self, at: usize, owed: usize) -> Result<Scan, Violation> {"

        def body(source):
            return [s for s in item(source, header).splitlines() if not s.lstrip().startswith("//")]

        self.assertEqual(body(mutant), body(original))
        single = item(files["scanner.rs"], "fn exhausted_values() {")
        self.assertEqual(single.count(".scan("), 1)
        self.assertIn("scanner(32, 2)", single)
        self.assertIn(r's.scan(b"*1\r\n$-1\r\n", if single { 1 } else { 2 })', single)

    def test_controls_are_isolated_and_require_unique_sites(self):
        v["preflight"](files)
        for key, (_, path, old, _, _) in v["CONTROLS"].items():
            with self.subTest(control=key):
                changed = v["mutate"](files, key)
                self.assertEqual([p for p in files if files[p] != changed[p]], [path])
                self.assertNotIn(path, v["PROOFS"])
                with self.assertRaises(SystemExit):
                    v["mutate"]({**files, path: files[path] + old}, key)
        self.assertEqual(files, v["stage"]())

    def test_every_exit_has_a_distinct_debt_control(self):
        call = "return self.whole(at, owed);"
        original = files["reply.rs"]
        self.assertEqual(original.count(call), 3)
        changed = {v["mutate"](files, key)["reply.rs"]
                   for key in ("fast_exit", "number_exit", "text_body_exit")}
        self.assertEqual(len(changed), 3)
        for source in changed:
            self.assertEqual(source.count(call), 2)
            self.assertEqual(source.replace("return self.whole(at, 1);", call), original)


if __name__ == "__main__":
    unittest.main()
