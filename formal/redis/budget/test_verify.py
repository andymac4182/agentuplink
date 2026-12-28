"""Deterministic staging checks. No compiler, Kani or server is invoked."""

import ast
import os
from pathlib import Path
import re
import runpy
import subprocess
import unittest


v = runpy.run_path(str(Path(__file__).with_name("verify.py")))
item = v["item"]
files = v["stage"]()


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
        for total in ends:
            for cap in range(1, total + 2):
                reached = set()
                for mask in range(1 << (total - 1)):
                    schedules += 1
                    at = 0
                    for stop in range(1, total + 1):
                        if stop != total and not mask & (1 << (stop - 1)):
                            continue
                        while at < stop and at < cap:
                            reached.add((at, stop))
                            at = min(stop, next(end for end in ends if end > at))
                domain = {(i, j) for i in range(min(cap, total)) for j in range(i + 1, total + 1)}
                self.assertEqual(reached, domain)
                edges += len(domain)
        self.assertEqual((schedules, edges), (29224, 1098))

    def test_contract_inputs(self):
        wire = v["ROOT"] / "tests/redis-transport-contract/tests/upstream/wire.rs"
        case = item(wire.read_text(), "async fn pipeline_at_cap() {")
        self.assertIn("const LIMIT: usize = 9;", case)
        examples = re.findall(r'\((b"[^"]+")(?:\.as_slice\(\))?, (true|false)\)', case)
        self.assertEqual(len(examples), 8)
        self.assertEqual([b for b, ok in examples if ok == "true"], [r'b":2\r\n:30\r\n"'])
        for literal, _ in examples:
            self.assertIn(literal, files["scanner.rs"])

    def test_old_whole_is_the_original_transition(self):
        original = subprocess.check_output(
            ["git", "--no-replace-objects", "show",
             "296627147b8e443671a7486ad0f69d300a04dfab:crates/redis-transport/src/reply.rs"],
            cwd=v["ROOT"], env=dict(os.environ, GIT_NO_LAZY_FETCH="1"), text=True,
        )
        mutant = v["mutate"](files, "old_whole")["reply.rs"]
        old = item(original, "    fn whole(&mut self, at: usize) -> Result<Scan, Violation> {")
        new = item(mutant, "    fn whole(&mut self, at: usize, owed: usize) -> Result<Scan, Violation> {")
        # Ignore the new parameter, its unused binding and comments only.
        body = [s for s in new.splitlines()[1:] if not s.lstrip().startswith("//") and s.strip() != "let _ = owed;"]
        self.assertEqual(body, old.splitlines()[1:])
        single = item(files["scanner.rs"], "fn held_open() {")
        self.assertEqual(single.count(".scan("), 1)
        self.assertIn(r's.scan(b":123456\r\n", if single { 1 } else { 2 })', single)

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

    def test_an_unwind_failure_cannot_count_as_a_control(self):
        message = v["CONTROLS"]["old_whole"][-1]
        failed = {"description": message, "status": "FAILURE"}
        unwind = {"description": "unwinding assertion loop 0", "status": "FAILURE"}
        result = dict(has_refcount_caveat=False, unsupported_constructs=[], failed_properties=[failed])
        v["check_control"](result, message)
        for failures in ([], [unwind], [failed, unwind]):
            with self.assertRaises(SystemExit):
                v["check_control"]({**result, "failed_properties": failures}, message)


if __name__ == "__main__":
    unittest.main()
