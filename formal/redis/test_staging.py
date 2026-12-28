"""Cheap checks on Kani inputs. No verifier, compiler, network or service."""

from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import re
import runpy
import tempfile
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
kani = runpy.run_path(str(HERE / "verify-kani.py"))
ROOT = kani["ROOT"]


def sources(package):
    paths = [*package.glob("proof-*.rs"), *(package / "src").glob("*.rs")]
    return {p.relative_to(package): p.read_bytes() for p in paths}


class StagingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory(prefix="redis-staging-")
        cls.addClassCleanup(temp.cleanup)
        cls.work = Path(temp.name).resolve()
        if cls.work.is_relative_to(ROOT):
            raise SystemExit("Set TMPDIR outside the checkout")
        kani["stage"](cls.work)

    def test_sources_and_harnesses(self):
        for name in ("Cargo.toml", "Cargo.lock"):
            self.assertEqual((ROOT / name).read_bytes(), (self.work / name).read_bytes())
        modules = {HERE / "timers.rs": kani["TIMERS"]}
        for crate, registry in kani["PROOFS"].items():
            folder = Path("crates") / crate / "src"
            for src in (ROOT / folder).rglob("*.rs"):
                expected = src.read_bytes()
                if src.parent == ROOT / folder and src.stem in registry:
                    proof = HERE / "kani" / crate / src.name
                    modules[proof] = registry[src.stem]
                    path = json.dumps(str(proof), ensure_ascii=False)
                    expected += f'\n#[path = {path}]\nmod proofs;\n'.encode()
                staged = self.work / src.relative_to(ROOT)
                self.assertFalse(staged.samefile(src), src)
                self.assertEqual(staged.read_bytes(), expected, src)
        names = []
        for path, registered in modules.items():
            code = path.read_text()
            found = re.findall(r"^#\[kani::proof\]\n(?:#\[kani::unwind\(\d+\)\]\n)?fn (\w+)\(", code, re.M)
            self.assertEqual(len(found), code.count("#[kani::proof]"), path)
            self.assertCountEqual(found, registered, path)
            names.extend(found)
        self.assertEqual(len(names), len(set(names)))

    def test_production_reply_debt(self):
        # Pin the boundary where the driver supplies this request's debt.
        # Staging alone cannot type-check the model or prove parser behavior.
        package = self.work / "crates/redis-transport"
        answer = (package / "proof-replies.rs").read_text()
        scanner = (package / "src/reply.rs").read_text()
        self.assertEqual(answer.count("self.scanner.scan("), 1)
        self.assertIn("self.scanner.scan(rest, owed.left)?", answer)
        self.assertIn("fn scan(&mut self, input: &[u8], owed: usize)", scanner)
        self.assertIn("fn whole(&mut self, at: usize, owed: usize)", scanner)

    def test_controls_and_restoration(self):
        # Stop at the actual call boundary. A forced interruption tests
        # restoration without ever returning a synthetic solver result.
        class StopBeforeKani(Exception):
            pass

        suites = {c: kani["inventory"](c, set()) for c in kani["PROOFS"]}
        suites["timers"] = kani["TIMERS"]
        verify = kani["verify"]
        for control, (old, new, reason) in kani["CONTROLS"].items():
            with self.subTest(control=control):
                harness = kani["control_harness"](control)
                (suite, full), = ((s, n) for s, names in suites.items() for n in names
                                  if n.split("::")[-1] == harness)
                crate = "redis-twin" if suite == "timers" else suite
                package = self.work / "crates" / crate
                before = sources(package)
                module = "driver" if suite == "timers" else full.split("::")[0]
                if control in kani["REQUEST_CONTROLS"]:
                    module = "request"
                source = Path("src") / f"{module}.rs"
                # A separate connection can legitimately have the same line.
                # Only the targeted module and its extracts should change.
                self.assertEqual(before[source].count(old.encode()), 1)
                edits = dict(before)
                for path, body in before.items():
                    if path == source or path.name.startswith("proof-"):
                        edits[path] = body.replace(old.encode(), new.encode())
                self.assertNotEqual(edits[source], before[source])
                if module in ("shared", "request", "lane", "driver") or harness in (
                    "twin_checkout", "twin_recycle", "twin_indexed",
                ):
                    self.assertTrue(any(edits[p] != b for p, b in before.items() if p != source))

                def inspect(target, report, args, expected, negative, **options):
                    self.assertEqual(expected, {full: suites[suite][full]})
                    self.assertEqual(args[-3:], ["--exact", "--harness", full])
                    self.assertEqual(negative, reason)
                    self.assertEqual(sources(package), edits)
                    raise StopBeforeKani

                with patch.dict(verify.__globals__, run_kani=inspect), redirect_stdout(StringIO()):
                    with self.assertRaises(StopBeforeKani):
                        verify(self.work / "no-driver", self.work, self.work, suite, suites[suite],
                               timeout_seconds=1, selected=set(), mutate=control)
                self.assertEqual(sources(package), before)


if __name__ == "__main__":
    unittest.main()
