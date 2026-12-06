"""Every guard-deletion anchor still resolves in the tree it mutates.

docs/tasks.md E1-16: a refactor moved or rewrote guards that the deletion
harnesses anchor on, and 55 cases across four harnesses went stale.  A stale
anchor means the case cannot run at all, so the guard it names is no longer
measured -- and nothing said so, because the harnesses are only run by hand
and take hours.  Each harness has a read-only `--check-anchors` that resolves
every anchor and builds nothing; this runs all of them and is cheap enough for
hosted CI on every push.

`scripts/test_guard_outcomes.py` holds the same rule among many others, but it
is a local suite that hosted CI does not run.  This file is only the part that
goes red when product code moves under an anchor.

Run with `python3 scripts/test_guard_anchors.py`.  No cargo, no network.
"""

import re
import subprocess
import sys
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent

#: The harnesses known to support `--check-anchors`.  Discovery below may find
#: more, and those are checked too; it may never find fewer, so a rename or a
#: lost flag cannot quietly shrink what this covers.
KNOWN_HARNESSES = {
    "acp-guard-deletion.py",
    "fs-guard-deletion.py",
    "m0-guard-exit-codes.py",
    "m3-guard-deletion.py",
    "m5-guard-deletion.py",
    "m6-guard-client-bundle-sentinel.py",
}

CHECKED = re.compile(r"checked (\d+) anchors across (\d+) suite")


def discover():
    """Every script that defines the flag, other than the shared module and tests."""
    return {
        path.name
        for path in SCRIPTS.glob("*.py")
        if not path.name.startswith("test_")
        and path.name != "guard_outcomes.py"
        and '"--check-anchors"' in path.read_text(encoding="utf-8")
    }


def check_anchors(name):
    return subprocess.run(
        [sys.executable, str(SCRIPTS / name), "--check-anchors"],
        cwd=SCRIPTS.parent, capture_output=True, text=True, timeout=300,
    )


class GuardAnchorsResolve(unittest.TestCase):
    def test_discovery_still_finds_every_known_harness(self):
        missing = sorted(KNOWN_HARNESSES - discover())
        self.assertEqual(
            missing, [],
            f"harness(es) no longer found with a --check-anchors flag: {missing}",
        )

    def test_every_harness_reports_a_clean_non_empty_sweep(self):
        for name in sorted(discover() | KNOWN_HARNESSES):
            with self.subTest(harness=name):
                result = check_anchors(name)
                output = result.stdout + result.stderr
                problems = [
                    line for line in output.splitlines()
                    if "STALLED" in line or "AMBIGUOUS" in line
                ]
                self.assertEqual(
                    result.returncode, 0,
                    f"{name} --check-anchors exited {result.returncode}; "
                    f"{len(problems)} stale or ambiguous anchor(s):\n"
                    + "\n".join(problems or output.splitlines()[-20:]),
                )
                self.assertEqual(problems, [], f"{name} reported anchor problems")
                # An exit of 0 is evidence only if the run says how much it
                # looked at: a sweep of nothing is also clean.
                counted = CHECKED.search(result.stdout)
                self.assertIsNotNone(
                    counted, f"{name} did not report how many anchors it checked:\n{output}"
                )
                self.assertGreater(int(counted.group(1)), 0, f"{name} checked no anchors")
                self.assertIn("every anchor resolves to exactly one occurrence", result.stdout)
                print(f"{name}: {counted.group(0)}(s), all resolve", file=sys.stderr)

    def test_a_missing_anchor_is_reported_and_fails(self):
        """The shared resolver this all rests on goes red for a stale anchor."""
        sys.path.insert(0, str(SCRIPTS))
        import contextlib
        import io
        import tempfile

        from guard_outcomes import check_anchors as resolve

        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "guard.rs"
            source.write_text("fn guard() -> bool {\n    real_check()\n}\n", encoding="utf-8")
            captured = io.StringIO()
            with contextlib.redirect_stdout(captured):
                stale = resolve("test", [("suite", "moved", [(source, "old_check()", "true")])])
                clean = resolve("test", [("suite", "kept", [(source, "real_check()", "true")])])
        self.assertEqual((stale, clean), (1, 0), captured.getvalue())
        self.assertIn("STALLED", captured.getvalue())


if __name__ == "__main__":
    unittest.main()
