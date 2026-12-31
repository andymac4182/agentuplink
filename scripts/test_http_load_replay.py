"""Guard the isolated digest experiment and its balanced measurement plan."""

from collections import Counter
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import shutil
import subprocess
import tempfile
import tomllib
import unittest

spec = spec_from_file_location("replay", Path(__file__).with_name("http-load-replay.py"))
replay = module_from_spec(spec)
spec.loader.exec_module(replay)


class ReplayComparison(unittest.TestCase):
    def test_eight_pairs_balance_build_and_profile_order(self):
        rows = list(replay.trials())
        self.assertEqual(len(rows), 16)
        order = Counter()
        for i in range(8):
            a, b = rows[2 * i:2 * i + 2]
            for label, build, profiles in (a, b):
                self.assertEqual(label, f"pair-{i + 1:02d}-{build}")
                self.assertEqual(sorted(profiles.split(",")), ["download", "upload"])
            self.assertEqual(a[2], b[2])
            self.assertEqual({a[1], b[1]}, {"sha256", "xxh3"})
            order[a[1], a[2]] += 1
        self.assertEqual(sorted(order.values()), [2, 2, 2, 2])

    def test_experiment_only_puts_the_earlier_replay_hash_back(self):
        sequence = Path("crates/tunnel-protocol/src/sequence.rs")
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp)
            (copy / sequence).parent.mkdir(parents=True)
            shutil.copy2(replay.ROOT / sequence, copy / sequence)
            patch = replay.HERE / "http-load-replay.patch"
            files = [line for line in patch.read_text().splitlines() if line.startswith("+++ ")]
            self.assertEqual(files, [f"+++ b/{sequence}"])
            subprocess.run(["git", "apply", "--no-index", patch], cwd=copy, check=True)
            production = (replay.ROOT / sequence).read_text().splitlines()
            experiment = (copy / sequence).read_text().splitlines()
            removed = [line.strip() for line in production if line not in experiment]
            self.assertEqual(removed, [
                "let payload_hash = xxh3_128_with_seed(&frame.payload, *FINGERPRINT_SEED).to_ne_bytes();",
            ])
            added = "\n".join(line for line in experiment if line not in production)
            self.assertEqual(added.count("Digest>::digest(&frame.payload)"), 1)
            self.assertNotIn("sha2::", "\n".join(production))
            manifest = tomllib.loads((replay.ROOT / "crates/tunnel-protocol/Cargo.toml").read_text())
            self.assertIn("sha2", manifest["dependencies"])


if __name__ == "__main__":
    unittest.main()
