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
            self.assertEqual({a[1], b[1]}, {"sha256", "blake3"})
            order[a[1], a[2]] += 1
        self.assertEqual(sorted(order.values()), [2, 2, 2, 2])

    def test_experiment_reuses_pinned_crates_and_only_changes_the_replay_hash(self):
        manifest = Path("crates/tunnel-protocol/Cargo.toml")
        sequence = manifest.parent / "src/sequence.rs"
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp)
            for path in (manifest, sequence, Path("Cargo.lock")):
                (copy / path).parent.mkdir(exist_ok=True, parents=True)
                shutil.copy2(replay.ROOT / path, copy / path)
            subprocess.run(["git", "apply", "--no-index", replay.HERE / "http-load-replay.patch"],
                           cwd=copy, check=True)
            production = tomllib.loads((replay.ROOT / manifest).read_text())
            experiment = tomllib.loads((copy / manifest).read_text())
            self.assertNotIn("blake3", production["dependencies"])
            version = experiment["dependencies"].pop("blake3")
            self.assertEqual(experiment, production)
            locked = tomllib.loads((copy / "Cargo.lock").read_text())
            packages = locked["package"]
            self.assertIn(("blake3", version), [(p["name"], p["version"]) for p in packages])
            protocol = next(p for p in packages if p["name"] == "tunnel-protocol")
            protocol["dependencies"].remove("blake3")
            self.assertEqual(locked, tomllib.loads((replay.ROOT / "Cargo.lock").read_text()))
            self.assertEqual((copy / sequence).read_text().count("blake3::hash(&frame.payload)"), 1)
            self.assertIn("Sha256::digest(&frame.payload)", (replay.ROOT / sequence).read_text())


if __name__ == "__main__":
    unittest.main()
