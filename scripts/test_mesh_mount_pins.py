"""Synthetic committed consumer and verified bundle exercises for mount-rs pin changes."""

import importlib.util
import os
import re
from unittest import mock
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_mesh_candidate_release as fixtures  # noqa: E402

SPEC = importlib.util.spec_from_file_location("mount_pins", HERE / "mesh-mount-pins.py")
PINS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PINS)
FORK_BASE = "d" * 40
VENDOR = "vendor/tunnel-transport/Cargo.toml"
STANDALONE = "tests/standalone/Cargo.lock"


def git(repo, *args, data=None):
    return subprocess.run(
        ["git", "-C", repo, *args], input=data, capture_output=True, check=True, text=True,
    ).stdout.strip()


def lock(rev, packages, root=False):
    entries = ['version = 4']
    if root:
        entries.append('[[package]]\nname = "quinn-proto"\nversion = "0.1.0"')
    entries.extend(
        f'[[package]]\nname = "{name}"\nversion = "0.1.0"\n'
        f'source = "git+{PINS.SOURCE}?rev={rev}#{rev}"'
        for name in packages
    )
    return "\n".join(entries) + "\n"


class MountPins(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        bundle = fixtures.MeshCandidateReleaseTests()
        bundle.setUp()
        cls.addClassCleanup(bundle.doCleanups)
        cls.source = bundle.fixture.source
        cls.old, cls.new = bundle.fixture.previous, bundle.fixture.candidate
        cls.bundle = bundle.root / "mount-bundle"
        staged = bundle.run_candidate(cls.bundle)
        if staged.returncode:
            raise AssertionError(staged.stderr)

    def write(self, path, data):
        dest = self.repo / path
        dest.parent.mkdir(exist_ok=True, parents=True)
        dest.write_text(data, encoding="utf-8")

    def replace(self, path, old, new):
        text = (self.repo / path).read_text()
        self.assertIn(old, text)
        self.write(path, text.replace(old, new))

    def commit(self):
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-qm", "synthetic mount consumer")
        return git(self.repo, "rev-parse", "HEAD")

    def setup_consumer(self, pin, patch):
        proto = self.repo / PINS.PROTO
        if proto.exists():
            shutil.rmtree(proto)
        for path in git(self.source, "ls-tree", "-r", "--name-only", patch, PINS.PROTO).splitlines():
            self.write(path, PINS.blob(self.source, patch, path))
        self.write(PINS.FORK, f"{PINS.SOURCE}/tree/{FORK_BASE}/crates/tunnel-transport\n")
        dep = f'git = "{PINS.SOURCE}", rev = "{pin}"'
        self.write("Cargo.toml", (
            f'# a historical comment about {pin}\n'
            '[workspace.dependencies]\n'
            f'cache = {{ package = "mesh-cache", {dep}, features = ["store"] }}\n'
            '[patch.crates-io]\n'
            'quinn-proto = { path = "vendor/quinn-proto" }\n'
            f'h3 = {{ {dep} }}\nh3-quinn = {{ {dep} }}\n'
        ))
        self.write(VENDOR, (
            '[dependencies]\ncache.workspace = true\n'
            f'mesh-transport = {{ {dep}, default-features = false, features = ["http2"] }}\n'
            '[dev-dependencies]\n'
            f'mesh-test-support = {{ {dep} }}\n'
        ))
        self.write("tests/standalone/Cargo.toml", (
            "[target.'cfg(unix)'.dependencies]\n"
            f'ninep-wire = {{ {dep} }}\n'
        ))
        self.locks(pin)
        return self.commit()

    def locks(self, pin):
        self.write("Cargo.lock", lock(pin, [
            "mesh-cache", "mesh-transport", "mesh-test-support", "h3", "h3-quinn",
        ], root=True))
        self.write(STANDALONE, lock(pin, ["ninep-wire", "mesh-cache"]))

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="mesh-mount-")
        self.addCleanup(temporary.cleanup)
        self.repo = Path(temporary.name)
        git(self.repo, "init", "-q")
        git(self.repo, "config", "user.name", "Synthetic downstream")
        git(self.repo, "config", "user.email", "synthetic@example.invalid")
        self.before = self.setup_consumer(self.old, self.new)

    def run_plan(self, **options):
        args = dict(consumer_repository=self.repo, consumer_commit=self.before,
                    source_repository=self.source, bundle=self.bundle, candidate=None,
                    check_commit=None, rollback=False, diff=False, resolved_diff=False)
        return PINS.plan(SimpleNamespace(**{**args, **options}))

    def test_verified_bundle_updates_alias_vendor_standalone_and_repeats_as_noop(self):
        result = self.run_plan()
        self.assertEqual((result["active_pin"], result["target_pin"]), (self.old, self.new))
        self.assertEqual(len(result["references"]), 6)
        self.assertEqual(result["manifests_to_change"], 3)
        self.assertEqual(result["lock_manifests"], ["Cargo.toml", "tests/standalone/Cargo.toml"])
        self.assertEqual(result["fork_base"], FORK_BASE)
        self.assertEqual(git(self.repo, "status", "--porcelain"), "")
        git(self.repo, "apply", "-", data=self.run_plan(diff=True))
        self.assertIn(f"# a historical comment about {self.old}", (self.repo / "Cargo.toml").read_text())
        self.locks(self.new)
        changed = self.commit()
        self.assertEqual(self.run_plan(check_commit=changed)["status"], "checked")
        self.assertEqual(self.run_plan(consumer_commit=changed, diff=True), "")

    def test_rollback_requires_the_predecessor_patch_and_restores_exact_pin(self):
        before = self.setup_consumer(self.new, self.old)
        git(self.repo, "apply", "-", data=self.run_plan(consumer_commit=before, rollback=True, diff=True))
        self.locks(self.old)
        after = self.commit()
        result = self.run_plan(consumer_commit=before, rollback=True, check_commit=after)
        self.assertEqual((result["mode"], result["target_pin"]), ("rollback", self.old))
        self.assertEqual(self.run_plan(consumer_commit=after, rollback=True, diff=True), "")

    def test_mixed_manifest_and_lock_and_deleted_resolution_are_rejected(self):
        self.replace(VENDOR, self.old, self.new)
        with self.assertRaisesRegex(ValueError, "one active Git revision"):
            PINS.inventory(self.repo, self.commit())
        self.setup_consumer(self.new, self.new)
        self.write(STANDALONE, lock(self.old, ["ninep-wire", "mesh-cache"]))
        with self.assertRaisesRegex(ValueError, "mixed or incomplete"):
            self.run_plan(check_commit=self.commit())
        self.write(STANDALONE, lock(self.new, ["ninep-wire"]))
        with self.assertRaisesRegex(ValueError, "missing prior resolutions"):
            self.run_plan(check_commit=self.commit())

    def test_new_direct_reference_and_deleted_lock_are_detected(self):
        git(self.repo, "apply", "-", data=self.run_plan(diff=True))
        self.locks(self.new)
        path = "new/Cargo.toml"
        self.write(path, f'[build-dependencies]\nextra = {{ package = "mesh-cache", '
                         f'git = "{PINS.SOURCE}", rev = "{self.new}" }}\n')
        after = self.commit()
        self.assertEqual(len(PINS.inventory(self.repo, after)["references"]), 7)
        with self.assertRaisesRegex(ValueError, "references changed"):
            self.run_plan(check_commit=after)
        (self.repo / path).unlink()
        (self.repo / STANDALONE).unlink()
        with self.assertRaisesRegex(ValueError, "absent from the resolved locks|set of affected"):
            self.run_plan(check_commit=self.commit())

    def test_unsupported_feature_and_fixture_outside_dev_are_rejected(self):
        self.replace(VENDOR, '["http2"]', '["not-a-feature"]')
        with self.assertRaisesRegex(ValueError, "unsupported features"):
            self.run_plan(consumer_commit=self.commit())
        self.replace(VENDOR, "dev-dependencies", "build-dependencies")
        with self.assertRaisesRegex(ValueError, "must remain a test dependency"):
            PINS.inventory(self.repo, self.commit())

    def test_tree_mismatch_and_exact_quinn_requirement_fail_closed(self):
        self.write("vendor/quinn-proto/src/lib.rs", "// Different patch, same version\n")
        with self.assertRaisesRegex(ValueError, "quinn-proto patch mismatch"):
            self.run_plan(consumer_commit=self.commit())
        self.replace(VENDOR, "[dependencies]", '[dependencies]\nquinn-proto = "=0.9.9"')
        with self.assertRaisesRegex(ValueError, "incompatible exact quinn-proto"):
            PINS.inventory(self.repo, self.commit())

    def test_missing_patch_and_wrong_source_or_lock_version_are_rejected(self):
        self.replace("Cargo.toml", 'quinn-proto = { path = "vendor/quinn-proto" }', "")
        with self.assertRaisesRegex(ValueError, "missing local"):
            PINS.inventory(self.repo, self.commit())
        self.setup_consumer(self.new, self.new)
        self.replace(STANDALONE, "0.1.0", "0.2.0")
        with self.assertRaisesRegex(ValueError, "differs from the release"):
            self.run_plan(check_commit=self.commit())
        self.replace(VENDOR, PINS.SOURCE, "https://example.invalid/unrelated")
        with self.assertRaisesRegex(ValueError, "wrong source"):
            PINS.inventory(self.repo, self.commit())

    def test_fork_base_changes_and_ambiguous_edits_are_rejected(self):
        self.replace("Cargo.toml", "# a historical comment", f'# rev = "{self.old}"')
        with self.assertRaisesRegex(ValueError, "cannot unambiguously"):
            self.run_plan(consumer_commit=self.commit(), diff=True)
        self.setup_consumer(self.new, self.new)
        self.replace(PINS.FORK, FORK_BASE, "b" * 40)
        with self.assertRaisesRegex(ValueError, "fork base"):
            self.run_plan(check_commit=self.commit())

    def test_cargo_refreshes_two_offline_workspaces_in_an_isolated_export(self):
        # A local-only Git source and private Cargo home keep this test
        # independent of caches, credentials, network access and real repos.
        scratch = tempfile.TemporaryDirectory(prefix="mesh-mount-cargo-")
        self.addCleanup(scratch.cleanup)
        work = Path(scratch.name).resolve()
        local = work / "agentuplink"
        local.mkdir()
        git(local, "init", "-q")
        git(local, "config", "user.name", "Synthetic upstream")
        git(local, "config", "user.email", "upstream@example.invalid")
        for path in git(self.source, "ls-tree", "-r", "--name-only", self.old).splitlines():
            if Path(path).name in ("Cargo.toml", "Cargo.lock"):
                dest = local / path
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(PINS.blob(self.source, self.old, path))
                if path.endswith("/Cargo.toml"):
                    (dest.parent / "src").mkdir()
                    (dest.parent / "src/lib.rs").write_text("// synthetic\n")
        git(local, "add", "-A")
        git(local, "commit", "-qm", "version one")
        old = git(local, "rev-parse", "HEAD")
        (local / "crates/mesh-cache/src/lib.rs").write_text("// version two\n")
        git(local, "commit", "-qam", "version two")
        new = git(local, "rev-parse", "HEAD")
        self.source = local
        url = local.as_uri()
        # Match the real pattern's URL group as well as its two SHA positions.
        pattern = re.compile(r"git\+(" + re.escape(url) + r")\?rev=([0-9a-f]{40})#\2")
        seed = work / "seed"
        seed.mkdir()
        (seed / "src").mkdir()
        (seed / "src/lib.rs").write_text("")
        with mock.patch.multiple(PINS, SOURCE=url, LOCKED=pattern, URLS={url}), mock.patch.dict(
            os.environ, {"CARGO_HOME": str(work / "cargo"), "CARGO_TARGET_DIR": str(work / "target")}
        ):
            # The seed has only a file:// dependency, no crates.io packages.
            for rev in (old, new):
                (seed / "Cargo.toml").write_text(
                    '[package]\nname = "seed"\nversion = "0.1.0"\nedition = "2024"\n'
                    f'[dependencies]\nmesh-cache = {{ git = "{url}", rev = "{rev}" }}\n'
                )
                subprocess.run(["cargo", "generate-lockfile"], cwd=seed, check=True, capture_output=True,
                               env={**os.environ, "CARGO_NET_OFFLINE": "false"}, timeout=45)
            self.setup_consumer(old, new)
            self.replace("Cargo.toml", "[workspace.dependencies]", (
                '[package]\nname = "consumer"\nversion = "0.1.0"\nedition = "2024"\n'
                '[dependencies]\ncache.workspace = true\nquinn-proto = "0.1.0"\n'
                'h3 = "0.1.0"\nh3-quinn = "0.1.0"\n'
                '[workspace]\nmembers = ["vendor/tunnel-transport"]\n[workspace.dependencies]'
            ))
            self.replace(VENDOR, "[dependencies]",
                         '[package]\nname = "transport"\nversion = "0.1.0"\nedition = "2024"\n[dependencies]')
            self.replace("tests/standalone/Cargo.toml", "[target.", (
                '[package]\nname = "standalone"\nversion = "0.1.0"\nedition = "2024"\n'
                f'[workspace]\n[dependencies]\nmesh-cache = {{ git = "{url}", rev = "{old}" }}\n[target.'
            ))
            for path in ("src/lib.rs", "tests/standalone/src/lib.rs", "vendor/tunnel-transport/src/lib.rs"):
                self.write(path, "")
            base = self.commit()
            args = dict(bundle=None, candidate=new, consumer_commit=base, resolved_diff=True)
            patch = self.run_plan(**args)
            self.assertIn("+++ b/Cargo.lock", patch)
            self.assertIn("+++ b/" + STANDALONE, patch)
            self.assertEqual(git(self.repo, "status", "--porcelain"), "")
            git(self.repo, "apply", "-", data=patch)
            result = self.commit()
            self.assertEqual(self.run_plan(**{**args, "consumer_commit": result}), "")
            report = self.run_plan(bundle=None, candidate=new, consumer_commit=base, check_commit=result)
            self.assertEqual(report["status"], "checked")

    def test_inherited_features_and_unused_patch_are_rejected(self):
        self.replace(VENDOR, "cache.workspace = true",
                     'cache = { workspace = true, features = ["unavailable"] }')
        with self.assertRaisesRegex(ValueError, "unsupported features"):
            self.run_plan(consumer_commit=self.commit())
        self.write(STANDALONE, lock(self.old, ["ninep-wire", "mesh-cache"])
                   + '[[patch.unused]]\nname = "h3"\n'
                   + f'source = "git+{PINS.SOURCE}?rev={self.new}#{self.new}"\n')
        with self.assertRaisesRegex(ValueError, "unused coupled patch"):
            PINS.inventory(self.repo, self.commit())

    def test_preliminary_inventory_uses_only_committed_objects(self):
        self.write(VENDOR, "not valid TOML")
        result = self.run_plan(bundle=None)
        self.assertEqual(result["active_pin"], self.old)
        self.assertEqual(self.run_plan(bundle=None, candidate=self.new)["mode"], "candidate")
        with self.assertRaisesRegex(ValueError, "verified candidate bundle"):
            self.run_plan(bundle=None, candidate=self.new, rollback=True)
        with self.assertRaisesRegex(ValueError, "full committed Git revision"):
            self.run_plan(bundle=None, consumer_commit="HEAD")


if __name__ == "__main__":
    unittest.main()
