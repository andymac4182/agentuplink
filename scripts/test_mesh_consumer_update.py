"""Synthetic local qualification for opt-in shared-mesh consumer staging."""

import importlib.util
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT_DIR = Path(__file__).resolve().parent
SCRIPT = SCRIPT_DIR / "mesh-consumer-update.py"
sys.path.insert(0, str(SCRIPT_DIR))
import test_mesh_candidate_release as candidate_fixture  # noqa: E402


def load_script(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


UPDATER = load_script("mesh_consumer_update", SCRIPT)


class MeshConsumerUpdateTests(unittest.TestCase):
    def write(self, path, data):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, bytes):
            path.write_bytes(data)
        else:
            path.write_text(data, encoding="utf-8")
        return path

    def git(self, repository, *arguments, check=True):
        result = subprocess.run(
            ["git", "-C", str(repository), *arguments],
            capture_output=True,
            text=True,
            check=False,
        )
        if check and result.returncode:
            self.fail(result.stderr)
        return result.stdout.strip()

    def setUp(self):
        self.fixture = candidate_fixture.MeshCandidateReleaseTests(
            "test_dry_run_checks_docs_and_retries_after_interrupted_stage"
        )
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.source = self.fixture.fixture.source
        self.root = self.fixture.root
        self.bundle = self.root / "qualified-bundle"
        result = self.fixture.run_candidate(self.bundle)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.receipt = json.loads((self.bundle / "candidate.json").read_text(encoding="utf-8"))
        self.manifest = json.loads((self.bundle / "mesh-release.json").read_text(encoding="utf-8"))
        self.previous = self.manifest["previous"]
        self.candidate = self.manifest
        self.config_path = ".agentuplink-mesh.toml"

    def ref_values(self, candidate=False):
        if candidate:
            commit = self.manifest["source_commit"]
            packages = self.manifest["packages"]
            patches = self.manifest["protocol_patches"]
        else:
            commit = self.previous["source_commit"]
            packages = self.previous["packages"]
            patches = self.previous["protocol_patches"]
        lines = [
            "[dependencies]",
            f'mesh-cache = {{ git = "https://example.invalid/agentuplink", rev = "{commit}", version = "={packages["mesh-cache"]["version"]}" }}',
            "",
            "[patch.crates-io]",
        ]
        for name in ("h3", "h3-quinn", "quinn-proto"):
            lines.append(
                f'{name} = {{ git = "https://example.invalid/agentuplink", rev = "{commit}", version = "={patches[name]["version"]}" }}'
            )
        return "\n".join(lines) + "\n"

    def setup_consumer(self, current=False, opted_in=True):
        consumer = self.root / ("test-consumer-current" if current else "test-consumer")
        consumer.mkdir()
        self.git(consumer, "init", "-q")
        self.git(consumer, "config", "user.name", "Synthetic Consumer")
        self.git(consumer, "config", "user.email", "consumer@example.invalid")

        package_names = ["mesh-cache"]
        patch_names = ["h3", "h3-quinn", "quinn-proto"]
        references = []
        for name in package_names:
            references.append({
                "kind": "package",
                "name": name,
                "path": "Cargo.toml",
                "expected": (
                    f'{name} = {{ git = "https://example.invalid/agentuplink", '
                    'rev = "{current_source_commit}", '
                    f'version = "={{current_package:{name}:version}}" }}'
                ),
                "replacement": (
                    f'{name} = {{ git = "https://example.invalid/agentuplink", '
                    'rev = "{source_commit}", '
                    f'version = "={{package:{name}:version}}" }}'
                ),
            })
        for name in patch_names:
            references.append({
                "kind": "protocol_patch",
                "name": name,
                "path": "Cargo.toml",
                "expected": (
                    f'{name} = {{ git = "https://example.invalid/agentuplink", '
                    'rev = "{current_source_commit}", '
                    f'version = "={{current_patch:{name}:version}}" }}'
                ),
                "replacement": (
                    f'{name} = {{ git = "https://example.invalid/agentuplink", '
                    'rev = "{source_commit}", '
                    f'version = "={{protocol_patch:{name}:version}}" }}'
                ),
            })

        verify_script = '''import os
from pathlib import Path
import sys

if os.environ.get("MESH_TEST_FAIL") == "1":
    raise SystemExit(17)
if os.environ.get("MESH_TEST_MUTATE_REFERENCE") == "1":
    with Path("Cargo.toml").open("a", encoding="utf-8") as reference:
        reference.write("\\n# unrelated verifier mutation\\n")
lock = Path("Cargo.lock")
lock.write_text("synthetic lock for " + os.environ["AGENTUPLINK_MESH_SOURCE_COMMIT"] + "\\n", encoding="utf-8")
withdrawal = os.environ.get("MESH_TEST_WITHDRAWAL_PATH")
if withdrawal:
    Path(withdrawal).write_text(os.environ["MESH_TEST_WITHDRAWAL_CONTENT"], encoding="utf-8")
counter = os.environ.get("MESH_TEST_VERIFY_COUNT")
if counter:
    path = Path(counter)
    count = int(path.read_text(encoding="utf-8")) if path.exists() else 0
    path.write_text(str(count + 1), encoding="utf-8")
'''
        self.write(consumer / "scripts/verify_mesh.py", verify_script)

        previous_packages = {
            name: {
                "version": self.previous["packages"][name]["version"],
                "tree": self.previous["packages"][name]["tree"],
            }
            for name in package_names
        }
        previous_patches = {
            name: {
                "path": self.previous["protocol_patches"][name]["path"],
                "version": self.previous["protocol_patches"][name]["version"],
                "tree": self.previous["protocol_patches"][name]["tree"],
            }
            for name in patch_names
        }
        if current:
            packages = {
                name: {
                    "version": self.manifest["packages"][name]["version"],
                    "tree": self.manifest["packages"][name]["tree"],
                }
                for name in package_names
            }
            patches = {
                name: {
                    "path": self.manifest["protocol_patches"][name]["path"],
                    "version": self.manifest["protocol_patches"][name]["version"],
                    "tree": self.manifest["protocol_patches"][name]["tree"],
                }
                for name in patch_names
            }
            release = self.manifest["release"]
            source_commit = self.manifest["source_commit"]
            manifest_digest = self.receipt["manifest_sha256"]
            cargo_text = self.ref_values(candidate=True)
            lock_text = f"synthetic lock for {self.manifest['source_commit']}\n"
        else:
            packages = previous_packages
            patches = previous_patches
            release = self.previous["release"]
            source_commit = self.previous["source_commit"]
            manifest_digest = None
            cargo_text = self.ref_values(candidate=False)
            lock_text = "synthetic baseline lock\n"
        state = {
            "schema": 1,
            "release": release,
            "source_commit": source_commit,
            "manifest_sha256": manifest_digest,
            "packages": packages,
            "protocol_patches": patches,
            "lockfiles": {"Cargo.lock": hashlib.sha256(lock_text.encode()).hexdigest()},
        }
        config = [
            "[mesh_update]",
            "schema = 1",
            f"opt_in = {'true' if opted_in else 'false'}",
            'consumer = "synthetic-consumer"',
            'state_file = ".agentuplink-mesh.json"',
            'migration_notes = "docs/mesh-migration-{release}.md"',
            'rollback_notes = "docs/mesh-rollback-{release}.md"',
            'dependency_files = ["Cargo.toml"]',
            'patch_files = ["Cargo.toml"]',
            'lockfiles = ["Cargo.lock"]',
            f"packages = {json.dumps(package_names)}",
            f"protocol_patches = {json.dumps(patch_names)}",
            f"verify = {json.dumps([sys.executable, '-I', '-B', 'scripts/verify_mesh.py'])}",
            'migration_guidance = "Synthetic API consumer needs no runtime setting change."',
            'rollback_guidance = "Revert the staged consumer commit and rerun local verification."',
            "verification_timeout_seconds = 30",
        ]
        for reference in references:
            config.extend(("", "[[mesh_update.references]]"))
            for field in ("kind", "name", "path", "expected", "replacement"):
                config.append(f"{field} = {json.dumps(reference[field])}")
        self.write(consumer / self.config_path, "\n".join(config) + "\n")
        self.write(consumer / "Cargo.toml", cargo_text)
        self.write(consumer / "Cargo.lock", lock_text)
        self.write(
            consumer / ".agentuplink-mesh.json",
            json.dumps(state, sort_keys=True, indent=2) + "\n",
        )
        self.git(consumer, "add", "--all")
        self.git(consumer, "commit", "-qm", "synthetic consumer baseline")
        return consumer

    def run_update(self, consumer, *, stage=False, markers=None, env=None):
        arguments = [
            sys.executable,
            "-I",
            "-B",
            SCRIPT,
            "--source-repository", self.source,
            "--release-bundle", self.bundle,
            "--consumer-repository", consumer,
            "--config", self.config_path,
        ]
        for marker in markers or [self.root / "no-withdrawals"]:
            arguments.extend(("--withdrawal-marker", marker))
        if stage:
            arguments.append("--stage")
        result = subprocess.run(arguments, capture_output=True, text=True, env=env)
        return result

    def decode(self, result):
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_eligible_write_path_preserves_unrelated_work_and_records_notes(self):
        consumer = self.setup_consumer()
        base = self.git(consumer, "rev-parse", "HEAD")
        unrelated = self.write(consumer / "README.md", "local uncommitted work\n")
        hook_marker = self.root / "pre-commit-hook-ran"
        for name in ("pre-commit", "post-checkout"):
            hook = consumer / ".git/hooks" / name
            hook.write_text(f"#!/bin/sh\n/bin/touch '{hook_marker}'\n", encoding="utf-8")
            hook.chmod(0o755)
        before_status = self.git(consumer, "status", "--porcelain=v1", "--untracked-files=all")

        preview = self.decode(self.run_update(consumer))
        self.assertEqual(preview["status"], "eligible")
        self.assertIsNone(preview["commit"])
        self.assertEqual(self.git(consumer, "show-ref", "--verify", "--quiet", f"refs/heads/{preview['branch']}", check=False), "")

        staged = self.decode(self.run_update(consumer, stage=True))
        self.assertEqual(staged["status"], "staged")
        self.assertEqual(staged["source_commit"], self.manifest["source_commit"])
        self.assertEqual(staged["manifest_sha256"], self.receipt["manifest_sha256"])
        self.assertEqual(self.git(consumer, "status", "--porcelain=v1", "--untracked-files=all"), before_status)
        self.assertEqual(unrelated.read_text(encoding="utf-8"), "local uncommitted work\n")
        self.assertFalse(hook_marker.exists())

        changed = set(self.git(consumer, "diff", "--name-only", base, staged["commit"]).splitlines())
        expected_notes = {
            f"docs/mesh-migration-{self.manifest['release']}.md",
            f"docs/mesh-rollback-{self.manifest['release']}.md",
        }
        self.assertEqual(changed, {".agentuplink-mesh.json", "Cargo.lock", "Cargo.toml", *expected_notes})
        cargo = self.git(consumer, "show", f"{staged['commit']}:Cargo.toml")
        self.assertIn(self.manifest["source_commit"], cargo)
        for patch in ("h3", "h3-quinn", "quinn-proto"):
            self.assertIn(self.manifest["protocol_patches"][patch]["version"], cargo)
        migration = self.git(consumer, "show", f"{staged['commit']}:docs/mesh-migration-{self.manifest['release']}.md")
        self.assertIn("Version changes", migration)
        self.assertIn("Qualified compatibility", migration)
        self.assertIn("Synthetic API consumer needs no runtime setting change", migration)
        rollback = self.git(consumer, "show", f"{staged['commit']}:docs/mesh-rollback-{self.manifest['release']}.md")
        self.assertIn(self.previous["source_commit"], rollback)
        self.assertIn("do not reset authority", rollback.lower())
        commit_message = self.git(consumer, "show", "-s", "--format=%B", staged["commit"])
        self.assertIn(f"Rollback-Revision: {self.previous['source_commit']}", commit_message)

    def test_already_current_consumer_is_a_noop(self):
        consumer = self.setup_consumer(current=True)
        before = self.git(consumer, "status", "--porcelain=v1", "--untracked-files=all")
        result = self.decode(self.run_update(consumer, stage=True))
        self.assertEqual(result["status"], "current")
        self.assertIsNone(result["branch"])
        self.assertEqual(before, self.git(consumer, "status", "--porcelain=v1", "--untracked-files=all"))
        self.assertEqual(self.git(consumer, "branch", "--list", "mesh-update/*"), "")

    def test_incompatible_consumer_verification_creates_no_proposal(self):
        consumer = self.setup_consumer()
        environment = dict(os.environ)
        environment["MESH_TEST_FAIL"] = "1"
        result = self.run_update(consumer, stage=True, env=environment)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("consumer verification failed with exit code 17", result.stderr)
        self.assertEqual(self.git(consumer, "branch", "--list", "mesh-update/*"), "")
        self.assertEqual(self.git(consumer, "status", "--porcelain=v1", "--untracked-files=all"), "")

    def test_consumer_verification_cannot_rewrite_dependency_references(self):
        consumer = self.setup_consumer()
        environment = dict(os.environ)
        environment["MESH_TEST_MUTATE_REFERENCE"] = "1"
        result = self.run_update(consumer, stage=True, env=environment)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("changed the exact dependency or patch references", result.stderr)
        self.assertEqual(self.git(consumer, "branch", "--list", "mesh-update/*"), "")
        self.assertEqual(self.git(consumer, "status", "--porcelain=v1", "--untracked-files=all"), "")

    def test_interrupted_retry_reuses_one_branch_and_fake_host_key(self):
        consumer = self.setup_consumer()
        counter = self.root / "verification-count"
        host = self.root / "fake-local-host"
        host.mkdir()
        environment = dict(os.environ)
        environment["MESH_TEST_VERIFY_COUNT"] = str(counter)

        first = self.decode(self.run_update(consumer, stage=True, env=environment))
        self.assertEqual(first["status"], "staged")
        self.assertEqual(counter.read_text(encoding="utf-8"), "1")
        host_record = host / f"{first['proposal_key']}.json"

        def fake_host_upsert(record):
            data = json.dumps({
                "key": record["proposal_key"],
                "head": record["branch"],
                "commit": record["commit"],
            }, sort_keys=True, indent=2) + "\n"
            if host_record.exists():
                self.assertEqual(host_record.read_text(encoding="utf-8"), data)
            else:
                host_record.write_text(data, encoding="utf-8")

        fake_host_upsert(first)
        # Simulate interruption after local commit creation and before a host action.
        retry = self.decode(self.run_update(consumer, stage=True, env=environment))
        self.assertEqual(retry["status"], "retry")
        self.assertEqual(retry["branch"], first["branch"])
        self.assertEqual(retry["commit"], first["commit"])
        self.assertEqual(retry["proposal_key"], first["proposal_key"])
        self.assertEqual(counter.read_text(encoding="utf-8"), "1")
        fake_host_upsert(retry)
        self.assertEqual(len(list(host.glob("*.json"))), 1)

    def test_exact_recovery_withdrawal_marker_refuses_the_candidate(self):
        consumer = self.setup_consumer()
        pins = self.root / "pins.json"
        pins.write_text(json.dumps({
            "schema": 1,
            "consumers": [{
                "consumer": "synthetic-consumer",
                "release": self.receipt["release"],
                "source_commit": self.receipt["source_commit"],
                "manifest_sha256": self.receipt["manifest_sha256"],
            }],
        }), encoding="utf-8")
        _, marker = UPDATER.RECOVERY.build_documents(
            self.source, self.bundle, pins, "synthetic-consumer", None,
            "Synthetic recovery withdrawal.",
        )
        marker_path = self.root / "withdrawn.json"
        env = dict(os.environ, MESH_TEST_WITHDRAWAL_PATH=str(marker_path),
                   MESH_TEST_WITHDRAWAL_CONTENT=json.dumps(marker))
        interrupted = self.run_update(consumer, stage=True, markers=[marker_path], env=env)
        self.assertNotEqual(interrupted.returncode, 0)
        self.assertTrue(marker_path.is_file())
        self.assertIn("is withdrawn by exact release, source commit, and manifest digest", interrupted.stderr)
        self.assertEqual(self.git(consumer, "branch", "--list", "mesh-update/*"), "")
        result = self.run_update(consumer, stage=True, markers=[marker_path])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("is withdrawn by exact release, source commit, and manifest digest", result.stderr)
        self.assertEqual(self.git(consumer, "branch", "--list", "mesh-update/*"), "")

    def test_symbolic_release_bundle_is_refused(self):
        consumer = self.setup_consumer()
        linked_bundle = self.root / "linked-release-bundle"
        linked_bundle.symlink_to(self.bundle, target_is_directory=True)
        self.bundle = linked_bundle
        result = self.run_update(consumer, stage=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("release bundle must not be a symbolic link", result.stderr)
        self.assertEqual(self.git(consumer, "branch", "--list", "mesh-update/*"), "")

    def test_opt_out_is_refused(self):
        consumer = self.setup_consumer(opted_in=False)
        result = self.run_update(consumer, stage=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("has not opted in", result.stderr)
        self.assertEqual(self.git(consumer, "branch", "--list", "mesh-update/*"), "")

    def test_incomplete_protocol_patch_set_is_refused(self):
        consumer = self.setup_consumer()
        config = (consumer / self.config_path).read_text(encoding="utf-8")
        config = config.replace(
            'protocol_patches = ["h3", "h3-quinn", "quinn-proto"]',
            'protocol_patches = ["h3"]',
        )
        (consumer / self.config_path).write_text(config, encoding="utf-8")
        self.git(consumer, "add", self.config_path)
        self.git(consumer, "commit", "-qm", "break synthetic patch set")
        result = self.run_update(consumer, stage=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("protocol patches are coupled", result.stderr)
        self.assertEqual(self.git(consumer, "branch", "--list", "mesh-update/*"), "")


if __name__ == "__main__":
    unittest.main()
