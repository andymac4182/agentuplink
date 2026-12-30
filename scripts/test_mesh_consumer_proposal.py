"""Synthetic local Git and fake-host checks for consumer proposal reconciliation."""

import json
import os
from pathlib import Path
import subprocess
import sys
import unittest


SCRIPT_DIR = Path(__file__).resolve().parent
SCRIPT = SCRIPT_DIR / "mesh-consumer-proposal.py"
sys.path.insert(0, str(SCRIPT_DIR))
import test_mesh_consumer_update as update_fixture  # noqa: E402


FAKE_GH = r'''#!PYTHON
import json
import os
from pathlib import Path
import subprocess
import sys

arguments = sys.argv[1:]
log_path = Path(os.environ["FAKE_GH_LOG"])
with log_path.open("a", encoding="utf-8") as log:
    log.write(json.dumps(arguments) + "\n")

def option(name):
    try:
        return arguments[arguments.index(name) + 1]
    except (ValueError, IndexError):
        raise SystemExit("missing option " + name)

database = Path(os.environ["FAKE_GH_DATABASE"])
records = json.loads(database.read_text(encoding="utf-8")) if database.exists() else []
if arguments[:2] == ["pr", "list"]:
    marker_path = os.environ.get("FAKE_GH_WITHDRAWAL_PATH")
    if marker_path:
        Path(marker_path).write_text(os.environ["FAKE_GH_WITHDRAWAL_CONTENT"], encoding="utf-8")
    branch = option("--head")
    matches = [record for record in records if record["headRefName"] == branch]
    fields = option("--json").split(",")
    print(json.dumps([{key: row[key] for key in fields if key in row} for row in matches]))
    raise SystemExit(0)

if arguments[:2] == ["pr", "create"]:
    number = max((record["number"] for record in records), default=0) + 1
    record = {
        "number": number,
        "url": "https://github.com/fake-owner/fake-consumer/pull/" + str(number),
        "title": option("--title"),
        "body": option("--body"),
        "headRefName": option("--head"),
        "headRefOid": subprocess.check_output(
            ["git", "rev-parse", "refs/heads/" + option("--head")], text=True
        ).strip(),
        "isCrossRepository": os.environ.get("FAKE_GH_WRONG_FORK") == "yes",
        "baseRefName": option("--base"),
        "state": "OPEN",
    }
    records.append(record)
    database.write_text(json.dumps(records, sort_keys=True), encoding="utf-8")
    fail_marker = os.environ.get("FAKE_GH_FAIL_AFTER_CREATE")
    if fail_marker and not Path(fail_marker).exists():
        Path(fail_marker).write_text("created\n", encoding="utf-8")
        print("simulated lost create response", file=sys.stderr)
        raise SystemExit(1)
    print(record["url"])
    raise SystemExit(0)

raise SystemExit("unsupported fake GitHub command")
'''


class MeshConsumerProposalTests(unittest.TestCase):
    def setUp(self):
        self.fixture = update_fixture.MeshConsumerUpdateTests(
            "test_interrupted_retry_reuses_one_branch_and_fake_host_key"
        )
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.root = self.fixture.root
        self.consumer = self.fixture.setup_consumer()
        self.git(self.consumer, "branch", "-M", "main")
        self.remote = self.root / "synthetic-consumer.git"
        self.git(self.root, "init", "--bare", "-q", str(self.remote))
        self.git(self.consumer, "remote", "add", "origin", "https://github.com/fake-owner/fake-consumer.git")
        self.git(
            self.consumer,
            "config",
            f"url.{self.remote.as_uri()}.insteadOf",
            "https://github.com/fake-owner/fake-consumer.git",
        )
        self.git(self.consumer, "push", "-q", "origin", "main")

        self.bin = self.root / "fake-bin"
        self.bin.mkdir()
        self.gh_path = self.bin / "gh"
        self.gh_path.write_text(FAKE_GH.replace("#!PYTHON", f"#!{sys.executable}"), encoding="utf-8")
        self.gh_path.chmod(0o755)
        self.host_database = self.root / "fake-host.json"
        self.host_log = self.root / "fake-host.jsonl"
        self.withdrawal_directory = self.root / "no-withdrawals"
        self.withdrawal_directory.mkdir()

    def git(self, repository, *arguments, check=True):
        result = subprocess.run(
            ["git", "-C", str(repository), *map(str, arguments)],
            capture_output=True,
            text=True,
            check=False,
        )
        if check and result.returncode:
            self.fail(result.stderr)
        return result.stdout.strip()

    def environment(self, **values):
        environment = dict(os.environ)
        environment["PATH"] = str(self.bin) + os.pathsep + environment.get("PATH", "")
        environment["FAKE_GH_DATABASE"] = str(self.host_database)
        environment["FAKE_GH_LOG"] = str(self.host_log)
        environment.update({name: str(value) for name, value in values.items()})
        return environment

    def run_proposal(self, *, open_proposal=False, environment=None):
        arguments = [
            sys.executable,
            "-I",
            "-B",
            str(SCRIPT),
            "--source-repository", str(self.fixture.source),
            "--release-bundle", str(self.fixture.bundle),
            "--consumer-repository", str(self.consumer),
            "--config", self.fixture.config_path,
            "--withdrawal-marker", str(self.withdrawal_directory),
        ]
        if open_proposal:
            arguments.extend((
                "--open-proposal",
                "--host-repository", "fake-owner/fake-consumer",
                "--remote", "origin",
                "--base", "main",
            ))
        return subprocess.run(arguments, capture_output=True, text=True, env=environment)

    def decode(self, result):
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def host_commands(self):
        if not self.host_log.exists():
            return []
        return [json.loads(line) for line in self.host_log.read_text(encoding="utf-8").splitlines()]

    def test_default_is_a_local_dry_run(self):
        before = self.git(self.consumer, "status", "--porcelain=v1", "--untracked-files=all")
        result = self.decode(self.run_proposal(environment=self.environment()))
        self.assertEqual(result["status"], "preview")
        self.assertEqual(result["local_status"], "eligible")
        self.assertEqual(result["host_proposal"], "not-checked; pass --open-proposal to reconcile and write")
        self.assertEqual(before, self.git(self.consumer, "status", "--porcelain=v1", "--untracked-files=all"))
        self.assertEqual(self.git(self.consumer, "branch", "--list", "mesh-update/*"), "")
        self.assertEqual(self.git(self.remote, "for-each-ref", "--format=%(refname)", "refs/heads/mesh-update"), "")
        self.assertEqual(self.host_commands(), [])

    def test_interrupted_create_reconciles_remote_branch_and_one_open_proposal(self):
        hook_marker = self.root / "pre-push-hook-ran"
        hook = self.consumer / ".git/hooks/pre-push"
        hook.write_text(f"#!/bin/sh\n/bin/touch '{hook_marker}'\n", encoding="utf-8")
        hook.chmod(0o755)
        fail_marker = self.root / "fake-create-response-lost"
        environment = self.environment(FAKE_GH_FAIL_AFTER_CREATE=fail_marker)

        first = self.decode(self.run_proposal(open_proposal=True, environment=environment))
        self.assertEqual(first["status"], "retry")
        self.assertEqual(first["host_proposal"], "reconciled-after-interruption")
        self.assertEqual(first["remote_branch"], "pushed")
        self.assertEqual(self.git(self.remote, "rev-parse", f"refs/heads/{first['branch']}"), first["commit"])

        second = self.decode(self.run_proposal(open_proposal=True, environment=environment))
        self.assertEqual(second["status"], "reused")
        self.assertEqual(second["host_proposal"], "reused")
        self.assertEqual(second["remote_branch"], "reused")
        self.assertEqual(second["proposal_number"], first["proposal_number"])
        self.assertEqual(len(json.loads(self.host_database.read_text(encoding="utf-8"))), 1)
        self.assertFalse(hook_marker.exists())
        commands = self.host_commands()
        self.assertEqual(sum(command[:2] == ["pr", "create"] for command in commands), 1)
        self.assertFalse(any(any(word in command for word in ("merge", "deploy")) for command in commands))
        body = json.loads(self.host_database.read_text(encoding="utf-8"))[0]["body"]
        self.assertNotIn("synthetic-consumer", body)
        self.assertIn(self.fixture.manifest["release"], body)

    def test_proposal_reuse_requires_the_verified_head_in_the_same_repository(self):
        self.decode(self.run_proposal(open_proposal=True, environment=self.environment()))
        original = json.loads(self.host_database.read_text(encoding="utf-8"))[0]
        for field, value, reason in (
            ("headRefOid", "a" * 40, "verified consumer commit"),
            ("isCrossRepository", True, "selected consumer repository"),
            ("isCrossRepository", None, "selected consumer repository"),
        ):
            with self.subTest(field=field, value=value):
                self.host_database.write_text(json.dumps([{**original, field: value}]), encoding="utf-8")
                result = self.run_proposal(open_proposal=True, environment=self.environment())
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(reason, result.stderr)
        self.assertEqual(sum(cmd[:2] == ["pr", "create"] for cmd in self.host_commands()), 1)

    def test_wrong_fork_in_create_response_is_not_accepted(self):
        result = self.run_proposal(open_proposal=True, environment=self.environment(FAKE_GH_WRONG_FORK="yes"))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("selected consumer repository", result.stderr)
        self.assertEqual(sum(cmd[:2] == ["pr", "create"] for cmd in self.host_commands()), 1)

    def test_unpublished_consumer_commit_is_not_sent_to_the_remote(self):
        self.git(self.consumer, "commit", "--allow-empty", "-q", "-m", "Unrelated local work")
        result = self.run_proposal(open_proposal=True, environment=self.environment())
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("remote base differs from the tested consumer revision", result.stderr)
        self.assertEqual(self.host_commands(), [])
        self.assertEqual(self.git(self.remote, "for-each-ref", "--format=%(refname)", "refs/heads/mesh-update"), "")

    def test_conflicting_remote_branch_is_refused_before_host_action(self):
        staged = self.fixture.decode(self.fixture.run_update(self.consumer, stage=True))
        base = self.git(self.consumer, "rev-parse", "main")
        self.git(self.remote, "update-ref", f"refs/heads/{staged['branch']}", base)

        result = self.run_proposal(open_proposal=True, environment=self.environment())
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("has conflicting commit", result.stderr)
        self.assertEqual(self.host_commands(), [])
        self.assertEqual(self.git(self.remote, "rev-parse", f"refs/heads/{staged['branch']}"), base)

    def test_withdrawal_arriving_after_push_blocks_proposal_creation(self):
        marker = {
            "schema": 1,
            "kind": "agentuplink-mesh-release-withdrawal",
            "status": "withdrawn",
            "updater_policy": "exclude-this-exact-identity-from-future-upgrade-proposals",
            "release": self.fixture.manifest["release"],
            "source_commit": self.fixture.manifest["source_commit"],
            "manifest_sha256": self.fixture.receipt["manifest_sha256"],
            "reason": "Synthetic boundary test.",
        }
        marker_path = self.withdrawal_directory / "late-withdrawal.json"
        environment = self.environment(
            FAKE_GH_WITHDRAWAL_PATH=marker_path,
            FAKE_GH_WITHDRAWAL_CONTENT=json.dumps(marker),
        )
        result = self.run_proposal(open_proposal=True, environment=environment)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("is withdrawn by exact release, source commit, and manifest digest", result.stderr)
        self.assertTrue(marker_path.is_file())
        self.assertTrue(any(command[:2] == ["pr", "list"] for command in self.host_commands()))
        self.assertFalse(any(command[:2] == ["pr", "create"] for command in self.host_commands()))
        refs = self.git(self.remote, "for-each-ref", "--format=%(refname)", "refs/heads/mesh-update")
        self.assertEqual(len(refs.splitlines()), 1)

    def test_conflicting_existing_host_proposal_is_not_overwritten(self):
        initial = self.decode(self.run_proposal(open_proposal=True, environment=self.environment()))
        records = json.loads(self.host_database.read_text(encoding="utf-8"))
        records[0]["title"] = "manual conflicting title"
        self.host_database.write_text(json.dumps(records), encoding="utf-8")
        create_count = sum(command[:2] == ["pr", "create"] for command in self.host_commands())

        result = self.run_proposal(open_proposal=True, environment=self.environment())
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("conflicting release contents", result.stderr)
        self.assertEqual(sum(command[:2] == ["pr", "create"] for command in self.host_commands()), create_count)
        self.assertEqual(self.git(self.remote, "rev-parse", f"refs/heads/{initial['branch']}"), initial["commit"])


if __name__ == "__main__":
    unittest.main()
