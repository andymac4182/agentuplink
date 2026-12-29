#!/usr/bin/env python3
"""Tests of deploy/fly/deploy.sh with a stand-in `fly`, a real git history and
a real HTTP listener in place of the relay. Nothing here reaches Fly.
Run: python3 -I -B deploy/fly/test-deploy.py
"""

from __future__ import annotations

import http.server
import json
import os
import shutil
import stat
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
APP = "agentuplink-relay"
SECRETS = [
    "AT_DEVICE_TLS_CERT_CHAIN_B64",
    "AT_DEVICE_TLS_KEY_B64",
    "AT_DEVICE_CLIENT_CA_B64",
    "AT_CONSUMER_TLS_CERT_CHAIN_B64",
    "AT_CONSUMER_TLS_KEY_B64",
    "AT_REDIS_CA_B64",
    "AT_OIDC_JWKS_B64",
    "AT_REDIS_URL",
]

# The stand-in answers the read commands from files in $FAKE_FLY and appends
# every invocation to $FAKE_FLY/calls. A release (`deploy ... --image`) and a
# rollback (`machine update`) write the commit the "relay" then reports.
FAKE_FLY = r"""#!/bin/sh
printf '%s\n' "$*" >> "$FAKE_FLY/calls"
case "$1 $2" in
  "auth whoami") [ ! -e "$FAKE_FLY/signed-out" ] ;;
  "machine list")
    case "$*" in
      *agentuplink-redis*) cat "$FAKE_FLY/redis-machines.json" ;;
      *) [ -e "$FAKE_FLY/machines.json" ] && cat "$FAKE_FLY/machines.json" ;;
    esac ;;
  "secrets list") cat "$FAKE_FLY/secrets.json" ;;
  "machine update") cp "$FAKE_FLY/after-rollback" "$FAKE_FLY/serving"
    [ -z "${FAKE_STOP_AFTER_UPDATE:-}" ] || sed 's/"started"/"stopped"/' "$FAKE_FLY/machines.json" > "$FAKE_FLY/m.new" && [ -z "${FAKE_STOP_AFTER_UPDATE:-}" ] || mv "$FAKE_FLY/m.new" "$FAKE_FLY/machines.json" ;;
  "machine start") [ ! -e "$FAKE_FLY/start-fails" ] ;;
  "logs -a")
    case "$*" in
      *--machine*) cat "$FAKE_FLY/credcheck-log" ;;
      *) echo "tunnel-relay: certificate policy violation" ;;
    esac ;;
  "machine run") python3 -c 'import json,sys
p=sys.argv[1]; m=json.load(open(p)); m.append({"id":"c1","name":sys.argv[2],"state":"stopped"}); json.dump(m,open(p,"w"))' "$FAKE_FLY/machines.json" "$5" ;;
  "machine wait") ;;
  "machine destroy") python3 -c 'import json,sys
p=sys.argv[1]; json.dump([m for m in json.load(open(p)) if m["id"]!="c1"],open(p,"w"))' "$FAKE_FLY/machines.json" ;;
  deploy\ *)
    context=$2
    case "$*" in
      *--build-only*)
        [ -e "$context/untracked.txt" ] && echo untracked-in-context >> "$FAKE_FLY/calls"
        [ "$(cat "$context/tracked.txt")" = committed ] || echo dirty-in-context >> "$FAKE_FLY/calls"
        ;;
      *--image*) [ -e "$FAKE_FLY/release-does-nothing" ] || cp "$FAKE_FLY/after-release" "$FAKE_FLY/serving" ;;
    esac ;;
  *) echo "fake fly: unexpected $*" >&2; exit 64 ;;
esac
"""


def machine(identifier: str, state: str = "started", tag: str = "main-old", checks: str = "passing") -> dict:
    return {
        "id": identifier,
        "state": state,
        "image_ref": {
            "registry": "registry.fly.io",
            "repository": APP,
            "tag": tag,
            "digest": "sha256:" + "ab" * 32,
        },
        "checks": [{"name": "servicecheck-00-http-8443", "status": checks}],
    }


class Deploy(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        root = Path(self.directory.name)
        self.fake = root / "fake"
        self.fake.mkdir()
        fly = root / "fly"
        fly.write_text(FAKE_FLY)
        fly.chmod(fly.stat().st_mode | stat.S_IXUSR)

        origin = root / "origin.git"
        self.repo = root / "checkout"
        subprocess.run(["git", "init", "--quiet", "--bare", "-b", "main", str(origin)], check=True)
        subprocess.run(["git", "init", "--quiet", "-b", "main", str(self.repo)], check=True)
        self.git("remote", "add", "origin", str(origin))
        for path, text in {
            "deploy/fly/relay/Dockerfile": "FROM scratch\nARG AGENTUPLINK_BUILD_COMMIT=\n",
            "deploy/fly/relay/Dockerfile.dockerignore": "*\n",
            "deploy/fly/relay/fly.toml": f'app = "{APP}"\n',
            "deploy/fly/redis/fly.toml": 'app = "agentuplink-redis"\n',
            "crates/tunnel-relay-engine/build.rs": "fn main() {}\n",
            # The line by which the script knows this commit needs ML-DSA-65.
            "crates/tunnel-relay/src/policy.rs": "// direct TLS credentials require ML-DSA-65 public keys\n",
            "tracked.txt": "committed",
        }.items():
            (self.repo / path).parent.mkdir(parents=True, exist_ok=True)
            (self.repo / path).write_text(text)
        shutil.copy(HERE / "deploy.sh", self.repo / "deploy/fly/deploy.sh")
        shutil.copy(HERE.parent / "check-deployment.py", self.repo / "deploy/check-deployment.py")
        self.git("add", ".")
        self.git("commit", "--quiet", "-m", "old")
        self.old = self.git("rev-parse", "HEAD")
        (self.repo / "note").write_text("new\n")
        self.git("add", "note")
        self.git("commit", "--quiet", "-m", "new")
        self.new = self.git("rev-parse", "HEAD")
        self.git("push", "--quiet", "origin", "main")
        # What a careless checkout holds: none of it may reach the image.
        (self.repo / "untracked.txt").write_text("secret-ish\n")
        (self.repo / "tracked.txt").write_text("edited but not committed")

        (self.fake / "machines.json").write_text(json.dumps([machine("m1")]))
        (self.fake / "redis-machines.json").write_text(json.dumps([machine("r1")]))
        (self.fake / "credcheck-log").write_text("Serving credentials load as `serve` loads them.\n")
        (self.fake / "secrets.json").write_text(json.dumps([{"name": name} for name in SECRETS]))
        (self.fake / "serving").write_text(self.old)
        (self.fake / "after-release").write_text(self.new)
        (self.fake / "after-rollback").write_text(self.old)

        fake = self.fake

        class Relay(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                body = json.dumps(
                    {"name": "tunnel-relay", "version": "0.1.0", "commit": (fake / "serving").read_text()}
                ).encode()
                self.send_response(200 if self.path == "/version" else 404)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_: object) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Relay)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.environment = {
            **os.environ,
            "FLY": str(fly),
            "FAKE_FLY": str(self.fake),
            "DEPLOY_WAIT_ATTEMPTS": "2",
            "DEPLOY_WAIT_SECONDS": "0",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_SYSTEM": os.devnull,
        }

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.directory.cleanup()

    def git(self, *arguments: str) -> str:
        environment = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.test",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.test",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_SYSTEM": os.devnull,
        }
        return subprocess.run(
            ["git", "-C", str(self.repo), *arguments], check=True, capture_output=True, text=True, env=environment
        ).stdout.strip()

    def run_deploy(self, *arguments: str) -> tuple[int, str]:
        ran = subprocess.run(
            ["bash", str(self.repo / "deploy/fly/deploy.sh"), *arguments, "--url", self.url],
            capture_output=True,
            text=True,
            env=self.environment,
            check=False,
        )
        return ran.returncode, ran.stdout + ran.stderr

    def calls(self) -> list[str]:
        path = self.fake / "calls"
        return path.read_text().splitlines() if path.exists() else []

    def changes(self) -> list[str]:
        return [call for call in self.calls() if call.startswith(("deploy ", "machine update"))]

    def test_plan_names_the_commit_and_changes_nothing(self) -> None:
        status, out = self.run_deploy("plan")
        self.assertEqual(status, 0, out)
        self.assertIn(f"commit {self.new[:12]} is the tip of origin/main", out)
        self.assertIn(f"--build-arg AGENTUPLINK_BUILD_COMMIT={self.new}", out)
        self.assertIn(f"--image registry.fly.io/{APP}:main-{self.new[:12]} --ha=false", out)
        self.assertIn(f"rollback --image registry.fly.io/{APP}:main-old@sha256:", out)
        self.assertIn("1 commit(s) behind", out)  # what the live relay runs now
        self.assertIn("nothing was changed", out)
        self.assertEqual(self.changes(), [])

    def test_deploy_without_yes_only_plans(self) -> None:
        status, out = self.run_deploy("deploy")
        self.assertEqual(status, 0, out)
        self.assertIn("pass --yes to run this plan", out)
        self.assertEqual(self.changes(), [])

    def test_deploy_builds_the_commit_releases_it_and_checks_the_relay(self) -> None:
        status, out = self.run_deploy("deploy", "--yes")
        self.assertEqual(status, 0, out)
        build, release = self.changes()
        self.assertIn("--build-only --push", build)
        self.assertIn(f"--build-arg AGENTUPLINK_BUILD_COMMIT={self.new}", build)
        self.assertIn(f"--image registry.fly.io/{APP}:main-{self.new[:12]}", release)
        # The build context was the commit, not the working tree.
        self.assertNotIn("untracked-in-context", self.calls())
        self.assertNotIn("dirty-in-context", self.calls())
        self.assertIn(f"deployed: {APP} runs {self.new}", out)

    def test_a_release_the_relay_does_not_report_fails_with_the_rollback(self) -> None:
        (self.fake / "release-does-nothing").touch()
        status, out = self.run_deploy("deploy", "--yes")
        self.assertEqual(status, 1, out)
        self.assertIn(f"the relay does not report {self.new[:12]} after the release", out)
        self.assertIn(f"deploy/fly/deploy.sh rollback --image registry.fly.io/{APP}:main-old@sha256:", out)

    def test_a_failed_release_is_rolled_back_and_the_machine_started(self) -> None:
        (self.fake / "release-does-nothing").touch()
        status, out = self.run_deploy("deploy", "--yes")
        self.assertEqual(status, 1, out)
        self.assertIn("tunnel-relay: certificate policy violation", out)
        self.assertIn("rolled back: agentuplink-relay runs the image it ran before, and its checks pass", out)
        after = [call for call in self.calls() if call.startswith(("machine update", "machine start"))]
        self.assertEqual(len(after), 2, after)
        self.assertIn("--image registry.fly.io/agentuplink-relay:main-old@sha256:", after[0])
        self.assertEqual(after[1], f"machine start m1 -a {APP}")

    def test_staged_credentials_leave_the_question_to_the_new_image(self) -> None:
        self.environment["DEPLOY_LIVE_KEY_ALGORITHM"] = "rsaEncryption"
        status, out = self.run_deploy("preflight", "--staged-credentials")
        self.assertEqual(status, 0, out)
        self.assertIn("you said new credentials are staged", out)

    def test_the_new_image_tries_the_live_credentials_before_the_release(self) -> None:
        (self.fake / "credcheck-log").write_text(
            "REFUSED device_tls_cert_chain=/run/x.pem: key RSA, signed with sha256WithRSAEncryption. "
            "This listener requires ML-DSA-65\ntunnel-relay: 1 serving credential(s) refused\n"
        )
        status, out = self.run_deploy("deploy", "--yes")
        self.assertEqual(status, 1, out)
        self.assertIn("the new relay would not serve with the live credentials; nothing was released", out)
        self.assertIn("REFUSED device_tls_cert_chain=/run/x.pem: key RSA", out)
        self.assertEqual([c for c in self.changes() if "--image " in c and "--build-only" not in c], [])
        self.assertIn(f"machine destroy c1 -a {APP} --force", self.calls())
        self.assertEqual(len(json.loads((self.fake / "machines.json").read_text())), 1)

    def test_a_rollback_that_leaves_no_relay_says_so(self) -> None:
        (self.fake / "release-does-nothing").touch()
        self.environment["FAKE_STOP_AFTER_UPDATE"] = "1"
        status, out = self.run_deploy("deploy", "--yes")
        self.assertEqual(status, 1, out)
        self.assertIn("NO RELAY IS SERVING", out)

    def test_credentials_the_commit_cannot_start_on_are_refused_before_anything_changes(self) -> None:
        self.environment["DEPLOY_LIVE_KEY_ALGORITHM"] = "rsaEncryption"
        status, out = self.run_deploy("deploy", "--yes")
        self.assertEqual(status, 1, out)
        self.assertIn("certificate key is rsaEncryption", out)
        self.assertIn("starts only with ML-DSA-65 credentials", out)
        self.assertIn("issue ML-DSA-65 certificates", out)
        self.assertEqual(self.changes(), [])
        self.environment["DEPLOY_LIVE_KEY_ALGORITHM"] = "ML-DSA-65"
        status, out = self.run_deploy("preflight")
        self.assertEqual(status, 0, out)
        self.assertIn("the live certificate is ML-DSA-65", out)

    def test_an_unpushed_commit_is_refused(self) -> None:
        self.git("checkout", "--", "tracked.txt")
        (self.repo / "note").write_text("unpushed\n")
        self.git("commit", "--quiet", "-am", "unpushed")
        status, out = self.run_deploy("deploy", "--yes", "--commit", "HEAD")
        self.assertEqual(status, 1, out)
        self.assertIn("is not on origin/main", out)
        self.assertIn("push it to origin/main first", out)
        self.assertEqual(self.changes(), [])

    def test_an_older_pushed_commit_is_a_stated_source_rollback(self) -> None:
        status, out = self.run_deploy("plan", "--commit", self.old)
        self.assertEqual(status, 0, out)
        self.assertIn("1 commit(s) behind origin/main", out)
        self.assertIn("already runs", out)

    def test_a_commit_from_before_commit_reporting_is_refused(self) -> None:
        self.git("checkout", "--", "tracked.txt")
        self.git("rm", "--quiet", "crates/tunnel-relay-engine/build.rs")
        self.git("commit", "--quiet", "-m", "no build script")
        self.git("push", "--quiet", "origin", "main")
        status, out = self.run_deploy("plan")
        self.assertEqual(status, 1, out)
        self.assertIn("predates commit reporting", out)

    def test_every_problem_is_named_with_its_fix(self) -> None:
        (self.fake / "machines.json").write_text(json.dumps([machine("m1"), machine("leftover", "stopped")]))
        (self.fake / "secrets.json").write_text(json.dumps([{"name": name} for name in SECRETS[:-2]]))
        (self.fake / "redis-machines.json").write_text(json.dumps([machine("r1", "stopped")]))
        status, out = self.run_deploy("deploy", "--yes")
        self.assertEqual(status, 1, out)
        self.assertIn(f"app '{APP}' has 2 machines", out)
        self.assertIn("machine: leftover stopped", out)
        self.assertIn("fly machine destroy <id>", out)
        # The other checks still ran: one pass names everything.
        self.assertIn("is missing secrets: AT_OIDC_JWKS_B64 AT_REDIS_URL", out)
        self.assertIn("has 1 machine(s), 0 started", out)
        self.assertIn("3 problem(s); nothing was changed", out)
        self.assertEqual(self.changes(), [])

    def test_missing_secrets_and_a_stopped_redis_are_named(self) -> None:
        (self.fake / "secrets.json").write_text(json.dumps([{"name": name} for name in SECRETS[:-2]]))
        (self.fake / "redis-machines.json").write_text(json.dumps([machine("r1", "stopped")]))
        status, out = self.run_deploy("preflight")
        self.assertEqual(status, 1, out)
        self.assertIn("is missing secrets: AT_OIDC_JWKS_B64 AT_REDIS_URL", out)
        self.assertIn("fly secrets import", out)
        self.assertIn("has 1 machine(s), 0 started", out)
        self.assertIn("2 problem(s); nothing was changed", out)

    def test_an_app_with_no_relay_points_at_the_first_deployment(self) -> None:
        (self.fake / "machines.json").write_text("[]")
        status, out = self.run_deploy("preflight")
        self.assertEqual(status, 1, out)
        self.assertIn("no relay has been deployed yet", out)
        self.assertIn("docs/deploy-fly.md sections 4 to 6.3", out)

    def test_an_unhealthy_relay_is_not_deployed_over(self) -> None:
        (self.fake / "machines.json").write_text(json.dumps([machine("m1", checks="critical")]))
        status, out = self.run_deploy("deploy", "--yes")
        self.assertEqual(status, 1, out)
        self.assertIn("has failing checks: servicecheck-00-http-8443", out)
        self.assertEqual(self.changes(), [])

    def test_a_missing_app_and_a_signed_out_cli_are_named(self) -> None:
        (self.fake / "machines.json").unlink()
        status, out = self.run_deploy("preflight")
        self.assertEqual(status, 1, out)
        self.assertIn(f"Fly app '{APP}' was not found", out)
        (self.fake / "signed-out").touch()
        status, out = self.run_deploy("preflight")
        self.assertEqual(status, 1, out)
        self.assertIn("the Fly CLI is not signed in", out)
        self.assertIn("fly auth login", out)

    def test_rollback_changes_only_the_image_and_only_with_yes(self) -> None:
        image = f"registry.fly.io/{APP}:main-old@sha256:" + "ab" * 32
        status, out = self.run_deploy("rollback", "--image", image)
        self.assertEqual(status, 0, out)
        self.assertIn("pass --yes to run this plan", out)
        self.assertEqual(self.changes(), [])
        status, out = self.run_deploy("rollback", "--image", image, "--yes")
        self.assertEqual(status, 0, out)
        self.assertEqual(self.changes(), [f"machine update m1 -a {APP} --image {image} --yes"])

    def test_rollback_refuses_an_image_of_another_app(self) -> None:
        status, out = self.run_deploy("rollback", "--image", "registry.fly.io/other:tag", "--yes")
        self.assertEqual(status, 2, out)
        self.assertIn("must be an image of this app", out)
        status, out = self.run_deploy("rollback", "--yes")
        self.assertEqual(status, 2, out)
        self.assertIn("rollback needs --image", out)

    def test_check_compares_the_live_relay_with_the_commit(self) -> None:
        status, out = self.run_deploy("check")
        self.assertEqual(status, 1, out)
        self.assertIn("1 commit(s) behind", out)
        (self.fake / "serving").write_text(self.new)
        status, out = self.run_deploy("check")
        self.assertEqual(status, 0, out)

    def test_the_entrypoint_passes_every_catalog_command_the_guide_names(self) -> None:
        # docs/deploy-fly.md sends each of these to a one-off machine.  A
        # device could not be given a new certificate (add-credential) on Fly
        # on 26 December 2026 because the entrypoint did not know the word.
        entrypoint = (HERE / "relay" / "entrypoint.sh").read_text()
        passed = next(line for line in entrypoint.splitlines() if line.startswith("  add-user |"))
        refusal = next(line for line in entrypoint.splitlines() if "unknown command" in line)
        for command in ("add-user", "add-device", "add-service", "add-credential", "set-grant",
                        "set-body-zstd", "revoke-grant", "revoke-device", "revoke-credential"):
            self.assertIn(f" {command} ", f" {passed.rstrip(')')} ", command)
            self.assertIn(command, refusal, command)

    def test_bad_arguments_are_usage_errors(self) -> None:
        for arguments in (["launch"], ["plan", "deploy"], ["plan", "--app"], ["plan", "--app", "Not A Name"], []):
            status, _ = self.run_deploy(*arguments)
            self.assertEqual(status, 2, arguments)


if __name__ == "__main__":
    unittest.main(verbosity=2)
