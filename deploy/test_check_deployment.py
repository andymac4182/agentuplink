#!/usr/bin/env python3
"""Tests of deploy/check-deployment.py against a real git history, a real
HTTP listener and real executables. Run: python3 -I -B deploy/test_check_deployment.py
"""

from __future__ import annotations

import http.server
import importlib.util
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("check_deployment", HERE / "check-deployment.py")
check = importlib.util.module_from_spec(SPEC)
sys.modules["check_deployment"] = check
SPEC.loader.exec_module(check)


def git(repo: Path, *arguments: str) -> str:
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
        ["git", "-C", str(repo), *arguments],
        check=True,
        capture_output=True,
        text=True,
        env=environment,
    ).stdout.strip()


class Relay(http.server.BaseHTTPRequestHandler):
    """Stands in for a relay's consumer and metrics listeners."""

    answers: dict[str, tuple[int, bytes]] = {}

    def do_GET(self) -> None:  # noqa: N802
        status, body = self.answers.get(self.path, (404, b""))
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_: object) -> None:
        pass


class CheckDeployment(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.directory = tempfile.TemporaryDirectory()
        root = Path(cls.directory.name)
        # `origin` has three commits on main; the checkout has one more that
        # was never pushed, and a branch that diverged after the first.
        cls.origin = root / "origin.git"
        cls.repo = root / "checkout"
        subprocess.run(
            ["git", "init", "--quiet", "--bare", "-b", "main", str(cls.origin)], check=True
        )
        subprocess.run(["git", "init", "--quiet", "-b", "main", str(cls.repo)], check=True)
        git(cls.repo, "remote", "add", "origin", str(cls.origin))
        cls.commits = []
        for number in range(3):
            (cls.repo / "file").write_text(f"{number}\n")
            git(cls.repo, "add", "file")
            git(cls.repo, "commit", "--quiet", "-m", f"commit {number}")
            cls.commits.append(git(cls.repo, "rev-parse", "HEAD"))
        git(cls.repo, "push", "--quiet", "origin", "main")
        (cls.repo / "file").write_text("unpushed\n")
        git(cls.repo, "commit", "--quiet", "-am", "unpushed")
        cls.unpushed = git(cls.repo, "rev-parse", "HEAD")
        git(cls.repo, "checkout", "--quiet", "-b", "side", cls.commits[0])
        (cls.repo / "other").write_text("side\n")
        git(cls.repo, "add", "other")
        git(cls.repo, "commit", "--quiet", "-m", "side")
        cls.diverged = git(cls.repo, "rev-parse", "HEAD")
        cls.latest = cls.commits[2]

        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Relay)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.directory.cleanup()

    def run_check(self, *arguments: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                status = check.main(["--repo", str(self.repo), *arguments])
            except SystemExit as exit_:
                status = int(exit_.code or 0)
        return status, out.getvalue(), err.getvalue()

    def serve_version(self, commit: str, status: int = 200) -> None:
        Relay.answers = {
            "/version": (
                status,
                json.dumps({"name": "tunnel-relay", "version": "0.1.0", "commit": commit}).encode(),
            )
        }

    def binary(self, output: str) -> str:
        path = Path(self.directory.name) / f"relay-{abs(hash(output))}"
        path.write_text(f"#!/bin/sh\nprintf '%s\\n' '{output}'\n")
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
        return str(path)

    def test_the_latest_pushed_commit_passes(self) -> None:
        self.serve_version(self.latest)
        status, out, _ = self.run_check("--url", self.url)
        self.assertEqual(status, 0, out)
        self.assertIn(f"ok    {self.url} runs origin/main ({self.latest[:12]})", out)

    def test_an_older_commit_is_drift_and_says_how_far_behind(self) -> None:
        self.serve_version(self.commits[0])
        status, out, _ = self.run_check("--url", self.url)
        self.assertEqual(status, 1)
        self.assertIn("DRIFT", out)
        self.assertIn(f"runs commit {self.commits[0][:12]}", out)
        self.assertIn("2 commit(s) behind origin/main", out)
        self.assertIn("Deploy origin/main to bring it up to date.", out)

    def test_an_unpushed_commit_is_drift(self) -> None:
        self.serve_version(self.unpushed)
        status, out, _ = self.run_check("--url", self.url)
        self.assertEqual(status, 1)
        self.assertIn("1 commit(s) ahead of origin/main", out)
        self.assertIn("not on origin/main: push them", out)

    def test_a_diverged_commit_is_drift(self) -> None:
        self.serve_version(self.diverged)
        status, out, _ = self.run_check("--url", self.url)
        self.assertEqual(status, 1)
        self.assertIn("which is not on origin/main", out)

    def test_a_commit_this_checkout_has_never_seen_is_drift(self) -> None:
        self.serve_version("f" * 40)
        status, out, _ = self.run_check("--url", self.url)
        self.assertEqual(status, 1)
        self.assertIn("which this checkout does not have", out)

    def test_a_local_build_is_drift_even_at_the_right_commit(self) -> None:
        self.serve_version(f"{self.latest}-local")
        status, out, _ = self.run_check("--url", self.url)
        self.assertEqual(status, 1)
        self.assertIn("is a local build from a checkout at", out)

    def test_an_unknown_build_is_drift(self) -> None:
        for commit in ("unknown", "", self.latest[:12], f"{self.latest}-dirty"):
            self.serve_version(commit)
            status, out, _ = self.run_check("--url", self.url)
            self.assertEqual(status, 1, commit)
            self.assertIn("does not say which commit it was built from", out)

    def test_a_relay_from_before_the_version_route_is_drift(self) -> None:
        Relay.answers = {}
        status, out, _ = self.run_check("--url", self.url)
        self.assertEqual(status, 1)
        self.assertIn("answers 404 for /version", out)

    def test_another_answer_is_a_failed_check_not_a_verdict(self) -> None:
        self.serve_version(self.latest, status=503)
        status, _, err = self.run_check("--url", self.url)
        self.assertEqual(status, 2)
        self.assertIn("answered HTTP 503", err)
        Relay.answers = {"/version": (200, b"<html>not a relay</html>")}
        status, _, err = self.run_check("--url", self.url)
        self.assertEqual(status, 2)
        self.assertIn("did not return the relay's JSON document", err)

    def test_an_unreachable_relay_is_a_failed_check(self) -> None:
        status, _, err = self.run_check("--url", "http://127.0.0.1:1")
        self.assertEqual(status, 2)
        self.assertIn("could not reach the relay", err)

    def test_plain_http_is_refused_except_for_localhost(self) -> None:
        status, _, err = self.run_check("--url", "http://relay.example.test")
        self.assertEqual(status, 2)
        self.assertIn("use an https:// URL", err)

    def test_expect_takes_a_commit_a_branch_or_nothing_it_can_find(self) -> None:
        self.serve_version(self.commits[1])
        self.assertEqual(self.run_check("--url", self.url, "--expect", self.commits[1])[0], 0)
        self.serve_version(self.diverged)
        self.assertEqual(self.run_check("--url", self.url, "--expect", "side")[0], 0)
        status, _, err = self.run_check("--url", self.url, "--expect", "no-such-ref")
        self.assertEqual(status, 2)
        self.assertIn("is not a commit", err)

    def test_the_ref_is_fetched_so_a_stale_checkout_cannot_pass(self) -> None:
        # Someone else pushes a fourth commit. This checkout's origin/main
        # still names the third until it fetches.
        other = Path(self.directory.name) / "other"
        subprocess.run(
            ["git", "clone", "--quiet", str(self.origin), str(other)], check=True
        )
        (other / "file").write_text("newer\n")
        git(other, "commit", "--quiet", "-am", "newer")
        git(other, "push", "--quiet", "origin", "main")
        newer = git(other, "rev-parse", "HEAD")
        try:
            self.serve_version(self.latest)
            self.assertEqual(self.run_check("--url", self.url, "--no-fetch")[0], 0)
            status, out, _ = self.run_check("--url", self.url)
            self.assertEqual(status, 1)
            self.assertIn("1 commit(s) behind origin/main", out)
            self.serve_version(newer)
            self.assertEqual(self.run_check("--url", self.url)[0], 0)
        finally:
            git(other, "push", "--quiet", "--force", "origin", f"{self.latest}:main")
            git(self.repo, "fetch", "--quiet", "origin", "+main:refs/remotes/origin/main")

    def test_a_fetch_that_fails_is_a_failed_check(self) -> None:
        git(self.repo, "remote", "add", "gone", str(Path(self.directory.name) / "gone.git"))
        try:
            self.serve_version(self.latest)
            status, _, err = self.run_check("--url", self.url, "--expect", "gone/main")
            self.assertEqual(status, 2)
            self.assertIn("could not fetch gone/main", err)
        finally:
            git(self.repo, "remote", "remove", "gone")

    def test_a_binary_is_checked_by_its_version_line(self) -> None:
        good = self.binary(f"tunnel-relay 0.1.0 commit={self.latest}")
        self.assertEqual(self.run_check("--binary", good)[0], 0)
        old = self.binary(f"tunnel-relay 0.1.0 commit={self.commits[1]}")
        status, out, _ = self.run_check("--binary", old)
        self.assertEqual(status, 1)
        self.assertIn("1 commit(s) behind origin/main", out)
        usage = self.binary("usage: tunnel-relay [--help | check-config [PATH]]")
        status, _, err = self.run_check("--binary", usage)
        self.assertEqual(status, 2)
        self.assertIn("did not print `tunnel-relay VERSION commit=COMMIT`", err)
        status, _, err = self.run_check("--binary", "/no/such/relay")
        self.assertEqual(status, 2)
        self.assertIn("could not run it", err)

    def test_metrics_are_checked_by_the_build_info_series(self) -> None:
        def metrics(labels: str) -> None:
            Relay.answers = {
                "/metrics": (
                    200,
                    (
                        "# HELP tunnel_relay_build_info The relay build; always 1.\n"
                        "# TYPE tunnel_relay_build_info gauge\n"
                        f"tunnel_relay_build_info{{{labels}}} 1\n"
                        "tunnel_relay_ready 1\n"
                    ).encode(),
                )
            }

        metrics(f'version="0.1.0",commit="{self.latest}"')
        self.assertEqual(self.run_check("--metrics-url", f"{self.url}/metrics")[0], 0)
        metrics(f'version="0.1.0",commit="{self.commits[0]}"')
        self.assertEqual(self.run_check("--metrics-url", f"{self.url}/metrics")[0], 1)
        metrics('version="0.1.0"')
        status, out, _ = self.run_check("--metrics-url", f"{self.url}/metrics")
        self.assertEqual(status, 1)
        self.assertIn("has no commit label", out)
        Relay.answers = {"/metrics": (200, b"up 1\n")}
        status, _, err = self.run_check("--metrics-url", f"{self.url}/metrics")
        self.assertEqual(status, 2)
        self.assertIn("no tunnel_relay_build_info series", err)

    def test_every_target_must_pass_and_json_names_each(self) -> None:
        self.serve_version(self.latest)
        old = self.binary(f"tunnel-relay 0.1.0 commit={self.commits[0]}")
        status, out, _ = self.run_check("--url", self.url, "--binary", old, "--json")
        self.assertEqual(status, 1)
        document = json.loads(out)
        self.assertEqual(document["expected_commit"], self.latest)
        self.assertFalse(document["ok"])
        self.assertEqual([target["ok"] for target in document["targets"]], [True, False])
        self.assertEqual(document["targets"][1]["commit"], self.commits[0])

    def test_no_target_is_a_usage_error(self) -> None:
        status, _, err = self.run_check()
        self.assertEqual(status, 2)
        self.assertIn("name at least one target", err)

    def test_a_missing_ca_file_is_named(self) -> None:
        status, _, err = self.run_check("--url", "https://relay.example.test", "--cacert", "/no/ca.pem")
        self.assertEqual(status, 2)
        self.assertIn("--cacert /no/ca.pem: no such file", err)


if __name__ == "__main__":
    unittest.main(verbosity=2)
