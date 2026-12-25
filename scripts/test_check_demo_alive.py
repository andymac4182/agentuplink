#!/usr/bin/env python3
"""check-demo-alive.py passes only on the relay's ready answer."""

from __future__ import annotations

import http.server
import socket
import subprocess
import sys
import threading
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("check-demo-alive.py")


class Relay(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        status, body = {
            "/readyz": (200, b'{"status":"ready"}'),
            "/unready": (503, b'{"status":"unready"}'),
            "/page": (200, b"<html>the demo page</html>"),
            "/elsewhere": (302, b""),
        }.get(self.path, (404, b""))
        self.send_response(status)
        if status == 302:
            self.send_header("Location", "/readyz")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: object) -> None:
        pass


def check(*arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-I", "-B", str(SCRIPT), "--attempts", "2", "--pause", "0", *arguments],
        capture_output=True, text=True, timeout=120, check=False,
    )


class CheckDemoAlive(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Relay)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        with socket.socket() as closed:
            closed.bind(("127.0.0.1", 0))
            cls.silent = f"http://127.0.0.1:{closed.getsockname()[1]}/readyz"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def test_a_ready_relay_passes(self) -> None:
        done = check(f"{self.base}/readyz")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("is ready", done.stdout)

    def test_an_address_that_does_not_answer_fails(self) -> None:
        done = check(self.silent)
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("did not answer", done.stdout)
        self.assertIn("::error", done.stdout)

    def test_an_unready_relay_fails(self) -> None:
        done = check(f"{self.base}/unready")
        self.assertEqual(done.returncode, 1)
        self.assertIn("answered 503", done.stdout)

    def test_a_page_that_answers_200_is_not_a_ready_relay(self) -> None:
        # What hid the outage: the page in front of the relay answered 200.
        done = check(f"{self.base}/page")
        self.assertEqual(done.returncode, 1)
        self.assertIn("not the relay's ready answer", done.stdout)

    def test_a_redirect_is_not_followed(self) -> None:
        done = check(f"{self.base}/elsewhere")
        self.assertEqual(done.returncode, 1)
        self.assertIn("answered 302", done.stdout)

    def test_one_silent_address_fails_the_run_and_the_other_is_still_reported(self) -> None:
        done = check(f"{self.base}/readyz", "--private-ca", self.silent)
        self.assertEqual(done.returncode, 1)
        self.assertIn("ok   ", done.stdout)
        self.assertIn("FAIL ", done.stdout)
        self.assertIn("chain not checked", done.stdout)

    def test_usage_errors(self) -> None:
        for arguments in ([], ["http://example.com/readyz"], ["https://" + "user:" + "pw" + "@example.com/readyz"],
                          ["https://example.com/readyz?token=x"], ["--bogus"]):
            done = subprocess.run([sys.executable, "-I", "-B", str(SCRIPT), *arguments],
                                  capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual(done.returncode, 64, arguments)


if __name__ == "__main__":
    unittest.main()
