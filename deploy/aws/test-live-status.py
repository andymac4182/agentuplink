#!/usr/bin/env python3
"""Offline contract tests for the local live-status exporter."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent
MODULE_PATH = ROOT / "live-status.py"
SPEC = importlib.util.spec_from_file_location("agentuplink_live_status", MODULE_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("could not load live-status.py")
LIVE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LIVE)


class Completed:
    def __init__(self, stdout: str, returncode: int = 0) -> None:
        self.stdout = stdout
        self.returncode = returncode


def status_document(
    *,
    state: str = "ready",
    phase: str = "active",
    expires: int | None = 1_800_000_000,
    generation: int | None = 7,
    rotations: int = 3,
    candidate: str | None = None,
) -> str:
    return json.dumps(
        {
            "schema_version": 1,
            "command": "status",
            "ok": True,
            "result": {
                "state": state,
                "device_id": "private-device-id",
                "certificate_expires_at_unix": expires,
                "session": {
                    "phase": phase,
                    "active_connection_id": "private-active-connection",
                    "candidate_connection_id": candidate,
                    "active_generation": generation,
                    "rotations_completed": rotations,
                    "session_id": "private-session-id",
                },
            },
        }
    )


class LiveStatusTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory()
        self.runtime_root = Path(self.tempdir.name)

    def tearDown(self) -> None:
        self.tempdir.cleanup()

    def test_active_status_is_redacted_and_uses_device_config(self) -> None:
        calls: list[tuple[list[str], dict[str, object]]] = []

        def runner(command: list[str], **kwargs: object) -> Completed:
            calls.append((command, kwargs))
            return Completed(status_document())

        snapshot = LIVE.collect_snapshot("device", runner=runner, clock=lambda: 1_700_000_000.75)
        self.assertEqual(
            snapshot,
            {
                "observed": 1_700_000_000,
                "ready": True,
                "expires": 1_800_000_000,
                "generation": 7,
                "rotations": 3,
                "candidate": False,
                "phase": "active",
            },
        )
        self.assertEqual(
            calls[0][0],
            [
                "/opt/agentuplink/tunnel-exit-node",
                "status",
                "--config",
                "/etc/agentuplink/device/client.toml",
                "--json",
            ],
        )
        self.assertIs(calls[0][1]["stdin"], subprocess.DEVNULL)
        self.assertIs(calls[0][1]["stderr"], subprocess.DEVNULL)
        self.assertIs(calls[0][1]["stdout"], subprocess.PIPE)
        self.assertEqual(calls[0][1]["timeout"], 2.0)
        self.assertNotIn("device_id", snapshot)
        self.assertNotIn("active_connection_id", snapshot)

    def test_rotating_candidate_has_bounded_public_shape(self) -> None:
        def runner(command: list[str], **kwargs: object) -> Completed:
            del command, kwargs
            return Completed(status_document(phase="draining", candidate="private-candidate"))

        snapshot = LIVE.collect_snapshot("replica", runner=runner, clock=lambda: 42.9)
        self.assertEqual(snapshot["phase"], "rotating")
        self.assertTrue(snapshot["candidate"])
        self.assertTrue(snapshot["ready"])
        self.assertEqual(snapshot["observed"], 42)
        self.assertEqual(set(snapshot), set(LIVE.STATUS_KEYS))

    def test_denied_malformed_and_unready_statuses_become_offline(self) -> None:
        cases: list[tuple[str, object]] = [
            ("nonzero", Completed("{}", returncode=1)),
            ("malformed", Completed("not-json")),
            ("timeout", subprocess.TimeoutExpired(["status"], 2.0)),
            ("backoff", Completed(status_document(state="backoff"))),
            ("unknown-phase", Completed(status_document(phase="closed"))),
        ]
        for name, value in cases:
            with self.subTest(name=name):
                def runner(command: list[str], **kwargs: object) -> Completed:
                    del command, kwargs
                    if isinstance(value, BaseException):
                        raise value
                    return value

                self.assertEqual(
                    LIVE.collect_snapshot("device", runner=runner, clock=lambda: 99.2),
                    LIVE.offline_snapshot(99),
                )

    def test_write_is_atomic_public_and_replaces_old_snapshot(self) -> None:
        directory = self.runtime_root / "agentuplink-live-device"
        directory.mkdir(mode=0o755)
        ready = {
            "observed": 1,
            "ready": True,
            "expires": 2,
            "generation": 3,
            "rotations": 4,
            "candidate": False,
            "phase": "active",
        }
        LIVE.write_snapshot("device", ready, runtime_root=self.runtime_root)
        path = directory / "status.json"
        self.assertEqual(path.stat().st_mode & 0o777, 0o644)
        self.assertEqual(json.loads(path.read_text(encoding="utf-8")), ready)
        self.assertEqual(list(directory.glob(".status.*")), [])

        offline = LIVE.offline_snapshot(5)
        LIVE.write_snapshot("device", offline, runtime_root=self.runtime_root)
        self.assertEqual(json.loads(path.read_text(encoding="utf-8")), offline)

    def test_serve_polls_every_four_seconds_without_real_subprocess(self) -> None:
        directory = self.runtime_root / "agentuplink-live-replica"
        directory.mkdir(mode=0o755)
        outputs = iter(
            [
                Completed(status_document()),
                Completed(status_document(state="backoff")),
            ]
        )
        calls: list[list[str]] = []
        sleeps: list[float] = []

        def runner(command: list[str], **kwargs: object) -> Completed:
            del kwargs
            calls.append(command)
            return next(outputs)

        LIVE.serve(
            "replica",
            runner=runner,
            clock=lambda: 10,
            sleeper=sleeps.append,
            runtime_root=self.runtime_root,
            iterations=2,
        )
        self.assertEqual(len(calls), 2)
        self.assertEqual(sleeps, [4.0])
        self.assertEqual(
            json.loads((directory / "status.json").read_text(encoding="utf-8")),
            LIVE.offline_snapshot(10),
        )

    def test_observer_survives_exit_stop_and_start(self) -> None:
        # An explicit stop followed by start is different from a restart.
        # The observer must continue publishing offline snapshots between them.
        unit = (ROOT / "agentuplink-live@.service").read_text(encoding="utf-8")
        self.assertIn("After=agentuplink-%i.service", unit.splitlines())
        self.assertIn("WantedBy=multi-user.target", unit.splitlines())
        for line in unit.splitlines():
            self.assertFalse(line.startswith(("PartOf=", "BindsTo=", "Requires=")), line)

    def test_service_contract_is_local_and_unprivileged(self) -> None:
        unit = (ROOT / "agentuplink-live@.service").read_text(encoding="utf-8")
        for line in (
            "User=au-%i",
            "Group=au-%i",
            "ExecStart=/usr/bin/python3 -I -B /opt/agentuplink/live-status.py %i",
            "RuntimeDirectory=agentuplink-live-%i",
            "RuntimeDirectoryMode=0755",
            "RestrictAddressFamilies=AF_UNIX",
            "IPAddressDeny=any",
            "CapabilityBoundingSet=",
            "AmbientCapabilities=",
            "NoNewPrivileges=yes",
        ):
            self.assertIn(line, unit)
        self.assertNotIn("AF_INET", unit)
        self.assertNotIn("CAP_NET_", unit)
        self.assertNotIn("ListenStream", unit)

    def test_invalid_role_is_rejected_without_running_anything(self) -> None:
        self.assertEqual(LIVE.main([]), 2)
        self.assertEqual(LIVE.main(["hosted"]), 2)
        with self.assertRaises(ValueError):
            LIVE.collect_snapshot("hosted", runner=lambda *_args, **_kwargs: Completed("{}"))


if __name__ == "__main__":
    unittest.main()
