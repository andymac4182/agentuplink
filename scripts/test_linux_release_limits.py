"""Bounded host-side checks with no Docker, Cargo, waits or large files."""
import io
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import linux_release_limits as limits


class LimitsTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(redirect_stdout(io.StringIO()))
        self.owner = "a" * 32
        self.docker = ["docker", "--host", "unix:///test.sock"]
        self.command = [*self.docker, "run", "--rm", *limits.options("build", self.owner, self.root)]
        self.name = self.command[self.command.index("--name") + 1]
        self.cid = "b" * 64
        self.row = f"{self.cid} {self.name} {self.owner}"

    def test_limits_apply_to_every_phase(self):
        for phase, (seconds, memory, tmp) in limits.LIMITS.items():
            args = limits.options(phase, self.owner, self.root)
            self.assertLessEqual(seconds, limits.TRIAL_SECONDS)
            self.assertLessEqual(tmp, memory)
            self.assertTrue({"--read-only", "--cap-drop=ALL", "--log-driver=none", "--cpus=1",
                             "--pids-limit=256", f"--memory={memory}m", f"--memory-swap={memory}m",
                             f"agentuplink-e181-{self.owner}-{phase}", f"{limits.OWNER}={self.owner}",
                             str(self.root / f"{phase}.cid")} <= set(args))
            self.assertIn(f"size={tmp}m", args[args.index("--tmpfs") + 1])

    def test_disk_reserve_and_own_scratch_budget(self):
        disk = SimpleNamespace(free=limits.RESERVE_BYTES + limits.SCRATCH_BYTES)
        with patch.object(limits.shutil, "disk_usage", return_value=disk):
            limits.check_disk()
            disk.free -= 1
            with self.assertRaisesRegex(ValueError, "free space"):
                limits.check_disk()
            work = self.root / "work"
            work.mkdir()
            (work / "target").mkdir()
            (work / "target" / "file").write_bytes(b"x" * 65536)
            with patch.object(limits, "SCRATCH_BYTES", 32768), self.assertRaisesRegex(ValueError, "budget"):
                limits.check_disk(work)
            disk.free = limits.RESERVE_BYTES - 1
            with self.assertRaisesRegex(ValueError, "free space"):
                limits.check_disk(work)

    @unittest.skipUnless(os.name == "posix", "Docker trial requires Unix")
    def test_disk_check_does_not_follow_links_to_other_targets(self):
        work = self.root / "work"
        work.mkdir()
        other = self.root / "other"
        other.write_bytes(b"x" * 65536)
        (work / "link").symlink_to(other)
        with (patch.object(limits.shutil, "disk_usage", return_value=SimpleNamespace(free=limits.RESERVE_BYTES)),
              patch.object(limits, "SCRATCH_BYTES", 32768)):
            limits.check_disk(work)

    def test_no_launch_after_overall_deadline(self):
        with (patch.object(limits, "check_disk"), patch.object(subprocess, "Popen") as start,
              self.assertRaisesRegex(ValueError, "deadline")):
            limits.run_stage(self.docker, self.command, self.root, 0)
        start.assert_not_called()

    def test_timeout_stops_only_the_labelled_id_then_confirms_removal(self):
        (self.root / "build.cid").write_text(self.cid)
        with (patch.object(limits, "check_disk"), patch.object(limits.time, "monotonic", side_effect=[0, 0, 0, 2]),
              patch.object(subprocess, "Popen") as start,
              patch.object(subprocess, "check_output", side_effect=[self.row, self.row, ""]) as lookup,
              patch.object(subprocess, "run") as cleanup, self.assertRaisesRegex(ValueError, "time budget")):
            proc = start.return_value
            proc.wait.side_effect = [subprocess.TimeoutExpired("docker", 2), 0]
            proc.poll.return_value = None
            limits.run_stage(self.docker, self.command, self.root, 2)
        proc.kill.assert_called_once()
        self.assertEqual(proc.wait.call_args_list[0].kwargs["timeout"], 2)
        self.assertTrue(all(f"id={self.cid}" in call.args[0] for call in lookup.call_args_list))
        self.assertEqual([call.args[0] for call in cleanup.call_args_list],
                         [[*self.docker, "stop", "--time", "5", self.cid], [*self.docker, "rm", self.cid]])
        self.assertTrue(all(call.kwargs["timeout"] <= 12 for call in cleanup.call_args_list))

    def test_disk_pressure_or_interruption_during_build_also_stops_client(self):
        for error in (ValueError("disk budget"), KeyboardInterrupt()):
            with (self.subTest(error=type(error)), patch.object(limits, "check_disk", side_effect=[None, error]),
                  patch.object(subprocess, "Popen") as start, patch.object(limits, "stop_owned") as stop,
                  self.assertRaises(type(error))):
                proc = start.return_value
                proc.wait.side_effect = [subprocess.TimeoutExpired("docker", 5), 0]
                proc.poll.return_value = None
                limits.run_stage(self.docker, self.command, self.root, float("inf"))
            proc.kill.assert_called_once()
            stop.assert_called_once_with(self.docker, self.command)

    def test_fail_closed_on_wrong_owner_name_id_or_engine_failure(self):
        (self.root / "build.cid").write_text(self.cid)
        for bad in (self.row + " other", self.row.replace(self.name, "another"),
                    self.row.replace(self.cid, "c" * 64), self.row.replace(self.owner, "x"),
                    self.row.replace(self.cid, "short"), subprocess.TimeoutExpired("docker", 8)):
            with (self.subTest(bad=bad), patch.object(subprocess, "check_output", side_effect=[bad]),
                  patch.object(subprocess, "run") as cleanup, self.assertRaises(limits.CleanupUnconfirmed)):
                limits.stop_owned(self.docker, self.command)
            cleanup.assert_not_called()

    def test_already_removed_container_needs_no_cleanup(self):
        (self.root / "build.cid").write_text(self.cid)
        with patch.object(subprocess, "check_output", return_value=""), patch.object(subprocess, "run") as cleanup:
            limits.stop_owned(self.docker, self.command)
        cleanup.assert_not_called()

    def test_early_empty_listing_without_confirmed_creation_is_inconclusive(self):
        for content in (None, "", "partial"):
            if content is not None:
                (self.root / "build.cid").write_text(content)
            with (self.subTest(content=content), patch.object(subprocess, "check_output", return_value="") as lookup,
                  patch.object(subprocess, "run") as cleanup, self.assertRaises(limits.CleanupUnconfirmed)):
                limits.stop_owned(self.docker, self.command)
            self.assertEqual(lookup.call_count, 2)
            self.assertTrue(all(call.kwargs["timeout"] <= 8 for call in lookup.call_args_list))
            cleanup.assert_not_called()

    def test_id_arriving_during_empty_lookup_requires_a_fresh_check(self):
        selectors = []

        def listing(argv, **kwargs):
            selectors.append(argv[argv.index("--filter") + 1])
            if len(selectors) == 1:
                (self.root / "build.cid").write_text(self.cid)
                return ""
            return self.row if len(selectors) == 2 else ""

        with patch.object(subprocess, "check_output", side_effect=listing), patch.object(subprocess, "run") as cleanup:
            limits.stop_owned(self.docker, self.command)
        self.assertEqual(selectors, [f"name=^/{self.name}$", f"id={self.cid}", f"id={self.cid}"])
        self.assertEqual(cleanup.call_args.args[0], [*self.docker, "stop", "--time", "5", self.cid])

    def test_changed_id_after_stop_cannot_authorize_removal(self):
        replacement = self.row.replace(self.cid, "c" * 64)
        with (patch.object(subprocess, "check_output", side_effect=[self.row, replacement]),
              patch.object(subprocess, "run") as cleanup, self.assertRaises(limits.CleanupUnconfirmed)):
            limits.stop_owned(self.docker, self.command)
        cleanup.assert_called_once()
        self.assertEqual(cleanup.call_args.args[0], [*self.docker, "stop", "--time", "5", self.cid])

    def test_changed_cidfile_invalidates_an_empty_lookup(self):
        cidfile = self.root / "build.cid"
        cidfile.write_text(self.cid)

        def listing(*args, **kwargs):
            cidfile.write_text("c" * 64)
            return ""

        with (patch.object(subprocess, "check_output", side_effect=listing),
              patch.object(subprocess, "run") as cleanup, self.assertRaises(limits.CleanupUnconfirmed)):
            limits.stop_owned(self.docker, self.command)
        cleanup.assert_not_called()


if __name__ == "__main__":
    unittest.main()
