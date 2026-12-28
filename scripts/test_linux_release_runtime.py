"""Check the clean-root handoff with tiny local archives and simulated processes."""
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import call, patch

import linux_release_runtime as runtime
import linux_release_trial as trial

ARM = "aarch64-unknown-linux-gnu"
SHA = "a" * 40
VERSION = "1.2.3"
LIBC = "/lib64/libc.so.6"


@unittest.skipUnless(os.name == "posix", "the trial uses Unix file modes and system symlinks")
class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(redirect_stdout(io.StringIO()))
        self.dist = self.root / "dist"
        self.dist.mkdir()
        self.archive = self.dist / "trial.tar.gz"
        self.staging = self.root / "staged"
        (self.staging / "bin").mkdir(parents=True)
        for name in trial.pack.binaries_for(ARM):
            (self.staging / "bin" / name).write_text(name)
        trial.pack.write_tar(self.staging, self.archive)
        trial.pack.write_checksum(self.archive)
        _, self.digest = trial.archive_identity(self.dist)
        self.install = self.root / "installed"
        trial.verify.unpack(self.archive, self.install)

    def fake_system(self, arch="aarch64"):
        system = self.root / arch
        libs = system / "usr/lib64"
        libs.mkdir(parents=True)
        (system / "lib64").symlink_to("usr/lib64")
        loader = system / trial.verify.GLIBC_LOADERS[arch][1:]
        loader.parent.mkdir(exist_ok=True)
        loader.symlink_to(libs / "ld-2.28.so")
        machine = 183 if arch == "aarch64" else 62
        header = b"\x7fELF\x02\x01" + bytes(12) + machine.to_bytes(2, "little") + bytes(44)
        for name in trial.verify.GLIBC_LIBRARIES | {"ld-2.28.so"}:
            (libs / name).write_bytes(header)
        return system

    def test_minimal_tree_uses_only_installed_archive_and_system_libraries(self):
        for target in trial.verify.GLIBC_TARGETS:
            arch = target.split("-")[0]
            root = self.root / target
            trial.verify.unpack(self.archive, root)
            trial.stage_system_runtime(root, target, self.fake_system(arch))
            hashes = trial.verified_install(self.dist, self.digest, root, target)
            expected = {"/bin/" + name for name in trial.pack.binaries_for(target)}
            expected.update("/lib64/" + name for name in trial.verify.GLIBC_LIBRARIES)
            expected.add(trial.verify.GLIBC_LOADERS[arch])
            self.assertEqual(set(hashes), expected)
            self.assertFalse(any(path.is_symlink() for path in root.rglob("*")))

    def test_rejects_repacked_archive_even_with_replaced_checksum(self):
        (self.staging / "bin/tunnel-relay").write_text("different")
        trial.pack.write_tar(self.staging, self.archive)
        with self.assertRaisesRegex(ValueError, "archive or checksum"):
            trial.archive_identity(self.dist)
        trial.pack.write_checksum(self.archive)
        with self.assertRaisesRegex(ValueError, "archive or checksum"):
            trial.verified_install(self.dist, self.digest, self.install, ARM)

    def test_refuses_extra_tool_symlink_or_installed_substitute(self):
        trial.stage_system_runtime(self.install, ARM, self.fake_system())
        extra = self.install / "bin/cc"
        extra.write_text("extra tool")
        with self.assertRaisesRegex(ValueError, "unexpected runtime contents"):
            trial.verified_install(self.dist, self.digest, self.install, ARM)
        extra.unlink()
        extra.symlink_to(self.archive)
        with self.assertRaisesRegex(ValueError, "unexpected link"):
            trial.verified_install(self.dist, self.digest, self.install, ARM)
        extra.unlink()
        shutil.copyfile(self.install / "bin/tunnel-authority", self.install / "bin/tunnel-deadman")
        with self.assertRaisesRegex(ValueError, "installed /bin/tunnel-deadman differs"):
            trial.verified_install(self.dist, self.digest, self.install, ARM)

    def test_refuses_toolset_library_even_if_system_name_matches(self):
        system = self.fake_system()
        gcc = system / "lib64/libgcc_s.so.1"
        toolset = system / "opt/rh/gcc-toolset/lib64/libgcc_s.so.1"
        toolset.parent.mkdir(parents=True)
        gcc.rename(toolset)
        gcc.symlink_to(toolset)
        with self.assertRaisesRegex(ValueError, "base system"):
            trial.stage_system_runtime(self.install, ARM, system)

    def test_reproduction_hands_off_one_digest_and_keeps_archive_through_last_stage(self):
        order = []

        def stage(docker, argv, root, deadline, guard):
            order.append(argv[0])
            dist = root / "work/dist"
            install = root / "runtime"
            if argv[0] == "build":
                shutil.copytree(self.dist, dist)
            elif argv[0] == "verify":
                self.assertEqual(argv[1], self.digest)
                trial.verify.unpack(dist / self.archive.name, install)
                trial.stage_system_runtime(install, ARM, self.fake_system())
            else:
                self.assertTrue((dist / self.archive.name).is_file())
                self.assertEqual(json.loads(argv[1]), runtime.hashes(install))

        with (patch.object(trial, "snapshot") as snapshot, patch.object(trial, "output", side_effect=["", SHA]),
              patch.object(trial, "commands", return_value=(["build"], ["verify"], ["clean"])),
              patch.object(trial.limits, "check_disk"), patch.object(trial.limits, "run_stage", side_effect=stage)):
            trial.reproduce(["docker"], "linux/arm64", "pinned", self.root, self.root, ARM)
        self.assertEqual(order, ["build", "verify", "clean"])
        self.assertFalse(snapshot.call_args.args[1].parent.exists())


class ControllerTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(redirect_stdout(io.StringIO()))

    def test_read_only_chroot_then_identity_drop_or_refusal(self):
        with patch.object(runtime, "os") as system:
            system.ST_RDONLY = 1
            system.statvfs.return_value.f_flag = 0
            with self.assertRaisesRegex(ValueError, "read-only"):
                runtime.enter_runtime("/runtime")
            system.chroot.assert_not_called()
            system.statvfs.return_value.f_flag = 1
            system.geteuid.return_value = system.getegid.return_value = 65534
            system.getgroups.return_value = []
            runtime.enter_runtime("/runtime")
            self.assertEqual(system.method_calls[2:7], [
                call.chroot("/runtime"), call.chdir("/"), call.setgroups([]), call.setgid(65534), call.setuid(65534)])
            system.geteuid.return_value = 0
            with self.assertRaisesRegex(ValueError, "identity drop"):
                runtime.enter_runtime("/runtime")

    def test_rechecks_installed_bytes_before_executing_any_program(self):
        with (patch.object(runtime, "enter_runtime") as enter, patch.object(runtime, "hashes", return_value={}),
              patch.object(runtime, "probe") as probe, self.assertRaisesRegex(ValueError, "bytes differ")):
            runtime.clean_install(VERSION, SHA, json.dumps({LIBC: "expected"}))
        enter.assert_called_once_with("/runtime")
        probe.assert_not_called()

    def test_clean_programs_recheck_glibc_identity_usage_and_pin_at_eof(self):
        for case in ("ok", "wrong-glibc", "stale-relay", "substitute", "wrong-authority"):
            def execute(argv, **options):
                self.assertEqual(options["env"], {"PATH": "/bin", "HOME": "/", "LANG": "C", "LD_BIND_NOW": "1"})
                self.assertEqual(options["input"], b"")
                self.assertEqual(options["timeout"], 10)
                name = Path(argv[0]).name
                text, status = "", 0
                if argv[0] == LIBC:
                    text = "GNU libc stable release version " + ("2.38." if case == "wrong-glibc" else "2.28.")
                elif name == "tunnel-deadman":
                    status = 0 if argv[1:] == ["--pin"] and case != "substitute" else 2
                elif name == "tunnel-authority" and case != "wrong-authority":
                    text = "tunnel-authority generate-key\ntunnel-authority serve"
                elif name == "tunnel-relay":
                    text = f"{name} {VERSION} commit=" + ("other" if case == "stale-relay" else SHA)
                else:
                    text = f"{name} {VERSION}"
                return subprocess.CompletedProcess(argv, status, text.encode())

            with self.subTest(case=case), patch.object(runtime.subprocess, "run", side_effect=execute) as run:
                if case == "ok":
                    runtime.check_programs(LIBC, trial.pack.BINARIES, VERSION, SHA)
                    self.assertEqual(run.call_count, 7)
                    self.assertEqual([c.args[0][1:] for c in run.call_args_list if c.args[0][0] == "/bin/tunnel-deadman"],
                                     [[], ["not-a-pid"], ["--pin"]])
                else:
                    with self.assertRaises(ValueError):
                        runtime.check_programs(LIBC, trial.pack.BINARIES, VERSION, SHA)


if __name__ == "__main__":
    unittest.main()
