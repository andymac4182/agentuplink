"""Exercise the offline trial without starting Docker, Cargo or the packaged programs."""
import io
import os
import subprocess
import tempfile
import tomllib
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import linux_release_trial as trial

ARM = "aarch64-unknown-linux-gnu"
SHA = "a" * 40
RESOURCES = ('{"MemTotal":4106280960,"MemoryLimit":true,"SwapLimit":true,'
             '"CpuCfsQuota":true,"PidsLimit":true}')


class TrialTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.enterContext(patch.object(trial.limits, "check_disk"))

    def test_preflight_is_the_default_even_when_ready(self):
        for ready in (False, True):
            with (patch("sys.argv", ["trial", "--target", ARM]),
                  patch.object(trial, "preflight", return_value=(["docker"], "linux/arm64")) as check,
                  patch.object(trial, "reproduce") as run,
                  redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO())):
                if not ready:
                    check.side_effect = ValueError("not cached")
                self.assertEqual(trial.main(), 0 if ready else 2)
                run.assert_not_called()

    def test_refuse_remote_docker_before_contacting_it(self):
        with (patch.dict(os.environ, DOCKER_HOST="tcp://example.invalid:1234"),
              patch.object(trial, "output") as output, self.assertRaisesRegex(ValueError, "local Docker")):
            trial.local_docker()
        output.assert_not_called()

    def test_missing_host_cargo_refuses_both_plans_before_run(self):
        # An otherwise ready Linux toolchain contains its own cargo. It
        # cannot perform the cleanup that runs on the host after Docker.
        (self.root / "bin").mkdir()
        for name in ("cargo", "rustc"):
            binary = self.root / "bin" / name
            binary.write_bytes(bytes(64))
            binary.chmod(0o755)
        for target in trial.verify.GLIBC_TARGETS:
            arch = target.split("-")[0]
            platform = "linux/arm64" if target == ARM else "linux/amd64"
            lib = self.root / "lib" / "rustlib" / target / "lib"
            lib.mkdir(parents=True)
            (lib / "libstd-test.rlib").touch()
            for args, expected in (([], 2), (["--run"], 1)):
                argv = ["trial", "--target", target, "--toolchain", str(self.root), *args]
                with (self.subTest(target=target, args=args), patch("sys.argv", argv),
                      patch.dict(os.environ, PATH=str(self.root), DOCKER_HOST="unix:///test.sock"),
                      patch.object(trial.verify, "host_os_arch", return_value=("linux", arch)),
                      patch.object(trial.verify, "binary_format", return_value=("elf", arch)),
                      patch.object(trial.tomllib, "loads", return_value={"package": []}),
                      patch.object(trial, "output", return_value=platform) as output,
                      patch.object(trial, "reproduce") as run,
                      redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err):
                    self.assertEqual(trial.main(), expected)
                    self.assertIn("missing host Cargo", err.getvalue())
                    output.assert_not_called()
                    run.assert_not_called()
                    # With just host Cargo restored the same inputs must
                    # pass, and only --run may proceed to reproduction.
                    with patch.object(trial.shutil, "which", return_value="/host/bin/cargo"):
                        output.side_effect = [f"cargo {trial.RUST}", platform, platform, RESOURCES]
                        self.assertEqual(trial.main(), 0)
                        self.assertEqual(run.call_count, int(bool(args)))

    def test_preflight_refuses_unusable_or_unpinned_host_cargo(self):
        for result in (FileNotFoundError(), subprocess.CalledProcessError(1, "cargo"),
                       subprocess.TimeoutExpired("cargo", 15), "", "cargo 1.99.0", f"cargo {trial.RUST}-nightly"):
            with (self.subTest(result=result), patch.object(trial.shutil, "which", return_value="/bin/cargo"),
                  patch.object(trial, "output", side_effect=[result]),
                  patch.object(trial, "local_docker") as docker, self.assertRaisesRegex(ValueError, "host Cargo")):
                trial.preflight(ARM, self.root, self.root, "cached")
            docker.assert_not_called()

    def test_preflight_only_reads_local_daemon_and_refuses_missing_inputs(self):
        with (patch.dict(os.environ, DOCKER_HOST="unix:///test.sock"),
              patch.object(trial.shutil, "which", return_value="/bin/cargo"),
              patch.object(trial, "output", side_effect=[f"cargo {trial.RUST} (test)", "linux/arm64",
                                                         "linux/amd64", RESOURCES.replace("true", "false")]) as output,
              redirect_stdout(io.StringIO()), self.assertRaises(ValueError) as refused):
            trial.preflight(ARM, self.root, self.root, "cached")
        self.assertIn("missing Linux aarch64 rustc", str(refused.exception))
        self.assertIn("incomplete offline registry", str(refused.exception))
        self.assertIn("cached image must be linux/arm64", str(refused.exception))
        self.assertIn("cannot enforce", str(refused.exception))
        cargo, *docker = output.call_args_list
        self.assertEqual(cargo.args, ("cargo", "--locked", "--offline", "--version"))
        self.assertEqual(cargo.kwargs["env"]["RUSTUP_AUTO_INSTALL"], "0")
        self.assertEqual(cargo.kwargs["env"]["CARGO_NET_OFFLINE"], "true")
        self.assertEqual([call.args[3] for call in docker], ["version", "image", "info"])
        self.assertEqual(docker[1].args[4], "inspect")

    @unittest.skipUnless(os.name == "posix", "Docker trial runs on Unix")
    def test_both_native_plans_are_offline_and_isolate_the_verifier(self):
        workflow = (trial.ROOT / ".github/workflows/napi.yml").read_text()
        scripts = self.root / "src" / "scripts"
        scripts.mkdir(parents=True)
        (scripts / "linux_release_runtime.py").write_text(Path(trial.runtime.__file__).read_text())
        (scripts.parent / "Cargo.toml").write_text('[workspace.package]\nversion="0.2.0"\n')
        names = set()
        for target in trial.verify.GLIBC_TARGETS:
            image = trial.addon_image(target, workflow)
            self.assertIn(f"manylinux_2_28_{target.split('-')[0]}@sha256:", image)
            for broken in (workflow.replace(image, "unpinned:latest"), workflow + "\n" + workflow):
                with self.assertRaisesRegex(ValueError, "digest-pinned"):
                    trial.addon_image(target, broken)
            platform = "linux/arm64" if target == ARM else "linux/amd64"
            build, check, clean = trial.commands(["docker"], platform, image, self.root, self.root / "toolchain",
                                                 self.root / "registry", target, SHA)
            for phase, cmd in (("build", build), ("verify_install", check), ("clean_install", clean)):
                self.assertEqual(cmd[:5], ["docker", "run", "--rm", "--pull=never", "--network=none"])
                self.assertEqual(cmd[cmd.index("--platform") + 1], platform)
                self.assertIn(image, cmd)
                self.assertIn("--cpus=1", cmd)
                self.assertIn("--read-only", cmd)
                self.assertIn("--init", cmd)
                self.assertIn(f"signal.alarm({trial.limits.LIMITS[phase][0]})", cmd[cmd.index("-c") + 1])
                self.assertEqual(cmd[-2:], ["0.2.0" if cmd is clean else target, SHA])
                name = cmd[cmd.index("--name") + 1]
                self.assertNotIn(name, names)
                names.add(name)
                self.assertIn(cmd[cmd.index("--label") + 1].split("=")[1], name)
            self.assertIn("dst=/src,readonly", " ".join(build))
            self.assertIn("dst=/rust,readonly", " ".join(build))
            self.assertIn("dst=/work/cargo/registry/cache,readonly", " ".join(build))
            self.assertIn("dst=/work/cargo/registry/index,readonly", " ".join(build))
            self.assertIn("dst=/dist,readonly", " ".join(check))
            install = f"type=bind,src={self.root}/runtime,dst=/runtime"
            self.assertEqual([arg for arg in check if arg.startswith("type=bind,") and
                              not arg.endswith(",readonly")], [install])
            for forbidden in ("dst=/work", "dst=/rust,", "dst=/src,", "/registry/"):
                self.assertNotIn(forbidden, " ".join(check))
            self.assertEqual([arg for arg in clean if arg.startswith("type=bind,")], [install + ",readonly"])
            self.assertEqual({arg for arg in clean if arg.startswith("--cap-add=")},
                             {"--cap-add=SYS_CHROOT", "--cap-add=SETUID", "--cap-add=SETGID"})
            self.assertFalse(any(arg.startswith("--cap-add") for arg in build + check))
            self.assertIn("clean_install(*sys.argv[1:])", clean[clean.index("-c") + 1])
            cargo = trial.build_command(target)
            self.assertEqual(cargo[:5], ["cargo", "build", "--release", "--locked", "--offline"])
            self.assertEqual(cargo[cargo.index("--target") + 1], target)
            self.assertEqual(cargo[cargo.index("--jobs") + 1], "1")
            for selector in ("-p", "--bin"):
                self.assertEqual([cargo[i + 1] for i, x in enumerate(cargo) if x == selector],
                                 list(trial.pack.BINARIES))
            self.assertFalse({"--bins", "--workspace", "--all-targets"}.intersection(cargo))
            self.assertEqual(cargo[-2:], ["--features", "tunnel-exit-node/masque"])

    def test_build_and_install_follow_only_the_requested_binary_set(self):
        # A narrower package selection must not compile, copy or probe a
        # sibling binary. No extra executables are present in this fixture.
        names = ("tunnel-exit-node", "tunnel-deadman")
        src = self.root / "unpacked" / "bin"
        src.mkdir(parents=True)
        for name in names:
            (src / name).write_text("synthetic")
        with (patch.object(trial.pack, "binaries_for", return_value=names),
              patch.object(trial.verify, "check_sentinel", return_value=trial.verify.Result("assets", True)) as pin,
              patch.object(trial.subprocess, "run") as run, redirect_stdout(io.StringIO())):
            command = trial.build_command(ARM)
            self.assertEqual(command[command.index("-p"):command.index("--features")],
                             ["-p", names[0], "--bin", names[0], "-p", names[1], "--bin", names[1]])
            version = tomllib.loads((trial.ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]
            run.return_value = subprocess.CompletedProcess([], 0, f"tunnel-exit-node {version}", "")
            trial.installed_probes(src.parent, self.root, ARM, SHA, self.root / "install")
            install = self.root / "install" / "bin"
            self.assertEqual({p.name for p in install.iterdir()}, set(names))
            pin.assert_called_once_with(install / "tunnel-deadman", self.root, glibc_trial=True)
            self.assertEqual(run.call_count, 1)
            self.assertEqual(run.call_args.args[0], [str(install / "tunnel-exit-node"), "--version"])

    def test_runtime_requires_exact_architecture_and_glibc(self):
        with (patch.object(trial.verify, "host_os_arch", return_value=("linux", "aarch64")) as host,
              patch.object(os, "confstr", create=True, return_value="glibc 2.28") as libc,
              redirect_stdout(io.StringIO())):
            trial.require_runtime(ARM)
            for value in ("glibc 2.27", "glibc 2.28.1", "glibc 2.39", None):
                libc.return_value = value
                with self.assertRaisesRegex(ValueError, "glibc 2.28"):
                    trial.require_runtime(ARM)
            libc.return_value = "glibc 2.28"
            host.return_value = ("linux", "x86_64")
            with self.assertRaisesRegex(ValueError, ARM):
                trial.require_runtime(ARM)

    def test_build_uses_the_snapshot_identity_and_offline_locked_metadata(self):
        versions = [f"host: {ARM}\nrelease: {trial.RUST}", f"cargo {trial.RUST}"]
        with (patch.dict(os.environ, {"PATH": "/usr/bin"}, clear=True),
              patch.object(trial, "require_runtime"), patch.object(trial, "output", side_effect=versions),
              patch.object(trial.subprocess, "check_output", return_value=b'{"packages": []}') as metadata,
              patch.object(trial.subprocess, "run") as run, patch.object(trial.pack, "package") as pack,
              redirect_stdout(io.StringIO())):
            trial.build(ARM, SHA)
            self.assertEqual(os.environ["AGENTUPLINK_BUILD_COMMIT"], SHA)
            self.assertEqual(os.environ["CARGO_NET_OFFLINE"], "true")
            for key in ("CARGO_BUILD_JOBS", "CMAKE_BUILD_PARALLEL_LEVEL", "RAYON_NUM_THREADS"):
                self.assertEqual(os.environ[key], "1")
            self.assertEqual(os.environ["CARGO_TARGET_DIR"], "/work/target")
            self.assertEqual(metadata.call_args.args[0][0:4], ["cargo", "metadata", "--locked", "--offline"])
            run.assert_called_once_with(trial.build_command(ARM), cwd=trial.ROOT, check=True)
            self.assertTrue(pack.call_args.kwargs["glibc_trial"])
            self.assertEqual(pack.call_args.kwargs["binaries"], Path("/work/target") / ARM / "release")
            for key in ("RUSTFLAGS", "ZSTD_SYS_USE_PKG_CONFIG", "ZSTD_SYS_NO_HIDE_SYMBOLS"):
                with patch.dict(os.environ, {key: ""}), self.assertRaisesRegex(ValueError, key):
                    trial.build(ARM, SHA)

    def test_failed_verification_cleans_only_the_private_target_after_the_last_stage(self):
        def plan(docker, platform, image, root, *args):
            (root / "work" / "target").mkdir()
            return [["simulated-build"], ["simulated-verification"], ["simulated-clean-root"]]

        error = ValueError("simulated-verification")
        with (patch.object(trial, "output", side_effect=["", SHA]), patch.object(trial, "snapshot") as snapshot,
              patch.object(trial, "commands", side_effect=plan),
              patch.object(trial, "archive_identity", return_value=(None, "digest")),
              patch.object(trial.limits, "run_stage", side_effect=[None, error]) as stages,
              patch.object(trial.subprocess, "run") as run, redirect_stdout(io.StringIO()),
              self.assertRaisesRegex(ValueError, "simulated-verification")):
            trial.reproduce(["docker"], "linux/arm64", "cached", self.root, self.root, ARM)
        temp = snapshot.call_args.args[1].parent
        target = str(temp / "work" / "target")
        self.assertEqual([call.args[1] for call in stages.call_args_list],
                         [["simulated-build"], ["simulated-verification", "digest"]])
        self.assertEqual(stages.call_args_list[0].args[3], stages.call_args_list[1].args[3])
        self.assertEqual(run.call_count, 1)
        self.assertEqual(run.call_args.args[0], ["cargo", "clean", "--locked", "--offline", "--target-dir", target])
        self.assertEqual(run.call_args.kwargs["timeout"], 90)
        self.assertEqual(run.call_args.kwargs["env"]["CARGO_TARGET_DIR"], target)
        self.assertEqual(run.call_args.kwargs["env"]["RUSTUP_AUTO_INSTALL"], "0")
        self.assertEqual(run.call_args.kwargs["env"]["CARGO_NET_OFFLINE"], "true")
        self.assertFalse(temp.exists())

    def test_uncertain_container_cleanup_preserves_scratch_and_skips_cargo_clean(self):
        private = self.root / "private"
        with (patch.object(trial, "output", side_effect=["", SHA]),
              patch.object(trial.tempfile, "mkdtemp", return_value=str(private)),
              patch.object(trial, "snapshot"), patch.object(trial, "commands", return_value=([], [], [])),
              patch.object(trial.limits, "run_stage",
                           side_effect=trial.limits.CleanupUnconfirmed("engine down")) as stages,
              patch.object(trial, "clean_scratch") as clean, redirect_stdout(io.StringIO()),
              redirect_stderr(io.StringIO()), self.assertRaises(trial.limits.CleanupUnconfirmed)):
            trial.reproduce(["docker"], "linux/arm64", "cached", self.root, self.root, ARM)
        self.assertTrue(private.exists())
        clean.assert_not_called()
        self.assertEqual(stages.call_count, 1)

    def test_unpacked_install_probes_use_the_install_and_enforce_identity_and_status(self):
        src = self.root / "unpacked" / "bin"
        src.mkdir(parents=True)
        for name in trial.pack.BINARIES:
            (src / name).write_text("synthetic")
        version = tomllib.loads((trial.ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]
        for case, commit in (("ok", SHA), ("wrong-commit", SHA + "-local"),
                             ("bad-usage", SHA), ("authority-as-sentinel", SHA)):
            work = self.root / case

            def probe(argv, **options):
                binary, *args = argv
                self.assertEqual(Path(binary).parent, work / "install" / "bin")
                self.assertEqual(options["cwd"], work)
                self.assertEqual(options["env"]["LD_BIND_NOW"], "1")
                self.assertNotIn("CARGO_HOME", options["env"])
                self.assertEqual(options["stdin"], subprocess.DEVNULL)
                name = Path(binary).name
                status = 0
                if name == "tunnel-deadman" and case != "bad-usage":
                    status = 0 if args == ["--pin"] and case != "authority-as-sentinel" else 2
                line = f"{name} {version}" + (f" commit={commit}" if name == "tunnel-relay" else "")
                return subprocess.CompletedProcess(argv, status, line, "")

            with (self.subTest(case=case), patch.object(trial.subprocess, "run", side_effect=probe) as run,
                  redirect_stdout(io.StringIO())):
                if case == "ok":
                    trial.installed_probes(src.parent, work, ARM, SHA, work / "install")
                    self.assertEqual(run.call_count, 6)
                    self.assertEqual([c.args[0][1:] for c in run.call_args_list
                                      if Path(c.args[0][0]).name == "tunnel-deadman"],
                                     [[], ["not-a-pid"], ["--pin"]])
                else:
                    want = {"wrong-commit": "tunnel-relay", "bad-usage": "sentinel-not-the-sentinel",
                            "authority-as-sentinel": "sentinel-pin"}[case]
                    with self.assertRaisesRegex(ValueError, want):
                        trial.installed_probes(src.parent, work, ARM, SHA, work / "install")

    def test_runtime_never_installs_after_failed_archive_verification(self):
        with (patch.object(trial, "require_runtime"),
              patch.object(trial, "archive_identity", return_value=(Path("a.tar.gz"), "digest")),
              patch.object(trial.subprocess, "run", side_effect=subprocess.CalledProcessError(1, "verify")) as run,
              patch.object(trial, "installed_probes") as probes, self.assertRaises(subprocess.CalledProcessError)):
            trial.verify_install(ARM, SHA, "digest")
        probes.assert_not_called()
        self.assertEqual(run.call_args.args[0][-2:], ["--check-glibc-2-28", "--self-test"])
        self.assertTrue(run.call_args.kwargs["check"])


if __name__ == "__main__":
    unittest.main()
