"""Unit tests for scripts/verify_release_archive.py's host-independent parts.

The checks that execute binaries are exercised against real archives by the
release workflow's `verify` job with `--self-test`; these cover the parsers
and refusals that must behave the same on every host.
"""
import io
import os
import struct
import subprocess
import tarfile
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import verify_release_archive as v


def elf(machine: int) -> bytes:
    header = bytearray(64)
    header[:4] = b"\x7fELF"
    header[4], header[5] = 2, 1
    struct.pack_into("<H", header, 18, machine)
    return bytes(header)


def elf_needing(machine, *groups, interpreter=None, search_tag=None):
    """ELF64 with a loader, DT_NEEDED and one version need per library."""
    strings = bytearray(b"\0GLIBC_9.99\0")  # unused, must not affect the maximum
    needs, dynamic = bytearray(), bytearray()
    for i, (library, versions) in enumerate(groups):
        following = 16 * (1 + len(versions)) if i + 1 < len(groups) else 0
        needs.extend(struct.pack("<HHIII", 1, len(versions), len(strings), 16, following))
        dynamic.extend(struct.pack("<qQ", 1, len(strings)))
        strings.extend(library.encode() + b"\0")
        for j, version in enumerate(versions):
            step = 16 if j + 1 < len(versions) else 0
            needs.extend(struct.pack("<IHHII", 0, 0, 2 + j, len(strings), step))
            strings.extend(version.encode() + b"\0")
    if search_tag is not None:
        dynamic.extend(struct.pack("<qQ", search_tag, 1))
    dynamic.extend(bytes(16))
    data = bytearray(elf(machine)) + needs + strings + dynamic
    if interpreter is None:
        interpreter = {62: "/lib64/ld-linux-x86-64.so.2", 183: "/lib/ld-linux-aarch64.so.1"}[machine]
    path = interpreter.encode() + b"\0"
    start = len(data)
    data.extend(path)
    struct.pack_into("<Q", data, 0x20, len(data))
    struct.pack_into("<HH", data, 0x36, 56, 1)
    data.extend(struct.pack("<IIQQQQQQ", 3, 4, start, 0, 0, len(path), len(path), 1))
    struct.pack_into("<Q", data, 0x28, len(data))
    struct.pack_into("<HH", data, 0x3A, 64, 4)
    for row in ((0,) * 10, (0, 0x6FFFFFFE, 0, 0, 64, len(needs), 2, len(groups), 8, 0),
                (0, 3, 0, 0, 64 + len(needs), len(strings), 0, 0, 1, 0),
                (0, 6, 0, 0, 64 + len(needs) + len(strings), len(dynamic), 2, 0, 8, 16)):
        data.extend(struct.pack("<IIQQQQIIQQ", *row))
    return data


IMPORTS = """\
00000000      DF *UND*  00000000 (GLIBC_2.4)   __stack_chk_fail
00000000  w   DF *UND*  00000000 (GLIBC_2.2.5) __cxa_finalize
00000000      DF *UND*  00000000 (GLIBC_2.28)  statx
00000000      DF *UND*  00000000 (GCC_4.2.0)   _Unwind_Resume
00000000 g    DF .text  00000000  GLIBC_2.39   exported
"""


def macho(cpu: int) -> bytes:
    return b"\xcf\xfa\xed\xfe" + struct.pack("<I", cpu) + bytes(56)


def pe(machine: int) -> bytes:
    data = bytearray(0x100)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", data, 0x84, machine)
    return bytes(data)


class VerifierTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dir = Path(self.temp.name)

    def write(self, name: str, data: bytes) -> Path:
        path = self.dir / name
        path.write_bytes(data)
        return path

    def test_binary_format_reads_each_header(self):
        cases = [
            (elf(62), ("elf", "x86_64")), (elf(183), ("elf", "aarch64")), (elf(3), ("elf", "machine-3")),
            (macho(0x0100000C), ("macho", "aarch64")), (macho(0x01000007), ("macho", "x86_64")),
            (pe(0x8664), ("pe", "x86_64")), (pe(0x14C), ("pe", "machine-0x14c")),
            (b"#!/bin/sh\n", ("unknown", "unknown")),
        ]
        for index, (data, expected) in enumerate(cases):
            with self.subTest(expected=expected):
                self.assertEqual(v.binary_format(self.write(f"b{index}", data)), expected)

    def test_member_names_that_escape_are_refused(self):
        for name in ("/etc/passwd", "../outside", "bin/../../x", "C:\\Windows\\x", "C:/x"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                v.check_member_name(name)
        v.check_member_name("bin/tunnel-exit-node")
        v.check_member_name("docs/operator.md")

    def test_a_tar_with_a_symbolic_link_is_refused(self):
        archive = self.dir / "a.tar.gz"
        with tarfile.open(archive, "w:gz") as handle:
            link = tarfile.TarInfo("bin/tunnel-deadman")
            link.type = tarfile.SYMTYPE
            link.linkname = "/bin/true"
            handle.addfile(link)
            body = b"x"
            info = tarfile.TarInfo("LICENSE")
            info.size = len(body)
            handle.addfile(info, io.BytesIO(body))
        with self.assertRaises(ValueError):
            v.unpack(archive, self.dir / "out")

    def test_checksum_must_name_the_archive_and_its_digest(self):
        archive = self.write("agentuplink-x.tar.gz", b"archive bytes")
        good = self.write("good.sha256", (
            __import__("hashlib").sha256(b"archive bytes").hexdigest() + "  agentuplink-x.tar.gz\n").encode())
        self.assertTrue(v.check_checksums(archive, good).ok)
        renamed = self.write("renamed.sha256", good.read_bytes().replace(b"agentuplink-x", b"agentuplink-y"))
        self.assertEqual(v.check_checksums(archive, renamed).witness, "checksum-mismatch")
        self.assertEqual(v.check_checksums(archive, self.dir / "absent.sha256").witness, "checksum-missing")
        # M6-C217: a CRLF line ending, which a Windows text write produced and
        # `shasum -c` on macOS or Linux cannot read, is refused on every host.
        crlf = self.write("crlf.sha256", good.read_bytes().replace(b"\n", b"\r\n"))
        self.assertEqual(v.check_checksums(archive, crlf).witness, "checksum-mismatch")

    def test_target_and_host_names_agree_on_one_vocabulary(self):
        self.assertEqual(v.target_os_arch("aarch64-apple-darwin"), ("macos", "aarch64"))
        self.assertEqual(v.target_os_arch("x86_64-unknown-linux-gnu"), ("linux", "x86_64"))
        self.assertEqual(v.target_os_arch("x86_64-pc-windows-msvc"), ("windows", "x86_64"))
        host_os, host_arch = v.host_os_arch()
        self.assertIn(host_os, ("macos", "linux", "windows"))
        self.assertIn(host_arch, ("x86_64", "aarch64"))

    def test_system_library_classifiers(self):
        for name in ("libc.so.6", "libm.so.6", "libgcc_s.so.1", "ld-linux-x86-64.so.2", "ld-linux-aarch64.so.1"):
            self.assertTrue(v.LINUX_SYSTEM.match(name), name)
        for name in ("libssl.so.3", "libcrypto.so.3", "libz.so.1"):
            self.assertFalse(v.LINUX_SYSTEM.match(name), name)
        for name in ("VCRUNTIME140.dll", "vcruntime140_1.dll", "MSVCP140.dll"):
            self.assertTrue(v.WINDOWS_REDISTRIBUTABLE.match(name), name)
        for name in ("KERNEL32.dll", "ntdll.dll", "api-ms-win-crt-runtime-l1-1-0.dll"):
            self.assertFalse(v.WINDOWS_REDISTRIBUTABLE.match(name), name)

    @unittest.skipUnless(os.name == "posix", "the stand-in programs use /bin/sh")
    def test_trial_distinguishes_a_pin_from_authority_with_the_same_usage_status(self):
        target = "aarch64-unknown-linux-gnu"
        root = self.dir / "archive"
        (root / "bin").mkdir(parents=True)
        (root / "docs").mkdir()
        (root / "docs/operator.md").write_text("# Guide\n")
        sentinel = root / "bin/tunnel-deadman"
        authority = root / "bin/tunnel-authority"
        sentinel.write_text('#!/bin/sh\n[ "$1" = "--pin" ] || exit 2\nread -r line && exit 1\nexit 0\n')
        authority.write_text("#!/bin/sh\nexit 2\n")
        for executable in (sentinel, authority):
            executable.chmod(0o755)

        # Both negative usage probes accept this substitute. Only the
        # trial's positive EOF probe distinguishes the two programs.
        self.assertTrue(v.check_sentinel(authority, self.dir).ok)
        self.assertTrue(v.check_assets(root, target, self.dir, glibc_trial=True).ok)
        args = (root, self.dir / "x.tar.gz", self.dir / "x.sha256", target, {"sentinel-pin"})
        self.assertEqual(v.controls(*args), [])
        [(_, witness, passed, detail)] = v.controls(*args, glibc_trial=True)
        self.assertEqual(witness, "sentinel-pin")
        self.assertIs(passed, True, detail)
        self.assertIn("--pin at EOF with exit 2", detail)
        self.assertTrue(v.check_assets(root, target, self.dir, glibc_trial=True).ok)

    def test_sentinel_timeout_cannot_satisfy_the_substitution_control(self):
        path = self.write("tunnel-deadman", b"fixture")
        usage = subprocess.CompletedProcess([], 2)
        with patch.object(v.subprocess, "run", side_effect=[
                usage, usage, subprocess.TimeoutExpired("--pin", 10)]) as run:
            result = v.check_sentinel(path, self.dir, glibc_trial=True)
        self.assertEqual(result.witness, "sentinel-timeout")
        self.assertEqual(run.call_args.args[0], [str(path), "--pin"])
        self.assertEqual(run.call_args.kwargs["stdin"], subprocess.DEVNULL)
        self.assertEqual(run.call_args.kwargs["timeout"], 10)

    def test_glibc_version_needs_and_imports_for_both_linux_targets(self):
        binaries = self.dir / "bin"
        binaries.mkdir()
        for machine, arch in v.ELF_MACHINES.items():
            target = f"{arch}-unknown-linux-gnu"
            data = elf_needing(machine, ("libgcc_s.so.1", ["GCC_4.2.0"]),
                               ("libm.so.6", ["GLIBC_2.4"]),
                               ("libc.so.6", ["GLIBC_2.2.5", "GLIBC_2.28"]))
            for name in v.binaries_for(target):
                (binaries / name).write_bytes(data)
            with self.subTest(target=target), patch.object(v.subprocess, "run") as reader:
                reader.return_value.stdout = IMPORTS
                self.assertTrue(v.check_portability(self.dir, target).ok)
                result = v.check_glibc(self.dir, target)
                self.assertTrue(result.ok, result.render())
                self.assertEqual(len(result.notes), 4)
                self.assertTrue(all("GLIBC_2.28, 3 distinct versions" in note for note in result.notes))
                self.assertTrue(all(v.GLIBC_LOADERS[arch] in note and "libgcc_s.so.1, libm.so.6, libc.so.6" in note
                                    for note in result.notes))
                self.assertEqual([call.args[0] for call in reader.call_args_list],
                                 [["objdump", "-T", str(binaries / n)] for n in v.binaries_for(target)])
                for name, version in zip(v.binaries_for(target),
                                         ("2.29", "2.39", "2.28.1", "3.0"), strict=True):
                    (binaries / name).write_bytes(elf_needing(machine, ("libc.so.6", ["GLIBC_" + version])))
                    # The first reader alone cannot establish incompatibility.
                    reader.side_effect = None
                    self.assertEqual(v.check_glibc(self.dir, target).witness, "glibc-disagreement")
                    reader.side_effect = [
                        subprocess.CompletedProcess([], 0, f"000 DF *UND* 000 (GLIBC_{version}) statx\n"
                                                    if candidate == name else IMPORTS)
                        for candidate in v.binaries_for(target)
                    ]
                    verdict = v.check_glibc(self.dir, target)
                    self.assertEqual(verdict.witness, "glibc-too-new")
                    self.assertIn(name, verdict.summary)
                    self.assertIn(version, verdict.summary)
                    (binaries / name).write_bytes(data)

    def test_glibc_trial_rejects_missing_malformed_and_contradictory_evidence(self):
        target = "x86_64-unknown-linux-gnu"
        (self.dir / "bin").mkdir()
        binary = self.dir / "bin" / v.binaries_for(target)[0]
        binary.write_bytes(elf_needing(62, ("libgcc_s.so.1", ["GCC_4.2.0"])))
        self.assertEqual(v.check_glibc(self.dir, target).witness, "no-glibc-versions-read")
        good = elf_needing(62, ("libc.so.6", ["GLIBC_2.4", "GLIBC_2.28"]))
        for bad in (good[:-1], b"not ELF", good.replace(b"GLIBC_2.28", b"GLIBC_2.xx"),
                    elf_needing(62, ("libc.so.6", ["GLIBC_2.4", "GLIBC_PRIVATE"])),
                    elf_needing(62, ("libc.so.6", ["GLIBC_2.4", "GLIBC_ABI_DT_RELR"]))):
            binary.write_bytes(bad)
            self.assertEqual(v.check_glibc(self.dir, target).witness, "glibc-unreadable")
        # Bad link, unterminated need chain, early end of auxiliaries, bad string index.
        for offset, value in ((len(good) - 3 * 64 + 40, 99), (64 + 12, 64),
                              (64 + 16 + 12, 0), (64 + 16 + 8, len(good))):
            bad = good.copy()
            struct.pack_into("<I", bad, offset, value)
            binary.write_bytes(bad)
            self.assertEqual(v.check_glibc(self.dir, target).witness, "glibc-unreadable")
        binary.write_bytes(good)
        with patch.object(v.subprocess, "run") as reader:
            for output in ("", IMPORTS, IMPORTS.replace("2.28", "2.39")):
                reader.return_value.stdout = output
                self.assertEqual(v.check_glibc(self.dir, target).witness, "glibc-disagreement")
            for failure in (FileNotFoundError(), subprocess.CalledProcessError(1, "objdump"),
                            subprocess.TimeoutExpired("objdump", 30)):
                reader.side_effect = failure
                self.assertEqual(v.check_glibc(self.dir, target).witness, "objdump-failed")

    def test_trial_checks_the_target_loader_and_runtime_even_when_symbol_versions_match(self):
        target = "aarch64-unknown-linux-gnu"
        (self.dir / "bin").mkdir()
        binary = self.dir / "bin" / v.binaries_for(target)[0]
        libc = ("libc.so.6", ["GLIBC_2.28"])
        missing = elf_needing(183, libc)
        struct.pack_into("<H", missing, 0x38, 0)
        cases = [
            (missing, "runtime-unreadable"),
            (elf_needing(183, libc, interpreter="/lib64/ld-linux-x86-64.so.2"), "wrong-loader"),
            (elf_needing(183, libc, interpreter="/opt/build/lib/ld-linux-aarch64.so.1"), "wrong-loader"),
            (elf_needing(183, libc, search_tag=15), "runtime-search-path"),
            (elf_needing(183, libc, search_tag=29), "runtime-search-path"),
            (elf_needing(183, ("libc.so.7", ["GLIBC_2.28"])), "runtime-libraries"),
            (elf_needing(183, libc, ("ld-linux-x86-64.so.2", ["GLIBC_2.17"])), "runtime-libraries"),
        ]
        for data, witness in cases:
            binary.write_bytes(data)
            with self.subTest(witness=witness), patch.object(
                    v, "objdump_glibc_versions", return_value=v.elf_glibc_versions(binary)):
                self.assertEqual(v.check_glibc(self.dir, target).witness, witness)

    def test_glibc_trial_is_opt_in_through_unpacking_and_the_control(self):
        from package_release import ROOT, package
        target = "aarch64-unknown-linux-gnu"
        binaries = self.dir / "src"
        binaries.mkdir()
        for name in v.binaries_for(target):
            (binaries / name).write_bytes(elf_needing(183, ("libc.so.6", ["GLIBC_2.28"])))
        archive = package(ROOT, target, "a" * 40, "123", self.dir / "dist", {"packages": []}, binaries)
        argv = ["verify", "--archive", str(archive), "--target", target]
        with (patch.object(v, "host_os_arch", return_value=("linux", "aarch64")),
              patch.object(v, "check_assets", return_value=v.Result("assets", True)) as assets,
              patch.object(v, "check_notices", return_value=v.Result("notices", True)),
              patch.object(v, "check_cli", return_value=v.Result("cli", True)),
              patch.object(v, "objdump_glibc_versions", return_value={(2, 28)}) as imports,
              redirect_stdout(io.StringIO()) as output):
            with patch("sys.argv", argv):
                self.assertEqual(v.main(), 0)
                self.assertFalse(assets.call_args.kwargs["glibc_trial"])
                imports.assert_not_called()
                self.assertNotIn("glibc:", output.getvalue())
            with patch("sys.argv", argv + ["--check-glibc-2-28"]):
                self.assertEqual(v.main(), 0)
                self.assertTrue(assets.call_args.kwargs["glibc_trial"])
                self.assertIn("glibc: 4 binaries", output.getvalue())
                imports.return_value = {(2, 39)}
                self.assertEqual(v.main(), 1)
                self.assertIn("glibc-disagreement", output.getvalue())
                imports.return_value = {(2, 28)}
            root = self.dir / "unpacked"
            v.unpack(archive, root)
            args = (root, archive, archive.with_name(archive.name + ".sha256"), target, {"glibc-too-new"})
            self.assertEqual(v.controls(*args), [])
            imports.side_effect = lambda path: {(9, 28)} if b"GLIBC_9.28" in path.read_bytes() else {(2, 28)}
            [(_, witness, passed, detail)] = v.controls(*args, glibc_trial=True)
            self.assertEqual(witness, "glibc-too-new")
            self.assertIs(passed, True, detail)
            self.assertIn("tunnel-deadman", detail)
            self.assertTrue(v.check_glibc(root, target).ok)
        for other in ("aarch64-apple-darwin", "x86_64-pc-windows-msvc", "riscv64-unknown-linux-gnu"):
            with (patch("sys.argv", argv[:-1] + [other, "--check-glibc-2-28"]),
                  redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as refused):
                v.main()
            self.assertEqual(refused.exception.code, 2)

    def test_the_layout_controls_go_red_as_planted(self):
        # docs/tasks.md M6-C216: `--self-test` runs only in release.yml, on
        # real binaries.  The controls that need no binary to execute run
        # here through `controls()` itself, on an archive packed from this
        # repository's real documents and examples with synthetic binaries,
        # so the unexpected-top-level control (and the check it plants
        # against) is enforced by the packaging tests on every host.
        from package_release import BUILT_TARGETS, ROOT, binaries_for, package
        wanted = {"checksum-mismatch", "top-level", "binary-set"}
        for target in BUILT_TARGETS:
            with self.subTest(target=target):
                binaries = self.dir / "bin-src" / target
                binaries.mkdir(parents=True)
                for name in binaries_for(target):
                    (binaries / v.exe(target, name)).write_bytes(b"synthetic binary")
                archive = package(ROOT, target, "a" * 40, "123", self.dir / "dist" / target,
                                  {"packages": []}, binaries=binaries)
                root = self.dir / "unpacked" / target
                v.unpack(archive, root)
                checksum = archive.with_name(archive.name + ".sha256")
                self.assertTrue(v.check_layout(root, archive, target, "a" * 40, "123").ok)
                ran = v.controls(root, archive, checksum, target, witnesses=wanted)
                self.assertEqual(sorted(witness for _, witness, _, _ in ran), sorted(wanted))
                for label, witness, passed, detail in ran:
                    self.assertIs(passed, True, f"{label} -> want {witness}: {detail}")
                labels = [label for label, _, _, _ in ran]
                self.assertIn("an unexpected top-level entry (M6-C216)", labels)


if __name__ == "__main__":
    unittest.main()
