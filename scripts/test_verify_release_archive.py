"""Unit tests for scripts/verify_release_archive.py's host-independent parts.

The checks that execute binaries are exercised against real archives by the
release workflow's `verify` job with `--self-test`; these cover the parsers
and refusals that must behave the same on every host.
"""
import io
import struct
import tarfile
import tempfile
import unittest
from pathlib import Path

import verify_release_archive as v


def elf(machine: int) -> bytes:
    header = bytearray(64)
    header[:4] = b"\x7fELF"
    header[4], header[5] = 2, 1
    struct.pack_into("<H", header, 18, machine)
    return bytes(header)


def elf_needing(*versions: str) -> bytes:
    """An ELF file with only a string table and one version-needs section."""
    strings = b"\0libc.so.6\0" + b"".join(v.encode() + b"\0" for v in versions)
    needs = struct.pack("<HHIII", 1, len(versions), 1, 16, 0)
    name = 11
    for index, version in enumerate(versions):
        last = index == len(versions) - 1
        needs += struct.pack("<IHHII", 0, 0, 2 + index, name, 0 if last else 16)
        name += len(version) + 1
    data = bytearray(elf(62)) + strings + needs
    struct.pack_into("<Q", data, 0x28, len(data))
    struct.pack_into("<HH", data, 0x3A, 64, 3)
    at = 64 + len(strings)
    for row in ((0,) * 10, (0, 3, 0, 0, 64, len(strings), 0, 0, 1, 0),
                (0, 0x6FFFFFFE, 0, 0, at, len(needs), 1, 1, 8, 0)):
        data += struct.pack("<IIQQQQIIQQ", *row)
    return bytes(data)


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

    def test_linux_executables_stay_within_the_addons_glibc_floor(self):
        target = "x86_64-unknown-linux-gnu"
        binaries = self.dir / "bin"
        binaries.mkdir()

        def verdict(*versions):
            for name in v.binaries_for(target):
                (binaries / name).write_bytes(elf_needing("GLIBC_2.17"))
            (binaries / "tunnel-relay").write_bytes(elf_needing(*versions))
            return v.check_portability(self.dir, target, reader=lambda *_: ["libc.so.6"])

        # Numeric order, not text order: 2.4 is older than 2.28.
        accepted = verdict("GLIBC_2.4", "GLIBC_2.2.5", "GLIBC_2.28", "GCC_4.2.0")
        self.assertTrue(accepted.ok, accepted.summary)
        self.assertIn("2.28", accepted.summary)
        for version in ("GLIBC_2.29", "GLIBC_2.39", "GLIBC_2.28.1", "GLIBC_3.0"):
            with self.subTest(version=version):
                self.assertEqual(verdict("GLIBC_2.4", version).witness, "glibc-too-new")
        self.assertEqual(verdict("GCC_4.2.0").witness, "no-glibc-versions-read")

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
