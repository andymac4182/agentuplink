"""Unit tests for signing the macOS archives, with Apple's tools played."""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

import sign_macos_release as s
import verify_release_archive as v
from package_release import MACOS_UNSIGNED, ROOT, binaries_for, macos_signed, package
from publish_release import signature_note

TEAM = "ABCDE12345"
HASH = "A" * 40
IDENTITIES = f'  1) {HASH} "Developer ID Application: Somebody ({TEAM})"\n     1 valid identities found\n'
TARGETS = ("aarch64-apple-darwin", "x86_64-apple-darwin")
DETAILS = f"""Identifier=dev.agentuplink.tunnel-relay
CodeDirectory v=20500 size=1 flags=0x10000(runtime) hashes=1+0 location=embedded
Authority=Developer ID Application: Somebody ({TEAM})
Authority=Developer ID Certification Authority
Authority=Apple Root CA
Timestamp=26 Dec 2026 at 4:00:00 pm
TeamIdentifier={TEAM}
"""


class SigningTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name)
        self.archives = []
        for target in TARGETS:
            binaries = self.dir / "built" / target
            binaries.mkdir(parents=True)
            for name in binaries_for(target):
                (binaries / name).write_bytes(b"program")
            self.archives.append(package(ROOT, target, "a" * 40, "123", self.dir / "dist",
                                         {"packages": []}, binaries=binaries))
        self.commands = []
        self.status = "Accepted"

    def apple(self, command):
        command = [str(part) for part in command]
        self.commands.append(command)
        if command[0] == "security":
            return IDENTITIES
        if command[0] == "codesign":
            with open(command[-1], "ab") as binary:
                binary.write(b" signed")
            return ""
        if command[2] == "submit":
            return json.dumps({"id": "one", "status": self.status})
        return "the log's reason"

    def sign(self, archives=None, team=TEAM):
        return s.sign_archives(archives or self.archives, self.dir / "signed", team, Path("k"),
                               ["--key", "p8"], run=self.apple)

    def unpacked(self, archive):
        root = self.dir / f"unpacked-{len(list(self.dir.iterdir()))}"
        v.unpack(archive, root)
        return root

    def test_both_archives_are_signed_and_otherwise_unchanged(self):
        self.assertEqual(self.sign(), ("one", 8))
        for target, archive in zip(TARGETS, self.archives):
            signed = self.dir / "signed" / target / archive.name
            self.assertTrue(v.check_checksums(signed, signed.with_name(signed.name + ".sha256")).ok)
            before, after = self.unpacked(archive), self.unpacked(signed)
            self.assertTrue(v.check_layout(after, signed, target, "a" * 40, "123").ok)
            self.assertIn(macos_signed(TEAM), (after / "README.txt").read_text())
            self.assertNotIn(MACOS_UNSIGNED, (after / "README.txt").read_text())
            files = {p.relative_to(before) for p in before.rglob("*") if p.is_file()}
            self.assertEqual(files, {p.relative_to(after) for p in after.rglob("*") if p.is_file()})
            changed = {f.as_posix() for f in files if (before / f).read_bytes() != (after / f).read_bytes()}
            self.assertEqual(changed, {"README.txt", *(f"bin/{name}" for name in binaries_for(target))})
        signing = [c for c in self.commands if c[0] == "codesign"]
        self.assertEqual(len(signing), 8)
        for command in signing:
            self.assertEqual(command[command.index("--sign") + 1], HASH)
            self.assertEqual(command[command.index("--options") + 1], "runtime")
            self.assertIn("--timestamp", command)
        # One upload holds every program.
        self.assertEqual(len([c for c in self.commands if "submit" in c]), 1)

    def test_signing_again_is_fine(self):
        self.sign()
        self.sign([self.dir / "signed" / t / a.name for t, a in zip(TARGETS, self.archives)])

    def test_a_refusal_by_apple_writes_nothing_and_gives_its_reason(self):
        for self.status in ("Invalid", "Rejected", "In Progress"):
            with self.assertRaisesRegex(ValueError, "the log's reason"):
                self.sign()
        self.assertFalse((self.dir / "signed").exists())

    def test_only_one_identity_of_the_team_will_do(self):
        self.assertEqual(s.signing_identity(IDENTITIES, TEAM), HASH)
        for listing in ("", IDENTITIES.replace(TEAM, "ZZZZZ12345"),
                        IDENTITIES.replace("Developer ID Application", "Apple Development"),
                        IDENTITIES + IDENTITIES.replace(HASH, "B" * 40)):
            with self.assertRaises(ValueError):
                s.signing_identity(listing, TEAM)

    def test_what_is_not_a_checked_macos_archive_is_refused(self):
        with self.assertRaises(ValueError):
            self.sign(team="somebody")
        with self.assertRaises(ValueError):
            self.sign([self.archives[0], self.archives[0]])
        with self.assertRaises(ValueError):
            self.sign([self.dir / "agentuplink-v1-x86_64-unknown-linux-gnu.tar.gz"])
        with self.archives[1].open("ab") as archive:
            archive.write(b"x")
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            self.sign()

    def test_a_failed_tool_gives_its_words_but_not_its_arguments(self):
        with self.assertRaises(ValueError) as caught:
            s.run(["sh", "-c", "echo why >&2; exit 3", "private"])
        self.assertIn("exited 3: why", str(caught.exception))
        self.assertNotIn("private", str(caught.exception))

    def test_each_missing_part_of_a_signature_is_found(self):
        self.assertIsNone(v.signature_problem(DETAILS, TEAM))
        for old, new, reason in (
                (f"TeamIdentifier={TEAM}", "TeamIdentifier=not set", "team"),
                ("Authority=Developer ID Application", "Authority=Apple Development", "certificate"),
                ("0x10000(runtime)", "0x0(none)", "hardened runtime"),
                ("Timestamp=", "Signed Time=", "timestamp")):
            self.assertIn(reason, v.signature_problem(DETAILS.replace(old, new), TEAM))

    def test_the_words_and_the_signatures_must_agree(self):
        target = TARGETS[0]
        plain = self.unpacked(self.archives[0])
        self.sign()
        signed = self.unpacked(self.dir / "signed" / target / self.archives[0].name)

        def tool(bad=(), notarized=True):
            def answer(*args):
                failed = Path(args[-1]).name in bad or ("--check-notarization" in args and not notarized)
                return subprocess.CompletedProcess(args, int(failed), "", "no" if failed else DETAILS)
            return answer
        self.assertTrue(v.check_signature(plain, target, None).ok)
        self.assertTrue(v.check_signature(signed, target, TEAM, tool()).ok)
        for root, team, played, witness in (
                (plain, TEAM, tool(), "signature-claim"),
                (signed, None, tool(), "signature-claim"),
                (signed, TEAM, tool(bad=["tunnel-deadman"]), "not-developer-id"),
                (signed, TEAM, tool(notarized=False), "not-notarized")):
            self.assertEqual(v.check_signature(root, target, team, played).witness, witness)

    def test_the_release_says_what_is_so(self):
        self.assertIn("not code-signed", signature_note(""))
        self.assertIn(TEAM, signature_note(TEAM))
        self.assertNotIn("not code-signed", signature_note(TEAM))


if __name__ == "__main__":
    unittest.main()
