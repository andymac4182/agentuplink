"""The Linux CUA guest gets only the pinned public registry inputs."""

from hashlib import sha256
from io import BytesIO
from pathlib import Path
import json
import runpy
import tarfile
from tempfile import TemporaryDirectory
import unittest


GUEST = runpy.run_path(str(Path(__file__).with_name("m5-cua-guest-registry.py")))


class GuestRegistry(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.registry = Path(temporary.name).resolve()
        self.out = BytesIO()
        self.lock = {"package": [{"name": "local", "version": "0.1.0"}]}

    def add_package(self, name, version="1.0.0"):
        data = f"{name}-{version}".encode()
        self.lock["package"].append({
            "source": GUEST["CRATES_IO"], "name": name, "version": version,
            "checksum": sha256(data).hexdigest(),
        })
        tarball = f"cache/{GUEST['SPARSE']}/{name}-{version}.crate"
        for path, contents in ((tarball, data), (GUEST["index_path"](name), b"public index")):
            file = self.registry / path
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(contents)
        return self.registry / tarball

    def archive(self):
        GUEST["write_archive"](self.lock, self.registry, self.out)
        return tarfile.open(fileobj=BytesIO(self.out.getvalue()))

    def test_only_locked_inputs_with_one_index_per_name(self):
        for name, suffix in [("a", "1/a"), ("ab", "2/ab"), ("abc", "3/a/abc"), ("Abcd", "ab/cd/abcd")]:
            self.assertEqual(GUEST["index_path"](name), f"index/{GUEST['SPARSE']}/.cache/{suffix}")
            self.add_package(name)
        latest = self.add_package("abc", "2.0.1-beta.2+build")
        (latest.parent / "unrelated.crate").write_bytes(b"unrelated")
        (self.registry / "credentials.toml").write_bytes(b"unused fixture")
        with self.archive() as data:
            config = f"index/{GUEST['SPARSE']}/config.json"
            self.assertEqual(len(data.getmembers()), 10)
            self.assertEqual(set(data.getnames()), set(GUEST["inputs"](self.lock)) | {config})
            self.assertTrue(all(entry.isfile() and entry.mtime == 0 for entry in data))
            self.assertEqual(data.extractfile(latest.relative_to(self.registry).as_posix()).read(), latest.read_bytes())

    def test_offline_index_uses_only_public_registry_metadata(self):
        self.add_package("bytes")
        config = f"index/{GUEST['SPARSE']}/config.json"
        (self.registry / config).write_bytes(b"local settings must not be copied")
        with self.archive() as data:
            self.assertEqual(json.load(data.extractfile(config)), {
                "dl": "https://static.crates.io/crates",
                "api": "https://crates.io",
            })

    def test_local_packages_need_no_registry(self):
        with self.archive() as data:
            self.assertEqual(data.getnames(), [])

    def test_mismatched_or_missing_archive_is_rejected(self):
        path = self.add_package("abc")
        path.write_bytes(b"different")
        with self.assertRaisesRegex(ValueError, "does not match"):
            self.archive()
        path.unlink()
        with self.assertRaisesRegex(ValueError, "regular registry file"):
            self.archive()

    def test_other_sources_are_refused_before_output(self):
        self.add_package("abc")
        self.lock["package"][-1]["source"] = "registry+https://example.invalid"
        with self.assertRaisesRegex(ValueError, "only crates.io"):
            self.archive()
        self.assertEqual(self.out.getvalue(), b"")

    def test_cannot_follow_an_unrelated_link(self):
        path = self.add_package("abc")
        other = self.registry / "other"
        path.rename(other)
        path.symlink_to(other)
        with self.assertRaisesRegex(ValueError, "regular registry file"):
            self.archive()


if __name__ == "__main__":
    unittest.main()
