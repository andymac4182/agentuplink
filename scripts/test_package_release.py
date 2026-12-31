import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
import package_release
from package_release import (
    ADDITIONAL_TARGETS, BINARIES, BUILT_TARGETS, CI_ONLY_TARGETS, DEVICE_BINARIES, GUIDE,
    PUBLISHED_TARGETS, ROOT, SOURCE_URL, TARGETS, binaries_for, package,
    release_documents, release_examples, stage_documents, unresolved_links, version,
)
from publish_release import assets

# A synthetic guide and the documents it links (docs/tasks.md M6-C50). The
# guide links one shipped document with a fragment, an absolute URL and an
# in-page anchor; the linked document links the guide back (must stay
# relative), an unshipped document (must be pinned to the source commit) and
# an unshipped directory one level up.
GUIDE_TEXT = (
    "# Guide\n\nSee [runtime](runtime.md#exit-codes), [site](https://example.test/x) "
    "and [below](#below).\n\n## below\n\n"
    "Start from `examples/m1-client.toml`, `examples/m1-relay.toml` and "
    "`examples/m6-catalog.toml`.\n"
)
# The linked document names a directory of examples (M6-C102): every file
# under it ships in a Unix archive and none in the Windows (device) archive.
RUNTIME_TEXT = (
    "# Runtime\n\nBack to [the guide](operator.md#1-download), on to "
    "[testing](testing.md#gate) and [deploy](../deploy/fly). Units: examples/service/.\n"
)
UNIX_EXAMPLES = [
    "examples/m1-client.toml", "examples/m1-relay.toml", "examples/m6-catalog.toml",
    "examples/service/tunnel-exit-node.service", "examples/service/tunnel-relay.service",
]
WINDOWS_EXAMPLES = ["examples/m1-client.toml"]


class PackagingTests(unittest.TestCase):
    def test_arm_linux_relay_uses_the_qualified_allocator_only_on_that_target(self):
        for target in BUILT_TARGETS:
            expected = ["tunnel-exit-node/masque"]
            if "tunnel-relay" in binaries_for(target):
                expected.append("tunnel-relay/http3")
            if target == "aarch64-unknown-linux-gnu":
                self.assertIn("tunnel-relay", binaries_for(target))
                expected.append("tunnel-relay/alloc-jemalloc")
            self.assertEqual(package_release.release_features(target).split(","), expected)

    def test_allocator_follows_release_metadata(self):
        target = next(t for t in TARGETS if "tunnel-relay" in binaries_for(t))
        base = "tunnel-exit-node/masque,tunnel-relay/http3"
        self.assertEqual(package_release.release_features(target, self.root), base)
        with (self.root / "Cargo.toml").open("a") as manifest:
            manifest.write(f'jemalloc-targets = ["{target}"]\n')
        self.assertEqual(package_release.release_features(target, self.root),
                         base + ",tunnel-relay/alloc-jemalloc")

    def test_allocator_rejects_unpublished_and_device_only_targets(self):
        path = self.root / "Cargo.toml"
        original = path.read_text()
        windows = next(t for t in TARGETS if t.endswith("windows-msvc"))
        for target in ("unknown-os-abi", windows):
            with self.subTest(target=target), self.assertRaisesRegex(ValueError, "jemalloc-targets"):
                path.write_text(original + f'jemalloc-targets = ["{target}"]\n')
                package_release.release_features(TARGETS[0], self.root)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        # The synthetic root carries the advertised-target declaration because
        # `package()` now reads it from the manifest under `root` rather than
        # from a literal tuple in the module. The list is **copied from the
        # real declaration** via `TARGETS` rather than spelled out again here:
        # a fixture that hard-coded four triples would reintroduce, in the
        # tests, exactly the second source of truth this change removed from
        # the script (docs/tasks.md M6-C11, M5-C11).
        declaration = "".join(f'    "{target}",\n' for target in TARGETS)
        (self.root / "Cargo.toml").write_text(
            '[workspace.package]\nversion = "0.1.0"\n\n'
            "[workspace.metadata.release]\n"
            f"advertised-targets = [\n{declaration}]\n"
            f"additional-targets = {list(ADDITIONAL_TARGETS)!r}\n".replace("'", '"')
            + f"ci-only-targets = {list(CI_ONLY_TARGETS)!r}\n".replace("'", '"')
        )
        (self.root / "LICENSE").write_text("Synthetic project licence")
        (self.root / "docs").mkdir()
        (self.root / "docs" / "operator.md").write_text(GUIDE_TEXT)
        (self.root / "docs" / "runtime.md").write_text(RUNTIME_TEXT)
        (self.root / "docs" / "testing.md").write_text("# Testing, not shipped\n")
        (self.root / "deploy" / "fly").mkdir(parents=True)
        (self.root / "examples").mkdir()
        for name in ("m1-client.toml", "m1-relay.toml", "m6-catalog.toml", "unnamed.toml"):
            (self.root / "examples" / name).write_text("# template")
        (self.root / "examples" / "service").mkdir()
        for name in ("tunnel-exit-node.service", "tunnel-relay.service"):
            (self.root / "examples" / "service" / name).write_text("# unit")
        (self.root / "secret.key").write_text("must not ship")
        for target in BUILT_TARGETS:
            directory = self.root / "target" / target / "release"
            directory.mkdir(parents=True)
            for name in binaries_for(target):
                binary = directory / (name + (".exe" if target.endswith("windows-msvc") else ""))
                binary.write_bytes(b"synthetic binary")
                binary.chmod(0o755)
        self.sha = "a" * 40
        self.output = self.root / "dist"

    def build_all(self):
        # Everything a release publishes: advertised plus additional (E1-77).
        for target in PUBLISHED_TARGETS:
            package(self.root, target, self.sha, "123", self.output, {"packages": []})

    def notice_dependency(self):
        directory = self.root / "dependency"
        directory.mkdir()
        (directory / "Cargo.toml").write_text('[package]\nname="dep"\nversion="1.0.0"\n')
        (self.root / "Cargo.lock").write_text('version=4\n[[package]]\nname="dep"\nversion="1.0.0"\nsource="registry+fixture"\nchecksum="abc"\n')
        dep = {"name": "dep", "version": "1.0.0", "license": "MIT", "source": "registry+fixture", "manifest_path": str(directory / "Cargo.toml")}
        return directory, {"packages": [dep]}

    def test_nested_notices_are_retained_and_declared_escape_refused(self):
        directory, metadata = self.notice_dependency()
        nested = directory / "native"
        nested.mkdir()
        (nested / "COPYING").write_bytes(b"Native library notice\r\n")
        archive = package(self.root, TARGETS[0], self.sha, "123", self.output, metadata)
        with tarfile.open(archive) as handle:
            self.assertEqual(handle.extractfile("notices/dep-1.0.0/native/COPYING").read(), b"Native library notice\r\n")
        metadata["packages"][0]["license_file"] = "../LICENSE"
        with self.assertRaisesRegex(ValueError, "escapes source package"):
            package(self.root, TARGETS[0], self.sha, "123", self.output, metadata)

    def test_unresolved_archive_notice_is_explicit_and_supplement_must_match(self):
        import hashlib
        directory, metadata = self.notice_dependency()
        supplements = self.root / "deploy/notices/rust"
        supplements.mkdir(parents=True)
        registry = supplements / "supplements.json"
        registry.write_text(json.dumps({"schema": 1, "packages": []}))
        archive = package(self.root, TARGETS[0], self.sha, "123", self.output, metadata)
        with tarfile.open(archive) as handle:
            unresolved = json.load(handle.extractfile("notices/dependencies.json"))[0]
            self.assertEqual(unresolved["notice_files"], [])
            self.assertEqual(unresolved["notice_status"], "unresolved upstream notice text")
        data = b"Exact upstream license text\n"
        (supplements / "dep-LICENSE").write_bytes(data)
        (directory / ".cargo_vcs_info.json").write_text(json.dumps({"git": {"sha1": "1" * 40}}))
        registry.write_text(json.dumps({"schema": 1, "packages": [{
            "name": "dep", "version": "1.0.0", "source": "registry+fixture", "license": "MIT",
            "crate_checksum": "abc", "vcs_commit": "1" * 40,
            "notices": [{"file": "dep-LICENSE", "sha256": hashlib.sha256(data).hexdigest(), "url": "https://example.invalid/commit/LICENSE"}],
        }]}))
        archive = package(self.root, TARGETS[0], self.sha, "123", self.output, metadata)
        with tarfile.open(archive) as handle:
            self.assertEqual(handle.extractfile("notices/dep-1.0.0/dep-LICENSE").read(), data)
        (directory / ".cargo_vcs_info.json").write_text(json.dumps({"git": {"sha1": "2" * 40}}))
        with self.assertRaisesRegex(ValueError, "locked source identity"):
            package(self.root, TARGETS[0], self.sha, "123", self.output, metadata)

    def test_publish_refuses_a_crlf_checksum(self):
        # M6-C217: the last gate before publishing compares bytes.
        self.build_all()
        tag = version(self.root, self.sha, "123")
        sidecar = next(self.output.glob("*windows-msvc.zip.sha256"))
        sidecar.write_bytes(sidecar.read_bytes().replace(b"\n", b"\r\n"))
        with self.assertRaises(ValueError):
            assets(self.output, tag)

    def test_supplemented_notices_preserve_every_archive_checksum(self):
        import hashlib
        directory, metadata = self.notice_dependency()
        supplements = self.root / "deploy/notices/rust"
        supplements.mkdir(parents=True)
        data = b"Exact upstream license text\n"
        (supplements / "dep-LICENSE").write_bytes(data)
        (directory / ".cargo_vcs_info.json").write_text(json.dumps({"git": {"sha1": "1" * 40}}))
        (supplements / "supplements.json").write_text(json.dumps({"schema": 1, "packages": [{
            "name": "dep", "version": "1.0.0", "source": "registry+fixture", "license": "MIT",
            "crate_checksum": "abc", "vcs_commit": "1" * 40,
            "notices": [{"file": "dep-LICENSE", "sha256": hashlib.sha256(data).hexdigest(),
                         "url": "https://example.invalid/commit/LICENSE"}],
        }]}))
        for target in BUILT_TARGETS:
            with self.subTest(target=target):
                archive = package(self.root, target, self.sha, "123", self.output, metadata)
                checksum = archive.with_name(archive.name + ".sha256")
                self.assertTrue(checksum.is_file(), checksum.name)
                self.assertEqual(checksum.read_bytes(),
                                 f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n".encode())
        self.assertFalse((self.output / "dep-LICENSE.sha256").exists())
        self.assertEqual(len(assets(self.output, version(self.root, self.sha, "123"))), 2 * len(PUBLISHED_TARGETS))

    def test_complete_archives_and_checksums(self):
        self.build_all()
        # M6-C217: every checksum file is one LF-terminated line, on every host.
        for file in self.output.glob("*.sha256"):
            body = file.read_bytes()
            self.assertNotIn(b"\r", body, file.name)
            self.assertTrue(body.endswith(b"\n") and body.count(b"\n") == 1, file.name)
        self.assertEqual(len(assets(self.output, version(self.root, self.sha, "123"))), 2 * len(PUBLISHED_TARGETS))
        for file in self.output.iterdir():
            if file.name.endswith("tar.gz"):
                with tarfile.open(file) as archive:
                    names = archive.getnames()
                    manifest = json.load(archive.extractfile("release.json"))
                    self.assertTrue(archive.getmember("bin/tunnel-exit-node").mode & 0o111)
            elif file.suffix == ".zip":
                with zipfile.ZipFile(file) as archive:
                    names = archive.namelist()
                    manifest = json.loads(archive.read("release.json"))
            else:
                continue
            self.assertNotIn("secret.key", names)
            self.assertIn("notices/dependencies.json", names)
            self.assertIn("LICENSE", names)
            self.assertTrue(any("tunnel-deadman" in name for name in names))
            # The relay is in every Unix bundle and in no Windows bundle.
            has_relay = any("tunnel-relay" in name for name in names)
            self.assertEqual(has_relay, not manifest["target"].endswith("windows-msvc"), file.name)
            has_authority = any("tunnel-authority" in name for name in names)
            self.assertEqual(has_authority, has_relay, file.name)
            self.assertEqual(manifest["sourceSha"], self.sha)
            # M6-C50: the guide and exactly the documents it links ship.
            documents = sorted(name for name in names if name.startswith("docs/"))
            self.assertEqual(documents, ["docs/operator.md", "docs/runtime.md"], file.name)
            # M6-C102: exactly the examples the shipped documents name, and
            # only the device-side ones in the Windows archive.
            files = [name.replace("\\", "/") for name in names]
            examples = sorted(name for name in files if name.startswith("examples/")
                              and not any(other.startswith(name.rstrip("/") + "/") for other in files))
            windows = manifest["target"].endswith("windows-msvc")
            self.assertEqual(examples, WINDOWS_EXAMPLES if windows else UNIX_EXAMPLES, file.name)

    def extracted(self, target):
        """Package one target and unpack it the way a tester would."""
        archive = package(self.root, target, self.sha, "123", self.output, {"packages": []})
        destination = self.root / "unpacked" / target
        destination.mkdir(parents=True)
        if archive.suffix == ".zip":
            with zipfile.ZipFile(archive) as handle:
                handle.extractall(destination)
        else:
            with tarfile.open(archive) as handle:
                handle.extractall(destination, filter="data")
        return destination

    def test_every_archive_ships_the_guide_and_its_links_resolve(self):
        for target in PUBLISHED_TARGETS:
            with self.subTest(target=target):
                unpacked = self.extracted(target)
                # The guide is byte-identical: the docs check executes this copy.
                self.assertEqual(
                    (unpacked / GUIDE).read_bytes(), (self.root / GUIDE).read_bytes()
                )
                runtime = (unpacked / "docs" / "runtime.md").read_text(encoding="utf-8")
                self.assertIn("](operator.md#1-download)", runtime)
                self.assertIn(f"]({SOURCE_URL}/blob/{self.sha}/docs/testing.md#gate)", runtime)
                self.assertIn(f"]({SOURCE_URL}/tree/{self.sha}/deploy/fly)", runtime)
                self.assertEqual(unresolved_links(unpacked), [])
                self.assertFalse((unpacked / "docs" / "testing.md").exists())

    def test_a_guide_link_that_cannot_ship_is_refused(self):
        # `../README.md` and `../packages/...` exist in the synthetic root
        # but lie outside `docs/`: shipping them would add a top-level entry
        # (M6-C216).
        (self.root / "README.md").write_text("# Top-level readme\n")
        (self.root / "packages" / "client").mkdir(parents=True)
        (self.root / "packages" / "client" / "README.md").write_text("# Client\n")
        for link in ("../site/docs/downloads.html", "missing.md", "../../outside.md",
                     "../README.md", "../packages/client/README.md"):
            with self.subTest(link=link):
                (self.root / GUIDE).write_text(GUIDE_TEXT + f"\n[x]({link})\n")
                with self.assertRaises(ValueError):
                    package(self.root, TARGETS[0], self.sha, "123", self.output, {"packages": []})

    def test_a_dangling_link_in_a_bundle_is_reported(self):
        unpacked = self.extracted(TARGETS[0])
        (unpacked / "docs" / "runtime.md").unlink()
        self.assertEqual(unresolved_links(unpacked), ["docs/operator.md -> runtime.md#exit-codes"])

    def test_the_real_guide_ships_with_every_link_resolving(self):
        # Against this repository, not a fixture: a link added to the real
        # guide that cannot ship, or a shipped document linking a file no
        # longer in the repository, goes red here before a release does.
        documents = release_documents(ROOT)
        self.assertIn(GUIDE, documents)
        self.assertIn("docs/cloudfront.md", documents)
        self.assertIn("docs/http-proxy.md", documents)
        self.assertGreaterEqual(len(documents), 7)
        staged = self.root / "real"
        self.assertEqual(stage_documents(ROOT, staged, self.sha), documents)
        self.assertEqual((staged / GUIDE).read_bytes(), (ROOT / GUIDE).read_bytes())
        self.assertEqual(unresolved_links(staged), [])
        for document in documents:
            text = (staged / document).read_text(encoding="utf-8")
            for url in package_release._LINK_RE.findall(text):
                if url.startswith(SOURCE_URL):
                    kind, sha, target = url[len(SOURCE_URL) + 1:].split("/", 2)
                    self.assertEqual(sha, self.sha, url)
                    target = target.partition("#")[0]
                    # A directory is linked as a tree, a file as a blob.
                    expected = "tree" if (ROOT / target).is_dir() else "blob"
                    self.assertTrue((ROOT / target).exists(), f"{document}: {url}")
                    self.assertEqual(kind, expected, f"{document}: {url}")

    def test_the_real_repository_packs_the_layout_the_verifier_expects(self):
        # docs/tasks.md M6-C216.  Against this repository's real documents
        # and examples, with synthetic binaries: every target's archive
        # unpacks to exactly the top level `scripts/verify_release_archive.py`
        # requires, and its whole `layout` check passes.  #224 linked
        # `../packages/client/README.md` from the guide; packaging shipped it
        # at `packages/`, so the archive gained a top-level entry and the
        # release workflow's `verify` jobs went red on main -- while every
        # test here, which packs a synthetic guide, stayed green.
        import verify_release_archive as verifier
        for target in BUILT_TARGETS:
            with self.subTest(target=target):
                binaries = self.root / "target" / target / "release"
                output = self.root / "real-dist" / target
                archive = package(ROOT, target, self.sha, "123", output, {"packages": []}, binaries=binaries)
                unpacked = self.root / "real-unpacked" / target
                verifier.unpack(archive, unpacked)
                top = sorted(entry.name for entry in unpacked.iterdir())
                self.assertEqual(top, sorted(verifier.TOP_LEVEL), archive.name)
                layout = verifier.check_layout(unpacked, archive, target, self.sha, "123")
                self.assertTrue(layout.ok, layout.render())
                self.assertEqual(unresolved_links(unpacked), [])

    def test_an_example_the_documents_name_but_the_repository_lacks_is_refused(self):
        (self.root / GUIDE).write_text(GUIDE_TEXT + "\nThen `examples/absent.toml`.\n")
        with self.assertRaises(ValueError):
            package(self.root, TARGETS[0], self.sha, "123", self.output, {"packages": []})

    def test_an_example_named_outside_examples_is_refused(self):
        # M6-C216: an example ships at its repository path, so a named path
        # that leaves `examples/` would add a top-level entry.  Each target
        # here exists, so only the containment rule can refuse it.
        (self.root / "packages" / "client").mkdir(parents=True)
        (self.root / "packages" / "client" / "README.md").write_text("# Client\n")
        for named in ("examples/../packages/client/README.md", "examples/./m1-client.toml",
                      "examples/../packages/"):
            with self.subTest(named=named):
                (self.root / GUIDE).write_text(GUIDE_TEXT + f"\nThen `{named}`.\n")
                with self.assertRaises(ValueError):
                    release_examples(self.root, TARGETS[0])

    def test_an_example_linked_out_of_examples_is_refused(self):
        # A symbolic link under `examples/` that points outside it.
        outside = self.root / "packages"
        outside.mkdir()
        (outside / "x.toml").write_text("# outside")
        try:
            (self.root / "examples" / "linked.toml").symlink_to(outside / "x.toml")
        except OSError:
            self.skipTest("this host cannot create symbolic links")
        (self.root / GUIDE).write_text(GUIDE_TEXT + "\nThen `examples/linked.toml`.\n")
        with self.assertRaises(ValueError):
            release_examples(self.root, TARGETS[0])
        # The same link inside a named directory (`examples/service/` is
        # named by the synthetic runtime document).
        (self.root / "examples" / "linked.toml").unlink()
        (self.root / GUIDE).write_text(GUIDE_TEXT)
        release_examples(self.root, TARGETS[0])
        (self.root / "examples" / "service" / "linked.service").symlink_to(outside / "x.toml")
        with self.assertRaises(ValueError):
            release_examples(self.root, TARGETS[0])

    def test_cargo_examples_are_not_archive_templates(self):
        # Source links are pinned during staging. Both the packager and the
        # unpacked verifier must still require the top-level files.
        pinned = f"{SOURCE_URL}/blob/{self.sha}"
        for root in ("..", pinned):
            with self.subTest(root=root):
                texts = [
                    f"[source]({root}/crates/relay/examples/verifier/server.rs)",
                    "target/debug/examples/verifier",
                    "${CARGO_TARGET_DIR:-target}/release/examples/verifier",
                    "$CARGO_TARGET_DIR/aarch64-unknown-linux-gnu/debug/examples/verifier",
                    f"[exchange]({root}/examples/verifier.json)",
                    "/opt/release/examples/relay.toml",
                    "examples/service/",
                ]
                self.assertEqual(package_release.named_examples(texts), [
                    "examples/relay.toml", "examples/service/", "examples/verifier.json",
                ])

    def test_the_real_documents_examples_all_ship(self):
        # Against this repository: every example the real shipped documents
        # name exists, and the real guide's section 2.3 records examples are
        # among them (the M6-C102 defect).
        unix = release_examples(ROOT, next(t for t in TARGETS if not t.endswith("windows-msvc")))
        for required in ("examples/m6-catalog.toml", "examples/m6-catalog-mcp.toml",
                         "examples/m6-catalog-acp.toml", "examples/m6-catalog-fs.toml",
                         "examples/m7-cluster-relay.toml", "examples/m1-relay.toml",
                         "examples/cloudfront-relay.toml", "examples/http-proxy-client.toml",
                         "examples/m6-catalog-proxy.toml", "examples/proxy-terminated-relay.toml",
                         "examples/protected-proxy-relay.toml", "examples/caller-relay.toml",
                         "examples/caller-catalog.toml", "examples/caller-verifier-v1.json",
                         "examples/viewer-mtls-client.toml"):
            self.assertIn(required, unix)
        windows = release_examples(ROOT, next(t for t in TARGETS if t.endswith("windows-msvc")))
        self.assertIn("examples/m1-client.toml", windows)
        self.assertFalse([path for path in windows if "relay" in path or "catalog" in path], windows)

    def test_pinned_example_links_refer_to_shipped_files_or_directories(self):
        # A source directory link can lose its trailing slash when pinned.
        # Check the same text a reader and the native archive verifier use.
        documents = release_documents(ROOT)
        target = next(t for t in TARGETS if not t.endswith("windows-msvc"))
        files = set(release_examples(ROOT, target))
        staged = [package_release.staged_document(ROOT, document, set(documents), self.sha)
                  for document in documents]
        for example in package_release.named_examples(staged):
            with self.subTest(example=example):
                if example.endswith("/"):
                    self.assertTrue(any(name.startswith(example) for name in files))
                else:
                    self.assertIn(example, files)

    def test_an_additional_target_is_a_full_archive_and_is_published(self):
        # docs/tasks.md E1-77: published with every release, full binary set,
        # not advertised.  The real manifest declares one.
        self.assertTrue(ADDITIONAL_TARGETS, "the real manifest declares an additional target")
        self.assertFalse(set(ADDITIONAL_TARGETS) & set(TARGETS))
        self.build_all()
        tag = version(self.root, self.sha, "123")
        for target in ADDITIONAL_TARGETS:
            self.assertEqual(binaries_for(target, self.root), BINARIES)
            self.assertFalse(package_release.device_only(target, self.root))
            archive = self.output / f"agentuplink-{tag}-{target}.tar.gz"
            with tarfile.open(archive) as handle:
                names = handle.getnames()
                readme = handle.extractfile("README.txt").read().decode()
            for binary in BINARIES:
                self.assertIn(f"bin/{binary}", names)
            for example in UNIX_EXAMPLES:
                self.assertIn(example, names)
            self.assertIn("Install tunnel-relay on relay hosts", readme)
            self.assertNotIn("client-only", readme)
        published = assets(self.output, tag)
        self.assertEqual(len(published), 2 * len(TARGETS + ADDITIONAL_TARGETS))
        for target in ADDITIONAL_TARGETS:
            self.assertEqual(
                sorted(p.name for p in published if target in p.name),
                [f"agentuplink-{tag}-{target}.tar.gz", f"agentuplink-{tag}-{target}.tar.gz.sha256"])

    def test_a_release_missing_an_additional_archive_is_not_published(self):
        # An additional target is required of a release exactly as an
        # advertised one is; only the site does not require it.
        self.build_all()
        tag = version(self.root, self.sha, "123")
        (self.output / f"agentuplink-{tag}-{ADDITIONAL_TARGETS[0]}.tar.gz").unlink()
        with self.assertRaises(FileNotFoundError):
            assets(self.output, tag)

    def move_additional_to_ci_only(self):
        """Redeclare the fixture's additional targets as CI-only; return them."""
        manifest = self.root / "Cargo.toml"
        text = manifest.read_text()
        additional = f"additional-targets = {list(ADDITIONAL_TARGETS)!r}\n".replace("'", '"')
        ci_only = f"ci-only-targets = {list(CI_ONLY_TARGETS)!r}\n".replace("'", '"')
        self.assertIn(additional, text)
        self.assertIn(ci_only, text)
        moved = ADDITIONAL_TARGETS + CI_ONLY_TARGETS
        manifest.write_text(text.replace(additional, "additional-targets = []\n").replace(
            ci_only, f"ci-only-targets = {list(moved)!r}\n".replace("'", '"')))
        return moved

    def test_a_ci_only_target_is_a_device_half_and_never_published(self):
        # M6-C115: CI builds it, the release never carries it.  The real
        # manifest's CI-only list is empty since E1-77, so the category is
        # exercised by redeclaring the fixture's additional target as CI-only:
        # the same triple then packs as a device half and is not published.
        self.build_all()
        ci_only = self.move_additional_to_ci_only()
        self.assertTrue(ci_only)
        self.assertEqual(package_release.ci_only_targets(self.root), tuple(sorted(ci_only)))
        for target in ci_only:
            self.assertEqual(binaries_for(target, self.root), DEVICE_BINARIES)
            archive = package(self.root, target, self.sha, "123", self.output, {"packages": []})
            with tarfile.open(archive) as handle:
                names = handle.getnames()
                readme = handle.extractfile("README.txt").read().decode()
            self.assertIn("bin/tunnel-exit-node", names)
            self.assertIn("bin/tunnel-deadman", names)
            self.assertNotIn("bin/tunnel-relay", names)
            self.assertNotIn("bin/tunnel-authority", names)
            self.assertFalse([n for n in names if n.startswith("examples/") and "relay" in n], names)
            self.assertIn("client-only CI build", readme)
        # `assets` resolves the published set when the module is imported, so
        # the publisher is asked through the function that reads this root.
        self.assertEqual(package_release.published_targets(self.root), TARGETS)
        self.assertFalse(set(ci_only) & set(package_release.published_targets(self.root)))

    def test_a_triple_declared_in_two_categories_is_refused(self):
        manifest = self.root / "Cargo.toml"
        original = manifest.read_text()
        for key, other in (("ci-only-targets", TARGETS[0]), ("additional-targets", TARGETS[0])):
            with self.subTest(key=key):
                manifest.write_text(original.replace(f"{key} = [", f'{key} = ["{other}", ', 1))
                for reader in (package_release.ci_only_targets, package_release.additional_targets,
                               package_release.published_targets, package_release.built_targets):
                    with self.assertRaises(ValueError):
                        reader(self.root)
        with self.subTest(key="additional and CI-only"):
            manifest.write_text(original.replace(
                "ci-only-targets = [", f'ci-only-targets = ["{ADDITIONAL_TARGETS[0]}", ', 1))
            with self.assertRaises(ValueError):
                package_release.built_targets(self.root)

    def test_tar_modes_do_not_depend_on_the_build_host(self):
        # A Windows runner's file system has no execute bits, so the release
        # job's packaging test saw mode 0 for bin/tunnel-exit-node. Simulate that
        # host here by clearing the execute bits before packaging: the archive
        # must still mark the binaries executable and nothing else, and must not
        # carry host bits the other way either (LICENSE is 0777 on this "host").
        target = next(t for t in TARGETS if not t.endswith("windows-msvc"))
        release = self.root / "target" / target / "release"
        for name in binaries_for(target):
            (release / name).chmod(0o644)
        (self.root / "LICENSE").chmod(0o777)
        archive = package(self.root, target, self.sha, "123", self.output, {"packages": []})
        with tarfile.open(archive) as handle:
            for member in handle.getmembers():
                with self.subTest(member=member.name):
                    self.assertEqual((member.uid, member.gid, member.uname, member.gname), (0, 0, "", ""))
                    if member.isdir() or member.name.startswith("bin/"):
                        self.assertEqual(member.mode, 0o755)
                    else:
                        self.assertEqual(member.mode, 0o644)

    def test_zip_accepts_files_dated_before_1980(self):
        # crates.io sources can carry epoch (1970) mtimes, and packaging copies
        # dependency licence files with shutil.copy2, which keeps them. ZIP
        # cannot encode dates before 1980, so the Windows archive failed in
        # release run 35984188758 while the tar archives did not care.
        dependency = self.root / "vendor-dep"
        dependency.mkdir()
        (dependency / "Cargo.toml").write_text("[package]\n")
        licence = dependency / "LICENSE"
        licence.write_text("synthetic dependency licence")
        os.utime(licence, (0, 0))
        metadata = {"packages": [{"name": "dep", "version": "1.0.0", "license": "MIT", "source": None, "manifest_path": str(dependency / "Cargo.toml")}]}
        target = next(t for t in TARGETS if t.endswith("windows-msvc"))
        archive = package(self.root, target, self.sha, "123", self.output, metadata)
        with zipfile.ZipFile(archive) as handle:
            self.assertIn("notices/dep-1.0.0/LICENSE", handle.namelist())
            self.assertEqual(handle.getinfo("notices/dep-1.0.0/LICENSE").date_time[0], 1980)

    def test_missing_helper_fails(self):
        (self.root / "target" / TARGETS[0] / "release" / "tunnel-deadman").unlink()
        with self.assertRaises(ValueError):
            package(self.root, TARGETS[0], self.sha, "123", self.output, {"packages": []})

    def test_missing_offline_authority_fails_server_package(self):
        (self.root / "target" / TARGETS[0] / "release" / "tunnel-authority").unlink()
        with self.assertRaises(ValueError):
            package(self.root, TARGETS[0], self.sha, "123", self.output, {"packages": []})

    def test_incomplete_matrix_fails(self):
        package(self.root, TARGETS[0], self.sha, "123", self.output, {"packages": []})
        with self.assertRaises(FileNotFoundError):
            assets(self.output, version(self.root, self.sha, "123"))

    def test_tampered_archive_fails(self):
        self.build_all()
        next(self.output.glob("*.zip")).write_bytes(b"tampered")
        with self.assertRaises(ValueError):
            assets(self.output, version(self.root, self.sha, "123"))

    def test_invalid_identifiers_fail(self):
        for sha, run in [("main", "123"), (self.sha, "../bad"), (self.sha, "0")]:
            with self.assertRaises(ValueError):
                version(self.root, sha, run)

    # The environment test runs the guard itself. A Windows host may resolve
    # `bash` to WSL, which has another environment.
    @unittest.skipIf(sys.platform == "win32", "needs a POSIX bash")
    def test_release_builds_refuse_zstd_overrides(self):
        names = ("ZSTD_SYS_USE_PKG_CONFIG", "ZSTD_SYS_NO_HIDE_SYMBOLS")
        clean = {k: v for k, v in os.environ.items() if k not in names}
        for workflow in ("release.yml", "napi.yml"):
            text = (ROOT / ".github" / "workflows" / workflow).read_text()
            guards = list(re.finditer(
                r"^ +for name in ZSTD_SYS_.*?^ +done$", text, re.MULTILINE | re.DOTALL))
            self.assertEqual(len(guards), 1, workflow)
            build = text.index("cargo +1.100.1 build")
            self.assertLess(guards[0].end(), build, f"{workflow}: the guard must run first")
            script = "set -euo pipefail\n" + guards[0].group()
            # zstd-sys reads only whether a name is set, so empty counts.
            cases = [({}, 0)] + [({name: value}, 1) for name in names for value in ("1", "")]
            for extra, expected in cases:
                with self.subTest(workflow=workflow, extra=extra):
                    result = subprocess.run(
                        ["bash", "-c", script], env={**clean, **extra},
                        capture_output=True, text=True, timeout=30)
                    self.assertEqual(result.returncode, expected, result.stderr)
                    for name in extra:
                        self.assertIn(f"::error::{name} is set", result.stdout)


if __name__ == "__main__":
    unittest.main()
