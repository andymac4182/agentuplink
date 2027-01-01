#!/usr/bin/env python3
"""Offline controls for both independent gateway consumers."""

import json
import os
import subprocess
from pathlib import Path
import runpy
from tempfile import TemporaryDirectory
import unittest
from types import SimpleNamespace
from unittest.mock import patch

GATE = runpy.run_path(str(Path(__file__).with_name("mesh-gateway-qualification.py")))
REVISION = "ab" * 20
PREVIOUS = "cd" * 20
SOURCE = "file:///source"
DIGEST = "7a" * 32


def cache_records():
    for name, (count, required) in GATE["CACHE_CASES"].items():
        successes = count - required.get("expected_rejections", 0) - required.get("cancelled", 0)
        reads = successes - required.get("origin_writes", 0)
        direct = name in ("direct-baseline", "local-cache", "authoritative-write", "rollback-to-direct")
        yield {
            **dict.fromkeys(GATE["CACHE_COUNTERS"], 0),
            "case": name, "schema": "mesh-gateway-cache/v1", "status": "passed",
            "correct": True, "seed": 388, "operations": count, "successes": successes,
            "authorization_checks": count, "app_verifications": reads,
            "mesh_verifications": 0 if direct else reads,
            "coordination_followers": int("coordination_capacity" in required),
            "throughput_ops_per_sec": count * 1000.0, "elapsed_ns": 1_000_000,
            "latency_p50_ns": 100, "latency_p95_ns": 200, "latency_p99_ns": 300,
            **required,
        }


def h2_record():
    checks = []
    for name, spec in GATE["HTTP_CASES"].items():
        result = {k: 1 if v is int else v for k, v in spec.items()}
        if name == "pin_withdrawal":
            result["pin_revision"] = 2
        checks.append({"case": name, "passed": True, "observation": result})
    return {
        "schema": "mesh-gateway-http2.v1", "status": "passed", "revision": REVISION,
        "checks": checks, "required_cases": list(GATE["HTTP_CASES"]),
        "error_code": None, "missing_cases": [], "payloads_emitted": False,
    }


def read_cache(records):
    return GATE["cache_result"]("\n".join(json.dumps(row) for row in records))


def read_http(record):
    return GATE["http2_result"](json.dumps(record), REVISION)


class Receipts(unittest.TestCase):
    def test_sanitized_and_complete(self):
        rows = list(cache_records())
        rows[0]["unexpected_field"] = "private"
        self.assertEqual(len(read_cache(rows)), 12)
        self.assertNotIn("private", str(read_cache(rows)))
        report = h2_record()
        report["checks"][0]["observation"]["other"] = "private"
        self.assertEqual(len(read_http(report)), 9)
        self.assertNotIn("private", str(read_http(report)))

    def test_each_case_is_required_once(self):
        rows = list(cache_records())
        for incomplete in (rows[:-1], rows + rows[:1]):
            with self.assertRaises(ValueError):
                read_cache(incomplete)
        for duplicate in (True, False):
            report = h2_record()
            if duplicate:
                report["checks"].append(report["checks"][0])
            else:
                report["checks"].pop()
            with self.assertRaises(ValueError):
                read_http(report)

    def test_rejects_missing_observations_and_unexpected_work(self):
        for case, key, value in [
            ("tenant-isolation", "authorization_checks", 2),
            ("tenant-isolation", "authorization_denials", 0),
            ("peer-read", "app_verifications", 31),
            ("peer-read", "peer_reads", True),
            ("peer-read", "mesh_verifications", 31),
            ("corrupt-peer-reply", "corrupt_peer_replies", 0),
            ("stale-owner", "peer_errors", 0),
            ("direct-baseline", "peer_reads", 1),
            ("coordinated-cold-fill", "coordination_followers", 0),
            ("cancelled-follower", "cancelled", 0),
            ("origin-outage", "origin_failures", 0),
            ("rollback-to-direct", "origin_reads", 1),
            ("authoritative-write", "origin_writes", 0),
            ("local-cache", "throughput_ops_per_sec", 0.0),
            ("cache-pressure", "latency_p99_ns", 1),
        ]:
            rows = list(cache_records())
            next(row for row in rows if row["case"] == case)[key] = value
            with self.subTest(case=case, field=key), self.assertRaises(ValueError):
                read_cache(rows)

    def test_rejects_mismatched_revision_and_unverified_http_outcomes(self):
        for field, value in (("revision", PREVIOUS), ("status", "failed"), ("payloads_emitted", True)):
            report = h2_record()
            report[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                read_http(report)
        for case, key, value in [
            ("direct_h2_baseline", "connections", True),
            ("pooled_http2_adapter", "connections", 2),
            ("pin_withdrawal", "retained_handle_rejected", False),
            ("pin_withdrawal", "pin_revision", 1),
            ("pin_rotation_overlap", "predecessor_admitted", 1),
            ("cancelled_bulk_backpressure", "client_send_accepted_bytes", 1),
            ("cancelled_bulk_backpressure", "stream_permit_returned", False),
            ("healthy_sibling_latency", "elapsed_micros", 1_000_001),
            ("healthy_sibling_latency", "same_http2_connection", False),
            ("blackhole_isolation", "healthy_sibling", False),
            ("possible_dispatch_no_replay", "automatic_replays", 1),
            ("possible_dispatch_no_replay", "server_effects", 0),
            ("possible_dispatch_no_replay", "request_attempts", 2),
            ("possible_dispatch_no_replay", "headers_before_body", False),
            ("possible_dispatch_no_replay", "connections", 1),
            ("rollback_to_direct", "mutual_tls", False),
        ]:
            report = h2_record()
            item = next(c for c in report["checks"] if c["case"] == case)
            item["observation"][key] = value
            with self.subTest(case=case, field=key), self.assertRaises(ValueError):
                read_http(report)

    def test_no_shadowed_status(self):
        with self.assertRaises(ValueError):
            GATE["parse_record"]('{"checks":[{"passed":false,"passed":true}]}')


class Sources(unittest.TestCase):
    def test_unadvertised_pin_is_isolated_and_removed_after_errors(self):
        with TemporaryDirectory() as work:
            root = Path(work).resolve()
            repository = root / "project"
            target = root / "target"
            target.mkdir()
            env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
            env.update(GIT_AUTHOR_NAME="Fixture", GIT_COMMITTER_NAME="Fixture",
                       GIT_AUTHOR_EMAIL="test@example.invalid", GIT_COMMITTER_EMAIL="test@example.invalid")

            def git(*args):
                return subprocess.run(
                    ["git", *args], cwd=root, env=env, check=True,
                    text=True, capture_output=True, input="",
                ).stdout.strip()

            git("init", "--quiet", "--bare", str(repository))
            tree = git("-C", str(repository), "mktree")
            parent = git("-C", str(repository), "commit-tree", tree, "-m", "old")
            commit = git("-C", str(repository), "commit-tree", tree, "-p", parent, "-m", "synthetic")
            git("-C", str(repository), "update-ref", "refs/remotes/origin/main", commit)
            before = git("-C", str(repository), "show-ref")
            self.assertNotIn("refs/heads", before)
            injected = dict(env, GIT_DIR=str(repository))
            for fail in (False, True):
                try:
                    with GATE["pinned_repository"](repository, target, commit, injected) as url:
                        self.assertEqual(
                            git("ls-remote", "--heads", url).split(),
                            [commit, "refs/heads/qualified"],
                        )
                        if fail:
                            raise RuntimeError("synthetic interruption")
                        # A consumer can fetch the selected revision without
                        # requiring the full history or exposing older pins.
                        consumer = root / "consumer.git"
                        git("clone", "--quiet", "--bare", url, str(consumer))
                        self.assertEqual(git("-C", str(consumer), "rev-list", "HEAD"), commit)
                except RuntimeError as error:
                    self.assertTrue(fail)
                    self.assertEqual(str(error), "synthetic interruption")
                self.assertEqual(git("-C", str(repository), "show-ref"), before)
                self.assertEqual(list(target.iterdir()), [])

    def test_preserves_existing_directory_on_name_collision(self):
        with TemporaryDirectory() as work:
            root = Path(work).resolve()
            conflict = root / "gateway-source.git"
            conflict.mkdir()
            sentinel = conflict / "owned-by-a-different-run"
            sentinel.write_text("keep", encoding="utf-8")
            with self.assertRaises(FileExistsError):
                with GATE["pinned_repository"](GATE["ROOT"], root, REVISION, os.environ):
                    self.fail("should refuse a pre-existing path")
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "keep")

    def test_only_executes_the_binary_cargo_reported(self):
        with TemporaryDirectory() as work:
            root = Path(work).resolve()
            target = root / "target"
            target.mkdir()
            found = target / "fixture"
            found.touch()
            other = root / "stale"
            other.touch()

            def artifact(path, *, name="fixture", kind="bin"):
                return json.dumps({
                    "reason": "compiler-artifact", "target": {"name": name, "kind": [kind]},
                    "executable": str(path),
                })

            build = artifact(found)
            self.assertEqual(GATE["built_binary"](build, "fixture", target), found)
            for bad in ("", build + "\n" + build, artifact(other),
                        artifact(found, name="other"), artifact(found, kind="example")):
                with self.subTest(output=bad), self.assertRaises(ValueError):
                    GATE["built_binary"](bad, "fixture", target)

    def test_digest_covers_every_rust_module_and_template(self):
        with TemporaryDirectory() as work:
            root = Path(work)
            (root / "src").mkdir()
            (root / "src/main.rs").write_text("mod verify;", encoding="utf-8")
            config = root / "Cargo.toml.in"
            config.write_text("before", encoding="utf-8")
            digests = {GATE["fixture_digest"](root)}
            config.write_text("after", encoding="utf-8")
            digests.add(GATE["fixture_digest"](root))
            (root / "src/verify.rs").write_text("fn check() {}", encoding="utf-8")
            digests.add(GATE["fixture_digest"](root))
            self.assertEqual(len(digests), 3)

    def test_previous_requires_checked_bundle(self):
        args = SimpleNamespace(bundle=None, previous=True, candidate=REVISION)
        with self.assertRaises(ValueError):
            GATE["identity"](args)

    def test_bundle_supplies_both_pins(self):
        args = SimpleNamespace(bundle=Path("bundle"), previous=False, repository=Path("."))
        bundle = {"source_commit": REVISION, "previous_commit": PREVIOUS, "manifest_sha256": DIGEST}
        with patch("runpy.run_path", return_value={"verified_candidate_bundle": lambda *_: bundle}):
            self.assertEqual(GATE["identity"](args), (REVISION, DIGEST))
            args.previous = True
            self.assertEqual(GATE["identity"](args), (PREVIOUS, DIGEST))

    def test_lock_requires_exact_git_source_and_seeded_registry_checksums(self):
        registry = '[[package]]\nname="example"\nversion="1.0.0"\nsource="registry+registry"\nchecksum="abc"\n'
        git = (
            '[[package]]\nname="mesh-cache"\nversion="0.1.0"\n'
            f'source="git+{SOURCE}?rev={REVISION}#{REVISION}"\n'
        )
        snapshot = {
            "packages": {"mesh-cache": {"version": "0.1.0"}},
            "patches": {}, "lock": registry.encode(),
        }
        with TemporaryDirectory() as work:
            lock = Path(work) / "Cargo.lock"

            def resolve(text):
                lock.write_text(text, encoding="utf-8")
                return GATE["locked_sources"](lock, "fixture", SOURCE, REVISION, snapshot)

            self.assertEqual(resolve(git + registry), {"mesh-cache": "0.1.0"})
            for bad in (
                git.replace(REVISION, PREVIOUS),
                git.replace(SOURCE, "file:///other"),
                git.replace("0.1.0", "1.0.0"),
                registry.replace("abc", "bad"),
                registry.replace("example", "unreviewed"),
            ):
                with self.assertRaises(ValueError):
                    resolve(bad)

            snapshot["packages"]["mesh-cache"]["package_name"] = "meshmallow-cache"
            renamed = git.replace("mesh-cache", "meshmallow-cache")
            self.assertEqual(resolve(renamed + registry), {"mesh-cache": "0.1.0"})
            with self.assertRaises(ValueError):
                resolve(git + registry)

    def test_tls_patch_follows_only_the_pinned_http2_candidate(self):
        seed = {
            "root": {}, "patches": {}, "packages": {"mesh-transport": {}},
            "lock": b'[[package]]\nname="rustls"\nversion="0.23.49"\n',
        }
        select = GATE["gateway_snapshot"]
        self.assertIs(select(seed, "http2"), seed)
        seed["root"] = {"patch": {"crates-io": {"rustls": {"path": "vendor/rustls"}}}}
        self.assertIs(select(seed, "cache"), seed)
        pinned = select(seed, "http2")
        self.assertEqual(pinned["patches"]["rustls"]["version"], "0.23.49")
        self.assertEqual(seed["patches"], {})
        with TemporaryDirectory() as work:
            root = Path(work) / "consumer"
            template = GATE["ROOT"] / "tests" / "mesh-gateway-http2"
            GATE["materialize"](template, root, SOURCE, REVISION, pinned, "http2")
            manifest = GATE["tomllib"].loads((root / "Cargo.toml").read_text())
            self.assertEqual(manifest["patch"]["crates-io"]["rustls"], {"git": SOURCE, "rev": REVISION})
        for lock in (seed["lock"] * 2, seed["lock"] + b'source="registry+example"\n'):
            with self.assertRaises(ValueError):
                select({**seed, "lock": lock}, "http2")
        seed["root"]["patch"]["crates-io"]["rustls"]["path"] = "elsewhere"
        with self.assertRaises(ValueError):
            select(seed, "http2")

    def test_renamed_cache_dependencies_keep_source_imports(self):
        packages = GATE["GIT_PACKAGES"]["cache"]
        snapshot = {
            "packages": {name: {"package_name": name.replace("mesh-", "meshmallow-")}
                         for name in packages},
            "lock": b"",
        }
        template = GATE["ROOT"] / "tests" / "mesh-gateway-cache"
        with TemporaryDirectory() as work:
            root = Path(work) / "consumer"
            GATE["materialize"](template, root, SOURCE, REVISION, snapshot, "cache")
            deps = GATE["tomllib"].loads((root / "Cargo.toml").read_text())["dependencies"]
            self.assertEqual(deps["mesh-coordination"]["package"], "meshmallow-coordination")
            self.assertEqual(deps["mesh-cache-distributed"]["package"], "meshmallow-cache-distributed")

    @staticmethod
    def graph(kind, extra=(), other_git=(), features=None):
        http = kind == "http2"
        root = "mesh-transport" if http else "mesh-cache-distributed"
        packages = set(GATE["GIT_PACKAGES"][kind])
        names = packages.union(extra)
        if http:
            names.add("h2")
        if features is None:
            features = ["http2" if http else "coordination"]
        metadata = {
            "packages": [{"id": "one", "name": root}],
            "resolve": {"nodes": [{"id": "one", "features": features}]},
        }
        return GATE["verify_graph"](kind, "\n".join(names), metadata, packages.union(other_git))

    def test_minimal_graphs(self):
        self.assertEqual(self.graph("http2"), ["h2", "mesh-cache", "mesh-http", "mesh-transport"])
        self.assertEqual(self.graph("cache"), ["mesh-cache", "mesh-cache-distributed", "mesh-coordination"])

    def test_excludes_unused_adapters_and_feature_inflation(self):
        for kind in ["http2", "cache"]:
            for extra in ["quinn", "h3", "redis-transport", "tunnel-relay", "mesh-test-support", "meshmallow-extra"]:
                with self.subTest(kind=kind, extra=extra), self.assertRaises(ValueError):
                    self.graph(kind, extra=[extra])
            with self.assertRaises(ValueError):
                self.graph(kind, other_git=["mesh-test-support"])
            with self.assertRaises(ValueError):
                self.graph(kind, features=["default", "http2"])
        with self.assertRaises(ValueError):
            self.graph("http2", extra=["mesh-cache-distributed"])
        with self.assertRaises(ValueError):
            self.graph("cache", extra=["mesh-transport"])


if __name__ == "__main__":
    unittest.main()
