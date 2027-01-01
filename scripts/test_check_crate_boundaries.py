"""Controls for the persistent Cargo target used by crate boundary checks."""

from contextlib import redirect_stdout
from dataclasses import replace
import io
import json
from pathlib import Path
import runpy
import subprocess
import sys
from tempfile import TemporaryDirectory
import tomllib
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).with_name("check-crate-boundaries.py")
GATE = runpy.run_path(str(SCRIPT))
persistent_target = GATE["persistent_target"]


class NormalTreeTests(unittest.TestCase):
    def test_shared_subgraphs_stay_with_their_roots(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            output = (
                f"0consumer v0.1.0 ({root})\n1peer v1.0\n2shared v1.0\n"
                f"1cache v2.0 ({GATE['ROOT']}/crates/cache)\n2shared v1.0\n\n"
                "0peer v1.0\n1shared v1.0\n"
            )
            graph, identities = GATE["parse_normal_trees"](output, {"peer", "consumer"}, root)
        self.assertEqual(graph["consumer"].direct, {"peer", "cache"})
        self.assertEqual(graph["peer"].names, {"peer", "shared"})
        self.assertEqual(graph["peer"].direct, {"shared"})
        self.assertEqual(graph["consumer"].lines.count("2shared v1.0"), 2)
        self.assertEqual(graph["peer"].lines, ["0peer v1.0", "1shared v1.0"])
        self.assertEqual(identities, ["cache v2.0 ($CHECKOUT/crates/cache)",
                                     "consumer v0.1.0 ($CONSUMER)", "peer v1.0", "shared v1.0"])

    def test_malformed_or_incomplete_roots_are_rejected(self):
        for text in ("0consumer v0.1\n1peer v2.0", "0consumer v0.1\n0peer v2.0\n0peer v2.0",
                     "1peer v2.0\n0consumer v0.1\n0peer v2.0", "0extra v0.2",
                     "0consumer v0.1\nnot a tree\n0peer v2.0"):
            with self.subTest(text=text), self.assertRaises(GATE["GateError"]):
                GATE["parse_normal_trees"](text, {"consumer", "peer"}, Path.cwd())

    def test_one_locked_normal_tree_command_per_consumer(self):
        calls = []

        def run(cargo, args, root, env):
            calls.append((cargo, args, root, env))
            return "0b v1.0\n0a v1.0\n"

        trees = GATE["normal_trees"]
        with patch.dict(trees.__globals__, run=run):
            trees("cargo", Path("/one"), {"b", "a"}, "a-target", {"consumer": "one"})
            trees("cargo", Path("/two"), {"a", "b"}, None, {"consumer": "two"})
        self.assertEqual(len(calls), 2)
        for index, name in enumerate(("one", "two")):
            cargo, args, root, env = calls[index]
            self.assertEqual((cargo, root, env), ("cargo", Path("/" + name), {"consumer": name}))
            target = ["--target", "a-target"] if index == 0 else []
            self.assertEqual(args, ["tree", "--locked", "--offline", "--edges", "normal",
                                    "--prefix", "depth", "--no-dedupe", "--format", "{p}",
                                    *target, "-p", "a", "-p", "b"])


class BuildStateTests(unittest.TestCase):
    def test_dirty_is_separate_from_unit_counts_and_omits_raw_reasons(self):
        states = GATE["build_states"](
            " Fresh common v1.0.0\n"
            " Dirty app v2.0.0 (C:/private/app): the dependency common was rebuilt\n"
            " Checking app v2.0.0\n"
            " Dirty app v2.0.0: the file `/private/source.rs` has changed\n"
            " Checking app v2.0.0\n"
            " Dirty other v0.1.0: the environment variable `DEMO` changed to private-value\n"
            " Compiling other v0.1.0\n"
            " Dirty generated v1.2.3 (https://example.invalid/source): unknown private text\n"
        )
        self.assertEqual(states["fresh"], ["common v1.0.0"])
        self.assertEqual(states["checking"], ["app v2.0.0"] * 2)
        self.assertEqual(states["compiling"], ["other v0.1.0"])
        self.assertEqual(states["dirty"], [
            {"package": "app", "reason": "dependency"},
            {"package": "app", "reason": "file"},
            {"package": "other", "reason": "environment"},
            {"package": "generated", "reason": "other"},
        ])
        self.assertNotIn("private", json.dumps(states))

    def test_diagnostic_classes_omit_file_and_setting_details(self):
        for reason, sample in (
            ("features", "the features `A` changed"),
            ("compiler", "the compiler changed"),
            ("settings", "the profile options changed"),
            ("unavailable-input", "couldn't read /private/example"),
            ("other", "unrecognized diagnostic with /private/example"),
        ):
            with self.subTest(reason=reason):
                self.assertEqual(GATE["dirty_reason"](sample), reason)

    def test_diagnostic_and_smoke_stdout_cannot_replace_real_artifact_states(self):
        result = subprocess.CompletedProcess([], 0, "Fresh fixture v1.0.0", " Dirty app v1: missing input")
        with patch.object(subprocess, "run", return_value=result):
            with self.assertRaisesRegex(GATE["GateError"], "no artifact states"):
                GATE["run"]("cargo", ["run"], Path.cwd(), {}, timing={"fixture": "example"})

    def test_only_cargo_stderr_contributes_to_timing(self):
        result = subprocess.CompletedProcess(
            [], 0, "Dirty pretend v1: ignored", "Fresh real v1.0.0\n"
        )
        out = io.StringIO()
        with patch.object(subprocess, "run", return_value=result), redirect_stdout(out):
            text = GATE["run"]("cargo", ["run"], Path.cwd(), {}, timing={"fixture": "example"})
        self.assertEqual(text, result.stdout)
        row = json.loads(out.getvalue().removeprefix("CARGO_BUILD_TIMING "))
        self.assertEqual(row["dirty"], [])
        self.assertEqual(row["fresh"], ["real v1.0.0"])


class PersistentTargetTests(unittest.TestCase):
    def test_context_change_keeps_existing_artifacts(self):
        with TemporaryDirectory() as directory:
            target = Path(directory)
            artifact = target / "existing-library"
            artifact.write_text("cached", encoding="utf-8")

            with persistent_target(target, {"toolchain": "first"}):
                pass
            with persistent_target(target, {"toolchain": "second"}):
                self.assertEqual(artifact.read_text(encoding="utf-8"), "cached")
                marker = target / GATE["TARGET_CONTEXT"]
                self.assertEqual(
                    json.loads(marker.read_text(encoding="utf-8")),
                    {"toolchain": "second"},
                )

    def test_only_new_targets_receive_a_cache_tag(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            with persistent_target(root, {}):
                self.assertFalse((root / "CACHEDIR.TAG").exists())
            with persistent_target(root / "new", {}) as created:
                tag = created / "CACHEDIR.TAG"
                self.assertTrue(tag.read_bytes().startswith(b"Signature: 8a477f597d28d172789f06886806bc55"))
                tag.write_text("custom", encoding="utf-8")
            with persistent_target(root / "new", {}):
                self.assertEqual(tag.read_text(encoding="utf-8"), "custom")

    def test_independent_patches_match_workspace_sources_and_versions(self):
        root = GATE["ROOT"]
        patches = tomllib.loads((root / "Cargo.toml").read_text())["patch"]["crates-io"]
        for fixture in (*GATE["FIXTURES"], *GATE["MESH_FIXTURES"]):
            with self.subTest(name=fixture.name):
                manifest = tomllib.loads(GATE["manifest"](fixture))
                actual = manifest.get("patch", {}).get("crates-io", {})
                self.assertEqual(actual.keys(), fixture.patches.keys())
                for name, version in fixture.patches.items():
                    source = root / patches[name]["path"]
                    self.assertEqual(Path(actual[name]["path"]), source)
                    package = tomllib.loads((source / "Cargo.toml").read_text())["package"]
                    self.assertEqual((package["name"], package["version"]), (name, version))

    def test_consumer_manifests_use_stable_inputs_outside_the_target(self):
        root = GATE["ROOT"]
        for fixture in (*GATE["FIXTURES"], *GATE["MESH_FIXTURES"]):
            with self.subTest(name=fixture.name):
                manifest = GATE["manifest"](fixture)
                binary, = tomllib.loads(manifest)["bin"]
                self.assertEqual(binary["name"], fixture.name)
                source = Path(binary["path"])
                self.assertEqual(source, fixture.source)
                self.assertTrue(source.is_absolute())
                self.assertTrue(
                    source.is_relative_to(GATE["CONSUMERS"])
                    or source.is_relative_to(root / "crates")
                )
                self.assertIn("fn main(", source.read_text(encoding="utf-8"))
                self.assertEqual(manifest, GATE["manifest"](fixture))

    def test_missing_source_names_the_affected_consumer(self):
        first = GATE["MESH_FIXTURES"][0]
        with TemporaryDirectory() as directory:
            missing = replace(first, source=Path(directory) / "missing.rs")
            with self.assertRaisesRegex(GATE["GateError"], first.name):
                GATE["manifest"](missing)

    def test_active_writer_blocks_a_second_process(self):
        program = """
from pathlib import Path
import runpy
import tomllib
import sys

gate = runpy.run_path(sys.argv[1])
try:
    with gate["persistent_target"](Path(sys.argv[2]), {"toolchain": "second"}):
        pass
except gate["GateError"] as error:
    raise SystemExit(str(error))
"""
        with TemporaryDirectory() as directory:
            with persistent_target(Path(directory), {"toolchain": "first"}):
                second = subprocess.run(
                    [sys.executable, "-I", "-B", "-c", program, str(SCRIPT), directory],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=10,
                )
                self.assertEqual(second.returncode, 1, second.stderr)
                self.assertIn("another active writer", second.stderr)

            with persistent_target(Path(directory), {"toolchain": "second"}):
                pass


if __name__ == "__main__":
    unittest.main()
