"""Exercise proof discovery without Cargo, a registry, or the solvers."""

from contextlib import redirect_stdout
import io
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest


VERIFY = runpy.run_path(str(Path(__file__).with_name("verify.py")))
inventory = VERIFY["inventory"]
select_suites = VERIFY["select_suites"]
SPEC = 'theorems = ["valid"]\n[harnesses]\ncheck = 1\n'


class InventoryTests(unittest.TestCase):
    def test_only_transport_enables_http3_drain_events(self):
        flags = VERIFY["kani_rustflags"]
        self.assertEqual(flags("tunnel-transport"), '--edition=2024 --cfg=feature="http3"')
        self.assertEqual(flags("tunnel-protocol"), "--edition=2024")

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.write("Cargo.toml", '[workspace]\nmembers = ["crates/*"]\n')
        self.package("crates/member", "member")
        self.suite("workspace", "member")
        self.package("fixtures/inner", "probe")
        self.suite("standalone", "probe")

    def write(self, path, body=""):
        path = self.root / path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body)
        return path

    def package(self, directory, name):
        self.write(f"{directory}/Cargo.toml", f'[package]\nname = "{name}"\n')

    def suite(self, group, name):
        directory = Path("formal") / group / name
        for filename in ("Proof.rs", "Proof.lean", "README.md"):
            self.write(directory / filename)
        return self.write(directory / "suite.toml", SPEC)

    def test_inventory_and_single_suite_keep_package_groups_distinct(self):
        groups = inventory(self.root)
        report = io.StringIO()
        with redirect_stdout(report):
            selected = select_suites(groups, None, show_inventory=True, require_all=True)
        self.assertIn("1/1 workspace crates", report.getvalue())
        self.assertIn("1/1 standalone crates", report.getvalue())
        self.assertEqual([(s.parent.name, s.name) for s in selected],
                         [("workspace", "member"), ("standalone", "probe")])
        self.assertEqual(select_suites(groups, ["probe"]), selected[1:])
        for names in (["probe", "probe"], ["missing"]):
            with self.subTest(names=names), self.assertRaises(SystemExit):
                select_suites(groups, names)

    def test_registry_rename_keeps_one_proof_suite_for_the_workspace_source(self):
        self.package("crates/member", "registered-member")
        manifest = self.root / "Cargo.toml"
        manifest.write_text(manifest.read_text()
                            + '\n[workspace.metadata.mesh-libraries.package-names]\n'
                              'member = "registered-member"\n')
        self.write("crates/member/registry/Cargo.toml.in", '[package]\nname = "registry-profile"\n')
        groups = inventory(self.root)
        self.assertEqual(groups["workspace"], {"member": "workspace suite"})
        self.assertEqual(groups["standalone"], {"probe": "standalone suite"})
        self.assertEqual(len(select_suites(groups, None, require_all=True)), 2)

    def test_proof_alias_cannot_relabel_another_source(self):
        self.package("crates/other", "registered-member")
        manifest = self.root / "Cargo.toml"
        manifest.write_text(manifest.read_text()
                            + '\n[workspace.metadata.mesh-libraries.package-names]\n'
                              'member = "registered-member"\n')
        with self.assertRaisesRegex(SystemExit, "must identify workspace source"):
            inventory(self.root)

    def test_new_package_requires_proofs_even_for_a_filtered_strict_run(self):
        self.package("fixtures/more/tools", "new-tool")
        groups = inventory(self.root)
        self.assertEqual(groups["standalone"]["new-tool"], "pending")
        with self.assertRaisesRegex(SystemExit, "new-tool"):
            select_suites(groups, ["member"], require_all=True)

    def test_git_sees_index_and_new_sources_but_ignores_generated_dependencies(self):
        def git(*args):
            subprocess.run(["git", *args], check=True, cwd=self.root)

        git("init", "-q")
        self.write(".gitignore", "/work/\n")
        self.package("vendor/lib", "third-party")
        git("add", ".")
        self.package("work/instrumented", "instrumented")
        self.package("tests/untracked tool", "untracked")
        self.assertEqual(set(inventory(self.root)["standalone"]), {"probe", "untracked"})

    def test_source_archive_skips_virtual_roots_and_build_products(self):
        self.write("fixtures/Cargo.toml", "[workspace]\n")
        for directory in ("vendor/lib", "target/generated", "crates/member/target/a",
                          "node_modules/dep", "work/instrumented"):
            self.package(directory, "ignored")
        self.assertEqual(set(inventory(self.root)["standalone"]), {"probe"})

    def test_root_package_and_excluded_local_package_are_counted(self):
        self.write("Cargo.toml", '[package]\nname = "root-crate"\n'
                   '[workspace]\nmembers = ["crates/*"]\nexclude = ["crates/aux"]\n')
        self.package("crates/aux", "aux")
        groups = inventory(self.root)
        self.assertEqual(set(groups["workspace"]), {"root-crate", "member"})
        self.assertEqual(set(groups["standalone"]), {"probe", "aux"})

    def test_catalog_has_one_separate_runner(self):
        self.package("crates/catalog", "tunnel-catalog")
        with self.assertRaisesRegex(SystemExit, "tunnel-catalog"):
            select_suites(inventory(self.root), None, require_all=True)
        self.write("formal/redis/catalog/verify.py")
        groups = inventory(self.root)
        self.assertEqual(groups["workspace"]["tunnel-catalog"], "catalog suite")
        self.assertEqual(len(select_suites(groups, None, require_all=True)), 2)
        with self.assertRaisesRegex(SystemExit, "own runner"):
            select_suites(groups, ["tunnel-catalog"])
        self.suite("workspace", "tunnel-catalog")
        with self.assertRaisesRegex(SystemExit, "Catalog"):
            inventory(self.root)

    def test_catalog_cannot_be_satisfied_by_a_generic_suite(self):
        self.package("crates/catalog", "tunnel-catalog")
        self.suite("workspace", "tunnel-catalog")
        with self.assertRaisesRegex(SystemExit, "Catalog"):
            inventory(self.root)

    def test_reject_duplicate_package_names(self):
        self.package("tests/extra", "member")
        with self.assertRaisesRegex(SystemExit, "Duplicate first-party"):
            inventory(self.root)

    def test_reject_stale_and_wrongly_filed_suites(self):
        self.suite("standalone", "member")
        with self.assertRaisesRegex(SystemExit, "Unknown standalone"):
            inventory(self.root)

    def test_reject_missing_workspace_input(self):
        self.write("Cargo.toml", '[workspace]\nmembers = ["absent"]\n')
        with self.assertRaisesRegex(SystemExit, "No package manifest"):
            inventory(self.root)

    def test_reject_incomplete_suite_and_missing_source_check(self):
        path = self.suite("standalone", "probe")
        path.write_text("source_check = true\n" + SPEC)
        with self.assertRaisesRegex(SystemExit, "source.py"):
            inventory(self.root)
        self.write(path.with_name("source.py"))
        inventory(self.root)
        for name in ("Proof.rs", "Proof.lean", "README.md", "suite.toml"):
            with self.subTest(name=name):
                path.with_name(name).unlink()
                with self.assertRaisesRegex(SystemExit, name):
                    inventory(self.root)
                self.suite("standalone", "probe")

    def test_reject_empty_or_ambiguous_proof_inventories(self):
        path = self.suite("standalone", "probe")
        for spec in ("", SPEC.replace('["valid"]', '[]'), SPEC.replace('"valid"', '"x", "x"'),
                     SPEC.replace("check = 1", ""), SPEC.replace("= 1", "= true"),
                     SPEC.replace("= 1", "= 0"), SPEC.replace("= 1", "= -1"),
                     'source_check = "yes"\n' + SPEC, 'harness_timeout_seconds = 0\n' + SPEC,
                     SPEC.replace('valid', 'x.y #check other')):
            with self.subTest(spec=spec), self.assertRaises(SystemExit):
                path.write_text(spec)
                inventory(self.root)


if __name__ == "__main__":
    unittest.main()
