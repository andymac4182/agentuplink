"""Regression checks for per-case attribution in the pinned Redis inventory."""
import unittest

from inventory import Case, annotate, rust_cases, sources


class SourceGuards(unittest.TestCase):
    def test_ancestors_siblings_and_compound_attributes(self):
        path = "redis/src/first/second.rs"
        files = {
            "redis/Cargo.toml": b"",
            "redis/src/lib.rs": b'#[cfg(feature = "first")]\npub mod first;',
            "redis/src/first/mod.rs": b'#[cfg(feature = "second")]\nmod second;',
            path: b"""#[cfg(all(
    feature = "nested",
    not(feature = "other")
))]
mod nested {
    #[test]
    #[cfg(unix)]
    fn sample() {
        #[cfg(feature = "part")]
        check();
    }
}
#[test]
fn sibling() {}
""",
        }
        cases = rust_cases(path, files[path].decode())
        first, second = annotate(files, cases)
        self.assertEqual(len(first.feature_guards), 4)
        self.assertIn('all( feature = "nested", not(feature = "other") )', first.feature_guards[2])
        self.assertIn("cfg(unix)", first.feature_guards[3])
        self.assertEqual(first.feature_guards[:2], second.feature_guards)
        self.assertIn('feature = "part"', first.conditions[0])
        self.assertFalse(second.conditions)

    def test_manifest_file_variants_and_server(self):
        path = "redis/tests/sample.rs"
        files = {
            "redis/Cargo.toml": b"""[[test]]
name = "sample"
required-features = ["tokio-comp", "demo"]
""",
            path: b"""#![cfg(feature = "base")]
#[async_test]
async fn check(con: impl AsyncCommands) {
    let ctx = run_test_if_version_supported!(
        [REDIS_CE_8_8, VALKEY_9_0]
    );
    if ctx.supports(VALKEY_ANY) {
        other();
    }
}
#[test]
fn next() {
    skip_if_context_does_not_support!(ctx, REDIS_CE_8_2);
}
""",
        }
        case, sibling = annotate(files, rust_cases(path, files[path].decode()))
        self.assertEqual(case.feature_guards, sibling.feature_guards)
        self.assertIn('cfg(feature = "base")', case.feature_guards[0])
        self.assertIn('required-features=["tokio-comp", "demo"]', case.feature_guards[1])
        self.assertIn("manager => connection-manager", case.variant_guards)
        self.assertIn("smol => smol-comp", case.variant_guards)
        self.assertIn("REDIS_CE_8_8, VALKEY_9_0", case.server_guards[0])
        self.assertIn("supports(VALKEY_ANY)", case.conditions[0])
        self.assertEqual(len(sibling.server_guards), 1)
        self.assertIn("REDIS_CE_8_2", sibling.server_guards[0])
        self.assertFalse(sibling.conditions)

    def test_unreviewed_revision_cannot_select_a_source(self):
        with self.assertRaisesRegex(ValueError, "unreviewed revision"):
            sources(".", "HEAD")

    def test_seed_has_no_compile_gate(self):
        case = Case("afl/parser/in/array", 1, "seed", "array")
        self.assertEqual(list(annotate({"redis/Cargo.toml": b""}, [case])), [case])


if __name__ == "__main__":
    unittest.main()
