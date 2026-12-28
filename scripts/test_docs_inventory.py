"""`m6-release-artifact.py docs-inventory`, the bundle-free half of the
executed-guide check, run in hosted CI on every guide change (M6-C219).

The positive case is the real guide; each negative case plants one edit in a
copy and must exit 1 with its own witness, so a green step can go red.
"""

import importlib.util
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "m6-release-artifact.py"
GUIDE = Path(__file__).resolve().parents[1] / "docs" / "operator.md"


RUNTIME = GUIDE.with_name("runtime.md")


def inventory(guide, *extra):
    return subprocess.run([sys.executable, str(SCRIPT), "docs-inventory", "--guide", str(guide),
                           *extra],
                          capture_output=True, text=True, timeout=120)


class DocsInventory(unittest.TestCase):
    def planted(self, old, new):
        text = GUIDE.read_text(encoding="utf-8")
        self.assertIn(old, text)
        tmp = Path(tempfile.mkdtemp())
        copy = tmp / "operator.md"
        copy.write_text(text.replace(old, new, 1), encoding="utf-8")
        return inventory(copy)

    def test_the_real_guide_passes(self):
        done = inventory(GUIDE)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("ok      docs-inventory", done.stdout)

    def test_a_group_rebind_cannot_become_a_second_single_relay_example(self):
        both = "--redis-restarted-in-place --old-redis-unreachable"
        done = self.planted(both, "--redis-restarted-in-place")
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("both group restart declarations", done.stdout)

    def test_authority_shape_requires_reaching_the_missing_private_input(self):
        spec = importlib.util.spec_from_file_location("m6_release_artifact", SCRIPT)
        checks = importlib.util.module_from_spec(spec)
        with unittest.mock.patch.dict(sys.modules, {spec.name: checks}):
            spec.loader.exec_module(checks)
        _, shape, _ = checks.classify_doc(GUIDE.read_text(encoding="utf-8"))
        approval, = [cmd for cmd in shape if cmd.text.startswith("tunnel-authority ")]
        missing = "tunnel-authority: input is missing, inaccessible or a symlink\n"
        with tempfile.TemporaryDirectory() as tmp, unittest.mock.patch.object(checks, "run") as run:
            work = Path(tmp)
            run.return_value = subprocess.CompletedProcess([], 1, "", missing)
            self.assertIsNone(checks.shape_check(approval, work, work, {}))
            words = run.call_args.args[0]
            self.assertEqual(words[1], "approve-redis-restart")
            self.assertIn(work.resolve(), Path(words[words.index("--config") + 1]).parents)
            for code, message in [(0, ""), (2, missing), (1, "tunnel-authority: unknown option")]:
                run.return_value = subprocess.CompletedProcess([], code, "", message)
                self.assertIsNotNone(checks.shape_check(approval, work, work, {}))

    def test_an_untagged_fence_is_red(self):
        done = self.planted("```text\nHTTP/1.1 503", "```\nHTTP/1.1 503")
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("witness=unclassified-block", done.stdout)

    def test_a_new_prose_fence_is_red(self):
        done = self.planted("```text\nHTTP/1.1 503", "```json\nHTTP/1.1 503")
        self.assertEqual(done.returncode, 0, done.stdout)  # retag within prose keeps the count
        done = self.planted("## 5. Metrics", "```text\nplanted\n```\n\n## 5. Metrics")
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("witness=docs-count-mismatch", done.stdout)

    def test_a_retagged_transcript_is_red(self):
        done = self.planted("```console\n$ mkdir -m 700 trial-ca", "```text\n$ mkdir -m 700 trial-ca")
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("witness=docs-count-mismatch", done.stdout)

    def test_a_deleted_exit_code_row_is_red(self):
        # The exit-7 row of runtime.md's client exit-code table removed: the
        # source still produces 7, so the table no longer covers it.
        text = RUNTIME.read_text(encoding="utf-8")
        lines = text.split("\n")
        rows = [i for i, line in enumerate(lines) if line.startswith("| 7 |")]
        self.assertEqual(len(rows), 1, "runtime.md should hold exactly one exit-7 row")
        del lines[rows[0]]
        tmp = Path(tempfile.mkdtemp())
        runtime = tmp / "runtime.md"
        runtime.write_text("\n".join(lines), encoding="utf-8")
        done = inventory(GUIDE, "--runtime-doc", str(runtime))
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("witness=exit-code-table-mismatch", done.stdout)


class SettingsTable(unittest.TestCase):
    """The guide's list of what to take out of a file before going back to an
    older version, which refuses to start on a setting it does not know."""

    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("settings_since", SCRIPT.with_name("settings-since.py"))
        cls.script = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.script)

    def planted(self, path, old, new):
        """The table's new rows, and the names it owes a word, after one edit of the sources."""
        texts = self.script.sources(None)
        self.assertIn(old, texts[path])
        texts[path] = texts[path].replace(old, new, 1)
        with unittest.mock.patch.object(self.script, "sources", lambda rev: texts):
            now, right = self.script.guide()
            left = self.script.missing(now, self.script.baseline()[1], self.script.known())
        return sorted(set(right.split("\n")) - set(now.split("\n"))), left

    def test_the_guide_names_every_new_setting(self):
        done = subprocess.run([sys.executable, str(SCRIPT.with_name("settings-since.py")), "--check"],
                              capture_output=True, text=True, timeout=120)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_a_new_setting_anywhere_is_red(self):
        for path, field, row in [
            ("crates/tunnel-relay/src/config.rs", "    pub max_waiting_calls: usize,\n    /// H", "relay | `planted`"),
            ("crates/tunnel-relay/src/config.rs", "    pub peer_bind: SocketAddr,\n", "relay | `cluster.planted`"),
            ("crates/tunnel-public/src/config.rs", "    pub state_dir: PathBuf,\n", "relay | `public.planted`"),
            ("crates/tunnel-public/src/settings.rs", "    pub session_days: u32,\n", "customer | `planted`"),
            ("crates/tunnel-mcp-export/src/config.rs", "    pub json_response_bytes: Option<u64>,\n",
             "exit node | `exports.ID.mcp.limits.planted`"),
        ]:
            with self.subTest(row):
                line, end, rest = field.partition("\n")
                planted = "    /// Planted, for a test. And more.\n    #[serde(default)]\n    pub planted: Option<u8>,\n"
                rows, left = self.planted(path, field, line + end + planted + rest)
                self.assertEqual(rows, [f"| {row} | Planted, for a test. |"])
                self.assertEqual(left, [])

    def test_a_new_named_value_is_red(self):
        rows, _ = self.planted("crates/tunnel-exit-node/src/config.rs", '#[serde(rename = "masque-h2")]',
                               '#[serde(rename = "planted")]\n    Planted,\n    #[serde(rename = "masque-h2")]')
        self.assertEqual(len(rows), 1)
        self.assertIn('`connection.transport = "planted"`', rows[0])

    def test_a_setting_of_another_name_is_new_and_the_old_one_needs_a_word(self):
        rows, left = self.planted("crates/tunnel-relay/src/config.rs", "    pub max_devices_per_user: usize,\n    /",
                                  "    pub devices_of_one_user: usize,\n    /")
        self.assertEqual(len(rows), 1)
        self.assertIn("| relay | `devices_of_one_user` |", rows[0])
        self.assertEqual(left, ["max_devices_per_user"])


if __name__ == "__main__":
    unittest.main()
