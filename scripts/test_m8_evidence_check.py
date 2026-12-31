"""Read-only tests for the current ACP registration and evidence claims."""

from __future__ import annotations

from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import m8_evidence_check as check  # noqa: E402


class GuardRegistryDrift(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.suites = check.registry()
        cls.acp = check.ACP.read_text(encoding="utf-8")
        cls.tasks = check.TASKS.read_text(encoding="utf-8")
        cls.harness = check.HARNESS.read_text(encoding="utf-8")

    def test_live_sources_agree(self):
        self.assertEqual(check.repository_issues(), [])

    def test_adding_or_retiring_a_case_invalidates_both_source_counts(self):
        for add in (True, False):
            with self.subTest(add=add):
                suites = deepcopy(self.suites)
                bridge = next(item for item in suites if item.name == "m8c3")
                if add:
                    bridge.cases.append(("synthetic check", [], False))
                else:
                    bridge.cases.pop()
                issues = check.registry_issues(suites, self.acp, self.tasks)
                self.assertEqual(len(issues), 2, issues)
                self.assertIn("M8-02", issues[1])

    def test_case_replacement_without_count_change_is_caught(self):
        suites = deepcopy(self.suites)
        suites[0].cases[0] = ("replacement case", [], False)
        self.assertTrue(check.registry_issues(suites, self.acp, self.tasks))

    def test_changing_the_crate_set_is_caught(self):
        suites = deepcopy(self.suites)
        suites[0].crates.append(Path("other-crate"))
        self.assertTrue(check.registry_issues(suites, self.acp, self.tasks))

    def test_a_stale_visible_count_is_caught(self):
        stale = self.tasks.replace("`m8c3` has 19 registered cases", "`m8c3` has 17 registered cases")
        self.assertNotEqual(stale, self.tasks)
        self.assertTrue(check.registry_issues(self.suites, self.acp, stale))

    def test_changed_history_does_not_modify_the_current_claim(self):
        history = "| 2026-12-01 | M8-C18 | withdrawn | both forwarding segments saturated |"
        separate = 'gate "relay peer-key rotation on SIGHUP" cargo test m8_relay_rekey_process'
        self.assertFalse(check.withdrawn_claim_issues(
            self.tasks + "\n" + history, self.harness + "\n" + separate,
        ))

    def test_withdrawn_claims_are_caught_in_summary_and_label(self):
        for phrase in (
            "both forwarding segments saturated concurrently",
            "saturation of **both hops**",
            "both forwarding segments were saturated",
        ):
            with self.subTest(phrase=phrase):
                tasks = self.tasks.replace("| M8 / ACP |", f"| M8 / ACP | {phrase}")
                harness = self.harness.replace('gate "M8 ACP across', f'gate "{phrase} M8 ACP across')
                self.assertEqual(len(check.withdrawn_claim_issues(tasks, harness)), 2)

    def test_rekey_cannot_replace_path_loss_in_the_label(self):
        changed = self.harness.replace("peer-path loss", "peer-key rotation")
        self.assertTrue(check.withdrawn_claim_issues(self.tasks, changed))

    def test_one_summary_and_one_cluster_label_are_required(self):
        changed = self.tasks.replace("| M8 / ACP |", "| M8 / ACP | superseded<br><br>")
        self.assertTrue(check.withdrawn_claim_issues(changed, self.harness))
        for bad in ("", self.harness * 2):
            with self.assertRaisesRegex(ValueError, "one verify"):
                check.cluster_gate_label(bad)

    def test_measurements_preserve_both_early_observations_and_distinguish_thresholds(self):
        start = self.acp.index("**The lower readings recur.**")
        end = self.acp.index("**Read every interval", start)
        section = " ".join(self.acp[start:end].split())
        for item in (
            "nine-run `e40a33a` series", "fourteen-run `85941c9` series",
            "`180,510`", "`180,844`", "`180,527`", "`195,935`",
            "historical gate required more than half", "requires at least 90%",
        ):
            self.assertIn(item, section)


if __name__ == "__main__":
    unittest.main()
