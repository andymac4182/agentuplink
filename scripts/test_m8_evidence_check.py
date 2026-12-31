"""Deterministic offline coverage for current M8 ACP evidence sources."""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("m8_evidence_check.py")
SPEC = importlib.util.spec_from_file_location("m8_evidence_check", SCRIPT)
assert SPEC and SPEC.loader
CHECK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK)

ROOT = SCRIPT.parents[1]

REGISTRY = '''
C3_CASES = [("first", [], False), ("second", [], False)]
C3_RELAY_CASES = [("relay", [], False)]
SUITES: list[Suite] = [
    Suite("m8c3", [], [], C3_CASES),
    Suite("m8c3-relay", [], [], C3_RELAY_CASES),
]
'''

ACP = '''
#### Current guard case registry (source counts only)

| Suite | Registered cases |
|---|---:|
| `m8c3` | 2 |
| `m8c3-relay` | 1 |
'''

TASKS = '''
| M8-02 | [ ] Bridge. | planned | owner | M8-C17 | <!-- m8-guard-case-counts: m8c3=2,m8c3-relay=1 --> | — |
| M8 / ACP | in progress | Historical paragraph retained: both forwarding segments saturated concurrently and peer-key rotation were once claimed. <br><br>**Roll-up after the latest pass.** M8-05 remains blocked on peer-key rotation and saturation. | — |
'''

HARNESS = '''
gate "M8 ACP cluster: peer-path loss, owner-key withdrawal, request direction near credit" \\
  cargo run --locked -p tunnel-test-harness -- verify-m8-acp-cluster
gate "M8 relay peer-key rotation: serving relay re-keys on SIGHUP" \\
  cargo test --locked -p tunnel-test-harness --test m8_relay_rekey_process -- --ignored
'''


class GuardRegistryDrift(unittest.TestCase):
    def test_current_case_lists_match_both_documented_counts(self):
        self.assertEqual(
            CHECK.registry_issues(REGISTRY, ACP, TASKS),
            [],
        )

    def test_a_guard_case_addition_makes_both_tables_red(self):
        changed = REGISTRY.replace(
            'C3_CASES = [("first", [], False), ("second", [], False)]',
            'C3_CASES = [("first", [], False), ("second", [], False), ("third", [], False)]',
        )
        issues = CHECK.registry_issues(changed, ACP, TASKS)
        self.assertEqual(len(issues), 2, issues)
        self.assertTrue(all("m8c3" in issue and "registry has 3" in issue for issue in issues))

    def test_a_non_literal_registry_fails_closed(self):
        changed = REGISTRY.replace(
            'C3_CASES = [("first", [], False), ("second", [], False)]',
            "C3_CASES = build_cases([])",
        )
        issues = CHECK.registry_issues(changed, ACP, TASKS)
        self.assertEqual(len(issues), 1)
        self.assertIn("must be a literal list", issues[0])


class WithdrawnClaimScope(unittest.TestCase):
    def test_historical_phrases_and_the_separate_rekey_gate_are_allowed(self):
        self.assertEqual(CHECK.withdrawn_claim_issues(TASKS, HARNESS), [])

    def test_current_summary_reintroducing_withdrawn_claims_is_red(self):
        for phrase in (
            "both forwarding segments saturated concurrently",
            "verify-m8-acp-cluster demonstrated peer-key rotation",
        ):
            with self.subTest(phrase=phrase):
                changed = TASKS.replace(
                    "M8-05 remains blocked on peer-key rotation and saturation.",
                    f"M8-05 remains blocked on peer-key rotation and saturation. {phrase}.",
                )
                self.assertTrue(CHECK.withdrawn_claim_issues(changed, HARNESS))

    def test_cluster_label_cannot_relabel_path_loss_or_claim_two_segment_saturation(self):
        changed = HARNESS.replace(
            "peer-path loss, owner-key withdrawal, request direction near credit",
            "peer-key rotation and both forwarding segments saturated",
        )
        issues = CHECK.withdrawn_claim_issues(TASKS, changed)
        self.assertEqual(len(issues), 2, issues)
        self.assertTrue(any("display label" in issue for issue in issues))

    def test_live_source_table_and_labels_are_scoped(self):
        guard = (ROOT / "scripts" / "acp-guard-deletion.py").read_text(encoding="utf-8")
        acp = (ROOT / "docs" / "acp.md").read_text(encoding="utf-8")
        tasks = (ROOT / "docs" / "tasks.md").read_text(encoding="utf-8")
        harness = (ROOT / "scripts" / "m8-harness-verify.sh").read_text(encoding="utf-8")
        self.assertEqual(CHECK.registry_issues(guard, acp), [])
        self.assertEqual(CHECK.withdrawn_claim_issues(tasks, harness), [])

    def test_c23_document_records_both_early_180510_observations(self):
        acp = (ROOT / "docs" / "acp.md").read_text(encoding="utf-8")
        start = acp.index("**The `180,510` reading is recurring, but it is not a stable second mode.**")
        end = acp.index("**Read every interval on this page as the observed spread", start)
        section = acp[start:end]
        self.assertIn("nine-run `e40a33a` series", section)
        self.assertIn("fourteen-run `85941c9` series", section)
        self.assertIn("`180,844`", section)
        self.assertIn("`180,527`", section)
        self.assertIn("exceed half of its 196,608-byte credit", section)


if __name__ == "__main__":
    unittest.main()
