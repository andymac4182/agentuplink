#!/usr/bin/env python3
"""Check the small set of current ACP evidence claims that can drift offline.

This reads the ACP guard registry, its current source-count table, the current
M8 roll-up, and the labels attached to the two ACP cluster gates. It does not
run a guard deletion, a harness gate, Cargo, or a network request.
"""

from __future__ import annotations

import argparse
import ast
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
GUARD = REPO / "scripts" / "acp-guard-deletion.py"
ACP = REPO / "docs" / "acp.md"
TASKS = REPO / "docs" / "tasks.md"
HARNESS = REPO / "scripts" / "m8-harness-verify.sh"

REGISTRY_HEADING = "#### Current guard case registry (source counts only)"
TASK_MARKER = "<!-- m8-guard-case-counts: "
CHECKED_SUITES = ("m8c3", "m8c3-relay")


def _named_assignments(tree: ast.Module) -> dict[str, ast.expr]:
    assignments: dict[str, ast.expr] = {}
    for node in tree.body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            assignments[node.target.id] = node.value
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    assignments[target.id] = node.value
    return assignments


def guard_case_counts(source: str) -> dict[str, int]:
    """Read suite case-list sizes from the guard script's literal registries."""
    tree = ast.parse(source, filename="acp-guard-deletion.py")
    assignments = _named_assignments(tree)
    suites = assignments.get("SUITES")
    if not isinstance(suites, (ast.List, ast.Tuple)):
        raise ValueError("acp-guard-deletion.py SUITES must remain a literal list")

    counts: dict[str, int] = {}
    for entry in suites.elts:
        if not isinstance(entry, ast.Call) or not isinstance(entry.func, ast.Name):
            raise ValueError("ACP suite registry contains a non-literal Suite entry")
        if entry.func.id != "Suite" or len(entry.args) < 4:
            raise ValueError("ACP suite registry entry must name its cases positionally")
        try:
            suite_name = ast.literal_eval(entry.args[0])
        except (ValueError, TypeError) as exc:
            raise ValueError("ACP suite name must be a literal string") from exc
        case_ref = entry.args[3]
        if not isinstance(case_ref, ast.Name):
            raise ValueError(f"{suite_name} case registry must be a named literal list")
        cases = assignments.get(case_ref.id)
        if not isinstance(cases, (ast.List, ast.Tuple)):
            raise ValueError(f"{suite_name} case registry {case_ref.id} must be a literal list")
        counts[suite_name] = len(cases.elts)
    return counts


def _registry_table(doc: str) -> dict[str, int]:
    if doc.count(REGISTRY_HEADING) != 1:
        raise ValueError("docs/acp.md must have one current guard registry table")
    section_lines = []
    for line in doc.split(REGISTRY_HEADING, 1)[1].splitlines():
        if line.startswith("#"):
            break
        section_lines.append(line)

    counts: dict[str, int] = {}
    for line in section_lines:
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.split("|")[1:-1]]
        if len(cells) != 2 or not (cells[0].startswith("`") and cells[0].endswith("`")):
            continue
        suite = cells[0][1:-1]
        if not suite.startswith("m8c"):
            continue
        if not cells[1].isdigit():
            raise ValueError(f"docs/acp.md count for {suite} is not an integer")
        if suite in counts:
            raise ValueError(f"docs/acp.md repeats a count for {suite}")
        counts[suite] = int(cells[1])
    return counts


def task_registry_counts(tasks: str) -> dict[str, int]:
    """Read the machine-checkable current registry field from the M8-02 row."""
    rows = [line for line in tasks.splitlines() if line.startswith("| M8-02 |")]
    if len(rows) != 1:
        raise ValueError("docs/tasks.md must contain exactly one M8-02 row")
    row = rows[0]
    starts = [index for index in range(len(row)) if row.startswith(TASK_MARKER, index)]
    if len(starts) != 1:
        raise ValueError(
            "M8-02 needs one <!-- m8-guard-case-counts: m8c3=N,m8c3-relay=N --> field"
        )
    start = starts[0] + len(TASK_MARKER)
    end = row.find(" -->", start)
    if end < 0:
        raise ValueError("M8-02 guard case count field is missing its closing -->")
    value = row[start:end]

    counts: dict[str, int] = {}
    for item in value.split(","):
        suite, separator, number = item.strip().partition("=")
        if not separator or not suite or not number.isdigit():
            raise ValueError("M8-02 guard case count field must contain suite=integer pairs")
        if suite in counts:
            raise ValueError(f"M8-02 guard case count field repeats {suite}")
        counts[suite] = int(number)
    return counts


def registry_issues(guard: str, acp: str, tasks: str | None = None) -> list[str]:
    try:
        source_counts = guard_case_counts(guard)
        doc_counts = _registry_table(acp)
        task_counts = task_registry_counts(tasks) if tasks is not None else None
    except (SyntaxError, ValueError) as exc:
        return [str(exc)]

    issues = []
    for suite in CHECKED_SUITES:
        actual = source_counts.get(suite)
        if actual is None:
            issues.append(f"guard registry no longer contains {suite}")
            continue
        if doc_counts.get(suite) != actual:
            issues.append(
                f"docs/acp.md {suite} source count is {doc_counts.get(suite)!r}; registry has {actual}"
            )
        if task_counts is not None and task_counts.get(suite) != actual:
            issues.append(
                f"docs/tasks.md M8-02 {suite} source count is {task_counts.get(suite)!r}; registry has {actual}"
            )
    return issues


def current_m8_rollup(tasks: str) -> str:
    rows = [line for line in tasks.splitlines() if line.startswith("| M8 / ACP |")]
    if len(rows) != 1:
        raise ValueError("docs/tasks.md must contain exactly one M8 / ACP row")
    rollups = [
        paragraph.strip()
        for paragraph in rows[0].split("<br><br>")
        if paragraph.strip().startswith("**Roll-up after ")
    ]
    if not rollups:
        raise ValueError("M8 / ACP row has no explicit current roll-up")
    return rollups[-1]


def cluster_gate_label(harness: str, command: str) -> str:
    lines = harness.splitlines()
    matches = []
    for index, line in enumerate(lines):
        if not line.startswith('gate "'):
            continue
        closing = line.rfind('" \\')
        if closing < 0:
            continue
        invocation = "\n".join(lines[index + 1:index + 6])
        if command in invocation:
            matches.append(line[len('gate "'):closing])
    if len(matches) != 1:
        raise ValueError(f"expected one display label for {command}, found {len(matches)}")
    return matches[0]


def withdrawn_claim_issues(tasks: str, harness: str) -> list[str]:
    try:
        rollup = current_m8_rollup(tasks).lower()
        cluster_label = cluster_gate_label(harness, "verify-m8-acp-cluster").lower()
    except ValueError as exc:
        return [str(exc)]

    issues = []
    if "both forwarding segments saturated concurrently" in rollup:
        issues.append("current M8 roll-up repeats the withdrawn concurrent-saturation claim")
    for sentence in rollup.split(". "):
        if "verify-m8-acp-cluster" in sentence and "peer-key rotation" in sentence:
            issues.append("current M8 roll-up attributes peer-key rotation to the cluster gate")
            break

    if "both forwarding segments saturated" in cluster_label:
        issues.append("verify-m8-acp-cluster display label claims both segments saturated")
    if "peer-key rotation" in cluster_label:
        issues.append("verify-m8-acp-cluster display label calls its peer-path case key rotation")
    return issues


def repository_issues() -> list[str]:
    guard = GUARD.read_text(encoding="utf-8")
    acp = ACP.read_text(encoding="utf-8")
    tasks = TASKS.read_text(encoding="utf-8")
    harness = HARNESS.read_text(encoding="utf-8")
    return registry_issues(guard, acp, tasks) + withdrawn_claim_issues(tasks, harness)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    issues = repository_issues()
    if issues:
        for issue in issues:
            print(f"m8-evidence-check: FAIL: {issue}")
        return 1
    print("m8-evidence-check: current registry and scoped claims agree")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
