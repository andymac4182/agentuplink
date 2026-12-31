#!/usr/bin/env python3
"""Check the current ACP gate labels, registry and task summary offline."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import runpy
import shlex
import sys

REPO = Path(__file__).resolve().parents[1]
GUARD = REPO / "scripts" / "acp-guard-deletion.py"
ACP = REPO / "docs" / "acp.md"
TASKS = REPO / "docs" / "tasks.md"
HARNESS = REPO / "scripts" / "m8-harness-verify.sh"
REGISTRY_HEADING = "## Current ACP guard registry"


def registry():
    # Read the same Suite instances the harness uses. Its main() is guarded.
    path = sys.path.copy()
    try:
        return runpy.run_path(str(GUARD))["SUITES"]
    finally:
        sys.path[:] = path


def render_registry(suites):
    """Include case identities and crates so replacing a case also changes the table."""
    rows = [
        "| Suite | Registered cases | Crates | Case names (SHA-256 prefix) |",
        "| --- | ---: | --- | --- |",
    ]
    for suite in suites:
        names = sorted(case[0] for case in suite.cases)
        encoded = json.dumps(names, separators=(",", ":")).encode()
        digest = hashlib.sha256(encoded).hexdigest()[:16]
        crates = ", ".join(f"`{crate.name}`" for crate in suite.crates)
        rows.append(f"| `{suite.name}` | {len(names)} | {crates} | `{digest}` |")
    return "\n".join(rows)


def row(tasks, key):
    rows = [line for line in tasks.splitlines() if line.startswith(f"| {key} |")]
    if len(rows) != 1:
        raise ValueError(f"docs/tasks.md must contain exactly one {key} row")
    return rows[0]


def registry_issues(suites, acp, tasks):
    issues = []
    table = render_registry(suites)
    if acp.count(REGISTRY_HEADING) != 1:
        issues.append("docs/acp.md needs one current ACP guard registry")
    else:
        section = acp.split(REGISTRY_HEADING, 1)[1].split("\n## ", 1)[0]
        rows = "\n".join(line for line in section.splitlines() if line.startswith("|"))
        if rows != table:
            issues.append("docs/acp.md guard registry changed. Check --show-registry")
    counts = {suite.name: len(suite.cases) for suite in suites}
    bridge = row(tasks, "M8-02")
    for suite in ("m8c3", "m8c3-relay"):
        expected = f"`{suite}` has {counts.get(suite)} registered cases"
        if suite not in counts or bridge.count(expected) != 1:
            issues.append(f"M8-02 must record the current source count. Expected {expected}")
    return issues


def cluster_gate_label(harness):
    labels = []
    for line in harness.replace("\\\n", " ").splitlines():
        if line.startswith("gate "):
            parts = shlex.split(line, comments=True)
            if parts[-1] == "verify-m8-acp-cluster":
                labels.append(parts[1])
    if len(labels) != 1:
        raise ValueError("expected one verify-m8-acp-cluster label")
    return labels[0]


def withdrawn_claim_issues(tasks, harness):
    # M8-C18 applies to the current summary and cluster gate. The standalone
    # SIGHUP re-key gate and dated historical observations have distinct scope.
    rollup = row(tasks, "M8 / ACP")
    issues = []
    if "<br>" in rollup:
        issues.append("M8 needs one current summary. Keep old roll-ups in the history")
    for source, value in (("M8 roll-up", rollup), ("cluster display label", cluster_gate_label(harness))):
        value = re.sub(r"[*_`]", "", value.lower())
        if re.search(r"(both (?:forwarding segments|hops) (?:were |are )?saturated|saturat\w* (?:on |of )?both (?:forwarding segments|hops))", value):
            issues.append(f"{source} reasserts simultaneous saturation of both hops")
        if "peer-path loss" not in value or "owner re-key" not in value:
            issues.append(f"{source} must distinguish peer-path loss from the separate owner re-key")
        if "request direction" not in value or "90%" not in value:
            issues.append(f"{source} must name the request direction and its threshold")
    return issues


def repository_issues():
    tasks = TASKS.read_text(encoding="utf-8")
    try:
        return (
            registry_issues(registry(), ACP.read_text(encoding="utf-8"), tasks)
            + withdrawn_claim_issues(tasks, HARNESS.read_text(encoding="utf-8"))
        )
    except ValueError as error:
        return [str(error)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--show-registry", action="store_true", help="print the current source table")
    if parser.parse_args().show_registry:
        print(render_registry(registry()))
        return 0
    issues = repository_issues()
    if issues:
        for issue in issues:
            print(f"m8-evidence-check: FAIL: {issue}", file=sys.stderr)
        return 1
    print("m8-evidence-check: current registry and scoped claims agree")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
