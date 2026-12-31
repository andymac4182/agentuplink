#!/usr/bin/env python3
"""Run the local mixed tunnel-relay version acceptance fixture.

The caller supplies already-built `tunnel-relay` binaries from the prior and
candidate source commits, plus the already-built `relay_groups` harness and
`tunnel-authority` helper. This script never builds, starts Docker, or contacts
an external service. The harness creates one disposable loopback Redis and a
three-relay mTLS cluster. Six load-balanced exits carry continuous calls.
One additional fixed exit per relay checks traffic in both directions.
Only candidates switch to maintenance and authorization and return to
default off. Prior relays retain their original settings through rollback.
Build both relays with tunnel-relay/rolling-update and the fleet harness
with the matching relay and exit-node features. The 20-second departure
window lets exits move before the restart and preserves the membership fence.
The relay SHA-256 values must come from the named locked builds. Local
ancestry and binary identity checks cannot establish build provenance.

Example (replace the binary paths and SHA-256 values with the local artifacts):

  python3 -I -B scripts/mixed-relay-versions.py \\
    --harness-bin target/release/examples/relay_groups \\
    --authority-bin target/release/tunnel-authority \\
    --prior-relay /tmp/prior/tunnel-relay \\
    --prior-commit 1b1c6975bbc033f16440bd6552bf8f170c7e2607 \\
    --prior-sha256 <64-hex-sha256> \\
    --candidate-relay /tmp/candidate/tunnel-relay \\
    --candidate-commit "$(git rev-parse HEAD)" \\
    --candidate-sha256 <64-hex-sha256>
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
COMMIT = re.compile(r"^[0-9a-f]{40}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
EXPECTED_LANES = (
    ("default_before_roll", "prior_to_prior"),
    *((phase, route)
      for phase in ("default_mixed_versions", "maintenance", "authorization", "returned_to_default_off")
      for route in ("prior_to_candidate", "candidate_to_prior")),
    ("prior_after_rollback", "prior_to_prior"),
)


def commit_pin(value: str) -> str:
    if not COMMIT.fullmatch(value):
        raise argparse.ArgumentTypeError("commit pin must be a full 40-character lowercase SHA")
    return value


def sha256_pin(value: str) -> str:
    if not SHA256.fullmatch(value):
        raise argparse.ArgumentTypeError("binary pin must be a full 64-character lowercase SHA-256")
    return value


def executable(path: Path, label: str) -> Path:
    resolved = path.expanduser().resolve(strict=True)
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        raise ValueError(f"{label} is not an executable file: {resolved}")
    return resolved


def digest(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1 << 20), b""):
            hasher.update(block)
    return hasher.hexdigest()


def verify_relay_hashes(
    prior: Path, candidate: Path, prior_expected: str, candidate_expected: str
) -> tuple[str, str]:
    prior_digest = digest(prior)
    candidate_digest = digest(candidate)
    if prior_digest != prior_expected:
        raise ValueError(f"prior relay SHA-256 mismatch: got {prior_digest}")
    if candidate_digest != candidate_expected:
        raise ValueError(f"candidate relay SHA-256 mismatch: got {candidate_digest}")
    if prior_digest == candidate_digest:
        raise ValueError("prior and candidate tunnel-relay file hashes must differ")
    return prior_digest, candidate_digest


def check_commit_revisions(prior: str, candidate: str) -> None:
    if not COMMIT.fullmatch(prior) or not COMMIT.fullmatch(candidate):
        raise ValueError("expected two full source commits")
    if prior == candidate:
        raise ValueError("prior and candidate source pins must differ")
    for revision in (prior, candidate):
        result = subprocess.run(
            ["git", "-C", str(ROOT), "cat-file", "-e", f"{revision}^{{commit}}"],
            check=False,
            capture_output=True,
            text=True,
        )
        if result.returncode:
            raise ValueError(f"source pin is not available in this checkout: {revision}")
    ancestry = subprocess.run(
        ["git", "-C", str(ROOT), "merge-base", "--is-ancestor", prior, candidate],
        check=False,
        capture_output=True,
        text=True,
    )
    if ancestry.returncode:
        raise ValueError("candidate source pin must descend from the prior source pin")


def verify_binaries(options: argparse.Namespace) -> dict[str, Any]:
    prior = executable(options.prior_relay, "prior tunnel-relay")
    candidate = executable(options.candidate_relay, "candidate tunnel-relay")
    authority = executable(options.authority_bin, "tunnel-authority")
    harness = executable(options.harness_bin, "relay_groups harness")
    prior_digest, candidate_digest = verify_relay_hashes(
        prior,
        candidate,
        options.prior_sha256,
        options.candidate_sha256,
    )
    check_commit_revisions(options.prior_commit, options.candidate_commit)
    return {
        "prior": {"path": str(prior), "commit": options.prior_commit, "sha256": prior_digest},
        "candidate": {
            "path": str(candidate),
            "commit": options.candidate_commit,
            "sha256": candidate_digest,
        },
        "authority": str(authority),
        "harness": str(harness),
    }


def stage_binary_set(directory: Path, relay: Path, authority: Path) -> None:
    directory.mkdir(mode=0o700, parents=True)
    (directory / "tunnel-relay").symlink_to(relay)
    (directory / "tunnel-authority").symlink_to(authority)


def command_for(pins: dict[str, Any], work: Path) -> list[str]:
    prior_dir = work / "prior"
    candidate_dir = work / "candidate"
    stage_binary_set(prior_dir, Path(pins["prior"]["path"]), Path(pins["authority"]))
    stage_binary_set(candidate_dir, Path(pins["candidate"]["path"]), Path(pins["authority"]))
    return [
        pins["harness"],
        "--groups",
        "1",
        "--relays",
        "3",
        "--exits",
        "9",
        "--rps",
        "3",
        "--seconds",
        "8",
        "--between",
        "0",
        "--placement",
        "same",
        "--stop",
        "roll",
        "--cluster-settings",
        "leave_seconds = 20",
        "--roll-count",
        "1",
        "--mixed-version-acceptance",
        "true",
        "--first-binaries",
        str(prior_dir),
        "--binaries",
        str(candidate_dir),
        "--directory",
        str(work / "fixture"),
        "--samples",
        str(work / "samples.jsonl"),
        "--witness",
        str(work / "witness.jsonl"),
    ]


def acceptance_records(stdout: str) -> tuple[dict[str, Any], dict[str, Any]]:
    required = ("mixed_version_acceptance", "mixed_version_teardown")
    events = []
    for line in stdout.splitlines():
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(record, dict) and record.get("event") in required:
            events.append(record)
    if tuple(r["event"] for r in events) != required or not all(
        isinstance(r.get("facts"), dict) for r in events
    ):
        raise ValueError("expected one acceptance and one teardown event in order")
    evidence, teardown = (event["facts"] for event in events)
    validate_acceptance_facts(evidence, teardown)
    return evidence, teardown


def validate_acceptance_facts(evidence: dict[str, Any], teardown: dict[str, Any]) -> None:
    if not isinstance(evidence, dict) or not isinstance(teardown, dict):
        raise ValueError("mixed relay acceptance and teardown records are required")
    if evidence.get("same_disposable_redis") is not True:
        raise ValueError("acceptance did not confirm one shared disposable Redis")
    expected_counts = {
        "relays": 3, "prior_relays": 2, "candidate_relays": 1,
        "prior_relays_after_rollback": 3,
        "admitted_receipts": len(EXPECTED_LANES), "denied_receipts": 0,
    }
    for name, expected in expected_counts.items():
        if type(evidence.get(name)) is not int or evidence[name] != expected:
            raise ValueError(f"incorrect {name}, expected {expected}")
    expected_mode_checks = [
        {"mode": mode, "relays": list(range(evidence["candidate_relays"]))}
        for mode in ("maintenance", "authorization", "off")
    ]
    mode_checks = evidence.get("managed_mode_checks")
    if (mode_checks != expected_mode_checks or
            any(type(i) is not int for check in mode_checks for i in check["relays"])):
        raise ValueError("managed Redis modes were not confirmed on candidate relays in order")
    traffic = evidence.get("answered_per_traffic_exit")
    if (not isinstance(traffic, list) or len(traffic) != 6
            or any(type(count) is not int or count <= 0 for count in traffic)):
        raise ValueError("expected answered traffic on all six load-balanced exits")
    if evidence.get("return_to_off_confirmed_for_every_relay") is not True:
        raise ValueError("acceptance did not confirm every relay returned to Redis off")
    lanes = evidence.get("lanes")
    if (not isinstance(lanes, list) or not all(isinstance(item, dict) for item in lanes)
            or tuple((item.get("phase"), item.get("route")) for item in lanes) != EXPECTED_LANES):
        raise ValueError("mixed relay lane order or routing directions differ")
    for probe in lanes:
        phase, route = probe["phase"], probe["route"]
        ingress, owner, device = (probe.get(k) for k in ("ingress_relay", "owner_relay", "exit"))
        if (any(type(i) is not int or i not in range(3) for i in (ingress, owner))
                or ingress == owner or type(device) is not int or device != 6 + owner):
            raise ValueError(f"{phase} did not route a real fixture exit across two relays")
        # The rolling harness replaces exactly the first relay.
        if ((route == "candidate_to_prior" and ingress != 0)
                or (route == "prior_to_candidate" and owner != 0)):
            raise ValueError(f"{phase} did not cross the named version boundary")
        if type(probe.get("denied_status")) is not int or probe["denied_status"] not in (403, 404):
            raise ValueError(f"{phase} did not deny the ungranted operation")
    if (type(teardown.get("relay_children_reaped")) is not int
            or teardown["relay_children_reaped"] != 3
            or teardown.get("authority_reaped") is not True
            or teardown.get("disposable_redis_reaped") is not True):
        raise ValueError("fixture teardown was incomplete")


def validate_report(report: dict[str, Any], candidate: str, previous: str) -> None:
    """Recheck both version identities and the actual observations at promotion time."""
    if not isinstance(report, dict) or report.get("result") != "passed":
        raise ValueError("expected a passing mixed relay report")
    pins = report.get("pins")
    if not isinstance(pins, dict) or set(pins) != {"prior", "candidate", "authority", "harness"}:
        raise ValueError("mixed relay report is missing binary identities")
    for role, pin in pins.items():
        if (not isinstance(pin, dict) or not isinstance(pin.get("sha256"), str)
                or not SHA256.fullmatch(pin["sha256"])):
            raise ValueError(f"invalid mixed relay {role} binary digest")
    if (pins["prior"].get("commit") != previous or pins["candidate"].get("commit") != candidate
            or pins["prior"]["sha256"] == pins["candidate"]["sha256"] or candidate == previous):
        raise ValueError("mixed relay report needs distinct binaries at the exact prior and candidate commits")
    validate_acceptance_facts(report.get("acceptance"), report.get("teardown"))


def stop_process_group(process: subprocess.Popen[str]) -> None:
    if process.poll() is not None:
        return
    if os.name == "posix":
        os.killpg(process.pid, signal.SIGTERM)
    else:
        process.terminate()
    try:
        process.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        if os.name == "posix":
            os.killpg(process.pid, signal.SIGKILL)
        else:
            process.kill()
        process.communicate(timeout=5)


def run(options: argparse.Namespace) -> int:
    pins = verify_binaries(options)
    with tempfile.TemporaryDirectory(prefix="agent-uplink-mixed-relay-") as temporary:
        work = Path(temporary)
        build_pins = {
            name: {key: pins[name][key] for key in ("commit", "sha256")}
            for name in ("prior", "candidate")
        }
        for tool in ("authority", "harness"):
            build_pins[tool] = {"sha256": digest(Path(pins[tool]))}
        command = command_for(pins, work)
        process = subprocess.Popen(
            command,
            cwd=ROOT,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=(os.name == "posix"),
        )
        try:
            stdout, stderr = process.communicate(timeout=options.timeout_seconds)
        except KeyboardInterrupt:
            stop_process_group(process)
            raise
        except subprocess.TimeoutExpired as error:
            stop_process_group(process)
            raise RuntimeError(
                f"relay_groups exceeded {options.timeout_seconds} seconds"
            ) from error
        if process.returncode:
            if stdout:
                sys.stderr.write(stdout)
            if stderr:
                sys.stderr.write(stderr)
            raise RuntimeError(f"relay_groups exited with status {process.returncode}")
        evidence, teardown = acceptance_records(stdout)
        for item, pin in build_pins.items():
            binary = pins[item]["path"] if item in ("prior", "candidate") else pins[item]
            if digest(Path(binary)) != pin["sha256"]:
                raise ValueError(f"{item} binary changed during the acceptance")
        print(
            json.dumps(
                {
                    "result": "passed",
                    "pins": build_pins,
                    "acceptance": evidence,
                    "teardown": teardown,
                },
                sort_keys=True,
            )
        )
    return 0


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    result.add_argument("--harness-bin", required=True, type=Path)
    result.add_argument("--authority-bin", required=True, type=Path)
    result.add_argument("--prior-relay", required=True, type=Path)
    result.add_argument("--prior-commit", required=True, type=commit_pin)
    result.add_argument("--prior-sha256", required=True, type=sha256_pin)
    result.add_argument("--candidate-relay", required=True, type=Path)
    result.add_argument("--candidate-commit", required=True, type=commit_pin)
    result.add_argument("--candidate-sha256", required=True, type=sha256_pin)
    result.add_argument("--timeout-seconds", type=int, default=900)
    return result


def main() -> int:
    options = parser().parse_args()
    if options.timeout_seconds < 1:
        parser().error("--timeout-seconds must be positive")
    try:
        return run(options)
    except (OSError, ValueError, RuntimeError) as error:
        print(f"mixed-relay-versions: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
