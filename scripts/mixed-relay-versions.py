#!/usr/bin/env python3
"""Run the local mixed tunnel-relay version acceptance fixture.

The caller supplies already-built `tunnel-relay` binaries from the prior and
candidate source commits, plus the already-built `relay_groups` harness and
`tunnel-authority` helper. This script never builds, starts Docker, or contacts
an external service. The harness creates one disposable loopback Redis and a
three-relay mTLS cluster, then checks default/off, maintenance and
authorization Redis lanes over an admitted and a catalog-denied operation.

Example (replace the binary paths and SHA-256 values with the local artifacts):

  python3 -I -B scripts/mixed-relay-versions.py \\
    --harness-bin target/release/examples/relay_groups \\
    --authority-bin target/release/tunnel-authority \\
    --prior-relay /tmp/prior/tunnel-relay \\
    --prior-commit 1b1c6975bbc033f16440bd6552bf8f170c7e2607 \\
    --prior-sha256 <64-hex-sha256> \\
    --candidate-relay /tmp/candidate/tunnel-relay \\
    --candidate-commit 0e96d6190fa24db961583f4b53ab3154465c9cfd \\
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
PRIOR_COMMIT = "1b1c6975bbc033f16440bd6552bf8f170c7e2607"
CANDIDATE_COMMIT = "0e96d6190fa24db961583f4b53ab3154465c9cfd"
COMMIT = re.compile(r"^[0-9a-f]{40}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
EXPECTED_LANES = (
    "default_before_roll",
    "default_mixed_versions",
    "maintenance",
    "authorization",
    "returned_to_default_off",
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
    if prior != PRIOR_COMMIT or candidate != CANDIDATE_COMMIT:
        raise ValueError("source pins must match this acceptance's prior and candidate commits")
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
        "6",
        "--rps",
        "3",
        "--seconds",
        "8",
        "--between",
        "0",
        "--placement",
        "fixed",
        "--stop",
        "roll",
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


def acceptance_event(stdout: str, event: str) -> dict[str, Any]:
    for line in stdout.splitlines():
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if record.get("event") == event and isinstance(record.get("facts"), dict):
            return record["facts"]
    raise ValueError(f"relay_groups did not emit the {event} acceptance event")


def validate_acceptance(stdout: str) -> dict[str, Any]:
    evidence = acceptance_event(stdout, "mixed_version_acceptance")
    lanes = evidence.get("lanes")
    if not evidence.get("same_disposable_redis"):
        raise ValueError("acceptance did not confirm one shared disposable Redis")
    if (
        evidence.get("prior_relays") != 2
        or evidence.get("candidate_relays") != 1
        or evidence.get("relays") != 3
    ):
        raise ValueError("acceptance did not keep two prior relays and one candidate active")
    if not evidence.get("return_to_off_confirmed_for_every_relay"):
        raise ValueError("acceptance did not confirm every relay returned to Redis off")
    if not isinstance(lanes, list):
        raise ValueError("acceptance did not report lane evidence")
    by_phase = {item.get("phase"): item for item in lanes if isinstance(item, dict)}
    if tuple(by_phase) != EXPECTED_LANES:
        raise ValueError(f"lane order differs from {EXPECTED_LANES!r}: {tuple(by_phase)!r}")
    for phase in EXPECTED_LANES:
        probe = by_phase[phase]
        if probe.get("cross_relay") is not True:
            raise ValueError(f"{phase} did not route across relays")
        if phase == "default_before_roll":
            if probe.get("cross_version") is not False:
                raise ValueError("the prior-version baseline was not isolated")
        elif probe.get("cross_version") is not True:
            raise ValueError(f"{phase} did not route across relay versions")
        if probe.get("denied_status") not in (403, 404):
            raise ValueError(f"{phase} did not deny the ungranted operation")
    teardown = acceptance_event(stdout, "mixed_version_teardown")
    if teardown.get("relay_children_reaped") != 3:
        raise ValueError("relay process teardown was incomplete")
    if teardown.get("authority_reaped") is not True or teardown.get("disposable_redis_reaped") is not True:
        raise ValueError("authority or disposable Redis remained after teardown")
    return evidence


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
        evidence = validate_acceptance(stdout)
        print(
            json.dumps(
                {
                    "result": "passed",
                    "pins": pins,
                    "acceptance": evidence,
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
