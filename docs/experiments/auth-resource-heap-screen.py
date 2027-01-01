#!/usr/bin/env python3
"""Screen ready, open and drained heap and stack on authenticated fixtures."""

import argparse
import asyncio
import contextlib
import importlib.util
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", type=Path)
    parser.add_argument("base", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    os.environ["TOKIO_WORKER_THREADS"] = "1"
    spec = importlib.util.spec_from_file_location("auth_profile", args.profile)
    profile = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(profile)
    for streams, size, order in (
        (32, 16384, ("base", "candidate")),
        (64, 1024, ("candidate", "base")),
    ):
        workload = SimpleNamespace(
            streams=streams, size=size, rounds=16, stack_details=True,
            skip_ready_memory=False, timing_only=False, after_close=True,
        )
        for arm in order:
            binaries = getattr(args, arm).resolve()
            with contextlib.redirect_stdout(sys.stderr):
                with profile.echo.fixture(binaries, 4 * 1024**2) as stack:
                    result = asyncio.run(profile.run(stack, workload, measure_counters=False))
            if result["count"] != streams * workload.rounds:
                raise ValueError("unexpected verified exchange count")
            print(json.dumps({"build": arm, **result}), flush=True)


if __name__ == "__main__":
    main()
