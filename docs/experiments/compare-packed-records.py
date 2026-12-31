"""Measure AES-256-GCM instruction cost at constant logical payload volume."""
import argparse
import csv
import os
from pathlib import Path
import signal
import sys


def deadline(*_):
    raise TimeoutError("in-memory record screen reached its 15-second bound")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    if sys.platform != "darwin":
        parser.error("requires macOS libproc")

    fixture = args.fixture.resolve()
    sys.path.insert(0, str(fixture / "scripts"))
    from record_cost import libproc, sample

    os.environ["AGENTUPLINK_RECORD_BACKEND"] = "aws-lc"
    os.environ["AGENTUPLINK_RECORD_PROBE"] = str(args.binary.resolve())
    wrapper = fixture / "scripts" / "record-cost-probes" / "unbuffered-borrowed"
    counters = libproc()
    cases = ((1024, 4096, (1, 4, 16)), (16384, 1024, (1, 2, 4)))
    fields = ("pair", "logical_bytes", "packed", "verified_groups",
              "logical_payloads", "suite", "instructions")
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(fields)
    signal.signal(signal.SIGALRM, deadline)
    signal.alarm(15)
    try:
        for pair in range(1, 5):
            direction = 1 if pair % 2 else -1
            for size, logical_count, groups in cases[::direction]:
                ordered = groups[::direction]
                if pair > 2:
                    ordered = ordered[1:] + ordered[:1]
                for packed in ordered:
                    count = logical_count // packed
                    result = sample(counters, wrapper, size * packed, count)
                    if result["suite"] != "TLS13_AES_256_GCM_SHA384":
                        raise RuntimeError("record probe selected an unexpected suite")
                    writer.writerow((pair, size, packed, count, logical_count,
                                     result["suite"], result["instructions"]))
                sys.stdout.flush()
    finally:
        signal.alarm(0)


if __name__ == "__main__":
    main()
