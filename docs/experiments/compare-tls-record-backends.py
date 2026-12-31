"""Compare the existing AES-256-GCM record backends on the same TLS fixture."""
import argparse
import csv
import os
from pathlib import Path
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("binary", type=Path)
    options = parser.parse_args()
    if sys.platform != "darwin":
        parser.error("requires macOS process counters")
    checkout = options.checkout.resolve()
    binary = options.binary.resolve()
    if not binary.is_file() or not os.access(binary, os.X_OK):
        parser.error("binary must be an executable record probe")
    sys.path.insert(0, str(checkout / "scripts"))
    from record_cost import libproc, sample

    wrapper = checkout / "scripts" / "record-cost-probes" / "unbuffered-borrowed"
    os.environ["AGENTUPLINK_RECORD_PROBE"] = str(binary)
    counters = libproc()
    suite = "TLS13_AES_256_GCM_SHA384"

    # Cross-implementation checks are excluded from the output matrix.
    for mode in ("ring-client", "ring-server"):
        os.environ["AGENTUPLINK_RECORD_BACKEND"] = mode
        for size in (1024, 16384):
            first = sample(counters, wrapper, size, 16)
            if first["suite"] != suite:
                raise RuntimeError(f"unexpected suite during {mode} interoperability check")
    writer = None
    for pair in range(1, 5):
        order = 1 if pair % 2 else -1
        for size in (1024, 16384)[::order]:
            for mode in ("aws-lc", "ring")[::order]:
                os.environ["AGENTUPLINK_RECORD_BACKEND"] = mode
                result = sample(counters, wrapper, size, 4096)
                if result["suite"] != suite:
                    raise RuntimeError(f"unexpected suite in {mode} measurement")
                row = dict(pair=pair, backend=mode, payload_bytes=size, count=4096, **result)
                if writer is None:
                    writer = csv.DictWriter(sys.stdout, fieldnames=row, lineterminator="\n")
                    writer.writeheader()
                writer.writerow(row)
            sys.stdout.flush()


if __name__ == "__main__":
    main()
