"""Summarize live allocations rooted in the shared prepared script encoder."""
import importlib.util
from pathlib import Path
import json
import sys

spec = importlib.util.spec_from_file_location("summary", sys.argv[1])
summary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(summary)
root = Path(sys.argv[2])
for arm in ("base", "candidate"):
    directory = root / arm
    verified = [json.loads(line) for line in (directory / "capture.jsonl").read_text().splitlines()]
    expected = [(32, 16384, 16384, 1), (64, 1024, 32768, 1)]
    assert [(r["streams"], r["size"], r["count"], int(r["workers"])) for r in verified] == expected
    for streams, size, count, _ in expected:
        case = directory / f"{streams}x{size}"
        for phase in ("ready", "open"):
            all_rows = list(summary.scan(case / f"relay-{phase}.txt"))
            selected = [
                (count, size, frames) for count, size, frames in all_rows
                if any("BatchedConnection15prepared_script" in symbol for symbol in frames)
                and any("RawVecInner11finish_grow" in symbol for symbol in frames)
                and any(
                    "7Request4args" in symbol or "7Request7evalsha" in symbol
                    for symbol in frames
                )
            ]
            print(json.dumps({
                "arm": arm,
                "streams": streams,
                "payload_bytes": size,
                "verified_exchanges": count,
                "phase": phase,
                "tracked_live_bytes": sum(b for _, b, _ in all_rows),
                "selected_allocations": sum(n for n, _, _ in selected),
                "selected_bytes": sum(b for _, b, _ in selected),
            }))
