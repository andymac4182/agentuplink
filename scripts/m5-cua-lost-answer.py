#!/usr/bin/env python3
"""One synthetic guest click between two cluster snapshots, with no retry."""

import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import time

spec = importlib.util.spec_from_file_location("demo", Path(__file__).with_name("m5-cua-demo.py"))
demo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(demo)

RUN_ID = re.compile(r"[0-9a-f]{12}\Z")
OPERATIONS = ("acquire_input_lease", "capture", "click", "capture", "release_input_lease")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def normal_state(out):
    states = [json.loads((out / f"fixture-state-{phase}.json").read_text())
              for phase in ("before", "after-first", "after")]
    counts = [item["clicks"] for item in states]
    require(all(type(count) is int and count >= 0 for count in counts)
            and counts == [counts[0], counts[0] + 1, counts[0] + 2],
            "both normal exchanges must click exactly once")
    for phase, state in zip(("first", "second"), states[1:]):
        evidence = json.loads((out / f"consumer-{phase}" / "consumer.json").read_text())
        require(state["title"] == "agentuplink-cua-fixture"
                and state["text"] == "agentuplink-demo"
                and evidence.get("markers_match_fixture") is True
                and evidence.get("button_click") == "ok"
                and evidence.get("release") == "answered_locally",
                "normal guest exchanges are incomplete")
    return states[-1]


def checkpoint(directory, phase, run_id, timeout=15):
    """Publish an entire request once, then wait for this run's reply."""
    require(RUN_ID.fullmatch(run_id) is not None, "invalid fixture run id")
    request = directory / f"lost-{phase}.request"
    ready = directory / f"lost-{phase}.ready"
    expected = (run_id + "\n").encode("ascii")
    require(not os.path.lexists(ready), "stale checkpoint acknowledgement")
    with tempfile.NamedTemporaryFile(dir=directory) as tmp:
        tmp.write(expected)
        tmp.flush()
        os.link(tmp.name, request)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            fd = os.open(ready, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            time.sleep(0.025)
            continue
        try:
            require(stat.S_ISREG(os.fstat(fd).st_mode)
                    and os.read(fd, len(expected) + 1) == expected,
                    "checkpoint acknowledgement does not match this run")
        finally:
            os.close(fd)
        return
    raise TimeoutError(f"no {phase} checkpoint acknowledgement")


def checked_call(consumer, operation, outcome, params=None):
    response = consumer.call(operation, params)
    record = consumer.log[-1]
    require(record["curl_exit"] == 0 and record["http_version"] == "2"
            and record["http_status"] == "200"
            and response.get("version") == "computer.v1"
            and response.get("operation") == operation
            and response.get("outcome") == outcome, f"unexpected {operation} response")
    return response


def capture(consumer, state):
    response = checked_call(consumer, "capture", "ok")
    found = demo.markers(response["_png"], state)
    identity = response["result"]["capture"]
    require(type(identity) is int and 0 < identity < 2**64
            and demo.markers_match(found, state)
            and found["png_width"] == state["screen"]["width"]
            and found["png_height"] == state["screen"]["height"],
            "fresh capture must match the dedicated guest fixture")
    return identity


def button_centre(state):
    button = state["button"]
    params = {}
    for axis, size in (("x", "width"), ("y", "height")):
        start, length = button[axis], button[size]
        require(type(start) is int and type(length) is int and start >= 0 and length > 0
                and start + length <= state["screen"][size], "invalid guest button geometry")
        params[axis] = start + length // 2
    return params


def lost_answer_flow(args, consumer):
    require(RUN_ID.fullmatch(args.run_id) is not None, "invalid fixture run id")
    for phase in ("before", "after"):
        for kind in ("request", "ready"):
            require(not os.path.lexists(args.cluster_dir / f"lost-{phase}.{kind}"),
                    "stale checkpoint file")
    state = normal_state(args.fixture)
    button = button_centre(state)
    lease = checked_call(consumer, "acquire_input_lease", "answered_locally")["result"]
    require(lease.get("held") is True and demo.valid_lease_id(lease.get("lease")),
            "missing fresh input lease")
    identity = capture(consumer, state)
    checkpoint(args.cluster_dir, "before", args.run_id)
    # Exactly one service request may occur between the two relay snapshots.
    answer = checked_call(consumer, "click", "unknown", {"capture": identity, **button})
    checkpoint(args.cluster_dir, "after", args.run_id)
    error = answer.get("error") or {}
    require(error.get("code") == "unknown_transport_lost"
            and error.get("retryable") is False and "result" not in answer,
            "expected a non-retryable unknown click with no result")
    require(capture(consumer, state) != identity, "recovery must return a fresh capture")
    released = checked_call(consumer, "release_input_lease", "answered_locally")
    require(released["result"].get("held") is False, "input lease is still held")
    require(tuple(event["operation"] for event in consumer.log) == OPERATIONS,
            "unexpected operation sequence")
    # Exclude images, target and lease identities, coordinates and typed text.
    demo.write_json_new(args.out / "consumer.json", {
        "schema": "agentuplink.m5-cua-lost-answer.v1",
        "run_id": args.run_id,
        "operations": list(OPERATIONS),
        "outcome": answer["outcome"],
        "code": error["code"],
        "retryable": error["retryable"],
        "fresh_capture": True,
        "lease_released": True,
    })
    return 0


def verify(fixture, run_id, backend, after):
    require(RUN_ID.fullmatch(run_id) is not None, "invalid fixture run id")
    before = normal_state(fixture)
    require(type(after["clicks"]) is int and after["clicks"] == before["clicks"] + 1
            and after["text"] == before["text"] and after["title"] == before["title"],
            "guest must record one additional click and unchanged text")
    require(backend.get("nonce") == run_id
            and re.fullmatch("[0-9a-f]{32}", backend.get("run_id", ""))
            and type(backend.get("armed_click_dispatches")) is int
            and backend["armed_click_dispatches"] == 1
            and type(backend.get("replies_dropped")) is int and backend["replies_dropped"] == 1
            and backend.get("backend_succeeded") is True,
            "guest must drop exactly one successful answer for this run")
    report = json.loads((fixture / "lost-answer" / "consumer.json").read_text())
    require(report.get("schema") == "agentuplink.m5-cua-lost-answer.v1"
            and report.get("run_id") == run_id and report.get("operations") == list(OPERATIONS)
            and report.get("outcome") == "unknown" and report.get("retryable") is False
            and report.get("code") == "unknown_transport_lost"
            and report.get("fresh_capture") is True and report.get("lease_released") is True,
            "consumer did not prove unknown outcome and read-only recovery")
    return {"ok": True, "run_id": run_id, "click_delta": 1, "text_unchanged": True,
            "dispatches": 1, "dropped_replies": 1, "outcome": report["outcome"],
            "retryable": False, "fresh_capture": True, "lease_released": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    prepare = sub.add_parser("prepare")
    prepare.add_argument("--fixture", type=Path, required=True)
    run = sub.add_parser("run")
    run.add_argument("--fixture", type=Path, required=True)
    run.add_argument("--cluster-dir", type=Path, required=True)
    for name in ("--consumer-port", "--device", "--service", "--ca", "--token-file", "--run-id"):
        run.add_argument(name, required=True)
    run.set_defaults(consumer_host="localhost")
    check = sub.add_parser("verify")
    for name in ("--fixture", "--backend", "--after"):
        check.add_argument(name, type=Path, required=True)
    check.add_argument("--run-id", required=True)
    args = parser.parse_args()
    if args.action == "prepare":
        normal_state(args.fixture)
    elif args.action == "run":
        args.out = args.fixture / "lost-answer"
        args.out.mkdir(mode=0o700)
        return demo.cmd_consumer_flow(args, lost_answer_flow)
    else:
        report = verify(args.fixture, args.run_id, json.loads(args.backend.read_text()),
                        json.loads(args.after.read_text()))
        print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
