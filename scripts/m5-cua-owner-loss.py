#!/usr/bin/env python3
"""Validate the three independent witnesses for a disposable CUA owner loss."""

import argparse
import importlib.util
import os
import json
import re
import sys
import tempfile
import time
from pathlib import Path

RUN_ID = re.compile(r"[0-9a-f]{12}\Z")
REQUEST_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z")
GATEWAY_ERROR = {"error": {"code": "HTTP_STREAM_INTERRUPTED", "execution": "unknown"}}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify(run_id, route, guest, consumer):
    require(RUN_ID.fullmatch(run_id) is not None, "invalid fixture run ID")
    require(all(record.get("run_id") == run_id for record in (route, guest, consumer)),
            "witness belongs to another fixture run")

    request_id = route.get("ingress_request_id")
    require(isinstance(request_id, str) and REQUEST_ID.fullmatch(request_id) is not None
            and route.get("owner_request_id") == request_id
            and route.get("final_ingress_request_id") == request_id,
            "held click and terminal ingress request do not correlate")
    require(route.get("initial_owner") == "relay-a" and route.get("ingress") == "relay-b"
            and route.get("stopped_owner") == "relay-a"
            and route.get("replacement_owner") in {"relay-b", "relay-c"}
            and route.get("same_device") is True
            and route.get("owner_session_replaced") is True,
            "the selected owner loss and device reconnection were not observed")
    require(type(route.get("ingress_click_requests")) is int
            and route["ingress_click_requests"] == 1,
            "the ingress did not attest a single click request")

    before = guest.get("clicks_before")
    after = guest.get("clicks_after_recovery")
    require(type(before) is int and before >= 0 and type(after) is int and after == before + 1
            and type(guest.get("armed_click_dispatches")) is int
            and guest["armed_click_dispatches"] == 1
            and guest.get("backend_succeeded") is True
            and guest.get("reply_held_at_owner_shutdown") is True
            and guest.get("text_unchanged") is True,
            "the guest did not attest one successful click with the answer held")

    require(type(consumer.get("click_calls")) is int and consumer["click_calls"] == 1
            and type(consumer.get("curl_exit")) is int and consumer["curl_exit"] == 0
            and consumer.get("http_version") == "2"
            and consumer.get("http_status") == "502"
            and consumer.get("answer") == GATEWAY_ERROR,
            "the single click did not receive the typed unknown gateway response")
    require(consumer.get("fresh_capture_matches_fixture") is True
            and consumer.get("fresh_lease_released") is True,
            "capture or input lease recovery was not observed")
    return {"ok": True, "run_id": run_id, "click_delta": 1, "execution": "unknown",
            "request_id": request_id, "replacement_owner": route["replacement_owner"]}


def publish_marker(path, nonce):
    with tempfile.NamedTemporaryFile(dir=path.parent) as marker:
        marker.write(f"{nonce}\n".encode("ascii"))
        marker.flush()
        os.link(marker.name, path)


def wait_file(path, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.is_file():
            return json.loads(path.read_text())
        time.sleep(0.1)
    raise TimeoutError(f"no {path.name} witness")


def run(argv):
    spec = importlib.util.spec_from_file_location(
        "cua_cancel", Path(__file__).with_name("m5-cua-tunnel-cancel.py"))
    fixture = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fixture)
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("device", "service", "ca", "token-file", "state", "out", "nonce",
                  "tart", "vm", "address-file", "cluster-dir", "route"):
        parser.add_argument(f"--{field}", required=True)
    parser.add_argument("--consumer-port", required=True, type=int)
    args = parser.parse_args(argv)
    require(RUN_ID.fullmatch(args.nonce) is not None, "invalid owner-loss nonce")
    args.consumer_host = "localhost"
    args.token = Path(args.token_file).read_text().strip()
    before = json.loads(Path(args.state).read_text())
    require(before.get("title") == "agentuplink-cua-fixture" and type(before.get("clicks")) is int,
            "baseline is not the dedicated synthetic fixture")
    out = Path(args.out)
    out.mkdir(mode=0o700)
    cluster = Path(args.cluster_dir)
    prefix = f"{args.address_file}.m5-cancel-{args.nonce}"
    consumer = fixture.DEMO.Consumer(args)
    click = None
    try:
        lease = fixture.checked_answer(consumer, "acquire_input_lease", "answered_locally")["result"]
        require(lease.get("held") is True, "initial input lease was not acquired")
        initial_capture = fixture.capture(consumer, before)
        publish_marker(cluster / "owner-loss.before", args.nonce)
        baseline = wait_file(cluster / "owner-loss-ready.json", 12)
        require(baseline.get("run_id") == args.nonce, "owner-loss baseline belongs to another run")
        fixture.write_guest_nonce(args, Path(f"{prefix}.arm"), args.nonce)
        click = fixture.start_click(consumer, {"capture": initial_capture,
                                              **fixture.button_centre(before)})
        checkpoint = fixture.await_guest_json(args, Path(f"{prefix}.checkpoint"), 15,
            lambda value: value.get("nonce") == args.nonce, "post-dispatch click checkpoint")
        require(checkpoint.get("schema") == fixture.CHECKPOINT_SCHEMA
                and checkpoint.get("phase") == "post_dispatch_backend_success"
                and click.poll() is None, "click reply was not held at the fault checkpoint")
        publish_marker(cluster / "owner-loss.request", args.nonce)
        stdout, _ = click.communicate(timeout=30)
        body, _, trailer = stdout.rpartition(b"\n")
        status, _, version = trailer.decode("ascii").partition(" ")
        answer = json.loads(body)
        require(click.returncode == 0 and status == "502" and version == "2"
                and answer == GATEWAY_ERROR, "click did not receive the typed unknown gateway response")
        backend = fixture.read_guest_json(args, Path(f"{prefix}.json"))
        require(backend is not None and backend.get("run_id") == checkpoint.get("run_id")
                and backend.get("nonce") == args.nonce and backend.get("checkpoint_reached") is True
                and backend.get("release_seen") is False and backend.get("release_timed_out") is False,
                "guest released the held reply before owner shutdown")
        fixture.DEMO.write_json_new(out / "client-fault.json", {"run_id": args.nonce})
        route = wait_file(Path(args.route), 75)
        ready = fixture.DEMO.c23_read_until_ready(consumer, "screen_info", time.monotonic() + 30)
        require(ready.get("outcome") == "ok", "replacement device did not respond")
        fresh_lease = fixture.checked_answer(consumer, "acquire_input_lease", "answered_locally")["result"]
        require(fresh_lease.get("held") is True, "replacement input lease was not acquired")
        fixture.capture(consumer, before)
        released = fixture.checked_answer(consumer, "release_input_lease", "answered_locally")
        require(released.get("result", {}).get("held") is False, "replacement lease was not released")
        time.sleep(fixture.MIN_QUIET_WINDOW_MS / 1000)
        after = fixture.read_guest_state(args)
        require(after.get("title") == before["title"], "replacement capture changed the guest fixture")
        guest = {
            "run_id": args.nonce,
            "clicks_before": before.get("clicks"),
            "clicks_after_recovery": after.get("clicks"),
            "armed_click_dispatches": backend.get("armed_click_dispatches"),
            "backend_succeeded": backend.get("backend_succeeded"),
            "reply_held_at_owner_shutdown": True,
            "text_unchanged": before.get("text") == after.get("text"),
        }
        consumer_proof = {
            "run_id": args.nonce, "click_calls": 1, "curl_exit": click.returncode,
            "http_version": version, "http_status": status, "answer": answer,
            "fresh_capture_matches_fixture": True, "fresh_lease_released": True,
        }
        verdict = verify(args.nonce, route, guest, consumer_proof)
        for name, witness in (("guest", guest), ("consumer", consumer_proof), ("validation", verdict)):
            fixture.DEMO.write_json_new(out / f"{name}.json", witness)
        return 0
    finally:
        try:
            if click is not None and click.poll() is None:
                fixture.terminate_curl(click)
            if consumer.lease_held:
                consumer.call("release_input_lease")
        finally:
            Path(consumer.header_file).unlink(missing_ok=True)


def main():
    if sys.argv[1:2] == ["run"]:
        return run(sys.argv[2:])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", required=True)
    for witness in ("route", "guest", "consumer"):
        parser.add_argument(f"--{witness}", required=True, type=Path)
    args = parser.parse_args()
    try:
        verdict = verify(args.run_id, *(json.loads(path.read_text())
                                      for path in (args.route, args.guest, args.consumer)))
    except (OSError, ValueError, AttributeError) as error:
        parser.exit(1, f"owner-loss proof rejected: {error}\n")
    print(json.dumps(verdict, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
