#!/usr/bin/env python3
"""Validate the three independent witnesses for a disposable CUA owner loss."""

import argparse
import json
import re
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


def main():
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
