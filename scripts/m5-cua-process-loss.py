#!/usr/bin/env python3
"""Prove an ambiguous click and recovery after a dedicated guest backend exits."""

import argparse
import importlib.util
import json
from pathlib import Path
import re
import time

spec = importlib.util.spec_from_file_location(
    "cua_cancel", Path(__file__).with_name("m5-cua-tunnel-cancel.py"))
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)

GENERATION = re.compile(r"[0-9a-f]{32}\Z")
BACKEND_UNKNOWN = {"unknown_backend_restarted", "unknown_transport_lost"}


def guest_text(args, path):
    return fixture.guest_call(args, ("sudo", "-u", "cua", "python3", "-c",
        "import pathlib,sys; p=pathlib.Path(sys.argv[1]); "
        "print(p.read_text().strip() if p.is_file() and not p.is_symlink() else '')"), path).strip()


def process_identity(args):
    return fixture.guest_call(args, ("sudo", "-u", "cua", "python3", "-c",
        "import pathlib,sys; pid=int(pathlib.Path(sys.argv[1]).read_text()); "
        "stat=pathlib.Path(f'/proc/{pid}/stat').read_text(); "
        "print(pid, stat[stat.rfind(')')+2:].split()[19])"), args.device_pid_file)


def validate_retirement(nonce, initial, retired, replacement):
    old = retired.split()
    new = replacement.split()
    fixture.require(GENERATION.fullmatch(initial) is not None
                    and len(old) == 4 and old[:3] == [nonce, initial, "signaled"]
                    and old[3].isascii() and old[3].isdigit()
                    and len(new) == 4 and new[:2] == [nonce, initial]
                    and GENERATION.fullmatch(new[2]) is not None
                    and new[2] != initial and new[3] == "replacement",
                    "backend retirement and replacement do not match the armed generation")
    return new[2]


def read_replacement(args, prefix, initial):
    deadline = time.monotonic() + 75
    while time.monotonic() < deadline:
        retired = guest_text(args, f"{prefix}.retired-{initial}")
        replacement = guest_text(args, f"{prefix}.replacement-{initial}")
        if retired and replacement:
            generation = validate_retirement(args.nonce, initial, retired, replacement)
            if guest_text(args, f"{prefix}.generation") == generation:
                return generation
        time.sleep(0.25)
    raise TimeoutError("guest did not publish a matching backend replacement")


def run(args):
    require = fixture.require
    require(fixture.NONCE_RE.fullmatch(args.nonce) is not None, "invalid fixture nonce")
    state = json.loads(Path(args.state).read_text())
    require(type(state.get("clicks")) is int and state.get("title") == "agentuplink-cua-fixture",
            "baseline is not the dedicated synthetic fixture")
    prefix = f"{args.address_file}.m5-process-loss-{args.nonce}"
    generation = guest_text(args, f"{prefix}.generation")
    require(GENERATION.fullmatch(generation) is not None, "missing initial backend generation")
    device = process_identity(args)
    out = Path(args.out)
    out.mkdir(mode=0o700)
    args.token = Path(args.token_file).read_text().strip()
    consumer = fixture.DEMO.Consumer(args)
    try:
        original = fixture.checked_answer(consumer, "acquire_input_lease", "answered_locally")["result"]
        require(original.get("held") is True, "could not acquire the original lease")
        old_capture = fixture.capture(consumer, state)
        fixture.write_guest_nonce(args, Path(f"{args.address_file}.m5-lost-{args.nonce}.arm"), args.nonce)
        reply = fixture.checked_answer(consumer, "click", "unknown",
                                       {"capture": old_capture, **fixture.button_centre(state)})
        error = reply.get("error") or {}
        require(error.get("code") in BACKEND_UNKNOWN and error.get("retryable") is False
                and "result" not in reply, "click must return a non-retryable unknown outcome")
        read_replacement(args, prefix, generation)
        require(process_identity(args) == device, "device connector restarted during backend loss")
        ready = fixture.DEMO.c23_read_until_ready(consumer, "screen_info", time.monotonic() + 45)
        require(ready.get("outcome") == "ok", "replacement backend did not become ready")
        old_release = fixture.checked_answer(consumer, "release_input_lease", "not_dispatched")
        require((old_release.get("error") or {}).get("code") == "lease_not_held",
                "the old input lease survived backend loss")
        consumer.lease_held = False
        renewed = fixture.checked_answer(consumer, "acquire_input_lease", "answered_locally")["result"]
        require(renewed.get("held") is True and fixture.DEMO.valid_lease_id(renewed.get("lease"))
                and renewed["lease"] != original.get("lease"), "no fresh lease after backend loss")
        require(fixture.capture(consumer, state) != old_capture, "capture identity did not change")
        released = fixture.checked_answer(consumer, "release_input_lease", "answered_locally")
        require(released.get("result", {}).get("held") is False, "fresh lease was not released")
        time.sleep(fixture.MIN_QUIET_WINDOW_MS / 1000)
        backend = fixture.read_guest_json(args, Path(f"{args.address_file}.m5-lost-{args.nonce}.json"))
        after = fixture.read_guest_state(args)
        require(backend is not None and backend.get("nonce") == args.nonce
                and type(backend.get("armed_click_dispatches")) is int
                and backend.get("armed_click_dispatches") == 1 and backend.get("backend_succeeded") is True
                and type(after.get("clicks")) is int and after["clicks"] == state["clicks"] + 1
                and after.get("title") == state["title"] and after.get("text") == state.get("text"),
                "guest did not prove exactly one click and unchanged text")
        fixture.DEMO.write_json_new(out / "validation.json", {
            "ok": True, "nonce": args.nonce, "click_delta": 1, "outcome": "unknown",
            "code": error["code"], "retryable": False, "same_device_process": True,
            "backend_replaced": True, "fresh_capture": True, "fresh_lease_released": True,
        })
    finally:
        try:
            if consumer.lease_held:
                consumer.call("release_input_lease")
        finally:
            Path(consumer.header_file).unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("device", "service", "ca", "token-file", "state", "out", "nonce",
                  "tart", "vm", "address-file", "device-pid-file"):
        parser.add_argument(f"--{field}", required=True)
    parser.add_argument("--consumer-port", required=True, type=int)
    parser.add_argument("--consumer-host", default="127.0.0.1", choices=fixture.DEMO.CONSUMER_HOSTS)
    raise SystemExit(run(parser.parse_args()))
