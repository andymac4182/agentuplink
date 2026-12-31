#!/usr/bin/env python3
"""Abort one real HTTP/2 CUA click after the guest confirms dispatch."""

import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time


ROOT = Path(__file__).resolve().parents[1]
DEMO_SPEC = importlib.util.spec_from_file_location("m5_cua_demo", ROOT / "scripts/m5-cua-demo.py")
assert DEMO_SPEC is not None and DEMO_SPEC.loader is not None
DEMO = importlib.util.module_from_spec(DEMO_SPEC)
DEMO_SPEC.loader.exec_module(DEMO)

NONCE_RE = re.compile(r"[0-9a-f]{12}\Z")
OPERATIONS = ("acquire_input_lease", "capture", "click", "capture", "release_input_lease")
MIN_QUIET_WINDOW_MS = 10_000
CHECKPOINT_SCHEMA = "agentuplink.m5-cua-cancel-checkpoint.v1"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def write_new(path: Path, document: dict) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as output:
        json.dump(document, output, indent=2, sort_keys=True)
        output.write("\n")


def state_summary(state: dict) -> dict:
    typed = state.get("text")
    require(isinstance(typed, str), "guest fixture text state is missing")
    import hashlib
    return {
        "title": state.get("title"),
        "clicks": state.get("clicks"),
        "text_chars": len(typed),
        "text_sha256": hashlib.sha256(typed.encode()).hexdigest(),
    }


def guest_call(args, command, *parameters, timeout=30):
    result = subprocess.run(
        [args.tart, "exec", args.vm, *command, *(str(item) for item in parameters)],
        capture_output=True, text=True, timeout=timeout,
    )
    if result.returncode != 0:
        raise ValueError("dedicated guest command failed")
    return result.stdout


def write_guest_nonce(args, path: Path, nonce: str) -> None:
    source = (
        "import os,sys; p=sys.argv[1]; v=sys.argv[2].encode('ascii')+b'\\n'; "
        "flags=os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0); "
        "fd=os.open(p,flags,0o600); f=os.fdopen(fd,'wb'); f.write(v); f.flush(); os.fsync(f.fileno()); f.close()"
    )
    guest_call(args, ("sudo", "-u", "cua", "python3", "-c", source), path, nonce)


def read_guest_json(args, path: Path):
    source = (
        "import json,os,sys; p=sys.argv[1]; "
        "print(json.dumps(json.load(open(p))) if os.path.isfile(p) and not os.path.islink(p) else '')"
    )
    output = guest_call(args, ("sudo", "-u", "cua", "python3", "-c", source), path)
    payload = output.strip()
    return json.loads(payload) if payload else None


def read_guest_state(args) -> dict:
    output = guest_call(args, ("cat", "/tmp/cua-fixture/state.json"))
    return json.loads(output)


def await_guest_json(args, path: Path, timeout: float, predicate, description: str):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        document = read_guest_json(args, path)
        if document is not None and predicate(document):
            return document
        time.sleep(0.1)
    raise TimeoutError(f"guest did not publish {description}")


def button_centre(state: dict) -> dict:
    button = state.get("button")
    screen = state.get("screen")
    require(isinstance(button, dict) and isinstance(screen, dict), "guest button geometry is missing")
    params = {}
    for axis, size in (("x", "width"), ("y", "height")):
        start, length, bound = button.get(axis), button.get(size), screen.get(size)
        require(type(start) is int and type(length) is int and type(bound) is int
                and start >= 0 and length > 0 and start + length <= bound,
                "guest button geometry is outside the fixture screen")
        params[axis] = start + length // 2
    return params


def checked_answer(consumer, operation: str, outcome: str, params=None) -> dict:
    answer = consumer.call(operation, params)
    record = consumer.log[-1]
    require(record.get("curl_exit") == 0 and record.get("http_version") == "2"
            and record.get("http_status") == "200"
            and answer.get("version") == "computer.v1"
            and answer.get("operation") == operation
            and answer.get("outcome") == outcome,
            f"unexpected {operation} response")
    return answer


def capture(consumer, state: dict) -> int:
    answer = checked_answer(consumer, "capture", "ok")
    identity = (answer.get("result") or {}).get("capture")
    found = DEMO.markers(answer.get("_png", b""), state)
    require(type(identity) is int and 0 < identity < 2**64
            and DEMO.markers_match(found, state)
            and found.get("png_width") == state["screen"]["width"]
            and found.get("png_height") == state["screen"]["height"],
            "capture does not match the synthetic guest fixture")
    return identity


def terminate_curl(proc):
    require(proc.poll() is None, "HTTP/2 request completed before the abort")
    os.killpg(proc.pid, signal.SIGTERM)
    try:
        stdout, stderr = proc.communicate(timeout=3)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        stdout, stderr = proc.communicate()
    return proc.returncode, stdout, stderr


def start_click(consumer, params):
    body = json.dumps({"version": "computer.v1", "operation": "click", "params": params})
    command = [
        "curl", "-sS", "--http2", "--max-time", "60", "--cacert", consumer.args.ca,
        "-H", f"@{consumer.header_file}", "-H", "content-type: application/json",
        "-w", "\n%{http_code} %{http_version}", "--data-binary", "@-", consumer.url,
    ]
    proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, start_new_session=True)
    try:
        proc.stdin.write(body.encode())
        proc.stdin.close()
        proc.stdin = None
    except BaseException:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        proc.wait(timeout=3)
        raise
    return proc


def validate_documents(nonce: str, consumer: dict, checkpoint: dict,
                       backend: dict, before: dict, after: dict) -> dict:
    require(NONCE_RE.fullmatch(nonce) is not None, "invalid cancellation nonce")
    require(consumer.get("schema") == "agentuplink.m5-cua-tunnel-cancel.v1"
            and consumer.get("nonce") == nonce
            and consumer.get("operations") == list(OPERATIONS),
            "consumer cancellation record does not match this run")
    require(consumer.get("abort_signal_sent") is True
            and consumer.get("curl_return_code") in (-signal.SIGTERM, 128 + signal.SIGTERM)
            and consumer.get("caller_response_observed") is False
            and consumer.get("curl_stdout_bytes") == 0
            and consumer.get("status_trailer_observed") is False,
            "the caller did not abort before receiving a response")
    require(checkpoint.get("schema") == CHECKPOINT_SCHEMA
            and checkpoint.get("nonce") == nonce
            and checkpoint.get("phase") == "post_dispatch_backend_success"
            and re.fullmatch(r"[0-9a-f]{32}", checkpoint.get("run_id", "")) is not None,
            "guest checkpoint is not a matching post-dispatch success")
    require(backend.get("run_id") == checkpoint.get("run_id")
            and backend.get("nonce") == nonce
            and type(backend.get("armed_click_dispatches")) is int
            and backend.get("armed_click_dispatches") == 1
            and backend.get("backend_succeeded") is True
            and backend.get("checkpoint_reached") is True
            and backend.get("release_seen") is True
            and backend.get("release_timed_out") is False,
            "guest did not prove exactly one successful armed dispatch and release")
    before_text, after_text = before.get("text"), after.get("text")
    require(before.get("title") == "agentuplink-cua-fixture"
            and after.get("title") == before.get("title")
            and type(before.get("clicks")) is int and type(after.get("clicks")) is int
            and after["clicks"] == before["clicks"] + 1
            and isinstance(before_text, str) and after_text == before_text,
            "fixture did not record exactly one click with unchanged text")
    require(consumer.get("fresh_capture") is True
            and consumer.get("capture_identity_changed") is True
            and consumer.get("lease_released") is True
            and type(consumer.get("quiet_window_ms")) is int
            and consumer["quiet_window_ms"] >= MIN_QUIET_WINDOW_MS,
            "recovery or the post-cancel retry observation window is incomplete")
    return {
        "ok": True,
        "nonce": nonce,
        "caller_response_observed": False,
        "backend_dispatches": 1,
        "fixture_click_delta": 1,
        "no_retry_observed_for_ms": consumer["quiet_window_ms"],
        "fresh_capture": True,
        "lease_released": True,
    }


def run(args) -> int:
    require(NONCE_RE.fullmatch(args.nonce) is not None, "invalid cancellation nonce")
    require(args.checkpoint_timeout > 0, "checkpoint timeout must be positive")
    require(args.quiet_window_ms >= MIN_QUIET_WINDOW_MS,
            "retry observation window must cover the device request deadline")
    before = json.loads(Path(args.state).read_text(encoding="utf-8"))
    require(type(before.get("clicks")) is int and before.get("title") == "agentuplink-cua-fixture",
            "baseline is not the dedicated synthetic fixture")
    arm_path = Path(f"{args.address_file}.m5-cancel-{args.nonce}.arm")
    checkpoint_path = Path(f"{args.address_file}.m5-cancel-{args.nonce}.checkpoint")
    release_path = Path(f"{args.address_file}.m5-cancel-{args.nonce}.release")
    evidence_path = Path(f"{args.address_file}.m5-cancel-{args.nonce}.json")
    out = Path(args.out)
    out.mkdir(mode=0o700, parents=True, exist_ok=False)

    args.consumer_host = getattr(args, "consumer_host", "127.0.0.1")
    with open(args.token_file, encoding="utf-8") as token_file:
        args.token = token_file.read().strip()
    consumer = DEMO.Consumer(args)
    proc = None
    release_written = False
    try:
        held = checked_answer(consumer, "acquire_input_lease", "answered_locally")
        require((held.get("result") or {}).get("held") is True,
                "consumer did not acquire the input lease")
        first_capture = capture(consumer, before)
        params = {"capture": first_capture, **button_centre(before)}
        write_guest_nonce(args, arm_path, args.nonce)
        proc = start_click(consumer, params)
        checkpoint = await_guest_json(
            args, checkpoint_path, args.checkpoint_timeout,
            lambda item: item.get("nonce") == args.nonce,
            "the post-dispatch cancellation checkpoint",
        )
        require(checkpoint.get("schema") == CHECKPOINT_SCHEMA
                and checkpoint.get("phase") == "post_dispatch_backend_success"
                and re.fullmatch(r"[0-9a-f]{32}", checkpoint.get("run_id", "")) is not None,
                "guest checkpoint was not a complete successful dispatch")
        curl_exit, stdout, _stderr = terminate_curl(proc)
        proc = None
        write_guest_nonce(args, release_path, args.nonce)
        release_written = True
        final_backend = await_guest_json(
            args, evidence_path, 5,
            lambda item: item.get("release_seen") is True or item.get("release_timed_out") is True,
            "the cancellation release evidence",
        )
        require(final_backend.get("release_seen") is True
                and final_backend.get("release_timed_out") is False,
                "guest did not consume the matching release marker")
        time.sleep(args.quiet_window_ms / 1000)
        quiet_backend = read_guest_json(args, evidence_path)
        require(isinstance(quiet_backend, dict), "guest cancellation evidence disappeared")
        require(quiet_backend.get("armed_click_dispatches") == 1,
                "another armed click request reached the backend after cancellation")

        consumer.log.append({
            "operation": "click",
            "curl_exit": curl_exit,
            "http_status": None,
            "http_version": None,
            "response_observed": bool(stdout),
            "response_bytes": len(stdout),
        })
        second_capture = capture(consumer, before)
        released = checked_answer(consumer, "release_input_lease", "answered_locally")
        require((released.get("result") or {}).get("held") is False,
                "input lease did not release after recovery")
        final_backend = read_guest_json(args, evidence_path)
        require(isinstance(final_backend, dict)
                and final_backend.get("armed_click_dispatches") == 1,
                "a duplicate click dispatch appeared during recovery")
        after = read_guest_state(args)
        consumer_document = {
            "schema": "agentuplink.m5-cua-tunnel-cancel.v1",
            "nonce": args.nonce,
            "operations": list(OPERATIONS),
            "abort_signal_sent": True,
            "curl_return_code": curl_exit,
            "curl_stdout_bytes": len(stdout),
            "status_trailer_observed": False,
            "caller_response_observed": False,
            "fresh_capture": True,
            "capture_identity_changed": second_capture != first_capture,
            "lease_released": True,
            "quiet_window_ms": args.quiet_window_ms,
        }
        write_new(out / "consumer.json", consumer_document)
        write_new(out / "checkpoint.json", checkpoint)
        write_new(out / "backend.json", final_backend)
        write_new(out / "fixture-state-before.json", state_summary(before))
        write_new(out / "fixture-state-after.json", state_summary(after))
        validation = validate_documents(args.nonce, consumer_document, checkpoint,
                                        final_backend, before, after)
        write_new(out / "validation.json", validation)
        print(json.dumps(validation, sort_keys=True))
        return 0
    finally:
        if proc is not None and proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait()
        if not release_written:
            try:
                write_guest_nonce(args, release_path, args.nonce)
            except Exception:
                pass
        try:
            if consumer.lease_held:
                consumer.call("release_input_lease")
        finally:
            if os.path.exists(consumer.header_file):
                os.unlink(consumer.header_file)


def parser():
    root = argparse.ArgumentParser(description=__doc__)
    sub = root.add_subparsers(dest="action", required=True)
    run_parser = sub.add_parser("run")
    run_parser.add_argument("--consumer-host", choices=DEMO.CONSUMER_HOSTS, default="127.0.0.1")
    run_parser.add_argument("--consumer-port", type=int, required=True)
    run_parser.add_argument("--device", required=True)
    run_parser.add_argument("--service", required=True)
    run_parser.add_argument("--ca", required=True)
    run_parser.add_argument("--token-file", required=True)
    run_parser.add_argument("--state", required=True)
    run_parser.add_argument("--out", required=True)
    run_parser.add_argument("--nonce", required=True)
    run_parser.add_argument("--tart", default=os.environ.get("TART", "tart"))
    run_parser.add_argument("--vm", required=True)
    run_parser.add_argument("--address-file", required=True)
    run_parser.add_argument("--checkpoint-timeout", type=float, default=15)
    run_parser.add_argument("--quiet-window-ms", type=int, default=11_000)
    return root


def main(argv=None):
    args = parser().parse_args(argv)
    if args.action == "run":
        return run(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
