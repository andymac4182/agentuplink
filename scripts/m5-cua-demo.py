#!/usr/bin/env python3
"""Host-side helpers for scripts/m5-cua-demo.sh (M5 Lane B end-to-end demo).

Nothing here touches the host's screen or input. The consumer talks only to
the local relay's consumer listener; every screen capture and every input
event happens inside the disposable Tart guest, where the CUA backend runs.

Subcommands:
  jwks KEY OUT                 write a JWKS for an RSA private key (openssl)
  token KEY ISSUER AUD SUB     print a short-lived RS256 access token
  tls-forward CHAIN KEY UPSTREAM PORTFILE
                               TLS terminator in front of the plaintext Redis
  redis-clean HOST:PORT DB NAMESPACE
                               delete the demo namespace's keys
  consumer ...                 the demo consumer (see --help)
  lease-revocation ...         no-input live M5-C05 cluster subcase
  backend-witness ...          record a payload-free guest process identity
"""

import argparse
import asyncio
import base64
import hashlib
import json
import os
import re
import socket
import signal
import ssl
import struct
import subprocess
import sys
import time
import zlib
from pathlib import Path


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def cmd_jwks(args) -> int:
    out = subprocess.run(
        ["openssl", "rsa", "-noout", "-modulus", "-in", args.key],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    modulus = bytes.fromhex(out.split("=", 1)[1])
    with open(args.out, "w") as handle:
        json.dump({"keys": [{"kid": "m5-cua-demo", "kty": "RSA", "alg": "RS256",
                             "n": b64url(modulus), "e": "AQAB"}]}, handle)
    return 0


def cmd_token(args) -> int:
    now = int(time.time())
    header = b64url(json.dumps({"alg": "RS256", "typ": "JWT", "kid": "m5-cua-demo"}).encode())
    claims = b64url(json.dumps({
        "iss": args.issuer, "aud": args.audience, "sub": args.subject,
        "iat": now, "exp": now + 900, "scope": "http:invoke",
    }).encode())
    signing_input = f"{header}.{claims}".encode()
    signature = subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", args.key],
        input=signing_input, check=True, capture_output=True,
    ).stdout
    print(f"{header}.{claims}.{b64url(signature)}")
    return 0


def cmd_tls_forward(args) -> int:
    host, port = args.upstream.rsplit(":", 1)
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(args.chain, args.key)

    async def pump(reader, writer):
        try:
            while data := await reader.read(65536):
                writer.write(data)
                await writer.drain()
        except (ConnectionError, OSError):
            pass
        finally:
            writer.close()

    async def serve_one(client_reader, client_writer):
        try:
            up_reader, up_writer = await asyncio.open_connection(host, int(port))
        except OSError:
            client_writer.close()
            return
        await asyncio.gather(pump(client_reader, up_writer), pump(up_reader, client_writer))

    async def main():
        server = await asyncio.start_server(serve_one, "127.0.0.1", args.bind_port, ssl=context)
        bound = server.sockets[0].getsockname()[1]
        with open(args.portfile + ".tmp", "w") as handle:
            handle.write(str(bound))
        os.replace(args.portfile + ".tmp", args.portfile)
        async with server:
            await server.serve_forever()

    asyncio.run(main())
    return 0


def resp(sock, *parts: str):
    payload = f"*{len(parts)}\r\n".encode()
    for part in parts:
        data = part.encode()
        payload += f"${len(data)}\r\n".encode() + data + b"\r\n"
    sock.sendall(payload)
    time.sleep(0.2)
    return sock.recv(1 << 20).decode(errors="replace")


def cmd_redis_clean(args) -> int:
    host, port = args.address.rsplit(":", 1)
    with socket.create_connection((host, int(port)), timeout=5) as sock:
        resp(sock, "SELECT", str(args.db))
        reply = resp(sock, "KEYS", f"*{args.namespace}*")
        keys = [line for line in reply.split("\r\n") if args.namespace in line]
        if keys:
            resp(sock, "DEL", *keys)
    print(f"redis-clean namespace={args.namespace} deleted={len(keys)}")
    return 0


# ---- the consumer --------------------------------------------------------

def png_pixels(png: bytes):
    """Minimal PNG decoder: 8-bit RGB/RGBA, non-interlaced. Returns (w, h, get)."""
    assert png[:8] == b"\x89PNG\r\n\x1a\n", "not a PNG"
    pos, idat, width = 8, b"", 0
    while pos < len(png):
        length, kind = struct.unpack(">I4s", png[pos:pos + 8])
        data = png[pos + 8:pos + 8 + length]
        if kind == b"IHDR":
            width, height, depth, colour, _, _, interlace = struct.unpack(">IIBBBBB", data)
            assert depth == 8 and colour in (2, 6) and interlace == 0, "unsupported PNG"
            channels = 3 if colour == 2 else 4
        elif kind == b"IDAT":
            idat += data
        pos += 12 + length
    raw = zlib.decompress(idat)
    stride = width * channels
    rows, prev, off = [], bytearray(stride), 0
    for _ in range(height):
        kind = raw[off]
        line = bytearray(raw[off + 1:off + 1 + stride])
        off += 1 + stride
        for i in range(stride):
            a = line[i - channels] if i >= channels else 0
            b = prev[i]
            c = prev[i - channels] if i >= channels else 0
            if kind == 1:
                line[i] = (line[i] + a) & 255
            elif kind == 2:
                line[i] = (line[i] + b) & 255
            elif kind == 3:
                line[i] = (line[i] + (a + b) // 2) & 255
            elif kind == 4:
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                line[i] = (line[i] + (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 255
        rows.append(line)
        prev = line

    def get(x, y):
        px = rows[y][x * channels:x * channels + 3]
        return "#%02x%02x%02x" % tuple(px)

    return width, height, get


def markers(png: bytes, state: dict) -> dict:
    width, height, get = png_pixels(png)
    s = state["marker_size"] // 2
    cx, cy = width // 2, height // 2
    return {
        "png_width": width, "png_height": height,
        "top_left": get(s, s), "top_right": get(width - s, s),
        "bottom_left": get(s, height - s), "bottom_right": get(width - s, height - s),
        "centre": get(cx, cy),
    }


def markers_match(found: dict, state: dict) -> bool:
    expected = dict(zip(["top_left", "top_right", "bottom_left", "bottom_right"],
                        state["corner_colours"]))
    expected["centre"] = state["centre_colour"]
    return all(found[key] == value for key, value in expected.items())


def supervised(command, *, timeout, input=None, capture_output=False):
    """Bound and join a fresh child process group, including on INT/TERM."""
    proc = None
    blocked = {signal.SIGINT, signal.SIGTERM}
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, blocked)
    try:
        proc = subprocess.Popen(command, start_new_session=True,
                                stdin=subprocess.PIPE if input is not None else None,
                                stdout=subprocess.PIPE if capture_output else None,
                                stderr=subprocess.PIPE if capture_output else None,
                                text=True)
    finally:
        # Assignment precedes signal delivery, including a signal during Popen.
        try:
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)
        except BaseException:
            if proc is not None:
                stop_process_group(proc)
            raise
    try:
        stdout, stderr = proc.communicate(input, timeout=timeout)
        return subprocess.CompletedProcess(command, proc.returncode, stdout, stderr)
    finally:
        stop_process_group(proc)


def stop_process_group(proc):
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        pass
    # The leader may have exited while a descendant still owns the group.
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    proc.wait(timeout=2)


def cmd_bounded(args):
    def terminate(signum, _frame):
        raise SystemExit(128 + signum)
    signal.signal(signal.SIGTERM, terminate)
    signal.signal(signal.SIGINT, terminate)
    try:
        return supervised(args.argv, timeout=args.timeout).returncode
    except subprocess.TimeoutExpired:
        return 124


CONSUMER_HOSTS = ("127.0.0.1", "localhost")


class Consumer:
    def __init__(self, args):
        self.args = args
        host = getattr(args, "consumer_host", CONSUMER_HOSTS[0])
        if host not in CONSUMER_HOSTS:
            raise ValueError("consumer host must be localhost or 127.0.0.1")
        self.devices_url = f"https://{host}:{args.consumer_port}/v1/devices"
        self.url = f"{self.devices_url}/{args.device}/services/{args.service}/http/computer"
        self.log = []
        self.lease_held = False
        # The bearer token goes in a 0600 header file, never on a command
        # line where `ps` would show it.
        import tempfile
        mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM})
        handle = None
        self.header_file = None
        try:
            handle, self.header_file = tempfile.mkstemp(prefix="m5-cua-demo-auth.",
                                                       dir=os.path.dirname(os.path.abspath(args.token_file)))
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)
            with os.fdopen(handle, "w") as header:
                header.write(f"authorization: Bearer {args.token}\n")
        except BaseException:
            if handle is not None:
                try:
                    os.close(handle)
                except OSError:
                    pass
            if self.header_file is not None:
                os.unlink(self.header_file)
            raise
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)

    def authenticated_without_devices(self) -> bool:
        """Prove the ungranted identity is recognized before checking denials."""
        proc = supervised(
            ["curl", "-sS", "--http2", "--max-time", "15", "--cacert", self.args.ca,
             "-H", f"@{self.header_file}", "-w", "\n%{http_code} %{http_version}",
             self.devices_url],
            capture_output=True, timeout=20,
        )
        data, _, trailer = proc.stdout.rpartition("\n")
        return (proc.returncode == 0 and trailer == "200 2" and json.loads(data) == [])

    def call(self, operation: str, params: dict | None = None) -> dict:
        body = json.dumps({"version": "computer.v1", "operation": operation,
                           "params": params or {}})
        started = time.monotonic()
        proc = supervised(
            # curl's stock `accept: */*` is sent on purpose: the relay drops
            # it for computer-v1, which does not allowlist it (M5-C26).
            ["curl", "-sS", "--http2", "--max-time", "60", "--cacert", self.args.ca,
             "-H", f"@{self.header_file}",
             "-H", "content-type: application/json",
             "-w", "\n%{http_code} %{http_version}", "--data-binary", "@-", self.url],
            input=body, capture_output=True, timeout=65,
        )
        elapsed = round((time.monotonic() - started) * 1000)
        text, _, trailer = proc.stdout.rpartition("\n")
        status, _, version = trailer.partition(" ")
        try:
            answer = json.loads(text)
        except json.JSONDecodeError:
            answer = {"unparsed_bytes": len(text)}
        record = {"operation": operation, "http_status": status, "http_version": version,
                  "curl_exit": proc.returncode,
                  "elapsed_ms": elapsed, "outcome": answer.get("outcome"),
                  "error": answer.get("error")}
        # Never record typed text; params are recorded only for pointer input.
        if operation in ("click", "double_click", "move"):
            record["params"] = params
        result = answer.get("result")
        if isinstance(result, dict) and "image_data" in result:
            png = base64.b64decode(result["image_data"])
            record["result"] = {k: v for k, v in result.items() if k != "image_data"}
            record["result"]["image_sha256"] = hashlib.sha256(png).hexdigest()
            record["result"]["image_bytes"] = len(png)
            answer["_png"] = png
        elif operation in ("acquire_input_lease", "release_input_lease"):
            # Lease IDs are useful in memory for comparisons, but the demo's
            # evidence only needs to say whether a grant was held.
            record["result"] = {"held": result.get("held")} if isinstance(result, dict) else None
        elif result is not None:
            record["result"] = result
        if operation == "acquire_input_lease" and answer.get("outcome") == "answered_locally":
            self.lease_held = (answer.get("result") or {}).get("held") is True
        elif operation == "release_input_lease" and answer.get("outcome") == "answered_locally":
            self.lease_held = False
        self.log.append(record)
        print(f"consumer {operation}: http={status} {version} outcome={answer.get('outcome')} "
              f"code={(answer.get('error') or {}).get('code')} ms={elapsed}", file=sys.stderr)
        return answer


def cmd_consumer(args) -> int:
    return cmd_consumer_flow(args, consumer_flow)


def write_json_new(path: Path, payload: dict) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")


def consumer_for_token(args, token_file: str) -> Consumer:
    other = argparse.Namespace(**vars(args))
    other.token_file = token_file
    with open(token_file) as handle:
        other.token = handle.read().strip()
    return Consumer(other)


def valid_lease_id(value) -> bool:
    return type(value) is int and 0 < value < 2**64


def cmd_lease_revocation(args) -> int:
    if re.fullmatch(r"[0-9a-f]{12}", args.run_id) is None:
        raise ValueError("M5-C05 run id must be 12 lowercase hexadecimal characters")
    request_path = Path(args.request_path)
    signal_path = Path(args.signal_path)
    proof_path = Path(args.out)
    if any(path.exists() for path in (request_path, signal_path, proof_path)):
        raise ValueError("refusing to reuse an M5-C05 revocation proof path")

    started = time.monotonic()
    holder = None
    competitor = None
    competitor_lease_acquired = False
    operation_order = []
    try:
        holder = consumer_for_token(args, args.holder_token_file)
        competitor = consumer_for_token(args, args.competitor_token_file)
        held = holder.call("acquire_input_lease")
        operation_order.append("holder.acquire_input_lease")
        held_result = held.get("result") or {}
        lease_id = held_result.get("lease")
        target = held_result.get("target")
        if (held.get("outcome") != "answered_locally" or held_result.get("held") is not True
                or not valid_lease_id(lease_id)
                or not isinstance(target, str) or not target):
            raise ValueError("fresh M5-C05 holder did not acquire the desktop lease")

        blocked = competitor.call("acquire_input_lease")
        operation_order.append("competitor.acquire_input_lease")
        blocked_result = blocked.get("result")
        competitor_refused = (
            blocked.get("outcome") == "not_dispatched"
            and (blocked.get("error") or {}).get("code") == "lease_held_by_another_session"
            and blocked_result is None
            and competitor.log[-1].get("http_status") == "200"
            and competitor.log[-1].get("http_version") == "2"
        )
        if not competitor_refused:
            raise ValueError("authorized M5-C05 competitor was not refused by the live lease")

        lease_hash = hashlib.sha256(str(lease_id).encode()).hexdigest()
        target_hash = hashlib.sha256(target.encode()).hexdigest()
        write_json_new(request_path, {
            "schema": "agentuplink.m5-cua-cluster-lease-revocation-request.v1",
            "run_id": args.run_id,
            "holder_acquired": True,
            "competitor_refused_before_revoke": True,
            "holder_lease_sha256": lease_hash,
            "target_sha256": target_hash,
        })

        signal_deadline = time.monotonic() + args.signal_timeout
        signal = None
        while time.monotonic() < signal_deadline:
            if signal_path.is_file():
                with signal_path.open() as handle:
                    signal = json.load(handle)
                break
            time.sleep(0.025)
        if signal is None:
            raise TimeoutError("M5-C05 relay did not publish a bounded principal-end signal proof")
        if (signal.get("schema") != "agentuplink.m5-cua-cluster-lease-revocation-signal.v1"
                or signal.get("run_id") != args.run_id
                or signal.get("holder_lease_sha256") != lease_hash
                or signal.get("target_sha256") != target_hash):
            raise ValueError("M5-C05 relay signal does not bind to this held lease")

        holder_after_revoke = holder.call("acquire_input_lease")
        operation_order.append("holder.acquire_input_lease")
        holder_refusal_code = holder_after_revoke.get("code")
        holder_refused = (
            holder.log[-1].get("http_version") == "2"
            and holder.log[-1].get("http_status") in ("403", "404")
            and holder_after_revoke.get("execution") == "not_dispatched"
            and ((holder.log[-1].get("http_status") == "403" and holder_refusal_code == "FORBIDDEN")
                 or (holder.log[-1].get("http_status") == "404"
                     and holder_refusal_code in ("DEVICE_NOT_FOUND", "SERVICE_NOT_FOUND")))
            and "result" not in holder_after_revoke
        )
        if not holder_refused:
            raise ValueError("revoked M5-C05 holder was not refused by the relay")

        replacement = competitor.call("acquire_input_lease")
        operation_order.append("competitor.acquire_input_lease")
        replacement_result = replacement.get("result") or {}
        replacement_lease = replacement_result.get("lease")
        replacement_target = replacement_result.get("target")
        competitor_lease_acquired = competitor.lease_held
        replacement_answered = (
            competitor.log[-1].get("http_status") == "200"
            and competitor.log[-1].get("http_version") == "2"
            and replacement.get("outcome") == "answered_locally"
            and replacement_result.get("held") is True
            and valid_lease_id(replacement_lease)
            and isinstance(replacement_target, str) and bool(replacement_target)
        )
        if not replacement_answered:
            raise ValueError("authorized M5-C05 competitor could not acquire after principal end")
        replacement_lease_hash = hashlib.sha256(str(replacement_lease).encode()).hexdigest()
        replacement_target_hash = hashlib.sha256(replacement_target.encode()).hexdigest()
        same_target = replacement_target_hash == target_hash
        distinct_lease = replacement_lease_hash != lease_hash
        if not same_target or not distinct_lease:
            raise ValueError("M5-C05 replacement lease did not identify the same target and a new lease")

        released = competitor.call("release_input_lease")
        operation_order.append("competitor.release_input_lease")
        released_result = released.get("result") or {}
        competitor_released = (
            competitor.log[-1].get("http_status") == "200"
            and competitor.log[-1].get("http_version") == "2"
            and released.get("outcome") == "answered_locally"
            and released_result.get("held") is False
            and hashlib.sha256(str(released_result.get("target", "")).encode()).hexdigest() == target_hash
        )
        if not competitor_released:
            raise ValueError("M5-C05 replacement caller did not release the same target lease")
        competitor_lease_acquired = False

        elapsed_ms = int((time.monotonic() - started) * 1000)
        if elapsed_ms >= args.lease_idle_expiry_ms or elapsed_ms > args.max_elapsed_ms:
            raise TimeoutError("M5-C05 lease transfer did not finish inside its bound and idle expiry")
        operations = [call.get("operation") for client in (holder, competitor) for call in client.log]
        desktop_action_count = sum(
            operation not in ("acquire_input_lease", "release_input_lease")
            for operation in operations
        )
        write_json_new(proof_path, {
            "schema": "agentuplink.m5-cua-cluster-lease-revocation-consumer.v1",
            "run_id": args.run_id,
            "observed_at_ms": int(time.time() * 1000),
            "holder_acquired": True,
            "competitor_refused_before_revoke": True,
            "former_holder_refused_by_relay": True,
            "holder_refusal_status": holder.log[-1].get("http_status"),
            "holder_refusal_code": holder_refusal_code,
            "holder_refusal_execution": holder_after_revoke.get("execution"),
            "holder_release_attempted": any(
                call.get("operation") == "release_input_lease" for call in holder.log
            ),
            "competitor_acquired_after_revoke": replacement_answered,
            "competitor_released": True,
            "same_target": same_target,
            "distinct_lease": distinct_lease,
            "operation_order": operation_order,
            "desktop_action_count": desktop_action_count,
            "holder_lease_sha256": lease_hash,
            "replacement_lease_sha256": replacement_lease_hash,
            "target_sha256": target_hash,
            "replacement_target_sha256": replacement_target_hash,
            "elapsed_ms": elapsed_ms,
            "lease_idle_expiry_ms": args.lease_idle_expiry_ms,
            "max_elapsed_ms": args.max_elapsed_ms,
        })
        print(json.dumps({"ok": True, "elapsed_ms": elapsed_ms,
                          "holder_refusal_status": holder.log[-1].get("http_status"),
                          "competitor_released": competitor_released}, sort_keys=True))
        return 0
    finally:
        # The revoked holder never sends release. That lease must be freed by
        # the device's principal-end control, not by this process's cleanup.
        if holder is not None:
            holder.lease_held = False
            try:
                os.unlink(holder.header_file)
            except FileNotFoundError:
                pass
        if competitor is not None:
            if competitor_lease_acquired:
                try:
                    competitor.call("release_input_lease")
                except (OSError, subprocess.SubprocessError):
                    pass
            try:
                os.unlink(competitor.header_file)
            except FileNotFoundError:
                pass


def cmd_backend_witness(args) -> int:
    if re.fullmatch(r"[0-9a-f]{12}", args.run_id) is None:
        raise ValueError("backend witness run id must be 12 lowercase hexadecimal characters")
    identity = json.load(sys.stdin)
    endpoint_hash = identity.get("endpoint_sha256")
    pid = identity.get("pid")
    start_ticks = identity.get("start_ticks")
    if (not isinstance(endpoint_hash, str) or re.fullmatch(r"[0-9a-f]{64}", endpoint_hash) is None
            or type(pid) is not int or pid <= 0 or type(start_ticks) is not int or start_ticks < 0):
        raise ValueError("guest backend process identity is malformed")
    write_json_new(Path(args.out), {
        "schema": "agentuplink.m5-cua-cluster-backend-witness.v1",
        "run_id": args.run_id,
        "observed_at_ms": int(time.time() * 1000),
        "endpoint_sha256": endpoint_hash,
        "pid": pid,
        "start_ticks": start_ticks,
    })
    return 0


def cmd_c23_recovery(args) -> int:
    return cmd_consumer_flow(args, c23_recovery_flow)


def cmd_consumer_flow(args, flow) -> int:
    with open(args.token_file) as handle:
        args.token = handle.read().strip()
    previous_term = signal.getsignal(signal.SIGTERM)
    previous_int = signal.getsignal(signal.SIGINT)

    def terminate(signum, _frame):
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, terminate)
    signal.signal(signal.SIGINT, terminate)
    consumer = None
    try:
        consumer = Consumer(args)
        return flow(args, consumer)
    finally:
        try:
            if consumer is not None and consumer.lease_held:
                consumer.call("release_input_lease")
        finally:
            signal.signal(signal.SIGTERM, previous_term)
            signal.signal(signal.SIGINT, previous_int)
            if consumer is not None and os.path.exists(consumer.header_file):
                os.unlink(consumer.header_file)
            if consumer is not None and getattr(args, "out", None):
                evidence = os.path.join(args.out, "consumer.json")
                recovery = os.path.join(args.out, "recovery.json")
                if not os.path.exists(evidence) and not os.path.exists(recovery):
                    os.makedirs(args.out, exist_ok=True)
                    with open(evidence, "w") as handle:
                        json.dump({"aborted": True, "calls": consumer.log}, handle, indent=2)


def write_c23_evidence(args, evidence):
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "recovery.json"), "w") as handle:
        json.dump(evidence, handle, indent=2, sort_keys=True)


def wait_for_c23_go(args) -> bool:
    deadline = time.monotonic() + args.timeout
    path = Path(args.go_file)
    while time.monotonic() < deadline:
        try:
            value = path.read_text().strip()
        except FileNotFoundError:
            time.sleep(0.05)
            continue
        return value == args.nonce
    return False


def c23_read_until_ready(consumer, operation, deadline):
    while True:
        answer = consumer.call(operation)
        error = answer.get("error") or {}
        if (answer.get("outcome") != "not_dispatched"
                or error.get("code") != "backend_unavailable"
                or error.get("retryable") is not True
                or time.monotonic() >= deadline):
            return answer
        time.sleep(min(0.25, max(0.0, deadline - time.monotonic())))


def prior_input_warning(result) -> bool:
    """Each lease warns about possible prior input, even with a fresh backend."""
    warning = result.get("prior_input_residue")
    return isinstance(warning, dict) and all(warning.get(field) is True for field in (
        "pointer_button_may_be_down", "key_may_be_held", "effect_may_be_partial",
    ))


def c23_recovery_flow(args, consumer) -> int:
    """Exercise one supervised restart using only authenticated reads/refusals."""
    with open(args.state) as handle:
        state = json.load(handle)
    os.makedirs(args.out, exist_ok=True)
    evidence = {"ok": False, "calls": consumer.log}
    if re.fullmatch(r"[0-9a-f]{12}", args.nonce) is None:
        evidence["failure"] = "invalid_nonce"
        write_c23_evidence(args, evidence)
        return 4

    old_capture = consumer.call("capture")
    if old_capture.get("outcome") != "ok" or "_png" not in old_capture:
        evidence.update({"initial_capture": old_capture.get("outcome"),
                         "failure": "initial_capture_failed"})
        write_c23_evidence(args, evidence)
        return 4
    old_markers = markers(old_capture.pop("_png"), state)
    old_markers_match = markers_match(old_markers, state)
    old_capture_id = (old_capture.get("result") or {}).get("capture")
    if not old_markers_match or old_capture_id is None:
        evidence.update({"initial_capture": "ok", "initial_markers_match_fixture": old_markers_match,
                         "failure": "initial_capture_not_fixture"})
        write_c23_evidence(args, evidence)
        return 3

    old_lease = consumer.call("acquire_input_lease")
    old_lease_result = old_lease.get("result") or {}
    old_lease_id = old_lease_result.get("lease")
    if old_lease.get("outcome") != "answered_locally" or old_lease_result.get("held") is not True or old_lease_id is None:
        evidence.update({"initial_capture": "ok", "initial_markers_match_fixture": True,
                         "initial_lease": old_lease.get("outcome"),
                         "failure": "initial_lease_not_held"})
        write_c23_evidence(args, evidence)
        return 4

    ready_path = Path(args.ready_file)
    ready_path.parent.mkdir(parents=True, exist_ok=True)
    ready_tmp = ready_path.with_name(ready_path.name + ".tmp")
    ready_tmp.write_text("prepared\n")
    os.replace(ready_tmp, ready_path)
    if not wait_for_c23_go(args):
        evidence.update({"initial_capture": "ok", "initial_markers_match_fixture": True,
                         "initial_lease": "answered_locally", "failure": "gate_go_missing_or_invalid"})
        write_c23_evidence(args, evidence)
        return 4

    deadline = time.monotonic() + args.timeout
    screen_info = c23_read_until_ready(consumer, "screen_info", deadline)
    if screen_info.get("outcome") != "ok":
        evidence.update({"failure": "replacement_not_ready",
                         "post_restart_screen_info": screen_info.get("outcome")})
        write_c23_evidence(args, evidence)
        return 4

    old_release = consumer.call("release_input_lease")
    old_release_code = (old_release.get("error") or {}).get("code")
    old_lease_invalidated = (old_release.get("outcome") == "not_dispatched"
                             and old_release_code == "lease_not_held")
    if old_lease_invalidated:
        # The device has affirmatively reported that the prior grant is gone.
        consumer.lease_held = False

    fresh_capture = c23_read_until_ready(consumer, "capture", deadline)
    fresh_markers_match = False
    fresh_capture_id = None
    if fresh_capture.get("outcome") == "ok" and "_png" in fresh_capture:
        fresh_markers_match = markers_match(markers(fresh_capture.pop("_png"), state), state)
        fresh_capture_id = (fresh_capture.get("result") or {}).get("capture")

    new_lease = None
    stale_capture = None
    new_release = None
    new_lease_changed = False
    new_lease_result = {}
    if screen_info.get("outcome") == "ok" and fresh_markers_match and fresh_capture_id is not None:
        new_lease = consumer.call("acquire_input_lease")
        new_lease_result = new_lease.get("result") or {}
        new_lease_id = new_lease_result.get("lease")
        new_lease_changed = (new_lease.get("outcome") == "answered_locally"
                             and new_lease_result.get("held") is True
                             and new_lease_id is not None and new_lease_id != old_lease_id)
        if new_lease_changed:
            # This request is an explicit negative control. The export must
            # reject the pre-restart capture before dispatching any input.
            # Coordinates are deliberately outside the fixture even if a
            # broken supervisor retained the old capture identity.
            stale_capture = consumer.call("click", {
                "capture": old_capture_id,
                "x": old_markers["png_width"], "y": old_markers["png_height"],
            })
            new_release = consumer.call("release_input_lease")

    input_calls = [call for call in consumer.log if call.get("operation") in {
        "click", "double_click", "move", "drag", "scroll", "type_text", "press_key", "hotkey",
        "mouse_down", "mouse_up", "key_down", "key_up",
    }]
    input_not_dispatched = all(call.get("outcome") == "not_dispatched" for call in input_calls)
    evidence.update({
        "initial_capture": "ok",
        "initial_markers_match_fixture": old_markers_match,
        "initial_lease": "answered_locally",
        "old_lease_release": old_release.get("outcome"),
        "old_lease_release_code": old_release_code,
        "old_lease_invalidated": old_lease_invalidated,
        "post_restart_screen_info": screen_info.get("outcome"),
        "fresh_capture": fresh_capture.get("outcome"),
        "fresh_markers_match_fixture": fresh_markers_match,
        "fresh_capture_changed": fresh_capture_id is not None and fresh_capture_id != old_capture_id,
        "new_lease": None if new_lease is None else new_lease.get("outcome"),
        "new_lease_changed": new_lease_changed,
        "initial_input_warning": prior_input_warning(old_lease_result),
        "replacement_input_warning": prior_input_warning(new_lease_result),
        "old_capture_refusal": None if stale_capture is None else stale_capture.get("outcome"),
        "old_capture_refusal_code": None if stale_capture is None else (stale_capture.get("error") or {}).get("code"),
        "old_capture_invalidated": (stale_capture is not None
                                     and stale_capture.get("outcome") == "not_dispatched"
                                     and (stale_capture.get("error") or {}).get("code") == "capture_unknown"),
        "new_lease_release": None if new_release is None else new_release.get("outcome"),
        "input_calls_not_dispatched": input_not_dispatched,
        "calls": consumer.log,
    })
    evidence["ok"] = (
        evidence["old_lease_invalidated"]
        and evidence["post_restart_screen_info"] == "ok"
        and evidence["fresh_capture"] == "ok"
        and evidence["fresh_markers_match_fixture"]
        and evidence["fresh_capture_changed"]
        and evidence["new_lease_changed"]
        and evidence["initial_input_warning"]
        and evidence["replacement_input_warning"]
        and evidence["old_capture_invalidated"]
        and evidence["new_lease_release"] == "answered_locally"
        and evidence["input_calls_not_dispatched"]
    )
    write_c23_evidence(args, evidence)
    return 0 if evidence["ok"] else 4


def c23_recovery_verdict(consumer_evidence, guest_evidence):
    """Combine relay-visible recovery evidence with wrapper/session witnesses."""
    address = guest_evidence.get("new_address")
    address_match = re.fullmatch(r"127\.0\.0\.1:([0-9]{1,5})", address) if isinstance(address, str) else None
    address_is_loopback = address_match is not None and 1 <= int(address_match.group(1)) <= 65535
    exit_status = guest_evidence.get("old_child_exit_status")
    checks = {
        "consumer_protocol_passed": consumer_evidence.get("ok") is True,
        "both_grants_warn_of_prior_input": (consumer_evidence.get("initial_input_warning") is True
                                            and consumer_evidence.get("replacement_input_warning") is True),
        "prior_grant_invalidated": consumer_evidence.get("old_lease_invalidated") is True,
        "prior_capture_invalidated": consumer_evidence.get("old_capture_invalidated") is True,
        "new_lease_acquired_and_released": (consumer_evidence.get("new_lease_changed") is True
                                             and consumer_evidence.get("new_lease_release") == "answered_locally"),
        "no_input_dispatched": consumer_evidence.get("input_calls_not_dispatched") is True,
        "old_child_exit_reaped": (guest_evidence.get("retirement_marker_matches") is True
                                   and type(exit_status) is int and 0 <= exit_status <= 255),
        "nonce_scoped": guest_evidence.get("nonce_scoped") is True,
        "backend_generation_replaced": (
            isinstance(guest_evidence.get("old_generation"), str)
            and re.fullmatch(r"[0-9a-f]{32}", guest_evidence["old_generation"]) is not None
            and isinstance(guest_evidence.get("new_generation"), str)
            and re.fullmatch(r"[0-9a-f]{32}", guest_evidence["new_generation"]) is not None
            and guest_evidence["old_generation"] != guest_evidence["new_generation"]
        ),
        "backend_address_replaced": (
            isinstance(guest_evidence.get("old_address"), str)
            and isinstance(guest_evidence.get("new_address"), str)
            and guest_evidence["old_address"] != guest_evidence["new_address"]
        ),
        "old_endpoint_closed": guest_evidence.get("old_endpoint_closed") is True,
        "replacement_endpoint_loopback": address_is_loopback,
        "same_device_process": guest_evidence.get("same_device_process") is True,
        "authenticated_fresh_capture": (
            consumer_evidence.get("post_restart_screen_info") == "ok"
            and consumer_evidence.get("fresh_capture") == "ok"
            and consumer_evidence.get("fresh_markers_match_fixture") is True
            and consumer_evidence.get("fresh_capture_changed") is True
        ),
    }
    return {"ok": all(checks.values()), "checks": checks,
            "old_generation": guest_evidence.get("old_generation"),
            "new_generation": guest_evidence.get("new_generation"),
            "old_address": guest_evidence.get("old_address"),
            "new_address": guest_evidence.get("new_address"),
            "old_child_exit_status": guest_evidence.get("old_child_exit_status"),
            "same_device_process": guest_evidence.get("same_device_process") is True}


def cmd_c23_verdict(args):
    with open(args.consumer) as handle:
        consumer_evidence = json.load(handle)
    with open(args.guest) as handle:
        guest_evidence = json.load(handle)
    verdict = c23_recovery_verdict(consumer_evidence, guest_evidence)
    with open(args.out, "w") as handle:
        json.dump(verdict, handle, indent=2, sort_keys=True)
    print("m5-c23 recovery verdict: " + json.dumps(verdict, sort_keys=True))
    return 0 if verdict["ok"] else 1


def check_controllers(args, lease, evidence):
    """Run only after recognizing the fixture and acquiring the first lease."""
    competitor, ungranted = args.controller_tokens

    def h2_status(caller):
        call = caller.log[-1]
        return call["http_status"] if call["curl_exit"] == 0 and call["http_version"] == "2" else None

    def check_competitor(_, other):
        info = other.call("screen_info")
        evidence["peer_can_read"] = (info.get("outcome") == "ok" and h2_status(other) == "200")
        if not evidence["peer_can_read"]:
            return 4
        for operation, params in (("acquire_input_lease", {}), ("press_key", {"key": "a"})):
            reply = other.call(operation, params)
            denied = (h2_status(other) == "200" and reply.get("outcome") == "not_dispatched"
                      and (reply.get("error") or {}).get("code") == "lease_held_by_another_session"
                      and "result" not in reply)
            evidence["peer_" + operation + "_denied"] = denied
            if not denied:
                return 4
        return 0

    def check_ungranted(_, outsider):
        evidence["ungranted_identity_confirmed"] = outsider.authenticated_without_devices()
        if not evidence["ungranted_identity_confirmed"]:
            return 4
        for operation, params in (("capture", {}), ("press_key", {"key": "a"})):
            reply = outsider.call(operation, params)
            # A malformed token, a network failure or a device refusal cannot
            # establish that the authenticated caller lacked a catalog grant.
            status = h2_status(outsider)
            denied = ((status, reply.get("code")) in {
                ("404", "DEVICE_NOT_FOUND"), ("404", "SERVICE_NOT_FOUND"), ("403", "FORBIDDEN"),
            } and reply.get("execution") == "not_dispatched"
                      and "result" not in reply and "_png" not in reply)
            evidence["ungranted_" + operation + "_denied"] = denied
            evidence["ungranted_" + operation + "_status"] = status
            if not denied:
                return 4
        return 0

    evidence["holder_warned"] = (lease.get("held") is True and prior_input_warning(lease))
    if not evidence["holder_warned"]:
        return False
    for token_file, check in ((competitor, check_competitor), (ungranted, check_ungranted)):
        # Each temporary caller gets the same signal-safe header cleanup and
        # release-on-error path. Do not copy its raw calls into public evidence.
        other = argparse.Namespace(**vars(args))
        other.token_file, other.out = token_file, None
        if cmd_consumer_flow(other, check) != 0:
            return False
    return True


def consumer_flow(args, consumer) -> int:
    with open(args.state) as handle:
        state = json.load(handle)
    out = args.out
    os.makedirs(out, exist_ok=True)

    described = consumer.call("describe")
    info = consumer.call("screen_info")
    cursor = consumer.call("cursor_position")
    capture = consumer.call("capture")
    if capture.get("outcome") != "ok":
        print("consumer: capture failed; no input will be sent", file=sys.stderr)
        with open(os.path.join(out, "consumer.json"), "w") as handle:
            json.dump({"markers_match_fixture": False, "calls": consumer.log}, handle, indent=2)
        return 3
    png = capture.pop("_png")
    found = markers(png, state)
    # The fixture-marker gate: no input unless the frame is the fixture's.
    if not markers_match(found, state):
        print(f"consumer: frame is not the fixture ({found}); no input will be sent",
              file=sys.stderr)
        with open(os.path.join(out, "consumer.json"), "w") as handle:
            json.dump({"markers": found, "calls": consumer.log}, handle, indent=2)
        return 3
    with open(os.path.join(out, "screenshot-tunnel.png"), "wb") as handle:
        handle.write(png)
    identity = capture["result"]["capture"]

    unleased = consumer.call("click", {"capture": identity, "x": 1, "y": 1})
    if (unleased.get("error") or {}).get("code") != "lease_not_held":
        return 4
    lease = consumer.call("acquire_input_lease")
    if lease.get("outcome") != "answered_locally":
        return 4
    if getattr(args, "controller_tokens", None):
        controllers = {}
        controllers["ok"] = check_controllers(args, lease.get("result") or {}, controllers)
        with open(os.path.join(out, "controllers.json"), "w") as handle:
            json.dump(controllers, handle, indent=2, sort_keys=True)
        if not controllers["ok"]:
            return 4
    entry, button = state["entry"], state["button"]
    focus = consumer.call("click", {"capture": identity,
                                    "x": entry["x"] + entry["width"] // 2,
                                    "y": entry["y"] + entry["height"] // 2})
    if getattr(args, "reset_entry", False):
        if lease.get("outcome") != "answered_locally" or focus.get("outcome") != "ok":
            consumer.call("release_input_lease")
            return 4
        # Tk Entry on Linux binds Ctrl+A to beginning-of-line, not select-all.
        home = consumer.call("press_key", {"key": "home"})
        if home.get("outcome") != "ok":
            return 4
        selected = consumer.call("hotkey", {"keys": ["shift", "end"]})
        if selected.get("outcome") != "ok":
            return 4
        cleared = consumer.call("press_key", {"key": "backspace"})
        if cleared.get("outcome") != "ok":
            consumer.call("release_input_lease")
            return 4
    typed = consumer.call("type_text", {"text": args.text})
    if typed.get("outcome") != "ok":
        return 4
    clicked = consumer.call("click", {"capture": identity,
                                      "x": button["x"] + button["width"] // 2,
                                      "y": button["y"] + button["height"] // 2})
    # A stale capture is refused: capture again, then click on the old one.
    fresh = consumer.call("capture")
    fresh.pop("_png", None)
    stale = consumer.call("click", {"capture": identity,
                                    "x": button["x"] + 5, "y": button["y"] + 5})
    released = consumer.call("release_input_lease")
    post_release = consumer.call("click", {"capture": fresh.get("result", {}).get("capture"),
                                           "x": button["x"] + 5, "y": button["y"] + 5})
    summary = {
        "markers": found,
        "markers_match_fixture": True,
        "negotiated_operations": (described.get("result") or {}).get("operations"),
        "screen_info": info.get("result"),
        "cursor_position": cursor.get("result"),
        "unleased_click": (unleased.get("error") or {}).get("code"),
        "lease": lease.get("outcome"),
        "focus_click": focus.get("outcome"),
        "type_text": typed.get("outcome"),
        "typed_characters": len(args.text),
        "button_click": clicked.get("outcome"),
        "stale_click": (stale.get("error") or {}).get("code"),
        "release": released.get("outcome"),
        "post_release_click": (post_release.get("error") or {}).get("code"),
        "fresh_capture": fresh.get("outcome"),
        "calls": consumer.log,
    }
    with open(os.path.join(out, "consumer.json"), "w") as handle:
        json.dump(summary, handle, indent=2, sort_keys=True)
    ok = (clicked.get("outcome") == "ok" and typed.get("outcome") == "ok"
          and focus.get("outcome") == "ok" and lease.get("outcome") == "answered_locally"
          and released.get("outcome") == "answered_locally" and fresh.get("outcome") == "ok"
          and summary["unleased_click"] == "lease_not_held"
          and summary["stale_click"] == "capture_superseded"
          and summary["post_release_click"] == "lease_not_held")
    return 0 if ok else 4


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("run-bounded")
    p.add_argument("--timeout", type=float, required=True)
    p.add_argument("argv", nargs=argparse.REMAINDER)
    p.set_defaults(fn=cmd_bounded)
    p = sub.add_parser("jwks"); p.add_argument("key"); p.add_argument("out"); p.set_defaults(fn=cmd_jwks)
    p = sub.add_parser("token")
    for name in ("key", "issuer", "audience", "subject"):
        p.add_argument(name)
    p.set_defaults(fn=cmd_token)
    p = sub.add_parser("tls-forward")
    for name in ("chain", "key", "upstream", "portfile"):
        p.add_argument(name)
    p.add_argument("--bind-port", type=int, default=0)
    p.set_defaults(fn=cmd_tls_forward)
    p = sub.add_parser("redis-clean")
    p.add_argument("address"); p.add_argument("db", type=int); p.add_argument("namespace")
    p.set_defaults(fn=cmd_redis_clean)
    p = sub.add_parser("consumer")
    for name in ("--consumer-port", "--device", "--service", "--ca", "--token-file", "--state", "--out", "--text"):
        p.add_argument(name, required=True)
    p.add_argument("--consumer-host", choices=CONSUMER_HOSTS, default=CONSUMER_HOSTS[0])
    p.add_argument("--reset-entry", action="store_true")
    p.add_argument("--controller-tokens", nargs=2, metavar=("PEER_FILE", "UNGRANTED_FILE"))
    p.set_defaults(fn=cmd_consumer)
    p = sub.add_parser("lease-revocation")
    for name in ("--consumer-port", "--device", "--service", "--ca", "--holder-token-file",
                 "--competitor-token-file", "--request-path", "--signal-path", "--out", "--run-id"):
        p.add_argument(name, required=True)
    p.add_argument("--consumer-host", choices=CONSUMER_HOSTS, default=CONSUMER_HOSTS[0])
    p.add_argument("--signal-timeout", type=float, default=15)
    p.add_argument("--max-elapsed-ms", type=int, default=30_000)
    p.add_argument("--lease-idle-expiry-ms", type=int, default=300_000)
    p.set_defaults(fn=cmd_lease_revocation)
    p = sub.add_parser("backend-witness")
    p.add_argument("--run-id", required=True)
    p.add_argument("--out", required=True)
    p.set_defaults(fn=cmd_backend_witness)
    p = sub.add_parser("m5-c23-recovery")
    for name in ("--consumer-port", "--device", "--service", "--ca", "--token-file", "--state", "--out"):
        p.add_argument(name, required=True)
    p.add_argument("--consumer-host", choices=CONSUMER_HOSTS, default=CONSUMER_HOSTS[0])
    p.add_argument("--nonce", required=True)
    p.add_argument("--ready-file", required=True)
    p.add_argument("--go-file", required=True)
    p.add_argument("--timeout", type=float, default=90)
    p.set_defaults(fn=cmd_c23_recovery)
    p = sub.add_parser("m5-c23-verdict")
    p.add_argument("--consumer", required=True)
    p.add_argument("--guest", required=True)
    p.add_argument("--out", required=True)
    p.set_defaults(fn=cmd_c23_verdict)
    args = parser.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
