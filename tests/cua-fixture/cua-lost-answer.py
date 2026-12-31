#!/usr/bin/env python3
"""Fixed loopback CUA adapter for opted-in M5 guest fault tests.

Lost-answer uses ADDRESS_FILE.m5-lost-NONCE.arm; cancellation uses the
nonce-scoped ADDRESS_FILE.m5-cancel-NONCE arm and release files. No HTTP
request can arm either case. This process accepts only the pinned CUA health,
discovery and command routes, and forwards them only to the wrapper's
loopback backend.
"""

from __future__ import annotations

import argparse
import http.client
import http.server
import json
import os
import re
import secrets
import socket
import stat
import sys
import tempfile
import time
from pathlib import Path


NONCE_PATTERN = re.compile(r"\A[0-9a-f]{12}\Z")
RUN_ID_PATTERN = re.compile(r"\A[0-9a-f]{32}\Z")
MAX_REQUEST_BYTES = 64 * 1024
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
BACKEND_TIMEOUT_SECONDS = 30
HANDLER_TIMEOUT_SECONDS = 35
PROCESS_LOSS_HOLD_SECONDS = 8
DISCOVERY_PATH = "/commands"
HEALTH_PATH = "/status"
COMMAND_PATH = "/cmd"


def valid_nonce(value: str) -> bool:
    return isinstance(value, str) and NONCE_PATTERN.fullmatch(value) is not None


def fixed_route(method: str, path: str) -> bool:
    """Return true only for the three pinned CUA routes and their methods."""
    return (method == "GET" and path in (DISCOVERY_PATH, HEALTH_PATH)) or (
        method == "POST" and path == COMMAND_PATH
    )


def is_left_click_request(method: str, path: str, body: bytes) -> bool:
    if method != "POST" or path != COMMAND_PATH:
        return False
    try:
        command = json.loads(body)
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError, RecursionError):
        return False
    return isinstance(command, dict) and command.get("command") == "left_click"


def backend_click_succeeded(status: int, body: bytes) -> bool:
    """Validate one complete pinned `/cmd` result, not its HTTP status alone."""
    if status != 200 or not body.endswith(b"\n\n"):
        return False
    try:
        frame = body[:-2].decode("utf-8")
        if not frame.startswith("data: ") or "\n" in frame or "\r" in frame:
            return False
        result = json.loads(frame[len("data: "):])
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        return False
    return isinstance(result, dict) and result.get("success") is True


def _read_arm(path: Path, nonce: str) -> bool:
    """Read a regular, non-symlink arm file without blocking on special files."""
    flags = os.O_RDONLY
    flags |= getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError:
        return False
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            return False
        chunks = []
        remaining = 128
        while remaining:
            chunk = os.read(descriptor, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        value = b"".join(chunks)
        if value != nonce.encode("ascii") + b"\n":
            return False
        try:
            current = os.stat(path, follow_symlinks=False)
            if (current.st_dev, current.st_ino) != (metadata.st_dev, metadata.st_ino):
                return False
            os.unlink(path)
        except OSError:
            return False
        return True
    finally:
        os.close(descriptor)


def evidence_paths(address_file: str | os.PathLike[str], nonce: str) -> tuple[Path, Path]:
    base = os.fspath(address_file)
    return (Path(base + f".m5-lost-{nonce}.arm"),
            Path(base + f".m5-lost-{nonce}.json"))


def cancellation_paths(address_file: str | os.PathLike[str], nonce: str) -> tuple[Path, Path, Path, Path]:
    base = os.fspath(address_file)
    stem = Path(base + f".m5-cancel-{nonce}")
    return (Path(str(stem) + ".arm"), Path(str(stem) + ".checkpoint"),
            Path(str(stem) + ".release"), Path(str(stem) + ".json"))


class FaultState:
    """Nonce-scoped one-shot state with payload-free atomic evidence."""

    def __init__(self, address_file: str | os.PathLike[str], nonce: str,
                 *, run_id: str | None = None, process_loss_generation: str | None = None):
        if not valid_nonce(nonce):
            raise ValueError("invalid M5 lost-answer nonce")
        self.arm_path, self.evidence_path = evidence_paths(address_file, nonce)
        if os.path.lexists(self.arm_path) or os.path.lexists(self.evidence_path):
            raise FileExistsError("stale M5 lost-answer arm or evidence exists")
        if run_id is not None and RUN_ID_PATTERN.fullmatch(run_id) is None:
            raise ValueError("invalid M5 lost-answer run id")
        self.nonce = nonce
        self.run_id = run_id or secrets.token_hex(16)
        if process_loss_generation is not None and RUN_ID_PATTERN.fullmatch(process_loss_generation) is None:
            raise ValueError("invalid backend generation")
        self.process_loss_generation = process_loss_generation
        self.process_loss_marker = Path(f"{os.fspath(address_file)}.m5-process-loss-{nonce}.success")
        if process_loss_generation is not None and os.path.lexists(self.process_loss_marker):
            raise FileExistsError("stale process-loss marker")
        self.armed = False
        self.armed_click_dispatches = 0
        self.replies_dropped = 0
        self.backend_succeeded = False

    def begin_left_click_dispatch(self) -> bool:
        """Consume the local arm and persist the next dispatch count first."""
        if not self.armed and _read_arm(self.arm_path, self.nonce):
            self.armed = True
        if not self.armed:
            return False
        previous = self.armed_click_dispatches
        self.armed_click_dispatches += 1
        try:
            self._write_evidence()
        except OSError:
            self.armed_click_dispatches = previous
            raise
        return True

    def should_drop_successful_reply(self, backend_succeeded: bool) -> bool:
        """Drop only the first full, validated successful result after arming."""
        if not self.armed or not backend_succeeded or self.replies_dropped != 0:
            return False
        self.replies_dropped = 1
        self.backend_succeeded = True
        try:
            self._write_evidence()
        except OSError:
            self.replies_dropped = 0
            self.backend_succeeded = False
            return False
        return True

    def hold_reply_for_process_loss(self) -> None:
        generation = self.process_loss_generation
        if generation is None:
            return
        with tempfile.NamedTemporaryFile(dir=self.process_loss_marker.parent) as marker:
            marker.write(f"click-success {self.nonce} {generation}\n".encode("ascii"))
            marker.flush()
            os.link(marker.name, self.process_loss_marker)
        # The wrapper shuts this adapter down after joining the backend.
        # An unconsumed marker must never release a successful reply.
        time.sleep(PROCESS_LOSS_HOLD_SECONDS)

    def _write_evidence(self) -> None:
        document = {
            "run_id": self.run_id,
            "nonce": self.nonce,
            "armed_click_dispatches": self.armed_click_dispatches,
            "replies_dropped": self.replies_dropped,
            "backend_succeeded": self.backend_succeeded,
        }
        directory = self.evidence_path.parent
        descriptor, temporary = tempfile.mkstemp(
            prefix=f".{self.evidence_path.name}.tmp-", dir=directory
        )
        try:
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8") as output:
                descriptor = -1
                output.write(json.dumps(document, sort_keys=True, separators=(",", ":")))
                output.write("\n")
                output.flush()
                os.fsync(output.fileno())
            os.replace(temporary, self.evidence_path)
            temporary = ""
            if hasattr(os, "O_DIRECTORY"):
                try:
                    directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
                    try:
                        os.fsync(directory_fd)
                    finally:
                        os.close(directory_fd)
                except OSError:
                    # The atomic rename already published a complete 0600 file.
                    # A directory-fsync failure cannot undo that publication.
                    pass
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            if temporary:
                try:
                    os.unlink(temporary)
                except FileNotFoundError:
                    pass


class CancellationState:
    """One nonce-scoped successful click held after dispatch for caller abort."""

    def __init__(self, address_file: str | os.PathLike[str], nonce: str,
                 *, run_id: str | None = None, release_timeout: float = 20.0):
        if not valid_nonce(nonce):
            raise ValueError("invalid M5 cancellation nonce")
        self.arm_path, self.checkpoint_path, self.release_path, self.evidence_path = (
            cancellation_paths(address_file, nonce)
        )
        if any(os.path.lexists(path) for path in (
                self.arm_path, self.checkpoint_path, self.release_path, self.evidence_path)):
            raise FileExistsError("stale M5 cancellation evidence exists")
        if run_id is not None and RUN_ID_PATTERN.fullmatch(run_id) is None:
            raise ValueError("invalid M5 cancellation run id")
        if release_timeout <= 0:
            raise ValueError("release timeout must be positive")
        self.nonce = nonce
        self.run_id = run_id or secrets.token_hex(16)
        self.release_timeout = release_timeout
        self.armed = False
        self.armed_click_dispatches = 0
        self.backend_succeeded = False
        self.checkpoint_reached = False
        self.release_seen = False
        self.release_timed_out = False

    def begin_left_click_dispatch(self) -> bool:
        """Persist each armed click request before forwarding it to the backend."""
        if not self.armed and _read_arm(self.arm_path, self.nonce):
            self.armed = True
        if not self.armed:
            return False
        previous = self.armed_click_dispatches
        self.armed_click_dispatches += 1
        try:
            self._write_evidence()
        except OSError:
            self.armed_click_dispatches = previous
            raise
        return True

    def should_drop_successful_reply(self, backend_succeeded: bool) -> bool:
        """Hold the first successful reply until the host has aborted its caller.

        The method name matches the shared adapter handler. Cancellation mode
        deliberately returns false after release, preserving the normal
        backend reply path; the disconnected caller has already been killed.
        """
        if not self.armed or not backend_succeeded or self.checkpoint_reached:
            return False
        self.backend_succeeded = True
        self.checkpoint_reached = True
        self._write_evidence()
        self._write_checkpoint()
        deadline = time.monotonic() + self.release_timeout
        while time.monotonic() < deadline:
            if _read_arm(self.release_path, self.nonce):
                self.release_seen = True
                self._write_evidence()
                return False
            time.sleep(0.025)
        self.release_timed_out = True
        self._write_evidence()
        return False

    def _write_checkpoint(self) -> None:
        document = {
            "schema": "agentuplink.m5-cua-cancel-checkpoint.v1",
            "run_id": self.run_id,
            "nonce": self.nonce,
            "phase": "post_dispatch_backend_success",
        }
        descriptor, temporary = tempfile.mkstemp(
            prefix=f".{self.checkpoint_path.name}.tmp-", dir=self.checkpoint_path.parent
        )
        try:
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8") as output:
                descriptor = -1
                output.write(json.dumps(document, sort_keys=True, separators=(",", ":")))
                output.write("\n")
                output.flush()
                os.fsync(output.fileno())
            os.link(temporary, self.checkpoint_path)
            os.unlink(temporary)
            temporary = ""
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            if temporary:
                try:
                    os.unlink(temporary)
                except FileNotFoundError:
                    pass

    def _write_evidence(self) -> None:
        document = {
            "run_id": self.run_id,
            "nonce": self.nonce,
            "armed_click_dispatches": self.armed_click_dispatches,
            "backend_succeeded": self.backend_succeeded,
            "checkpoint_reached": self.checkpoint_reached,
            "release_seen": self.release_seen,
            "release_timed_out": self.release_timed_out,
        }
        descriptor, temporary = tempfile.mkstemp(
            prefix=f".{self.evidence_path.name}.tmp-", dir=self.evidence_path.parent
        )
        try:
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8") as output:
                descriptor = -1
                output.write(json.dumps(document, sort_keys=True, separators=(",", ":")))
                output.write("\n")
                output.flush()
                os.fsync(output.fileno())
            os.replace(temporary, self.evidence_path)
            temporary = ""
            if hasattr(os, "O_DIRECTORY"):
                try:
                    directory_fd = os.open(self.evidence_path.parent,
                                           os.O_RDONLY | os.O_DIRECTORY)
                    try:
                        os.fsync(directory_fd)
                    finally:
                        os.close(directory_fd)
                except OSError:
                    pass
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            if temporary:
                try:
                    os.unlink(temporary)
                except FileNotFoundError:
                    pass


class AdapterServer(http.server.HTTPServer):
    request_queue_size = 8

    def __init__(self, bind_port: int, backend_port: int, state: FaultState):
        self.backend_port = backend_port
        self.fault_state = state
        super().__init__(("127.0.0.1", bind_port), AdapterHandler)

    def handle_error(self, _request, _client_address):
        # Never print request bytes, response bytes, headers, or exception data.
        return


class AdapterHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "cua-test-adapter"
    sys_version = ""

    def setup(self):
        super().setup()
        self.connection.settimeout(HANDLER_TIMEOUT_SECONDS)

    def log_message(self, _format, *_args):
        return

    def do_GET(self):
        if not fixed_route("GET", self.path):
            self._respond(404, b"not found\n", "text/plain")
            return
        if self.headers.get("Transfer-Encoding") or self._content_length() not in (0, None):
            self._respond(400, b"invalid request\n", "text/plain")
            return
        self._proxy("GET", self.path, b"")

    def do_POST(self):
        if not fixed_route("POST", self.path):
            self._respond(404, b"not found\n", "text/plain")
            return
        if self.headers.get("Transfer-Encoding"):
            self._respond(400, b"invalid request\n", "text/plain")
            return
        if self.headers.get_content_type() != "application/json":
            self._respond(415, b"unsupported media type\n", "text/plain")
            return
        content_length = self._content_length()
        if content_length is None or content_length < 1:
            self._respond(411, b"content length required\n", "text/plain")
            return
        if content_length > MAX_REQUEST_BYTES:
            self._respond(413, b"request too large\n", "text/plain")
            return
        body = self.rfile.read(content_length)
        if len(body) != content_length:
            self._respond(400, b"incomplete request\n", "text/plain")
            return
        self._proxy("POST", COMMAND_PATH, body)

    def _content_length(self) -> int | None:
        values = self.headers.get_all("Content-Length", [])
        if not values:
            return None
        if len(values) != 1:
            return -1
        try:
            value = int(values[0], 10)
        except ValueError:
            return -1
        return value if value >= 0 else -1

    def _proxy(self, method: str, path: str, body: bytes):
        left_click = is_left_click_request(method, path, body)
        armed_dispatch = False
        if left_click:
            try:
                armed_dispatch = self.server.fault_state.begin_left_click_dispatch()
            except OSError:
                self._respond(503, b"test evidence unavailable\n", "text/plain")
                return

        connection = http.client.HTTPConnection(
            "127.0.0.1", self.server.backend_port, timeout=BACKEND_TIMEOUT_SECONDS
        )
        try:
            headers = {"Host": f"127.0.0.1:{self.server.backend_port}"}
            if method == "POST":
                headers["Content-Type"] = "application/json"
            connection.request(method, path, body=body if method == "POST" else None,
                               headers=headers)
            response = connection.getresponse()
            expected_length = response.length
            response_body = response.read(MAX_RESPONSE_BYTES + 1)
            if len(response_body) > MAX_RESPONSE_BYTES:
                self._respond(502, b"backend response too large\n", "text/plain")
                return
            if expected_length is not None and len(response_body) != expected_length:
                self._respond(502, b"incomplete backend response\n", "text/plain")
                return
            status = response.status
            content_type = response.getheader("Content-Type") or "application/octet-stream"
            if (len(content_type) > 256
                    or any(ord(character) < 32 or ord(character) > 126
                           for character in content_type)):
                content_type = "application/octet-stream"
        except (http.client.HTTPException, OSError, TimeoutError):
            self._respond(502, b"backend unavailable\n", "text/plain")
            return
        finally:
            connection.close()

        if left_click and armed_dispatch:
            successful = backend_click_succeeded(status, response_body)
            if self.server.fault_state.should_drop_successful_reply(successful):
                try:
                    self.server.fault_state.hold_reply_for_process_loss()
                finally:
                    self._close_without_response()
                return
        self._respond(status, response_body, content_type)

    def _respond(self, status: int, body: bytes, content_type: str):
        self.close_connection = True
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if body:
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, OSError):
            self.close_connection = True

    def _close_without_response(self):
        self.close_connection = True
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.connection.close()
        except OSError:
            pass


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("lost-answer", "cancel-after-dispatch"),
                        default="lost-answer")
    parser.add_argument("--address-file", required=True)
    parser.add_argument("--nonce", required=True)
    parser.add_argument("--backend-port", required=True, type=int)
    parser.add_argument("--bind-port", required=True, type=int)
    parser.add_argument("--process-loss-generation")
    args = parser.parse_args(argv)
    if not valid_nonce(args.nonce):
        parser.error("nonce must be exactly 12 lowercase hexadecimal characters")
    if not 1 <= args.backend_port <= 65535 or not 1 <= args.bind_port <= 65535:
        parser.error("ports must be in 1..65535")
    if args.backend_port == args.bind_port:
        parser.error("adapter and backend ports must differ")
    return args


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    try:
        if args.mode == "cancel-after-dispatch":
            if args.process_loss_generation is not None:
                raise ValueError("cancellation and backend loss require separate runs")
            state = CancellationState(args.address_file, args.nonce)
        else:
            state = FaultState(args.address_file, args.nonce,
                               process_loss_generation=args.process_loss_generation)
        server = AdapterServer(args.bind_port, args.backend_port, state)
    except (FileExistsError, OSError, ValueError):
        print("cua-fixture-adapter: refusing stale evidence or unavailable loopback port",
              file=sys.stderr)
        return 2
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        return 130
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
