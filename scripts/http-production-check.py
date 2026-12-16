#!/usr/bin/env python3
"""Bounded, read-only HTTP proxy smoke check for an operator.

The checker deliberately uses a curl binary linked with a recent OpenSSL.  The
Python ``ssl`` module does not expose a portable way to restrict TLS 1.3 named
groups, so silently using it would make a classical-only connection look like
the strict client profile.  Every request below passes TLS 1.3 and the one
hybrid group explicitly.

Only status codes are retained.  Request bodies are never sent, response
bodies go directly to the null device with a transfer limit, and no credential or request
input is included in diagnostics.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from functools import partial
from ipaddress import ip_address
import os
import re
import shutil
import subprocess
import sys
from typing import Callable, Sequence, TextIO
from urllib.parse import urlsplit
from uuid import UUID


SERVICE_HEADER = "X-Service-ID"
DIRECT_HEADER = "X-Exit-Node-ID"
GROUP_HEADER = "X-Exit-Node-Group-ID"
HYBRID_GROUP = "X25519MLKEM768"
SAFE_PATHS = frozenset({"/status", "/status?detail=1"})
DEFAULT_PATH = "/status?detail=1"

# These are deliberately small enough for an operator smoke check.  The
# status fixture is a tiny response; a large response is a failed check, not a
# reason to let this diagnostic consume arbitrary memory or disk.
MAX_RESPONSE_BYTES = 64 * 1024
MAX_TOKEN_BYTES = 16 * 1024
MAX_AUTHORITY_BYTES = 255
MAX_MEMBERS = 32
CURL_CONNECT_TIMEOUT_SECONDS = 10
CURL_MAX_TIME_SECONDS = 30
MIN_CURL_VERSION = (8, 4, 0)  # --max-filesize also covers chunked bodies
MIN_OPENSSL_VERSION = (3, 5, 0)


class CheckError(Exception):
    """An error carrying only a closed-vocabulary, safe output code."""

    def __init__(self, code: str, exit_code: int = 1) -> None:
        super().__init__()
        self.code = code
        self.exit_code = exit_code


class UsageError(Exception):
    """An argparse failure without reflecting an argument value."""


class SafeArgumentParser(argparse.ArgumentParser):
    """Argument parser whose errors never echo caller-provided values."""

    def error(self, _message: str) -> None:  # pragma: no cover - argparse calls this
        raise UsageError


@dataclass(frozen=True)
class CheckConfig:
    origin: str
    path: str
    service_id: str
    group_id: str
    exit_node_ids: tuple[str, ...]
    ca_file: str | None = None


StatusGetter = Callable[..., int]


def _invalid() -> CheckError:
    return CheckError("invalid-input", exit_code=2)


def _version_tuple(value: str) -> tuple[int, int, int] | None:
    match = re.search(r"(?<!\d)(\d+)\.(\d+)\.(\d+)(?!\d)", value)
    if match is None:
        return None
    return tuple(int(part) for part in match.groups())


def validate_origin(value: str) -> str:
    """Reject paths, userinfo, curl URL expansion, empty ports and controls."""
    if not isinstance(value, str) or not re.fullmatch(
        r"https://(?:[A-Za-z0-9.-]+|\[[A-Fa-f0-9:.]+\])(?::[0-9]{1,5})?/?", value
    ):
        raise _invalid()
    try:
        origin = urlsplit(value)
        if not origin.hostname or len(origin.netloc) > MAX_AUTHORITY_BYTES or origin.port == 0:
            raise _invalid()
        host = origin.hostname
        if ":" in host or re.fullmatch(r"[0-9.]+", host):
            ip_address(host)  # Do not accept curl's shorthand numeric IPv4 forms.
        elif any(
            not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in host.split(".")
        ):
            raise _invalid()
    except ValueError:
        raise _invalid() from None
    return value.removesuffix("/")


def validate_path(value: str) -> str:
    """Accept only the two read-only status targets used by the fixture."""

    if not isinstance(value, str) or value not in SAFE_PATHS:
        raise _invalid()
    return value


def validate_uuid(value: str) -> str:
    """Return a canonical non-nil UUID, or a value-independent input error."""

    if not isinstance(value, str) or len(value) > 64:
        raise _invalid()
    try:
        parsed = UUID(value)
    except (AttributeError, ValueError):
        raise _invalid() from None
    if parsed.int == 0:
        raise _invalid()
    return str(parsed)


def validate_token(value: str) -> str:
    if not isinstance(value, str) or not 0 < len(value) <= MAX_TOKEN_BYTES:
        raise _invalid()
    if not re.fullmatch(r"[!-~]+", value):
        raise _invalid()
    return value


def read_token(stream: TextIO | object) -> str:
    """Require a pipe or redirected file. Never prompt with terminal echo."""
    source = getattr(stream, "buffer", stream)
    try:
        if source.isatty():
            raise CheckError("pipe-token-on-stdin", exit_code=2)
        value = source.read(MAX_TOKEN_BYTES + 3)
        if isinstance(value, bytes):
            value = value.decode("ascii")
        if value.endswith("\r\n"):
            value = value[:-2]
        else:
            value = value.removesuffix("\n")
        return validate_token(value)
    except (OSError, UnicodeError, ValueError):
        raise _invalid() from None


def config_from_args(args: argparse.Namespace) -> CheckConfig:
    """Validate all caller-selected routing inputs without network access."""

    try:
        origin = validate_origin(args.origin)
        path = validate_path(args.path)
        service_id = validate_uuid(args.service_id)
        group_id = validate_uuid(args.group_id)
        raw_exit_nodes = tuple(args.exit_node_id or ())
        if not 1 <= len(raw_exit_nodes) <= MAX_MEMBERS:
            raise _invalid()
        exit_node_ids = tuple(validate_uuid(value) for value in raw_exit_nodes)
        if len(set(exit_node_ids)) != len(exit_node_ids):
            raise _invalid()
        ca_file = args.ca
        if ca_file is not None:
            if not isinstance(ca_file, str) or not ca_file or "\x00" in ca_file:
                raise _invalid()
            # Do not require existence here: curl reports an unreadable CA as
            # a safe, generic TLS failure, while offline argument tests remain
            # independent of the host filesystem.
        return CheckConfig(origin, path, service_id, group_id, exit_node_ids, ca_file)
    except AttributeError:
        raise _invalid() from None


def build_parser() -> argparse.ArgumentParser:
    parser = SafeArgumentParser(
        description=(
            "Bounded read-only HTTP proxy smoke check; read the bearer token "
            "from stdin."
        ),
        add_help=True,
        allow_abbrev=False,
    )
    parser.add_argument("--origin", required=True, help="bare HTTPS relay origin")
    parser.add_argument(
        "--path",
        default=DEFAULT_PATH,
        help="one fixed read-only status path: /status or /status?detail=1",
    )
    parser.add_argument("--service-id", required=True, help="service UUID")
    parser.add_argument("--group-id", required=True, help="exit-node group UUID")
    parser.add_argument(
        "--exit-node-id",
        action="append",
        required=True,
        help="direct exit-node UUID; repeat once per member",
    )
    parser.add_argument("--ca", help="optional PEM CA file for relay verification")
    return parser


def _curl_path() -> str:
    path = shutil.which("curl")
    if path is None:
        raise CheckError("strict-hybrid-curl-required")
    return path


def check_curl_capability(curl_path: str | None = None) -> str:
    """Require a curl/OpenSSL combination capable of strict hybrid TLS."""

    path = curl_path or _curl_path()
    try:
        version = subprocess.run(
            [path, "-q", "--version"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=5,
        )
        help_result = subprocess.run(
            [path, "-q", "--help", "all"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise CheckError("strict-hybrid-curl-required") from None
    if version.returncode != 0 or help_result.returncode != 0:
        raise CheckError("strict-hybrid-curl-required")
    try:
        text = version.stdout.decode("ascii", "strict")
        help_text = help_result.stdout.decode("ascii", "strict")
    except (AttributeError, UnicodeDecodeError):
        raise CheckError("strict-hybrid-curl-required") from None
    curl_version = _version_tuple(text.splitlines()[0] if text.splitlines() else "")
    openssl_match = re.search(r"\bOpenSSL/(\d+\.\d+\.\d+)", text)
    openssl_version = _version_tuple(openssl_match.group(1)) if openssl_match else None
    required_options = (
        "--curves",
        "--tlsv1.3",
        "--tls-max",
        "--proto",
        "--proto-redir",
        "--max-redirs",
        "--write-out",
        "--max-filesize",
    )
    if (
        curl_version is None
        or curl_version < MIN_CURL_VERSION
        or openssl_version is None
        or openssl_version < MIN_OPENSSL_VERSION
        or any(option not in help_text for option in required_options)
    ):
        raise CheckError("strict-hybrid-curl-required")
    return path


def _curl_args(
    curl_path: str,
    config: CheckConfig,
    selector_header: str,
    selector_id: str,
    token_present: bool,
) -> list[str]:
    """Build curl arguments; the bearer itself is intentionally not present."""

    args = [
        curl_path,
        "-q",  # ignore any operator/user curl configuration
        "--silent",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--noproxy",
        "*",
        "--tlsv1.3",
        "--tls-max",
        "1.3",
        "--curves",
        HYBRID_GROUP,
        "--connect-timeout",
        str(CURL_CONNECT_TIMEOUT_SECONDS),
        "--max-time",
        str(CURL_MAX_TIME_SECONDS),
        "--retry",
        "0",
        "--max-redirs",
        "0",
        "--request",
        "GET",
        "--write-out",
        "%{http_code}",
        "--globoff",
        "--output",
        os.devnull,
        "--max-filesize",
        str(MAX_RESPONSE_BYTES),
        "--header",
        f"{SERVICE_HEADER}: {config.service_id}",
        "--header",
        f"{selector_header}: {selector_id}",
    ]
    if config.ca_file is not None:
        args.extend(("--cacert", config.ca_file))
    if token_present:
        # curl reads the Authorization field from its stdin; it never appears
        # in argv, the environment or diagnostics.
        args.extend(("--header", "@-"))
    args.append(config.origin + config.path)
    return args


def curl_get(
    *, curl_path: str, config: CheckConfig, selector_header: str,
    selector_id: str, token: str | None,
) -> int:
    """curl discards the bounded body. The only stdout is the HTTP status."""
    result = subprocess.run(
        _curl_args(curl_path, config, selector_header, selector_id, token is not None),
        input=f"Authorization: Bearer {token}\n".encode("ascii") if token else b"",
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env={k: v for k, v in os.environ.items() if k != "SSLKEYLOGFILE"},
        timeout=CURL_MAX_TIME_SECONDS + 5,
        check=True,
    )
    if not re.fullmatch(rb"[1-5][0-9]{2}", result.stdout):
        raise CheckError("request-transport")
    return int(result.stdout)


def run_smoke(
    config: CheckConfig,
    token: str,
    *,
    status_getter: StatusGetter | None = None,
    curl_path: str | None = None,
) -> None:
    """Run exactly one unauthenticated, one group and N direct GET probes."""

    validate_token(token)
    if status_getter is None:
        status_getter = partial(curl_get, curl_path=curl_path or check_curl_capability())

    def probe(stage: str, header: str, identity: str, bearer: str | None, expected: int) -> None:
        try:
            status = status_getter(config=config, selector_header=header,
                                   selector_id=identity, token=bearer)
        except Exception:
            # Diagnostics from a failed process can include destination or request data.
            raise CheckError(f"{stage}-transport") from None
        if status != expected:
            raise CheckError("unauthenticated-refusal" if bearer is None else f"{stage}-status")

    probe("unauthenticated", GROUP_HEADER, config.group_id, None, 401)
    probe("group", GROUP_HEADER, config.group_id, token, 200)
    for member in config.exit_node_ids:
        probe("direct-member", DIRECT_HEADER, member, token, 200)


def main(
    argv: Sequence[str] | None = None,
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    parser = build_parser()
    output = stdout or sys.stdout
    errors = stderr or sys.stderr
    try:
        args = parser.parse_args(argv)
        config = config_from_args(args)
        curl_path = check_curl_capability()
        token = read_token(stdin or sys.stdin)
        run_smoke(config, token, curl_path=curl_path)
    except UsageError:
        print("FAIL: invalid-input", file=errors)
        return 2
    except CheckError as error:
        print(f"FAIL: {error.code}", file=errors)
        return error.exit_code
    except KeyboardInterrupt:
        print("FAIL: interrupted", file=errors)
        return 1
    print("PASS: unauthenticated, group, and direct-member checks", file=output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
