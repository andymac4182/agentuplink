#!/usr/bin/env python3
"""Report how long the TLS certificate a server presents has left to run.

Task row M6-C827.  The hosted relay's server certificate expired unnoticed on
2026-12-24 and every device handshake was refused for a day, because nothing
looked at the date.  This reads the leaf certificate each endpoint presents
(or a PEM file), prints its subject, issuer and expiry, warns below
--warn-days and exits non-zero below --fail-days.

It needs no credential.  The handshake is not verified against a CA and no
client certificate is sent: the server's certificate arrives before the
server asks for one, so the device listener (mutual TLS) can be read too.
That also means this says nothing about whether the chain is trusted, only
when the presented leaf stops being valid.

Exit status: 0 every certificate has more than --fail-days left; 1 at least
one is inside --fail-days or already expired; 2 a certificate could not be
read (an endpoint that cannot be read is never counted as passing); 64 usage.

Uses the `openssl` on PATH, or the one named by OPENSSL.  A relay that only
accepts the X25519MLKEM768 group or presents an ML-DSA leaf needs OpenSSL 3.5
or later.
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import re
import subprocess
import sys
import time

RENEW_DOC = "docs/deploy-fly.md#652-renewing-the-relays-server-certificate"
ENDPOINT = re.compile(r"^(?P<host>[A-Za-z0-9.-]{1,253}):(?P<port>[0-9]{1,5})$")
PEM = re.compile(
    r"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----"
)
ATTEMPTS = 3
HANDSHAKE_TIMEOUT_S = 20


class Unreadable(Exception):
    """The certificate could not be fetched or parsed."""


def openssl() -> str:
    return os.environ.get("OPENSSL") or "openssl"


def run(args: list[str], stdin: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [openssl(), *args],
        input=stdin,
        capture_output=True,
        text=True,
        timeout=HANDSHAKE_TIMEOUT_S,
        check=False,
    )


def fetch_leaf(host: str, port: str) -> str:
    """Return the PEM of the first certificate the endpoint presents."""
    last = "no attempt made"
    for attempt in range(1, ATTEMPTS + 1):
        try:
            done = run(
                ["s_client", "-connect", f"{host}:{port}", "-servername", host],
                stdin="",
            )
        except subprocess.TimeoutExpired:
            last = f"no TLS handshake within {HANDSHAKE_TIMEOUT_S} s"
        except OSError as error:
            raise Unreadable(f"cannot run {openssl()}: {error}") from error
        else:
            found = PEM.search(done.stdout)
            if found:
                return found.group(0)
            tail = (done.stderr.strip().splitlines() or ["no output"])[-1]
            last = f"no certificate presented ({tail[:200]})"
        if attempt < ATTEMPTS:
            time.sleep(5 * attempt)
    raise Unreadable(f"{last}, after {ATTEMPTS} attempts")


def describe(pem: str) -> tuple[str, str, dt.datetime]:
    """Return (subject, issuer, not-after in UTC) for one PEM certificate."""
    try:
        done = run(["x509", "-noout", "-subject", "-issuer", "-enddate"], stdin=pem)
    except subprocess.TimeoutExpired as error:
        raise Unreadable("openssl x509 did not finish") from error
    except OSError as error:
        raise Unreadable(f"cannot run {openssl()}: {error}") from error
    if done.returncode != 0:
        tail = (done.stderr.strip().splitlines() or ["no output"])[-1]
        raise Unreadable(f"openssl could not parse the certificate ({tail[:200]})")
    fields = dict(
        line.split("=", 1) for line in done.stdout.splitlines() if "=" in line
    )
    try:
        # OpenSSL prints e.g. "Mar 25 13:46:29 2027 GMT"; the day may be
        # space padded.
        not_after = dt.datetime.strptime(
            " ".join(fields["notAfter"].split()), "%b %d %H:%M:%S %Y GMT"
        ).replace(tzinfo=dt.timezone.utc)
    except (KeyError, ValueError) as error:
        raise Unreadable(f"unexpected openssl output: {done.stdout!r}") from error
    return (
        fields.get("subject", "?").strip(),
        fields.get("issuer", "?").strip(),
        not_after,
    )


def annotate(level: str, title: str, message: str) -> None:
    """Print a line a person can read and, on GitHub, an annotation."""
    print(f"{level.upper()}: {message}")
    if os.environ.get("GITHUB_ACTIONS") == "true":
        # One line, with the characters the workflow-command syntax reserves
        # escaped.  Every value here comes from this script or a certificate
        # field, never from a workflow input.
        escaped = (
            message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        )
        safe_title = title.replace("%", "%25").replace(",", "%2C").replace(":", "%3A")
        print(f"::{level} title={safe_title}::{escaped}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Warn or fail when a served TLS certificate is close to expiry."
    )
    parser.add_argument("endpoints", nargs="*", metavar="HOST:PORT")
    parser.add_argument(
        "--pem",
        action="append",
        default=[],
        metavar="FILE",
        help="also check the first certificate in this PEM file",
    )
    parser.add_argument("--warn-days", type=int, default=30)
    parser.add_argument("--fail-days", type=int, default=7)
    try:
        args = parser.parse_args()
    except SystemExit as stop:
        return 0 if stop.code == 0 else 64
    if not args.endpoints and not args.pem:
        print("usage: give at least one HOST:PORT or --pem FILE", file=sys.stderr)
        return 64
    if args.fail_days < 0 or args.warn_days < args.fail_days:
        print("usage: need 0 <= --fail-days <= --warn-days", file=sys.stderr)
        return 64

    targets: list[tuple[str, str, str | None, str | None]] = []
    for endpoint in args.endpoints:
        match = ENDPOINT.match(endpoint)
        if not match or not 0 < int(match["port"]) < 65536:
            print(f"usage: not HOST:PORT: {endpoint!r}", file=sys.stderr)
            return 64
        targets.append((endpoint, "served by", match["host"], match["port"]))
    for path in args.pem:
        targets.append((path, "in file", None, None))

    now = dt.datetime.now(dt.timezone.utc)
    print(
        f"checked at {now:%Y-%m-%dT%H:%M:%SZ}; warn below {args.warn_days} days, "
        f"fail below {args.fail_days} days"
    )
    expiring = unreadable = 0
    for name, how, host, port in targets:
        try:
            if host is not None and port is not None:
                pem = fetch_leaf(host, port)
            else:
                with open(name, encoding="ascii", errors="replace") as handle:
                    found = PEM.search(handle.read())
                if not found:
                    raise Unreadable("no PEM certificate in the file")
                pem = found.group(0)
            subject, issuer, not_after = describe(pem)
        except (Unreadable, OSError) as error:
            unreadable += 1
            annotate(
                "error",
                f"certificate {how} {name} could not be read",
                f"{error}. This check did not establish an expiry date for {name}; "
                "it is not a pass.",
            )
            continue

        left = not_after - now
        days = left.total_seconds() / 86400
        what = (
            f"certificate {how} {name} ({subject}; issuer {issuer}) "
            f"expires {not_after:%Y-%m-%dT%H:%M:%SZ}"
        )
        renew = f"Renew it with the steps in {RENEW_DOC}."
        if days < 0:
            expiring += 1
            annotate(
                "error",
                f"certificate {how} {name} has expired",
                f"{what}, {-days:.1f} days ago. New TLS handshakes are being "
                f"refused by clients now. {renew}",
            )
        elif days < args.fail_days:
            expiring += 1
            annotate(
                "error",
                f"certificate {how} {name} expires in {days:.1f} days",
                f"{what}, in {days:.1f} days, inside the {args.fail_days}-day limit. "
                f"After that every new TLS handshake is refused. {renew}",
            )
        elif days < args.warn_days:
            annotate(
                "warning",
                f"certificate {how} {name} expires in {days:.1f} days",
                f"{what}, in {days:.1f} days, inside the {args.warn_days}-day "
                f"warning window. {renew}",
            )
        else:
            print(f"OK: {what}, in {days:.1f} days")

    if unreadable:
        return 2
    return 1 if expiring else 0


if __name__ == "__main__":
    sys.exit(main())
