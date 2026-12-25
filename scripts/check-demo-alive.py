#!/usr/bin/env python3
"""Ask each hosted demo relay whether it is ready, as any caller could.

Task row DEP-28.  The AWS demo's relay was down from 2026-12-24 to 2026-12-26
and nothing noticed: the web page in front of it kept answering 200.  This
asks the relay itself.  `GET /readyz` answers `200 {"status":"ready"}` only
while the relay serves and can use its Redis.

It needs no credential and sends none.  An address that does not answer, or
answers anything but ready, fails after --attempts tries; it is never
counted as passing.  `--private-ca URL` is for a relay whose certificate
comes from a private authority: the answer is still required, the chain is
not checked, so that line proves the relay is up and not who it is.

Exit status: 0 every relay is ready; 1 at least one is not; 64 usage.

This does not send a request through a relay to a connected machine.  That
needs a caller's credential and is deliberately not here.
"""

from __future__ import annotations

import argparse
import json
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

TIMEOUT_S = 15
READY = {"status": "ready"}


def safe(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    local = parts.hostname in {"127.0.0.1", "localhost"}
    if parts.scheme != "https" and not (parts.scheme == "http" and local):
        raise ValueError(f"{url}: only https addresses are asked")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ValueError(f"{url}: no credentials, query or fragment")
    if not parts.hostname or not parts.path.startswith("/"):
        raise ValueError(f"{url}: give the whole address, such as https://host/readyz")
    return url


def ask(url: str, verify_chain: bool) -> str | None:
    """Return None when the relay says it is ready, else what it did instead."""
    context = ssl.create_default_context()
    if not verify_chain:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    # No redirects and no proxy: the answer has to come from this address.
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=context),
        NoRedirect(),
    )
    try:
        with opener.open(url, timeout=TIMEOUT_S) as response:
            status, body = response.status, response.read(4096)
    except urllib.error.HTTPError as error:
        return f"answered {error.code}"
    except (urllib.error.URLError, OSError, ssl.SSLError) as error:
        reason = getattr(error, "reason", error)
        return f"did not answer ({reason})"
    if status != 200:
        return f"answered {status}"
    try:
        answer = json.loads(body)
    except ValueError:
        return "answered 200 with something that is not the relay's ready answer"
    if answer != READY:
        return "answered 200 with something that is not the relay's ready answer"
    return None


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: ANN002, ANN003
        return None


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("url", nargs="*", help="a relay's /readyz, chain checked")
    parser.add_argument("--private-ca", action="append", default=[], metavar="URL",
                        help="a relay's /readyz behind a private authority: chain not checked")
    parser.add_argument("--attempts", type=int, default=3)
    parser.add_argument("--pause", type=float, default=20.0, help="seconds between attempts")
    try:
        args = parser.parse_args(argv)
    except SystemExit as stop:
        return 0 if stop.code == 0 else 64
    targets = [(url, True) for url in args.url] + [(url, False) for url in args.private_ca]
    try:
        if not targets:
            raise ValueError("name at least one address")
        if not 1 <= args.attempts <= 10 or not 0 <= args.pause <= 120:
            raise ValueError("--attempts is 1 to 10 and --pause 0 to 120 seconds")
        for url, _ in targets:
            safe(url)
    except ValueError as error:
        print(f"check-demo-alive: {error}", file=sys.stderr)
        return 64

    failed = 0
    for url, verify_chain in targets:
        problem = "not asked"
        for attempt in range(1, args.attempts + 1):
            problem = ask(url, verify_chain)
            if problem is None:
                break
            if attempt < args.attempts:
                time.sleep(args.pause)
        note = "" if verify_chain else " (chain not checked: private authority)"
        if problem is None:
            print(f"ok    {url} is ready{note}")
        else:
            failed += 1
            print(f"FAIL  {url} {problem}, {args.attempts} time(s) over "
                  f"{int(args.pause * (args.attempts - 1))} s{note}")
            print(f"::error title=A demo relay is not ready::{url} {problem}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
