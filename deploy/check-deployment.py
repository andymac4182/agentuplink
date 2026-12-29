#!/usr/bin/env python3
"""Check that a relay runs the code it is meant to run.

A relay reports its version and source commit four ways
(crates/tunnel-relay-engine/src/build_identity.rs). This script reads one or more of
them and compares each with a git ref, `origin/main` unless told otherwise:

  --url URL        GET <URL>/version on a consumer listener (a live deployment)
  --metrics-url U  the tunnel_relay_build_info series of a private /metrics
  --binary PATH    `PATH --version` (an installed or freshly built binary)
  --image IMAGE    `tunnel-relay --version` inside a local container image,
                   and the image's org.opencontainers.image.revision label

It changes nothing anywhere: it reads, compares and exits.

Exit status:
  0  every target runs exactly the expected commit
  1  drift: a target runs another commit, a commit that is not on the
     expected ref, a local or unknown build, or serves an expired certificate
  2  the check itself could not be made (bad arguments, target unreachable,
     ref not found)

Examples:
  deploy/check-deployment.py --url https://relay.example.com
  deploy/check-deployment.py --url https://agentuplink-relay.fly.dev \\
      --cacert ~/agentuplink-fly/consumer-ca.pem
  deploy/check-deployment.py --binary /opt/agentuplink/tunnel-relay --expect v1.2.3
  deploy/check-deployment.py --image agentuplink-relay:main-0123abc --no-fetch

docs/deployment.md, "Which code is running", explains every answer it gives.
"""

from __future__ import annotations

import argparse
import datetime
import json
import re
import ssl
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
FULL_COMMIT = re.compile(r"[0-9a-f]{40}([0-9a-f]{24})?")
VERSION_LINE = re.compile(r"tunnel-relay (\S+) commit=(\S+)")
BUILD_INFO = re.compile(r'^tunnel_relay_build_info\{([^}]*)\} 1\s*$', re.MULTILINE)
LABEL = re.compile(r'(\w+)="([^"]*)"')
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
CERTIFICATE_WARNING_DAYS = 14
TIMEOUT_SECONDS = 10


class CheckError(Exception):
    """The check could not be made at all (exit 2)."""


@dataclass
class Result:
    target: str
    ok: bool
    summary: str
    version: str | None = None
    commit: str | None = None
    advice: str | None = None
    warnings: list[str] = field(default_factory=list)


def git(*arguments: str, repo: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *arguments],
        check=False,
        capture_output=True,
        text=True,
    )


def expected_commit(ref: str, *, repo: Path, fetch: bool) -> str:
    """Resolve `ref` to a full commit, fetching it first when it is remote."""
    if FULL_COMMIT.fullmatch(ref):
        return ref
    remote, _, branch = ref.partition("/")
    if fetch and branch and git("remote", "get-url", remote, repo=repo).returncode == 0:
        fetched = git("fetch", "--quiet", remote, branch, repo=repo)
        if fetched.returncode != 0:
            raise CheckError(
                f"could not fetch {ref}: {fetched.stderr.strip() or 'git fetch failed'}. "
                "Check the network, or pass --no-fetch to compare with the copy "
                "this checkout already has (which may be stale)."
            )
    resolved = git("rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}", repo=repo)
    commit = resolved.stdout.strip()
    if resolved.returncode != 0 or not FULL_COMMIT.fullmatch(commit):
        raise CheckError(
            f"{ref!r} is not a commit in {repo}. Pass --expect a branch, tag or full commit."
        )
    return commit


def describe_distance(commit: str, expected: str, ref: str, *, repo: Path) -> tuple[str, str]:
    """Say how `commit` relates to the expected one, and what to do about it."""
    if git("cat-file", "-e", f"{commit}^{{commit}}", repo=repo).returncode != 0:
        return (
            f"runs commit {commit[:12]}, which this checkout does not have",
            f"It was built from a commit that was never pushed, or from another repository. "
            f"Deploy {ref} ({expected[:12]}).",
        )
    when = git("show", "-s", "--format=%cI", commit, repo=repo).stdout.strip()
    if git("merge-base", "--is-ancestor", commit, expected, repo=repo).returncode == 0:
        behind = git("rev-list", "--count", f"{commit}..{expected}", repo=repo).stdout.strip()
        return (
            f"runs commit {commit[:12]} ({when}), {behind} commit(s) behind {ref} ({expected[:12]})",
            f"Deploy {ref} to bring it up to date.",
        )
    if git("merge-base", "--is-ancestor", expected, commit, repo=repo).returncode == 0:
        ahead = git("rev-list", "--count", f"{expected}..{commit}", repo=repo).stdout.strip()
        return (
            f"runs commit {commit[:12]} ({when}), {ahead} commit(s) ahead of {ref} ({expected[:12]})",
            f"It was built from commits that are not on {ref}: push them, or deploy {ref}.",
        )
    return (
        f"runs commit {commit[:12]} ({when}), which is not on {ref} ({expected[:12]})",
        f"It was built from a branch that diverged from {ref}. Deploy {ref}.",
    )


def judge(
    target: str, version: str | None, commit: str, expected: str, ref: str, *, repo: Path
) -> Result:
    """Compare one reported commit with the expected one."""
    if commit == expected:
        return Result(
            target, True, f"runs {ref} ({expected[:12]})", version=version, commit=commit
        )
    if commit.endswith("-local") and FULL_COMMIT.fullmatch(commit[: -len("-local")]):
        return Result(
            target,
            False,
            f"is a local build from a checkout at {commit[:12]}; nothing checked that its "
            "files matched that commit",
            version=version,
            commit=commit,
            advice="Build through a deploy script (deploy/fly/deploy.sh, deploy/aws/cluster.py) "
            "or the release workflow, which state the commit only for a clean, pushed tree.",
        )
    if not FULL_COMMIT.fullmatch(commit):
        return Result(
            target,
            False,
            f"does not say which commit it was built from (commit={commit!r})",
            version=version,
            commit=commit,
            advice="It was built outside a git checkout without AGENTUPLINK_BUILD_COMMIT. "
            "Rebuild through a deploy script.",
        )
    summary, advice = describe_distance(commit, expected, ref, repo=repo)
    return Result(target, False, summary, version=version, commit=commit, advice=advice)


def tls_context(cacert: str | None) -> ssl.SSLContext:
    context = ssl.create_default_context(cafile=cacert)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    # Judge the chain as the relay's own clients (rustls, curl) do. Python's
    # default adds RFC 5280 strictness they do not apply, such as requiring an
    # Authority Key Identifier, and would refuse certificates that serve fine.
    context.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return context


def require_safe_url(url: str) -> urllib.parse.SplitResult:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == "https" and parts.hostname:
        return parts
    if parts.scheme == "http" and parts.hostname in LOCAL_HOSTS:
        return parts
    raise CheckError(
        f"{url!r}: use an https:// URL (plain http:// is accepted only for localhost)."
    )


def fetch(url: str, cacert: str | None) -> tuple[int, bytes, dict | None]:
    """GET `url`. Returns the status, the body and the server certificate."""
    parts = require_safe_url(url)
    context = tls_context(cacert) if parts.scheme == "https" else None
    request = urllib.request.Request(url, headers={"User-Agent": "agentuplink-check-deployment"})
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=context) if context else urllib.request.HTTPHandler(),
        urllib.request.ProxyHandler({}),
    )
    try:
        with opener.open(request, timeout=TIMEOUT_SECONDS) as response:
            certificate = None
            try:
                certificate = response.fp.raw._sock.getpeercert()  # noqa: SLF001
            except AttributeError:
                pass
            return response.status, response.read(65536), certificate
    except urllib.error.HTTPError as error:
        return error.code, error.read(65536), None


def certificate_warnings(certificate: dict | None, now: datetime.datetime) -> list[str]:
    if not certificate or "notAfter" not in certificate:
        return []
    ends = datetime.datetime.fromtimestamp(
        ssl.cert_time_to_seconds(certificate["notAfter"]), datetime.timezone.utc
    )
    left = ends - now
    if left <= datetime.timedelta(days=CERTIFICATE_WARNING_DAYS):
        return [
            f"its certificate expires in {max(left.days, 0)} day(s), at {ends.isoformat()}; "
            "renew it and restart the relay before then (docs/deployment.md, \"Certificates\")"
        ]
    return []


def explain_tls_failure(url: str, error: Exception) -> Result | None:
    """An expired certificate is a finding about the deployment, not a failed check."""
    reason = getattr(error, "reason", error)
    if isinstance(reason, ssl.SSLCertVerificationError):
        text = reason.verify_message or str(reason)
        if "expired" in text.lower():
            return Result(
                url,
                False,
                "serves an expired certificate, so every new client refuses the connection",
                advice="Issue a new certificate and restart the relay "
                "(docs/deployment.md, \"Certificates\"), then run this check again.",
            )
        raise CheckError(
            f"{url}: the certificate was not accepted ({text}). If the relay uses a private "
            "certificate authority, pass --cacert PATH to its CA certificate."
        ) from error
    return None


def check_url(url: str, cacert: str | None, expected: str, ref: str, *, repo: Path) -> Result:
    base = url.rstrip("/")
    try:
        status, body, certificate = fetch(f"{base}/version", cacert)
    except (urllib.error.URLError, ssl.SSLError, OSError) as error:
        finding = explain_tls_failure(url, error)
        if finding:
            return finding
        reason = getattr(error, "reason", error)
        raise CheckError(
            f"{url}: could not reach the relay ({reason}). Check the host name, that the "
            "relay is running and that this machine can reach its consumer port."
        ) from error
    warnings = certificate_warnings(certificate, datetime.datetime.now(datetime.timezone.utc))
    if status == 404:
        return Result(
            url,
            False,
            "answers 404 for /version: it was built before relays reported their commit",
            advice=f"It is older than {ref} by an unknown amount. Deploy {ref} ({expected[:12]}).",
            warnings=warnings,
        )
    if status != 200:
        raise CheckError(f"{url}: GET /version answered HTTP {status}; expected 200.")
    try:
        document = json.loads(body)
        version, commit = str(document["version"]), str(document["commit"])
    except (ValueError, KeyError, TypeError) as error:
        raise CheckError(
            f"{url}: /version did not return the relay's JSON document. Is this URL a relay's "
            "consumer listener?"
        ) from error
    result = judge(url, version, commit, expected, ref, repo=repo)
    result.warnings = warnings
    return result


def check_metrics(url: str, cacert: str | None, expected: str, ref: str, *, repo: Path) -> Result:
    try:
        status, body, _ = fetch(url, cacert)
    except (urllib.error.URLError, ssl.SSLError, OSError) as error:
        raise CheckError(
            f"{url}: could not reach the metrics listener ({getattr(error, 'reason', error)}). "
            "It is private (metrics_bind); run this from a host that can reach it."
        ) from error
    if status != 200:
        raise CheckError(f"{url}: the metrics listener answered HTTP {status}; expected 200.")
    match = BUILD_INFO.search(body.decode("utf-8", "replace"))
    if not match:
        raise CheckError(f"{url}: no tunnel_relay_build_info series; is this a relay's /metrics?")
    labels = dict(LABEL.findall(match.group(1)))
    if "commit" not in labels:
        return Result(
            url,
            False,
            "has no commit label on tunnel_relay_build_info: it was built before relays "
            "reported their commit",
            version=labels.get("version"),
            advice=f"Deploy {ref} ({expected[:12]}).",
        )
    return judge(url, labels.get("version"), labels["commit"], expected, ref, repo=repo)


def parse_version_line(target: str, output: str) -> tuple[str, str]:
    match = VERSION_LINE.search(output)
    if not match:
        raise CheckError(
            f"{target}: `--version` did not print `tunnel-relay VERSION commit=COMMIT` "
            f"(got {output.strip()[:200]!r}). A relay built before relays reported their "
            "commit prints its usage instead: rebuild it."
        )
    return match.group(1), match.group(2)


def check_binary(path: str, expected: str, ref: str, *, repo: Path) -> Result:
    try:
        ran = subprocess.run(
            [path, "--version"], check=False, capture_output=True, text=True, timeout=30
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise CheckError(f"{path}: could not run it ({error}).") from error
    version, commit = parse_version_line(path, ran.stdout + ran.stderr)
    return judge(path, version, commit, expected, ref, repo=repo)


def check_image(image: str, expected: str, ref: str, *, repo: Path) -> Result:
    def docker(*arguments: str) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(
                ["docker", *arguments], check=False, capture_output=True, text=True, timeout=120
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise CheckError(f"{image}: could not run docker ({error}).") from error

    label = docker(
        "image",
        "inspect",
        "--format",
        '{{ index .Config.Labels "org.opencontainers.image.revision" }}',
        image,
    )
    if label.returncode != 0:
        raise CheckError(
            f"{image}: no such local image. Build it, or `docker pull` it, then check again."
        )
    ran = docker("run", "--rm", "--network", "none", "--entrypoint", "tunnel-relay", image, "--version")
    version, commit = parse_version_line(image, ran.stdout + ran.stderr)
    result = judge(f"image {image}", version, commit, expected, ref, repo=repo)
    revision = label.stdout.strip()
    if revision != commit:
        result.ok = False
        result.summary = (
            f"is labelled revision {revision or '(none)'} but its binary reports {commit}"
        )
        result.advice = (
            "The label and the binary must come from one build: rebuild through "
            "deploy/fly/deploy.sh or deploy/docker/build-source-image.sh."
        )
    return result


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--url", action="append", default=[], metavar="URL")
    parser.add_argument("--metrics-url", action="append", default=[], metavar="URL")
    parser.add_argument("--binary", action="append", default=[], metavar="PATH")
    parser.add_argument("--image", action="append", default=[], metavar="IMAGE")
    parser.add_argument(
        "--expect",
        default="origin/main",
        metavar="REF",
        help="the branch, tag or commit every target must run (default: origin/main)",
    )
    parser.add_argument(
        "--no-fetch",
        action="store_true",
        help="compare with this checkout's copy of the ref instead of fetching it first",
    )
    parser.add_argument("--cacert", metavar="PATH", help="CA certificate for a private CA")
    parser.add_argument("--repo", default=str(REPO), help=argparse.SUPPRESS)
    parser.add_argument("--json", action="store_true", help="print one JSON document")
    arguments = parser.parse_args(argv)
    repo = Path(arguments.repo)
    if not (arguments.url or arguments.metrics_url or arguments.binary or arguments.image):
        parser.error("name at least one target: --url, --metrics-url, --binary or --image")
    if arguments.cacert and not Path(arguments.cacert).expanduser().is_file():
        print(f"check-deployment: --cacert {arguments.cacert}: no such file", file=sys.stderr)
        return 2
    cacert = str(Path(arguments.cacert).expanduser()) if arguments.cacert else None

    try:
        expected = expected_commit(arguments.expect, repo=repo, fetch=not arguments.no_fetch)
        results = (
            [check_url(u, cacert, expected, arguments.expect, repo=repo) for u in arguments.url]
            + [
                check_metrics(u, cacert, expected, arguments.expect, repo=repo)
                for u in arguments.metrics_url
            ]
            + [check_binary(p, expected, arguments.expect, repo=repo) for p in arguments.binary]
            + [check_image(i, expected, arguments.expect, repo=repo) for i in arguments.image]
        )
    except CheckError as error:
        print(f"check-deployment: {error}", file=sys.stderr)
        return 2

    ok = all(result.ok for result in results)
    if arguments.json:
        print(
            json.dumps(
                {
                    "expected_ref": arguments.expect,
                    "expected_commit": expected,
                    "ok": ok,
                    "targets": [asdict(result) for result in results],
                },
                indent=2,
            )
        )
    else:
        for result in results:
            print(f"{'ok   ' if result.ok else 'DRIFT'} {result.target} {result.summary}")
            if result.advice:
                print(f"      {result.advice}")
            for warning in result.warnings:
                print(f"      warning: {warning}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
