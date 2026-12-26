"""Publish only a complete, checksum-verified matrix after successful main CI."""
import argparse
import hashlib
import json
import subprocess
from pathlib import Path
from package_release import PUBLISHED_TARGETS, version


def assets(directory, tag):
    # Advertised plus additional targets (docs/tasks.md E1-77): an additional
    # target is published and required here exactly like an advertised one --
    # a release missing its archive is incomplete and is not published -- and
    # differs only in that the site does not require it.  CI-only targets are
    # never published.
    result = []
    for target in PUBLISHED_TARGETS:
        extension = "zip" if target.endswith("windows-msvc") else "tar.gz"
        archive = directory / f"agentuplink-{tag}-{target}.{extension}"
        checksum = directory / f"{archive.name}.sha256"
        expected = f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n".encode()
        # Bytes: read_text's universal newlines would accept a CRLF sidecar
        # that `shasum -c` cannot read (docs/tasks.md M6-C217).
        if checksum.read_bytes() != expected:
            raise ValueError(f"checksum mismatch for {archive.name}")
        result.extend([archive, checksum])
    return result


def signature_note(team):
    """What the release says of its programs' signatures."""
    macos = (f"The macOS programs are signed with the Apple Developer ID of team {team} and notarized by Apple."
             if team else "The macOS programs are not code-signed or notarized.")
    return f"{macos} The Windows programs are not Authenticode-signed."


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--sha", required=True)
    parser.add_argument("--run", required=True)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--macos-team", default="", help="the Apple team that signed; empty for an unsigned release")
    args = parser.parse_args()
    tag = version(Path(__file__).resolve().parents[1], args.sha, args.run)
    files = assets(args.directory, tag)
    listing = json.loads(subprocess.check_output(["gh", "release", "list", "--limit", "1000", "--json", "tagName,isDraft"]))
    existing = next((release for release in listing if release["tagName"] == tag), None)
    if existing and not existing["isDraft"]:
        print(f"Already published {tag}; immutable release left unchanged")
        return
    if not existing:
        subprocess.run(["gh", "release", "create", tag, "--target", args.sha, "--title", f"Agent Uplink {tag}", "--draft", "--prerelease", "--notes", f"Automated development build from successful main CI run {args.run}.\nSource: {args.sha}\nNot a production-readiness or complete platform-support claim.\nKeep tunnel-exit-node and tunnel-deadman together on the device host. Unix server bundles also include tunnel-relay for the relay host and tunnel-authority for a separate operator host; keep authority signing keys off the relay host. Device-only bundles omit both server tools. The aarch64-unknown-linux-gnu archive is a full Unix server bundle published as an additional asset: it is not one of the advertised targets and the downloads page lists it only when a release carries it. Windows is a client-only, locked-checks target: tunnel-exit-node credentials create/import refuse there, and the M1 real-socket acceptance runs on Linux and macOS only. Verify the adjacent SHA-256 file before use (integrity only), and the build attestation with `gh attestation verify <archive> -R andymac4182/agentuplink --signer-workflow andymac4182/agentuplink/.github/workflows/release.yml --source-ref refs/heads/main` (built by the release workflow on main; the attested commit is main's tip at release time, and release.json's sourceSha is the source identity; not code signing).\n{signature_note(args.macos_team)} Linux requires a compatible Ubuntu 24.04 glibc baseline.\nSetup: https://agentuplink.dev/docs/setup"], check=True)
    subprocess.run(["gh", "release", "upload", tag, *map(str, files), "--clobber"], check=True)
    subprocess.run(["gh", "release", "edit", tag, "--draft=false", "--prerelease", "--latest=false"], check=True)


if __name__ == "__main__":
    main()
