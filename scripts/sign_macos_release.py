"""Sign the Mac programs of packed release archives and have Apple notarize them.

docs/release-signing.md says how to switch this on.  It runs in a job of its
own in `.github/workflows/release.yml`, which builds nothing, so no
dependency's build script ever shares a machine with the signing key.  It
takes the archives the build job packed, replaces the programs in them with
signed ones, and writes the archives and their checksums again.

A lone program cannot carry a stapled ticket (Apple staples bundles, disk
images and installer packages), so macOS asks Apple about it the first time it
runs.  `scripts/verify_release_archive.py --macos-team` then proves the result
on another machine.
"""
import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from package_release import (  # noqa: E402
    MACOS_UNSIGNED, binaries_for, macos_signed, write_checksum, write_tar,
)
from verify_release_archive import check_checksums, unpack  # noqa: E402

TEAM_RE = re.compile(r"[A-Z0-9]{10}")
IDENTIFIER = "dev.agentuplink."
# Apple usually answers within minutes; the job's own limit is longer.
NOTARY_WAIT = "30m"


def run(command):
    """A command's output; its own words are the error when it fails."""
    done = subprocess.run([str(part) for part in command], capture_output=True, text=True, check=False)
    if done.returncode != 0:
        # Only the tool and its subcommand: the rest names key files.
        raise ValueError(f"{command[0]} {command[1]} exited {done.returncode}: "
                         f"{(done.stderr or done.stdout).strip()[:2000]}")
    return done.stdout


def signing_identity(listing, team):
    """The hash of the one Developer ID Application identity of `team`."""
    found = set(re.findall(
        rf'\b([0-9A-F]{{40}}) "Developer ID Application: [^"]*\({re.escape(team)}\)"', listing))
    if len(found) != 1:
        raise ValueError(f"the keychain holds {len(found)} valid Developer ID Application identities "
                         f"of team {team}, expected 1")
    return found.pop()


def sign(binary, identity, keychain, run=run):
    run(["codesign", "--sign", identity, "--keychain", keychain, "--force", "--timestamp",
         "--options", "runtime", "--identifier", IDENTIFIER + binary.name, binary])


def notarize(binaries, credentials, work, run=run):
    """Have Apple check `binaries`, a map of names to files, as one upload."""
    upload = work / "notarize.zip"
    with zipfile.ZipFile(upload, "w", zipfile.ZIP_DEFLATED) as handle:
        for name, binary in sorted(binaries.items()):
            handle.write(binary, name)
    answer = json.loads(run(["xcrun", "notarytool", "submit", upload, *credentials,
                             "--wait", "--timeout", NOTARY_WAIT, "--output-format", "json"]))
    if answer.get("status") != "Accepted":
        log = run(["xcrun", "notarytool", "log", answer["id"], *credentials])
        raise ValueError(f"Apple answered {answer.get('status')!r} for submission {answer['id']}:\n{log}")
    return answer["id"]


def state_signature(root, team):
    """Make the archive's README say what is now true of its programs."""
    readme = root / "README.txt"
    text = readme.read_text(encoding="utf-8")
    signed = macos_signed(team)
    # A job that is run again starts from the archives it already signed.
    if text.count(signed) != 1:
        if text.count(MACOS_UNSIGNED) != 1:
            raise ValueError("README.txt does not say once that the macOS programs are unsigned")
        readme.write_text(text.replace(MACOS_UNSIGNED, signed), encoding="utf-8")


def target_of(archive):
    match = re.search(r"-((?:aarch64|x86_64)-apple-darwin)\.tar\.gz$", archive.name)
    if match is None:
        raise ValueError(f"{archive.name} is not an archive for macOS")
    return match.group(1)


def sign_archives(archives, output, team, keychain, credentials, run=run):
    if not TEAM_RE.fullmatch(team):
        raise ValueError("a team ID is ten capital letters and digits")
    targets = [target_of(archive) for archive in archives]
    if len(set(targets)) != len(targets):
        raise ValueError("two archives are for the same target")
    identity = signing_identity(run(["security", "find-identity", "-v", "-p", "codesigning", keychain]), team)
    with tempfile.TemporaryDirectory(prefix="sign-macos-") as temporary:
        work = Path(temporary)
        binaries = {}
        for archive, target in zip(archives, targets):
            checked = check_checksums(archive, archive.with_name(archive.name + ".sha256"))
            if not checked.ok:
                raise ValueError(checked.summary)
            unpack(archive, work / target)
            for name in binaries_for(target):
                binary = work / target / "bin" / name
                sign(binary, identity, keychain, run)
                binaries[f"{target}/{name}"] = binary
        submission = notarize(binaries, credentials, work, run)
        # Nothing is written until Apple has accepted every program.
        for archive, target in zip(archives, targets):
            state_signature(work / target, team)
            destination = output / target
            destination.mkdir(parents=True, exist_ok=True)
            write_tar(work / target, destination / archive.name)
            write_checksum(destination / archive.name)
    return submission, len(binaries)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--team", required=True, help="the Apple team ID that signs")
    parser.add_argument("--keychain", type=Path, required=True, help="a keychain with that team's identity")
    parser.add_argument("--notary-key", type=Path, required=True, help="an App Store Connect API key file")
    parser.add_argument("--notary-key-id", required=True)
    parser.add_argument("--notary-issuer", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("archives", type=Path, nargs="+")
    args = parser.parse_args()
    credentials = ["--key", args.notary_key, "--key-id", args.notary_key_id, "--issuer", args.notary_issuer]
    try:
        submission, count = sign_archives([a.resolve() for a in args.archives], args.output, args.team,
                                          args.keychain.resolve(), credentials)
    except (ValueError, OSError) as error:
        sys.exit(f"sign_macos_release: {error}")
    print(f"signed {count} programs in {len(args.archives)} archives; Apple accepted submission {submission}")
    for archive in sorted(args.output.rglob("*.tar.gz")):
        print(f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}")


if __name__ == "__main__":
    main()
