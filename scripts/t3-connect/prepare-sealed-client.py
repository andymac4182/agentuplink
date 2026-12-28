"""Stage two controls and an explicit local candidate. See docs/testing.md."""

import base64
import hashlib
from pathlib import Path
import re
import subprocess
import sys

CONTROL = "6d4597b2f771b2495dbc7a8b6d7e897f011f1f20"
PREVIOUS = "061f64d713a23e2c53474bda9917f735df4f348d"
# Only the imports reached by NodeWS and Schema. No workspace install, package
# scripts, dev servers or app state. Require the same lockfile for all three.
PACKAGES = {
    "effect": "4.2.2",
    "@effect/platform-node": "4.2.0",
    "@effect/platform-node-shared": "4.2.2",
    "ws": "8.22.0",
}


def prepare(fork: Path, dest: Path, candidate: str) -> None:
    if not re.fullmatch(r"[0-9a-f]{40}", candidate) or candidate in {CONTROL, PREVIOUS}:
        raise ValueError("supply a full candidate commit distinct from both controls")
    git = ["git", "--no-lazy-fetch", "-C", fork]
    if subprocess.check_output([*git, "cat-file", "-t", candidate], timeout=20) != b"commit\n":
        raise ValueError("the candidate must be a local commit")

    def source(rev, path):
        return subprocess.check_output([*git, "show", f"{rev}:{path}"], timeout=20)

    lock = source(CONTROL, "pnpm-lock.yaml").decode()
    if any(source(rev, "pnpm-lock.yaml").decode() != lock for rev in (PREVIOUS, candidate)):
        raise ValueError("client lockfiles differ, review the staged dependencies")
    dest.mkdir(mode=0o700)
    for case, rev in (("previous", PREVIOUS), ("control", CONTROL), ("candidate", candidate)):
        modules = ["sealedConnection", "sealedWays", "sealedTickets"]
        if case != "previous":
            modules += ["networkAddresses", "sealedGateway", "packedBodies"]
        paths = [f"apps/desktop/src/sealed/{name}.ts" for name in modules]
        for path in [*paths, "packages/shared/src/remote.ts", "packages/shared/src/url.ts"]:
            target = dest / case / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(source(rev, path))
        print(f"Staged {case} {rev}")

    for name, version in PACKAGES.items():
        spec = name + "@" + version
        match = re.search(
            rf"^  '?{re.escape(spec)}'?:\n    resolution: {{integrity: sha512-([^}}]+)}}$",
            lock,
            re.MULTILINE,
        )
        if not match:
            raise ValueError(f"missing locked package {spec}")
        url = f"https://registry.npmjs.org/{name}/-/{name.split('/')[-1]}-{version}.tgz"
        data = subprocess.check_output(["curl", "-q", "-fsS", "--max-time", "60", url])
        if hashlib.sha512(data).digest() != base64.b64decode(match[1], validate=True):
            raise ValueError(f"unexpected package bytes for {spec}")
        package = dest / "node_modules" / name
        package.mkdir(parents=True)
        subprocess.run(
            ["tar", "-xzf", "-", "--strip-components=1"], cwd=package, input=data, check=True
        )
        if name in ("effect", "@effect/platform-node-shared"):
            patch = source(CONTROL, "patches/" + spec.replace("/", "__") + ".patch")
            digest = hashlib.sha256(patch).hexdigest()
            if not re.search(rf"^  '?{re.escape(spec)}'?: {digest}$", lock, re.MULTILINE):
                raise ValueError(f"unexpected patch for {spec}")
            subprocess.run(["git", "apply", "-"], cwd=package, input=patch, check=True)
        print(f"Verified {spec}")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("usage: prepare-sealed-client.py LOCAL_CHECKOUT NEW_TEMP_DIRECTORY CANDIDATE_COMMIT")
    prepare(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3])
