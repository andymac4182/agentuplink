#!/bin/sh
# Dedicated Ubuntu Arm64 demo host. Pin all inputs from the operator's
# attestation-verified archive before calling this script.
set -eu
umask 077
test "$(id -u)" = 0
test "$(uname -m)" = aarch64
cd /root/agentuplink-setup
test -d /opt/agentuplink
: "${RELEASE_TAG:?supply the development tag}"
: "${SOURCE_SHA:?supply the 40-character source commit}"
: "${ARCHIVE_SHA256:?supply the independently verified archive digest}"
python3 -I - "$RELEASE_TAG" "$SOURCE_SHA" "$ARCHIVE_SHA256" <<'PY'
import re
import sys
tag, sha, digest = sys.argv[1:]
if (not re.fullmatch(r"[a-f0-9]{40}", sha)
        or not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+-main\.[1-9][0-9]*\." + sha[:12], tag)
        or not re.fullmatch(r"[a-f0-9]{64}", digest)):
    sys.exit("invalid release pins")
PY

target=aarch64-unknown-linux-gnu
bundle="agentuplink-$RELEASE_TAG-$target.tar.gz"
staging=$(mktemp -d /opt/agentuplink/.incoming.XXXXXXXX)
trap 'rm -rf -- "$staging"' EXIT
cd "$staging"
curl -q -fsSL --max-time 180 --proto '=https' --proto-redir '=https' \
    "https://github.com/andymac4182/agentuplink/releases/download/$RELEASE_TAG/$bundle" -o archive
printf '%s  archive\n' "$ARCHIVE_SHA256" | sha256sum --check --status -
python3 -I - "$RELEASE_TAG" "$SOURCE_SHA" "$target" <<'PY'
import json
import shutil
import sys
import tarfile
tag, sha, target = sys.argv[1:]
with tarfile.open("archive", "r:gz") as archive:
    expected = dict(version=tag, sourceSha=sha, target=target,
                    ciRun=tag.split(".")[-2], channel="development")
    if json.load(archive.extractfile("release.json")) != expected:
        sys.exit("release manifest mismatch")
    for name in ("tunnel-relay", "tunnel-exit-node", "tunnel-deadman"):
        item = archive.getmember("bin/" + name)
        if not item.isfile() or not 0 < item.size <= 256 * 1024 * 1024:
            sys.exit("invalid release member")
        with archive.extractfile(item) as source, open(name, "xb") as output:
            shutil.copyfileobj(source, output)
PY
# The staging directory shares the destination filesystem. Each running
# process retains its original executable until an explicit service restart.
for file in tunnel-exit-node tunnel-deadman tunnel-relay; do
    chmod 755 "$file"
    mv -f "$file" "/opt/agentuplink/$file"
done
printf '%s\n' "$SOURCE_SHA" >source-sha
mv -f source-sha /opt/agentuplink/source-sha
echo "demo installed release $RELEASE_TAG"
