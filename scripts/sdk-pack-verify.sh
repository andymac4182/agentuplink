#!/usr/bin/env bash
# Build the Node role SDK and test it from a consumer outside the repository.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd -P)"
destination="${1:?pass an output directory for the SDK tarball}"
mkdir -p "$destination"
destination="$(cd "$destination" && pwd -P)"
client="$root/packages/client/node_modules"
test -x "$client/.bin/tsc" && test -d "$client/@types/node" || {
  echo "Install the locked packages/client development dependencies first" >&2
  exit 1
}
consumer="$(mktemp -d "${TMPDIR:-/tmp}/agentuplink-sdk.XXXXXXXX")"
trap 'rm -rf "$consumer"' EXIT
cd "$root/packages/sdk"
npm test
archive="$(npm pack --silent --ignore-scripts --pack-destination "$destination")"
test -f "$destination/$archive"
cd "$consumer"
printf '{"private":true}\n' >package.json
npm install --offline --ignore-scripts --no-fund --no-audit "$destination/$archive"
mkdir -p node_modules/@types
ln -s "$client/@types/node" node_modules/@types/node
cp "$root/packages/sdk/test/consumer.cts" .
"$client/.bin/tsc" --noEmit --strict --module nodenext --target es2023 --types node consumer.cts
node <<'JS'
const assert = require('node:assert/strict')
const sdk = require('@agentuplink/sdk')
assert.equal(sdk.createRelayClient, require('@agentuplink/sdk/client').createRelayClient)
assert.equal(typeof require('@agentuplink/sdk/exit-node').createExitNodeCsr, 'function')
assert.equal(typeof require('@agentuplink/sdk/relay').startRelay, 'function')
JS
(cd "$destination" && shasum -a 256 "$archive" > SHA256SUMS)
echo "Verified $archive with a fresh Node and TypeScript consumer"
