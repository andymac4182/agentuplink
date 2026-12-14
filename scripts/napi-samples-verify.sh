#!/usr/bin/env bash
# Run the sample applications under examples/ from the packed npm tarballs.
#
#   scripts/napi-samples-verify.sh --relay-tarball PATH --client-tarball PATH
#   scripts/napi-samples-verify.sh --client-only --client-tarball PATH
#   ... [--checksums SHA256SUMS] [--sdk-tarball PATH]
#
# It copies each example to a temporary directory, installs the addon there
# from its tarball with scripts/napi-install.cjs (which checks the package
# layout and platform, records the local tarball and integrity in a lockfile,
# and proves a clean `npm ci --ignore-scripts`), installs the pinned Electron
# for the Electron sample, and runs the harness gate
# crates/tunnel-test-harness/tests/e1_samples.rs on those directories.  That
# file's header says what is run and what must hold; examples/README.md says
# what this needs and what it does not prove.
#
# Default mode (macOS, Linux): both Node sample servers embed a real relay in
# cluster mode and the Electron sample's device connects through them.  Needs
# TEST_REDIS_URL (a disposable plain loopback Redis the gate may administer
# ACL users on), node, npm and cargo.
#
# --client-only (the only mode on Windows, where the relay addon does not
# exist; works under Git Bash): the Electron sample alone, against a relay
# embedded in the test process.  Needs no Redis.
#
# Options: --checksums SHA256SUMS verifies both tarballs against a workflow
# checksum sidecar. --sdk-tarball exercises the packed filesystem SDK in an
# offline consumer instead of the TS checkout (both-host runs only).
# --keep leaves the temporary directory behind (it is always
# kept, and named, when the gate fails).  Environment: CARGO names cargo;
# E1_ELECTRON_ARGS is passed to Electron (for example `--no-sandbox`).
#
# The last line of a passing run is `napi-samples-verify: ok (...)`.
set -euo pipefail

say() { echo "napi-samples-verify: $*" >&2; }
die() {
  say "$*"
  exit 1
}

relay_tarball=""
client_tarball=""
sdk_tarball=""
checksums=""
client_only=0
keep=0
while [ $# -gt 0 ]; do
  case "$1" in
    --relay-tarball)
      [ $# -ge 2 ] || die "--relay-tarball needs a path"
      relay_tarball=$2
      shift 2
      ;;
    --client-tarball)
      [ $# -ge 2 ] || die "--client-tarball needs a path"
      client_tarball=$2
      shift 2
      ;;
    --sdk-tarball)
      [ $# -ge 2 ] || die "--sdk-tarball needs a path"
      sdk_tarball=$2
      shift 2
      ;;
    --checksums)
      [ $# -ge 2 ] || die "--checksums needs a path"
      checksums=$2
      shift 2
      ;;
    --client-only)
      client_only=1
      shift
      ;;
    --keep)
      keep=1
      shift
      ;;
    *)
      die "unknown argument $1 (usage: --relay-tarball PATH --client-tarball PATH [--checksums SHA256SUMS] [--sdk-tarball PATH] | --client-only --client-tarball PATH [--checksums SHA256SUMS]; --keep)"
      ;;
  esac
done

# A path both this shell and native programs (npm, cargo, Electron) accept.
# Under Git Bash that is the mixed form, C:/...; elsewhere it is unchanged.
native_path() {
  if command -v cygpath >/dev/null 2>&1; then
    cygpath -m "$1"
  else
    printf '%s\n' "$1"
  fi
}
absolute_file() {
  [ -f "$1" ] || die "$1 is not a file"
  native_path "$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
}

[ -n "$client_tarball" ] || die "--client-tarball is required"
client_tarball=$(absolute_file "$client_tarball")
unset E1_FS_SDK
if [ -n "$sdk_tarball" ]; then
  [ "$client_only" -eq 0 ] || die "--sdk-tarball requires both samples"
  sdk_tarball=$(absolute_file "$sdk_tarball")
fi
if [ -n "$checksums" ]; then
  checksums=$(absolute_file "$checksums")
fi
if [ "$client_only" -eq 0 ]; then
  case "$(uname -s)" in
    Darwin | Linux) ;;
    *) die "the relay addon does not run on this platform: use --client-only" ;;
  esac
  [ -n "$relay_tarball" ] || die "--relay-tarball is required (or --client-only)"
  relay_tarball=$(absolute_file "$relay_tarball")
  if [ -z "${TEST_REDIS_URL:-}" ]; then
    say "TEST_REDIS_URL is required for a disposable Redis primary (or --client-only)."
    exit 2
  fi
fi

root=$(cd "$(dirname "$0")/.." && pwd)
cargo=${CARGO:-cargo}

if [ "$client_only" -eq 0 ]; then
  # Verify both archives before either example is copied or changed.  The
  # installer enforces this when given both tarballs, but each sample is a
  # separate consumer project, so the actual installs below intentionally pass
  # one archive at a time.  This read-only preflight reuses the installer's
  # tarball verifier and compares the package manifests without invoking npm.
  NAPI_INSTALL_TOOL="$root/scripts/napi-install.cjs" \
  NAPI_RELAY_TARBALL="$relay_tarball" \
  NAPI_CLIENT_TARBALL="$client_tarball" \
    node -e '
      const tool = require(process.env.NAPI_INSTALL_TOOL)
      try {
        const relay = tool.verifyTarball("relay-napi", process.env.NAPI_RELAY_TARBALL)
        const client = tool.verifyTarball("client-napi", process.env.NAPI_CLIENT_TARBALL)
        if (relay.manifest.version !== client.manifest.version) {
          throw new Error(`addon tarballs must have one matched version, got ${relay.manifest.version}, ${client.manifest.version}`)
        }
        process.stdout.write(`matched addon tarball version ${relay.manifest.version}\n`)
      } catch (error) {
        process.stderr.write(`napi-samples-verify: ${error.message}\n`)
        process.exitCode = 1
      }
    '
fi

work=$(native_path "$(mktemp -d)")
log="$work/gate.log"
passed=0
finish() {
  if [ "$passed" -eq 1 ] && [ "$keep" -eq 0 ]; then
    rm -rf "$work"
  else
    say "the run's directory is kept: $work"
  fi
}
trap finish EXIT

# A copy of examples/<name> without anything a developer installed there.
copy_example() {
  mkdir "$work/$1"
  for entry in "$root/examples/$1"/* "$root/examples/$1"/.[!.]*; do
    [ -e "$entry" ] || continue
    [ "$(basename "$entry")" = node_modules ] && continue
    cp -R "$entry" "$work/$1/"
  done
}

# Install one tarball into a copy.  napi-install copies the archive to a
# stable vendor path, updates only the copied package-lock.json, restores the
# example's exact version dependency in package.json, and runs a clean npm ci.
# No install script runs: the addon packages have none, and Electron's is run
# explicitly below.
install_tarball() {
  say "installing $(basename "$2") into a copy of examples/$1"
  case "$3" in
    @agentuplink/relay-napi) package_flag=--relay-tarball ;;
    @agentuplink/client-napi) package_flag=--client-tarball ;;
    *) die "unknown addon package $3" ;;
  esac
  install_args=(--project "$work/$1" "$package_flag" "$2")
  if [ -n "$checksums" ]; then install_args+=(--checksums "$checksums"); fi
  node "$root/scripts/napi-install.cjs" "${install_args[@]}" >&2
  # The package must load, by name, from the copy: a tarball without a
  # library for this platform fails here, naming the platform.
  (cd "$work/$1" && node -e "require('$3')") || die "$3 does not load from $work/$1"
}

copy_example electron-app
install_tarball electron-app "$client_tarball" @agentuplink/client-napi
say "installing the pinned Electron (a download of about 130 MB when it is not cached)"
(cd "$work/electron-app" && node node_modules/electron/install.js) >&2
[ -s "$work/electron-app/node_modules/electron/path.txt" ] || die "Electron did not install"
export SAMPLES_ELECTRON_APP_DIR="$work/electron-app"

if [ "$client_only" -eq 0 ]; then
  copy_example node-server
  install_tarball node-server "$relay_tarball" @agentuplink/relay-napi
  export SAMPLES_NODE_SERVER_DIR="$work/node-server"
  if [ -n "$sdk_tarball" ]; then
    say "installing the compiled filesystem SDK in an isolated consumer"
    export E1_FS_SDK="$work/sdk-consumer"
    mkdir "$E1_FS_SDK"
    (
      cd "$E1_FS_SDK"
      printf '%s\n' '{"name":"sample-sdk-consumer","private":true}' > package.json
      npm install --package-lock-only --offline --omit=peer --ignore-scripts --no-audit --no-fund "$sdk_tarball"
      npm ci --offline --omit=peer --ignore-scripts --no-audit --no-fund
      node --input-type=module -e 'import {connectFilesystem} from "@agent-tunnel/client"; if (typeof connectFilesystem !== "function") process.exit(1)'
    ) >&2
  fi
  # The gate starts the real authority, and prepares each relay's state file
  # with the relay executable, as an operator does.
  say "building tunnel-relay, tunnel-authority and the embedded protocol fixtures"
  (cd "$root" && "$cargo" build --locked \
    -p tunnel-relay -p tunnel-authority -p tunnel-mcp-fixture -p tunnel-acp-fixture -p tunnel-deadman) >&2
  test_name="cluster::the_samples_run_from_their_installed_packages"
  marker="e1-samples: ok cluster"
  ran="server.js and server-express.js embedding relay-napi as two instances of a three-instance cluster, the Electron sample ready through both and answering an echo through each, /readyz following the relay through a killed instance, metrics on loopback only, ordered stops"
else
  test_name="the_electron_sample_runs_from_its_installed_package"
  marker="e1-samples: ok client-only"
  ran="client only: the Electron sample ready against an in-process relay and answering an echo, ordered stop"
fi

# Electron needs a display on Linux.
display=()
if [ "$(uname -s)" = Linux ] && [ -z "${DISPLAY:-}" ]; then
  command -v xvfb-run >/dev/null 2>&1 || die "no DISPLAY and no xvfb-run"
  display=(xvfb-run -a)
fi

say "running the gate ($test_name)"
status=0
(cd "$root" && ${display[@]+"${display[@]}"} "$cargo" test --locked -p tunnel-test-harness --test e1_samples \
  -- --ignored --exact "$test_name" --nocapture) 2>&1 | tee "$log" >&2 || status=$?
[ "$status" -eq 0 ] || die "the gate failed (exit $status)"
# `--ignored --exact` with a renamed test passes with nothing run: require
# the one test to have run, and the line only its last statement prints.
grep -qF "test result: ok. 1 passed; 0 failed" "$log" || die "the gate did not run exactly one passing test"
grep -qF "$marker" "$log" || die "the gate did not reach its end ($marker)"
# A panic inside an addon is caught by its runtime; the gate looks for it in
# what each process printed, and so does this, over everything.
if grep -F "panicked at" "$log" >&2; then
  die "something printed a native panic"
fi

passed=1
echo "napi-samples-verify: ok ($ran)"
