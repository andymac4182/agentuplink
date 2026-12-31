# Examples

The [caller verification guide](../docs/caller-verification.md) pairs
[a standalone relay](caller-relay.toml) with [catalog records](caller-catalog.toml)
and a local verifier. Service, delegated-user and staff access each have
an explicit route policy.

The [protected proxy profile](protected-proxy-relay.toml) shows how a
[trusted gateway](../docs/protected-proxy.md) can forward a device's viewer
certificate on a dedicated mTLS listener. See the [Redis Cluster guide](../docs/redis-cluster.md)
to deploy independent catalog partitions with the same relay binary.

## Sample applications for the embedding libraries

Two small applications to copy from when you embed agentuplink in your own
code. Each has its own README.

| Directory | What it shows |
|---|---|
| [`node-server/`](node-server/README.md) | A Node web server that embeds the relay with `@agentuplink/relay-napi`: `server.js` with `node:http`, `server-express.js` with Express. |
| [`electron-app/`](electron-app/README.md) | An Electron application that keeps a device connected with `@agentuplink/client-napi`, in a utility process. |

They belong together: the Electron application's device connects to the
relay inside the Node server, and a consumer reaches the device with a
request to the Node server. [docs/embedding.md](../docs/embedding.md) is the
reference for both libraries.

### The gate: the samples run from the packed tarballs

`scripts/napi-samples-verify.sh` installs the native packages from their npm
tarballs into clean copies of the samples. Test wrappers call the samples’
entry points with synthetic login and private controls for credential rotation.
The wrappers stay outside the public HTTP routes.

```sh
# 1. Build the two libraries and pack them (docs/embedding.md, "Building").
#    macOS must keep the release library unstripped: Xcode's strip can leave
#    a Mach-O LINKEDIT that Node refuses to map.
if [ "$(uname -s)" = Darwin ]; then export CARGO_PROFILE_RELEASE_STRIP=none; fi
cargo +1.100.1 build --locked --release -p relay-napi -p client-napi
target=$(node -p 'process.platform + "-" + process.arch')
case "$target" in
  darwin-*) suffix=dylib; prefix=lib ;;
  linux-*)  suffix=so;    prefix=lib ;;
  *) echo "the relay sample is Unix-only (target: $target)" >&2; exit 2 ;;
esac
node scripts/napi-pack.cjs --package relay-napi \
  --prebuild "$target=target/release/${prefix}relay_napi.$suffix" --out /tmp/napi
node scripts/napi-pack.cjs --package client-napi \
  --prebuild "$target=target/release/${prefix}client_napi.$suffix" --out /tmp/napi
(cd /tmp/napi && if command -v sha256sum >/dev/null; then sha256sum -- *.tgz; else shasum -a 256 *.tgz; fi > SHA256SUMS)

# 2. Pack the private filesystem SDK for the isolated consumer.
mkdir -p /tmp/napi/sdk
(cd packages/client && npm ci --ignore-scripts && npm pack --pack-destination /tmp/napi/sdk)

# 3. Run the gate.
TEST_REDIS_URL=redis://127.0.0.1:6379 scripts/napi-samples-verify.sh \
  --relay-tarball /tmp/napi/agentuplink-relay-napi-0.1.0.tgz \
  --client-tarball /tmp/napi/agentuplink-client-napi-0.1.0.tgz \
  --checksums /tmp/napi/SHA256SUMS \
  --sdk-tarball /tmp/napi/sdk/agent-tunnel-client-0.0.0.tgz
```

With `--sdk-tarball`, the test installs the local SDK with an offline lockfile
and `npm ci`. Omitting that flag runs the same requests against the checkout’s
TypeScript sources. The CI sample jobs use the archive for both Node 24 and 26.

On Windows, build and pack only `client-napi` as
`win32-x64=target/release/client_napi.dll`, then use the `--client-only`
sample mode. Windows arm64 is not a supported client prebuild; the package's
loader reports `UNSUPPORTED_PLATFORM` there even though npm's broad CPU field
can admit an install.

A passing run ends with the line `napi-samples-verify: ok (...)`.

What it does:

1. copies `examples/electron-app` and `examples/node-server` to a temporary
   directory and runs `scripts/napi-install.cjs` in each copy. The installer
   checks the tarballs, records their local paths and integrity in the copied
   lock files, preserves the exact addon versions in `package.json`, and
   proves a clean `npm ci --ignore-scripts`; Electron's own `install.js` then
   downloads the Electron binary (about 130 MB, checked against the package's
   checksums) unless it is cached;
2. builds the relay, authority and protocol fixtures, then runs the ignored test
   `cluster::the_samples_run_from_their_installed_packages` in
   `crates/tunnel-test-harness/tests/e1_samples.rs`, which:
   - generates every certificate, key and configuration file for the run;
   - starts the real `tunnel-authority serve` and a TLS forwarder in front of
     Redis (the relay requires `rediss://`);
   - starts `server.js` and `server-express.js` from the copy, each
     embedding a relay, as two instances of one cluster, and a third instance
     (`server.js` again) whose only part is to be killed later;
   - waits for each server's `/healthz` and `/readyz`, checks its own route,
     and checks that the tunnel answers `401` without the sample's login;
   - requires each server's `/readyz` (which reads `relay.ready()`) to agree
     with the relay's own `/tunnel/readyz` and with the `tunnel_relay_ready`
     series of the scrape;
   - scrapes each server's loopback metrics listener and requires the relay's
     Prometheus text there, `404` for `/metrics` and `/tunnel/metrics` on the
     public listener, and (when the machine has another address) no listener
     on it;
   - starts the Electron sample from the copy; a TLS terminator in the test
     stands for the load balancer and sends the device's two sockets to the
     two servers, one each;
   - requires the device's `ready` event, an echo answered with the device's
     bytes through each server as a logged-in user, and `403` from the relay
     for a token the sample minted without the route's scope;
   - lets real consumer WebSockets expire on both hosts, then authenticates
     again and opens fresh connections,
   - checks MCP discovery, challenge, Origin handling and a tool invocation,
     and checks ACP over HTTP/2 and its refusal over HTTP/1.1,
   - reads the same file through both relay instances using the SDK,
     splits discovery and upgrade across hosts in both directions,
     and rejects a stale grant revision after an owner change,
   - registers a new device key, switches the Electron worker, checks the
     higher owner epoch and tests the old credential after the overlap,
   - quits the Electron sample with a second launch and `--quit`, and
     requires the ordered stop (`stopped`, the worker and Electron exiting 0);
   - kills the third instance and requires both servers to report `unready`
     together with their relays, then `ready` again;
   - sends `SIGTERM` to both servers and requires `stopped` with the relay's
     own reason `shutdown`, and exit 0;
   - fails if anything printed a native panic (`panicked at`).

`--client-only --client-tarball <path>` runs the Electron sample alone,
against a relay embedded in the test process (memory catalog, no Redis). It
is the mode for Windows, where the relay does not run, and it works under Git
Bash.

### Installing an unpublished package in an application

Until the first npm publication, keep the matching tarballs and the workflow's
`SHA256SUMS` beside the application and use the repository's installer:

```sh
node /path/to/agentuplink/scripts/napi-install.cjs \
  --project . \
  --client-tarball /path/to/agentuplink-client-napi-0.1.0.tgz \
  --checksums /path/to/SHA256SUMS
```

Use `--relay-tarball` for a Node relay host; pass both flags when one project
uses both addons. The installer checks the package name, version, exact npm
layout, native object target and (when supplied) SHA-256 sidecar. It copies
the verified archive to `vendor/agentuplink-napi/`, records that path and the
archive's integrity in the project's lock file, keeps the manifest dependency
at the exact package version, and runs a clean `npm ci --ignore-scripts`.
Keep the vendor archives with the lock file: removing them makes a later
`npm ci` fail instead of silently consulting a registry. The installer refuses
the unsupported `win32-arm64` client tuple; a plain npm install can admit that
tuple because npm's `os`/`cpu` fields cannot express platform/architecture
pairs, but the loader then reports `UNSUPPORTED_PLATFORM`.

What it needs:

- `node` 20 or later with `npm`, and the pinned Rust toolchain;
- network access for the pinned Express/Electron dependencies and, the first
  time, the Electron download (the addon tarballs themselves are local);
- default mode only: **`TEST_REDIS_URL`**, a plain (`redis://`) Redis on
  loopback that the gate may create and delete an ACL user on. It writes
  under its own namespace and removes it. A local `redis-server` is enough;
  Docker is **not** needed, though `docker run --rm -p 6379:6379
  redis:8.4.0-alpine` (the image CI uses) is one way to have one. Without the
  variable the script exits 2;
- on Linux without a display, `xvfb-run` (the script uses it by itself).
  Where unprivileged user namespaces are restricted (Ubuntu 24.04), lift the
  restriction or set `E1_ELECTRON_ARGS=--no-sandbox`, as for the Electron
  gate in [docs/embedding.md](../docs/embedding.md#electron-utilityprocess-smoke);
- on macOS the Electron sample runs for a few seconds with no window and no
  Dock icon, on a user-data directory of its own.

`--keep` keeps the temporary directory; a failed run always keeps it and
prints its path.

What it does **not** prove:

- anything about a packaged, signed or notarised application, an installer
  or an update (the packaged layout is covered, without signing, by
  `e1_electron_utility.rs`);
- machine sleep and resume, automatic recovery from every transport error,
  or a hung worker during an application update in a packaged application,
- a real load balancer, real DNS names or a public certificate: everything is
  on loopback, the host name is `localhost`, and the TLS terminator is the
  test's own;
- the sample's stub login being safe, or `safeStorage`: the device key is
  read from a file, as the sample does;
- a rolling deployment or a restart of the terminated third relay,
- Alpine (musl), Windows on arm64, or any platform the gate was not run on.
  A prebuilt library for another platform inside the tarball is not loaded
  by this run.

The same test file has three tests that run in every `cargo test`: both
example configuration files parse with the parsers that read them, and the
samples' manifests name the packages and the pinned Electron.

## Configuration templates

The `*.toml` files and the `authority/` and `service/` directories here are
the templates [docs/operator.md](../docs/operator.md),
[docs/authority.md](../docs/authority.md) and
[docs/runtime.md](../docs/runtime.md) refer to for the standalone
executables.
