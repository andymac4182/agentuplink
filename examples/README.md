# Examples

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

`scripts/napi-samples-verify.sh` runs the sample files **unmodified**, from
directories where the packages were installed from their npm tarballs, and
fails unless they work end to end.

```sh
# 1. Build the two libraries and pack them (docs/embedding.md, "Building").
cargo build --locked --release -p relay-napi -p client-napi
node scripts/napi-pack.cjs --package relay-napi \
  --prebuild "$(node -p 'process.platform + "-" + process.arch')=target/release/librelay_napi.dylib" --out /tmp/napi
node scripts/napi-pack.cjs --package client-napi \
  --prebuild "$(node -p 'process.platform + "-" + process.arch')=target/release/libclient_napi.dylib" --out /tmp/napi
#    (`.so` instead of `.dylib` on Linux.)

# 2. Run the gate.
TEST_REDIS_URL=redis://127.0.0.1:6379 scripts/napi-samples-verify.sh \
  --relay-tarball /tmp/napi/agentuplink-relay-napi-0.1.0.tgz \
  --client-tarball /tmp/napi/agentuplink-client-napi-0.1.0.tgz
```

A passing run ends with the line `napi-samples-verify: ok (...)`.

What it does:

1. copies `examples/electron-app` and `examples/node-server` to a temporary
   directory and runs `npm install --ignore-scripts <tarball>` in each copy
   (the lock files pin Electron's and Express's trees, so nothing else is
   resolved afresh), then Electron's own `install.js`, which downloads the
   Electron binary (about 130 MB, checked against the package's checksums)
   unless it is cached;
2. builds `tunnel-relay` and `tunnel-authority`, and runs the ignored test
   `cluster::the_samples_run_from_their_installed_packages` in
   `crates/tunnel-test-harness/tests/e1_samples.rs`, which:
   - generates every certificate, key and configuration file for the run;
   - starts the real `tunnel-authority serve` and a TLS forwarder in front of
     Redis (the relay requires `rediss://`);
   - starts `node server.js` and `node server-express.js` from the copy, each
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

What it needs:

- `node` 20 or later with `npm`, and the pinned Rust toolchain;
- network access for `npm install` and, the first time, the Electron
  download;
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
- reconnecting, rotation, sleep and resume, terminal errors, or the bounded
  stop when an ordered stop hangs: the run is one healthy session
  (`e1_client_addon.rs` and `e1_embedded_node.rs` cover those for the
  libraries, not for these samples);
- a real load balancer, real DNS names or a public certificate: everything is
  on loopback, the host name is `localhost`, and the TLS terminator is the
  test's own;
- the sample's stub login being safe, or `safeStorage`: the device key is
  read from a file, as the sample does;
- MCP or ACP through the tunnel, the well-known route, or a consumer
  WebSocket: the only service is `echo`;
- more than two relay instances, a deploy, or a relay restart (the start
  retry in `server.js` is not exercised: a first start does not wait);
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
