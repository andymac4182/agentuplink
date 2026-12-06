# relay-napi boundary benchmark

Measures what it costs to carry bytes between a Node `http.Server` and the relay's HTTP stack through this addon: `index.js` `handleRequest` / `handleUpgrade`, the napi calls, the body queue and the in-process byte stream.

It does **not** start a relay. A real one needs Redis, a cluster and a device; the addon's `bench` feature adds `startBenchRelay()`, which serves a small router (`src/bench.rs`) through the same carrying code and, for upgrades, the same `tunnel_transport::serve_io` the relay uses. The WebSocket routes use the device data socket's limits and 65 600-byte messages, the largest tunnel frame. Relay logic (authentication, routing, the session actor) is not in the numbers.

## Run

```sh
export CARGO_PROFILE_RELEASE_STRIP=none          # macOS refuses a stripped addon
cargo build --release --locked -p relay-napi --features bench
RELAY_NAPI_BINARY=$CARGO_TARGET_DIR/release/librelay_napi.dylib \
  node crates/relay-napi/bench/bench.js            # .so on Linux; target/ without CARGO_TARGET_DIR
```

Options: `--runs 5` (measured rounds after one discarded warm-up), `--mb 256` (bytes moved per throughput run), `--seconds 3` (length of the request-rate runs), `--only <text>` (scenarios whose name contains the text; `--only backpressure` runs only the check).

Node built-ins only. The load generator is a child process on the same machine, over loopback, with a hand-written WebSocket client (zero mask), so its own cost is small but not zero.

## Reading the output

One row per scenario: the median of the rounds, the lowest and highest round, and `serverCpu`, the server process's CPU time (all threads) per unit of work. Rounds are interleaved across scenarios. On a busy machine compare `serverCpu` first: it moves much less than wall-clock rates do. Compare two builds in the same session, alternating them, and treat a difference smaller than the min–max spread as noise.

## Checks

Before the timings, an HTTP echo and WebSocket echoes at every frame-length encoding must return the bytes sent.

### Backpressure check

After the timings (or alone with `--only backpressure`) four writers run against a reader that never reads: a plain response and an upgraded stream with a consumer that stops reading, and a plain request and an upgraded stream the relay side never reads. Each offers 4 GiB. The check fails, with exit status 1, unless what was written stops growing and stays under 64 MiB, and the server's resident memory grows by less than 64 MiB.

## Relay side

The key proof's cost on the relay's runtime is measured in Rust, against a real embedded relay with the memory catalog:

```sh
cargo test --release --locked -p tunnel-relay --test e1_embedded_ingress -- --ignored --nocapture key_proof_cost
```
