# relay-napi boundary benchmark

Measures what it costs to carry bytes between a Node `http.Server` and the relay's HTTP stack through this addon: `index.js` `handleRequest` / `handleUpgrade`, the napi calls, the body queue and the in-process byte stream.

It does **not** start a relay. A real one needs Redis, a cluster and a device; the addon's `bench` feature adds `startBenchRelay()`, which serves a small router (`src/bench.rs`) through the same carrying code and, for upgrades, the same `tunnel_transport::serve_io` the relay uses. The WebSocket routes use the device data socket's limits and 65 600-byte messages, the largest tunnel frame. Relay logic (authentication, routing, the session actor) is not in the numbers.

## Run

```sh
export CARGO_PROFILE_RELEASE_STRIP=none          # macOS refuses a stripped addon
cargo build --release --locked -p relay-napi --features bench
RELAY_NAPI_TEST_BINARY=${CARGO_TARGET_DIR:-target}/release/librelay_napi.dylib \
  node crates/relay-napi/bench/bench.js            # librelay_napi.so on Linux
```

Options: `--runs 5` (measured rounds after one discarded warm-up), `--mb 256` (bytes moved per throughput run), `--seconds 3` (length of the request-rate runs), `--only <text>` (scenarios whose name contains the text; `--only backpressure` runs only the check).

The shipped `index.js` loads only the library beside it, so `test/support/addon.js` (test-only, not in the package's `files`) assembles a temporary copy of the package around the library `RELAY_NAPI_TEST_BINARY` names. Node built-ins only. The load generator is a child process on the same machine, over loopback, with a hand-written WebSocket client (zero mask), so its own cost is small but not zero.

## Tests

`crates/relay-napi/test/` holds the addon's behaviour tests against the same stand-in relay (early answers, client input that cannot be represented, refusals, a relay that stops, release of the native side, echoed bodies, a request received over HTTP/2, the metrics scrape, the peer-key staging call's answers):

```sh
cd crates/relay-napi
RELAY_NAPI_TEST_BINARY=${CARGO_TARGET_DIR:-../../target}/release/librelay_napi.dylib \
  node --test --test-timeout 60000 "test/*.test.js"
```

## Reading the output

One row per scenario: the median of the rounds, the lowest and highest round, and `serverCpu`, the server process's CPU time (all threads) per unit of work. Rounds are interleaved across scenarios. On a busy machine compare `serverCpu` first: it moves much less than wall-clock rates do. Compare two builds in the same session, alternating them, and treat a difference smaller than the min–max spread as noise.

The `floor:` rows never reach the addon: the same server answers a small request, or echoes the socket's bytes, in Node alone. The distance from a row to its floor is what the addon and the relay's HTTP stack add.

## Recorded

2026-12-06, macOS arm64 (10 cores, load average 13 to 24 from unrelated builds), Node 26.14.0, three alternated sessions of `--runs 3 --seconds 2` per build; median of the session medians, server CPU per unit of work, lowest to highest session in brackets.

| Scenario | Before | After | Floor |
|---|---|---|---|
| http small GET, per 1000 requests | 146 ms [142..151] | 81 ms [71..93] | 20 to 24 ms |
| http upload, per GiB | 898 ms [890..964] | 569 ms [475..585] | |
| http download, per GiB | 1142 ms [1083..1144] | 951 ms [876..984] | |
| ws echo, 64 KiB frames, per GiB each way | 2059 ms [1980..2223] | 1179 ms [1081..1233] | 524 to 538 ms |
| ws echo, 4 KiB frames, per GiB each way | 3436 ms [3432..3958] | 2858 ms [2711..2875] | |
| ws upload, 64 KiB frames, per GiB | 1065 ms [1049..1077] | 569 ms [511..647] | |
| ws download, 64 KiB frames, per GiB | 1253 ms [1166..1320] | 562 ms [526..629] | |
| ws small frames on 32 sockets, per 1000 messages | 52 ms [52..53] | 27 ms [26..30] | 10 ms |
| ws round trip of a 64 B frame, median | 69 us [58..72] | 55 us [52..55] | 35 us |

"Before" is the addon at commit `2fd0062c` (a promise per chunk in each direction, a 64 KiB stream buffer); "after" is the commit that added this table. http echo did not move outside its spread (1700 ms against 1617 ms per GiB).

Later the same day the plain response body changed from one promise per chunk pulled by the host to chunks pushed a bounded two ahead of their acknowledgement (as the upgraded stream already was), coalescing what the relay already holds up to 256 KiB a delivery. Five alternated sessions of `--only http --runs 5`, load average 9 rising past 100 during the run:

| Scenario | Pulled | Pushed |
|---|---|---|
| http download, per GiB | 975 ms [844..1488] | 516 ms [433..738] |
| http echo, per GiB each way | 1571 ms [1353..2031] | 966 ms [885..1244] |
| http upload, per GiB | 547 ms [460..687] | 572 ms [550..676] |
| http small GET, per 1000 requests | 78 ms [71..160] | 82 ms [72..178] |

Download throughput rose 1.75 times (977 to 1711 MiB/s; 2.3 times in a quieter four-session run, with CPU 958 to 431 ms per GiB). Upload and small requests do not use the changed path; their differences are inside the spread, and the Node-only floor moved as much between the same sessions.

Handing a lone response frame to the host without joining it into a fresh buffer (the commit before this note calls it unmeasured; the machine went quiet afterwards, load average 6 to 8). Four alternated sessions of `--only http --runs 5`:

| Scenario | Joined | Lone frame passed |
|---|---|---|
| http download, per GiB | 398 ms [391..432] | 380 ms [361..382] |
| http echo, per GiB each way | 835 ms [820..858] | 808 ms [773..810] |
| http upload, per GiB | 431 ms [425..434] | 421 ms [419..433] |
| http small GET, per 1000 requests | 65 ms [64..66] | 66 ms [64..68] |

About 5 % less server CPU on a download and 3 % on an echo, with the ranges just apart; throughput moved 1 to 2 %, inside its spread. On this quiet run a download costs 380 ms per GiB against the 516 ms recorded above under load: compare rows only within one table.

## Checks

Before the timings, an HTTP echo and WebSocket echoes at every frame-length encoding must return the bytes sent.

### Backpressure check

After the timings (or alone with `--only backpressure`) four writers run against a reader that never reads: a plain response and an upgraded stream with a consumer that stops reading, and a plain request and an upgraded stream the relay side never reads. Each offers 4 GiB. The check fails, with exit status 1, unless what was written stops growing and stays under 64 MiB, and the server's resident memory grows by less than 64 MiB.

## Relay side

The key proof's cost on the relay's runtime is measured in Rust, against a real embedded relay with the memory catalog:

```sh
cargo test --release --locked -p tunnel-relay --test e1_embedded_ingress -- --ignored --nocapture key_proof_cost
```
