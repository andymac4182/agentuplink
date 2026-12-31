# Checking the relay after the host trial

The [20,000-exit measurements](../../relay-capacity.md#five-minutes-at-40000-offers-per-second)
used relay revision `75ea9e812` and the harnesses listed in the
[trial manifest](manifest.json). The following checks exercise later code
on macOS arm64 with Rust 1.100.1. They cover correctness and individual
costs. The host measurements still apply to the recorded binaries.

## Authorization command cost

The Redis catalog builds a device challenge from nine keys and ten
arguments. Its bounded queue can take ownership of the command buffer.
The earlier path grew the command during construction and cloned it at
handoff. The test checks equality of the encoded bytes before measuring
either path. It includes construction and the handoff copy, excluding
queue waits, Redis execution and network time.

At `bb8ab9f74`, each pair used 100,000 constructions per version, with
alternating order. The median paired time reduction was **79.9%**. The
machine was running other builds, so treat the absolute times as noisy.

| Round | First path | Previous ns/call | Owned ns/call |
| ---: | --- | ---: | ---: |
| 1 | Previous | 835 | 224 |
| 2 | Owned | 1,892 | 568 |
| 3 | Previous | 2,706 | 464 |
| 4 | Owned | 2,292 | 193 |
| 5 | Previous | 1,873 | 430 |
| 6 | Owned | 2,143 | 259 |

The repeat on `d2d612322` had a **75.7%** median paired reduction.

| Round | First path | Previous ns/call | Owned ns/call |
| ---: | --- | ---: | ---: |
| 1 | Previous | 885 | 221 |
| 2 | Owned | 875 | 208 |
| 3 | Previous | 765 | 190 |
| 4 | Owned | 812 | 188 |
| 5 | Previous | 893 | 190 |
| 6 | Owned | 868 | 301 |

```sh
cargo test --release --locked -p tunnel-catalog --lib measure_owned_script_command \
  -- --ignored --nocapture --test-threads=1
```

The [batch tests](../../../crates/tunnel-catalog/src/redis/batch.rs)
also check that the same allocation reaches the queue when a slot
becomes free and that dropping the caller cancels pending work.
The [Rust checks and negative controls](../../../formal/redis/catalog/README.md)
passed for the same batch implementation. In particular, the extracted
verification model stayed byte-for-byte identical.

## Local regression checks

At `6e9e2f6dc` the locked workspace passed 6,829 tests across 302
suites. Cargo marked 447 tests ignored. The separate all-targets run
passed 6,869 across 265 suites and marked 447 ignored. The two runs
overlap. Formatting, strict Clippy and the workspace build passed.
The Rust catalog gate checked 60 synthetic reports, audited 15 harnesses
and rejected all 16 negative cases. The separate HTTP/3 package passed
277 library tests with its default features, 278 with the backend
feature, and nine doctests in each configuration.

For the Redis checks the harness selected the 321 tests with an applicable
Redis prerequisite from the ignored set. It ran them serially by exact
name and checked for missing, extra or duplicated results. All 321
passed with the private fixture. Other ignored tests have their own
prerequisites.

The acceptance checks covered the authenticated M1 exchange, accelerated
M2 replay and faults, three actual 300-second rotations, MCP cloud
streams, file admission, M7 peer routing and fragmentation, proxy
requests and compressed bodies. The relay sent and received 113,087
records through those rotations with no replayed frames. In the
separate fault run, four sessions recovered and three ended as expected.

For the two-process relay check,
64 exits connected to two private relays. All 1,800 scheduled POSTs
returned verified replies with no reconnects. Over the inner seven
seconds the minimum was 200 replies/s at 200 offers/s.
This small run exercises process startup, routing and receipts.

The [cluster receive measurements](../peer-receive-20261230/README.md)
cover the subsequent `a83c342d4` change. A complete 256-byte record
needed two allocations and 520 requested bytes, down from six and 736.
The tests also check cancellation while the next record waits for
memory. This path handles traffic between relays. Owner-local calls in
the single-host relay trial do not exercise it.

```sh
cargo fmt --all -- --check
cargo build --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked --no-fail-fast
cargo test --workspace --all-targets --locked --no-fail-fast
cargo test --locked -p tunnel-test-harness --features fleet --example relay_fleet
cargo test --locked -p tunnel-exit-core --features fleet-loopback --lib
cargo test --locked -p tunnel-exit-core --lib actor_event_queue_item_size -- --nocapture
cargo test --locked --manifest-path vendor/quinn-proto/Cargo.toml
cargo test --locked --manifest-path vendor/quinn-proto/Cargo.toml --features compact-quic-events
bash scripts/check-quic-event-allocations.sh
python3 -IB scripts/test_relay_fleet.py
```

The allocation script requires a private `CARGO_TARGET_DIR`. The fleet caller passed
14 tests, and the exit core passed 584 with the loopback feature. The
size probe at `6e9e2f6dc` measured a 32-byte actor event on this
platform. A failure payload alone would take 152 bytes inline.

The two Quinn runs each passed 349 library tests and three doctests.
The allocation test ran in a separate process per layout. Neither layout
allocated queue metadata for a short packet. With compact events an
individual long header requested 80 bytes, and a coalesced packet
requested 112. The [20,000-peer comparison](../../peer-connection-cost.md)
measures the impact on process memory and CPU.

## Connection lifetime and failure handling

These checks use local sockets and private Redis instances. Repeated runs
below are additional checks of the named scenario, separate from the
workspace totals.

| Scenario | What was checked | Result |
| --- | --- | --- |
| Refused QUIC handshake | A late split Initial must not take a newly freed connection slot. The endpoint remembers at most 64 refusal keys for three seconds. | Both Quinn layouts passed repeat, expiry, unrelated connection and packet fragmentation tests. |
| HTTP/3 departure | Wait for closure of the actual peer pool. Retain simultaneous opens, all five marker and beacon combinations and the routing assertions. | 24/24 MPATH-07 runs passed after `8c16ff47e`. |
| Retired handle | Install a successor before the stale request reaches dispatch. Retain the authenticated route and leave the caller responsible for any fresh request. | 50/50 repetitions of both the retirement test and the real forwarding control passed. The stale POST produced no side effects and the independent POST produced exactly one. |
| Rolling changes | Verify bidirectional echoes on every generation before moving the next relay. Test admission after a completed local drain separately from external cancellation and peer GOAWAY. | 100/100 runs with all five moves passed after `9813acb05`. The targeted transport run passed 205 tests. |
| Crowded machine | Bound connection setup concurrency, require a busy 503 with a one-second retry interval, then check ticket isolation and live clients. | 24/24 Redis-backed repetitions passed after `394fab83c`. |

A [hosted embedded restart](https://github.com/andymac4182/agentuplink/actions/runs/52709280675/job/163132687340)
timed out after all three hosts lost contact with the authority. The
fixture now checks that child directly and reports an allowlisted reason
before cleanup. The [hosted replay](https://github.com/andymac4182/agentuplink/actions/runs/52724619373/job/163179653910)
passed. The original transport failure remains unexplained.

A separate local MCP run lost the first 2025 HTTP request stream before
rotation. Three consecutive runs after `85efac8b3` passed with the original
48-event contract. They now identify the specific call if its owner closes
it early. The earlier failure did not reproduce with that diagnostic.
The 2025 HTTP backend samples on the POST stream and the stdio backend on
the GET stream. Both wrong-stream cases remain negative controls.

## When to share a receive charge

A local prototype moved the per-frame reservation into a cloneable value
and created a shared handle only on its first clone. It used the real
`mesh_http::BodyBudget::reserve` on a detached byte copy. Dropping the
original and intermediate clone left the reservation held until the last
clone went away. Every timed loop returned both budget counters to zero.

On this platform the value grew from 40 to 72 bytes. With no clone, that
consumed the entire 32-byte saving per retained frame. For 1 KiB inputs,
the median time per iteration fell by 24.74% with no clones but rose by
22.57% with one clone and 18.68% with four. Each comparison used 32
alternating pairs of 12,500 iterations. These are local model measurements
with a shared machine and exclude network and queue delays.

The cloneable public chunk keeps its existing representation. Code with
one consumer can already use `receive_owned` and move its reservation inline.
The [cluster measurements](../peer-receive-20261230/README.md) cover that
production path.

## Workspace repeat after the CI restart

On macOS arm64 with Rust 1.100.1, Agent Uplink at `df444f5ba` passed
formatting, the locked workspace build and strict all-targets Clippy.
The locked all-targets suite passed 6,952 tests across 269 batches with
465 ignored and zero failures. This repeat excludes doctests and the
separately enabled backend fixtures. The earlier workspace and live
acceptance evidence above remains bound to its own revision.

The focused distributed-cache suite passed all 14 cases, including
stalled replica-write cancellation. The carrier suite passed all 51
cases, including asymmetric TCP healing. Both runs used `df444f5ba`.
On `6c316cff0`, both official ACP client interop cases passed with
the pinned SSE parser fix.

The deferred doctest run completed at `ab580c9e1` on macOS arm64 with
Rust 1.100.1. All 20 workspace doctests passed across 52 suites using
`cargo test --workspace --doc --locked --no-fail-fast`. The
[manual hosted qualification](https://github.com/andymac4182/agentuplink/actions/runs/52978550885)
at `8f2772c36` uses a separate concurrency group from ordinary pushes.
Its [macOS Rust job](https://github.com/andymac4182/agentuplink/actions/runs/52978550885/job/164126940882)
passed formatting, strict lints, the workspace tests, the independent
mesh-version check and example configuration validation. The separate
[macOS M1 real-socket job](https://github.com/andymac4182/agentuplink/actions/runs/52978550885/job/164126940065)
was still queued when the Rust job completed.

## Workspace repeat with vendored Redis

On macOS arm64 with Rust 1.100.1, `c061e2094` passed the locked
workspace build, 7,327 all-target tests across 273 suites with 479
ignored, and 20 doctests across 52 suites. There were zero failures.
The [Linux job for the same revision](https://github.com/andymac4182/agentuplink/actions/runs/52982960557/job/164046382168)
passed formatting and strict workspace and standalone lints. It failed
the independent consumer gate because the relay fixture selected registry
Redis. The fix at `13f0bb6e7` updates all three affected consumer roots
and passed locked offline graph checks for 14 product and 14 mesh profiles
locally. The [hosted compile rerun](https://github.com/andymac4182/agentuplink/actions/runs/52985333489)
is pending.

The [Linux workspace job at `e8e933c05`](https://github.com/andymac4182/agentuplink/actions/runs/52994400209/job/164084781755)
passed strict Clippy, the independent consumer compilation and the locked
all-target suite. It recorded 7,338 tests passed, 487 ignored and zero
failures across 273 suites. The Linux run exercised both the asymmetric
TCP healing and stalled replica cancellation regressions. The
[separate three-relay acceptance job](https://github.com/andymac4182/agentuplink/actions/runs/52994400209/job/164084781890)
tracks M7 recovery.

The [M7 rerun at `e8e933c05`](https://github.com/andymac4182/agentuplink/actions/runs/52994400209/job/164084781890)
passed the three-relay older-backup recovery drill and all 94 gates in
`scripts/m7-harness-verify.sh`. The Linux workspace job on the same revision
also passed the held-port and exact listener release regression. The earlier
[failed recovery attempt](https://github.com/andymac4182/agentuplink/actions/runs/52985333489/job/164054330130)
reported only the temporary evidence directory.

On macOS arm64 at `24f32dd93`, the two queued macOS acceptance paths
were also exercised locally with Rust 1.100.1, Redis 8.10.3 and Node
24.24.0. The locked workspace binary build and all 28 Redis catalog
tests passed. M1 reported five clients, 22 verified echo requests, four
authorization rejections and successful revocation. The cluster
configuration check, all ten fixture tests and the six-node TLS Redis
Cluster run passed, including partition routing, slot movement and
primary failover. Both N-API addons built and loaded under Node 24 while
ignoring a planted alternate binary path. These results describe the
local run while the [hosted macOS acceptance jobs](https://github.com/andymac4182/agentuplink/actions/runs/52994400209)
wait for runners.

## Hosted qualification after the direct admission fix

The [CI run at `8a1a69bea`](https://github.com/andymac4182/agentuplink/actions/runs/53014487947)
passed all 24 jobs. The revised direct admission test passed in all three
locked all-target workspace jobs. Each count includes only the workspace
test step.

| Hosted workspace job | Passed | Ignored | Harnesses |
| --- | ---: | ---: | ---: |
| [Linux](https://github.com/andymac4182/agentuplink/actions/runs/53014487947/job/164152179244) | 7,338 | 487 | 273 |
| [macOS](https://github.com/andymac4182/agentuplink/actions/runs/53014487947/job/164152179065) | 7,327 | 479 | 273 |
| [Windows](https://github.com/andymac4182/agentuplink/actions/runs/53014487947/job/164152179185) | 4,008 | 218 | 245 |

The [M7 Linux harness](https://github.com/andymac4182/agentuplink/actions/runs/53014487947/job/164152179345)
and the three macOS integration jobs also passed. The macOS jobs covered
[real sockets and Redis](https://github.com/andymac4182/agentuplink/actions/runs/53014487947/job/164152179447),
[both N-API addons](https://github.com/andymac4182/agentuplink/actions/runs/53014487947/job/164152179518),
and [packaged and unpackaged Electron](https://github.com/andymac4182/agentuplink/actions/runs/53014487947/job/164152179512).
