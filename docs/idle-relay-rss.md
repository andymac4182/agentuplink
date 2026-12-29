# Small macOS idle relay RSS trial

[AU-IDLE-TRIAL-01 through AU-IDLE-TRIAL-07](tasks.md#idle-connections-on-the-relay)
remain open. The checks for this wrapper revision use synthetic Python fixtures.
This trial estimates the resident memory of **one relay process** on loopback.
It gives no fleet capacity, CPU, swap, application response, rotation or
acceptance result.

## Before a run

Wait for review and an approved quiet window. Use a local macOS host with
Python 3.11+, Git, a TLS-capable Redis server and a matched release build.
The Rust `relay_fleet` example must support `prepare --step private-catalog`.
The device-only fixture and required relay maintenance counters are both
present at `79d507dc`. The older wrapper checkout at `8cbc709c` lacks the
Rust fixture step and the additional readiness and deadline checks below.
Keep the exact generator executable for every relay comparison. Record the
source revisions, features, allocator, Rust version and host alongside the
result. The JSON includes the checkout HEAD, executable SHA-256 digests,
Darwin release, architecture, page size and inherited descriptor limits.
A digest identifies a file and cannot establish which sources built it.

The script requires at least 4,096 open files per process and 256 MiB free
in `/private/tmp`. The default private relay with MASQUE budgets 2,729
listener and device descriptors. The extra space covers other open files.
Neither system-wide file availability nor memory pressure is measured.
Use a quiet machine without swapping. Leave its limits and network settings
alone. The wrapper rejects TLS key logging and explicit non-loopback
fixture endpoints.

## One bounded run after authorization

From the repository root, with `CARGO_TARGET_DIR` set to the absolute
private target containing the prebuilt tools, use the following command.
Keep each run directory, including failures, outside the checkout.

```sh
set -euC
bin="${CARGO_TARGET_DIR:?set the private target path}/release"
redis="$(command -v redis-server)"
run="$(mktemp -d /private/tmp/idle-rss.XXXXXXXX)"
printf '%s\n' "$run/trial.jsonl"
python3 -IB scripts/idle-relay-rss.py --run --transport ws --levels 64,256 \
  --relay "$bin/tunnel-relay" --program "$bin/examples/relay_fleet" \
  --redis-server "$redis" >"$run/trial.jsonl"
tail -n 1 "$run/trial.jsonl"
```

Each path can point at a different trusted local build. The optional
`--authority` records a matching binary for provenance only. The single
relay uses Redis directly. The [Rust example](../crates/tunnel-test-harness/examples/relay_fleet/main.rs)
seeds the catalog, runs the origin and hosts the exit supervisors itself.
There is no cluster authority or separate exit-node process in this trial.

Omit `--device-quiet-tls` on the stock relay. After listener verification,
compare `--device-quiet-tls false` with `--device-quiet-tls true` on the
**same** opt-in relay build, keeping everything else fixed. The wrapper
inserts that top-level key only after the catalog step has parsed the
ordinary configuration. Use a fresh run directory and process each time.
Alternate the order for a repeat. Run `h2` separately and use `h3` as
a control. The only larger pair is `--levels 128,512`.

## What the wrapper checks

* [Fleet preparation](../scripts/relay-fleet.py) runs `prepare --step files`.
  The wrapper removes the generated trailing `[public]` table and checks the
  loopback endpoints, Redis namespace and deployment incarnation against
  the plan. It checks the Redis PID over the fixture's TLS connection.
* Only the driver's catalog invocation changes to `prepare --step private-catalog`
  with `--t3 0`. This skips public tenant discovery. Both preparation
  processes must exit zero. Require exactly four `prepared N KIND` lines
  in WS, H2, H3, T3 order and all four matching manifests. The last line
  must be `prepared 0 t3` and `exits-t3.jsonl` must be empty. Older binaries
  fail here. There is no fallback to public setup or a nonzero exit.
* The relay announces its own listener addresses and ephemeral loopback
  metrics port. Each second while settling and sampling, a fresh private
  [scrape](../crates/tunnel-relay/src/metrics.rs) must return HTTP 200 with
  a complete body and unique integer series. Require relay and authority
  readiness, advancing Redis checks, N active sessions, 2N attached sockets,
  2N slots and exactly 2N current and peak device ingress permits. The peak
  catches a temporary third socket before freeze counters update. Require
  zero other rotation phases, completed or unfinished freezes, streams,
  replay bytes, unknown owner writes, control conflicts, capacity refusals
  and application dispatches. Record queued bytes because control replies
  use the same budget. Reject any reported Redis authority or TLS refusal.
  The TLS family is optional and reports only nonzero failures. Missing
  required series invalidate the run.
* A session can keep both sockets during an [identity hold](cluster.md#idle-identity-confirmation).
  A later confirmation clears the hold. On every scrape require zero for
  six [lifetime counters](production-monitoring.md#fleet-maintenance) under
  `tunnel_relay_actor_maintenance_` — `identity_lookup_errors_total`,
  `identity_timeouts_total`, `renew_errors_total`, `unknown_owner_writes_total`,
  `unknown_owner_readbacks_total` and `authority_session_closures_total`.
  Even a successful readback signals an earlier uncertain renewal. Ordinary
  checks, renewals and work in flight are allowed.
* If the relay reports `tunnel_relay_shard_admission_ready_sessions`, require
  exactly N. This [extra gauge](../crates/tunnel-relay/src/actor_shard_samples.rs)
  needs test hooks and explicit shard sampling. The wrapper enables neither.
  The six counters and optional gauge are checked without adding JSON fields.
* The first generator stays alive as a second starts the remaining exits
  at 100 per second. Each process must reach its own ready and connection
  count. Losses, ended exits and reported retries invalidate the trial.
  Both readers require advancing 500 ms reports and a heartbeat produced
  strictly after each RSS read, including the last one. The lower bound
  uses monotonic time before launch plus the producer's elapsed time.
  A slow startup can fail this conservative check.
* If the latest line predates a slow RSS read, the wrapper polls all
  retained generators at up to 50 ms intervals. Each must advance past the
  same cutoff before the next scheduled second and within two seconds of
  the read. It rejects gaps over two seconds, lost partial bytes and
  unfinished lines at the deadline. Polls never add samples or extend a
  window.
* `start.reader` identifies the reader. The driver at `79d507dc` uses
  `LocalProgress`. A driver providing `IdleGenerator` as at `265ea6eb` also
  checks the preceding complete record against truncation and regrowth and
  caps individual report size. The wrapper owns the macOS sampler,
  per-second relay checks, timing and arithmetic on both paths. No sibling
  checkout is loaded at runtime.
* Each preparation command must finish before 60 seconds from launch.
  The wrapper rechecks the Darwin clock after each wait, even on exit zero.
  Each join has 45 scheduled checks. The last plateau report must finish
  before the 360-second trial deadline. The wrapper checks the clock again
  before disarming the alarm, so sleep cannot turn a late return into success.
* File preparation runs in its own process group. Redis leads a fresh group
  for the remaining fixture and samplers.
  The wrapper defers interruptions during child registration and shutdown.
  It checks the original child handles and process group around each read.
* Shutdown signals the dedicated group only with a confirmed live member,
  falls back to owned handles and gives all waits three seconds combined.
  Only a clean stop and unchanged binaries permit a summary. If a child
  cannot be reaped, the failure lists the PIDs and the private fixture
  stays under `/private/tmp/` with the name in `start.fixture_id`. Confirm
  ownership and termination before removing that fixture. Never publish
  its contents. An interrupted run is invalid.

## Limits of the evidence

At `79d507dc` the [generator](../crates/tunnel-test-harness/examples/relay_fleet/exits.rs)
reports only `seconds`, `ready`, `connects`, `losses` and `ended` per process.
It counts transitions to ready and reported disconnects, including failed
joins that emit a disconnect. It supplies no independent retry count, time
spent waiting or failing, or count of answered calls. Extended generators
can supply `attempts`, `waited`, `failed` and `answered`. The wrapper checks
each supplied field for zero and leaves missing fields out of the JSON.

Idle means the wrapper starts no caller. It checks for zero application
dispatches and zero streams at each scrape. **This cannot prove traffic
absence.** Control messages, Redis probes and scrapes still occur. The
generator supplies no packet or byte counts, per-exit reply evidence or
independent confirmation of negotiated transport. A clean run cannot
establish that every exit could accept a request at every instant or would
answer after idle. Verify first use in a [separate run](idle-exit-measurements.md#collect-comparable-samples).

## Reading the result

All rows are provisional until the wrapper exits. Require exit code zero
and matching `nonce` and `head` on the first
`start` and final `summary` lines. At zero, low and high counts, wait
30 seconds and take 30 one-second samples with
`/bin/ps -p PID -o pid=,ppid=,pgid=,rss=`. The relay PID, wrapper PID
and group must all match. Each `plateau` keeps the integer KiB
readings, median and final check.

The wrapper uses Darwin `CLOCK_MONOTONIC` for scheduling, heartbeat
observations and `after_ps_ns`. This clock advances through system sleep.
In each plateau, check every scheduled second from 1 through 60. Take one
sample in each second from 30 through 59. Second 60 confirms the last
read before growth or shutdown. A check or read reaching the next second
invalidates the trial, including at zero exits and during settling.
Expect 90 `sample` rows and three `plateau` rows.

For median RSS M in KiB at N exits,
`total_bytes_per_exit` is 1024 × M / N and `above_empty_bytes_per_exit`
subtracts the empty median before dividing. `slope_bytes_per_exit` is
1024 × (high median − low median) / (high N − low N). Keep negative
differences and repeat noisy trials. The values include allocator effects
and the work of scraping the relay.

## Checks and builds

The [offline tests](../scripts/test_idle_relay_rss.py) simulate the filesystem,
clocks, process handles, signals, RSS reads, generator reports and scrapes.
They do not exercise real suspension, scheduling, process cleanup, Redis,
network traffic or memory use.

```sh
python3 -IB -W error scripts/test_idle_relay_rss.py
```

Only after separate authorization, use one private target per worktree
and run the following commands serially in a checkout containing the Rust
fixture change if new builds are needed.

```sh
set -eu
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:?set one private target for this worktree}"
cargo +1.100.1 --locked fmt --all -- --check
cargo +1.100.1 clippy --workspace --all-targets --locked -j 1 -- -D warnings
cargo +1.100.1 clippy --locked -j 1 -p tunnel-test-harness --features fleet --example relay_fleet -- -D warnings
cargo +1.100.1 test --locked -j 1 -p tunnel-test-harness --features fleet --example relay_fleet private_tests:: -- --test-threads=1
cargo +1.100.1 test --workspace --locked -j 1
cargo +1.100.1 build --release --locked -j 1 --bins -p tunnel-relay -p tunnel-authority
cargo +1.100.1 build --release --locked -j 1 -p tunnel-test-harness --features fleet --example relay_fleet
```

After all work using a target you created is finished, run
`cargo +1.100.1 clean --locked` with that target and remove any remaining
private target directory you created. Never clean borrowed builds.
