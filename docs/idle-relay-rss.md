# Small macOS idle relay RSS trial

AU-IDLE-TRIAL-01 and AU-IDLE-TRIAL-02 are open. Only synthetic Python checks
have run. This trial estimates the resident memory of **one relay process**
on loopback. It gives no fleet capacity, CPU, swap, application response,
rotation or acceptance result.

## Before a run

Wait for review and an approved quiet window. Use a local macOS host with
Python 3.11+, Git, a TLS-capable Redis server and a matched release build.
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
set -eu
bin="${CARGO_TARGET_DIR:?set the private target path}/release"
redis="$(command -v redis-server)"
run="$(mktemp -d /private/tmp/idle-rss.XXXXXXXX)"
printf '%s\n' "$run/trial.jsonl"
python3 -IB scripts/idle-relay-rss.py --run --transport ws --levels 64,256 \
  --relay "$bin/tunnel-relay" --program "$bin/examples/relay_fleet" \
  --authority "$bin/tunnel-authority" --redis-server "$redis" >"$run/trial.jsonl"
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

* [Fleet preparation](../scripts/relay-fleet.py) generates synthetic
  credentials and a loopback TLS Redis configuration. The wrapper checks
  the Redis PID over that TLS connection. It starts no external services.
* At `4eaec5c4` and `1a5de4c1`, even zero
  T3 exits would call [the public operator](../crates/tunnel-public/src/operator.rs)
  and attempt discovery for `people.fleet.test`. The wrapper removes the
  generated trailing `[public]` table first. [Preparation](../crates/tunnel-test-harness/examples/relay_fleet/prepare.rs)
  writes the private catalog and three exit manifests before requiring that
  table. The wrapper checks the three manifest lengths and requires the
  exact `prepared` counts followed by `Error: "no [public] table"` and
  exit code 1. It records that outcome under `private_catalog`.
  Any other result stops the trial. This version-specific
  boundary still needs a live check. Prefer a dedicated private-only
  success path when available.
* The relay announces its own listener addresses and ephemeral loopback
  metrics port. Each second while settling and sampling, a fresh private
  [scrape](../crates/tunnel-relay/src/metrics.rs) must return HTTP 200 with
  a complete body and unique integer series. Require relay and authority
  readiness, N live sessions, 2N attached sockets and 2N slots, zero
  rotating sessions, streams, unknown owner writes, dispatches, rotation
  fences and commits. Missing series invalidate the run.
* The first generator stays alive as a second starts the remaining exits
  at 100 per second. Each process must reach its own ready and connection
  count. Losses, ended exits and reported retries invalidate the trial.
  At `4eaec5c4` there is no separate retry counter. The newer generator
  at `1a5de4c1` supplies `attempts`, `failed`, `waited` and `answered`.
  When present, these must all be zero and appear in the result.
  Both readers require advancing 500 ms reports and a heartbeat produced
  strictly after each RSS read, including the last one. The lower bound
  uses monotonic time before launch plus the producer's elapsed time.
  A slow startup can fail this conservative check.
* `start.reader` identifies the reader. With Pipit's `1a5de4c1` joined,
  `IdleGenerator` also checks the preceding record and partial bytes for
  truncation and regrowth, report size and gaps between observations.
  Earlier drivers use `LocalProgress`. The wrapper owns the macOS sampler,
  per-second relay checks, timing and arithmetic on both paths. No sibling
  checkout is loaded at runtime.
* Each preparation command has 60 seconds, each join has 45 polls and the
  trial has a 360-second alarm. Cleanup kills and waits only for owned
  children and removes only this run's temporary fixture. Keep only the
  redacted JSONL. An interruption, changed binary or missing final summary
  invalidates the trial.

## Reading the result

Require exit code zero and matching `nonce` and `head` on the first
`start` and final `summary` lines. At zero, low and high counts, wait
30 seconds and take 30 one-second samples with
`/bin/ps -p PID -o pid=,rss=`. Each `plateau` keeps the integer KiB
readings, median and final check. For median RSS M in KiB at N exits,
`total_bytes_per_exit` is 1024 × M / N and `above_empty_bytes_per_exit`
subtracts the empty median before dividing. `slope_bytes_per_exit` is
1024 × (high median − low median) / (high N − low N). Keep negative
differences and repeat noisy trials. The values include allocator effects
and the work of scraping the relay.

## Checks and builds

The following test uses synthetic files, clocks and child handles only.

```sh
python3 -IB -W error scripts/test_idle_relay_rss.py
```

Only after separate authorization, use one private target per worktree
and run the following commands serially if new builds are needed.

```sh
set -eu
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:?set one private target for this worktree}"
cargo +1.100.1 fmt --all -- --check
cargo +1.100.1 clippy --workspace --all-targets --locked -j 1 -- -D warnings
cargo +1.100.1 clippy --locked -j 1 -p tunnel-test-harness --features fleet --example relay_fleet -- -D warnings
cargo +1.100.1 test --workspace --locked -j 1
cargo +1.100.1 build --release --locked -j 1 --bins -p tunnel-relay -p tunnel-authority
cargo +1.100.1 build --release --locked -j 1 -p tunnel-test-harness --features fleet --example relay_fleet
```

After all work using a target you created is finished, run
`cargo +1.100.1 clean --locked` with that target and remove any remaining
private target directory you created. Never clean borrowed builds.
