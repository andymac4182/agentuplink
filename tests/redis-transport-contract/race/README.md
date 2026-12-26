# Common Redis contract race

Compare three Rust clients on a shared workload. Each trial uses one plain TCP
connection, two Tokio workers and one outstanding operation per caller. The
batcher comes directly from the catalog source tree. Each caller validates
every reply byte. GET returns 256 B, EVALSHA returns 3 × 256 B and MGET
returns 128 × 256 B. Throughput counts each command once.

## Compare like workloads

Use the same release binary and save stderr next to every CSV. The first
stderr line records the profile, warmup, deadline and configured windows.
Use a pre-existing Cargo target directory for builds.

* Add `--owned` to get both owned and view results. Compare the same
  `reply_mode` within one workload and concurrency. The catalog batcher
  always returns owned values. The transport adapter copies each bulk value
  in owned mode and validates borrowed bytes in view mode.
* Each cell is one workload, reply mode and concurrency. `--fresh` opens a
  separate connection for each cell so previous loads cannot train its batch
  window. The default reuses one connection per backend, delay and round.
* `--paired` requires `--fresh`. It runs all eligible clients for the same
  workload, width and reply mode consecutively at each delay. With `--owned`,
  every owned group has three clients and every view group has two. Without
  `--owned`, Uplink still runs its usual owned sample, and only twin and
  transport participate in view groups. Selecting one backend keeps its
  original cell sequence. No client is relabelled or measured twice.
* The paired schedule rotates the starting client by workload and original
  width position. The second round of each pair reverses the full sequence,
  including client order inside each group. Three pairs cover all six owned
  orders and put each view client first three times at every cell. Each
  sample still includes its own fresh connection and warmup before timing.
  Keep the full run on an otherwise quiet host. Adjacency reduces the delay
  between comparable observations but cannot remove host contention.
* `--warmup-ms` defaults to 200. Warmup runs the same cell at the requested
  concurrency on the same connection used for the timed sample. Zero
  disables warmup. Failures during warmup fail the run and skip that sample.
* `--matched` fixes the two configurable clients at two outstanding batches,
  256 queued commands, 64 commands and 16 KiB per batch to match the
  production batcher. Both configurable clients get a 4 MiB waiting budget.
  Queue accounting and reply limits are specific to each implementation.
  The default uses the clients' own settings. Without `--matched`, `--batches`
  overrides only the twin ceiling from 1 through 16. A conflicting ceiling
  with `--matched` is rejected.
* Run six rounds to cover all six backend orders. Pairs of rounds mirror
  workload, mode, delay and width order. Each new pair rotates the starting
  width. The default runs one backend's cells before the next backend.
  Use paired medians and ranges at equal concurrency. Keep the
  matched and default profiles separate.

Run the default adaptive configuration and repeat with matched capacities.
The following example assumes a fresh disposable Redis server on loopback
and an explicit address in the environment. The fixture overwrites the
benchmark's sample keys and loads a script.

```sh
: "${CARGO_TARGET_DIR:?}" "${REDIS_TWIN_TEST_ADDRESS:?}"
test -f Cargo.lock || cargo generate-lockfile --offline
cargo test --release --locked
cargo build --release --locked
race="$CARGO_TARGET_DIR/release/redis-contract-race"
"$race" --real --fresh --owned --workloads get --rounds 6 \
  --concurrency 64,256,512 --seconds 5 > defaults.csv 2> defaults.log
"$race" --real --fresh --matched --owned --workloads get --rounds 6 \
  --concurrency 64,256,512 --seconds 5 > matched.csv 2> matched.log
```

For adjacent comparisons add `--paired` to either fresh command. A
six-width, six-round GET run with all clients and `--owned` still emits
180 data rows. Pair by environment, delay, round, workload, mode, concurrency
and capacity profile. Compute a per-round ratio before taking the median and
range across rounds. Compare owned to owned and view to view. Uplink cannot
return a view. The CSV schema stays unchanged. The paired run's first stderr
line includes `paired=true order=adjacent` so keep each run's settings log.

For synthetic tests, omit `--real` and choose `--delays 0,2,5`. The
in-process server shares the two workers with the client. It schedules
replies after parsing and generating the payload, with the requested delay
in milliseconds. Timer resolution, scheduling and coalescing can add delay.
These trials do not measure cross-zone latency, TLS or live Redis throughput.

## Interpret each CSV

```text
race,backend,environment,delay_ms,workload,reply_mode,concurrency,round,twin_max_batches,duration_ms,commands,ok,errors,timeouts,recovered,p50_ns,p95_ns,p99_ns,p999_ns,max_ns,ops_s,goodput_s,worker_failures,min_caller_ok,max_caller_ok,late_ok,matched,fresh,warmup_ms,timeout_ms
```

The timed interval starts when all callers are ready and ends
when the last caller finishes. It includes final in-flight responses,
validation and scheduling. It excludes connection setup, seeding Redis,
warmup, latency-vector merging and sorting. Percentiles cover attempted
commands including failures. `goodput_s` counts successful replies fully
validated before the caller deadline. `errors` includes late successes.
`timeouts` counts explicit timeouts and all breached caller deadlines once,
including `late_ok` replies that would otherwise look successful. A worker
yields after any failed attempt and continues until the window ends.
`recovered` counts subsequent transitions back to success.

`worker_failures` reports callers with zero attempts or a failed task.
`min_caller_ok` and `max_caller_ok` show the range of successful operations per
caller. A high aggregate rate can hide a stalled caller. Check both ends of
the range alongside the aggregate percentiles. Keep the appended settings
together when joining samples from multiple captures.

The load is closed-loop. It does not capture queue delays for arrivals that
would have been issued during a stall under a fixed arrival rate.

Check the process exit status. A failed command, inactive worker, setup
error or synthetic server failure invalidates the run even when earlier
rows are present.
