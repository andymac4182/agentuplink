# Redis transport contract race

Measure `redis-transport` on a shared workload. Each trial uses one plain TCP
connection, two Tokio workers and one outstanding operation per caller. The
synthetic endpoint is an independent RESP2 server: it parses the request,
generates deterministic replies and schedules them after the configured delay.
Each caller validates every reply byte. GET returns 256 B, EVALSHA returns
3 × 256 B and MGET returns 128 × 256 B. Throughput counts each command once.

## Workload settings

Use the same release binary and save stderr beside every CSV. The first stderr
line records the profile, warmup, deadline and configured windows.

* Add `--owned` to measure both borrowed-view and owned replies. Compare the
  same `reply_mode` within one workload and concurrency. The view path checks
  borrowed reply bytes; the owned path copies the reply, releases the borrow
  and then validates the copy.
* Each cell is one workload, reply mode and concurrency. `--fresh` opens a
  separate connection for every cell so previous loads cannot train its batch
  window. The default reuses one connection across cells for each delay and
  round.
* `--warmup-ms` defaults to 200. Warmup runs the same cell at the requested
  concurrency on the connection used for the timed sample. Zero disables
  warmup. A warmup failure fails the run and skips that sample.
* `--matched` sets two outstanding batches, 256 queued commands, 64 commands
  and 16 KiB per batch, matching the production batcher capacities used by the
  earlier comparison. It also sets a 4 MiB waiting budget. The default uses
  `redis-transport`'s own settings. Without `--matched`, `--batches` overrides
  the transport batch ceiling from 1 through 16. A conflicting ceiling with
  `--matched` is rejected.
* Pairs of rounds mirror workload, mode, delay and concurrency order. Each new
  pair rotates the starting concurrency. Keep the full run on an otherwise
  quiet host; repeated samples still include host scheduling variation.

Run the default adaptive configuration and repeat with matched capacities.
The following example assumes a fresh disposable Redis server on loopback and
an explicit address in the environment. The fixture overwrites its sample
keys and loads the EVALSHA script.

```sh
: "${REDIS_TEST_ADDRESS:?}"
cargo test --release --locked
cargo run --release --locked -- --real --fresh --owned --workloads get --rounds 6 \
  --concurrency 64,256,512 --seconds 5 > defaults.csv 2> defaults.log
cargo run --release --locked -- --real --fresh --matched --owned --workloads get --rounds 6 \
  --concurrency 64,256,512 --seconds 5 > matched.csv 2> matched.log
```

For synthetic runs, omit `--real` and choose `--delays 0,2,5`. The in-process
server shares the two workers with the client. It schedules replies after
parsing and generating the payload, with the requested delay in milliseconds.
Timer resolution, scheduling and coalescing can add delay. These trials do not
measure cross-zone latency, TLS or live Redis throughput.

## Interpret each CSV

```text
race,backend,environment,delay_ms,workload,reply_mode,concurrency,round,transport_batches,duration_ms,commands,ok,errors,timeouts,recovered,p50_ns,p95_ns,p99_ns,p999_ns,max_ns,ops_s,goodput_s,worker_failures,min_caller_ok,max_caller_ok,late_ok,matched,fresh,warmup_ms,timeout_ms
```

The timed interval starts when all callers are ready and ends when the last
caller finishes. It includes final in-flight responses, validation and
scheduling. It excludes connection setup, seeding Redis, warmup,
latency-vector merging and sorting. Percentiles cover attempted commands,
including failures. `goodput_s` counts successful replies fully validated
before the caller deadline. `errors` includes late successes. `timeouts`
counts explicit timeouts and all breached caller deadlines once, including
`late_ok` replies that would otherwise look successful. A worker yields after
any failed attempt and continues until the window ends. `recovered` counts
subsequent transitions back to success.

`worker_failures` reports callers with zero attempts or a failed task.
`min_caller_ok` and `max_caller_ok` show the range of successful operations per
caller. A high aggregate rate can hide a stalled caller. Check both ends of
the range alongside the aggregate percentiles. Keep the appended settings
together when joining samples from multiple captures.

The load is closed-loop. It does not capture queue delays for arrivals that
would have been issued during a stall under a fixed arrival rate.

Check the process exit status. A failed command, inactive worker, setup error
or synthetic server failure invalidates the run even when earlier rows are
present.
