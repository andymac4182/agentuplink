# Holding 20,000 pooled links

The HTTP/3 [peer measurements](../../peer-connection-cost.md) include the
transport and its operating system resources. These probes isolate one
source of that cost. They create 20,000 instances of `LinkUsage::new(32)`
and use the project's actual checkout, eviction and retirement code.

## What changed

* [Original](https://github.com/andymac4182/agentuplink/commit/b396a5e26eeaf17123d4dfc7152684eff12eb67c)
  stores the retirement flag separately and publishes changes through a
  watch channel. Each held link checks for eviction every quarter timeout.
* [Retirement](https://github.com/andymac4182/agentuplink/commit/7d56f6f3d64f1e34698c1f438dc2b2aa97537686)
  shares the existing counters and broadcasts a permanent change. A waiter
  subscribes before reading the flag so it can observe a concurrent retirement.
* [Candidate](https://github.com/andymac4182/agentuplink/commit/7481d107f3da08840a29f2522375f06ff9fe6e5e)
  also suspends the eviction task while anyone holds the link. The last
  holder wakes it. Its next sample checks for a new checkout or a stream
  that still owns a permit. A checkout reserves a handle before recording
  the use. The pool checks for eviction before installing a new link,
  including when replacing a silent peer or preferring another carrier.

## Results on macOS arm64 with Rust 1.100.1

| Per link | Original | Retirement | Candidate |
| --- | ---: | ---: | ---: |
| Heap allocations | 5 | 2 | 2 |
| Requested heap bytes | 608 | 144 | 184 |
| Inline usage bytes | 32 | 24 | 24 |
| Lease bytes | 24 | 24 | 24 |
| Eviction future bytes | 240 | 224 | 224 |
| Retirement future bytes | 176 | 80 | 80 |
| Polls after the initial check during a four-minute hold | 16 | 16 | 0 |

The change saves 424 requested heap bytes per link, or **8.09 MiB at
20,000 links**. The allocation probe reserves the vector up front, counts
allocations and live requested bytes, and checks that dropping the links
returns to the initial level. Allocator rounding, tasks, sockets, TLS
buffers and process RSS are outside that calculation. A future's size
depends on the compiler and does not imply a separate heap allocation.

The timing probe uses a single Tokio worker with a paused clock. It starts
one idle watcher per link, keeps every checkout live for 16 steps of
15.005 simulated seconds, then drops the checkouts in one batch. All
20,000 links must remain open throughout the hold and every claim must
arrive 60 to 75 seconds after release, with 4 ms for the timer tick.
It also checks early and late retirement observers. A separate tight loop
takes and drops two million uncontended leases without a parked watcher.

Each run used all six orders of the three revisions. The table gives the
medians for the [first run](first/timers.csv) and [repeat](repeat/timers.csv).
The busy development host affects elapsed times, especially the short ones.

| Timing | Original | Retirement | Candidate |
| --- | ---: | ---: | ---: |
| Hold, elapsed ms | 61.40 / 61.53 | 62.99 / 63.65 | 0.012 / 0.013 |
| Release 20,000 leases, elapsed ms | 0.118 / 0.116 | 0.123 / 0.114 | 1.276 / 1.410 |
| Latest claim after release, simulated seconds | 74.916 / 74.916 | 74.916 / 74.916 | 60 / 60 |
| Uncontended checkout and drop, ns | 14.89 / 14.78 | 14.83 / 14.74 | 14.54 / 14.52 |

Parking eliminated 320,000 periodic polls in each trial. The cost shifts
to final release, which wakes the parked tasks. The batch timing measures
the work of dropping leases and scheduling wakeups. It excludes running
those tasks. These timings cannot predict network throughput.

## Reproduce

Use a full checkout containing the three commits, the pinned compiler and
a private Cargo target directory. Keep the working directory at the repository
root. The runner reads the pinned source files with `git show`, builds both
probes in a temporary directory with the same Tokio library as the peer test
and saves results in a new directory.

```sh
set -o pipefail
probe=docs/benchmarks/pool-20261230
result=$(mktemp -d)
cargo build --release --locked -p tunnel-transport --test peer_stalls \
  --message-format=json-render-diagnostics | \
  python3 -IB "$probe/run.py" --measure "$result/run"
python3 -IB "$probe/run.py" "$probe/first"
python3 -IB "$probe/run.py" "$probe/repeat"
cargo test --locked -p mesh-transport --lib pool
```

The two [allocation traces](first/heap.csv) [agree](repeat/heap.csv).
The pool tests also cover delayed checkout, cancellation at the last
handle, reuse before the watcher runs, a stream that outlives its handle
and three installation paths that race with an idle claim.

## HTTP/3 traffic at 20,000 links

[The Linux run at `c7da0e2de`](https://github.com/andymac4182/agentuplink/actions/runs/52731836635/job/163203053555)
measured the original pool at `b396a5e26`, the retirement signal change
at `7d56f6f3d` and the final pool including parked eviction and ordered
checkout. The downloaded archive matched GitHub's SHA-256
`a35e5e81f0c401b7ca5493e9228d241c5ce2018056f1c41ad6fed28e3a60b39c`.
All six orders used the same executable digests for the [60-second
windows](peer-fleet.jsonl) and [uncapped runs](peer-saturation.jsonl).

| Median of six runs | Original | Retirement | Final |
| --- | ---: | ---: | ---: |
| Setup, s | 17.81 | 17.70 | 17.89 |
| Idle RSS, KiB/pair | 120.391 | 120.048 | 120.081 |
| Active RSS, KiB/pair | 133.956 | 133.583 | 133.617 |
| Idle CPU, µs/pair/s | 20.87 | 20.84 | 20.43 |
| Active CPU, µs/pair/s | 88.00 | 86.03 | 85.90 |
| CPU, µs per verified echo | 146.68 | 143.39 | 143.17 |
| Scheduled offer to reply, p50 ms | 1.577 | 1.593 | 1.590 |
| Scheduled offer to reply, p99 ms | 6.382 | 7.461 | 4.191 |
| Uncapped echoes/s | 37,929 | 37,914 | 38,278 |

Four workers handled both endpoints on loopback. All 20,000 links
answered in each window. The slowest seconds delivered 11,380, 11,423
and 11,400 replies respectively with no request errors. The final
build completed 4,319,859 of 4,320,000 offers on time. The rate
excludes 50 unsent at cutoff and 91 replies in drain.

At 12,000 offers/s, CPU per reply and RSS fell in all six comparisons
with the original. Median paired changes were −3.39% CPU, −0.25% idle
RSS and −0.24% active RSS. Both endpoints, keepalives and test tasks
contribute to these costs. The pool is used to establish links. Echoes
reuse the live handles, so the results cannot isolate checkout time.

The uncapped test fixes two Tokio workers in the test attribute despite
the recorded four-worker environment. It ran 500 echoes on each of 256
links. The paired throughput change ranged from −10.55% to +17.36%
with a median of −0.85%. These trials do not establish a peak-rate win.

```sh
dir=docs/benchmarks/pool-20261230
python3 -IB scripts/peer_cost_summary.py --revisions < "$dir/peer-fleet.jsonl"
python3 -IB scripts/peer_cost_summary.py --saturation < "$dir/peer-saturation.jsonl"
```
