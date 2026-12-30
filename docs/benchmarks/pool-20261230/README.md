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
