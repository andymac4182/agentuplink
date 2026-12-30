# Compact Quinn queues at sustained and uncapped load

The [first Linux job at `e670c7561`](https://github.com/andymac4182/agentuplink/actions/runs/52734540718/job/163212195435)
and the [repeat at `b64237cb3`](https://github.com/andymac4182/agentuplink/actions/runs/52738516614/job/163225591351)
produced the **same executable SHA-256 for each layout**. The runners had
different throughput, so compare within each run. Both used the same
certificate profile, workload and keepalives. These are private HTTP/3
echoes on loopback with both endpoints in one process. The [authenticated
device relay](../../relay-capacity.md) is a separate measurement.

## Four alternating pairs on each runner

Each fixed-rate process warmed up and then offered 12,000 requests/s for
60 seconds with four workers and 20,000 live connections. Each 1 KiB echo
is checked. RSS is median process memory divided by connection count.
CPU for an active connection includes both endpoints.

| Median | First default | First compact | Repeat default | Repeat compact |
| --- | ---: | ---: | ---: | ---: |
| Setup, s | 18.11 | 17.84 | 11.91 | 11.88 |
| Idle KiB/pair | 120.09 | 114.15 | 120.06 | 114.12 |
| Active KiB/pair | 133.62 | 121.74 | 133.60 | 121.66 |
| Idle CPU, µs/pair/s | 24.91 | 23.45 | 12.63 | 12.63 |
| Active CPU, µs/pair/s | 89.24 | 89.51 | 57.12 | 56.30 |
| CPU, µs/verified echo | 148.73 | 149.19 | 95.20 | 93.84 |
| p50, ms | 1.59 | 1.58 | 1.12 | 1.12 |
| p99, ms | 10.80 | 4.02 | 2.30 | 2.29 |

| Totals for four windows | First default | First compact | Repeat default | Repeat compact |
| --- | ---: | ---: | ---: | ---: |
| Slowest second, verified/s | 11,426 | 11,657 | 11,966 | 11,794 |
| Verified in window | 2,879,913 | 2,879,914 | 2,879,953 | 2,879,929 |
| Not issued at cutoff | 10 | 22 | 47 | 52 |
| Completed in drain | 77 | 64 | 0 | 19 |
| Request errors | 0 | 0 | 0 | 0 |

All 960 seconds cleared the 10,000 replies/s floor. The median paired
reduction in idle RSS was 4.95% on each host. Active RSS fell 8.90% and
8.94%. All eight comparisons used less memory. The change in p99 was
−52.09% in the first run and −1.57% in the repeat. The improvement
in the slower job did not carry over at the same magnitude.

## Uncapped control

Each layout then ran on two pinned CPUs with two workers. The single-link
control completed 50,000 echoes. The 256-link test completed 500 per link.
Each pair uses the same binaries as the corresponding fixed-rate windows.

| Median | First default | First compact | Repeat default | Repeat compact |
| --- | ---: | ---: | ---: | ---: |
| 256-link echoes/s | 21,855 | 21,411 | 63,020 | 62,467 |
| CPU µs/echo | 91.28 | 93.25 | 31.55 | 31.88 |

Compact queues used more CPU per echo in all eight pairs. Throughput fell
in seven, with median paired changes of −2.24% and −0.90%. Keep this
layout opt-in for memory-constrained deployments. These CPU and throughput
numbers exclude connection setup.

## Verify

The [first windows](first.jsonl) match the artifact and log byte for byte.
The first job printed the [uncapped rows](first-uncapped.jsonl) to its log
but omitted them from the artifact. The repeat archives [both the
windows](repeat.jsonl) and [uncapped controls](repeat-uncapped.jsonl).
The two downloaded archives matched GitHub's SHA-256 digests
`621b7b50c16389e938a217f76974bad1fe25a4c9b639e5d84af27ea1caa3591a`
and `1c6b612b4b9691e00e496156e0012ac61899da6a5ca9e02c58b3661788a57687`
respectively.

```sh
dir=docs/benchmarks/peer-events-20261230
for run in first repeat; do
  python3 -IB scripts/peer_cost_summary.py --events < "$dir/$run.jsonl"
  python3 -IB scripts/peer_cost_summary.py < "$dir/$run-uncapped.jsonl"
done
```
