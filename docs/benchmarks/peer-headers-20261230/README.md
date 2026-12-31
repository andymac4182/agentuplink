# HTTP/3 header allocation and connection cost

The Linux runs held 20,000 authenticated peer connections on one host.
Each run checked the 10,000 replies/s floor for every measured second.
A second workload used 256 busy connections to measure throughput
without a rate limit. All replies carried 1 KiB on loopback.

The initial change saved allocations in a decoder benchmark. Two Linux
runners also measured lower throughput at saturation. The revised decoder
lets the request vector grow normally. It sizes the map for regular
fields after the leading pseudo-fields in sections of up to 32 fields.
Larger sections keep the full up-front capacity check. After the size
check, a one-field section can use a single vector slot. The header
tests cover size limits, ordering, duplicates and fragmented input, with
the default library and with the third-party backend feature.

## Initial decoder experiment

This version reserved up to eight slots when the first field was a
method. The number of encoded bytes left in the buffer bounded that
reservation.

[The probe](measure.rs) encodes the same fields with both libraries, checks
wire equality and decodes through QPACK, header validation and conversion
to request or response parts. It compares `795c86c7c` to `a42780c25` in
one process on arm64 macOS with Rust 1.100.1. The libraries differ in
`proto/headers.rs` and `qpack/decoder.rs`. All payloads are synthetic.

| Case | Allocations per section | Bytes requested per section | Time, first run | Time, repeat |
| --- | ---: | ---: | ---: | ---: |
| POST with two regular fields | 14 → 13 | 1,238 → 798 | −3.35% | −4.72% |
| GET with no regular fields | 6 → 4 | 870 → 406 | −11.36% | −10.93% |
| Status 200 only, general decoder | 1 → 1 | 192 → 48 | −8.64% | −9.38% |
| Status 200 with two regular fields | 9 → 9 | 600 → 488 | +0.01% | +0.57% |
| Eight request fields | 17 → 16 | 1,910 → 1,254 | −1.96% | −1.91% |
| Thirteen request fields | 38 → 37 | 3,702 → 2,390 | −0.90% | −1.07% |

The [allocation counts](counted.csv) matched exactly in two builds. Each
case checks for zero change in live requested bytes after 4,000 decodes.
[First](plain.csv) and [repeat](repeat.csv) timings are from binaries built
without the counting allocator. Each column gives the median percentage
change across 64 alternating pairs of 4,000 decodes per version. Negative
values mean less elapsed time. The machine was shared. The small response
shows no reliable time saving. The exact status-only 200 block already
bypasses this general decoder on the peer client.

## Linux traffic at 20,000 connections

[The first Linux run](https://github.com/andymac4182/agentuplink/actions/runs/52742580575/job/163239251765)
ran all six orders of three release builds on the same host. The [fixed
rate measurements](peer-fleet.jsonl) used four workers, 20,000 live
connections and a 1 KiB echo on each request. Each build handled six
60-second windows at 12,000 offers/s. The client checked every response.
The [uncapped control](peer-saturation.jsonl) reused each binary with 256
warm connections and 500 echoes per connection. The test fixes two Tokio
workers even though the job exports a four-worker environment. The
revision comparison leaves CPU placement to Linux. The
archive matched GitHub's SHA-256
`a253bcbf83f1f7f60011be4053313415f2cb42ea212dc8dec0cb935e46362124`.

| Median unless stated | Before, `795c86c7c` | Header map, `f61f48108` | Map and vector, `0de31ff1d` |
| --- | ---: | ---: | ---: |
| Slowest second, echoes/s | 11,881 | 11,915 | 11,687 |
| Verified in 360 seconds | 4,319,925 | 4,319,920 | 4,319,914 |
| Unsent / late | 55 / 20 | 37 / 43 | 37 / 49 |
| Idle RSS, KiB/pair | 120.085 | 120.080 | 120.052 |
| Active RSS, KiB/pair | 133.573 | 133.560 | 133.548 |
| Idle CPU, µs/pair/s | 17.090 | 16.712 | 16.940 |
| Active CPU, µs/pair/s | 69.414 | 69.316 | 69.313 |
| CPU µs/echo at 12,000/s | 115.69 | 115.53 | 115.52 |
| p50, ms | 1.268 | 1.262 | 1.259 |
| p99, ms | 2.714 | 2.688 | 2.710 |
| Uncapped echoes/s | 53,206 | 53,191 | 52,709 |
| Uncapped CPU µs/echo | 37.34 | 37.39 | 37.76 |

All 1,080 seconds cleared 10,000 verified echoes with zero errors.
Both endpoints share a process. Idle and active measurements include
the whole process, divided by its link count. Exclude unsent requests
and replies after the window from the verified rate.

The final build used 0.29% less CPU per echo at the fixed rate, but its
uncapped throughput fell in four of six orders. The median paired change
was −1.54% for throughput and +1.68% for CPU per echo. These comparisons
take a ratio within each order before computing the median, so the values
can differ from ratios of the table medians. The reduced allocation cost
in the decoder alone does not imply a faster connection.

### Repeat on a second Linux runner

[Run 52749650544](https://github.com/andymac4182/agentuplink/actions/runs/52749650544/job/163263119013)
repeated all six orders with [20,000 links](repeat-fleet.jsonl)
and [256 uncapped links](repeat-saturation.jsonl). Its archive matched
GitHub's SHA-256
`96d328236fd8477fb1fd93e6922e0341663ee35c4f5dbc9e0c530b8ade1dd2ae`.
The last build came from `97c29eea6`. All three executable hashes
matched their counterparts in the first run. The absolute rates differ
between hosts, so the comparisons use matched orders within each run.

| Median unless stated | Before, `795c86c7c` | Header map, `f61f48108` | Map and vector, `97c29eea6` |
| --- | ---: | ---: | ---: |
| Slowest second, echoes/s | 11,959 | 11,787 | 11,704 |
| Verified in 360 seconds | 4,319,874 | 4,319,885 | 4,319,894 |
| Unsent / late | 32 / 94 | 59 / 56 | 59 / 47 |
| Idle RSS, KiB/pair | 120.112 | 120.104 | 120.118 |
| Active RSS, KiB/pair | 133.654 | 133.644 | 133.650 |
| Idle CPU, µs/pair/s | 20.541 | 20.688 | 20.730 |
| Active CPU, µs/pair/s | 86.797 | 86.941 | 86.288 |
| CPU µs/echo at 12,000/s | 144.67 | 144.91 | 143.82 |
| p50, ms | 1.600 | 1.588 | 1.585 |
| p99, ms | 6.001 | 5.715 | 3.841 |
| Uncapped echoes/s | 39,416 | 39,146 | 38,725 |
| Uncapped CPU µs/echo | 50.72 | 51.06 | 51.64 |

All 1,080 seconds again cleared 10,000 verified echoes. There were
no errors. Relative to the original decoder, the combined changes
reduced CPU per echo by 0.94% at the fixed rate. At saturation they
reduced throughput by 1.19% and increased CPU per echo by 1.19%.

| At saturation, median paired change | First run | Repeat |
| --- | ---: | ---: |
| Header map vs original, echoes/s | −0.24% | +0.11% |
| Map and vector vs map only, echoes/s | −0.39% | −0.54% |
| Map and vector vs map only, CPU µs/echo | +0.48% | +0.60% |

With the vector changes, nine of twelve matched orders ran slower
and used more CPU per echo than the map-only build. The map-only
result split evenly. The peer client already handles a bare 200
outside the vector decoder. To protect throughput, the next build
kept the header map and the single-field case, and restored ordinary
vector growth for method-first requests.

### Restoring ordinary request growth

[The revised build on Linux](https://github.com/andymac4182/agentuplink/actions/runs/52764672275/job/163313942766)
restored ordinary request vector growth. It retains the smaller header map
and uses a single slot for one-field sections. The two control executables
have the same SHA-256 hashes as before. The [20,000-link windows](kept-fleet.jsonl)
and [256-link controls](kept-saturation.jsonl) came from the archive with
SHA-256
`18a60c11f61b19aab183ea58e4ec58a4a39de7c350ec04a3352e86e4fdb013dd`.

| Median unless stated | Before, `795c86c7c` | Header map, `f61f48108` | Map and single field, `6e9e2f6dc` |
| --- | ---: | ---: | ---: |
| Slowest second, echoes/s | 11,781 | 11,928 | 11,825 |
| Verified in 360 seconds | 4,319,893 | 4,319,795 | 4,319,896 |
| Unsent / late | 33 / 74 | 32 / 173 | 54 / 50 |
| Idle RSS, KiB/pair | 120.085 | 120.052 | 120.088 |
| Active RSS, KiB/pair | 133.600 | 133.541 | 133.602 |
| Idle CPU, µs/pair/s | 17.071 | 17.485 | 17.143 |
| Active CPU, µs/pair/s | 70.167 | 70.346 | 70.058 |
| CPU µs/echo at 12,000/s | 116.95 | 117.25 | 116.77 |
| p50, ms | 1.259 | 1.287 | 1.257 |
| p99, ms | 2.705 | 2.746 | 2.707 |
| Uncapped echoes/s | 52,585 | 52,616 | 52,588 |
| Uncapped CPU µs/echo | 37.90 | 37.84 | 37.84 |

All 1,080 seconds met the floor with zero errors. The revised build
used 0.08% less CPU per echo at the fixed rate than the original.
Relative to the original at saturation, the median paired changes were
−0.01% in throughput and −0.01% in CPU per echo. Three of the six orders
were faster. Relative to the map alone, throughput was 0.31% lower
and CPU per echo was 0.41% higher. That smaller difference appeared
in five of the six orders.

### Repeat of the revised decoder

[The second run](https://github.com/andymac4182/agentuplink/actions/runs/52771595921/job/163337500506)
used `5c64afa1a` for the candidate. The peer source and the SHA-256
digests of **all three executables** matched the previous run. The
[fixed-rate results](kept-repeat-fleet.jsonl) and [uncapped controls](kept-repeat-saturation.jsonl)
matched the GitHub archive with SHA-256
`5891ba92cc8e0c176b721ad0365716e69f111a63d16b369ba31da30dfd6619de`.

| Median unless stated | Before, `795c86c7c` | Header map, `f61f48108` | Map and single field, `5c64afa1a` |
| --- | ---: | ---: | ---: |
| Slowest second, echoes/s | 11,967 | 11,528 | 11,845 |
| Verified in 360 seconds | 4,319,910 | 4,319,934 | 4,319,900 |
| Unsent / late | 32 / 58 | 53 / 13 | 50 / 50 |
| Idle RSS, KiB/pair | 120.054 | 120.080 | 120.069 |
| Active RSS, KiB/pair | 133.609 | 133.637 | 133.616 |
| Idle CPU, µs/pair/s | 16.869 | 16.966 | 16.623 |
| Active CPU, µs/pair/s | 68.081 | 67.813 | 67.021 |
| CPU µs/echo at 12,000/s | 113.47 | 113.02 | 111.70 |
| p50, ms | 1.254 | 1.265 | 1.262 |
| p99, ms | 3.043 | 3.014 | 3.067 |
| Uncapped echoes/s | 54,096 | 54,428 | 54,399 |
| Uncapped CPU µs/echo | 36.93 | 36.71 | 36.73 |

The repeat also cleared 10,000 replies in all 1,080 seconds without
errors. The revised build used 0.87% less CPU per echo at the fixed
rate than the original, and 0.63% less than the map alone. At saturation,
it delivered 0.58% more echoes/s than the original and 0.77% more than
the map alone. Three orders were faster and three slower against each
control. The small uncapped difference against the map reversed direction
between hosts.

Across the two runs, the revised decoder verified 8,639,796 replies in
720 measured seconds. The driver excluded 104 unsent and 100 late.
The slowest second delivered 11,825 verified replies. Against the
original at saturation, the initial build was slower in nine of twelve
orders, with a median change of −1.25%. The revised build split evenly
with a median change of less than 0.01% in magnitude. We kept the
revision for its allocation savings and the absence of a repeatable
throughput loss against the original. The data do not establish a
throughput gain.

The [mount-rs check](https://github.com/andymac4182/mount-rs/actions/runs/52772811451/job/163348765876)
used the same decoder through that project's own peer adapter and
dependency graph. Its default HTTP/3 check delivered at least 11,982
verified replies per second over 20,000 links. The adapters differ in
certificate profiles, idle timers and worker placement for the uncapped
controls. Compare builds within each experiment.

### Replay the Linux results

From the repository root, check all four archives. Each invocation pairs
the six orders of the fixed-rate run with their uncapped controls by
revision, executable name and digest.

```sh
probe=docs/benchmarks/peer-headers-20261230
for run in peer repeat kept kept-repeat; do
  python3 -IB scripts/peer_cost_summary.py --revisions "$probe/$run-saturation.jsonl" < "$probe/$run-fleet.jsonl"
done
```

## Revised decoder measurements

The same probe compared `795c86c7c` with `6e9e2f6dc` on macOS arm64.
The [allocation counts](kept/counted.csv) agreed in both runs. The
[first run](kept/plain.csv) and [repeat](kept/repeat.csv) each used
64 alternating pairs of 4,000 decodes per version and case.

| Case | Allocations per section | Bytes requested per section | Time, first run | Time, repeat |
| --- | ---: | ---: | ---: | ---: |
| POST with two regular fields | 14 → 14 | 1,238 → 798 | +0.18% | −1.15% |
| GET with no regular fields | 6 → 4 | 870 → 214 | −12.13% | −14.40% |
| Status 200 only, general decoder | 1 → 1 | 192 → 48 | −8.92% | −9.07% |
| Status 200 with two regular fields | 9 → 9 | 600 → 488 | +0.63% | −0.11% |
| Eight request fields | 17 → 17 | 1,910 → 1,254 | +1.20% | −0.10% |
| Thirteen request fields | 38 → 38 | 3,702 → 2,390 | +0.27% | +0.78% |

With ordinary vector growth the empty GET saves two allocations and
656 requested bytes. It and the status-only section were faster in
both runs. The larger sections still request fewer bytes, but the
thirteen-field case took slightly longer in both runs. These timings
cover only the decoder. The Linux tests above measure the effect on
traffic through the peer transport.

## Reproduce the decoder measurements

From the repository root, read the two sets of saved samples. The
first command covers the initial experiment and the second checks
the revised decoder. Each prints both timing runs.

```sh
probe=docs/benchmarks/peer-headers-20261230
python3 -IB "$probe/run.py"
python3 -IB "$probe/run.py" "$probe/kept"
```

For a fresh run, use Python 3.12 or later and a full clone with the
source commits. Build the locked dependencies once. [The runner](run.py)
uses Cargo's JSON output to compile both source snapshots against those
dependencies. It removes the temporary libraries and executables after
each measurement. Run it again with a different output directory for
the repeat.

```sh
probe=docs/benchmarks/peer-headers-20261230
out=$(mktemp -d)
cargo test --release --locked --no-run -p tunnel-transport -p tunnel-masque --features tunnel-transport/http3 \
  --test peer_stalls --message-format=json-render-diagnostics > "$out/build.jsonl"
python3 -IB "$probe/run.py" --measure "$out/initial" < "$out/build.jsonl"
python3 -IB "$probe/run.py" --measure "$out/revised" \
  --candidate 6e9e2f6dc2e8be1d861a784066055afe18264a4b < "$out/build.jsonl"
```

## Short-packet control on macOS

[The separate release controls](queue-controls.csv) exercise the private
authenticated peer echo on a shared Apple silicon Mac. Each of two trials
ran eight groups of four fresh processes. Every build occupied each
position twice per trial. Two Tokio workers handled 256 live links, with a
six-second idle interval and 500 verified 1 KiB echoes per link. All 64
runs completed, totalling 8,192,000 verified echoes.

The control is `b64237cb3`. The next two binaries include both decoder
changes, with default or compact event storage respectively. The last
one is an experimental compact build with the common short-packet packing
function marked inline and a separate cold, non-inlined helper for long
and coalesced packets. The Cargo feature graphs matched after removing
only the compact feature. The SHA-256 values distinguish the four
executables.

| Paired change | Trial 1 | Trial 2 |
| --- | ---: | ---: |
| Compact active footprint vs default with the new decoder | −6.81% | −7.08% |
| Experimental vs original compact, echoes/s | +4.13% | −0.46% |
| Experimental vs original compact, CPU µs/echo | +0.50% | +4.12% |
| Experimental vs original compact, active footprint | +0.11% | +0.11% |

For each metric, divide the new measurement by its control in the same
trial and group (`order`), subtract one and take the median across the
eight groups. The workers were unpinned and other builds competed for CPU.
The compact layout used less memory in all 16 groups. The experimental
split had no repeatable throughput benefit, used slightly more CPU in
both trials and saved no memory. It was discarded. The public default
stays unchanged.
