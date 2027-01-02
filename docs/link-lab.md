# Rotation, wake and link qualification

These tests run locally with synthetic data. They change no session policy,
wire format, negotiated window or production transport. Run commands from
the workspace root through the mbx Cargo shim on macOS.

## Reproduce the link experiment (M2-11 and M2-13)

```sh
cargo test --locked -p tunnel-protocol --test link_lab
cargo test --locked -p tunnel-protocol --test link_lab degradation_matrix -- --ignored --nocapture
```

The second command prints CSV. Pair rows by profile, seed and stream count.
Each arm sends 1 MiB per stream in 1 KiB records with one or four active
streams. The three seeds are 42, 4182 and 20270102. Both arms see the same
impairments by transmission ordinal. Event times and the records affected
can differ as the send limit changes.

| Profile | Mbit/s | RTT ms | Forward jitter ±ms | Target loss | Mean burst in records |
|---|---:|---:|---:|---:|---:|
| Broadband | 100 | 16 | 0 | 0.1% | 1 |
| Wi-Fi | 25 | 40 | 12 | 1% | 6 |
| Congested | 8 | 90 | 15 | 2% | 8 |
| Weak | 3 | 200 | 30 | 3% | 10 |

Profiles are adapted from the [blood-p2p degradation ladder](https://github.com/anomalyco/blood-p2p/blob/86eaf73502f3d351ded9b5ffea060f25c247b1b5/docs/PATCHBAY_SCENARIOS.md).
The two-state loss process starts good. For stationary loss probability p
and mean burst b, transition probabilities are p/((1-p)b) into loss and
1/b out of loss. A short trial can see zero losses. Each attempt uses
the shared serializer, including retries. A lost record retries after
forward transit plus half an RTT. A gap blocks only its own stream.
Forward jitter is uniform. The reverse path has fixed half-RTT delay,
no loss and no serialization cost.

Both ends run the production Rust StreamState with separate ACK and
WINDOW_UPDATE frames. The receiver checks every payload and sequence.
The sender must finish with empty replay and stay within the standard
128 KiB credit per stream. Round-robin admission shares the link.
The adaptive arm adds a local outstanding-record limit. Once per observed
minimum RTT, it cuts the limit by a quarter when the latest cumulative
ACK sample exceeds 125% of that minimum, otherwise it adds four records.
Bounds are four records and the standard window. Outstanding data drains
normally after a cut. This cannot revoke an advertised grant.

Goodput counts useful bits through final ACK in virtual time. Latencies
are nearest-rank per-record send-to-cumulative-ACK times, including
queueing after admission. Peak and time-weighted mean replay count retained payload bytes.
Finish spread is the last stream's final ACK time minus the first's.
A clean calibration checks exact serialization plus propagation time.
The seeded regression checks repeatability, burst recovery and adaptation.

This model omits congestion control, packet headers, actual socket buffers,
reverse traffic contention and application processing. It cannot rank
WebSocket, MASQUE or inter-relay QUIC. Use the existing
[packet and distance harness](http-distance.md) for live carrier comparisons
before changing production defaults. Transport ACKs say nothing about
completion of application side effects.

## Rotation model and mutation gate (M2-10)

```sh
cargo test --locked -p tunnel-protocol --lib rotation_model
```

The test traverses scheduled handover and recovery reservation states in
breadth-first order. For each abstract state it compares the outcome and
observable state of every event against the production attempt. It also
requires a finite path to retirement from each scheduled state given
delivery of the chosen progress events and both closure attestations.
This is a reachability check under those assumptions. It does not prove
runtime fairness, validate arbitrary fence contents or simulate sockets.

Four test-only transition mutations must each produce the expected invariant
failure and shortest trace. The mutations lose a writer freeze, commit after
only one drain, accept an unsent commit or close the old socket before retire.
These ordinary unit tests participate in workspace CI. They do not modify
production code or invoke a source mutation tool.

## Device wake (M2-12)

```sh
cargo test --locked -p tunnel-exit-core --lib sleep_wake_recovery
```

Two exit actor tests model a 45-second wall-clock advance while the
monotonic deadline remains live. They check held input after delayed
confirmation and a newly received record against expired authorization.
Both require a stale reset and no echo response. A third injects carrier
loss during scheduled rotation and requires recovery on a new generation.
It exercises the observed loss event, without relying on a real operating
system suspend, Redis eviction or a network interface change.

## Local virtual-time results

[Raw results](link-lab.csv) include all 24 matched pairs. Each entry below
is the median of the three per-seed results, fixed then adaptive. The p99
column summarizes record latencies within each run before taking the median.

| Link | Streams | Goodput Mbit/s | p99 ms | Mean replay KiB | Finish spread ms |
|---|---:|---:|---:|---:|---:|
| Broadband | 1 | 54.07 / 54.07 | 31 / 31 | 123 / 123 | 0 / 0 |
| Broadband | 4 | 92.18 / 83.21 | 81 / 60 | 469 / 229 | 28 / 124 |
| Wi-Fi | 1 | 18.51 / 17.30 | 86 / 86 | 122 / 113 | 0 / 0 |
| Wi-Fi | 4 | 23.97 / 5.39 | 324 / 202 | 481 / 39 | 63 / 2439 |
| Congested | 1 | 6.27 / 4.27 | 256 / 240 | 121 / 65 | 0 / 0 |
| Congested | 4 | 7.56 / 5.54 | 1008 / 709 | 460 / 139 | 548 / 1177 |
| Weak | 1 | 2.50 / 2.33 | 681 / 539 | 120 / 84 | 0 / 0 |
| Weak | 4 | 2.87 / 2.24 | 2732 / 1806 | 480 / 102 | 755 / 4353 |

Keep the fixed policy. The adaptive arm lowers four-stream p99 and mean
replay but loses goodput and increases finish spread on every four-stream
profile. In particular, jitter and retransmission delay can trigger cuts
even when the serializer has capacity. Both arms start with the same full
window, so peak replay is unchanged. Admission delay before a send is
excluded from record latency and is reflected in completion time.
