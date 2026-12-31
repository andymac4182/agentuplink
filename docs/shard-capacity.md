# Check one healthy shard

The release target is **three distinct physical relay hosts sharing one authoritative Redis deployment**.
Every host must hold at least **20,000 live exit sessions** and complete at least
**1,000 verified HTTP calls in every common full second**. That requires 60,000
sessions and 3,000 verified calls per second across the [shard](shards.md).
No faster host, later second or [single-relay trial](relay-capacity.md) can cover a miss.

## Production ElastiCache qualification

Production requires **Amazon ElastiCache for Valkey with cluster mode enabled**.
The earlier EC2 Redis trials establish a baseline. In the managed
[December 31 tests](#managed-valkey-sizing-trials), c7g.xlarge was
the smallest passing candidate. See the [cost comparison](#eight-vcpu-control-and-monthly-cost)
and the remaining qualification steps below.

1. Configure the [cluster profile](redis-cluster.md) with the configuration
   endpoint. Verify TLS, ACLs, advertised hosts and command support on the
   managed service. Exercise membership publication and relay discovery.
   The optional `[public]` address store is incompatible with cluster
   mode. Keep it disabled on this profile.
2. Record partition-to-primary placement and observe load per primary.
   Each catalog partition occupies one hash slot. Adding shards alone
   does not distribute a single partition. Check promotion and slot
   movement separately, including owner fencing, revocation, spent tickets
   and recovery when the primary identity changes.
3. Repeat the three synchronized load and idle cycles on the selected
   topology with the qualified relay size first. Record cold latency,
   per-second throughput, parked sockets and memory. Compare smaller
   relay sizes against this managed baseline under the same workload.

### Relay size and throughput sweep

Include c7g.large, c7g.xlarge and the c7g.2xlarge control. Hold the cache,
release, exit population, request sizes and generator configuration fixed
when comparing relay sizes. Measure cold wake separately. For warm HTTP
load, start at 1,250 requests/s on each of three relays and increase the
offered rate until the first miss. Refine the interval and repeat the
highest passing rate three times. Verify recovery at the original load.
Report the lowest full second and highest full second separately from the
highest repeatable rate. If workers saturate or no higher rate fails,
report only a lower bound. Retest smaller cache nodes separately.

Run `python3 scripts/aws_relay_rates.py TRIAL --rate 1250` against the
private AWS trial directory. For a six-minute rotation check, use
`--duration 360` on a matching capture. The checker joins per-relay
calls, exit observations and 4 Hz samples over the entire common window
(default 60 seconds). Each relay
must meet the 1,000/s launch floor without failed calls, lost exits or a
restart. For sizing, also require at least 99% of the offer on average and
90% in every second. These are screening thresholds. Review latency,
caller scheduling delay, drain, CPU, network allowances, cache credits,
evictions and failover independently before recommending a size.

### Managed Valkey sizing trials

On December 31 the experimental ARM64 build used relay source
`96904bbb7`, the cluster publisher changes later committed in
`44ea10265`, and the synthetic fleet driver with a cluster-aware seed.
This is separate from the attested release trial. Three c7g.large
relays used a pending connection limit of 3,072 and 90-second parking.
Three c7g.4xlarge clients called the owners directly. Each used 384
callers and sent and received 256 bytes. One membership authority ran
on t4g.small. The two-shard Valkey 8.1 replication group had one replica
per shard, TLS, automatic failover and no eviction. All keys for this
catalog partition occupied one primary.

**cache.t4g.micro failed.** All three workers connected 20,000 exits
without errors. The populated primary used about 96% of its memory
while the other held no catalog keys. The 25-second wake at 800 calls/s
per relay returned 815 HTTP 503s across 60,000 requests. The follow-up
60-second window at 1,250/s also lost sessions. It is a failure
diagnostic after an unsuccessful primer. The relays were stopped after
the window while clients still had outstanding work, so exclude drain
errors from the measured counts.

| Relay | Minimum / mean / peak verified calls per second | Minimum sessions |
| --- | --- | --- |
| A | 0 / 797.32 / 1511 | 18306 |
| B | 0 / 798.1 / 1523 | 18609 |
| C | 0 / 795.87 / 1521 | 17837 |

The [recorded seconds](shard-valkey-micro-20261231.json) show a collapse
after initially keeping up. Catalog lookup, lease and node refresh errors
appeared. The peak second does not establish sustainable capacity or
identify the limiting component.

### Small burstable cache with signed membership

With the same build and topology as the micro trial, cache.t4g.small
completed all 60,000 wake calls with a worst p99 of 693 ms. At 1,250/s
per relay the minimum seconds were 1,113, 1,126 and 1,114. All three
held 20,000 exits and completed every request. Worst p99 was 174 ms.
Two relays missed the stricter 1,125/s sizing threshold.

At 1,750/s the three minimum seconds fell to 780, 751 and 776.
Mean throughput was 1,152–1,164/s and the fastest second reached 1,536.
The relays held 20,000 sessions each for the minute but lost sessions
during drain. Shutdown interrupted outstanding work. The windows were
85 seconds apart with a 90-second park threshold, so the later window
may include wakes. Treat this as an overload observation only.

[Per-second results and resource samples](shard-valkey-compact-20261231.json)

### Relay-managed membership on the small cache

Commit e9e5f3971 added distributed Redis membership. We built the
ARM64 relay at d3acb1d5b and configured `[cluster.redis_membership]`.
The temporary authority service was stopped and disabled before relay
startup. Each relay reached the other two over HTTP/2 with mutual TLS.
The fixture still used offline provisioning. The standard AWS template
continued to allocate an authority host.

The existing cache.t4g.small cluster had already seen the overload
trial. The busiest node reported 0.087 CPU credits before the rerun
and 0.213 at 15:40 AEST. All 60,000 wake calls completed, worst p99
654 ms. At 1,250/s per c7g.large the three minimum seconds were zero,
means were 518–520 and peaks were 1,320–1,335. Relay gauges still read
20,000 sessions during the minute. Clients subsequently lost sessions.
The cache history and software both changed from the previous run.
This failure alone cannot establish the cost of distributed membership.

[Per-second results and resource samples](shard-valkey-free-20261231.json)

### Rotation failure on two-vCPU relays

With the same d3acb1d5b relay, distributed membership, three
c7g.large hosts and four cache.m7g.large nodes, the 60,000-call
wake completed with worst p99 160 ms. Each line below describes a
common window across all three relays. The peak includes catch-up
after stalls. The failure count includes warmup and drain.

| Offer per relay | Seconds | Lowest second A / B / C | Highest second | Worst p99 | Failed calls |
| --- | ---: | --- | ---: | ---: | ---: |
| 1,250 | 60 | 1,195 / 1,148 / 1,168 | 1,262 | 25 ms | 0 |
| 1,500 | 60 | 1,372 / 1,313 / 1,327 | 1,516 | 28 ms | 0 |
| 1,375 | 60 | 1,123 / 1,077 / 1,266 | 1,576 | 3,783 ms | 397 |
| 1,250 | 360 | 762 / 712 / 789 | 2,378 | 5,387 ms | 585 |

The 1,500/s test cleared the launch floor but missed the 90% screen
in the last second on B and C. During the 1,375/s run, additional
sockets opened for rotation. The rotation hold reported 121 and 268
`hold_full` refusals on A and B, matching the 389 HTTP 503s. Six
504s and two timeouts remain separate. We excluded follow-up batches
where callers missed their scheduled starts.

The six-minute recovery test began with A largely parked and B and C
warm. It returned 584 HTTP 503s and one 504. Session gauges dipped to
19,998 on A and 19,999 on C. Average CPU was 1.31–1.46 cores, with
peaks near both cores and RSS under 947 MiB. Worst p99 scheduling delay
exceeded five seconds. No relay network allowance counters increased
above zero. This is a failed end-to-end result even though every relay
averaged more than 1,249 verified calls/s. It does not isolate a CPU
limit or justify raising the bounded rotation queue.

[Per-second results and resource samples](shard-valkey-solid-20261231.json)

### Four-vCPU managed Valkey result

Three c7g.xlarge relays running d3acb1d5b used the same four
cache.m7g.large nodes and distributed membership. Worst p99 was
40.522 ms across 60,000 wake calls. The first 360-second run at
1,250/s completed all calls but one of 4,320 metrics samples returned
HTTP 503 on C. We excluded that run and repeated the full window.

The repeat held 20,000 exits on every relay for all 360 seconds.
Every call verified, including warmup and drain. Worst p99 was
29.141 ms, CPU averaged 1.56–1.61 of four cores, and peak RSS was
under 990 MiB. All three relays exceeded 40,000 device sockets
during the run, consistent with overlapping rotations.

| Offered per relay | Windows | Lowest second | Highest second | Worst p99 (ms) | Sizing result |
| ---: | --- | ---: | ---: | ---: | --- |
| 1,250 | 1 × 360 s | 1,198 | 1,284 | 29.141 | Pass |
| 1,750 | 3 × 60 s | 1,710 | 1,795 | 40.348 | Pass |
| 1,875 | 3 × 60 s | 1,824 | 1,928 | 45.453 | Pass |
| 2,000 | 2 × 60 s | 1,804 | 2,135 | 1,744.420 | First passed, repeat missed the mean |
| 2,250 | 1 × 60 s | 1,810 | 2,095 | 10,135.052 | Missed the mean |

The highest repeatable offer in this sweep was 1,875/s per relay.
It is a lower bound for the tested system. At 2,250/s each worker
finished over 19,000 calls after the window, and p99 scheduling delay
reached 9.93 seconds. The 2,135 peak is a catch-up second. These
results do not isolate a relay-only maximum. This is a source build,
with owner-direct traffic and no managed failover test.

[Per-second results and resource samples](shard-valkey-four-20261231.json)

### Eight-vCPU control and monthly cost

The same d3acb1d5b build on c7g.2xlarge verified all 60,000
wake requests with worst p99 of 52.365 ms. Three relays each held
20,000 exits throughout the six-minute test. Average relay CPU was
1.59–1.67 cores at 1,250/s and 2.31–2.39 cores at 2,250/s.

| Offered per relay | Windows | Lowest second | Highest second | Worst p99 (ms) | Sizing result |
| ---: | --- | ---: | ---: | ---: | --- |
| 1,250 | 1 × 360 s | 1,221 | 1,269 | 29.787 | Pass |
| 1,750 | 1 × 60 s | 1,729 | 1,771 | 23.231 | Pass |
| 1,875 | 3 × 60 s | 1,777 | 1,972 | 104.938 | Pass |
| 2,000 | 3 × 60 s | 1,826 | 2,545 | 324.451 | Pass |
| 2,250 | 1 × 60 s | 1,789 | 2,300 | 8,273.817 | Missed the mean |

The 2,545 peak occurred in the first second after warmup. At 2,250/s
each client drained more than 15,000 calls after the window. The
busiest cache engine reached 94.71% CPU during the managed sweep.
Maximum database memory usage on that primary was 8.3% and no node
reported evictions. The catalog occupied one primary. Measure cache
and generator headroom before attributing a ceiling to relay CPU.

For the 1,000/s floor, start with **three c7g.xlarge relays**.
The four-vCPU size passed the full six-minute repeat and costs
$317.55 less per month than three eight-vCPU hosts. Keep four
cache.m7g.large nodes for the next qualification test. Both smaller
burstable cache sizes failed under load. The four-vCPU trial did
not test a smaller non-burstable cache.

US East (N. Virginia) AWS Price List API rates retrieved December 31,
2026, on demand, 730 hours, USD. Each row includes three Linux hosts
and two Valkey primaries with one replica each at $0.1264 per node-hour.
The figures exclude storage, traffic, load balancing, observability,
taxes, generators and any separate authority host.

| Relay | Hourly per host | Monthly relays plus Valkey |
| --- | ---: | ---: |
| c7g.large | $0.0725 | $527.86 |
| c7g.xlarge | $0.1450 | $686.64 |
| c7g.2xlarge | $0.2900 | $1,004.19 |

See [EC2 pricing](https://aws.amazon.com/ec2/pricing/on-demand/) and
[ElastiCache pricing](https://aws.amazon.com/elasticache/pricing/).
Production still needs a release-matched test, three load and idle
cycles, promotion and slot movement, and validation of public routing.
The fixture disabled the authority service. The updated [AWS template](../deploy/aws/cluster.yaml)
omits that host. Its deployment path still needs live qualification.

[Per-second results and resource samples](shard-valkey-eight-20261231.json)

## Published ARM64 release with 90-second parking

For the lazy WebSocket profile merge the [capacity settings](../deploy/aws/relay-capacity.toml)
into the root of each relay configuration, replacing existing keys. The relay
default stays opt-in. The demo uses this profile. Validate the configuration
before restarting. Keep the first idle check at 150 seconds after the last
measured second even with the shorter timer.

On December 30, 2026 we verified the running executable hashes against
[the published ARM64 release](https://github.com/andymac4182/agentuplink/releases/tag/v0.1.0-main.52674826914.d7296f30bda3).
With a 120-second timer, up to 233 extra data sockets remained at the first
idle sample in one cycle. They closed within 22 more seconds. The timer
starts when the session is eligible to park, which can be later than the
last request. The samples do not identify which condition delayed parking.
Reducing the timer to 90 seconds gives the handshake and any outstanding
work 30 seconds more margin without changing the eligibility checks.

Three c7g.2xlarge relays in us-east-1a, b and c held 20,000 exits each.
One c7g.4xlarge worker per zone primed every exit at 800 requests/s for
25 seconds. At 37 seconds from primer start, 384 callers per worker offered
1,250 requests/s directly to the owner with 256 bytes each way. Five warmup
seconds preceded each synchronized 60-second window. We repeated the extra
60,000-request primer from the earlier trial 182 seconds before cycle 2's
primer. All 971,250 calls verified, including warmup and all primers.

| Cycle | Minimum verified requests/s on A, B, C | Worst primer p99 | Worst loaded p99 | Peak idle RSS |
| --- | --- | --- | --- | --- |
| 1 | 1,205 / 1,206 / 1,206 | 272 ms | 77 ms | 501.1 MiB |
| 2 | 1,204 / 1,205 / 1,205 | 1,394 ms | 88 ms | 598.0 MiB |
| 3 | 1,187 / 1,193 / 1,218 | 2,337 ms | 131 ms | 533.0 MiB |

All 1,080 idle samples (30 seconds at 4 Hz per relay per cycle) showed
20,000 sessions and exactly 20,000 sockets. No relay process changed.
The throughput requirement applies to the measured windows. Cold wake
latency remains significant. This run covers direct owner traffic only.

## December 31 AWS repeated wake results

All three relays matched the executable hash of the
[published ARM64 release](https://github.com/andymac4182/agentuplink/releases/tag/v0.1.0-main.52877826880.d56cbcc21f7e).
We repeated the December 30 direct-owner workload with the same instance
types, 90-second parking, 20,000 exits per relay, 384 callers per worker,
256 bytes each way and the extra primer 182 seconds before cycle 2.
The [per-second results](shard-capacity-20261231.json) include the release
hash and separate scheduling and request timings.

| Cycle | Minimum verified calls/s A / B / C | Worst primer p99 | Worst load p99 | Peak parked RSS |
| --- | --- | --- | --- | --- |
| 1 | 1,170 / 1,171 / 1,171 | 279.1 ms | 74.0 ms | 475.6 MiB |
| 2 | 1,160 / 1,161 / 1,162 | 267.0 ms | 72.3 ms | 490.8 MiB |
| 3 | 1,159 / 1,160 / 1,160 | 314.3 ms | 74.2 ms | 495.0 MiB |

Every relay exceeded 1,000 verified calls/s in all three common 60-second
windows. All 971,250 calls verified, including warmups, primers and calls
that finished after the window. Late completions do not count toward the
per-second minimum. All 1,080 parked samples showed 20,000 sockets and
20,000 sessions per relay. Relay process IDs stayed unchanged.

The previous multi-second increase did not recur. Primer scheduling p99
stayed below 2.1 ms across the nine relay windows. Dispatch-to-response
p99 still reached 313.4 ms. The extra primer verified all 60,000 calls
with a worst p99 of 338.7 ms. This comparison covers two releases with
other intervening changes. It cannot isolate the effect of rotation timing
or establish cross-relay, failover or long-soak performance.

### Relay resource usage

EC2 CloudWatch CPUUtilization for 03:45–04:10 UTC on December 31 spans
five complete five-minute periods per host, including connection ramp,
load and idle time. Each period contained five samples. The maximum is
the highest reported sample across those periods. Shorter bursts may
exceed it. RSS is the relay process resident set sampled at 4 Hz during
each phase. It excludes other processes and kernel socket memory.

| Relay | Mean host CPU | Maximum reported CPU | Peak wake RSS | Peak load RSS | Peak parked RSS |
| --- | --- | --- | --- | --- | --- |
| A | 6.99% | 19.35% | 790.0 MiB | 784.0 MiB | 492.4 MiB |
| B | 6.95% | 18.60% | 790.0 MiB | 784.0 MiB | 492.8 MiB |
| C | 6.43% | 17.57% | 789.7 MiB | 786.0 MiB | 495.0 MiB |

This run establishes capacity on c7g.2xlarge. Repeat the same workload
on c7g.xlarge with per-second CPU, host memory and network allowance
counters before reducing the relay size.

## Repeated wake regression

Run the HTTP load test workflow with `suite=wake-fleet` to exercise a
standalone relay on Linux loopback. A successful wake starts the new
carrier's rotation interval. The regression test reproduced an expired
deadline before the fix. The fleet logs retain scheduled-to-completion
latency and separately report scheduling delay and dispatch-to-response
duration. Their percentiles cannot be added.

The [first run](https://github.com/andymac4182/agentuplink/actions/runs/52741077990)
already included the rotation fix. Contiguous targeting concentrated work
on one exit process at a time. Primer p99 scheduling delay reached 8.86 s.
Two steady seconds missed 1,000 verified calls/s, reaching 833 at worst.

The [interleaved run](https://github.com/andymac4182/agentuplink/actions/runs/52745375355)
distributed the same offers across eight exit processes. It held 20,000
exits, primed at 800 calls/s, then offered 1,250 calls/s with 384 callers
for 70 seconds per cycle, trimming five seconds at each end. All 322,500
calls verified. Cold p99 was 62.543, 61.555 and 45.376 ms. The minimum
verified rates were 1,245, 1,245 and 1,247 calls/s. All three parked
checks held one socket per exit and peak parked RSS was 442.3 MiB.
This measures the combined configuration on a single runner. It does
not isolate the rotation fix or certify the three-host AWS workload.

## December 29, 2026 AWS control and first full trial

Attested release `8a1dcbc88d0a` ran on three `c7g.2xlarge` relay hosts in
`us-east-1a`, `us-east-1b` and `us-east-1c`, with one separate authority
and an `m7g.2xlarge` shared Redis primary using TLS and durable AOF. Three
separate `c7g.4xlarge` workers connected synthetic WebSocket exits. The relay
used lazy data attachments, quiet TLS and five-second idle parking.

The three-host pilot verified all 1,700 HTTP requests per relay including
warmup and held 32 exits per host. The scaled idle run reached 20,000 exits
per host in 127 seconds with no connection losses, then sampled each relay
four times per second for 30 seconds. Each sample showed 20,000 device
sessions and 20,000 sockets. Median RSS was 389.3, 390.7 and 386.9 MiB.
The highest RSS sampled was 390.7 MiB.

The first 60-second full trial began at 2026-12-29T11:00:40Z. Each worker
offered 1,250 requests per second over HTTP/2 directly to its owning relay,
cycling through all 20,000 exits. Each 256-byte POST required status 200,
the full 256-byte reply and a matching origin receipt. This trial missed
the throughput and live-session gates.

| Zone | Minimum live sessions | Lowest verified calls/s | Verified calls including warmup and drain | HTTP 503s |
| --- | ---: | ---: | ---: | ---: |
| us-east-1a | 17,680 | 1 | 77,154 | 4,096 |
| us-east-1b | 17,554 | 0 | 77,043 | 4,207 |
| us-east-1c | 17,750 | 0 | 77,149 | 4,101 |

All relay readiness samples stayed green. The independent worker counts
showed losses and reconnects during the same window. Relay A logged 4,341
control closes and 1,810 failed rotation candidate dials in the surrounding
diagnostic window. EC2 ENA reported zero bandwidth, packet-rate and
connection-tracking allowance errors. Further tests are required to establish
where the 503s and connection losses originate. The measurements are for the
temporary qualification environment. The live demonstration stack is smaller.

### Follow-up controls

A second 60-second run held all 20,000 exits per relay with 1,100 offers/s
but returned 5,591 HTTP 503s. The generators had roughly 61,000 established
and TIME_WAIT sockets per device endpoint against a 64,512-port source range.
An isolated worker-only TCP port reuse change removed request failures in the
next 1,250 offers/s run. All 243,750 calls verified including warmup and
drain. The relays kept their full live populations, although the 60-second
throughput gate still missed. Median completed calls per common second were
912, 919 and 910 per relay, with many completions arriving in drain.

A 60-second idle park configuration on the same release fit 20,000 parked
exits in 386–388 MiB relay RSS on each host. Priming each exit before the
loaded run brought every relay to roughly 1,250 verified calls/s for the
first 40 seconds. Active data sockets then decreased from around 40,000
to under 33,000 on relay A even though the workload continued. There were
no failed calls and all three relays retained 20,000 sessions. The minimum
completed rates were 558, 549 and 566 calls/s. The idle deadline for short
requests is under investigation.

## December 29, 2026 AWS steady-state qualification

Agent Uplink build `8a1dcbc88d0a` ran on three `c7g.2xlarge`
relay hosts in three Northern Virginia availability zones. A separate authority
published membership. The relays used one `m7g.2xlarge` Redis primary with TLS
and durable AOF. Three separate `c7g.4xlarge` workers held the synthetic exits.
The device profile was WebSocket with opt-in lazy data sockets, a
120-second idle park window and quiet TLS. Startup connection retries were
recorded before the stable 20,000-exit baseline. Worker error counters entered
the measured window at 138, 174 and 188 and remained at those values in all
samples through the first observation after the window. Ready-loss and ended
counters were zero throughout. The test workers allowed TCP TIME_WAIT reuse
with timestamps and the standard one-second reuse delay.

The 30-second idle interval began at 2026-12-29T11:23:17+00:00. Each relay
reported 20,000 sessions and 20,000 device sockets in all 120 RSS samples.
The concurrent HTTP window ran from 2026-12-29T11:25:22+00:00 through
2026-12-29T11:26:22+00:00, with a five-second warmup and drain accounting outside it.
An initial 25-second phase at 800 offers/s per relay opened the data
carriers. Each relay began the phase with 20,000 device sockets and
finished all 20,000 offered calls, including the drain. The lowest full
seconds completed 636, 698 and 640 calls. The p99 latencies during this
phase were 293.6, 285.3 and 281.3 ms, respectively.
Each host then offered 1,250 requests per second directly to the owning relay.
The client cycled through all 20,000 exits per worker and verified HTTP status,
the complete 256-byte reply, and the origin receipt for each 256-byte POST.
The relay metrics used four samples per second. Independent worker records
reported zero losses and errors throughout the window.

| Relay | Zone | Minimum live exits | Lowest verified calls/s | Verified calls in window | p99 including warmup | Median idle RSS | Peak idle RSS |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| relay-a | us-east-1a | 20,000 | 1,155 | 74,950 | 95.0 ms | 388.8 MiB | 388.9 MiB |
| relay-b | us-east-1b | 20,000 | 1,181 | 74,971 | 98.0 ms | 385.8 MiB | 386.6 MiB |
| relay-c | us-east-1c | 20,000 | 1,158 | 74,958 | 88.4 ms | 388.7 MiB | 388.7 MiB |

Across the same 240 samples per relay, the device socket count was
40,000–40,014. Median relay RSS under load ranged from 780.9 to 782.3 MiB
and the highest sample was 823.3 MiB.

The shared window verified 224,879 calls. Its lowest combined second
was 3,529 calls. All 243,750 scheduled calls across warmup,
the measured window and drain succeeded. The workload sent each HTTP
request once. Separate tests
verified 600 calls through peer relay forwarding and 600 through the
load balancer. All three relays were healthy in each target group.

The demo ran this release until the December 30 rollout.
The checksums, manifest commit and GitHub build attestation were verified
for all five [release archives](https://github.com/andymac4182/agentuplink/releases/tag/v0.1.0-main.52474551617.8a1dcbc88d0a).
Its highest idle RSS sample, 388.86 MiB, was below the
[500–900 MiB production target](idle-exit-measurements.md).
These capacity results cover the temporary three-host profile and synthetic
WebSocket HTTP traffic. The 200 MB memory investigation, cold attach throughput, sustained recovery
under load and standard T3 Connect feature parity have separate acceptance
requirements.

### Qualification of the idle timer fix

A private Linux arm64 build at `79d5d292` applied the runtime patch only to
the attested `8a1dcbc8` baseline. The fix records successful unary and stream
admissions immediately. A short operation can otherwise complete between
the samples that update the idle deadline. The same runtime change and both
regressions are on main at `18678bdb`.
On the local fix tree `93a71e06` with Rust 1.100.1, formatting and locked
strict workspace Clippy passed. The locked suite passed 6,501 tests, with
415 ignored and zero failures. All 11 focused idle-park tests passed.

The candidate returned to 60-second idle parking and the same three hosts,
Redis, worker settings and offered load. At idle, each relay held 20,000
sessions with 20,000 sockets. Median RSS was 386.8, 387.3 and 389.0 MiB.
The 25-second primer at 800 offers/s verified all 20,000 calls on each
relay, including the drain. Its lowest full seconds completed 611, 618 and
610 calls, and p99 was 1.11, 1.17 and 1.23 seconds, respectively. The next common 60 seconds
started at 2026-12-29T11:38:00Z. Each relay held all 20,000 live exits
without a worker loss in the window. Across the 240 samples per relay,
the device socket count was 40,000–40,025. Median RSS under load ranged
from 809.9 to 811.3 MiB and the highest sample was 849.9 MiB.

| Zone | Lowest verified calls/s | Verified calls in window | p99 including warmup |
| --- | ---: | ---: | ---: |
| us-east-1a | 1,175 | 74,998 | 100.0 ms |
| us-east-1b | 1,179 | 74,999 | 96.4 ms |
| us-east-1c | 1,177 | 74,997 | 98.6 ms |

All 243,750 scheduled requests verified across warmup, the measured window
and drain. The physical candidate result covers the timer fix on the pinned
baseline. The main release needs its own published artifact and deployment
verification.

The private candidate also verified 600 calls across peer relays and 600
through the load balancer. Rollback to the attested baseline restored TLS
readiness on all three relays and healthy targets in both load balancer
groups. The temporary workers, relay and network stacks, transfer bucket,
and five state volume snapshots were deleted. The existing demo continued
to report the pinned version and passed the hosted guest smoke, including
both hosted exits, token exchange, both Envoys and sign-out.

A 30 December Brisbane-time guest smoke passed the same checks. The demo
on ports 443 and 8443 and its T3 tenant on port 443 negotiated TLS 1.3 with
verified hostnames and trust chains. The two demo ports served certificates
expiring 16 March 2027 UTC, and the public T3 tenant certificate had
an expiry of 11 July 2027 UTC. The T3 origin certificate
had an expiry of 25 March 2027 UTC. Its renewal timer was enabled and
active, with a successful last scheduled check.

A separate preflight on the demonstration stack matched the running relay
and both running exit processes to the attested Linux arm64 archive. A
fresh rollback backup matched the deployed commit, executable hashes and
active wide-window configuration, and passed the Redis snapshot and
backup checksum checks. A local rollout rehearsal covered success and
verified restoration after an executable mismatch, a failed restart, and
a service left running the old executable. The preflight did not restart
the demo.

Before the December 30 rollout, the demo had wide HTTP windows and used the default idle-socket
policy. A separate preflight on that host validated the proposed
120-second parking window, quiet TLS and a loopback-only metrics listener
against the active configuration. The configuration digest and live relay
process stayed the same. The updated rollout pairs these settings with an
attested build that contains the idle-timer fix. Its local rehearsal
also verified restoration when the private metrics check failed. A separate
rehearsal restored the checksummed backup after a failed public smoke test,
verified the restored executables and readiness, and refused a rollback
against a different deployed commit.

## December 30, 2026 published release on AWS

[CI](https://github.com/andymac4182/agentuplink/actions/runs/52609081529)
and the [release workflow](https://github.com/andymac4182/agentuplink/actions/runs/52620573822)
published [the pinned prerelease](https://github.com/andymac4182/agentuplink/releases/tag/v0.1.0-main.52609081529.4b56bab5d656).
The public demo in us-east-1 runs `4b56bab5d656`. The rollout verified the
relay and both exit executables against the attested Linux arm64 archive.
The rollback point is the checksummed backup of `8a1dcbc8`, including
configuration and Redis state. The rollout retained the new release.
The demo is a separate single-host deployment.

A fresh temporary shard used the three-zone layout and worker types from
the December 29 qualification. All three running relay hashes matched the
demo release. Each used the same TLS Redis primary, quiet TLS and 120-second
idle parking. Both load balancer target groups reported all three hosts
healthy. Workers connected 160 exits/s each with zero startup errors.
For 30 seconds all 120 samples per relay showed 20,000 sessions and
20,000 sockets. Idle memory was below the 500–900 MiB planning estimate.

The first trial opened data sockets at 800 calls/s for 25 seconds.
All primer calls eventually verified, but 5,836–5,936 per worker finished
after the primer window. The next load phase began with some data sockets
still opening. Its per-second minima exceeded 1,000, but eight HTTP 504
responses and three timeouts failed the zero-error requirement.

A slower primer offered 400 calls/s for 50 seconds on each relay. The next
two 60-second tests verified all 243,750 requests each, including warmup and
drain. Neither passed the stricter worker lifetime check. One exit on C had
reconnected about five minutes before the first window. On the next run,
immediately replacing the workers incurred 983, 968 and 1,016 startup retries
before all exits were ready. Those counters remained constant through the
window. No ready exits dropped in that run.

After these repeated loads, all 120 samples per host showed 20,000 sessions
and 20,000 sockets starting 150 seconds after the measured window ended.
Median RSS was still 939.9, 933.8 and 937.0 MiB. Parking succeeded, but
memory exceeded the 900 MiB target. Retest repeated saturation and recovery
before relying on that limit for host sizing.

### Clean run with the published idle timer fix

The workers stopped before each empty relay restarted. Both load balancer
target groups returned to healthy and the running executable hashes matched
the same archive again. All 60,000 exits connected in about 128 seconds
with no retries. The 400 calls/s primer verified all 20,000 requests on
each relay. After a 20-second gap, each worker offered 1,250 HTTP POSTs/s
directly to the owning relay with 384 callers and 256 bytes in each
direction. Each call required the expected status, body and origin receipt.

The common 60 seconds began at 2026-12-30T00:12:53Z after five seconds of
warmup. Every relay held exactly 20,000 sessions in 240 quarter-second
samples. The strict check passed without a historical error allowance.
Worker counters showed no losses, errors or ended exits. All 243,750 offers
verified including warmup and drain. Separate routing checks on the same
release verified 600 peer calls and 600 load balancer calls.

| Zone | Lowest verified calls/s | Verified in window | p99 including warmup | Peak loaded RSS |
| --- | ---: | ---: | ---: | ---: |
| us-east-1a | 1,160 | 74,891 | 99.7 ms | 811.8 MiB |
| us-east-1b | 1,153 | 74,895 | 98.4 ms | 808.7 MiB |
| us-east-1c | 1,161 | 74,900 | 112.5 ms | 810.1 MiB |

At 160 seconds after the measured window, the next 30 seconds showed
20,000 sessions and 20,000 sockets in every sample. Median idle RSS was
881.8, 880.5 and 877.5 MiB. This qualifies the warmed throughput profile
on the pinned release. Cold starts and repeated-load memory remain open.
The load workers used a benchmark harness with timing and reporting changes.
The running relay was the published binary. These results do not establish
capacity for the single-host demo or for later commits on main.

CloudFormation deleted all three temporary stacks. The eight instances
terminated, and checks found no remaining transfer bucket, state volumes
or associated snapshots. After cleanup the demo reported the pinned commit
and readiness. The guest flow verified both exits, group routing, token
exchange, both Envoys and sign-out.

## December 30 AWS cold starts and repeated saturation

Candidate `c621ff243` used the same three-zone topology, shared TLS Redis,
120-second parking and quiet TLS as the published trial. The direct relay
wake path now uses the existing combined Redis identity and owner read for
relay-issued wake tickets. Catalog-issued tickets still require consumption.
Parking releases unused request table storage. The candidate also includes
changes on main since the published baseline, so this comparison cannot
attribute the full cold-start change to one patch.

Each cycle started with parked exits. Each worker offered 800 POSTs/s for
25 seconds to open all 20,000 data sockets, then started a 1,250 POST/s
phase 37 seconds after the first offer. That phase included five seconds of
warmup and 60 aligned seconds with 384 callers. Each request carried 256
bytes each way. The idle samples began 150 seconds after the window ended
and covered 30 seconds at four samples/s. Each cycle verified all 303,750
requests across the three hosts, including the primer, warmup and drain.

| Allocator and cycle | Cold p99, worst host | Lowest verified calls/s by zone A, B, C | Highest parked RSS |
| --- | ---: | --- | ---: |
| System 1 | 243 ms | 1,230 / 1,223 / 1,232 | 848.0 MiB |
| System 2 | 406 ms | 1,222 / 1,216 / 1,223 | 883.9 MiB |
| System 3 | 3,706 ms | 1,162 / 1,185 / 1,167 | 905.2 MiB |
| jemalloc 1 | 265 ms | 1,167 / 1,170 / 1,170 | 510.6 MiB |
| jemalloc 2 | 910 ms | 1,176 / 1,177 / 1,179 | 532.7 MiB |
| jemalloc 3 | 990 ms | 1,236 / 1,233 / 1,230 | 537.7 MiB |

The only build change between these two series was `alloc-jemalloc`.
The first restart logged a membership bootstrap failure. All three processes
recovered before load. Both target groups were healthy, executable digests
matched and the three process IDs stayed fixed within each series.
The jemalloc series held 20,000 exits per host with zero worker losses,
retries or ended exits. Each host returned to 20,000 sockets at idle.
The peak under load was 945.5 MiB. The 900 MiB limit applies to parked RSS.
The release workflow selects jemalloc for Linux ARM64 GNU and includes the
allocator in the dependency notices. Other release targets are unchanged.
These AWS runs tested a private build, not the later merged release archive.

### Replacement checks on the same jemalloc processes

We stopped and immediately replaced all worker processes. All exits were
ready in 128 seconds, with 1,354 / 1,348 / 1,351 startup refusals.
Every refusal reported `OWNER_BUSY`. The lifetime error check correctly
failed. No ready exit disconnected and the counters stayed fixed through
the window. The sustained minima were 1,164 / 1,165 / 1,165 and the
highest idle sample was 527.5 MiB.

For planned replacement we stopped all workers, waited for zero sessions
on all relays and allowed 35 more seconds for the 30-second leases to
expire before connecting at 160 exits/s per worker. All 60,000 exits were
ready in 128 seconds with zero retries or losses. Each relay verified
at least 1,168 calls in every common second. Peak parked RSS was 526.5 MiB.
Each replacement trial verified another 303,750 requests. Do not override
owner fencing to suppress an immediate replacement refusal.

The candidate passed 1,547 relay-engine library tests and strict Clippy for
the engine library and tests on ARM64. A separate disposable Redis trial
exercised the new two-cycle gate with 24 exits. For a single-host check,
build the fleet example and a release relay with `--features alloc-jemalloc`
as described in the fleet script and run the following on a suitable host.

```sh
python3 scripts/relay-fleet.py --private --ws 20000 --rate 160 --idle 30 \
  --settings 'device_quiet_tls = true' --park-cycles 3 --park-seconds 90 --park-check-after 150 \
  --parked-limit-mib 900 --prime-rps 800 --calls 1250x256/256 --callers 384 \
  --call-seconds 70 --trim-seconds 5 --target-rps 1000
```

This local regression check uses one host and trims both ends of its own
call window. The AWS results used synchronized workers and independent
relay samples. No single-host test certifies three-host capacity.

## Check a saved trial offline

Use one opt-in `relay_groups` stdout JSONL file or `-` for stdin. Pin the duration,
profile and targets before inspecting results. The five-second control follows
the producer at `ec563616` with nine exits, three exit-holder processes, fixed
WebSocket placement and **60 requested calls/s across the shard**. Each relay
must hold three exits and verify at least ten calls in each of those seconds.

```sh
python3 -I -B scripts/check-shard-capacity.py --control --seconds 5 --profile echo \
  --target-exits-per-host 3 --target-rps-per-host 10 small.jsonl
python3 -I -B scripts/check-shard-capacity.py --seconds 20 --profile echo trial.jsonl
python3 -I -B scripts/test_shard_capacity.py -v
```

Both examples use three seconds of warmup. Callers send bodyless HTTP/1.1
GETs to randomly selected exits. Verification requires status 200, an exact
path echo and a single origin receipt matching the registered device's Host.
The deadline runs from the offer and includes dialing. A verified call must
finish strictly before expiry. Count completions at the ingress relay and
sampled active data carriers at their owning relay. The 20-second example
uses the full release thresholds and still cannot verify physical placement.

| Exit | Meaning |
|---|---|
| 0 | `loopback_control` only. Explicit `--control` allows a successful local check and custom targets. |
| 1 | A relay missed a target, lost readiness, reported an error or failed to drain. Inspect `failures`. |
| 2 | Malformed or contradictory receipts, plan mismatch, unsupported scope or invalid invocation. |
| 3 | Incomplete evidence, including a missing measurement or healthy loopback without `--control`. |

## What the checker reconciles

Each trial needs one `shard_window` and one `shard_drain`, even when nothing
remains in flight. Each second needs three `shard_second` rows and one
`shard_aggregate`. The five-second control has **1 + 15 + 5 + 1** shard records.
Setup events may be present. Older schema 1 receipts missing handoff or join
evidence are incomplete. A final snapshot cannot fill a hole. Keep paths,
payloads, credentials and private identifiers out of receipts.

The trial clock includes setup and warmup. Like the producer's `Trial::begin`,
the checker requires `end_ms + (patience_seconds + 4) * 1000 + 1000 < 3600000`.
The drain reserve includes four seconds of overhead. The last second allows
for credential time rounding. With 15 seconds of patience, the last accepted
end time is 3,579,999 ms. At 3,580,000 ms the producer refuses the window.

* Every relay uses group 0 and the same contiguous half-open seconds. Both
  observations must land in their slots, 0–249 and 600–849 ms into each second.
  Aggregate times equal the latest observation in each slot. The minimum of
  two simultaneous sums can exceed the sum of the three host minima.
* In warmup, each measured second and drain, every additive aggregate counter
  must equal the three relay counts. Each offer is admitted or rejected at
  admission. Carry both pre-submission and in-flight counts across every
  boundary. Require `pending_start + offered = verified + failed + pending_end`
  and `in_flight_start + submitted = verified + failed_after_submit + in_flight_end`.
  A queued call may first reach HTTP submission in drain.
* Failures split into lost, rejected and invalid calls. A lost call can expire
  before submission. `uncertain` counts losses after submission. `late` counts
  calls finishing in a later bucket, including successes.
* Origin receipts are grouped by **offer**. Verified and failed calls are grouped
  by **completion**. Match completions against earlier and current offers. Start
  empty, admit no offers in drain and require joined callers, exits and origin
  handlers, zero accounting errors, no duplicate, mismatched or unverified
  receipts and zero final outstanding calls. Reject any observed session change.
  Check `targets_met` and `controls_ok` against the rows and drain.
  `including_warmup_and_drain` reconciles the whole trial. Only the measured
  `seconds` determine throughput.

## Evidence limits

**Schema 1 always reports `production_pass: false`.** Changing a scope or adding
host labels cannot promote loopback. The checker rejects duplicate rows, stale
observations and mixed optional `trial_id` values. A consistent copy with all
times shifted inside the lifetime limit can still pass `--control`. Even a
matching trial ID cannot establish freshness, so `replay_excluded` stays
`null`. Never combine trials.

The report preserves the producer's pooled nearest-rank p50/p95/p99 in µs and
checks them against the relay ranks. Exact recomputation requires the distributions
(optional `latency_histogram_us` pairs of duration and count). Without per-slot
session counts, independent recomputation of the pooled minimum is possible only
when the sum of host minima reaches the exit count. Unavailable values stay `null`.

At `ec563616`, `caller_retries: 0` declares caller behavior. Independent
`retries` and `unaccounted_writes` counts remain unknown unless supplied.
When present they must reconcile and be zero. Two nonrotating samples per
second and no observed session changes still leave continuous occupancy
unproven. Production needs independent evidence of that occupancy, three
physical hosts, one Redis, trial freshness and zero silent retries or
unaccounted writes. The Python fixtures are synthetic.
