# Operating a tenant with thousands of exit nodes

The target workload is one tenant with **20,000 live exit nodes**, most of
them idle. A caller chooses one exit by ID or a small active-active group for
a service. Test one busy exit at 1,000 successful requests/s. Measure the
large payloads separately. Registration count, simultaneous connections and
verified throughput answer different questions.

## Select one exit or a group

Use the [authenticated curl example](http-proxy.md#safe-curl-request).
Keep the service UUID and either header in this table. The request path and
query go to the HTTP origin configured on the chosen exit.

| Caller sends with `X-Service-ID` | How the relay finds the destination |
| --- | --- |
| `X-Exit-Node-ID` | Check the exact tenant and exit in Redis, including service and grant. A pinned call cannot move to a sibling. |
| `X-Exit-Node-Group-ID` | Read the members of this tenant, service and group. Choose an authorized online member for this call. A failure after dispatch never triggers a second execution on another member. |

An exit can be in a pair and still be addressed by its own ID. A pair uses
the same service UUID and group UUID on both [service records](http-proxy.md#active-active-client-groups).
Each member has its own device UUID, private key, certificate and grant. Put
the same service on different machines for availability. The operation
permission is `http:invoke`. Group membership never confers access.

The relay validates the caller's `Authorization` token before resolving
the principal and tenant. Only an explicitly enabled service translates
`X-Authorization` to the origin's `Authorization` header. A service may
use an [Envoy origin](http-proxy.md) to exchange that second token.
Neither the group nor an incoming Host header changes the authorized origin.

## Plan the relay budget

The standalone and cluster relay files accept these top-level settings.
The existing configuration names use “device” for an exit. Put the lines
before any TOML table.

```toml
max_devices = 25000
max_devices_per_user = 16
listener_max_connections = 256
```

* `max_devices` limits simultaneous sessions on this relay, across all
  tenants. It defaults to 1,024. Allow headroom for reconnects and for
  sessions arriving from another relay during failover.
* `max_devices_per_user` defaults to 16 and accepts 1 through 64. It applies
  to the owning user within the tenant. For example, 20,000 online exits
  with 16 per owner need at least 1,250 owners. Caller grant counts are
  independent. Running 20,000 sessions under one device owner cannot work.
* `listener_max_connections` controls handshakes and HTTP connections
  before upgrade. Size it for the connection ramp and ingress traffic.
  A successful upgrade transfers the WebSocket to the device pool.

Each exit normally has two outbound WebSockets, one for control and one
for data. A scheduled rotation can temporarily attach one replacement
data socket to that session. The dedicated device listener reserves eight
additional data slots across the relay. The relay starts the longest-due
rotations first and revisits deferred work at 25 ms intervals while slots
can be reused. A replacement still has to prove identity, present a valid
attachment ticket and drain the per-stream sequence fences. A transport
acknowledgement cannot prove that an origin completed an HTTP operation.

| Budget on one relay | 20,000 exits | 25,000 exits |
| --- | ---: | ---: |
| Steady upgraded sockets | 40,000 | 50,000 |
| Upgraded socket budget including eight replacement slots | 40,008 | 50,008 |
| Average data replacements per second at a 300 s interval | 66.7 | 83.3 |
| Approximate owner renewals per second with 30 s leases renewed at one third | 2,000 | 2,500 |
| Maximum additional identity checks selected per 500 ms tick | 5,000 | 6,250 |

The relay checks an exit's identity during a normal lease renewal. It
also selects up to one quarter of eligible sessions each tick, rounded
up with a minimum target of 64 and capped by the remaining candidates.
The cursor advances on dispatch. Renewals and uncertain writes take
priority. The relay runs up to 64 maintenance rounds at once and refills
free slots as replies arrive. Missed ticks coalesce.

For 20,000 eligible sessions, budget for about 10,000 background identity
lookups per second plus the 2,000 renewals and their identity lookups,
before counting new connections and caller traffic. Measure actual
dispatches, queue depth and lease age. A backlog can reduce throughput
even when a single HTTP call is fast.

Those are planning figures.

In a separate Redis 8.10.3 loopback measurement, the same 27 catalog
cases agreed before and after grouping the identity reads. In eight
rounds of 4,096 checks per variant (131,072 total), median Redis command
time was 12.63 µs for the earlier script sent with `EVAL`, 12.51 µs
by script ID and 9.67 µs for grouped field reads by script ID. Sending
the ID reduced the request from 2,367 to 350 bytes. The relay loads
the script on a definite cache miss and still reads the current record.
The measurement used batches of 32 over a local Unix socket. It excludes
network delays and does not measure the capacity of a busy relay.

Check the real descriptor limit, memory and
file-table use. Add two times the sum of the listener limit and refusal
margin for the two HTTP listeners, plus Redis, monitoring, peers and
operating headroom. The startup descriptor warning cannot raise the limit.
On a dedicated Linux service, an example starting point is
`LimitNOFILE=131072`. Keep connection ramps staggered. A CloudFront
distribution also needs headroom at its edge and origin for both sockets
and for rotation. Measure the real path independently. The local direct
test does not exercise CloudFront, remote Valkey or a relay failure.

Size traffic separately from idle sessions. A single busy exit serving
1,000 replies of 4 MiB each needs **33.55 Gbit/s** of body traffic on
each traversed link before overhead. Per-session queue and replay limits
still apply. Do not multiply the measured cost of an idle session to
predict how much memory busy streams will use. Set global and per-owner
request limits and repeat the load test with competing work.

Idle exits keep both receive watchdogs armed once their first keepalives
arrive. After traffic drains, the SDK publishes one last status sample
and suspends its 100 ms maintenance tick. Control traffic, writer failures
and cancellation still wake it. Any live stream, rotation, recovery,
pending output, barrier or retention deadline keeps the tick active. Use
the session state and lease checks for health. Counting identical status
notifications does not measure liveness.

The relay starts each control WebSocket with a 4 KiB read buffer. It
retains the 128 KiB initial data reader and the configured frame and
message limits. A larger control message still fits within those limits.
The smaller initial allocation saves 124 KiB of buffer capacity per exit,
about 2.37 GiB at 20,000 exits. Actual resident memory depends on the
allocator, operating system and traffic.

In four alternating pairs of direct Mac runs with 512 connected exits
and eight concurrent requests to one member, the smaller control reader
reduced median sampled relay memory from 105 to 47 MiB at idle and from
112 to 90 MiB at the peak of the ramp. All 195,784 replies matched their
origin receipts. The two builds traded places on download speed. A
separate comparison reducing the data reader to 16 KiB as well slowed
4 MiB downloads in all four pairs. Neither comparison met the large
payload throughput target on that host.

## How Redis narrows a group lookup

The derived set suffix is
`idx:exit_node_group:<tenant>:<service>:<group>`. Members are device
UUIDs. A direct lookup checks an individual ID. A current group index
lets the relay enumerate a pair without enumerating the tenant. It checks
the raw group cardinality before fetching members and checks the ordinary
device and service indexes, the caller, the active grant and the live owner.
The HTTP selector still accepts at most 32 visible group members. Large
tenant-wide discovery remains a separate bounded operation.

A service write updates the derived set when the index is current.
The publication marker `meta:exit_node_group_index` must match
`meta:catalog_generation`. An older writer can advance the generation
without maintaining the set. When that happens a small tenant can use
the bounded fallback. Above the configured listing limit, group selection
fails closed until an offline rebuild. Direct IDs remain available.

A durable group registration can outlive a disconnection. The current
owner lease binds an individual live session, epoch, relay and boot.
The relay rechecks credentials and renews leases in bounded background
work. An uncertain write is reconciled by reading the owner. A stale
completion cannot extend a replacement session. The relay can reuse
the identifiers of read-only Lua scripts. It still reads live Redis data
for authority decisions. See the [cache measurements](http-tunnel-design.md#which-redis-data-can-the-relay-cache).

### Short Redis interruptions

If an identity lookup times out on a settled idle exit, the relay can
keep both sockets open during one fresh identity and owner check. It
first removes that exit from group selection and refuses direct work.
A second exit can still serve the group if it passes all its own
checks. A Redis outage can affect both members.

The two reads share a two-second deadline. A successful read cannot
extend the existing lease. The relay closes the session on a denial,
changed owner, second error, missed deadline or lost socket. Active
streams, pending work, rotations and renewals do not qualify. See
[the exact conditions](cluster.md#idle-identity-confirmation) and
[maintenance counters](production-monitoring.md).

In a direct 32-exit test with local TLS Redis, we paused command
processing after checking all owners. The relay kept all 32 sessions
through a 2,650 ms pause, recorded 32 timeouts and verified all 36
subsequent requests. The earlier build lost all 32 sessions. A 5,200 ms
pause caused both builds to close all sessions. No requests ran during
the pauses. The outcomes depend on when a pause falls relative to
identity checks and renewals. These trials establish no outage tolerance
for an active service.

## Upgrade an existing namespace

1. Take a restorable backup and identify the configured Redis namespace,
   run and incarnation. Stop relays, enrollment and all catalog writers,
   including older binaries. Let leases drain. For older capability names
   follow the [migration procedure](../deploy/aws/README.md#operations-and-cleanup)
   first. An already current catalog needs no routine rebuild on restart.
2. With the updated binary and the active authority binding, run this
   offline command once and record the membership count.

   ```sh
   tunnel-relay rebuild-exit-node-group-index \
     --config /etc/agentuplink/relay/relay.toml --writers-stopped
   ```

3. Check the result against the intended inventory. The command refuses
   live owner leases. It advances generation, removes publication, rebuilds
   in bounded pages and publishes only after a final fenced check. An
   interrupted run leaves the index unpublished unless the final commit
   already succeeded. Reconcile an unknown result before starting a new
   rebuild. Never set the marker by hand.
4. Verify the [recovery observation](recovery-cli.md#large-catalogs-and-unpublished-group-indexes)
   with writers still stopped. Start the upgraded relays and exits in
   cohorts. Verify both member IDs and the group, remove one member,
   confirm new calls use the other, then rejoin and test again. Recheck
   publication after rollback to an older writer.

For a restored Redis candidate, follow the externally approved recovery
workflow **before** running the offline rebuild. A restart-in-place
rebind cannot authorize a restore.

## Run the disposable test

Build the relay, exit and fleet worker at the same revision. Use the
[local prerequisites](http-load.md) or the [isolated EC2 runbook](http-load-ec2.md).
The worker is a test example, separate from the release binaries.

```sh
cargo build --release --locked --bins -p tunnel-relay -p tunnel-exit-node
cargo build --release --locked -p tunnel-test-harness --example http_fleet
python3 -I -B scripts/http-load.py fleet --registered 1100 --connected 128 \
  --selector group --observe --rebuild-index --seconds 15 --rate 1500 \
  --out /tmp/agentuplink-fleet-pair
```

Both named CLI exits serve real synthetic origins. The remaining connected
exits use the Rust SDK in a shared process, each with independent keys and
live TLS sessions. Both CLI and SDK exits use [direct ML-DSA-65 credentials](direct-pki.md).
The SDK fixture issues one-hour certificates. The test exercises scheduled
WebSocket replacement. It does not prove certificate renewal or exercise
the [CloudFront viewer certificate exception](cloudfront.md#what-the-cloudfront-exception-covers).

Blocks of four additional registrations include two
independent exits and a two-member group. A partial block creates a
group only if both members are registered. One of them can be offline.
Offline registrations count toward catalog size only. The fixture creates a new loopback Redis, relay, tenant
and CA, checks both active group members, and samples verified ownership
for **every** idle exit after the ramp, before and after traffic, and
between payloads. Each check compares the exact tenant, exit, session,
epoch and unexpired lease. The three intermediate checks in
`fleet.stageChecks` use the same rotation baseline as the final check.
With `--require-rotation` all idle exits must already have completed a
scheduled data replacement by the first check after the small requests.
The fixture also sends authenticated
status requests to up to four SDK exits by ID and to each connected
member of their separate group. Distinct HTTP Host values configured on
the exits verify which destination answered. The shared synthetic origin
rejects timed requests sent to any of those SDK exports. Timed requests carry
unique origin receipts. On Linux the harness also checks established TCP
connections, file counts and resident memory. It never targets a public relay.

For a dedicated test host with sufficient memory, descriptors, loopback
ports and disk, increase the connected count and pin exit A. A single
Linux source address needs enough ephemeral ports to reach the same
listener twice per exit, with space for turnover. On a disposable Linux
host dedicated to this run, you can use the following settings. Keep the
same shell for the command below. Changing the port range affects the
whole host. Leave shared machines on their existing settings.

```sh
original_ports=$(sysctl -n net.ipv4.ip_local_port_range)
sudo sysctl -w net.ipv4.ip_local_port_range="1024 65535"
ulimit -Sn 131072
```

The shell's hard file limit must allow that soft limit. Preflight includes
both listener pools, their refusal margins, the replacement sockets and
1,024 spare descriptors. It reserves additional port space for connections
in TIME_WAIT. Where the system file table is visible, the test budgets
file handles for both ends of the loopback connections. On Linux it
uses available memory, capped by remaining memory in visible cgroup v2
limits. On macOS it checks physical RAM. Check actual free memory and
swap activity separately on a laptop. Large catalogs and busy streams
can need more space than this initial check.

```sh
python3 -I -B scripts/http-load.py fleet --registered 25000 --connected 20000 \
  --connect-rate 150 --connect-concurrency 32 --idle-seconds 15 \
  --selector a --rate 1750 --concurrency 16 --min-rps 1000 --min-exit-rps 1000 \
  --seconds 335 --require-rotation \
  --observe --rebuild-index --payload all --followup-seconds 60 \
  --out /tmp/agentuplink-fleet-20000
```

If keeping the test host, restore the previous port range after the last run.

```sh
sudo sysctl -w net.ipv4.ip_local_port_range="$original_ports"
```

The test worker uses a development-only catalog feature to register the
additional exits. Each page adds one owner, up to 16 exits, one service
per exit and an exact grant to the caller. The 25,000-exit run seeds two
CLI exits and submits 1,563 pages. Each page runs the same catalog checks
and index updates in one Redis script. This reduces the number of file
syncs during setup. The setup time measures bulk fixture creation, not
normal device enrollment throughput. The loader requires the benchmark
namespace and its matching incarnation. It is absent from normal relay
and exit builds.

During provisioning, the fixture counts Redis script work and samples
peak file-sync, write and command times separately from normal traffic.
On failure check `fleet.failure`, `fleet.failureClass` when available,
and `fleet.registrationRedisPeakMs` in the JSON report. The
`registrationFloor` counts completed SDK registrations at the last
thousand-record progress update. It excludes the two CLI exits. A timeout
or lost reply after dispatch leaves the write outcome unknown. The
fixture stops without replaying the operation. A refused page can leave
earlier records in place. Discard the entire disposable instance. A new
run creates a fresh catalog. Coincident host or persistence pressure alone does
not establish why a write failed.

With `--observe`, the worker finishes provisioning before the controller
starts a 100 ms memory sampler and resets the disposable Redis latency
history. The report separates the catalog comparison time, script counts,
recorded Redis latency peaks and sampled peak resident memory of Redis
and the worker. A lower sampled value can miss a short peak. Use an
isolated Redis for this offline comparison and allow memory for script
arguments and temporary decoded data.

The first stage measures small requests through rotation. The remaining
stages measure 64 KiB in each direction, a 1 MiB upload and a 4 MiB reply on
that same fleet. Inspect each rate and tail latency separately. In group
mode `--min-rps` applies to the sum. To require 1,000/s from **each**
active member, change the routing and load options to `--selector group
--rate 2950 --concurrency 24 --min-rps 2000 --min-exit-rps 1000` and use
a new output directory. Each result uses the verified
count for that member over the same elapsed interval, including drain.
The receipt checks and both rate thresholds apply to every size. With
a pinned selector the per-exit threshold applies only to that exit.

Use the separate [capacity suite](http-load.md#check-1000-successful-requests-per-second-per-exit)
to check a full rotation during every size.

To test an unexpected disconnection with the same population, run the
separate [fleet recovery check](http-load.md#interrupt-one-data-socket-during-a-transfer).
It cuts only the busy member's initial data connection and checks every
request against the origin. The `--observe` option checks the Redis
catalog during startup and never interrupts a live socket.

### One busy exit among 1,024 online

On an Apple M1 Pro the fixture registered 25,000 exits and connected
1,024, including both members of the busy group. The caller selected
one by ID. The other member stayed online. The run offered 1,520 calls/s
with at most eight in flight. It used direct loopback TLS and local
Redis. The caller, relay, exits and origins shared the laptop.

| Payload | Seconds requested | Verified replies | Replies/s | p95 ms | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 335 | 383,595 | 1,145.06 | 17.12 | 34.69 |
| 64 KiB each way | 15 | 9,635 | 641.57 | 31.06 | 71.87 |
| 1 MiB upload | 15 | 3,887 | 258.94 | 49.22 | 66.82 |
| 4 MiB reply | 15 | 1,967 | 130.97 | 76.67 | 89.22 |

All 399,084 bodies and origin receipts matched. Only the smallest size
averaged at least 1,000/s. It reached 1,000 completions in 260 of 335
full seconds. The slowest second had 124, and the longest stretch below
target was six seconds. The stage average includes two more replies that
finished after the last full second.

The slowest 5% of small requests (19,180 calls) averaged 28.70 ms.
They spent 27.50 ms getting to the origin. This interval includes the
caller connection, authorization, tunnel opening and forwarding. During
the small-request stage the relay dispatched 508 ordinary identity
checks and 89 due maintenance rounds per second across the tenant.
Five calls waited for rotation. These aggregate counts cannot identify
the cause of a particular delay.

The slowest 5% of 4 MiB replies (99 calls) averaged 83.51 ms. They spent
57.84 ms after headers waiting for data and verifying it. Across all
4 MiB replies this stage took 53.32 ms of the 60.75 ms average. Start
with the [HTTP flow-control measurements](http-load.md#measure-larger-http-windows)
when this part of the transfer dominates.

Every connected exit rotated its data socket during the first stage.
Six checks of the 1,022 SDK sessions verified 6,132 current leases.
Sampled relay sockets ranged from 2,048 to 2,056. This validates
continuity at 1,024 simultaneous exits. Only the first stage ran long
enough to require rotation.

To repeat the laptop measurement after building the three binaries,
use a new output directory. An exit status of 1 with only
`BELOW_MIN_RPS` and `BELOW_MIN_EXIT_RPS` means the rate gate failed.
Inspect the report for any additional failures.

```sh
python3 -I -B scripts/http-load.py fleet --registered 25000 --connected 1024 \
  --connect-rate 90 --connect-concurrency 32 --idle-seconds 10 \
  --selector a --rate 1520 --concurrency 8 --min-rps 1000 --min-exit-rps 1000 \
  --seconds 335 --require-rotation --observe --rebuild-index \
  --payload all --followup-seconds 15 --out /tmp/agentuplink-fleet-1024
```

### Variation on the same laptop

We repeated the same workload with the [replay acknowledgement
change](production-readiness.md#why-did-an-upload-pause-after-reconnecting).
All 425,650 calls matched their origin receipts. The relay kept all
1,024 exits through data rotation, with six successful checks of each
of the 1,022 SDK leases. We observed 2,048 to 2,056 sockets and six
calls held for rotation. All six resumed on commit. Neither run needed
data socket recovery.

| Payload | Verified replies | Replies/s | p95 ms | Full seconds at 1,000/s |
| --- | ---: | ---: | ---: | ---: |
| 256 B reply | 401,107 | 1,197.33 | 15.11 | 279 of 335 |
| 64 KiB each way | 18,121 | 1,207.29 | 14.87 | 13 of 15 |
| 1 MiB upload | 5,055 | 336.86 | 41.38 | 0 of 15 |
| 4 MiB reply | 1,367 | 90.71 | 126.40 | 0 of 15 |

The one-second minimum for the 256 B profile was 57 replies. Its
slowest 5% of calls spent 25.53 ms of 26.48 ms on average reaching the
origin. The whole stage including warm-up recorded a 719 ms peak file
sync in Redis. The aggregate cannot identify which second it affected.
Large replies still spent most of their time after headers, 76.78 ms
of an 87.71 ms mean. Short stages on a shared host give a wide range
of rates. Only the small reply averaged at least 1,000/s in both runs.

### Why an average can miss a pause

We separately measured a small request stream alongside an
independent TLS connection to the fixture Redis. The observer waited
50 ms between PING replies and its next probe. Another thread checked
how late it woke after a 25 ms timer. We marked any second overlapping
a probe that took at least 20 ms, or a timer that ran at least 20 ms
late. To align the observations, we used the caller's start and end
signals and the measured interval between them. The start estimate
was bracketed within 11 ms in both runs.

First we deliberately paused Redis twice for 450 ms with 32 exits
online. Only those two seconds fell below 1,000 completed calls,
at 782 and 717. The PINGs took 431 and 441 ms. All 20,172 calls
verified. Even in the two affected seconds the p95 completion times
were under 3 ms. With only eight requests in flight, a pause can stop
new work and affect too few completed calls to move p95.

With 1,024 exits online and **no injected pause**, 425,604 small
replies verified over 335 seconds. The average was 1,270.46/s.
All four seconds below 500 overlapped slow PINGs. In those seconds
the longest probe took 33–77 ms and the timer woke at most 10.2 ms late.

| Longest overlapping PING | Seconds | Below 1,000/s | Below 500/s |
| --- | ---: | ---: | ---: |
| At least 20 ms | 23 | 14 | 4 |
| Under 20 ms | 312 | 18 | 0 |

Check the Redis round trip and the separate timer alongside request
completions. The probe includes scheduling, the socket and Redis.
A slow probe cannot distinguish a blocked server from a delayed
observer. The [Redis latency history](https://redis.io/docs/latest/operate/oss_and_stack/management/optimization/latency-monitor/)
for file sync reached its limit of 160 samples. Earlier spikes may
be absent. The data cannot isolate file sync as the cause or identify
what happened in the earlier second with 57 completions.

### Locate pressure while requests are running

Open the fleet table in `report.html`. Compare each payload with the
idle baseline and the same route on a small tenant. The connection ramp
samples the loopback relay once per second plus both endpoints and
process memory twice per second. It records the peak actor queue depth,
listener pressure, refusals and registration conflicts before the first timed request. The relay gauge counts admitted
sockets and allows at most eight extra during rotation, with at most one
extra per exit. A Linux TCP table walk can span a replacement or include
upgrades in progress. The separate kernel check records every count in
`establishedSocketScans` and retries a count outside the listener
budget at most twice. At least one scan must fall between two sockets
per live exit and that number plus the smaller of eight or the exit
count. The kernel table is sampled separately from relay admission. Linux
process file counts include all descriptors. Peak resident memory is the
process high water mark since startup.

| Observation | Inspect next |
| --- | --- |
| The longest policy tick grows with fleet size | Compare the interval mean with the high water mark since startup. Check actor queue depth and latency near rotation. |
| The maintenance queue stays high and the oldest lease ages | Compare due checks and identity checks per second with the intended schedule. Check Redis script time, command latency, AOF writes and fsync. The relay starts at most 64 maintenance rounds concurrently. |
| Lease age stays low but responses slow down | Compare time to first byte against body time. Check HTTP and tunnel credit, throughput and CPU for the caller, relay, exit and origin separately. |
| Fewer owners or a new session appears | Check Redis availability and owner fencing. Reconcile interrupted writes before retrying. |

Each timed stage in `report.json` includes
`metrics.optional.maintenance`. The counters cover the sample interval.
The gauge ranges cover the samples taken, so a short queue spike can
go unseen. The fixture checks a maximum of 64 concurrent maintenance
operations, at most one queued item per stable session and a sampled
confirmed lease age below its 30-second lease. Stages covering a full
lease also need policy ticks, identity checks and at least one due
dispatch per session in aggregate. The independent owner checks verify
each session separately.

The report shows identity lookup errors and the subset that timed out,
renewal errors, uncertain writes and successful owner readbacks, and
closures from maintenance authority results. These are counter changes
over each measured stage. A clean capacity run requires zero of each.
A recovered owner still counts as an interruption to availability.
`processes.idleSdk` measures the shared SDK worker separately
from the two CLI exit processes.

Keep `report.html` and `report.json`. A failed preparation, lost session,
missing receipt, incomplete rotation or rate shortfall is a failure. Keep
the measurements that ran and distinguish them from stages that never ran.
