# Operating a tenant with thousands of exit nodes

The target workload is one tenant with **20,000 live exit nodes**, most of
them idle. A caller chooses one exit by ID or a small active-active group for
a service. Test one busy exit at 1,000 successful requests/s. Measure the
large payloads separately. Registration count, simultaneous connections and
verified throughput answer different questions. See the [20,000-exit
EC2 results](#20000-online-exits-on-ec2) and the [laptop
measurement](#one-busy-exit-among-1024-online).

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

The fleet results below use WebSocket. [Relay capacity](relay-capacity.md)
has a fleet of 20,000 over WebSocket, MASQUE and T3 Connect together, on a
small machine. MASQUE exits take no more listener slots than WebSocket exits
do ([MASQUE capacity](device-transports.md#size-a-direct-masque-listener)).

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
data socket to that session. The dedicated device listener reserves
additional data slots for them across the relay: one for each 128 of
`max_devices`, 8 at least and 256 at most (always 8 before M6-C880). The relay starts the longest-due
rotations first and revisits deferred work at 25 ms intervals while slots
can be reused. A replacement still has to prove identity, present a valid
attachment ticket and drain the per-stream sequence fences. A transport
acknowledgement cannot prove that an origin completed an HTTP operation.

| Budget on one relay | 20,000 exits | 25,000 exits |
| --- | ---: | ---: |
| Steady upgraded sockets | 40,000 | 50,000 |
| Upgraded socket budget including replacement slots | 40,157 | 50,196 |
| Data replacements needed per second for a 300 s interval | 66.7 | 83.3 |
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

### Ask only about exits that changed

Most of those lookups find nothing new. With this setting, at the top of every
relay's file, a relay reads one short log each half second in place of asking
about a quarter of its exits:

```toml
identity_checks = "on-change"    # the default is "sweep"
```

Whatever ends an exit's identity (revoking the device or its credential,
replacing its key, ending its session) writes the exit into the log in the same
Redis script. A relay asks at once about each exit in the log that it holds, so a
revoked one is closed sooner than by the sweep.

Measured on one 4-core Linux machine with 20,000 real exits on one relay, over all
transports (`scripts/relay-fleet.py`, 2,500 WebSocket, 2,500 HTTP/2, 11,000 HTTP/3 and
4,000 T3 Connect):

| | `sweep` | `on-change` |
| --- | ---: | ---: |
| Redis CPU, idle, cores | 0.32 | 0.09 |
| Relay CPU, idle, cores | 0.72 | 0.38 |
| Redis CPU at 1,000 calls a second to all exits in turn | 0.45 | 0.35 |
| Calls answered | 15,000 of 15,000 | 15,000 of 15,000 |

With 1,500 idle exits on three relays, read-only scripts went from 907 to 148 a second.

**How many exits one Redis carries.** Redis runs commands on one core. In proportion,
40,000 exits with 2,000 calls a second to all of them in turn take 0.7 of it with the
log and 0.9 with the sweep. 60,000 with 3,000 calls take all of it even with the log.
Both are worked out; one Redis has not been run with more than 20,000 exits.

* **Nothing else rests on the log.** Every lease renewal, each ten seconds, still
  reads the exit's identity and compares its complete owner token.
* **The sweep is back within three seconds** when the log can't be read, and for the
  first 13 seconds of a relay, after a gap of a minute, and after more than 256 changes
  between two reads.
* **A tool of an older release** revokes without writing to the log. Relays notice
  within ten seconds then, in place of two.
* **`recover` of an older release** refuses a namespace with a log in it. The log is
  gone a minute after the last change.

Those are planning figures. The catalog can group up to 32 simultaneous
renewals in one Redis command, with a 1 ms collection window. The group
shares a round trip. Every session keeps its own authorization checks,
lease and [fencing rules](cluster.md#atomic-leases-and-device-fencing).
Due dispatch counters count sessions, so they can exceed the Redis
renewal command count.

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

### Size replacement capacity for distant exits

Count **exits on each owning relay**. The [fleet calculator](https://agentuplink.dev/docs/production#fleet)
uses a five-minute target. Eight preparations at once allow at most
2,400 seconds of preparation time during those five minutes. Divide
that by the number of exits on the relay.

| Online exits on one relay | Replacements needed per second | Mean preparation time available |
| ---: | ---: | ---: |
| 1,024 | 3.41 | 2,344 ms |
| 2,400 | 8.00 | 1,000 ms |
| 12,000 | 40.00 | 200 ms |
| 20,000 | 66.67 | 120 ms |
| 25,000 | 83.33 | 96 ms |

Time each attempt from `ROTATE_PREPARE` until the owner accepts
`DATA_READY` or leaves preparation on failure. Include the time to
reach the exit, connect, prove identity and return the readiness
message. Measure this separately from how long application traffic
pauses during cutover. A scheduled exit can keep serving on the old
connection while waiting for a preparation slot. The relay runtime
exposes `scheduled_rotations_deferred` for episodes of deferral and
`scheduled_rotation_deferred_ms` for the current wait of a session.
Readiness can also delay a rotation.

At **200 ms RTT**, even one network round trip exceeds the 120 ms
budget for 20,000 exits. The additional handshake work takes longer.
The [EC2 test with 20,000 exits](#20000-online-exits-on-ec2) used
loopback. It cannot establish a five-minute refresh interval for
20,000 distant laptops on one relay. Staggering the first rotation
spreads out the starts. It does not increase sustained capacity.

For example, if preparation averages one second, one relay can prepare
at most 2,400 replacements per five minutes, assuming every attempt
succeeds. This alone calls for at least nine relays for 20,000 exits.
Place relays closer to the exits and distribute sessions across them.
Leave additional room for retries, deferred starts, the old data socket
draining, Redis, peer traffic and losing a relay. Check descriptor and
listener limits separately, especially for MASQUE. Rehearse several
rotation cycles with representative latency before relying on the result.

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

### Why the identity check follows renewal

Grouping the **writes** helped the [20,000-exit ramp](#20000-online-exits-on-ec2).
We also measured whether to send the identity reads at the same time.
The baseline waited for one renewal reply covering 32 exits, then sent
32 identity reads together. The second variant sent all 33 commands at
once. The third ran both checks per exit inside a single Lua script.

| Commands for 32 exits | In memory, ms | With disk sync, ms | Disk p95, ms | Redis CPU with disk, ms | Write script with disk, ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| Wait for renewals | 0.857 | 6.341 | 11.323 | 1.246 | 0.396 |
| Send together | 0.849 | 6.146 | 8.511 | 1.276 | 0.411 |
| Combine in Lua | 0.814 | 6.148 | 12.110 | 1.228 | 0.817 |

Each cell except p95 is the median of 12 trial means per group.
Each trial timed 32 groups. The first three columns measure send to
last byte, excluding parsing. The last two use process CPU and Redis
command timings. For each storage setting we ran all six orderings
twice on an M1 Pro with Redis 8.10.3 over a Unix socket.
All 73,728 timed renewal and identity pairs matched. Each variant also
checked mixed cases including stale owners and revoked credentials.

With `appendfsync always`, sending together beat the baseline in seven
of 12 comparisons. Combining in Lua won six and held Redis in one
script for about twice as long. The relay keeps the separate fresh
check. A lost renewal reply still requires an exact owner read before
assuming success. These local timings exclude network latency, TLS,
competing callers and the cost of recovery after a partial reply.

### How renewals affect an independent reader

In a second test we scheduled 1,000 fresh exit identity reads/s on a
separate connection to the same Redis process. The background connection
sent 32 identity reads every 16 ms. In the last row it also renewed those
32 leases before each group of reads. We reused 32 synthetic records to
isolate the effect of the commands.

| Background work offered per second | Memory p95 | Disk sync p95 | Disk sync p99 |
| --- | ---: | ---: | ---: |
| None | 0.30 ms | 0.41 ms | 1.48 ms |
| 2,000 identity checks | 0.52 ms | 0.51 ms | 1.52 ms |
| 2,000 renewals and 2,000 checks | 0.46 ms | 6.17 ms | 18.30 ms |

Each percentile covers 15,360 foreground reads across 12 trials, from
send to complete reply. With disk sync, adding renewals increased p95
in all 12 comparisons. Including sender scheduling delay changed the
last two disk p95 figures to 1.17 and 7.05 ms. All 215,040 identity
reads and 61,440 renewal results matched. The memory run is a diagnostic
control. Keep the durability policy and measure storage sync latency
alongside client wait time and lease age. Separate connections can still
wait on the same primary. These short local trials cannot attribute
a particular AWS request delay to disk.

**Why stop at 32 renewals?** In a separate comparison we held the
offered rates constant and always filled each group. With disk sync
the foreground p95 was 7.88, 6.46 and 6.52 ms for groups of 16, 32
and 64. All 276,480 reads and 184,320 renewal results matched across
both storage settings. Groups of 64 beat 32 on disk p95 in six of
12 trials. Median Redis execution time per write script rose from
0.75 to 1.44 ms. Two 16-owner trials saw syncs longer than 100 ms.
Removing both matched sets brought the p95 values to 6.68, 6.59 and
6.16 ms. Actual occupancy varies within the relay’s 1 ms collection
window. Keep the cap at 32 and measure the primary under real traffic.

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
  --selector group --observe --rebuild-index --check-catalog-routes \
  --seconds 15 --rate 1500 \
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

Use `--check-catalog-routes` to check **every registration** before
the connection ramp. This also works with `fleet recovery`. After any
index rebuild the worker looks up each exit and service by ID, checks
the caller’s current HTTP grant and verifies that each group returns
exactly its expected pair. It includes offline registrations and both
CLI exits. At most 16 catalog reads are in flight. A missing grant,
wrong member or incomplete result stops the test before timed requests.

`fleet.catalogRoutes` records the number of devices, groups and group
members checked, plus elapsed milliseconds. For 25,000 registrations
expect 25,000 direct grants and 6,250 groups with 12,500 members.
Each member remains individually addressable. This check verifies
Redis records. Use `routesBefore` and `routesAfter` for the sampled
HTTP requests and the lease snapshots for online ownership.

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

### All 25,000 registrations on the Mac

On 21 December 2026 UTC the installed [Mac shortcut](../deploy/aws/README.md#operator-load-tests)
ran a release build with Redis 8.10.3 over TLS. After a 237,512-key
recovery observation and an offline rebuild, the worker checked all
25,000 direct HTTP grants, 6,250 groups and 12,500 member IDs in
1.155 seconds. The rebuild took 13.832 seconds separately.

The test then connected 32 exits, verified each SDK owner and ran
the live routing probes before and after 240 successful group calls
across the four payloads. The caller was capped at 16 starts/s.
A separate negative test supplied an absent exit ID and stopped before
the connection ramp. The catalog checks ran locally, separately from
the larger EC2 connection test below.

### 20,000 online exits on EC2

One relay kept **20,000 exits** connected in a tenant with 25,000
registrations. An exit selected by ID sustained at least **1,000
verified requests/s** in every full second of both smaller workloads,
including the rotation during small requests. Neither large transfer
reached the rate target. Size the busy exit for the mix it actually
serves.

This [isolated test](http-load-ec2.md#check-a-mostly-idle-fleet) used
one 64-core Graviton c8g.16xlarge in Northern Virginia. All traffic
used loopback. Two CLI exits and 19,998 SDK exits opened real control
and data WebSockets with individual credentials. One SDK process hosted
the 19,998 sessions. The caller, relay, exits, local origins and TLS
Redis 7.0.15 shared the host. Redis used a 32 GiB gp3 root disk with
`appendfsync always`. These results exclude CloudFront, a remote Redis
primary, independent machines and certificate renewal.

We used the test scripts at `1fff26a8` with a release build of the
grouped renewal change (relay SHA-256 prefix `9bce0cb180f2`, exit
`4db716912c2a`, SDK worker `02eb4f1818fb`). This build predates the
additional check for malformed Redis replies. The pinned test began
on 20 December 2026 UTC. It used three HTTP/2 connections, 5 MiB
caller windows, 128 KiB of initial tunnel credit and up to 16 calls
in flight. Each stage allowed 1,750 starts/s and ran 64 warm-ups.
The rate includes drain time. The minimum counts only whole seconds.

| Pinned exit | Seconds | Verified | Requests/s | Lowest second | p95 ms | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 335 | 523,724 | 1,563.33 | 1,394 | 12.83 | 20.38 |
| 64 KiB each way | 60 | 89,746 | 1,495.73 | 1,342 | 14.18 | 22.99 |
| 1 MiB upload | 60 | 30,742 | 512.22 | 497 | 37.09 | 43.30 |
| 4 MiB reply | 60 | 9,312 | 155.04 | 147 | 210.05 | 230.91 |

All 653,524 replies matched the expected bytes and origin receipts.
Each of six checkpoints confirmed all 19,998 SDK owners in Redis.
The shortest remaining lease observed at a checkpoint was 14.09 s.
Both CLI exits and all SDK exits rotated during the first stage. No
session changed and no recovery was needed. The relay reported 40,000
to 40,008 live or reserved protocol slots. Independent TCP scans counted 40,000 or
40,001 at checkpoints. The relay used 4,474 MiB of resident memory
after the idle interval and reached a 6,093 MiB high-water mark.

**Idle cost.** During 15 seconds with no caller traffic, the relay
used 0.70 of a CPU core, Redis used 0.37 and the SDK process used
0.13. The SDK process held another 3,513 MiB of resident memory.
It shared one runtime among 19,998 sessions. The relay needed at
least 40,019 file descriptors at each checkpoint. Redis executed
163,921 scripts during this interval. This is only a short sample
between the ramp and the first rotation. Allow room for listener
connections, file buffers, live streams, rotations and reconnects.

**Active pair.** The same setup selected a two-exit group in a separate
run with up to 24 calls in flight and 2,950 starts/s. The caller
verified all 490,297 replies. The p95 covers both members. The last
column counts whole seconds in which **each** exit reached 1,000/s.

| Active pair | Seconds | Verified | A requests/s | B requests/s | p95 ms | Both at target |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 335 | 356,738 | 532.42 | 532.41 | 31.63 | 3 of 335 |
| 64 KiB each way | 60 | 61,143 | 509.38 | 509.40 | 32.90 | 0 of 60 |
| 1 MiB upload | 60 | 53,623 | 446.70 | 446.68 | 40.32 | 0 of 60 |
| 4 MiB reply | 60 | 18,793 | 156.51 | 156.53 | 90.82 | 0 of 60 |

Small requests split almost evenly, with 178,371 served by A and
178,367 by B. Both members reached 1,000/s together only in the
first three seconds. The pair as a whole fell below 1,000/s in 45
of the 335 whole seconds.

**Time budget for a busy group.** At 24 calls in flight, finishing
2,000 calls/s requires a mean of at most 12 ms per call. The small
pair requests took 21.45 ms on average. Selecting the exit took just
0.23 ms. The relay averaged 7.11 ms in identity and 6.45 ms in the
separate grant check, already 13.56 ms together. Waiting for response
headers took another 7.19 ms. These stages include waiting for other
work. The [group performs one extra Redis read](production-readiness.md#catalog-work-on-the-http-path)
to recheck the selected service and grant after reserving a slot.

Each 335-second small-reply test sampled 63 or 64 of the 64 background
maintenance slots in use. Renewals take priority and each ordinary
renewal also checks the exit's identity. The extra checks column
counts only identity checks dispatched without a renewal. Rates use
the metrics observation interval.

| Route and call limit | Mean call | Due rounds/s | Extra checks/s | Oldest sampled lease age |
| --- | ---: | ---: | ---: | ---: |
| Pinned, 16 | 5.95 ms | 1,901 | 4,461 | 11.94 s |
| Pinned, 24 | 10.81 ms | 1,881 | 1,478 | 12.44 s |
| Pair, 24 | 21.45 ms | 1,642 | 52 | 14.23 s |

The three stages had no identity timeouts, renewal errors, uncertain
owner writes or authority closures. Peak Redis file sync times were
11, 21 and 68 ms respectively. These were separate runs with different
storage delays and offered loads. They do not isolate a cause. When
diagnosing a busy group, compare both routes at the same offered load
and concurrency. Monitor lease age alongside the cost of the fresh
identity and grant reads.

**Where requests waited.** On the pinned exit, small calls took 5.95 ms on average, with
5.54 ms spent reaching the origin. For 1 MiB uploads, the origin
spent 23.49 ms reading the body out of 30.80 ms total. For 4 MiB
replies, receiving and checking the body took 96.25 ms out of
103.00 ms. For the slowest 5% of those replies this rose to 215.30 ms
out of 222.56 ms. Check the [window and concurrency comparisons](http-load.md#measure-larger-http-windows)
before increasing the amount of data in flight.

**What a second exit added.** The pair delivered 313 large replies/s
in total. Each member still delivered about 156/s. For a service that
must keep working after losing either exit, size the surviving member
against the full load. These two trials used the same binaries but
different concurrency and start limits.

| Payload and route | Total requests/s | Mean body time | Relay cores | Exit A cores | Exit B cores | Host busy |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 MiB upload, pinned | 512.22 | 23.49 ms | 3.20 | 1.85 | 0.00 | 10.27% |
| 1 MiB upload, pair | 893.38 | 11.10 ms | 4.53 | 1.63 | 1.63 | 14.17% |
| 4 MiB reply, pinned | 155.04 | 96.25 ms | 2.88 | 1.25 | 0.00 | 9.15% |
| 4 MiB reply, pair | 313.04 | 66.41 ms | 4.63 | 1.24 | 1.24 | 13.97% |

Body time covers the origin reading an upload or the caller receiving
and checking a reply after headers. Cores are process CPU seconds per
elapsed second. The host percentage covers all 64 cores. Spare host
CPU can coexist with a busy socket or a task waiting for credit.
Compare [per-socket throughput](production-readiness.md#one-verifier-per-data-socket-on-graviton)
with the full path before adding more vCPUs.

**Why the disk matters.** At 150 new exits/s the earlier build peaked
at 14,785 and 15,024 sessions in two attempts on the same disk. In
the second attempt the oldest confirmed lease reached 29.47 s and
sessions began to close. When the test used a memory filesystem for its
temporary directory, including Redis data, the earlier build completed
the ramp and rotation. That control gives no durability evidence. The grouped renewal build kept
the disk and the 30 s lease. It reached 20,000 in about 135 s. At the
end of the ramp the oldest sampled lease was 20.65 s. During small
requests the relay dispatched about 1,901 due rounds and 4,461
additional identity checks per second. The queue peaked at 19,500
and the oldest sampled lease reached 11.94 s. Watch both age and
backlog before increasing the ramp or taking on more exits.

**What changes with fewer online exits?** We kept 25,000 registrations
and 128 KiB of tunnel credit but connected only 64 exits. This used the
later Redis reply handling and the original 16-call load. All 732,528
responses matched. Both CLI exits and all 62 SDK exits rotated.

| Payload | Requests/s at 64 online | p95 ms | Requests/s at 20,000 online | p95 ms |
| --- | ---: | ---: | ---: | ---: |
| 256 B reply | 1,749.97 | 1.00 | 1,563.33 | 12.83 |
| 64 KiB each way | 1,749.83 | 1.83 | 1,495.73 | 14.18 |
| 1 MiB upload | 523.58 | 34.18 | 512.22 | 37.09 |
| 4 MiB reply | 164.40 | 216.70 | 155.04 | 210.05 |

For small calls the relay averaged 0.16 ms in the identity stage with
64 online and 2.57 ms at 20,000. Redis executed about 3,630 versus
9,840 scripts/s across the entire stack. The average number of calls
in flight rose from 1.56 to 9.30. The run at 64 reached the offered
rate, so it cannot show the maximum. Even with only 64 exits, the
caller spent 93.38 ms of a 97.16 ms average downloading and checking a
4 MiB reply. Focus on the body path for those calls. These are separate
trials and the relay builds differ as described above.

**Larger tunnel windows.** Two more runs pinned the same exit, with 16
calls in flight, a 64 MiB relay queue and a 128 MiB exit queue. Both used
the build with the extra Redis reply checks described below. The queue
limits and build differ from the 128 KiB run. Only the configured window
differs between these two runs.

| Payload | 512 KiB requests/s | p95 ms | 1 MiB requests/s | p95 ms |
| --- | ---: | ---: | ---: | ---: |
| 256 B reply | 1,547.06 | 13.16 | 1,563.76 | 12.69 |
| 64 KiB each way | 1,452.48 | 15.05 | 1,433.07 | 15.18 |
| 1 MiB upload | 518.86 | 38.88 | 530.56 | 49.12 |
| 4 MiB reply | 156.26 | 114.62 | 162.01 | 186.37 |

All 645,949 and 651,437 replies respectively matched the receipts.
Each run cleared 1,000/s every full second for both smaller sizes,
rotated all 20,000 exits and passed six checks of all 19,998 SDK owners.
Every 4 MiB download in the 512 KiB run started at that ceiling. At
1 MiB only 8,510 of 9,730 did. Credit is reserved against a shared
budget. The larger setting gained about six downloads/s while p95 rose
by 72 ms. Compare both rates and completion times before changing limits.

**More calls in flight.** With the later build and the same 128 KiB
of tunnel credit, the caller pinned A again and allowed up to 24 calls
in flight and 2,950 starts/s. Both the offered rate and concurrency
changed from the first pinned test. Each of the 750,452 responses
matched. Every exit rotated and all six owner checks passed.

| Pinned at 24 | Seconds | Verified | Requests/s | Lowest second | p95 ms | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 335 | 617,102 | 1,842.04 | 1,523 | 20.13 | 26.26 |
| 64 KiB each way | 60 | 94,429 | 1,573.53 | 1,414 | 23.71 | 33.70 |
| 1 MiB upload | 60 | 29,374 | 489.19 | 472 | 62.40 | 66.56 |
| 4 MiB reply | 60 | 9,547 | 158.91 | 140 | 162.69 | 166.66 |

More concurrency left room for other requests while a small call
waited. Mean time to the origin increased from 5.54 to 10.32 ms.
Small replies rose by 279/s but p95 increased by 7.30 ms. Neither
bulk workload reached 1,000/s in any whole second.

**Incomplete run with 48 calls in flight.** A second active pair used
up to 2,950 starts/s, larger queues and 512 KiB of initial credit.
It stopped after small calls. The caller verified all 350,079 replies
and both origin counts. Every exit rotated and all 59,994 SDK owner
observations matched. Only one full second reached 1,000/s on both
members. The group picker averaged 0.36 ms. Identity checks averaged
14.76 ms, grant checks 13.90 ms and waiting for headers 14.89 ms.

| Pair at 48 | Seconds | Verified | A requests/s | B requests/s | p95 ms | Both at target |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 335 | 350,079 | 522.45 | 522.44 | 57.76 | 1 of 335 |

The readiness check compared a peak of 40,015 live or reserved
protocol slots with the 40,008 socket limit. The relay stayed ready,
20,000 sessions remained present and there were no uncertain writes. This build counted reserved replacements
before attachment, including up to eight preparations while other
sockets were draining. Three TCP checks each saw 40,000 connections
but missed the peak. This result cannot prove physical socket use at
that instant. The other three sizes have no measurements for this run.

**Interrupted transfers.** We cut exit A's data socket once after
4 MiB of encrypted traffic. Each run started 48 calls on one HTTP/2
connection. The release binaries included the additional Redis reply
handling (relay `39ffe3466b67`, exit `4db716912c2a`, SDK worker
`78d23fafbf51`). A recovered once and B stayed connected. Each run
checked all 19,998 SDK leases three times and verified all 48 replies
and origin receipts. The upload used the original test forwarder.
For downloads the table uses the corrected forwarder.

| Payload | Cut to replacement TCP | Cut to 64 KiB | Cut to 1 MiB | Caller p95 |
| --- | ---: | ---: | ---: | ---: |
| 1 MiB upload | 1.87 ms | 42.29 ms | 85.72 ms | 205.06 ms |
| 4 MiB reply | 3.69 ms | 10.82 ms | 12.89 ms | 654.85 ms |

The caller timer starts before the cut and includes a 250 ms
origin delay for downloads. The [replacement measurements](http-load.md#interrupt-one-data-socket-during-a-transfer)
include encrypted handshake and replay traffic across all calls.

**Why earlier downloads took 11 seconds.** The test forwarder could
leave Nagle’s algorithm enabled on its accepted socket. This can
delay small writes, including the credit messages returning to the
exit. The original forwarder produced an 11,395 ms p95 with 20,000
exits. At 64 online it still took 11,100 ms. Here is the comparison
at 20,000 with the same binaries and 128 KiB of tunnel credit.

| Test forwarder | Cut to 1 MiB | Cut to 64 MiB | Cut to 128 MiB | Longest gap between body reads | Caller p95 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Original, with progress logging | 84.05 ms | 1,459.20 ms | 5,896.77 ms | 84.10 ms | 11,272.19 ms |
| TCP_NODELAY on both legs | 12.89 ms | 116.05 ms | 241.46 ms | 17.26 ms | 654.85 ms |

Only the test forwarder changed between those runs. The ordinary
timed fleet tests run without this forwarder. A recovery burst
cannot establish a sustained request rate.

We repeated three smaller cases with two CLI exits and no SDK
fleet. Each case ran in both orders. The columns show the range of
the two caller p95 measurements in milliseconds. All 648 calls
matched their origin receipts. The uninterrupted control connected
directly. The other two cases used the same 4 MiB cut.

| Concurrent downloads | Window ceiling | No cut | Original forwarder | Corrected forwarder |
| ---: | ---: | ---: | ---: | ---: |
| 12 | 128 KiB | 338–340 | 1,788–1,868 | 343 each |
| 48 | 128 KiB | 658–678 | 11,092–11,100 | 625–632 |
| 48 | 512 KiB | 561–565 | 1,920–1,997 | 553–556 |

These short runs agree that the forwarder caused most of the delay.
The two fastest corrected runs finished slightly ahead of their
uninterrupted comparisons. Use more trials to estimate the cost of
one recovery. To repeat a 48-way comparison with the current scripts
on an isolated host, run each command in its own disposable stack.

```sh
python3 -IB scripts/http-load.py local --connection h2 --selector a \
  --profiles download --steps 48 --requests 48 --warmup 0 \
  --delay-ms 250 --path-timing
python3 -IB scripts/http-load.py recovery --payload download \
  --concurrency 48 --after-kib 4096
```

### Delay only the two active exits

Use this test to answer a narrower question. Can one distant exit
handle requests while the same relay also has to renew leases and
replace sockets for many nearby exits? Start with the [local load
tools](http-load.md) and the Rust fleet worker. Run the following
from the checkout, with a fresh output directory.

```sh
python3 -IB scripts/http-load.py fleet --registered 25000 --connected 1024 \
  --connect-rate 90 --connect-concurrency 32 --idle-seconds 10 \
  --selector a --payload small --rate 1120 --concurrency 232 --generator-workers 4 \
  --tunnel-rtt-ms 200 --http-open-profile small-256 --min-early-percent 99 \
  --min-rps 1000 --min-exit-rps 1000 --seconds 335 --require-rotation \
  --observe --rebuild-index --check-catalog-routes --out target/fleet-200ms
```

* **Exit A receives the timed calls.** A and B both establish their
  control, data and replacement WebSockets through the delay process.
  For two busy exits use `--selector group`. Check each exit's
  rate over the entire measurement, including the time to drain.
* **The other 1,022 exits stay on direct loopback.** They keep their
  own IDs, credentials and leases. The 23,976 offline registrations
  still participate in the catalog and group checks.
* **Delay applies to the encrypted byte stream.** At 200 ms round trip,
  each direction adds 100 ms. TCP acknowledgements stay local.
  The [packet test](http-load.md#delay-packets-and-acknowledgements-in-docker)
  separately delays acknowledgements for one selected exit.

In the saved JSON, check `fleet.delayScope` for `active_exits`,
`tunnelDelay.profiles.small` for traffic in both directions and
`fleet.after` for leases and rotations. For `--payload all` the
observations span the single shared stack under `tunnelDelay.profiles.all`.
Preflight adds up to 768 MiB of queue headroom for six simultaneous
sockets across A and B, with 64 MiB in each direction per socket.
The idle SDK exits do not allocate delay queues.

For 64 KiB in each direction try `--payload medium --rate 1100
--concurrency 240`. For large bodies use `--payload upload` or
`--payload download`, set `--concurrency 16` and replace the profile
and early-opening threshold with `--http-window-kib 1024
--http-window-large-pool --http-open-reservations`. The
[measured bulk rates](http-distance.md#bulk-requests-during-rotation)
are well below 1,000/s. Use the zero-delay `fleet recovery` test for
an interrupted transfer while the SDK exits remain connected.

#### One busy exit after the renewal change

**One exit averaged more than 1,000 verified calls/s in both runs.**
During a scheduled rotation it still fell as low as 181 POSTs in
one second. The service accepted and finished every request. The caller
verified every reply, including those held through the swap.

| Workload on exit A | In flight | Verified / attempted | Verified/s | p95 ms | p99 ms | Seconds at 1,000/s | Lowest second |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| GET, 256 B reply | 232 | 360,848 / 360,848 | 1,076.51 | 208.13 | 317.44 | 311 of 335 | 280 |
| POST, 64 KiB each way | 240 | 354,034 / 354,034 | 1,056.18 | 227.71 | 365.82 | 299 of 335 | 181 |

Each run used a new tenant with 25,000 registered exits in 6,250
groups on an M1 Pro. Of 1,024 connected WebSocket exits, A and B
had 100 ms of added application delay each way. We pinned all calls
to A. The other 1,022 exits used the SDK on loopback. TCP
acknowledgements stayed local. Compare the [packet delay tests](http-distance.md#concurrency-after-the-renewal-change)
before sizing a remote exit. The release used `0dcfb6aa` with
[the authorization renewal change](http-distance.md#renewals-on-a-busy-http-exit).

* **Rotation.** A and B started their replacements 2.96 seconds
  apart in both tests. All 1,022 idle exits also rotated and passed
  all three lease checks. The relay admitted all 232 held GETs and
  237 held POSTs on commit. The lowest seconds, 269 and 271 counting
  from zero, overlapped those holds. The longest stretches below
  target were three seconds for GET and four for POST.
* **Other delays.** In second 11 the caller verified just 286 GETs
  and a separate Redis PING took 647 ms. A 419 ms PING overlapped
  seconds 305 and 306 of the POST test, with 567 and 517 replies.
  These observations show pauses outside handover. They cannot
  attribute a particular request delay to Redis.
* **Resources.** Peak sampled relay memory was 170 MiB for GET
  and 193 MiB for POST. The busy exit peaked at 31 and 64 MiB.
  Combined relay and busy exit CPU cost was 1.62 and 2.28 ms per
  verified reply respectively. Neither test recorded a lease
  renewal error or an uncertain ownership write.

#### One delayed exit with 1,022 idle SDK exits

In a 335-second run on the M1 Pro, **one exit verified all 363,597
small GETs** on a 200 ms tunnel. It beat the average target by 8.5%.
It fell below 1,000/s in 19 of the 335 seconds. One full second
had just 232 verified replies. Four consecutive seconds below target
was the longest stretch. The first test used a tenant with 25,000
exits registered. The second created a fresh tenant of the same size.

| Request | In flight | Verified / attempted | Verified/s | p95 ms | p99 ms | Seconds at 1,000/s | Lowest second |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| GET with 256 B reply | 232 | 363,597 / 363,597 | 1,084.71 | 207.74 | 236.80 | 316 of 335 | 232 |
| POST with 64 KiB each way | 240 | 351,849 / 351,882 | 1,049.66 | 229.12 | 360.45 | 289 of 335 | 3 |

Both tests used the same relay and exit code as `e2385339`. The caller
selected A, and the load process added 100 ms in each direction to
A and B on the same computer. The other 1,022 exits used direct
loopback for their control and data sockets. These measurements cover
a busy exit alongside local idle exits. A fleet of distant exits has a
separate [preparation budget](#size-replacement-capacity-for-distant-exits).

During the GET run the relay sent data early for 363,120 calls
(99.87%). It held 231 requests while the data connection rotated
and admitted all 231 afterwards. A and B opened their replacement
connections 2.98 seconds apart. All 1,022 idle exits also rotated.
The three ownership checks verified each idle lease. The relay
sampled 2,048–2,049 live sockets. Its high-water counter reached
2,056, including all eight replacement slots. Peak sampled memory was 179 MiB
on the relay, 106 MiB on the combined SDK worker, 31 MiB on the busy
exit and 38 MiB on Redis. The exit and relay together used about
1.64 ms of process CPU per verified reply.

**The POST run failed.** The generator reported 16 interrupted
streams and another 17 interruptions after dispatch. Keep all 33
outcomes unknown. They occurred in second 158 (31) and second 272
(two), counting the first second as zero. The origin accepted
351,849 requests and reported no rejected or aborted bodies.
This does not establish whether an individual write can be retried.
Both named exits rotated once, all 1,022 idle SDK sessions rotated
and all 233 held calls were admitted. No lease renewal failed.

In the GET test, the slowest full second had a p95 of 1,712 ms.
Redis recorded a 1,299 ms file sync. In the POST test the slowest
second had only three verified calls and the Redis file sync
peak was 967 ms. These peaks cover each step including warm-up.
They cannot locate a specific pause in the request timeline.

#### Comparing the slow seconds with Redis

We repeated the two delayed tests with
[`--redis-probe`](http-load.md#compare-a-slow-second-with-redis).
The observer sent PINGs over a separate local TLS connection to the
same Redis process. We used each complete second, including second
zero, with 1,000 verified replies as the throughput threshold.

The GET run verified all 364,672 replies at 1,087.92/s. Its p99 was
239 ms. It met the target in 323 of 335 seconds. All 1,024 exits
rotated and all 232 calls held during the swap were admitted. There
were 6,404 PING samples and 13,409 timer samples. The possible start
times spanned 38.5 ms.

* Seven of the 25 seconds overlapping a PING of at least 20 ms
  fell below target. Five of the other 310 seconds fell below it.
* The longest PING took 441 ms in second 145. The caller verified
  575 replies with a p95 of 762 ms. The timer was at most 10.1 ms late.
* Second 271 had just 241 replies. The longest overlapping PING took
  12.1 ms and the timer was at most 10.1 ms late. The p95 was 203 ms
  in that second and 999 ms in the next one. Latency percentiles
  appear when requests finish, which can be after the pause.

A second GET run with the start marker verified 361,882 of 361,882
replies at 1,079.60/s with a 262 ms p99. The start bracket was
0.471 ms wide. The caller reached 1,000/s in 312 of 335 seconds.
Fourteen of the 23 slower seconds overlapped a PING of at least
20 ms. All 230 held requests were admitted.

The first observed 64 KiB POST run lost an owner and stopped after
52.56 seconds. The caller verified 52,196 of 52,461 attempts. The
origin recorded 52,196 receipts. Authorization was unavailable for 264 calls and one
interrupted POST had an unknown outcome. Redis recorded a 3,978 ms
file sync including warm-up. The probe could not produce an aligned
series, so the peak cannot be tied to a specific failure. We kept
this run and changed the diagnostic to record its own failure reason.

The next repeat verified all 359,204 POSTs at 1,071.58/s. The p99
was 254 ms. All 1,024 exits rotated and the owner admitted all 238
calls held through rotation. There were 6,314 PING samples and 13,409
timer samples with 0.388 ms of start uncertainty. The caller reached
1,000 verified responses in 319 of 335 full seconds. Seven of the
17 seconds with at least a 20 ms PING missed the target. So did
nine of the other 318 seconds.

These excerpts use the same exit, caller and run. Times in the first
column count from the start of measurement. The p95 belongs to replies
that finished in that second. A blank second has no latency percentile.

| Second | Verified POSTs | p95 ms | Peak PING ms |
| ---: | ---: | ---: | ---: |
| 57 | 983 | 279 | 29.1 |
| 58 | 581 | 260 | 1,605.5 |
| 59 | 0 | — | 1,605.5 |
| 60 | 640 | 2,040 | 1,605.5 |
| 61 | 1,080 | 230 | 24.2 |
| 267 | 1,095 | 212 | 0.4 |
| 268 | 552 | 213 | 1.4 |
| 269 | 700 | 1,229 | 2.1 |
| 270 | 1,095 | 214 | 1.1 |
| 271 | 1,051 | 240 | 10.9 |

A single PING spanned seconds 58 through 60. The timer was at most
14.9 ms late in those seconds. Seconds 268 and 269 also lost throughput
with all PINGs below 3 ms. Neither episode produced a request error.
The clean repeat does not resolve the 33 interrupted writes in the
original run or the failure of the first observed run.

Another full repeat verified all 351,148 POSTs at 1,047.57/s with
a 391 ms p99. All 1,024 exits rotated. All 236 held requests were
admitted. The start bracket was 0.945 ms. The caller reached 1,000/s
in 291 of 335 seconds. Of the 44 slower seconds, 29 overlapped
a PING of at least 20 ms. The lowest count was 370 in second 32,
with an overlapping 545 ms PING and a p95 of 872 ms. Second 272
had 538 verified POSTs and a p95 of 1,196 ms with no PING over 9 ms.

##### When did the relay hold new requests?

In a further 335-second run on the same binaries, the
[timing probe](http-load.md#compare-a-slow-second-with-redis)
also marked changes to the two hold counters using the existing
metrics polls. The 1,024 connected exits all rotated. All 357,514
requests verified at 1,066.56/s. The p99 was 276 ms. The service
accepted 357,514 requests and handed that many responses to the OS.

The only pair of polls that registered a change bracketed 271.163
through 272.166 seconds from the scheduled start. The relay held
239 calls and admitted all 239 on commit. This range bounds the
observation. It does not measure the time each request spent waiting.

| Second | Verified POSTs | p95 ms | Peak PING ms | Hold counter change possible |
| ---: | ---: | ---: | ---: | --- |
| 269 | 1,080 | 214 | 9.02 | No |
| 270 | 1,098 | 211 | 0.95 | No |
| 271 | 531 | 208 | 10.96 | Yes |
| 272 | 573 | 1,237 | 5.04 | Yes |
| 273 | 1,092 | 207 | 0.44 | No |
| 274 | 1,099 | 209 | 5.18 | No |

The caller reached 1,000/s in 309 of 335 full seconds. The two
slowest seconds touched the hold range. Another 13 slow seconds
overlapped a PING of 20 ms or more. The remaining 11 were outside
both groups. Count each second once, even when two poll ranges
overlap. These observations narrow the search. They cannot apportion
time between Redis, scheduling and handover for an individual call.

##### What the interrupted POSTs tell us

A separate diagnostic kept failure phases at the exit and relay. It
verified 89,701 of 89,974 POSTs before losing an owner at 87.87 seconds.
The 271 failed authorizations and two interrupted calls all happened
before rotation. On both interrupted calls the relay recorded an
authorization failure and reset the stream. The exit reported that it
had not dispatched the request. The caller lacked this proof at the
time, so it correctly reported two uncertain outcomes. The origin
counted 89,701 receipts and no aborted or rejected requests. There
were also 55 timed-out identity checks and 55 renewal writes with
unknown outcomes. There was no complete PING series in this run.

A second diagnostic ran for all 335 seconds. It matched 23 more
interruptions to individual exit and relay failures. The caller
verified 356,786 of 356,809 POSTs. The origin accepted exactly 356,786
requests and reported no aborted or rejected bodies.

* The replacement connections opened about 268.25 and 271.20 seconds
  after the scheduled start. Both named exits rotated without recovery.
  All 234 held requests were admitted. Second 269 had just 278
  completions with a 1,204 ms p95.
* All 23 interruptions occurred in second 323, over 51 seconds after
  the last replacement connection opened. The peak PING in that
  second was 350 ms. There were no failed owner renewals.
* For each of the 23, the exit’s bridge had received the request END
  and FIN and recorded one grant confirmation. It reported
  `HTTP_STREAM_INTERRUPTED` with execution `dispatched`. The owner
  had sent all 65,536 body bytes and received reset `4004`
  (`ADAPTER_FAILURE`) without a response head or body.

Bridge dispatch starts the exit handler. A reserved POST still needs
body validation, a fresh grant check and a connection to the origin.
An origin receipt establishes that the request was accepted. A caller
success also needs the complete verified reply. The test never retries
an uncertain POST.

Three more runs recorded the handler stage for any adapter error.
None reproduced the 23 adapter failures.

* The first stopped after 26.56 seconds. A PING took 3.39 seconds.
  Of 24,574 requests, 24,334 verified and 240 failed authorization.
  Three owner renewal writes returned unknown outcomes.
* The second verified all 352,800 requests in 335 seconds. Seconds
  268 and 269 near rotation delivered 495 and 692 replies. Their peak
  PING times were 4.14 and 4.03 ms. All 239 held calls got through.
  The slowest full second was earlier, with 29 completions and a
  962 ms PING in second 101.
* The third stopped after 128.24 seconds, before rotation. It verified
  133,065 of 133,305 requests. A PING took 2.19 seconds. There were 185
  unavailable authorization results and 55 uncertain POSTs. The relay
  attributed all 55 resets to unavailable authorization. The exit
  recorded zero grant confirmations and no dispatch on those streams.
  An identity check timed out and 53 renewal writes had unknown outcomes.

In each run the origin’s accepted and locally finished counts matched
the caller’s verified count. The two stopped runs show why a healthy
rotation alone cannot guarantee throughput during an authority delay.

The PING observations can highlight a pause. They cannot tell whether
it happened inside Redis, on its connection or in the observer. Look
at tunnel handovers and application queues too.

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

Add [`--redis-probe`](http-load.md#compare-a-slow-second-with-redis) to
a timed `fleet` command to compare each full second with a separate
Redis PING and host timer. Use the same command without the flag as
a baseline. The additional observations stay on the local fixture.

We checked the packaged observer with a separate 32-exit control.
In a 13-second GET test we used `CLIENT PAUSE` on the disposable Redis
instance to pause command processing for 450 ms at 3.2 and 8.2 s. The longest
PINGs were 427 and 443 ms. The independent timer was at most 17 ms
late in those seconds. Those were the only full seconds with fewer
than 1,000 replies (643 and 667). All 15,000 calls verified. The
driver never inserts pauses on a normal run. The test used 12 calls
in flight and no added network delay.

With the new start marker and independent observer timeout we repeated
the control. All 14,934 replies verified. Only seconds 3 and 8 missed
the target, with 664 and 649 replies and peak PINGs of 453 and 448 ms.
In a separate test we paused the disposable server once for 3.5 s.
One PING took 3,509 ms and overlapped seconds 4–7. The caller saw
126, 0, 0 and 425 good replies in those seconds. It recorded no
completions in second 5 and only errors in second 6. The report kept
both seconds. Authorization was unavailable 12 times and 12 other calls
never dispatched. The origin confirmed the 11,785 successes. The test
failed as expected even though the observer finished normally.

A 5.4-second pause in a separate control started near the end of
measurement. The last PING was still waiting at the stop signal.
The final observer reported at least 3,970 ms in progress. The same
wait overlapped seconds 9–12, including three seconds with zero valid
replies. The report retained all 24 request failures and excluded
time spent waiting for the reply after the stop signal.

In an earlier experiment we measured a small request stream alongside an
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

Open the fleet table in `report.html`. If you have only the JSON,
[render it offline](http-load.md#open-saved-results-offline).
Compare each payload with the
idle baseline and the same route on a small tenant. The connection ramp
samples the loopback relay once per second plus both endpoints and
process memory twice per second. It records the peak actor queue depth,
listener pressure, refusals and registration conflicts before the first
timed request.

If the ramp fails, start with **Fleet setup** in the HTML report or
`fleet.ramp` in the JSON. The sampler keeps the highest observed session
and socket counts, maintenance queue and in-flight counts, and oldest
confirmed lease age. Totals for due work, identity checks and authority
errors cover the ramp itself. An increasing lease age with a growing
queue can precede session loss even when the listener refuses no sockets.
Compare `peakLeaseAgeMs` with the 30,000 ms lease and check
`authoritySessionClosures` before adjusting the connection rate.
A sampler failure may leave no ramp data. Missing fields in older
reports do not imply zero errors.

For a timed stage, compare these ranges under `metrics.sampled` in
`report.json`. This fixture has one relay and one mTLS admission pool.

| Field | Meaning | Limit with 20,000 exits |
| --- | --- | ---: |
| `deviceSockets` | Carriers attached to the sessions | 40,008 |
| `deviceIngressPermits` | Local authenticated admissions, including transports finishing setup or closure | 40,008 |
| `deviceIngressHighWater` | Most simultaneous local admissions since this relay started, including between samples | 40,008 |
| `deviceSocketSlots` | Live or reserved protocol slots | 60,000 |

Compare `fleet.ramp.peakIngressPermits` with `fleet.ramp.ingressHighWater`
at startup. The first is the largest sampled value. The second includes
overlaps too brief to appear in a scrape. Each subsequent stage reports
the minimum and maximum readings of this same lifetime gauge. A rise
establishes a new peak. An unchanged value may include an earlier
rotation. The test starts a fresh relay and rejects a falling or missing
peak once it appears. Older runs without this gauge cannot establish an
upper bound between samples.

For example, in a local 256-exit run every one-second sample showed
512 ingress permits. During 335 seconds of small requests the recorded
maximum rose from 512 to 520. All 256 exits rotated. Every sample still
showed 512 during the three subsequent payload checks and the maximum
stayed at 520. The caller verified all 11,008 replies. This tests the
counter on one relay. The earlier 20,000-exit runs lack that reading.

A socket range outside these limits stops the test with
`EXIT_SOCKET_BUDGET`. A failed readiness probe, a changed session
count or an uncertain owner write still gives `EXIT_NOT_READY`.
Only a deliberate recovery run permits a dip of one socket.

The slot limit follows from the three-slot bound per session. It does
not allow more than eight extra local admissions. A newly prepared
replacement can reserve a slot while another exit waits for retirement.
The old relay reported slots under `deviceSockets` alone. Its measured
peaks cannot establish the corresponding number of attached carriers.
See [connection and ownership](production-monitoring.md#connection-and-ownership)
for the different counts on multi-relay deployments.

A Linux TCP table walk can span a replacement or include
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

The HTML report shows the shared SDK worker (`processes.idleSdk`)
separately from the two CLI exits in **CPU and resident memory**.
The whole-host estimate includes that worker. Per-call estimates exclude
it because idle sessions continue consuming resources without requests.

If a session check fails, use `fleet.failedCountsPhase` to distinguish
startup from a later snapshot. `fleet.failedCounts` preserves only the
accepted numeric counters from the failed check. Missing fields are
unknown. Compare the last ready count with the observed peak on the
relay and the number of confirmed owners.

Keep `report.html` and `report.json`. A failed preparation, lost session,
missing receipt, incomplete rotation or rate shortfall is a failure. Keep
the measurements that ran and distinguish them from stages that never ran.
