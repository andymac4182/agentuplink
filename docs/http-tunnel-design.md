# Making the HTTP tunnel faster and more reliable

Start with the delay you can measure. On a long link a small call waits for
permission to start. A large reply spends most of its time moving data.
A second socket can help only if the socket or its reader is the limit.

[Compare the network waits](https://agentuplink.dev/docs/production#round-trips)
or [reproduce the timings](http-load.md#decide-where-to-optimize).
The [negotiated opening](#one-round-trip-for-a-small-request) and larger
windows preserve the [socket limit](protocol.md#testable-invariants). The target
is **1,000 successful requests/s per exit for every size**. A pass on
small reads alone does not establish that target.

## Which change belongs where?

| Observation | First change to try | How to decide |
| --- | --- | --- |
| The origin sees a small request late | Keep the relay near the authoritative Redis primary. Measure one pinned exit and a group on warm connections. | Compare time to the origin, identity, group selection, grant time and Redis round trips. |
| One tunnel round trip costs about twice that in call latency | Move the owning relay closer to the exit. Test [one-round-trip reads](#one-round-trip-for-a-small-request) if distance is unavoidable. | Change only tunnel delay. Check the slope of time to the origin and run revocation and replay tests. |
| Responses wait for the receiver to make room | Check the caller's two HTTP/2 windows, then try 512 KiB on both tunnel peers. Bound concurrent bulk calls. | Compare actual starting credit, p95 completion time and bytes/s at the same queue sizes. |
| CPU is busy and credit is available | Compare [one and two data sockets](#parallel-data-sockets) and time the shared actor. | A second socket has to beat the normal build on the complete HTTP path. Include CPU per good call and latency for a competing small request. |
| Both exits disappear together | Check relay readiness, Redis persistence latency and the common failure domain. | Lose one exit and then stall the authority separately. A stale grant must never restore availability. |

### How far away is the target?

On the [64-core AWS loopback test](production-readiness.md#end-to-end-cpu-and-timing-on-64-cores)
the slower exit reached about 522 uploads/s and 147 downloads/s.
A 4 MiB reply took 42.05 ms on average, including 38.41 ms after
headers. Even eliminating the time before headers would leave most
of the transfer. The [CPU samples](production-readiness.md#how-much-cpu-work-was-hashing)
include both AES/GCM and replay hashing. Neither share measures time
blocked on the receiver. The sample excluded CloudFront and Envoy.

For **one** exit at 1,000/s, before any overhead, the body alone needs the following capacity.

| Body | Throughput | In flight at 5 ms | At 10 ms | At 50 ms | At 200 ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 MiB upload | 8.39 Gbit/s | 5 MiB | 10 MiB | 50 MiB | 200 MiB |
| 4 MiB reply | 33.55 Gbit/s | 20 MiB | 40 MiB | 200 MiB | 800 MiB |

The extended HTTP budget allows **20 MiB per direction per exit** or
**32 MiB** with the separate pool capability. At 200 ms the latter can
return at most 160 MiB/s of credit, or 40 four-MiB replies/s, even with
a perfect network and no overhead. More sockets sharing that budget
would still face the same ceiling.
[Stream slots are a second limit](http-load.md#account-for-tunnel-latency).
At 200 ms, 1,000/s needs at least 400 ordinary calls or 200 eligible
one-round-trip reads in progress. A 256-stream exit has some headroom
for those reads. Measure the actual tunnel RTT from the laptop or server,
including CloudFront, and add origin, caller, Redis and processing time.

## Where the request waits today

The exit has already opened the control and data WebSockets through
CloudFront or directly. The caller connects to the relay. In this
example both exit sessions belong to the same relay.

```mermaid
sequenceDiagram
    participant C as Caller
    participant R as Relay
    participant K as Redis primary
    participant E as Selected exit
    participant S as Configured service
    C->>R: HTTP and bearer, service ID and group or exit ID
    R->>R: Verify signature, claims and scopes
    alt Group with two eligible local exits
        R->>K: Resolve caller, list service members, check grants then owners
        K-->>R: Fresh caller and candidate snapshots
        R->>R: Check readiness and reserve one exit
        R->>K: Recheck exact service and grant
    else Pinned exit
        R->>K: Resolve caller and read exact indexed device, service and grant
    end
    K-->>R: Exact service and grant

    alt Warm bodyless proxy read on the owner with a valid offer
        R->>E: OPEN on control naming a slot in an earlier OPENED
        par Independent sockets and fresh decision
            R->>E: Bounded request on data
        and Authorization
            R->>K: Check grant, owner and exit credential
            R->>E: Confirm this exact OPEN on control
        and Admission
            E->>R: OPENED with a new offer
        end
    else Ordinary opening
        R->>E: OPEN on control
        E->>R: OPENED and fresh challenge
        R->>K: Check grant, owner and exit credential
        R->>E: Confirm on control, send request on data
    end
    E->>E: Check grant, owner deadline and local policy
    E->>S: Forward HTTP request
    S-->>E: HTTP reply
    E-->>R: Ordered data and flow control
    R-->>C: HTTP reply
```

The two sockets can deliver messages in either order. The exit holds
input until authority is confirmed. The relay consumes the caller
bearer. A separate [workload credential](http-proxy.md#selectors-headers-and-paths)
can reach the configured service only when explicitly enabled.

On one relay, the [ordinary two-exit route](production-readiness.md#catalog-work-on-the-http-path)
needs three sequential Redis calls and two tunnel round trips. Pinning
an exit needs two Redis calls. With Redis 2 ms away and the tunnel at
50 ms, the network waits alone cost about 106 ms for the group or 104 ms
pinned. The group can choose a healthy sibling for the next call.

## Which Redis data can the relay cache?

The relay remembers the identifiers of fixed read-only scripts. Redis
stores their executable code. Both still read current records on every
request. If Redis loses the script, the relay can send the same source
and inputs once, within the same deadline. If Redis becomes unavailable
the relay cannot admit a new call on a previous answer.

We also tested a **one-second in-memory hint**. It kept up to 1,024
previously resolved pairs of tenant and principal IDs per catalog. A
hit helped construct the expected Redis keys. Redis still checked the
current caller, including the full set of active memberships. If the
result differed it returned only the current identity.

The fresh lookup can do the same work on the first request. Inside
one script, Redis resolves the caller and uses that result to construct
the selection keys. A warm hint needs the same number of calls and a
miss adds one. [Compare the measurements](production-readiness.md#does-caching-the-caller-help).

### Which groups use the combined read?

A [tenant, service and group index](exit-fleets.md#how-redis-narrows-a-group-lookup)
narrows the lookup to the actual group even when thousands of other exits
offer the same service. Pinned requests still use the device ID directly.

One or two visible registrations must match the standard service
metadata, including the requested group and workload credential policy.
The script checks permission before reading presence. An unusual
registration or a larger set returns the full list for ordinary checks.
The relay still checks the profiles and denies missing permissions.
A peer route requires a fresh signed binding to the owner.

This arrangement leaves queue pressure, scheduled freezes and permit
reservation with the relay. It rechecks the selected service after
reservation. The exit still challenges every stream. A grant revoked
between calls cannot be recovered by presenting the same bearer.

## One round trip for a small request

Enable [opening reservations](http-forwarding.md#long-distance-http-profiles)
on the owner to negotiate `http-open-v1`. The first eligible request uses the
ordinary challenge. A later owner-local proxy request can use the earlier
`OPENED` as the seed for a fresh challenge. The relay overlaps the Redis
check and the two sockets. It still waits for a real response from the
service. The exit waits for its own admission and a matching confirmation
before it can use the request.

1. The exit offers an unpredictable `OPENED` identifier for the next
   512 higher stream IDs in the same session and data generation.
   Each stream ID consumes one slot once. The owner can select the
   latest offer for 500 ms after receipt. The exit limits its life to
   two seconds from creation, including both network flights.
2. For an eligible request the owner consumes a reservation and
   performs the same authoritative grant, current owner and device
   credential check. Bind the answer to the tenant, principal, owner,
   session, epoch, stream, service, operation, grant revision and permission
   digest. Keep the original read start and remaining lifetime.
3. Keep HTTP bytes on the data socket. Before `OPENED` the relay can
   queue up to 16 KiB in six DATA frames, leaving two positions for
   FIN and RESET. A matched 256-stream pair allows up to 84 KiB in
   ten DATA frames for a declared small POST, plus the two terminal
   slots. The exit charges out-of-order input against its
   queue budget. It checks the exact offer when OPEN arrives and drops
   unclaimed input at expiry.
4. The exit consumes the reservation once, journals the opening and checks
   the exact context, local policy, owner lease and authorization deadline
   before dispatch. Bound the deadline from reservation creation on the
   exit, including elapsed queue and network time. Recheck after waits and
   keep ordinary challenges for refresh. A duplicate cannot dispatch again.
5. Retire unused reservations on freeze, reconnect or owner change.
   Use ordinary admission when the feature is absent or no reservation is ready.
   After a send with an uncertain result, never retry on another stream
   or sibling. A transport ACK cannot confirm a service side effect.

The ordinary reservation covers a GET or HEAD whose input has ended.
The matched `small-256` profile can also carry a declared proxy POST
up to 64 KiB. The exit checks the complete body against the declared
length before dispatch. Larger uploads, unknown-length input, a private
HTTP/3 hop, an old peer or an expired offer use ordinary opening.
A head that exceeds the early allowance waits for `OPENED` to send the rest. Compare the
[ordinary measurements](production-readiness.md#how-many-round-trips-does-a-small-reply-need)
with a [200 ms local test](http-load.md#test-a-distant-exit-at-200-ms).
Check the count of early DATA and reconcile every origin receipt. A
reservation alone cannot prove a one-round-trip response.

## When the exit can take more work

A completed HTTP reply can outlive the caller in two places. The owner
holds stream state until it can queue a final `STREAM_FORGET`. The
exit checks that proof against its data socket before freeing the
corresponding OPEN journal entry. On a long path, new control messages
can arrive while hundreds of those checks are pending.

On a matching `small-256` session, the exit [batches capacity
notices](protocol.md#http-exit-capacity-feedback) for the owner. The
owner holds only the retired stream IDs and admits work while the sum
of retained streams and unconfirmed IDs is below 512. This overlaps
cleanup with later traffic. It adds no new socket or round trip to the
response. Only a full table makes a caller wait for releases.

The relay's last data ACK can wait behind request bodies. Peers that
also negotiate [HTTP terminal acknowledgements](protocol.md#final-http-response-acknowledgement)
can include a copy in the control proof for a clean HTTP close. The
exit matches the generation, operation, FIN sequence and byte count
against its own records. The ordinary ACK still travels on data.
The response can leave replay earlier, but the exit waits for every
writer barrier before reporting the slot free. Neither message is a
receipt from the service.

## Parallel data sockets

An isolated experiment keeps one control session and one stream owner.
It compares the ordinary one-data-socket path with a private prototype
using the same scheduler for one or two data sockets. Both sockets authenticate independently. A fresh single-use
attachment ticket binds the additional connection to the same authenticated
identity and live primary. Each stream stays on one socket in both directions.
The session shares credit, queue charges and replay limits. A writer barrier
waits for every participating writer.

The [64-core Graviton transport test](production-readiness.md#one-verifier-per-data-socket-on-graviton)
measured 5,847 MiB/s receiving on eight sockets with one verifier each.
One verifier shared by all eight reached 1,186 MiB/s. If we revisit
parallel data sockets, keep per-stream ordering and distribute receipt
verification too. Test busy exits separately from the cost of keeping
extra sockets open on thousands of idle exits.

The [standalone comparison](production-readiness.md#linux-transport-measurements)
suggested testing a second socket. We then included the caller, relay actor,
Redis, authenticated exit and origin on a 10-core M1 Pro. The full HTTP
experiment verified 1,552,942 calls in 288 short stages. It used a local
development build before the later fleet changes. The private prototype
has no release flag. Neither experiment tested replacement or recovery
with two data sockets.

The table gives median successful calls/s over six rounds, one for each
order of the three builds. Each row used 512 KiB of tunnel credit, three
HTTP/2 generators and 5 MiB of caller credit. In pair rows the rate is
the slower exit. The last column is the p95 for the entire workload.
Results include host contention. A 13–16 second stage cannot demonstrate
sustained capacity through rotation.

| Route | Concurrent calls | Payload | Ordinary | Prototype with 1 | Prototype with 2 | p95 ms, ordinary → 2 |
| --- | ---: | --- | ---: | ---: | ---: | ---: |
| Exit A | 12 | 1 MiB upload | 536 | 565 | 700 | 31.4 → 25.7 |
| Exit A | 12 | 4 MiB reply | 158 | 165 | 198 | 102.5 → 88.0 |
| Exit A | 24 | 1 MiB upload | 550 | 596 | 711 | 58.7 → 54.2 |
| Exit A | 24 | 4 MiB reply | 158 | 178 | 212 | 195.5 → 186.6 |
| Exit A, +10 ms tunnel RTT | 12 | 1 MiB upload | 226 | 234 | 240 | 62.9 → 62.1 |
| Exit A, +10 ms tunnel RTT | 12 | 4 MiB reply | 82 | 85 | 92 | 172.9 → 162.8 |
| Pair | 12 | 1 MiB upload | 331 | 287 | 296 | 31.1 → 35.6 |
| Pair | 12 | 4 MiB reply | 97 | 94 | 99 | 100.4 → 110.7 |

At the default 128 KiB and 720 offered small calls/s, both the ordinary
path and the two-socket adapter delivered about 718/s. With two sockets,
p95 rose from 1.87 to 2.25 ms and median paired CPU cost per call rose
5.8% across the test processes. A second data socket also adds one
persistent connection per idle exit, or 20,000 more connections for a
20,000-exit fleet. Keep one data socket by default.

We also timed small requests competing with bulk work. In 72 trials on
one exit we verified 56,934 small calls, 64,850 downloads and 201,124
uploads. With 512 KiB of tunnel credit, the bulk caller ran for 14 seconds
at 12 requests in flight. A separate caller offered 100 small requests/s
for eight seconds with up to four in flight. Receipts confirmed overlap.
Bulk rates cover all 14 seconds. Each cell shows the ordinary build
followed by the two-data-socket prototype, using medians over six rounds.

| Bulk work | Extra tunnel RTT | Small request p95 (ms) | Bulk requests/s |
| --- | ---: | ---: | ---: |
| 4 MiB reply | 0 ms | 19.99 → 23.26 | 164.60 → 189.01 |
| 4 MiB reply | 10 ms | 36.39 → 32.65 | 82.10 → 97.54 |
| 1 MiB upload | 0 ms | 17.04 → 20.49 | 552.65 → 637.51 |
| 1 MiB upload | 10 ms | 29.66 → 26.95 | 235.75 → 258.74 |

Bulk throughput improved in these four comparisons. Small calls waited
longer in both cases without added delay. With an extra 10 ms and
concurrent downloads the one-socket test adapter itself achieved a
30.48 ms small-request p95, faster than the two-socket adapter. An
earlier trial on that one-socket adapter failed a request check without
recording the cause. We repeated the affected set in full. These numbers
cover the completed sets and predate the change to the synthetic origin.

**Shipping this would change the socket contract.** A production version
would need a negotiated socket count, a physical identity per connection,
individual liveness checks, admission limits and a defined bound during
replacement. Keep the current control plus one data socket for existing
peers. Fence every stream and direction before draining a replacement,
including both writers and retained replay. On loss, freeze affected work,
prove the retained range and recover only sequenced data. If proof is
unavailable, close with the known outcome or report uncertainty. Never
reissue the HTTP operation.

## What to test after socket throughput

* **Shorten the feedback path.** Estimate the bytes needed from measured
  consumption and round-trip time. Grow credit only against explicit
  per-stream, per-exit, tenant and process reservations. Charge replay,
  queued output and unread data. Stop growth under pressure and reserve
  room for short requests. Already granted credit cannot be withdrawn
  from a sender with data in flight.
* **Separate independent work.** If the single owner task saturates, first
  shard by session. Keep admission, fairness and authority fencing shared.
  For one hot exit, partition stream work only after measuring the cost
  of handoffs and aggregating barriers. Preserve one sequence owner per
  direction. [Extra worker queues](production-readiness.md#ordered-workers-on-the-full-http-path)
  previously showed modest gains at a CPU cost.
* **Test a common outage.** Put the two exits and their origins in distinct
  failure domains. Keep the writable Redis primary close and monitor its
  [persistence stalls](production-readiness.md#what-if-both-exit-sessions-disappear).
  Extra Redis connections cannot isolate a stalled primary. Keep fresh
  checks, lease expiry, revocation and explicit failure outcomes.

## Release criteria

Run the [pinned and group capacity tests](http-load.md#check-1000-successful-requests-per-second-per-exit)
for all sizes. Include simultaneous small and large calls, rotation, loss of
a data connection and loss of an exit. Repeat on the intended network.
Compare full-body success, origin receipts, p95 and p99, CPU per success,
peak memory, queue refusals, recovery time and the slowest exit.
Treat any content mismatch or unexplained duplicate as a release blocker. Disable new
negotiation on new sessions to roll back, then drain old sessions with
their original limits. Never change active stream limits in place.
