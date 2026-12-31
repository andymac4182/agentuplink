# Production monitoring for a self-hosted relay

This is the operator-facing monitoring bundle for the relay in this checkout.
It covers the private relay `/metrics` surface and the failure modes that can
be derived from the metrics the relay actually renders. It does not claim a
live deployment, a hosted Prometheus, or a CloudFront/Redis/Envoy check.

The bundle is deliberately small:

| File | Purpose |
| --- | --- |
| [`deploy/monitoring/prometheus.yml`](../deploy/monitoring/prometheus.yml) | Prometheus scrape job and rule-file wiring |
| [`deploy/monitoring/agent-uplink-relays.example.yml`](../deploy/monitoring/agent-uplink-relays.example.yml) | Safe loopback-only target inventory example |
| [`deploy/monitoring/alerts.yml`](../deploy/monitoring/alerts.yml) | Relay availability, ownership, connection, pressure and rotation alerts |
| [`deploy/monitoring/validate.py`](../deploy/monitoring/validate.py) | Offline contract checks against the checked-out metric implementation |
| [`deploy/monitoring/test-alerts.yml`](../deploy/monitoring/test-alerts.yml) | Synthetic Prometheus samples for failure and recovery tests |

## Scope and safety

The relay's metrics listener is opt-in, plain HTTP and unauthenticated. Bind
`metrics_bind` only to loopback or a private address reachable by the scraper,
and enforce that boundary with the host firewall or private network policy.
The public consumer and device listeners do not serve `/metrics`. Do not put
the metrics listener behind a public DNS name, CloudFront distribution, or
public load balancer.

Every `tunnel_relay_` series is an aggregate count, gauge or byte total. The
relay's closed label vocabulary contains only fixed words such as `listener`,
`phase`, `route`, `stage`, `reason`, `outcome`, `cause` and `class`, plus the
build `version`. It does not render tenant, device, session, connection,
stream, request, subject, issuer, token, URL, endpoint, path or payload data.
Keep that property when adding dashboards or relabeling rules.

This bundle targets a standalone `tunnel-relay` process. An embedded relay
does not open `metrics_bind`; its host must call `relay.metrics()` and serve
the same text on a private, operator-authenticated route before using the
same alert expressions.

## Quick start

### Enable the private relay listener

Add the top-level setting to the relay configuration, using a loopback address
when Prometheus runs on the same host:

```toml
metrics_bind = "127.0.0.1:9464"
```

For a remote scraper, use a private address and restrict its inbound access to
the Prometheus host or network. The listener has no credential of its own.
Run the relay's configuration check before restarting it:

```sh
tunnel-relay check-serve-config --config /path/to/relay.toml
```

The relay prints the bound metrics address at startup. A scrape is a single
`GET /metrics`; other paths are not part of the contract. Keep the listener
reachable only by the scraper.

### Install the Prometheus files

Install the checked-in `prometheus.yml` and `alerts.yml` at the paths used by
the Prometheus service. Copy the target example to the target path, then
replace the loopback example with one private `host:port` target per relay.
The example assumes one dedicated relay with two exit nodes. Remove its
`exit_pool: pair` label if that expectation does not apply. Merge these
settings with any existing scrape jobs and rules before installation.

```sh
cp deploy/monitoring/prometheus.yml /etc/prometheus/prometheus.yml
cp deploy/monitoring/alerts.yml /etc/prometheus/agent-uplink-alerts.yml
cp deploy/monitoring/agent-uplink-relays.example.yml /etc/prometheus/agent-uplink-relays.yml
```

The target file is Prometheus file-based service discovery. It can be updated
by the deployment system without changing the rule file. Keep the desired
relay inventory under change control: Prometheus can alert when all targets
for this job disappear and when a configured target is down, but it cannot
infer a target that an operator silently removed from the inventory.

Check the bundle offline before installing it:

```sh
python3 -I -B deploy/monitoring/validate.py
promtool test rules deploy/monitoring/test-alerts.yml
```

If `promtool` is installed, also run its parser against the installed files:

```sh
promtool check config /etc/prometheus/prometheus.yml
promtool check rules /etc/prometheus/agent-uplink-alerts.yml
```

The repository validation is deterministic and does not contact a relay,
Redis, CloudFront, Envoy, or Prometheus. It checks every alert metric against
`crates/tunnel-relay-engine/src/metrics.rs` and the product families in
`crates/tunnel-relay/src/extension.rs`, rejects unknown selector labels, and
requires the availability/ownership/pressure coverage described below.

### Scrape and alert delivery

Configure Prometheus to reload the configuration using the service's normal
local procedure, then configure Alertmanager or the platform alert receiver
separately. The rule file does not contain a receiver URL or private endpoint.
Alert delivery itself needs an owner, a paging policy and a test notification;
none of those can be proven by an offline rule check.

The `job="agent-uplink-relay"` label is assigned by Prometheus. `instance` is
the configured target address. The optional `exit_pool` label is set in the
scraper's target inventory. The relay emits only its fixed metric labels.

## What the included alerts mean

The `for` durations are conservative starting points, not product SLOs. Tune
them against the deployment's measured reconnect, Redis and rotation budgets,
while retaining a separate alert for the underlying symptom.

### Availability and readiness

- `AgentUplinkRelayTargetMissing` fires when the job has no `up` series. Check
  the target inventory and Prometheus service discovery first.
- `AgentUplinkRelayScrapeDown` fires for a configured target that Prometheus
  cannot scrape. Check private routing, the metrics bind address, process
  state and the local firewall before touching tunnel state.
- `AgentUplinkRelayNotReady` fires when Prometheus can scrape but the relay's
  `tunnel_relay_ready` is zero. The relay's `/readyz` response and its JSON
  startup/readiness log explain the current boundary.
- `AgentUplinkMembershipNotReady` is cluster-only and identifies the fixed
  `state` series selected by `tunnel_relay_membership_readiness`.
- `AgentUplinkAuthorityNotReady` is for the single-relay authority profile;
  cluster relays do not expose that metric. `tunnel_relay_authority_ready`
  and its fixed-class failure counter are signals, not a replacement for
  Redis monitoring.
- `AgentUplinkNodeFenced` means another process holds this node's boot fence.
  Treat it as an ownership incident: find the duplicate or newer process and
  preserve the fence. Never delete owner keys or reset Redis state to silence
  this alert.
- `AgentUplinkClockOffsetUnready` means the signed clock-offset check is not
  within its readiness bound. Check host time synchronization and Redis
  reachability; the only potentially negative metric is
  `tunnel_relay_clock_offset_milliseconds`.
- `AgentUplinkPeerRouteUnavailable` fires when a required cluster peer is
  neither reachable nor explicitly excused. An excused route is not routable;
  inspect membership, private HTTP/3 reachability, peer mTLS identities and
  Redis liveness before changing the inventory.
- `AgentUplinkPeerFaults` is a warning for peer dispatch faults. Inspect the
  raw `stage` and `cause` series and relay logs for the bounded phase, without
  copying identifiers or request bodies into labels.

### Connection and ownership

- `AgentUplinkExitPoolBelowTwo` checks the session count only on a dedicated
  target labelled `exit_pool: pair`. It detects loss of a whole exit node
  even if the survivor still has both sockets. The count is relay-wide. It
  cannot establish which tenant or service is reachable. Check an authorized
  read against the group and against each member separately.

- `AgentUplinkDeviceSocketPairDegraded` uses the documented steady state of
  two device sockets per live session. A rotation may briefly use a bounded
  third socket, so the five-minute hold avoids paging on normal handover. A
  sustained value below two sockets per session indicates reconnect, listener,
  certificate or owner trouble. For a rotation, compare the following
  gauges on the same relay.

  | Gauge | What it counts |
  | --- | --- |
  | `tunnel_relay_device_sockets` | Control plus active and candidate data carriers attached to sessions the relay owns. |
  | `tunnel_relay_device_socket_slots` | Live or reserved protocol slots for those sessions. A pending replacement can count before it connects. The old slot can count after commit until retirement finishes. |
  | `tunnel_relay_device_ingress_permits_in_use` | Local authenticated admissions across device listeners and authentication profiles. mTLS holds a permit from reservation through transport teardown. An in-protocol proof takes one after verification. |
  | `tunnel_relay_device_ingress_permits_high_water` | Highest simultaneous admissions on this relay handle. The relay updates this on each admission, so even very brief overlaps count. Creating a fresh handle resets it. |

  In a cluster, a forwarded socket occupies an ingress permit on the
  receiving relay and a carrier on the owner. These gauges measure different
  stages. None is a kernel TCP count. Use the current gauge to diagnose
  sustained pressure. The maximum includes earlier peaks and cannot tell
  you when one occurred. Peaks on different relays may happen at different
  times, so summing them can overstate simultaneous use. On older builds with
  no slot gauge, `tunnel_relay_device_sockets` reported the protocol slot count.
- `AgentUplinkOwnerWriteUnknown` is critical. A lease write may have reached
  Redis with an unknown client outcome. Treat affected operations as
  ambiguous; do not blindly retry a write or reset the owner record. Follow
  the recovery procedure and reconcile the authoritative catalog.
- `AgentUplinkControlRegistrationConflicts` counts `owner_busy` registration
  refusals. Correlate it with node fencing, device reconnects and relay
  restarts. It is not evidence that a user should receive a second device
  identity.

### Pressure and capacity

- `AgentUplinkListenerPressure` is per fixed `listener` label (`consumer` or
  `device`). `AgentUplinkListenerCapacityRefusals` counts `503
  CONNECTION_LIMIT` responses. Correlate both with the listener handoff and
  recycle counters before raising a limit.
- `AgentUplinkActorQueueNearCapacity` watches the single bounded relay actor
  at 80 percent of its exposed `actor_queue_capacity`. This is an overload
  signal, not a reason to make the queue unbounded.
- `AgentUplinkConsumerWriteTimeouts` indicates public response writes that
  timed out. Check caller/network behavior and host pressure; it does not
  identify a request body.
- `AgentUplinkReplayBufferRetained` warns when replay bytes remain nonzero for
  ten minutes. Inspect rotation/recovery state before restarting a relay, since
  a restart discards process-local session state.

The raw `tunnel_relay_consumer_refusals_total{route,stage}` counter is useful
for a dashboard but is intentionally not a generic page: invalid credentials,
missing grants and expired authorization can be expected traffic. Alert only
on targeted server-side or capacity symptoms, and keep the route/stage labels
as the relay exposes them.

### Public addresses

`tunnel_relay_public_edge_total{outcome}` counts what the relay did in a
service's place. `device_offline`, `service_unreachable`, `device_timeout` and
`busy` are answers visitors got, by the `agent-uplink-error` they carried.
`client_stalled` counts clients that lost their place to another while the
service waited for them; many of them mean a device whose places are all taken.
`place_taken_back` counts places that went to an app with a
[ticket](sealed-crowds.md) for the same reason. More than a few mean a crowd.
`sent_again` is no failure: the service had closed the connection without an
answer, and the relay repeated a request that is safe to repeat. A rise in
`service_unreachable` with devices connected points at the service behind them.

`tunnel_relay_late_resets_total` counts RESETs the relay acknowledged for a
stream it had already ended. Only an exit node from before task row T3C-40
sends them, so a rise means a device still runs one and should be updated. It
is no failure: the device keeps its connection. See
[protocol.md](protocol.md#a-reset-for-a-reclaimed-stream).

### Health from outside

Check `https://relay.<domain>/health` from another network, and alert when it
is not 200 for a minute. The 503 names the reason; see
[Is the relay well?](public-services.md#is-the-relay-well). A relay whose Redis
restarted and was refused stays in that state until an operator acts, so this
alert is the only sign that people outside cannot get in.

### Sign-in and joining

`tunnel_relay_public_refusals_total{step,reason}` counts each refused step of
`sign_in` and `join`. Many of them are ordinary, such as `said_no`, `ended` and
`credential`. Look at these when they rise:

| `reason` | Look at |
| --- | --- |
| `unavailable` | Redis and the identity provider; the log has the cause |
| `not_let_in` | The tenant's list of who may sign in; the log names the account |
| `unknown_app` | An app whose address the tenant does not allow |
| `no_address` | Names in use, and `max_tunnels_per_user` |
| `replaced` | Two machines with one connector token |
| `too_many` | One client that tries again and again |

A log line `public: refused` with `tenant`, `step`, `reason` and `status` goes
with each, at most ten a second. It names no person and no address.

### Encrypted phone alerts

With T3 Connect, `tunnel_relay_t3_connect_sealed_push_total{outcome}` counts
the alerts that machines asked to have passed on. A rising
`gateway_unavailable` means that phones get none: the log names the gateway and
says why. `gateway_rate_limited` is the gateway's own limit and `rate_limited`
this relay's. `address_gone` is ordinary, from phones that signed out.
`tunnel_relay_t3_connect_push_gateway_milliseconds` times the calls.

### Rotation and replay

- `AgentUplinkRotationStalled` watches the fixed non-active phases
  `preparing`, `quiescing`, `draining`, `committing`, `retiring`, `aborting`
  and `recovering`. A normal rotation should leave the phase; do not force a
  socket replacement while its drain or application fence is unresolved.
- `AgentUplinkRotationFreezeHold` means an OPEN remains held across a freeze.
  `AgentUplinkRotationFreezeRefusals` distinguishes `after_bound` and
  `hold_full`; `revocation` is a separate authorization outcome and is not a
  pressure diagnosis.
- The hold integrity check is:

  ```text
  held_total = current
             + released_total{outcome=commit,abort,recovery,session_loss}
             + refused_total{reason=after_bound,revocation}
             + cancelled_total
  ```

  A mismatch is a relay defect worth recording, not a dashboard formatting
  issue. The hold's `released_with_deferred_writes_total` is a useful
  correlation signal for delayed application writes.

## HTTP proxy, CloudFront and exit groups

The self-hosted HTTP proxy uses the relay's `http-forward` route. The included
HTTP-forward alerts cover authorization-unavailable failures and
rotation-freeze refusals using the real selectors:

```promql
tunnel_relay_consumer_refusals_total{route="http-forward",stage="grant"}
tunnel_relay_consumer_refusals_total{route="http-forward",stage="identity_lookup_unavailable"}
tunnel_relay_consumer_refusals_total{route="http-forward",stage="verifier_configuration"}
tunnel_relay_consumer_refusals_total{route="http-forward",stage="rotation_freeze"}
```

Check the change in `identity_lookup_unavailable` when many requests
stop before dispatch. The relay could not finish an authoritative
lookup. On a single relay, this may include reading exit candidates
or the pinned service and its grant with the caller's identity.
The `identity` refusal counts unknown callers separately.
A configured caller provider can also report `verifier_unavailable`.
Check its health and local socket permissions. A rise in
`verification_capacity` means the in-flight limit or verification deadline
was reached. Check provider latency before raising either limit.
`trusted_context_missing` means a host handoff was required but absent.
`identity_kind` means a route policy rejected the caller or upgrade.
The standard OIDC stages remain `bearer`, `token`, `algorithm`, `kid`,
`claims`, `identity` and `scope`. Never add credentials or caller claims
to metric labels.
A later grant failure can also return `AUTHORIZATION_UNAVAILABLE`.
Compare [the timed Redis interruption](production-readiness.md#when-authorization-stalls)
with the corresponding [local load counters](http-load.md#read-the-evidence).

The owner counts the first matching refusal of each pending HTTP OPEN
separately. Check the five-minute change across the relays that own exits.

```promql
sum by (reason) (increase(tunnel_relay_http_open_refusals_total[5m]))
```

| Reason | What to check |
| --- | --- |
| `authorization_window_expired` | Look at delay in both directions, queued OPENs, host suspension and wall clock corrections. The count alone cannot identify the cause. |
| `stream_limit` | Compare concurrent requests with the exit's active and retained streams. |
| `admission_full` | Check the exit's bounded OPEN queue and how fast it can process offers. |
| `retention_full` | Check progress of the exit's retained OPENs and idempotency records. |
| `other` | Check the exit's export policy, shutdown state and protocol compatibility. Unrecognized code and reason pairs also land here. |

The labels are fixed. The owner excludes stale, unmatched and duplicate
messages and refusals for other protocols. The counters represent OPEN
decisions across all exits on that owner. A caller may already have
disconnected. Keep caller errors, refusals and origin receipts separate.
In particular, the totals cannot decide whether to retry an interrupted
write.

`grant` refusals are normally authorization policy and should be investigated
with the catalog and caller identity, not turned into a generic outage page.
The relay does not expose per-service, per-exit-node or per-group labels;
never add those identifiers to a relabeling rule. Use the aggregate
`device_sessions`, `device_sockets`, `application_dispatches_total`, peer
faults, refusal and write-timeout series, plus payload-free logs.

For calls to exits owned by this relay, use the following query to see
mean milliseconds per stage over five minutes. It omits idle targets.

```promql
rate(tunnel_relay_http_proxy_local_stage_microseconds_total[5m])
  / ignoring(stage) group_left
    (rate(tunnel_relay_http_proxy_local_heads_total[5m]) > 0)
  / 1000
```

The six `stage` values are `identity` (caller authentication and any
combined catalog read), `selection` (choosing a member), `grant`
(resolving the exact service and checking permission), `admission`
(preparation and owner lookup), `open` (stream registration) and
`head` (waiting for response headers). Compare **identity + selection
+ grant** across releases. A local relay can now read group candidates
or a pinned device and its grant during identity resolution. The group
still reads the selected service after reserving a slot. A lower
selection or grant time alone can mean the work moved.

A long `head` can include an upload and time in Envoy or the origin. Only exchanges with an origin
response head count, including application errors. Check refusals and
timeouts separately. To measure a download after headers, use the
[local caller and origin timing test](http-load.md#follow-a-call-from-the-generator-to-the-origin-and-back).

### Calls that wait for a full relay

A call that finds `max_pending_operations` used up [waits up to 2
seconds](http-proxy.md#when-the-relay-itself-is-full). It adds one to one
outcome of `tunnel_relay_call_wait_total` when that wait ends:

| Outcome | What it means | What to do |
| --- | --- | --- |
| `admitted` | It got a place. | Nothing for short bursts. If the count keeps rising, raise `max_pending_operations`. |
| `timed_out` | No place came free within 2 seconds. | Check Redis and the exits first: calls that wait for them hold the places. |
| `line_full` | Calls that go first filled the line, or `max_waiting_calls` is 0. | As above. One caller can fill the line, and then loses its own newest calls. |
| `caller_left` | The caller disconnected first. | Check the caller's timeout. |

`tunnel_relay_call_wait_current` is the number of calls waiting now.

### Calls that wait for a full exit

A proxy call to a full exit [waits briefly](http-proxy.md#when-an-exit-is-full).
Each such call adds one to one outcome when its wait ends:

```promql
sum by (outcome) (increase(tunnel_relay_exit_wait_total[5m]))
```

| Outcome | What it means | What to do |
| --- | --- | --- |
| `admitted` | It got a slot, its grant still held, and the exit's owner took the call. | Nothing, unless the wait is long. |
| `timed_out` | No slot on the exit came free in time. | Add an exit, or raise `exit_wait_ms` for short bursts. |
| `relay_full` | It got a slot, but the relay ran as many calls as it may until the wait ended. | Raise `max_pending_operations`, or lower `new_call_reserve`. Another exit does not help. |
| `exit_not_ready` | It got a slot, but the exit was replacing or recovering its data connection and took no new call until the wait ended. | Check the [rotation and recovery counters](#rotation-and-replay) and the link to the exit. Another exit in the group helps. |
| `exit_queue_full`, `tenant_queue_full`, `relay_queue_full` | That limit was reached, so the relay refused the call at once. | Add an exit, or raise `max_waiting_per_exit`. All three limits follow it. |
| `caller_left` | The caller disconnected first. | Check the caller's timeout. |
| `access_withdrawn` | The grant, service or token stopped being valid. | Usually policy. Check the catalog. |
| `waiting_off` | This relay does not let calls wait. | Set `max_waiting_per_exit` and `exit_wait_ms` above zero to turn it on. |
| `unavailable` | The exits went away, the owner refused or did not answer the call, or the relay could not check it. | Check exit connections and relay readiness. |

A wait ends when the exit's owner answers the call. A call that names an exit
which has just disconnected counts as `unavailable` and gets
`503 DEVICE_OFFLINE`. An `admitted` call can still fail afterwards, for example
because the exit refuses it. A call whose own headers the relay refuses after
the wait also counts as `admitted`.

`tunnel_relay_exit_wait_current` is the number of calls waiting now. The
histogram `tunnel_relay_exit_wait_milliseconds` holds the time of every call
that waited, until the owner's answer. It leaves out calls refused at once. A
call that ran out of time counts as its configured wait, so with the default limits it falls in the
`1000` or `2000` bucket.

```promql
histogram_quantile(0.99,
  sum by (le) (rate(tunnel_relay_exit_wait_milliseconds_bucket[5m])))
```

Each refusal also writes a log line with `phase="exit_wait_ended"`, the outcome
and the tenant and exit ids. The relay limits these lines for each outcome and
adds the number it left out.

### Replacement connections that were warmed

Before a rotation the owner can [warm the new data connection](protocol.md#control-messages).
These counters say how that went on this relay:

| Series | Labels |
| --- | --- |
| `tunnel_relay_warm_candidates_started_total` | None |
| `tunnel_relay_warm_candidates_ended_total` | `outcome`: `both_done`, `bound_expired` (time ran out and the rotation went on), `ended_early` |
| `tunnel_relay_warm_candidates_skipped_total` | `reason`: `not_negotiated`, `forwarded`, `carrier`, `sample`, `quiet`, `time`, `permits`, `control_queue` |
| `tunnel_relay_warm_candidates_slow_ramps_total` | None |
| `tunnel_relay_warm_candidates_filler_bytes_total` | `direction`: `sent`, `received` |

`quiet` is normal, because a session with little traffic needs no warming.
Frequent `permits` skips mean that many busy sessions rotate at the same time.

### How TCP device sockets started

These series exist only on a relay with
[`device_tcp_slow_start = "until-loss"`](long-distance-links.md#keep-a-cold-connection-ramping-up).
They cover sockets on its device listener:

| Series | Labels |
| --- | --- |
| `tunnel_relay_tcp_start_total` | `result`: `reno`, or why the socket was left alone: `short_rtt` (under 50 ms), `not_cubic`, `finite_ssthresh` (slow start had ended), `no_rtt`, `unsupported`, `lookup_failed`, `set_failed` |
| `tunnel_relay_tcp_start_handover_total` | `reason` for the return to CUBIC: `loss`, `loss_slow` (not repaired after 5 s), `sample_failed` (three failed lookups), `stale` (15 s without a good lookup) |
| `tunnel_relay_tcp_start_undo_total` | None. Losses that the kernel took back. It reads low, because most are over before the next check |
| `tunnel_relay_tcp_start_active` | None. A gauge: sockets on Reno now |
| `tunnel_relay_tcp_start_lookup_failed_total` | None |
| `tunnel_relay_tcp_start_set_failed_total` | None. If a return to CUBIC fails, the relay logs a warning and changes no more sockets until it restarts |

If every socket is `unsupported`, the system cannot do it, and the relay's
startup warning says why. If every socket is `short_rtt`, the link is not long,
or a proxy near the relay ends the connection.

### How long a rotation holds writes

From `ROTATE_QUIESCE` until the exit's `ROTATE_COMMITTED` the owner sends no
request data. These counters add up the time of each part, over all exits:

| Series | Labels |
| --- | --- |
| `tunnel_relay_rotation_freeze_ms_total` | `part` |
| `tunnel_relay_rotation_freeze_parts_total` | `part`: how many rotations are in the sum |

| `part` | From | To |
| --- | --- | --- |
| `fence` | `ROTATE_QUIESCE` queued | Both sides have said where they stopped |
| `drain` | Then | `ROTATE_COMMIT` queued |
| `commit` | Then | `ROTATE_COMMITTED` received |
| `first_reply` | Then | The first reply data on the new connection |

The average for each part:

```promql
sum by (part) (rate(tunnel_relay_rotation_freeze_ms_total[15m]))
/
sum by (part) (rate(tunnel_relay_rotation_freeze_parts_total[15m]))
```

A rotation is added when its event is written, up to about 2 seconds after it
completes. One that was aborted or lost adds only the parts it finished, so a
drain that stalled and was then aborted is not in the `drain` average. The time
that such rotations held writes is counted here:

| Series | Labels |
| --- | --- |
| `tunnel_relay_rotation_freeze_unfinished_ms_total` | `outcome`: `aborted`, `recovery`, `session_ended` |
| `tunnel_relay_rotation_freeze_unfinished_total` | `outcome`: how many rotations are in the sum |

Watch them together with the averages, because the longest freezes are often
here. For `recovery` the time ends when the active connection was lost. Writes
stay held after that until the recovery ends, and this is not in the sum.

`first_reply` counts only replies seen before the event was written, at most
about 2 seconds after `ROTATE_COMPLETE`, or sooner if the connection is lost or
the next rotation starts. Slower ones are left out, so this average can look
better when replies get slower. Compare its count with the count of `commit`: a
growing difference on busy exits means slow first replies. An exit without
calls has no first reply at all.

For a single rotation, log `tunnel_relay=debug` and look for
`phase="rotation_freeze_ended"`. The event has the device, session, epoch and
new generation, an `outcome` (`completed`, `aborted`, `recovery` or
`session_ended`) and these times in milliseconds from `ROTATE_QUIESCE`. A step
that was not seen before the event was written is left out. For the steps after
`committed_ms` that can also mean that it came later:

| Field | Step |
| --- | --- |
| `own_barrier_ms` | The owner's old connection has sent everything |
| `own_frozen_ms`, `exit_frozen_ms` | `ROTATE_FROZEN` queued, and the exit's received |
| `both_proofs_ms` | Both sides have all old data |
| `commit_ms`, `committed_ms` | `ROTATE_COMMIT` queued, `ROTATE_COMMITTED` received |
| `first_opened_ms` | First `OPENED` after the switch |
| `first_request_body_ms`, `first_reply_ms` | First data on the new connection, of any stream |
| `first_new_request_body_ms`, `first_new_reply_ms` | The same for a stream opened after `ROTATE_QUIESCE` |
| `complete_ms` | `ROTATE_COMPLETE` queued |
| `first_reclaimed_ms` | First `STREAM_RECLAIMED` after that |
| `ended_ms` | The rotation was aborted, or its connection or session was lost, before `ROTATE_COMPLETE` was queued. Without `committed_ms`, writes were held for all of this time |

With `committed_ms` and outcome `recovery`, `ROTATE_COMPLETE` can still go out
just before the recovery begins. The rotation then counts as completed.

`queued_bytes_to_first_new_reply`, `queued_bytes_to_complete` and
`queued_bytes_to_first_reclaimed` are the bytes the owner queued on the new
connection from the switch to that step. Queued is not yet sent: some of it can
still wait in this process or in the kernel.

For CloudFront device WebSockets, the relay metrics show the authenticated
device listener, sessions and sockets. They do not prove that a viewer
certificate was accepted at the edge, that the origin mTLS certificate and
SPKI pin are current, or that the distribution forwarded the required headers.
Keep CloudFront distribution health, edge/origin status, viewer certificate
validation failures, origin mTLS and ACM certificate lifetime in the external
checks below. A CloudFront handshake is a separate compatibility profile; do
not infer direct device TLS or private peer HTTP/3 health from it.

Check the response credit actually offered by the owner with

```promql
sum by (window_kib) (rate(tunnel_relay_http_initial_response_windows_total[5m]))
```

Each HTTP OPEN queued by the owner increments one counter. The
`le128` label includes the standard 128 KiB grant and anything smaller.
The remaining labels are grants of 256, 512 and 1,024 KiB. The last also counts the negotiated 1,088 KiB grant.
These counts are disjoint and exclude filesystem streams. Under load,
[configured ceilings](http-forwarding.md#larger-http-windows) can be
higher than the grants. A queued OPEN does not establish execution,
authorization or a completed request.

To see how much [response credit](http-forwarding.md#how-an-exit-gets-permission-to-send-the-next-bytes)
had to wait, graph the newly published bytes per second by trigger.

```promql
sum by (trigger) (rate(tunnel_relay_http_delayed_credit_bytes_total[5m]))
```

The owner counts a delayed byte once, when it can queue the increase.
`command` means an early retry on the same session. `read` means a
later read carried the outstanding increase. `sweep` covers the 500 ms
maintenance pass and activation of a replacement socket. These counters
include HTTP and 9P, exclude immediately granted credit and ignore repeats
of an existing limit. They measure bytes, so use request latency and
gaps between body chunks to measure the wait. A stuck writer can show
zero until it accepts an update. Check queue pressure and active sessions
alongside these rates. The [relay credit timings](production-readiness.md#where-did-response-credit-wait-inside-the-relay)
separate the wait for queue space from time an accepted update spends
waiting for the socket task. These counters alone cannot separate them.

If several calls on one exit end together, check whether the relay
had to close that session because a required cancellation failed.

```promql
sum by (reason) (increase(tunnel_relay_http_cancel_refusals_total[5m]))
```

The relay records the reason before closing the session with
`CANCEL_UNDELIVERABLE`. A full control channel (`writer_full`) and a
depleted session byte allowance (`byte_budget`) indicate separate kinds
of pressure. A stopped receiver produces `writer_closed`. Investigate
`encoding` as a protocol error. A refusal identifies where cancellation
failed. It cannot establish why the caller disconnected or whether
the service applied the request. Check the operation at the service
before repeating a request with side effects.

For an optional Envoy hop, the relay metrics stop at the exit's bounded
HTTP-forward handoff. Monitor Envoy's own listener, ext_authz, route, upstream
TLS/connection and response metrics, and run a synthetic granted request that
uses a fixed service profile. The relay's `consumer_write_timeouts_total` and
`tunnel_relay_http_writer_parks_total` and
`tunnel_relay_http_writer_reparks_total` counters can show downstream
backpressure, but cannot prove that an upstream request was not already handed
to Envoy. Preserve the explicit ambiguous-operation outcome when a handoff
boundary is uncertain.

## Symptom-based triage

### Missing target or scrape down

1. Check `AgentUplinkRelayTargetMissing` versus
   `AgentUplinkRelayScrapeDown`. The first means the job has no target series;
   the second means a configured target is unreachable.
2. Inspect the target inventory, Prometheus discovery/reload log and private
   route. Confirm the relay process is running and that its metrics listener
   is bound to the address the scraper is allowed to reach.
3. From the scraper host, perform a bounded `GET /metrics` check through the
   private path only. Do not expose the listener to make this check pass.
4. If the relay is down, use the deployment's normal process recovery. Do not
   delete Redis leases or replay state; sessions are process-local and devices
   must reconnect through the documented path.

### Relay not ready

1. Compare `tunnel_relay_ready` with membership readiness, authority readiness,
   node fencing, clock offset and peer-route alerts.
2. Read the relay's bounded startup/readiness log for the fixed phase or
   failure class. Check Redis TLS/authentication and catalog continuity in the
   external dependency monitor.
3. For a fenced node, stop the duplicate/newer process only through the
   deployment procedure and keep the surviving process's identity and fence
   intact.

### Fleet maintenance

Check the [fleet sizing guide](exit-fleets.md) and graph each relay
instance separately. Compare these gauges with Redis latency and
persistence events during the same interval.

```promql
tunnel_relay_actor_maintenance_oldest_confirmed_lease_age_milliseconds
tunnel_relay_actor_maintenance_queued
tunnel_relay_actor_maintenance_in_flight
```

Open streams renew their permission in Redis about every second. These two
count the renewals that got no answer at first, and those of them that a
repeated read answered in time. The difference is the streams that ended for
want of an answer:

```promql
tunnel_relay_actor_stream_renewals_unanswered_total
tunnel_relay_actor_stream_renewals_answered_late_total
```

The `AgentUplinkLeaseRenewalLate` warning flags a reachable relay when
any sample in the last minute shows a confirmed lease at least 22 s old.
This threshold leaves 8 s on the standard 30 s lease at the instant of
that sample. The failed [EC2 fleet ramps](exit-fleets.md#20000-online-exits-on-ec2)
showed why to check age ahead of disconnects. A large queue alone also
occurs during healthy rotations.

The default 15 s scrape and evaluation intervals can miss a short
excursion or report it after expiry. For closer tracking during a large
ramp, consider a 2 s scrape interval, a shorter scrape timeout and a
2 s evaluation interval for the ownership rules. Check scrape cost,
evaluation duration and notification delay first. An alert never
extends a lease. Pause new joins, inspect Redis write and sync times
and check that the oldest age falls again before resuming. Unknown
writes require their own checks.

A rising queue and older leases together suggest the relay is falling
behind. Compare policy ticks with due owner checks and identity rechecks.
The oldest confirmed lease gauge excludes uncertain writes. Monitor both.

| Counter under `tunnel_relay_actor_maintenance_` | Meaning |
| --- | --- |
| `due_dispatches_total` | Sessions dispatched for owner renewal or to read back an uncertain owner write |
| `identity_rechecks_total` | Sessions dispatched for an identity check alone |
| `identity_lookup_errors_total` | Errors looking up a credential during maintenance |
| `identity_timeouts_total` | Timeouts included in identity lookup errors |
| `renew_errors_total` | Renewal errors with a definite result |
| `unknown_owner_writes_total` | Renewals whose result could not be confirmed |
| `unknown_owner_readbacks_total` | Exact, live owner claims confirmed after an uncertain renewal |
| `authority_session_closures_total` | Live sessions closed on a maintenance authority result |

A relay that stood still renews nothing meanwhile. When its tick comes 5 s
late or more, by the steady clock or by the time of day, it adds one to
`tunnel_relay_actor_pauses_total`, keeps the longest delay in
`tunnel_relay_actor_longest_pause_milliseconds` and logs one warning with the
phase `relay_stood_still`. The log line counts the sessions whose lease had
ended by then (`leases_ended`) and those due for renewal (`leases_due`). A
jump of the time of day counts too: then only `wall_ms` is large. If sessions
end soon after a pause, look at the relay's computer before Redis.

Count the work at dispatch. If a queued identity check becomes due for
renewal, it contributes one due dispatch. That round still checks the
credential. Several owners can share one Redis command, so the number
of due dispatches can exceed the number of renewal commands.

Graph each counter's increase separately. A readback in one interval
can reconcile a write from an earlier one. Check
`tunnel_relay_sessions_owner_write_unknown` for the current count.
A confirmed credential denial can close a session without a lookup
error. Use the redacted relay event and its reason to distinguish a
revocation from a failed lookup.

A short lookup timeout can leave an idle exit connected and temporarily
unavailable during [one bounded read](cluster.md#idle-identity-confirmation).
A successful confirmation still leaves the original timeout in the error
count. A second failed identity lookup is another error. Neither lookup
is an uncertain owner write. Compare the closure counter with the live
session count and look for `idle_identity_recheck_failed` when a
confirmation fails.

### Connection or ownership symptoms

1. Correlate socket-pair degradation, registration conflicts, node fencing and
   peer faults by `instance` and time. A third socket during a rotation is
   bounded and expected; a sustained missing socket is not.
2. For `OwnerWriteUnknown`, stop automated retries that could repeat an
   application side effect. Record the operation as ambiguous and use the
   recovery/authority runbook to reconcile the owner and catalog.
3. Check certificate validity and device reconnect logs externally. Metrics do
   not include device identity, certificate subject or TLS error payloads.

### Pressure or capacity symptoms

1. Compare listener pressure and capacity refusals with actor queue ratio,
   response write timeouts, queue bytes and stream count.
2. Check host CPU, memory, file descriptors, network and cgroup limits before
   changing relay limits. A bounded queue is a safety property; increasing it
   without a measured budget can convert backpressure into memory pressure.
3. Separate a public flood or unauthorized request spike from an authenticated
   workload. `consumer_refusals_total` is fixed-label aggregate telemetry and
   must not be used to identify a user.

### Rotation or replay symptoms

1. Inspect the rotation phase, freeze hold counters and replay bytes together.
   Check whether the hold decomposition invariant still balances.
2. Allow the documented drain/recovery deadline to complete. Do not kill a
   relay solely to clear a nonzero replay gauge; a process restart loses
   process-local session state and may produce reconnect downtime.
3. If an owner write is unknown or an application handoff may already have
   happened, preserve the explicit unknown outcome and reconcile before retry.

### HTTP proxy or CloudFront symptom

1. Separate caller authorization (`grant`, identity or scope) from relay
   availability (`identity_lookup_unavailable`, `verifier_configuration`,
   readiness and authority alerts).
2. For an edge/device failure, check CloudFront viewer passthrough, origin mTLS,
   the origin certificate/SNI, the pinned origin key and forwarded headers in
   the edge/provider telemetry. The relay scrape cannot answer those questions.
3. For a service/group failure, check the exit's device sockets, the exact
   service/group configuration and Envoy/upstream health. A successful relay
   handoff does not prove the upstream side effect completed.

## Checks outside the relay metric contract

These checks are required for production but intentionally do not appear in
`deploy/monitoring/alerts.yml`: their metric names and labels depend on the
operator's Redis, host, certificate, CloudFront, Envoy and identity-provider
instrumentation rather than on this checkout.

### Redis and authority

Monitor Redis reachability over authenticated TLS, command latency/timeouts,
authentication/ACL failures, primary identity or run changes, memory, AOF
rewrite and persistence errors, disk headroom, restart events and backup
freshness. The catalog is authoritative; Redis discovery does not establish
relay identity or make failover strongly consistent. Automatic promotion is
outside the supported profile, so assign an owner and rehearse the recovery
procedure with revocation preservation.

### Host and process

Monitor relay process restarts, CPU, RSS/cgroup memory, file descriptors,
disk/inode headroom, network reachability, private UDP/HTTP3 reachability for
cluster peers, clock synchronization and container exit reasons. Include the
Prometheus/Alertmanager host's scrape-evaluation latency, TSDB disk and rule
evaluation errors. These are host/platform checks, not relay metric labels.

### Certificates, keys and expiry

Track the earliest expiry of relay server certificates, device credentials,
CloudFront origin server and dedicated origin-client certificates, Redis and
authority mTLS identities, OIDC/JWKS signing keys and any Envoy/upstream TLS
certificates. Alert before the overlap/renewal window closes and rehearse the
replacement path. The relay exports
`tunnel_relay_certificate_not_after_seconds{certificate}` for the device,
consumer and peer certificates it serves, and
`AgentUplinkCertificateExpiresSoon` and `AgentUplinkCertificateExpiryImminent`
alert on it ([deployment.md](deployment.md), "Certificates"). It reports no
other certificate in this list; `tunnel-exit-node doctor` and `status` are
local device checks and do not replace an operator inventory. Never put private keys, certificate bodies,
tokens or unredacted headers in Prometheus labels or alert annotations.

### External synthetic checks

Use a separate private synthetic check for `/readyz` and a granted HTTP proxy
canary. It should verify the expected response status and a synthetic canary
value, then separately test a denied grant. For CloudFront, the check must run
through the distribution and exercise the viewer-certificate path. For an
Envoy deployment, include a bounded upstream health/canary check. Keep test
credentials and response bodies out of this repository and out of alert text.

## Verification boundary

`python3 -I -B deploy/monitoring/validate.py` is the complete offline
validation for this bundle. It passed for the checked-in files while this
document was written; that result proves only static rule/metric contract
consistency. It does not prove a Prometheus parser accepted an installed file,
that a target is reachable, that Alertmanager delivered a page, or that a
CloudFront/Redis/Envoy deployment is healthy. Run `promtool check config` and
`promtool check rules` where Prometheus is installed, then perform the
deployment-specific private scrape and synthetic checks before relying on the
alerts.
