# Cache and coordination load driver

`cache_coordination_load` measures the public Redis cache and coordination
adapters with a fixed seeded payload. It compares the normal `EVAL` path with
the prepared `EVALSHA` path, using the same workload, Redis instance, payload,
connection count, queue limits, warmup, measurement window, and timeout for
each matched pair. It uses the shared `mesh_test_support::measurement`
collector and writes schema-version-1 JSONL records plus matched comparisons.

## Run

Use a disposable Redis primary bound to loopback. The example does not start,
stop, flush, or reconfigure Redis. One terminal can run:

```sh
redis-server --bind 127.0.0.1 --port 16379 --save '' --appendonly no
```

Then run from the repository root:

```sh
AGENT_UPLINK_REVISION="$(git rev-parse HEAD)" \
AGENT_UPLINK_TOOLCHAIN="$(rustc --version)" \
REDIS_TWIN_TEST_ADDRESS=127.0.0.1:16379 \
cargo run --locked -p mesh-cache-distributed \
  --features 'coordination redis' \
  --example cache_coordination_load -- \
  --workload all \
  --concurrency 1,2,4,8 \
  --connections 2 \
  --queue-commands 128 \
  --queue-bytes 4194304 \
  --max-operations 20000 \
  --payload-bytes 4096 \
  --seed 741 \
  --warmup-ms 500 \
  --duration-ms 5000 \
  --timeout-ms 10000 \
  --minimum-samples 32 \
  --repeats 3 \
  --output /tmp/mesh-cache-coordination-load.jsonl
```

The default workload is `all`. Select `cache` or `coordination` to run one
operation class. Concurrency values must be strictly increasing. The current
caps are 256 concurrent operations, 32 connections, 100,000 operations per
trial, 2,000,000 operation slots across the full sweep, a 64 KiB payload,
65,536 queued commands per connection, 64 MiB of queued command bytes per
connection, 10 seconds of warmup, 60 seconds of measurement, 120 seconds for
the full trial, and 10 repeats. `--help` lists all options.

The selected Redis address must be loopback. The example opens exactly the
requested number of reusable Redis connections for each variant. It applies
the requested `SharedConfig` command and byte queue caps to every connection.
Connection setup and verified preflight operations occur outside the
measurement window; coordination primes every worker key. The cache key has a
120-second TTL. Coordination leases and publications have 30-second TTLs.
Coordination uses one fixed
namespace and a process-specific key prefix; its namespace generation counter
is persistent coordination state on that Redis instance. Stop the disposable
Redis when the run is finished, and do not use a shared or production Redis.

## Workloads and interpretation

- `redis-cache-get` repeatedly calls production `RedisStore::get` for one
  preloaded fixed key and credits its payload only after the exact length and
  bytes match.
- `redis-coordination-complete-read` calls production
  `LeaseBackend::acquire`, `complete`, and `read_published`. It checks the
  publication's lease token, fencing generation, success kind, exact length,
  and exact bytes before crediting the payload once.

Each concurrency point runs three matched repeats by default. The order
alternates between the direct baseline and prepared candidate. `peak_in_flight`
and `in_flight_capacity_reached` show whether the configured closed-loop
concurrency cap was reached. Reaching that cap is a saturation signal for the
configured in-flight bound; it does not by itself establish a throughput
plateau. The matched comparison summarizes repeat-to-repeat throughput ranges,
paired deltas, and latency deltas when both sides have enough verified samples.

The collector measures submission through verified completion. The public
cache and coordination APIs do not expose each Redis command's internal lane
queue residency, and the driver has no application request queue, so
`queue_delay` is explicitly empty. A logical cache read makes one backend call;
one coordination unit makes three. `attempted_wire_bytes` is null and
wire-accounted coverage is zero because these APIs do not expose per-operation
wire byte totals. Logical attempts, retries, refusals, errors, timeouts,
corrupt responses, verified operations, and useful payload bytes remain in the
collector's normal fields. Refusals include an explicit lease contention or
capacity refusal and a Redis command that was rejected before dispatch; the
driver does not retry those logical operations.

The known-size control uses the requested payload length and seed. Before
opening Redis connections, it accepts an exact copy and rejects a one-byte
mutation with the same length. `fixture_control` records this control on every
raw record. See the [measured Redis runs](../../../docs/mesh-measurements.md#cache-reads-and-coordinated-fills) for the matched settings and raw records.

If the required Redis fixture cannot be connected or its preflight operation
cannot be verified, the example writes failed schema-compatible records and
exits nonzero. If a trial has empty or insufficient latency samples, its raw
record marks that status and the matched comparison fails instead of reporting
a misleading tail. Keep the JSONL file with the command, revision, toolchain,
Redis version, host details, and raw output when comparing runs.
