# Cache examples

These examples use synthetic byte values and the public cache/store APIs. Run
them from a checkout with Rust 1.95 or newer:

```sh
cargo +1.95.0 run --locked -p mesh-cache-distributed --example minimal
cargo +1.95.0 run --locked -p mesh-cache-distributed --example custom_store
cargo +1.95.0 run --locked -p mesh-cache-distributed --features disk --example disk_tier
```

`minimal` demonstrates a bounded process-local cache with no optional disk or
Redis feature. `custom_store` composes two local fronts over one application
store and shows that each front observes invalidation separately. `disk_tier`
shares admission between an in-memory front and the optional disk store, uses a
fresh temporary directory, applies one deadline to the reads and write, closes
the store, and removes its scratch directory on exit. A successful minimal
run reports a hit and invalidation. The disk run reports two disk reads, shared
memory admission and successful close. The custom store asserts its expected
values and exits successfully.

## Existing Redis example

`redis` requires the opt-in `redis` feature and an already running disposable
Redis that listens on loopback. Start one in a separate terminal:

```sh
redis-server --bind 127.0.0.1 --port 16379 --save '' --appendonly no
```

Then run the example and stop that Redis process afterwards:

```sh
REDIS_TWIN_TEST_ADDRESS=127.0.0.1:16379 \
  cargo +1.95.0 run --locked -p mesh-cache-distributed --features redis --example redis
```

The example writes, reads and invalidates one process-specific synthetic key
and exits successfully when its assertions pass. Use a disposable primary.

For a coordinated fill across two independently connected instances, run:

```sh
REDIS_TWIN_TEST_ADDRESS=127.0.0.1:16379 \
  cargo +1.95.0 run --locked -p mesh-cache-distributed \
  --features 'coordination redis' --example redis_singleflight
```

Each instance has its own in-memory front and Redis connection. One synthetic
origin fill is published to both. The example reports 100 completed callers,
a cancelled follower with a completed owner, and reconciliation of an unknown
completion with zero origin replays. It uses unique tenant keys. Stop the
disposable Redis process after the example exits.

## Complete cache stack qualification

The full stack fixture is an opt-in example. It composes two independent
engines with production memory and disk stores, bounded tier budgets, separate
managed Redis owners, exact replica advertisements, and authenticated loopback
peer reads and writes. It uses a counted synthetic origin and the owned
disposable Redis fixture. The scenario checks one fill for 100 simultaneous
cold readers. Each reader must finish a miss on both local tiers before the
origin can return. The disk worker reserves a key while queued and can charge
a returned value. A fixed 256 KiB scratch budget allows two charges per reader
across local and peer traffic. A peer admission refusal fails this phase.

The requester then invalidates both local tiers. Only the next read counts
toward the healthy peer check. It must find one exact Redis holder, perform
one authenticated server read, verify the expected bytes and identify the
serving tier. Holder discovery gets at most one second of the two-second
peer deadline. A later corrupt peer hit must fall back to the verified Redis
publication without another origin call. The scenario checks advertisement
withdrawal on worker shutdown and runs the large-reference adapter through
both owners with one source read.

The fixture reopens the disk store with empty memory, then stops Redis.
Both managed owners must report transport failures within their deadlines.
While Redis is down, the next read must hit disk without a peer or origin
read. The fixture restarts Redis on the same loopback address. Each
existing owner must reconnect and pass put, get and invalidate checks.
A separate pressure case starts two stores at a barrier against one
shared entry slot. It requires one admission and one refusal, releases the
winner, retries the other store, reads its value and checks the final budget.

The [qualification matrix](../../../docs/mesh-qualification.md) covers
the wider cold and warm workload (#353), Redis fault matrix (#355),
lease uncertainty (#366), cancellation (#360), alternate replica repair
(#363), and memory and disk pressure (#364). These remain separate controls
with their own failure conditions.

Run the external scenario from the repository root.

```sh
cargo +1.95.0 build --locked -p mesh-cache-distributed \
  --features cache-stack-qualification --example cache_stack_qualification
python3 -I -B scripts/mesh-qualify.py \
  --case complete-cache-stack \
  --binary target/debug/examples/cache_stack_qualification \
  --rust-toolchain 1.95.0 \
  --crate-feature cache-stack-qualification \
  --case-timeout-seconds 120 \
  --output /tmp/mesh-cache-stack.jsonl
```

Use `--binary` to select the external case. The fixture requires `redis-server` on
`PATH` and only binds loopback sockets. Its source does not claim the joined
transport-cancellation acceptance from #360 or the complete peer-corruption
repair controls from #363. The supervisor's `--disable-loopback` control is
reported as an unavailable required fixture by the scenario binary.

With the source at `272e104df`, seeds 1–20 each passed
46 checks under Rust 1.95.0 and Redis 8.10.3. Each recorded 100 distinct
cold readers, one origin fill, one holder hint, one peer-memory hit,
zero peer read refusals, one corrupt socket hit and a disk hit during
the outage. Both owners reconnected in every run. All 12 cleanup checks
passed each time, including worker shutdown, process reaping, port reuse
and scratch removal. With `--disable-loopback --expect-failure`, the
supervisor reported an unavailable required fixture and verified teardown.

To repeat the positive series, add `--seed N` for N from 1 to 20 and use a
different output file for each seed. The [task tracker](../../../docs/tasks.md#shared-mesh-and-performance)
records the separate live, pressure, feature and proof checks.

## Feature profiles

| Example | Required features | Main behavior |
| --- | --- | --- |
| `minimal` | none | Bounded local `MemoryStore` |
| `custom_store` | none | Two fronts sharing a custom backing store |
| `disk_tier` | `disk` | Shared tier admission and explicit disk close |
| `redis` | `redis` | Layered cache over a loopback Redis store |
| `redis_singleflight` | `coordination`, `redis` | Two local fronts, one coordinated fill, cancellation and uncertainty |
| `cache_stack_qualification` | `cache-stack-qualification` | Opt-in two-engine Redis, memory, disk, authenticated peer, large-reference, and restart fixture |
