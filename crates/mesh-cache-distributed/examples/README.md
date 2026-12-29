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
cold readers and records that each distinct reader reached both local tiers
before releasing the origin (#353 slice). It proves a peer hit after clearing
the requester's local tiers and withdraws the exact advertisement when its
maintenance worker stops (#367/#368). It composes the managed `RedisBackend`
path from #366, checks managed `RedisStore` put/get/invalidate (#365), rejects
one corrupt peer before reusing verified Redis publication (#363 slice),
checks a shared two-store disk-entry budget (#364 slice), runs the #369 large
reference adapter, and reads a disk hit after closing and reopening the replica
store while Redis is stopped.

This scenario does not repeat #353's warm, uncoordinated, distinct-key or
namespace controls; the full #355 refusal, silence, lost-reply and reconnect
fault matrix;
#366's uncertain lease-operation and stale-owner faults; the joined #360
cancellation case; the wider #363 corruption and repair matrix; or the broader
#364 memory-pressure, pin, headroom, accounting, failed/cancelled-promotion and
reopen-reconciliation controls. The joined outage case is narrower: it requires
a managed Redis read to fail within its deadline while the owned process is
stopped, verifies a reopened disk hit without a peer or origin read, restarts
that same private loopback Redis, then checks that the same managed owner
reconnects and completes a store round trip. The corruption case proves the
bad peer hit was served over the authenticated socket while both requester
tiers missed before the verified Redis publication supplied the value. The
pressure case starts two stores at a barrier against one shared entry slot,
observes one admission and one capacity rejection, frees the admitted slot,
retries the rejected store, reads its value, and verifies the shared budget is
returned on close.

Build and supervise the external scenario with:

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

`mesh-qualify.py` accepts a custom case name only with `--binary`; its built-in
cases keep their existing checks. The fixture requires `redis-server` on
`PATH` and only binds loopback sockets. Its source does not claim the joined
transport-cancellation acceptance from #360 or the complete peer-corruption
repair controls from #363. The supervisor's `--disable-loopback` control is
reported as an unavailable required fixture by the scenario binary.

## Feature profiles

| Example | Required features | Main behavior |
| --- | --- | --- |
| `minimal` | none | Bounded local `MemoryStore` |
| `custom_store` | none | Two fronts sharing a custom backing store |
| `disk_tier` | `disk` | Shared tier admission and explicit disk close |
| `redis` | `redis` | Layered cache over a loopback Redis store |
| `redis_singleflight` | `coordination`, `redis` | Two local fronts, one coordinated fill, cancellation and uncertainty |
| `cache_stack_qualification` | `cache-stack-qualification` | Opt-in two-engine Redis, memory, disk, authenticated peer, large-reference, and restart fixture |

At `aee3554e2e52f3ebc17b5eeff142cfb4c15ba1a9`, seeds 1–3 each passed
32 checks under Rust 1.95.0 and Redis 8.10.3. Each run recorded 100 readers
reaching both local tiers, one counted origin fill, a peer-memory hit,
and a disk hit after reopening the store while Redis was unavailable.
The fixture joined its workers, reaped Redis and reclaimed every owned
port and scratch directory. Strict example Clippy and 45 minimal-feature
tests passed. With `--disable-loopback`, the supervisor refused to credit
the run and reported scratch teardown. Wider outage and repair coverage
is tracked in [#370](https://github.com/andymac4182/agentuplink/issues/370).
