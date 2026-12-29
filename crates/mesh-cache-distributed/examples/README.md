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
the store, and removes its scratch directory on exit.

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

The example writes, reads and invalidates one process-specific synthetic key.
Do not point it at a shared or persistent Redis service.

For a coordinated fill across two independently connected instances, run:

```sh
REDIS_TWIN_TEST_ADDRESS=127.0.0.1:16379 \
  cargo +1.95.0 run --locked -p mesh-cache-distributed \
  --features 'coordination redis' --example redis_singleflight
```

Each instance has its own in-memory front and Redis connection. One synthetic
origin fill is published to both; the example also cancels a follower and
reconciles one committed completion whose reply was lost. It creates unique
tenant keys. Both instances run in this executable, so this is not a process
restart qualification. Stop the disposable Redis process after the example
exits.

## Feature profiles

| Example | Required features | Main behavior |
| --- | --- | --- |
| `minimal` | none | Bounded local `MemoryStore` |
| `custom_store` | none | Two fronts sharing a custom backing store |
| `disk_tier` | `disk` | Shared tier admission and explicit disk close |
| `redis` | `redis` | Layered cache over a loopback Redis store |
| `redis_singleflight` | `coordination`, `redis` | Two local fronts, one coordinated fill, cancellation and uncertainty |
