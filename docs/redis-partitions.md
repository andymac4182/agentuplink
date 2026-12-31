# Redis catalog partitions

`RedisCatalog` can keep one logical namespace inside one Redis Cluster slot.
Partition constructors require a verified TLS URL and take the primary URL
from the caller. They do not discover a cluster, choose a primary, or follow
Redis redirects.

```rust,ignore
use tunnel_catalog::{RedisCatalog, RedisTlsOptions, redis_partition_prefix};

let namespace = "catalog-west";
let incarnation = "deployment-17";
let tls = RedisTlsOptions::default();
let key_prefix = redis_partition_prefix(namespace)?;
// Resolve the slot for a key with this prefix using the caller's topology API.

// This bootstrap connection writes no catalog keys.
let catalog = RedisCatalog::connect_partition_for_first_activation(
    selected_primary_url,
    namespace,
    incarnation,
    tls.clone(),
).await?;
catalog.activate_first_deployment_incarnation().await?;

// Reconnect to a caller-selected primary on later startups.
let catalog = RedisCatalog::reconnect_partition(
    selected_primary_url,
    namespace,
    incarnation,
    tls,
).await?;
```

The exact prefix for a partition is
`tunnel-catalog:{<namespace>}:`. Redis hashes the text inside braces, so every
catalog key and every key used by a multi-key Lua operation has the same slot.
The namespace validation rule excludes braces. Existing `connect` and
`connect_with_tls` constructors keep the standalone prefix
`tunnel-catalog:<namespace>:`.

## Activation and reconnect behavior

`connect_partition_for_first_activation` validates the namespace, opens and
verifies all catalog lanes against the selected server, and configures the
incarnation locally. It does not activate the incarnation or write metadata.
Call `activate_first_deployment_incarnation` only after the caller has
confirmed that the selected primary owns the namespace slot and that the new
namespace is intended to be empty. That Redis script refuses an occupied
namespace.

`connect_partition` and its explicit reconnect spelling
`reconnect_partition` open a fresh catalog and check the active incarnation
and stored Redis run ID before returning. Construct a replacement before
installing it in a caller's live service. A missing partition, a run change,
or a primary that cannot execute the partition's keyed check returns an
error. A command whose reply was lost remains an unknown outcome. The crate
never replays it on the replacement connection.

`connect_partition_for_recovery` only connects and configures the supplied
incarnation. It does not perform the externally approved recovery steps or
activate anything. Use the existing recovery approval and activation flow for
a Redis restart, restore, or primary promotion.

## Caller-owned topology

The caller resolves the namespace slot and selects a TLS primary that owns
it. The catalog speaks to that one server directly. It does not parse or
follow `MOVED` or `ASK`, query cluster topology, retry a command on another
node, elect a primary, or coordinate split brain. A wrong-slot keyed command
is refused by Redis before the catalog operation executes. All keys passed to
each Lua script share the namespace tag, avoiding a cross-slot script request.

The caller also owns TLS trust and client identity configuration, primary
discovery, slot movement policy, fencing of an old writer, durable backup and
restore checks, and any approval needed before changing authority. The
partition API is not a failover protocol. In particular, a new Redis server
run ID does not authorize automatic promotion. The normal recovery flow must
establish a new approved incarnation after the old writer is fenced and the
durable catalog is verified. If authority is unavailable or ambiguous,
catalog operations fail closed.

Use separate namespaces for partitions assigned to different primaries. A
namespace remains durable identity state across deployment incarnations, so
changing its prefix or reusing it for another authority is not a safe
migration.

## Local verification

Run `cargo test -p tunnel-catalog --locked --test redis_partition -- --ignored`
against disposable TLS primaries. Set `TEST_PARTITION_NAMESPACE` to a fresh
`test-` namespace, `TEST_PARTITION_PRIMARY` to the verified TLS URL of the
primary that owns its slot, `TEST_PARTITION_OTHER_PRIMARY` to a different
primary and `TEST_PARTITION_CA` to the PEM root path. Use database zero.
Run once per primary with a new namespace and select each owner from the
actual cluster slot map. The test activates and seeds the namespace, rejects
a wrong primary and a different incarnation, reconnects and cleans up its
own fixture keys. It does not move slots or promote nodes.
