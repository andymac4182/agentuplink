# Redis Cluster catalog partitions

The relay keeps the standalone Redis profile as its default. Add
`[redis_cluster]` only when the operator has provisioned one fixed catalog
realm in Redis Cluster or cluster-mode-enabled Valkey. Redis Cluster is a
catalog sharding choice; it does not change relay owner routing, tenant
authorization, or the signed peer-membership authority. A caller cannot select
a partition or a Redis node.

```toml
redis_url_path = "/run/agentuplink/redis.url"
redis_namespace = "acme"
deployment_incarnation = "acme-east-2026-12"

[redis_cluster]
partition = "east"
allowed_hosts = [
  "cluster-config.example.test",
  "redis-east-1.example.test",
  "redis-east-2.example.test",
  "redis-east-3.example.test",
]
```

The endpoint file contains a complete `rediss://` configuration endpoint for
database 0. The hostname must appear exactly in `allowed_hosts`, along with
every node hostname the operator allows the topology to return. TLS uses the
configured Redis trust roots (system roots when no custom root is set) and
verifies each connection, including connections opened after topology refresh.
Do not use wildcard host rules, `redis://`, an insecure TLS fragment, a
nonzero database, a reader endpoint, or a serverless endpoint.
Keep the URL and any Redis TLS private key in owner-only files as described in
[redis-tls.md](redis-tls.md).

## Key placement and profiles

For namespace `acme` and partition `east`, catalog keys begin with
`tunnel-catalog:acme:{acme:east}:`. The hash tag places every key for that
profile in one Redis Cluster slot, preserving the catalog's tenant-scoped
atomic Lua operations, authorization checks, revocation updates, owner leases,
and fencing. Another profile can use the same namespace with a different
partition, such as `{acme:west}`, and Redis Cluster can place those slots on
different primaries.

One `ServeConfig` selects one partition. It does not hash tenants at request
time. Assign each independent realm to its own operator-managed profile and
route its configured public names to that profile. Use a distinct
`cluster.deployment_id`, deployment incarnation, node identities, membership
records, and recovery approval scope for each partition realm. Relays and
embedded callers that share one realm use the same namespace, partition,
endpoint source, and incarnation. Their tenant IDs and catalog records remain
tenant-scoped inside that partition.

The partition name is configuration only. Public request headers, identities,
tenant names, and service names never affect Redis node selection. `allowed_hosts`
constrains the operator endpoint and all hosts accepted from topology refresh;
an unexpected host or unavailable allowed primary fails the operation closed.
MOVED/ASK handling and topology refresh are bounded by the catalog Redis
Cluster transport. A read may be retried only under its bounded read rules. A
write with an uncertain outcome is returned as unknown and must not be replayed
automatically; reconcile the authoritative records before issuing another
operator action.

The separate `[public]` address store is not part of the catalog partition
connection. This release refuses `[public]` together with `[redis_cluster]`
instead of opening that store against an arbitrary cluster node. The regular
relay and `[embedded]` catalog paths do use the configured partition.

### Stock multi-profile composition

The stock relay's grouped multi-profile `--config` composition is being added
separately. **Placeholder for its 2–16 profile command, common endpoint source,
and operator routing instructions.** Each member remains a complete
single-partition `ServeConfig` and independently provisions its own realm.

## Provisioning a new realm

1. Provision the Redis Cluster/Valkey topology, TLS certificates, ACL, durable
   settings, and the complete host allow-list. The catalog ACL needs the
   commands used by the catalog scripts on every primary that can own the
   partition slot. A separate membership publisher keeps its separate ACL and
   trust role.
2. Create one serving configuration for the realm. Keep the same
   `redis_namespace` if it is an independent partition of an existing logical
   deployment, and choose a new `partition`, `deployment_id`, and
   `deployment_incarnation`. Every relay in this realm uses those same values.
3. Run `tunnel-relay check-serve-config --config relay.toml` on each stock
   profile. It checks the partition shape and inline endpoint without opening
   Redis or reading secret material. When `redis_url_path` is used, the actual
   URL and its host are checked when the protected endpoint file is loaded at
   startup.
4. Initialize the new partition explicitly with
   `tunnel-relay activate-first-incarnation --config relay.toml`, then seed its
   initial catalog with `tunnel-relay provision-catalog --config relay.toml
   --records records.toml`. Both commands use the configured partition; neither
   silently falls back to standalone Redis. The initial activation refuses a
   namespace/partition that is already active. Keep the operator record source
   complete and protect it like other provisioning input.
5. Publish and verify membership for the partition's relay `deployment_id`,
   then start its relays or embedded hosts. Verify that all replicas use the
   same partition and allow-list before directing traffic to them.

Do not configure `redis_restart_continuity_seconds` or
`redis_restart_witness_path` for a Redis Cluster profile. `rebind-redis-run`
is also refused. Those single-relay shortcuts cannot establish continuity
across slot movement, primary replacement, or a changed Redis run. Cluster
recovery must use the explicit signed recovery workflow.

## Migration from standalone Redis

Adding `[redis_cluster]` changes the catalog key prefix and selects a separate
realm. It is not an in-place endpoint change. Keep the standalone configuration
and data available until the target partition has been populated and accepted.

This release has no supported general migration or export command. The
`provision-catalog` document seeds one active tenant, user, device, service,
and grant; it cannot import a multi-tenant catalog or reproduce arbitrary
inactive records and revocation history. `recovery-observe` is an integrity
observation, not a record export. A raw key copy does not translate the
standalone prefix into the partition hash tag.

For a new realm, the safe operational path is to keep the existing standalone
profile serving, create an empty partition, and provision only the complete
state the current record format can represent. Do not call this a migration of
an existing catalog unless an independent source of truth and a reviewed
migration tool can reconstruct and verify every tenant, identity, credential,
grant, service capability, inactive state, and revocation. For an existing
multi-tenant catalog, continue serving from standalone until that tool is
available; never point live relays at an empty partition or treat a partial
record list, raw `SCAN`/`MIGRATE`, or Redis snapshot restore as a complete
migration.

Before a future migration cutover, quiesce all source writers and relays, take
and verify a durable source backup, compare an independent source and target
inventory, and separately approve the target membership and incarnation. Route
traffic only after the target is verified. Retain the old source and config
for rollback. Before target writes, rollback can restore the old route. After
target writes begin, do not roll back by switching the partition field: first
reconcile every accepted write and revocation into a verified source dataset,
then obtain the required external approval and a fresh incarnation. If change
history cannot be reconciled, leave the realm unavailable.

## Slot movement, failover, and recovery

Redis Cluster redirects and topology changes do not change the operator's
partition identity. The client follows only topology verified under the fixed
`allowed_hosts`; it does not accept a client-provided node address. Same-slot
scripts remain atomic during ordinary routing and slot movement. A partial
response or lost write acknowledgment is still an ambiguous outcome: do not
repeat a dispatched mutation just because a new primary is available.

Redis replication can lose acknowledged writes during failover. A promoted
primary is not proof that catalog updates, revocations, or owner fences are
complete, and Redis Cluster is not a consensus authority. If primary identity,
run identity, durable contents, or revocation history is uncertain:

1. Remove the realm from traffic and stop every relay, embedded host, and
   administrative writer using that partition. Do not let old and replacement
   writers operate concurrently.
2. Fence the old primary/writer and verify the durable catalog and revocation
   inventory from an independent trusted source. If any old writer cannot be
   fenced, keep the realm unavailable.
3. Run `recovery-observe` with the exact profile config and review its Redis
   run identity and catalog digest. Obtain a fresh signed recovery approval
   that names this realm's deployment ID, namespace, new incarnation, observed
   run, digest, and operator declaration. Keep the local recovery approval
   fence durable.
4. Run `recover` with that approval and the same `[redis_cluster]` profile.
   The recovery workflow connects to the same fixed partition and activates
   only after validating the external approval and observation. A timeout or
   unknown activation outcome requires a new observation and a higher fresh
   approval; never replay the old approval.
5. Start every relay with the new incarnation and require fresh device
   sessions. Confirm current grants and revocations before restoring traffic.

Each partition has an independent operational recovery and rollback decision.
Do not restore leases, presence, or tickets from a backup, and do not reuse
another partition's recovery approval. Existing standalone behavior remains
unchanged when `[redis_cluster]` is absent.
