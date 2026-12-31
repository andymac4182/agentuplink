# Redis Cluster catalog partitions

The relay keeps the standalone Redis profile as its default. Add
`[redis_cluster]` only when the operator has provisioned one fixed catalog
realm in Redis Cluster or cluster-mode-enabled Valkey. Redis Cluster is a
catalog sharding choice. Relay owner routing, tenant authorization and the
configured [peer membership policy](cluster.md#redis-membership) still apply. A caller cannot select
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

Use 1–31 ASCII letters, digits, dots, hyphens or underscores for `partition`.
List 1–64 distinct lower-case DNS names or canonical IP addresses. Configure
the servers to advertise endpoints covered by their TLS certificates. Keep
`redis_transport` off. The cluster-aware connection handles discovery and
reauthenticates with the configured ACL credentials and Redis TLS material
on every connection. The seed and eligible primaries must permit `PING`,
`INFO server`, `CLUSTER SLOTS`, `CLUSTER NODES`, `CLUSTER MYID`,
`CLUSTER INFO` and `ROLE` as well as the normal catalog operations. Check
these capabilities before cutover to a managed service.

## Key placement and profiles

For namespace `acme` and partition `east`, catalog keys begin with
`tunnel-catalog:acme:{acme:east}:`. The hash tag places every key for that
profile in one Redis Cluster slot, preserving the catalog's tenant-scoped
atomic Lua operations, authorization checks, revocation updates, owner leases,
and fencing. The relay checks the configured incarnation and the primary's identity in
the same Lua operation as each catalog authorization or mutation. A staged
connection may inspect a recovery snapshot, but it cannot serve the previous
primary's grants before approval. The two exceptions are the explicit
first-activation script, which requires an empty partition, and the
authority check itself. Another profile can use the same namespace with a different
partition, such as `{acme:west}`, and Redis Cluster can place those slots on
different primaries.

One `ServeConfig` selects one partition. It does not hash tenants at request
time. Assign each independent realm to its own operator-managed profile and
route its configured public names to that profile. Use a distinct
deployment incarnation and recovery approval scope for each partition.
Peer clusters also use distinct `cluster.deployment_id`, node identities and
membership records. Relays and
embedded callers that share one realm use the same namespace, partition,
endpoint source, and incarnation. Their tenant IDs and catalog records remain
tenant-scoped inside that partition.

The partition name is configuration only. Public request headers, identities,
tenant names, and service names never affect Redis node selection. `allowed_hosts`
constrains the operator endpoint and all hosts accepted from topology refresh.
An unexpected host or unavailable allowed primary fails the operation closed.
On `MOVED` or `ASK`, the current operation fails and that connection is
retired. A later operation can rediscover the primary through the configured
seed. A redirect never supplies credentials or selects the next endpoint.
Reconcile any uncertain write against authoritative records before issuing
another operator action.

The separate `[public]` address store is not part of the catalog partition
connection. This release refuses `[public]` together with `[redis_cluster]`
instead of opening that store against an arbitrary cluster node. The regular
relay and `[embedded]` catalog paths do use the configured partition.

### Stock multi-profile composition

The stock relay can serve 2–16 independent partitions in one process. Prepare
a complete file for each partition. For example, use `east` with consumer and
device ports 8443 and 9443, and `west` with ports 8444 and 9444. Route each
realm to its own listener pair. Do not use a caller-supplied header to choose
the pair. Keep traffic disabled until the whole group reports readiness.

```sh
tunnel-relay check-serve-config --config east.toml --config west.toml
tunnel-relay serve --config east.toml --config west.toml
```

Every file must select the same `redis_namespace` and exactly the same
`redis_url_path` or inline `redis_url`. The offline check reports the slot of
each partition and rejects duplicate slots or overlapping fixed listener
addresses before loading credentials. Distinct slots can share a primary.
Check the actual slot map for distribution and choose partition names
before provisioning. A startup failure drains already-started members.
A stop signal or an unexpected listener shutdown drains the group. A Redis
failure leaves the affected partition subject to its own authority checks.

The grouped command is for stock single-relay profiles. Use one configuration
per process for peer clusters, or one embedded instance per partition. Every
administrative command takes one file and operates on just that partition.
An operation across realms requires separate outcomes and reconciliation for
each. No global transaction spans these slots.

## Signed membership publisher

For deployments using the separate online authority, configure its
`[redis_cluster]` section with the same partition and approved host list as
the relay. Use the publisher's own named ACL in its TLS URL file. Keep the
independently approved namespace and incarnation in the inventory. The
cluster form of `--expected-redis-run-id` is
`cluster:<primary-node-id>:<config-epoch>:<process-run-id>`. Verify that
identity independently before initialization or approval. The durable state
pins the partition. Changing the configuration cannot move a publisher to
another partition or convert standalone state. A changed primary requires
the existing recovery and incarnation approval procedure. A publisher
cannot activate a catalog or approve a newly discovered primary.

### ElastiCache for Valkey permissions observed in AWS

On Valkey 8.1 the directory publication script declares three keys.
A publisher with write access to the directory, read access to both
authority keys and a general `+eval` grant received `NOPERM` at script
admission. Read-only access to a declared key did not admit `EVAL`.
Use a separate ACL selector limited to `+eval` and the three exact key
names. Keep the normal command grants separate. For example, with
namespace `acme` and partition `east`, the additional selector is

```text
(+eval ~tunnel-catalog:acme:{acme:east}:membership:operator:directory ~tunnel-catalog:acme:{acme:east}:meta:active_incarnation ~tunnel-catalog:acme:{acme:east}:meta:redis_run_id)
```

The publisher still needs its directory hash and expiry commands and
read access to the authority keys. Keep write commands on those keys
disabled. The relay catalog user also needs `+time` for the owner lookup
and lease scripts. Test a real exit handshake. The relay readiness endpoint
alone was healthy while the owner lookup failed. Check propagation on
all primaries after an ACL update before running load.

## Provisioning a new realm

1. Provision the Redis Cluster/Valkey topology, TLS certificates, ACL, durable
   settings, and the complete host allow-list. The catalog ACL needs the
   commands used by the catalog scripts on every primary that can own the
   partition slot. An operator publishing signed peer membership uses
   `RedisMembershipPublisher::connect_cluster_staged` and then
   `bind_cluster_authority` with the independently approved incarnation and
   primary identity. Limit its writes to `membership:operator:*` and allow
   `GET` on `meta:active_incarnation` and `meta:redis_run_id` under the same
   partition prefix. The publisher cannot activate a new primary.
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
   --records records.toml`. Both commands use the configured partition.
   The initial activation refuses a
   namespace/partition that is already active. Keep the operator record source
   complete and protect it like other provisioning input.
5. For peer clusters, publish and verify membership for the partition's
   relay `deployment_id`. Start the relays or embedded hosts. Verify that all replicas use the
   same partition and allow-list before directing traffic to them.

Do not configure `redis_restart_continuity_seconds` or
`redis_restart_witness_path` for a Redis Cluster profile. `rebind-redis-run`
is also refused. Those single-relay shortcuts cannot establish continuity
across slot movement, primary replacement, or a changed Redis run. Cluster
recovery must use the explicit signed recovery workflow.

For a single relay add a separate recovery identity and durable version
fence in each partition file. For a relay peer cluster omit
`recovery.deployment_id` and use its existing `cluster.deployment_id`.

```toml
[recovery]
deployment_id = "catalog-east"
fence_path = "/var/lib/agentuplink/east-recovery-fence.json"
trusted_keys_path = "/etc/agentuplink/recovery-trust.json"
```

Run `tunnel-relay recovery-initialize --config east.toml` once when establishing
the external recovery authority. Protect and preserve the resulting file.
For this example the signed namespace, observation and fence identity are
`acme:east`. The connection still uses base namespace `acme`. An approval for
`acme:west` is invalid here. Treat the observed Redis run identity as opaque.
It binds the verified primary node, configuration epoch and process run.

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
`allowed_hosts`. A migration can temporarily prevent a same-slot script from
running. A partial response or lost write acknowledgment leaves the outcome
uncertain. Never repeat a dispatched mutation just because a new primary is
available.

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
3. Run [`recovery-observe`](recovery-cli.md#commands) with the exact profile config and review its Redis
   run identity and catalog digest. Obtain a fresh signed recovery approval
   that names this realm's deployment ID, namespace, new incarnation, observed
   run, digest, and operator declaration. Keep the local recovery approval
   fence durable.
4. Run `recover` with that approval and the same `[redis_cluster]` profile.
   The recovery workflow connects to the same fixed partition and activates
   only after validating the external approval and observation. A timeout or
   unknown activation outcome requires a new observation and a higher fresh
   approval. Never replay the old approval.
5. Start every relay with the new incarnation and require fresh device
   sessions. Confirm current grants and revocations before restoring traffic.

Each partition has an independent operational recovery and rollback decision.
Do not restore leases, presence, or tickets from a backup, and do not reuse
another partition's recovery approval. Existing standalone behavior remains
unchanged when `[redis_cluster]` is absent.

## Local acceptance

Use a Unix host with Python 3, OpenSSL, the pinned Rust toolchain and TLS-enabled
server and CLI binaries. Run from the repository root. The default uses Redis
7.2 or later.

```sh
python3 -B scripts/test_verify_redis_cluster.py
python3 -B scripts/verify-redis-cluster.py
```

The second command builds the CLIs and tests before creating a temporary CA,
client certificates and ACL password. It runs the exact test executables
reported by Cargo against three loopback primaries and three replicas. The
build does not receive the fixture credentials. A slow build can use
`--cargo-timeout 5400` to allow up to 90 minutes per command.
The test needs no cloud account. It provisions two partitions with the same
tenant, device and service identifiers. One relay process must serve the right
exit on each listener, deny a caller from the other partition and shut down
all listeners together. After shutdown the test initializes the recovery
fence, observes one partition, rejects a signature for its sibling, consumes
the correct approval and refuses replay. A separate partition uses the
[one-origin caller configuration](deployment-extensions.md#select-the-caller-policy)
with a TLS terminator, a private gateway broker file, device key proof and
the example service verifier. The gateway checks the exit credential on both
sockets. Its authenticated echo must succeed. Reusing the service credential
or substituting an OIDC token must fail. The harness then makes device calls,
moves a slot, promotes a replica, checks that revoked credentials and consumed
tickets stay unusable, and tests partition-scoped signed recovery. A changed
primary cannot authorize a fresh call until recovery. The fixture removes
only the processes and files it owns.

Use the same gate for a native Valkey cluster. The two variables select
local executables. The fixture still owns every server it starts.

```sh
REDIS_SERVER=valkey-server REDIS_CLI=valkey-cli python3 -B scripts/verify-redis-cluster.py
```

Use `--skip-cargo` for a server and TLS setup check alone. A setup check
leaves routing, calls and failover untested. Before enabling a managed
service, separately verify its command permissions, advertised TLS names,
ACL and operational failover policy.
