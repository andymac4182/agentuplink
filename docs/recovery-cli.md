# Recovery CLI wiring

The relay library re-exports the [recovery workflow](../crates/tunnel-cluster-runtime/src/recovery.rs)
and its typed inputs, redacted outputs and errors. Ordinary `serve` never
opens the recovery fence.

## Commands

The relay exposes three separate operator commands (implemented; the binary
is `tunnel-relay`, and [the operator guide](operator.md#4-service-installation-upgrade-backup-and-recovery)
shows them in the form its docs check holds to the real argument parser):

```text
tunnel-relay recovery-initialize --config CONFIG
tunnel-relay recovery-observe --config CONFIG [--fleet] [--unpublished-group-index]
tunnel-relay recover --config CONFIG [--fleet] [--unpublished-group-index] \
  --approval PATH --expected-nonce NONCE \
  --acknowledgement-id ID --old-primary-fenced --old-relays-fenced
```

`recovery.fence_path` in the checked configuration is the sole source of the
approval-version fence path.  The commands must not add a competing
`--fence` override that could select a different authority file at runtime.

`recovery-initialize` is the only command allowed to call
`RecoveryApprovalVersionStore::bootstrap`.  It must be a deliberate
create-only operation in the deployment owner directory.  `recover` calls
`open`; it fails closed for a missing, corrupt, identity-mismatched, insecure,
or busy fence and never creates or resets one.  Ordinary `serve` uses the
membership version state path and does not open the recovery fence.
`recovery-observe` is read-only and does not open the fence or trust-key file.
The fence binds a deployment ID and a recovery namespace. Changing the
candidate incarnation preserves the highest approval version already used.

| Relay topology | Deployment ID | Namespace for observation, fence and signed approval |
| --- | --- | --- |
| Relay peers with standalone Redis | `cluster.deployment_id` | `redis_namespace` |
| Relay peers with a Redis Cluster partition | `cluster.deployment_id` | `redis_namespace:partition` |
| Single relay with a Redis Cluster partition | `recovery.deployment_id` | `redis_namespace:partition` |

For example, keep `redis_namespace = "acme"` and
`[redis_cluster]` with `partition = "east"` in the connection profile.
The external approval must name `acme:east`. Give each partition its own
fence and use the exact opaque `redis_run_id` from that partition's
observation. See [partition recovery](redis-cluster.md#slot-movement-failover-and-recovery).

`recovery-observe` opens the configured authority for recovery, calls
`observe_durable_catalog`, and prints
only `redis_run_id`, `catalog_digest`, `catalog_generation`, `key_count`,
`byte_count`, deployment identifiers, and `quiescence: "unproven"`.  It must
not open the fence, read approval or trusted-key files, call an activation
method, or claim that Redis observation proves an old-primary or relay has
stopped.

`recover` requires all of the following operator inputs:

* `--expected-nonce` is a fresh challenge supplied by the external recovery
  authority.  The command must not derive it from the signed approval file.
* The deployment ID, Redis namespace, candidate deployment incarnation, and
  Redis URL come from the checked configuration.  They must match the signed
  approval policy; an approval cannot select them.
* `--approval` is a bounded, canonical signed approval file.  The trusted
  public-key document is a separate owner-provisioned file outside Redis; it
  contains only key IDs and public keys.  Unknown/private-key fields are
  rejected.
* The two fencing flags and acknowledgement ID are an explicit operator
  declaration that the old primary and relays were fenced.  They are required
  before activation, but remain a declaration rather than proof.  Redis cannot
  prove quiescence from a read-only observation.

## Ordering and failure semantics

The command must perform this sequence without reordering:

1. Validate bounded arguments and the quiescence declaration.
2. Open the existing local approval-version fence.
3. Connect to the candidate Redis authority without activating its
   incarnation and obtain a fresh bounded durable-catalog observation.
4. Verify the signed approval against the configured deployment and namespace,
   observed Redis `run_id`, candidate incarnation, fresh catalog digest,
   externally supplied nonce, validity window, trusted external public keys,
   and the fence's current highest version.
5. Persist the approval version with temp-file write, file fsync, atomic rename,
   and parent-directory fsync.  A persistence error leaves admission closed
   and must not call Redis activation.
6. Call
   `RedisCatalog::activate_deployment_incarnation_with_approval` exactly once.
   That API rechecks the live run ID, digest, watched generation, and live
   owner leases before its bounded `EXEC`.

If durable fence persistence succeeds and activation fails or returns an
unknown outcome, the version is consumed.  The command must report that the
operator needs observation/reconciliation and a fresh higher approval.  It
must never automatically retry the same signed approval or roll the fence
back.  The `recovery-observe` result is diagnostic only and must not be used as
an authorization cache.

The synchronous fence and control-file operations are bounded to the
recovery-file size limits. `recovery.rs` runs each prepare and
persistence phase in a supervised `spawn_blocking` task and joins its handle
after a timeout; a timeout cannot leave an outstanding rename that races a
later activation.  If a caller drops the outer recovery future, Tokio may
detach the join handle, but the task retains the cloned fence store and its
stable sidecar lock until the operation completes.  A production CLI that
needs cancellation to wait for completion must own the workflow in a
supervisor and run it to completion.  The catalog calls already have bounded
observation and activation deadlines and do not reconnect after an authority
error.

## Large catalogs and unpublished group indexes

Use `--fleet` for a deliberately sized offline observation and activation.
The ordinary limits stay in place unless requested. Both profiles use the
same approved catalog digest for the same published state.

| Bound | Default | `--fleet` |
| --- | ---: | ---: |
| Keys | 16,384 | 327,680 |
| Members per set | 8,192 | 32,768 |
| Total input and canonical bytes, each | 4 MiB | 256 MiB |
| Whole operation | 10 s | 180 s |
| Final Redis transaction | 2 s | 30 s |

The larger profile still limits an individual value to 256 KiB and the
membership bytes in an individual tenant's device index to 2 MiB.
Allow `HSCAN` and `SSCAN` on the offline Redis connection for collections
larger than 32 items. A script reads a single collection in pages and checks
the cumulative byte limit before fetching another page. The scanner
charges all keys and the successful replies in each pipeline before
retrying large values individually against the remaining budget. Initial
and final namespace scans reject pages above 512 keys or 4 MiB of key
data, including duplicated keys in a page. The Redis
[scan count is a hint](https://redis.io/docs/latest/commands/scan/).
Allow memory for a raw page as well as the validated reply.
Reserve memory for the Redis dataset, the decoded records, the canonical
representation and the final command. The fleet comparison limits key
and argument data to 384 MiB before protocol framing. Use the offline
candidate alone. The final comparison can occupy the Redis primary for
seconds. On a local Apple M1 Pro with Redis 8.10.3, one disposable run
with 25,000 registrations observed 237,512 keys (92,415,284 bytes) in
8.588 seconds. Redis recorded a peak command duration of 2,489 ms
during this offline check. Sampled peak resident memory reached 537 MiB
in the worker and 446 MiB in Redis. These are observations from one test.
Time it with your catalog before planning a maintenance window.

Both modes watch fixed roots and generation before enumerating the namespace.
The ordinary read watches the discovered keys. The fleet read watches
expiring records before fetching their values and rechecks every persistent
string, hash field, set member, cardinality and TTL class in Redis. The
script also verifies the number of keys in the namespace. This rules out
unindexed additions even if the generation has not changed. Activation
performs this comparison **inside the script that writes the binding**.
No metadata-only check or previously observed digest can approve the write.

An older writer, a capability migration or a backup taken during a group
index rebuild can leave a stale or missing publication marker. Follow the
[offline rebuild procedure](exit-fleets.md#upgrade-an-existing-namespace)
when the original authority is active. A restored candidate needs an
external approval before any such maintenance.

1. Fence the old primary and relays, stop all writers and reconcile the
   restored records against the independent inventory and revocations.
   Try strict `recovery-observe` first. Retain the usual approval procedure
   for a genuinely legacy namespace with neither marker nor group sets.
2. Only for a verified **unpublished** index, observe with
   `--unpublished-group-index`. The catalog must have a generation and
   either a strictly older marker or a missing marker with partial group
   sets. Every stored member must still be a valid edge from a service in
   that tenant. Extra members, wrong tenants, a future marker and a current
   marker with missing edges remain errors. Stop and restore a reconciled
   backup if the candidate fails these checks.
3. Have the separate authority review this exception and sign a fresh
   observation. This mode uses a distinct digest. An ordinary approval
   cannot activate the exception or vice versa. Pass the same option to
   `recover`, keeping both fencing declarations and the normal nonce and
   version checks. Combine with `--fleet` for a large catalog.
4. Keep serving disabled. Activation leaves the derived sets unpublished.
   Rebuild using the new active binding, verify a fresh **strict** observation
   and reconcile the group inventory before admitting exits. Discard
   previous observations. Follow the normal rules for ambiguous activation
   or rebuild outcomes. Never rebind a restored Redis run as a restart.

## Config and trust boundary

The linked `main.rs`/`config.rs` wiring adds a dedicated recovery config
section with `fence_path`, `trusted_keys_path`, and the Redis authority/TLS
material selected for the recovery command. Do not reuse the membership
version state path or membership signer trust path for these controls.  The
trusted-key file and fence must be provisioned in owner-private directories;
the module rejects symlink components, non-regular files, broad permissions,
oversized input, and replacement races.  The Redis URL is necessarily used to
connect to the authority and may contain operator credentials, so config debug
and error paths must redact it.  Private signing keys and catalog payloads are
never read or stored by this workflow.  The relay stores only the bounded
approval version and stable deployment/namespace identity.

## Dedicated Redis workflow tests

The executable `tests/recovery_workflow.rs` cases assert through the public
`recover` workflow that:

* a valid approval persists its version before the activation call, and a
  persistence failure leaves the catalog untouched;
* a catalog activation failure leaves the consumed version durable, so a
  restart rejects the same approval and requires a fresh higher version; and
* a held or unknown `EXEC` response reports an ambiguous outcome, retains the
  durable version fence, and never retries the same approval automatically.

The binary-level `tests/recovery_cli.rs` cases cover strict argument rejection,
create-only initialization, missing-fence fail-closed recovery, and the
read-only observation boundary using a loopback connection fixture.

### Rehearse a release before admitting traffic

Use an empty, disposable Redis primary bound to loopback. The fixture uses
plaintext RESP for setup and a local TLS forwarder for the relay CLI.
Keep it separate from the deployment. The backup test saves and restores
synthetic catalog records, changes revocation state and checks the result
of a signed activation. It also verifies an unrelated sentinel key.

From a matching source checkout on Unix, set `TUNNEL_RELAY_BIN` to the
absolute path of the [verified relay](aws-http-production.md#pin-one-verified-build)
and `TEST_PORT` to the dedicated Redis port. Start with a clean shell that
has no deployment credentials.

```bash
set -euo pipefail
: "${TEST_PORT:?set the disposable loopback port}" "${TUNNEL_RELAY_BIN:?set the verified relay path}"
[[ $TEST_PORT =~ ^[1-9][0-9]{0,4}$ && $TEST_PORT -le 65535 ]]
[[ $TUNNEL_RELAY_BIN = /* && -x $TUNNEL_RELAY_BIN ]]
export TUNNEL_RELAY_BIN
export TUNNEL_CATALOG_REDIS_URL="redis://127.0.0.1:$TEST_PORT/"
export TEST_REDIS_URL="$TUNNEL_CATALOG_REDIS_URL"
cargo test --locked -p tunnel-catalog --test redis_recovery --test redis_recovery_races -- --ignored --test-threads=1
cargo test --locked -p tunnel-authority --test recovery_redis -- --ignored --test-threads=1
cargo test --locked -p tunnel-relay --test recovery_workflow --test recovery_backup_rollback -- --ignored --test-threads=1
```

Check that all five test binaries ran nonzero test counts and passed.
Stop the disposable primary afterwards. The CLI override affects the
subprocess cases. The library cases use the checkout. A successful
rehearsal still leaves the operator responsible for restoring a real
backup in isolation and reconciling revocations made since the backup.
