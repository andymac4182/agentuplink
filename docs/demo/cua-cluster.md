# CUA through a non-owner relay

This opt-in lane runs the existing M5 Linux CUA consumer twice through a real
three-relay production cluster. It creates a fresh Tart guest from `cua-golden`
for each run and controls only the synthetic fixture app inside that guest.
The host never captures or sends input to its own desktop. The ordinary
[`m5-cua-demo.sh`](../../scripts/m5-cua-demo.sh) command keeps its single-relay
default; use [`m5-cua-cluster.sh`](../../scripts/m5-cua-cluster.sh) for the
two-exchange cluster lane. The separate
[`m5-cua-cluster-lease-revocation.sh`](../../scripts/m5-cua-cluster-lease-revocation.sh)
entry point opts into the M5-C05 lease-revocation subcase after those two
exchanges.

The topology is fixed for the proof: the guest's mTLS device session connects
to relay-a, Redis must report relay-a as the current owner, and the HTTP/2
consumer connects to relay-b. Both public listeners bind loopback. The first
consumer run checks the five fixture markers and the existing lease and caller
refusals. The fixture records a completed request before rotation, waits for a
committed data-socket generation change on the same owner session and epoch,
then runs the consumer again with `--reset-entry`. Each run must add exactly
one application click, and the final field must contain the expected text.
Both runs also check the competing authorized controller and the authenticated
caller with no service grant.

The Rust fixture reads current ownership from Redis and samples the production
relay snapshots. Its payload-free proof matches request IDs from a completed
`ingress_remote` exchange on relay-b to an `owner_peer` exchange on relay-a.
The proof also records the session epoch, before and after generations, and
committed rotation count. The Python validator binds both proofs to the fresh
run nonce and start time and rejects missing, stale, changed-owner,
same-relay, uncorrelated, or uncommitted evidence. The 60-second disposable
rotation schedule leaves time for the first CUA action to complete before the
rotation and for the repeated action to finish after it.

## Prerequisites

- Apple Silicon macOS with Tart 2.38.0 and an existing `cua-golden` image.
- A dedicated disposable plaintext Redis reachable through `TEST_REDIS_URL`.
  The fixture seeds a fresh generated namespace and removes it during harness
  shutdown. Do not use a shared or production Redis.
- OpenSSL 3.5 or later with ML-DSA-65, Python 3.11 or later, `curl` with
  HTTP/2, `lsof`, and the guest SSH identity created by `m5-cua-vm.sh golden`.
- Existing guest binaries from the disposable Linux guest build procedure in
  [`cua.md`](cua.md#run-it), placed in `GUEST_BIN_DIR`.
- A locally built `tunnel-test-harness` from this checkout. On this Mac,
  use the Mr Boxington Cargo shim and leave Cargo's target settings unset:

  ```sh
  export PATH="$HOME/Library/Application Support/mbx/bin:$HOME/.local/bin:$PATH"
  command -v cargo
  cargo build --locked -p tunnel-test-harness --bin tunnel-test-harness
  ```

  `command -v cargo` should print
  `$HOME/Library/Application Support/mbx/bin/cargo`.

## Run

From the repository root, after preparing the disposable Redis, golden guest,
and guest binary directory:

```sh
PATH="$HOME/Library/Application Support/mbx/bin:$HOME/.local/bin:$PATH" \
TEST_REDIS_URL=redis://127.0.0.1:63790/0 \
GUEST_BIN_DIR=/tmp/cua-guest-bin \
M5_CUA_CLUSTER_HARNESS_BIN=target/debug/tunnel-test-harness \
  scripts/m5-cua-cluster.sh /tmp/m5-cua-cluster-evidence
```

The lane refuses `KEEP_VM=1` and `M5_C23_RECOVERY=1`, keeps the default CUA
runner's guest cleanup, and does not build a relay binary. Use a new evidence
directory for each run. The harness, guest, certificates, tokens, Redis
namespace, and loopback listeners are all created for this invocation.

## Evidence

`verdict.json` is the overall result. It includes both consumer results, the
exact click deltas (`1`, `1`, total `2`), marker checks, lease and stale-capture
refusals, both controller checks, and the validated cluster proof. The raw
payload-free records are:

- `cluster-rotation-proof.json`: the first request IDs, owner identity, and
  committed replacement observed after a pre-rotation exchange.
- `cluster-final-proof.json`: the same owner identity and generation, the
  post-rotation request IDs, and the final settled owner snapshot.
- `cluster-rotation-validation.json` and `cluster-final-validation.json`:
  fail-closed validation summaries.
- `consumer-first/` and `consumer-second/`: the existing CUA consumer and
  controller evidence for each action.

This lane adds Linux non-owner ingress and rotation evidence. It does not
establish macOS or Windows desktop behavior, backend-disconnect unknown
outcomes, or hosted CI coverage. A live run and the required Rust checks remain
separate acceptance work.

## M5-C05 lease revocation subcase

Run the separate opt-in entry point with the same prerequisites and environment
as the cluster lane:

```sh
PATH="$HOME/Library/Application Support/mbx/bin:$HOME/.local/bin:$PATH" \
TEST_REDIS_URL=redis://127.0.0.1:63790/0 \
GUEST_BIN_DIR=/tmp/cua-guest-bin \
M5_CUA_CLUSTER_HARNESS_BIN=target/debug/tunnel-test-harness \
  scripts/m5-cua-cluster-lease-revocation.sh /tmp/m5-cua-c05-evidence
```

After the two normal CUA exchanges, this mode creates a fresh authenticated
fixture principal and grants it the same service. The principal acquires the
target's input lease; a second authorized principal is refused while it is
held. The harness then calls the tenant-qualified `Catalog::revoke_grant`
path, records the new grant revision, and waits up to five seconds for the
original relay owner to send `PRINCIPAL_SESSIONS_END` with
`AUTHORIZATION_REVOKED`. The former holder's next request must be refused at
the relay. The second principal must then acquire and release a distinct lease
for the same target within 30 seconds, well before the five-minute idle lease
expiry.

The check sends lease acquire/release requests only; it sends no screenshot or
input operation. The guest backend endpoint, serving PID and process start time
are sampled before and after. The Rust proof requires the same relay owner
session and epoch throughout the revoke and control send. The final guest state
must match the state immediately after the second normal exchange. The
revoked holder never sends a release request, so a pass depends on the relay's
principal-end control reaching the device and freeing that target's old lease.
This mode disables the separate M5-C09a residue probe and cannot be combined
with M5-C23 recovery.

The additional payload-free artifacts are:

- `cluster-lease-revocation-signal.json`: tenant-scoped grant revision, exact
  principal-end message and reason, owner session/epoch, control-send counter
  delta and bounded elapsed time.
- `cluster-lease-revocation-consumer.json` and
  `cluster-lease-revocation-validation.json`: the holder/competitor outcomes,
  same-target and distinct-lease checks, no-release/no-input checks, and the
  fail-closed offline validator result.
- `cluster-backend-before.json` and `cluster-backend-after.json`: hashed
  endpoint plus guest process identity used to reject backend replacement.
- `fixture-state-after-revocation.json`: redacted fixture state, which must
  remain equal to the state after the second normal exchange.

The disposable Linux guest passed this drill with the relay and harness at
`15c9b7351` and the guest executable built at local revision `55c2d04aa`. The
published supervisor change is `59554c7f6`. It has the same exit-node and
CUA crate sources, workspace manifest and lockfile. Other peer transport
sources changed during integration. The guest result remains tied to the
original binary. Redis confirmed the
same owner through generation 2. Relay B and relay A matched 16 completed requests before
rotation and 23 after rotation. The former holder received HTTP 404. The
second principal acquired and released a fresh lease on the same target in
1,407 ms. The guest backend process and fixture state stayed stable.

## Lost answer after rotation

Set `M5_CUA_CLUSTER_LOST_ANSWER=1` on the same cluster command to run a
third exchange in the fresh Linux guest. Run lease revocation and M5-C23
recovery separately.

After the two normal exchanges, the guest adapter arms a one-shot drop for
the next successful button-click answer. The consumer acquires a fresh lease
and checks the fixture before clicking once. It must receive HTTP 200 with
`outcome=unknown`, `code=unknown_transport_lost` and `retryable=false`.
It then verifies a fresh capture and releases the lease.

The harness brackets the click with snapshots from the ingress and owner
relays. Both histories must show one additional request with the same ID
after the committed rotation. The guest must record one additional click,
one dropped answer and unchanged fixture text. The extra artifacts are
`lost-answer/consumer.json`, `lost-answer/backend.json` and
`lost-answer/validation.json`. The final cluster proof carries the
correlated request ID and `verdict.json` includes the subcase result.

The Linux arm64 guest run used host harness revision `6e0c3a7cd` and
guest binaries from `55c2d04aa`. The owner reached generation 2 on the same
session. The ingress and owner recorded the same click request, the guest
recorded one successful dispatch and one dropped answer, and the consumer
observed a non-retryable unknown outcome. A fresh capture and lease release
succeeded. The runner removed the disposable guest on exit.
