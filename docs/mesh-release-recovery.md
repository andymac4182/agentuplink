# Shared mesh release withdrawal and recovery plan

The [read-only recovery planner](../scripts/mesh-release-recovery-plan.py)
uses the existing [candidate dry-run bundle](mesh-candidate-release.md) and
the existing #380 `mesh-release.json`. It does not define another release
manifest, publish a release, create or edit Git tags, change a consumer pin,
connect to Redis, or restore data. Keep both outputs outside the checkout and
candidate bundle.

## Resolve the supported predecessor

Pass the checked #381 bundle for the release under review and a read-only
snapshot of consumer pins. The planner verifies the candidate receipt and
staged docs, rechecks the bundled #373 integration and #374 performance
evidence, validates #376 source and profile digests from the exact Git tree,
and regenerates the #380 manifest from its committed source and bundled #377
compatibility evidence.

The previous release name and full commit must agree in both the candidate
receipt and the manifest's `previous` record. The planner resolves that exact
commit and hashes its committed `Cargo.toml` and `Cargo.lock`. The #380
manifest digest binds its prior package and protocol-patch versions and tree
IDs. Its checked compatibility profiles record feature choices and the exact
baseline commit. No branch name, current `HEAD`, floating version, or nearby
tag is used as a fallback.

The pin snapshot is a JSON document, not a downstream checkout:

```json
{
  "schema": 1,
  "consumers": [
    {
      "consumer": "affected",
      "release": "mesh-2",
      "source_commit": "<candidate commit>",
      "manifest_sha256": "<candidate mesh-release.json digest>"
    },
    {
      "consumer": "healthy",
      "release": "mesh-2",
      "source_commit": "<candidate commit>",
      "manifest_sha256": "<candidate mesh-release.json digest>"
    }
  ]
}
```

The selected consumer must match the checked candidate release exactly. A
missing or malformed predecessor in the receipt or manifest, an unresolved
prior commit, or a selected consumer pin that differs from the checked
candidate fails closed.

## Decide rollback or forward recovery

The planner never infers stored-state safety from API semver results. A
state-assessment file must be bound to the exact consumer, candidate, and
predecessor and report all four checks:

```json
{
  "schema": 1,
  "consumer": "affected",
  "candidate_release": "mesh-2",
  "candidate_commit": "<candidate commit>",
  "previous_release": "mesh-1",
  "previous_commit": "<previous commit>",
  "status": "passed",
  "provenance": "synthetic",
  "checks": {
    "cache_format": "compatible",
    "redis_state": "compatible",
    "identity": "unchanged",
    "protocol": "compatible"
  }
}
```

Only `compatible` or `absent` cache state, compatible Redis state, unchanged
identity, compatible protocol state, and an overall passed assessment produce
a controlled rollback **plan**. Missing, unknown, failed, or incompatible
state produces `forward-recovery-required`. An incompatible cache or protocol
does not authorize clearing Redis or resetting identity. A Redis catalog,
deployment incarnation, owner lease, or fencing change that cannot be read by
the predecessor requires a forward fix or an operator recovery procedure that
preserves authority and fences old writers.

The protocol check must include old-to-new and new-to-old traffic, one-peer-at-a-time
replacement with active requests, successful return to the baseline, exact
payload checks, and no duplicate execution. The bundled #373 report is checked
for mixed-version, both-direction, and rolling-rollback coverage. The
[#362](https://github.com/andymac4182/agentuplink/issues/362) fixture still
needs to prove two independently built revisions and the carrier matrix before
any external rehearsal can pass. A `provenance: "synthetic"` assessment only
drives offline controls. Every output remains `planning_only` and marks
`external_rehearsal_required`.

For example, after preparing the pin snapshot and assessment outside the
checkout:

```sh
python3 -I -B scripts/mesh-release-recovery-plan.py \
  --repository /path/to/agentuplink \
  --release-bundle /path/to/mesh-candidate-dry-run \
  --consumer-pins /path/to/consumer-pins.json \
  --consumer affected \
  --state-assessment /path/to/state-assessment.json \
  --reason 'Candidate state compatibility needs review.' \
  --output /path/to/recovery-plan.json \
  --withdrawal-marker /path/to/mesh-2-withdrawn.json
```

The plan names only the selected consumer's proposed target. Other pin records
are copied as unchanged observations; the planner never opens or edits a
downstream repository. If any state check fails, it proposes no downgrade and
records why forward recovery is required.

## Withdrawal marker

The separate marker binds `release`, full `source_commit`, and the SHA-256 of
the existing #380 manifest. An updater must opt in to reading this sidecar and
exclude only that exact identity from future upgrade proposals. A release-name
match with a different commit or manifest digest is a marker mismatch and must
not be silently treated as the same release. The marker does not change an
already-running consumer pin and does not move a healthy consumer away from a
newer release.

The planner installs each output only when the path is new or already contains
identical bytes. It never replaces a different plan or marker, and refuses
paths inside the checkout, candidate bundle, pin snapshot, or state assessment
so release evidence and planning inputs remain unchanged.

## Local development rehearsal

[`mesh-release-rehearse.py`](../scripts/mesh-release-rehearse.py) is an
explicitly development-only driver for the independently built #362 peer
fixtures. It never builds a peer or changes consumer pins, Redis, authority,
release artifacts, or a withdrawal marker. Build the baseline and candidate
fixtures independently as described in
[`mesh-qualification.md`](mesh-qualification.md#pinned-peer-wire-compatibility),
then pass each executable's full source commit and SHA-256:

```sh
python3 -I -B scripts/mesh-release-rehearse.py \
  --baseline-bin /absolute/path/baseline/peer_compat_fixture \
  --baseline-revision BASELINE_COMMIT \
  --baseline-sha256 BASELINE_BINARY_SHA256 \
  --candidate-bin /absolute/path/candidate/peer_compat_fixture \
  --candidate-revision CANDIDATE_COMMIT \
  --candidate-sha256 CANDIDATE_BINARY_SHA256 \
  --affected-consumer affected \
  --healthy-consumer healthy \
  --seed 741 \
  --development-evidence \
  --output /tmp/mesh-release-rehearsal.json
```

The driver checks the binary hashes and embedded revisions, runs the full #362
matrix, and asks that fixture to retain a candidate peer for the healthy
consumer while the affected peer drains an admitted exact-payload read, runs
on the candidate, and rolls back to the baseline. Healthy candidate calls run
before, during, and after the affected path. The output records both exact
revision and executable-digest sequences, the measured
rollback-to-baseline-probe time, the payload digest, and the existing
mutation-count controls that prove the held mutation was accepted once and
neither successor dispatched it again. The original
#362 JSONL report is retained next to the summary as
`mesh-release-rehearsal.json.compatibility.jsonl`; both artifacts bind the
supplied executable digests.

The command requires `--development-evidence` and labels its report
`development-only`. It does not establish or change #380/#381 release
eligibility, even when its peer fixtures came from revisions used in release
work. It proves a local authenticated peer-fixture sequence only; it does not
prove recovery of a real consumer's application state, Redis catalog,
authority, or ownership. Store outputs outside the checkout and retain them
with the independently built peers. The release owner must still run and
review this rehearsal against the exact release pins and separately establish
state safety before any real consumer rollback.

## Remaining acceptance

The [published-revision rehearsal](evidence/mesh/peer-rollback-6e924c2c2-15c9b7351.json)
used `6e924c2c2` as the predecessor and `15c9b7351` as the candidate. Both
are reachable on the main branch. The independently built `tunnel-transport`
fixtures passed all 31 cases with seed 741. The affected peer took 75 ms
to roll back and serve the probe. The healthy peer stayed on the candidate
and returned the exact 96 KiB payload before, during and after the move.
The original fixture handled one held mutation. Both successors reported
zero dispatches of it. All five cleanup checks passed. An earlier trial
using the pre-rebase local baseline `1f3eb1715` took 78 ms.

External rehearsal requires a
supported release and its independently built #362 fixture pair. Before
closing #382, the release owner still needs to:

1. Produce the real #373/#374/#376/#377 evidence and checked #380/#381 bundle
   for the first supported release, preserving its tag and evidence.
2. Build the prior and candidate revisions independently with the exact feature
   and carrier profiles. Run the development-only rehearsal above with the
   exact pins, retain its summary and original #362 JSONL report, then review
   the active traffic, payload, rollback timing, healthy-consumer and
   duplicate-dispatch evidence. This local fixture result does not qualify a
   release or prove real consumer state recovery.
3. Review cache-format, Redis catalog/schema, identity, authority/fencing, and
   protocol-skew state for the actual consumer. Record the exact consumer pin,
   prior commit, recovery time, fixture report, and resulting revisions.
4. Show one affected consumer planning the predecessor while a healthy consumer
   remains on the newer pin. Decide separately who publishes the withdrawal
   marker and how opted-in updaters retrieve it.

The shared workspace Cargo, Clippy, formal, Docker, and live Redis/network
acceptance remains with the root release owner.
