# Default catalog batcher proofs

[AU-CATALOG-PROOF-01](../../../docs/tasks.md#switchyard-connection-and-adapter-checks)
covers the `Carrier::Batches` path in
[batch.rs](../../../crates/tunnel-catalog/src/redis/batch.rs)
at `d7223d51e97c7a339e48133238dc8ccabb2412cc`. Dispatch below means winning
the `SENT` ticket and selecting work for a batch. A lost answer after
that point is ambiguous for an outcome-sensitive write.

## Enforceable properties

| Boundary | What the wrapper establishes |
| --- | --- |
| [Ticket](../../../crates/tunnel-catalog/src/redis/batch.rs#L70) | At most one strong compare-exchange from `WAITING` wins per ticket. Only `SENT` and `GIVEN_UP` compete. Neither can be overwritten. Any number of subsequent attempts adds zero dispatches. |
| [Caller](../../../crates/tunnel-catalog/src/redis/batch.rs#L190) | `has_sent()` tries to give up. A false result precludes any subsequent dispatch on that ticket. A true result means the driver won. The later acquire load after a failed compare-exchange sees a terminal word. |
| [Selection](../../../crates/tunnel-catalog/src/redis/batch.rs#L386) | A receiver observed closed or an item sampled at or after its deadline skips the driver's claim. A previously cancelled ticket also fails. The item is removed and a timeout is attempted. Skipping the claim alone leaves a fresh word waiting. |
| [FIFO](../../../crates/tunnel-catalog/src/redis/batch.rs#L373) | In receive order, the selected prefix followed by the eligible portion of the unprocessed suffix equals the eligible input. A nonfitting head is deferred **before** its eligibility check, then reconsidered first. Pipelines stand alone. Rejection consumes no command capacity. The cap is 64 items, and the 16 KiB test uses estimated sizes. A large first single can go alone. |
| [Replies](../../../crates/tunnel-catalog/src/redis/batch.rs#L426) | For ordered, exact-sized successful results, accepted single `i` owns `[i, i+1)` within its call, starting at zero. A lone pipeline forwards its own `offset` and `count` and owns the entire returned group for `[offset, offset+count)`. Splitting work and senders keeps their order. Reversing the senders and popping answers preserves the pairing. A failed send still consumes that sender's group. |

The [lane](../../../crates/tunnel-catalog/src/redis/lane.rs#L1557) sets
`send_before` before running an operation. This resets a stale ticket even
if the future never runs. [Batches::ask](../../../crates/tunnel-catalog/src/redis/batch.rs#L231)
installs a fresh ticket on **first poll**, before reserving queue space.
It shares that ticket with the queued item. Classify on the same handle
after the **last poll** and completion or cancellation of that ask, before
another reset or reuse. Merely constructing and dropping an unpolled ask
leaves the previous ticket in place. A cloned handle can still refer to an
older ticket. Classification covers the last polled ask, including when an
operation issues multiple commands. The lane's error policy and the
[script fallback](../../../crates/tunnel-catalog/src/redis/lane.rs#L1821)
are outside the proof.

## Reproducible limits

Run the [deterministic tests](rust/tests.rs) with `--only rust` below.
These schedules describe the wrapper with a synthetic clock and sink.

1. **Time can advance during selection.** In `deadline_can_pass_before_the_first_poll`,
   A and B have deadline 2. The clock returns 1 for A and advances to 2.
   A wins. B samples 2 and is refused in that same `gather`. The first
   `send` poll hands A to the sink at 2. There is no recheck before that
   poll. The strict cutoff applies at the per-item sample. A wall-clock
   cutoff at the CAS, first poll, write or execution is stronger.
2. **First poll can precede acceptance.** [run](../../../crates/tunnel-catalog/src/redis/batch.rs#L341)
   polls the send future once before spawning a pending continuation.
   In `first_poll_order_does_not_force_sink_acceptance_order` A is marked
   sent. At tick 1 the sink returns pending without accepting A. It
   accepts B at 2. A resumes and is accepted at 3.
   Cross-batch sink FIFO requires ordered reservation on first poll or
   equivalent serialization. No acceptance, progress or completion time
   follows from the poll or ticket alone.
3. **A short success would shift replies.** In
   `short_success_would_align_the_remaining_answer_to_the_right` the senders
   are A and B. Supply just A's group as a successful result. B receives
   A's group and A gets `closed()`. The loop returns true. This deliberately
   violates the successful-result premise. Whether such a result can arise
   in a real client remains unproved. The wrapper also trusts the length of
   a lone pipeline's vector.
4. **Receiver loss alone has no atomic cutoff.** The receiver can disappear
   between `is_closed` and the driver CAS. If the caller wins the CAS first,
   the driver loses. If the driver wins, dropping the wait or losing the
   answer cannot restore a definite unsent outcome. The two timeout
   outcomes are exercised in `the_same_timeout_has_different_ticket_outcomes`.

The tests use synthetic data only. These observations make no claim about
redis-rs internals. The stronger guarantees of a hard wall-clock handoff
cutoff, transport acceptance order and rejection of malformed successful
reply counts remain open.

## Proof correspondence

[verify.py](verify.py) checks the whole production file's SHA-256 before
extracting anything. Missing or ambiguous source boundaries fail the run.
The temporary dependency-free crate has its own workspace and lockfile.
`Ticket` uses standard atomics. `Ticket`, `Work`, `Work::size`, `send_before`,
`has_sent`, `next`, `gather`, `poll_once` and `request` use the pinned Rust
bodies. The deterministic tests also import `Batches::ask`. For `send`,
the runner takes the original `unzip` and `match results` blocks, makes the
latter generic over a reply group, and directly awaits `request` in place
of the external silence race. The error classification stub only recognizes
the fixture's closed error.

The [fixtures](rust/fixture.rs) supply single-argument length tags, byte
ticks, a FIFO input, observable reply slots, an uninhabited alternate carrier
and an identity `unconstrained` wrapper. [Manual polls](rust/runtime.rs)
use a one-slot mailbox and an explicitly pausable sink. Kani uses a two-item
input behind the first item, opaque pipeline contents for direct forwarding,
and at most two command tags for a generated pipeline. The three
[FIFO checks](rust/fifo.rs) instantiate the same `next` and `gather` with
inline atomic tickets and always-open recipients. The other selection checks
and Rust regressions keep `Waiting` and real `Arc<Ticket>` sharing.

| Kani harness | Domain | Unwind | Covers |
| --- | --- | ---: | ---: |
| `ticket` | Four independent dispatch or cancellation choices on one word | 5 | 4 |
| `reset` | Prior sent or waiting, arbitrary new deadline | 4 | 2 |
| `admission` | Open/closed, cancellation, optional byte deadline at tick 1 | 3 | 6 |
| `follower` | Accepted single then independently cancelled or timed single | 3 | 3 |
| `fifo::boundary` | A, deferred pipeline with arbitrary `usize` offset and count, B | 2 | 2 |
| `fifo::live_pipeline` | Pipeline due after tick 1, then B | 2 | 2 |
| `fifo::refused_pipeline` | Pipeline due at 0 or 1, then B | 2 | 2 |
| `first_poll` | Immediate answer or pending on first poll | 3 | 2 |
| `coalesced` | Two single-command tags with two ordered answers | 4 | 2 |
| `pipeline_range` | Arbitrary forwarded offset, count two, two symbolic values | 4 | 2 |
| `reply_pair` | Two symbolic groups, independent receiver loss | 4 | 4 |

[Ticket](lean/CatalogTicket.lean) counts actual dispatch effects across
arbitrary finite lists of linearized events. [Batch](lean/CatalogBatch.lean)
proves FIFO, shape, count and finite-queue progress. A queue entry records
the observations made when it is finally considered. Deferred work uses
the later sample. [Replies](lean/CatalogReplies.lean) compares the reverse
pop loop with an independent forward assignment, for any set of live
receiver IDs. Assume distinct logical IDs and one queue entry per submission.
The [comparison](Comparison.lean.in) checks actual Rust gather boundaries,
including empty rounds, against Lean for all 216 length-three queues over
six choices per entry. The choices are a small single, an empty pipeline,
an oversized single, equality at deadline, a closed receiver and a prior
cancellation. The verifier inserts only numeric lists into the theorem and
checks its axiom report alongside the general proofs.

The correspondence outside the finite comparison is manual. Kani checks
sequential atomics. The arguments assume a linearization order for the
strong CAS operations, ordinary integer arithmetic without overflow,
successful allocation, a single gathering owner, and FIFO input. They
exclude concurrent memory-model verification, Tokio scheduling, queue
fairness and wakeups, encoding, transport, silence and reconnect behavior,
Redis execution, replay above this wrapper and application side effects.

## Reproduce

Use a fresh shell at the checkout root with Python 3, rustup, curl, shasum,
tar and zstd. The installer requires 11 GiB free, leaving 6 GiB for other
work. The only downloads are the pinned public tools. Fetch the three
scripts from the local Git object, independent of the sibling's current
files. The new private directory under ignored `work/` holds all toolchains,
the one Cargo target, staged source and reports.

```sh
set -eu
umask 077
mkdir -p work
work=$(mktemp -d "$PWD/work/catalog.XXXXXXXX")
pin=541dd60d651e31a79238f4a0b97217e0e3cbc25f
for file in install.sh verify-kani.py verify-lean.py; do
    git -C ../switchyard-formal show "$pin:formal/redis/$file" > "$work/$file"
done
printf '%s  %s\n' bcc5ce27e3ac0ea388335430fb42169f86d33a1815f2d616dc58b815b2a44e92 \
    "$work/install.sh" | shasum -a 256 -c -
export TMPDIR="$work" CARGO_BUILD_JOBS=1
sh "$work/install.sh" "$work/tools"
export RUSTUP_HOME="$work/tools/rustup" CARGO_HOME="$work/tools/cargo"
export RUSTUP_TOOLCHAIN=1.100.1 CARGO_TARGET_DIR="$work/target"
rustup toolchain install 1.100.1 --profile minimal --no-self-update \
    --component rustfmt --component clippy
python3 -I -B formal/redis/catalog/verify.py "$work" --negative
```

Run `--only rust` for Rust checks alone, `--only lean` for the three static
modules, or `--only compare --negative` for both and the generated theorem.
For a short Kani subset use `--only kani --harness ticket --harness admission
--negative`. Use one invocation at a time.

The runner verifies both helper scripts by digest. It reuses the pinned
item extractor, Kani JSON validator and Lean proof auditor. Kani has one
job and a 30-second limit **per harness**. Each Lean process has one thread
and a 30-second limit. An incomplete run, missing report, unreachable
coverage target, unsupported reachable operation, unproved unwind, axiom
dependency or unexpected inventory fails the corresponding positive check.
With `--negative`, expect Kani to print `FAILED` for each deliberate change.
Only the named counterexample in a complete run counts. Lean must fail on
the specified proof diagnostic. The originals stay untouched.

After all processes have finished, clean the dedicated target and this
run's directory in the same shell.

```sh
test "$CARGO_TARGET_DIR" = "$work/target"
cargo clean --locked --offline --target-dir "$CARGO_TARGET_DIR"
test ! -e "$CARGO_TARGET_DIR"
unset TMPDIR CARGO_TARGET_DIR RUSTUP_HOME RUSTUP_TOOLCHAIN CARGO_HOME
rm -r -- "$work"
```

## Development limits

A three-item check with shared tickets initially hit 20 seconds. With
smaller payload tags the shared-ticket boundary passed, including its
control. Additional trials with the pipeline at the head, shared tickets
and allocated payloads hit 30 seconds, both together and separately. Those
trials are inconclusive. The listed FIFO harnesses instead keep each word
inline and split the two deadline domains. The Rust table covers those
cases with shared tickets. No workspace build, live Redis, hosted CI or
deployment is part of this check.

## Local evidence

At `2026-12-28T12:37:49+10:00` on macOS 27.0 arm64 the complete command
`python3 -I -B formal/redis/catalog/verify.py "$work" --negative` passed
on `9d688cbd06700a20c3d03c622e9b60d9cbd5c6fc`. The production source
matched the `d7223d51` blob `3fe79a82ab03b8dfac53b6a0ccdf20287a28c5a4`.
The checks reused one private target and one build job.

| Check | Local result |
| --- | --- |
| Rust 1.100.1 | Proof-source formatting, locked offline strict Clippy for the temporary crate and all 11 deterministic tests passed. Zero ignored. |
| Lean 4.22.0 | 21 named theorems with no axiom dependencies. The 216 Rust traces matched the model, including the boundaries between batches. All 8 mutations failed on the intended diagnostics. |
| Kani 0.69.0, CBMC 6.11.0, Rust beta 2026-12-22 | All 11 bounded harnesses passed and all 31 cover targets were reached. The 12 mutations produced their named assertion failures. The longest reported verification time was 19.15 seconds. |

The Rust controls change the winning word, ambiguity test, strict cutoff,
reverse delivery, deferred head priority, ticket reset, pipeline offset,
single-command order, poll count, follower gate and both pipeline boundaries.
The Lean controls change cutoff, classification, deferral, selection order,
pipeline isolation, offset/count, answer consumption and the batch limit used
for comparison. Separate source-guard checks refused altered file and helper
bytes, missing or duplicate methods and duplicate section markers.
