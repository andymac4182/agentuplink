# Default catalog batcher proofs

[AU-CATALOG-PROOF-01](../../../docs/tasks.md#switchyard-connection-and-adapter-checks)
covers the `Carrier::Batches` path in
[batch.rs](../../../crates/tunnel-catalog/src/redis/batch.rs).
The verifier pins the entire checked-out file, including the owned script
adapter from `8855727c` and the read-only transport diagnostics accessor.
It checks both carrier branches of that accessor in source. The Lean and
Kani models cover the batcher's ticket and queue transitions. Historical
comparisons use two earlier snapshots from Git. See
[local evidence](#local-evidence) for each run's scope.

| Source | Check reply counts before delivery | Candidates examined per gather |
| --- | --- | --- |
| Default, checked-out source | Yes | At most 256, including the first |
| `--source 356dab14` | Yes | No bound under replenishment |
| `--source d7223d51` | No | No bound under replenishment |

The owned single-command entry point passes Redis scripts to the same queue.
Its call to `Batches::ask` uses the handle deadline and the same `Work::One`
variant. The Rust bodies extracted by the verifier are byte-for-byte
identical to those at `629b89f4`. The extracted adapter proof covers
the borrowed `ConnectionLike` methods. Production unit tests cover the
[new adapter](../../../crates/tunnel-catalog/src/redis/batch.rs#L150),
including queue cancellation, buffer ownership and nested Redis errors.

Dispatch means winning the `SENT` ticket and selecting work for a batch.
A lost answer after that point is ambiguous for an outcome-sensitive write.

## Enforceable properties

| Boundary | What the wrapper establishes |
| --- | --- |
| [Ticket](../../../crates/tunnel-catalog/src/redis/batch.rs#L73) | At most one strong compare-exchange from `WAITING` wins per ticket. Only `SENT` and `GIVEN_UP` compete. Neither can be overwritten. Any number of subsequent attempts adds zero dispatches. |
| [Caller](../../../crates/tunnel-catalog/src/redis/batch.rs#L207) | `has_sent()` tries to give up. A false result precludes any subsequent dispatch on that ticket. A true result means the driver won. The later acquire load after a failed compare-exchange sees a terminal word. |
| [Adapter](../../../crates/tunnel-catalog/src/redis/batch.rs#L280) | Both request methods pass the handle deadline to `ask`. They clone the command or pipeline. The pipeline keeps its offset and count. A successful single returns the last value of its own group. |
| [Selection](../../../crates/tunnel-catalog/src/redis/batch.rs#L417) | A receiver observed closed or an item sampled at or after its deadline skips the driver's claim. A previously cancelled ticket also fails. The item is removed and a timeout is attempted. Skipping the claim alone leaves a fresh word waiting. |
| [FIFO](../../../crates/tunnel-catalog/src/redis/batch.rs#L404) | In receive order, the selected prefix followed by the eligible portion of the unprocessed suffix equals the eligible input. A nonfitting head is deferred **before** its eligibility check, then reconsidered first. Pipelines stand alone. Rejection costs one scan step. Up to 64 commands can win, and the 16 KiB test uses estimated sizes. A large first single can go alone. |
| [Replies](../../../crates/tunnel-catalog/src/redis/batch.rs#L480) | For ordered, exact-sized successful results, accepted single `i` owns `[i, i+1)` within its call, starting at zero. A lone pipeline forwards its own `offset` and `count` and owns the entire returned group for `[offset, offset+count)`. Splitting work and senders keeps their order. Reversing the senders and popping answers preserves the pairing. A failed send still consumes that sender's group. |

The [lane](../../../crates/tunnel-catalog/src/redis/lane.rs#L1576) sets
`send_before` before running an operation. This resets a stale ticket even
if the future never runs. [Batches::ask](../../../crates/tunnel-catalog/src/redis/batch.rs#L254)
installs a fresh ticket on **first poll**, before reserving queue space.
It shares that ticket with the queued item. Classify on the same handle
after the **last poll** and completion or cancellation of that ask, before
another reset or reuse. Merely constructing and dropping an unpolled ask
leaves the previous ticket in place. A cloned handle can still refer to an
older ticket. Classification covers the last polled ask, including when an
operation issues multiple commands. The lane's error policy and the
[script fallback](../../../crates/tunnel-catalog/src/redis/lane.rs#L1814)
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
2. **First poll can precede acceptance.** [run](../../../crates/tunnel-catalog/src/redis/batch.rs#L380)
   polls the send future once before spawning a pending continuation.
   In `first_poll_order_does_not_force_sink_acceptance_order` A is marked
   sent. At tick 1 the sink returns pending without accepting A. It
   accepts B at 2. A resumes and is accepted at 3.
   Cross-batch sink FIFO requires ordered reservation on first poll or
   equivalent serialization. No acceptance, progress or completion time
   follows from the poll or ticket alone.
3. **A malformed success distinguishes the snapshots.** In
   `malformed_groups_at_delivery` the senders are A and B. At `d7223d51`,
   supplying just A's group gives it to B and reports `closed()` to A.
   Supplying A, B, C gives B to A and C to B. Both schedules return true.
   At `356dab14` and `629b89f4`, both senders get a parse error and delivery
   returns false in either case. In `malformed_pipeline_at_request`, return
   zero or two values for a one-value EXEC. The original forwards the vector
   unchanged.
   Both later snapshots reject either length. These are injected contract
   violations. No real-client short success has been demonstrated.
4. **Receiver loss alone has no atomic cutoff.** The receiver can disappear
   between `is_closed` and the driver CAS. If the caller wins the CAS first,
   the driver loses. If the driver wins, dropping the wait or losing the
   answer cannot restore a definite unsent outcome. The two timeout
   outcomes are exercised in `the_same_timeout_has_different_ticket_outcomes`.
5. **Refusals and the scan budget.** At the two earlier revisions a producer
   could replace each expired follower as soon as the driver freed a slot.
   The selected count stayed at one while the driver kept scanning. At
   `629b89f4` a claimed head can have at most 255 followers examined before
   handoff. An empty scan with more queued work calls `yield_now`. The
   [production tests](../../../crates/tunnel-catalog/src/redis/batch.rs#L704)
   exercise refill and the empty turn. The proof fixture covers selection
   only. Tokio can wait for a concurrent sender inside `try_recv`, and the
   clock can advance between any two samples.

The tests use synthetic data only. These observations make no claim about
redis-rs internals. The stronger guarantees of a hard wall-clock handoff
cutoff, transport acceptance order and fairness under replenishment remain open.

## Adapter schedules

Both [boundary tests](rust/tests.rs) enter the actual `ConnectionLike`
implementation on five independent handles. The tests poll each caller,
inspect its queued command, deadline and range, then supply the queue in
order. A, B and C are claimed together. B drops its future **after** the
claim. Its ticket still says sent. P is the deferred pipeline and S is a
sentinel. Neither can complete with the first group.

| Synthetic sink call | Top-level replies | Expected adapter result |
| --- | --- | --- |
| Singles 11, 12, 13 | 101, 102, 103 | A gets 101 and C gets 103. The failed delivery to B consumes 102. |
| P, two-command transaction `(3, 1)` | MULTI OK, QUEUED, QUEUED, EXEC([201, 202]) | One nested EXEC value in one group |
| P, four ordinary commands `(0, 4)` | 211, 212, 213, 214 | All four values in that order in one group |
| S, single 99 | 250 | S gets 250 and the stream is empty |

Each test uses one of the two P rows. The scripted stream is shared across
calls, with tags independent of the submitted commands. The tests compare
the recorded call, exact vector contents, sentinel and exhaustion separately.
At deadline equality both request methods return a timeout and
neither ticket reports sent. The call shapes are test inputs. No pipeline
builder, RESP decoder or server is part of the fixture.

## Proof correspondence

[verify.py](verify.py) checks the whole production file's SHA-256 before
extracting anything. Missing or ambiguous source boundaries fail the run.
The temporary dependency-free crate has its own workspace and lockfile.
`Ticket` uses standard atomics. `Ticket`, `Work`, `Work::size`, `send_before`,
`has_sent`, `Batches::ask`, the entire `impl ConnectionLike`, `next`, `gather`,
`poll_once` and `request` use the pinned Rust bodies. The synthetic trait
and boxed future have single-threaded signatures. The tests retain the
`unzip` in `send` and directly await `request` in place of the silence race.
At `d7223d51` the runner makes the original `match results` block generic
over one group's type. At both later snapshots it extracts the production
`distribute` and `exact_count` functions verbatim. All three projections
include `COMMANDS`, `BYTES` and `QUEUE` from the selected file. The fixture
treats closed and parse errors as lane loss. It omits the full lane policy.

The [fixtures](rust/fixture.rs) supply single-argument length tags, byte
ticks, a FIFO input, observable reply slots, an uninhabited alternate carrier
and an identity `unconstrained` wrapper. Kani request proofs use checked inline
`VecSlots` variants for zero through four elements; `proof_vec!` initializes a
known variant directly. The reply-pair and reply-three proofs use Kani's
standard `Vec` storage through `proof_vec_std!` for their reverse-pop path.
Their exact extracted `distribute` body runs in a nested module with the
standard vector type, while request proofs retain the finite inline vector
model.
Rust tests use `std::vec::Vec`. The projected `request` body keeps its
production branches and changes only vector constructors.
[Manual polls](rust/runtime.rs)
use a one-slot mailbox and an explicitly pausable sink. The adapter harnesses
use a successful reservation and a permanently pending answer. They check
the first poll, shared ticket and queued fields. The request harnesses use
an independent expected sink call and symbolic answers. Only the executable
Rust tests compose the adapter, selection, request, delivery and sentinel.
The bounded queue holds two items behind the first. The four
[FIFO checks](rust/fifo.rs) instantiate the same `next` and `gather` bodies.
Kani uses a four-slot inline batch, enough for the first item plus both queue
slots, and each FIFO proof checks that its overflow flag stays clear. The
boundary and pipeline checks use single-writer ticket cells. The follower
check keeps a shared `AtomicU8` ticket and observes timeout delivery. The
separate `ticket` and `admission` checks also exercise the production ticket
word. Kani aliases `Arc` to `Rc` in the single-threaded fixture to avoid
reference-count atomics; the executable Rust tests use `std::sync::Arc` and
the original `Vec` batch.

The Kani inventory has 15 harnesses, 43 cover sites and 20 mutations.

| Kani harness | Domain | Unwind | Covers |
| --- | --- | ---: | ---: |
| `ticket` | Four independent dispatch or cancellation choices on one word | 5 | 4 |
| `reset` | Prior sent or waiting, arbitrary new deadline | 4 | 2 |
| `admission` | Open/closed, cancellation, optional byte deadline at tick 1 | 3 | 6 |
| `fifo::follower` | Accepted single then independently cancelled or timed single | 3 | 3 |
| `fifo::boundary` | A, deferred pipeline with arbitrary `usize` offset and count, B. Includes both real shapes. | 2 | 3 |
| `fifo::live_pipeline` | Transaction due after tick 1, then B | 2 | 2 |
| `fifo::refused_pipeline` | Ordinary pipeline due at 0 or 1, timeout observed, then B | 2 | 2 |
| `first_poll` | Immediate answer or pending on first poll | 3 | 2 |
| `adapter_single` | Command tag and optional byte deadline through the first poll | 4 | 3 |
| `adapter_pipeline` | Transaction or ordinary, commands, range and optional byte deadline | 5 | 4 |
| `coalesced` | Two single-command tags with two ordered answers | 5 | 2 |
| `atomic_pipeline` | Two commands, `(3, 1)`, one EXEC with two symbolic members | 5 | 2 |
| `ordinary_pipeline` | Four commands, `(0, 4)`, four symbolic values | 6 | 2 |
| `reply_pair` | Two symbolic groups, independent receiver loss | 4 | 4 |
| `reply_three` | Three symbolic groups, live ends and optional loss of the middle receiver | 5 | 2 |

[Ticket](lean/CatalogTicket.lean) counts actual dispatch effects across
arbitrary finite lists of linearized events. [Batch](lean/CatalogBatch.lean)
models two independent budgets for accepted work and examined candidates.
Its FIFO, shape, count and finite-queue progress theorems cover both.
`scanLimit` says that extending an available prefix beyond the scan budget
preserves the selected group and appends the extension to the untouched
suffix. A queue entry records the observations at its eligibility check.
Deferred work uses the later sample. [Replies](lean/CatalogReplies.lean) compares the reverse
pop loop with an independent forward assignment, for any set of live
receiver IDs. Assume distinct logical IDs and one queue entry per submission.
The general theorem includes both ranges. It does not prove nested EXEC
contents, adapter forwarding or count rejection. The `shortSuccess` witness
describes the unguarded pop loop.
The [comparison](Comparison.lean.in) checks actual Rust gather boundaries,
including empty rounds, against Lean for all 216 length-three queues over
six choices per entry. The choices are a small single, an empty pipeline,
an oversized single, equality at deadline, a closed receiver and a prior
cancellation.

Four longer Rust traces put a live command at position 256 or 257 after
a cycle of closed, deadline-equal and withdrawn followers. Each inner
list starts with the number consumed, followed by the winning tags.
Tag 0 is the head and tag 1 is the final live command. For example,
`[256]` means that all 256 candidates were refused. The test measures
consumption from the queue before and after each gather. These small
singles always fit, so a deferral would fail the test.

| Head | Refused followers | Bounded scan | Earlier scans |
| --- | ---: | --- | --- |
| Live | 254 | `[[256, 0, 1]]` | `[[256, 0, 1]]` |
| Live | 255 | `[[256, 0], [1, 1]]` | `[[257, 0, 1]]` |
| Closed | 254 | `[[256, 1]]` | `[[256, 1]]` |
| Closed | 255 | `[[256], [1, 1]]` | `[[257, 1]]` |

Lean compares the recorded boundaries with its own selection function,
using a budget of 256 for the integrated driver and the available queue
length for the two older snapshots. The verifier checks the axiom reports
for both comparisons. The small Kani queues cannot reach this limit.

The correspondence outside the finite comparison is manual. Kani checks the
shared ticket's sequential atomic behavior, while FIFO-only single-writer
cells model the same transitions without shared access. The arguments assume
a linearization order for strong CAS operations, ordinary integer arithmetic
without overflow, successful allocation, a single gathering owner, and FIFO
input. They exclude concurrent memory-model verification, Tokio scheduling,
queue fairness and wakeups, encoding, transport, silence and reconnect
behavior, Redis execution, replay above this wrapper and application side
effects.

## Report checks

The catalog and workspace runners share [property and summary
validation](../../kani_reports.py) and [synthetic report fixtures](../../kani_fixtures.py).
The catalog keeps its own exceptions for generated code and its checks
against the historical reader.

[reports.py](reports.py) wraps the private copy of the pinned reader in
memory. A harness timeout fails as incomplete before its missing count fields
are examined. A positive result rejects every unreachable assertion except the
exact `kani::rustc_intrinsics::ptr_offset_from::<()>.assertion.1` property
emitted by Kani 0.69.0's `Rc` lowering. That property remains counted in the
report. The only unreachable harness-level exception is
`batch::proofs::atomic_pipeline.panic.2`, Kani's panic endpoint for the
reachable and proved `atomic pipeline result` assertion. Both exceptions stay
counted; synthetic cases reject near matches and all other dead assertions or
harness properties. An unreachable helper `.panic.N` endpoint is accepted
because it records that the corresponding panic path cannot occur; it remains
counted and identified in the report. Every distinct cover must still be
satisfied. Both modes check
warnings, proof and unwind settings, unsupported-operation guards, unresolved
statuses, IDs, counts and the run summary. A successful unsupported-operation
guard alone cannot establish a proof. The audit also checks the expected
names, cover sites, mutation anchors and assertion diagnostics in source.

Each catalog control must produce exactly one matching assertion or panic,
with the expected class, ID suffix, status and complete diagnostic. A second
failure, including an unwind, invalidates the control. Later assertions and
covers cut off by a negative run earn no credit. The synthetic reports include
the unreachable sink helper and mixed failure from the first review. They
check the validator independently of the solver. The earlier run used the
original reader and has not been reclassified.

## Reproduce

### Static audit and isolated Rust

Use a fresh shell at the checkout root. Materialize the pinned reader
from local Git. The source and synthetic report audit needs only Python 3
and the local objects. The default rejects even a known historical digest.
Each `--source` option reads its exact Git object and checks its digest.
The reader and installation scripts come from commit `541dd60d` on
`codex/switchyard-formal`. A single-branch or shallow checkout may need
that object fetched from origin before the offline steps. For example,
`git fetch --no-tags origin 541dd60d651e31a79238f4a0b97217e0e3cbc25f`
obtains the exact revision without changing the checkout.

```sh
set -eu
umask 077
mkdir -p work
work=$(mktemp -d "$PWD/work/catalog.XXXXXXXX")
pin=541dd60d651e31a79238f4a0b97217e0e3cbc25f
git show "${pin}:formal/redis/verify-kani.py" > "$work/verify-kani.py"
verify=formal/redis/catalog/verify.py
python3 -I -B "$verify" "$work" --only audit
python3 -I -B "$verify" "$work" --only audit --source 356dab14
python3 -I -B "$verify" "$work" --only audit --source d7223d51
```

With Rust 1.100.1, rustfmt and Clippy already installed, put their actual
binary directory first for this shell. The verifier uses an isolated Cargo
home, offline lockfile, one job and one target under `$work`. The following
checks require no solver setup. Each negative test must fail on its
designated assertion. The original snippet is restored after the controls.

```sh
export PATH="$(dirname "$(rustup which --toolchain 1.100.1 rustc)"):$PATH"
export CARGO_HOME="$work/tools/cargo"
export TMPDIR="$work" CARGO_BUILD_JOBS=1 CARGO_TARGET_DIR="$work/target"
python3 -I -B "$verify" "$work" --only rust --negative
python3 -I -B "$verify" "$work" --only rust --negative --source 356dab14
python3 -I -B "$verify" "$work" --only rust --negative --source d7223d51
```

### Combined verification after a solver slot is reserved

First reconcile the reviewed `batch.rs` digest with the integration target.
Use the static setup in a fresh shell, then the commands below. They require
rustup, curl, shasum, tar and zstd. The installer requires 11 GiB free,
leaving 6 GiB for other work. Keep this installation private.

```sh
for file in install.sh verify-lean.py; do
    git show "${pin}:formal/redis/$file" > "$work/$file"
done
printf '%s  %s\n' bcc5ce27e3ac0ea388335430fb42169f86d33a1815f2d616dc58b815b2a44e92 \
    "$work/install.sh" | shasum -a 256 -c -
export TMPDIR="$work" CARGO_BUILD_JOBS=1
sh "$work/install.sh" "$work/tools"
export RUSTUP_HOME="$work/tools/rustup" CARGO_HOME="$work/tools/cargo"
export RUSTUP_TOOLCHAIN=1.100.1 CARGO_TARGET_DIR="$work/target"
rustup toolchain install 1.100.1 --profile minimal --no-self-update \
    --component rustfmt --component clippy
python3 -I -B "$verify" "$work" --negative
```

Run `--only rust` for Rust checks alone, `--only lean` for the three static
modules, or `--only compare --negative` for both and the two comparisons.
For a short Kani subset use `--only kani --harness adapter_pipeline
--harness atomic_pipeline --negative`. Use one invocation at a time.

The runner verifies both helper scripts by digest. It reuses the pinned
item extractor, Kani JSON validator and Lean proof auditor. Kani has one job
and a 30-second limit per harness by default. The bounded `admission` harness
uses 60 seconds; `reply_pair`, `reply_three`, `atomic_pipeline`, `coalesced`,
`adapter_pipeline` and `adapter_single` use 120 seconds. `ordinary_pipeline`
uses 240 seconds after completing at 205.01 seconds under shared-host load.
Pass
`--timeout-seconds N` to override the limit for a diagnostic run. Each Lean
process has one thread and a 30-second limit. An incomplete run, missing report,
unreachable coverage target, unsupported reachable operation, unproved unwind,
axiom dependency or unexpected inventory fails the corresponding positive check.
With `--negative`, expect Kani to print `FAILED` for each deliberate change.
Only the named counterexample in a complete run counts. Lean must fail on
the specified proof diagnostic. Pass `--target-dir /path/to/existing/target`
to reuse a warm Cargo target; the runner requires a real directory and keeps
its private `work/catalog.*` staging directory separate. The originals stay
untouched.

### Cleanup

After all processes have finished, clean only this run's dedicated target
and directory in the same shell.

```sh
if test -d "$work/target"; then
    test "$CARGO_TARGET_DIR" = "$work/target"
    cargo clean --locked --offline --target-dir "$CARGO_TARGET_DIR"
    test ! -e "$CARGO_TARGET_DIR"
fi
unset TMPDIR CARGO_TARGET_DIR RUSTUP_HOME RUSTUP_TOOLCHAIN CARGO_HOME
rm -r -- "$work"
```

When `--target-dir` points to a shared target, leave that target in place and
remove only this run's private `work/catalog.*` directory.

## Development limits

The fixed Kani batch and vector fixtures remove allocator work from the
bounded selection and request proofs. `fifo::follower` still proves the shared
ticket and timeout outcome, while separate `ticket` and `admission` proofs
cover the production `AtomicU8` transition behavior. Deadline representatives
preserve the exact `Instant::now() < deadline` predicate for every input byte.
The finite queue has at most two queued entries plus the initial item; it
does not establish behavior for a larger Kani queue. No workspace build,
live Redis, hosted CI or deployment is part of this check.

## Local evidence

### Bounded scan integration

The integration combines the batcher at `629b89f4` with the adapter
checks at `2da5bf7f`. The catalog diagnostics accessor is included in the
whole-file source pin and separately checked as a read-only carrier
projection. The scan comparison has four negative Rust controls.
They stop a turn one item early, charge a refused head twice, let one extra
item through, or make the budget depend on accepted work. Lean controls
include preserving the scan budget on refusal, admitting a 257th item and
reducing the budget only for a closed head. These checks complement
the production refill test, which exercises the real Tokio channel.

The checkout pin is SHA-256
`bdd0ef6a8b431fa341472bc2e579f5fc9855b2e67af7bee41104a27255e6f8d1`.
The `4fe466bd` source audit passed on all three inputs, including 52 synthetic report
checks per input. As separate negative checks, the default refused both
historical snapshots and a changed byte string. The audit rejected each
missing or duplicate declaration of `QUEUE`, initial scan count, loop guard
and counter increment. No solver execution follows from this inventory.

Review of `4fe466bd` found that a custom `assert!` omitted the diagnostic
prefix required by the Rust controls. The scan check now uses `assert_eq!`,
and the source audit requires that form for each named Rust control. Review
also showed that recording only winners could conceal the difference
between consuming 256 then 1 and consuming 255 then 2 on a closed head.
The four traces above now check consumption as well as winners.

The 2026-12-29 FIFO Kani follow-up is below. An unfiltered
`verify.py --negative` attempt passed its Rust and Lean checks but did not
clear all Kani harnesses. This follow-up records the four FIFO harnesses and
does not claim all 15. The earlier runs below cover different production and
proof sources.

### FIFO solver follow-up

On `c4d5e38b` with the pinned macOS Kani 0.69.0 and CBMC 6.11.0 tools, this
selected negative run completed all four FIFO proofs and their mutations:

```sh
python3 -I -B formal/redis/catalog/verify.py "$work" --only kani \
    --harness fifo::boundary \
    --harness fifo::live_pipeline \
    --harness fifo::refused_pipeline \
    --harness fifo::follower --negative
```

| Kani harness | Reached covers | Solver seconds |
| --- | ---: | ---: |
| `fifo::boundary` | 3 / 3 | 3.952 |
| `fifo::live_pipeline` | 2 / 2 | 1.040 |
| `fifo::refused_pipeline` | 2 / 2 | 0.782 |
| `fifo::follower` | 3 / 3 | 2.923 |

All four mutations failed on their named diagnostics. The positive reports
had only classified unreachable panic endpoints: 4 for boundary, 5 for live
pipeline, 1 for refused pipeline and 1 for follower. The report check still
rejects every unreachable assertion and every unclassified check.

The Kani batch has four inline slots for the initial item and the two queued
items in these models. Each proof checks the overflow flag. `sampled_deadline`
maps each arbitrary byte deadline to a representative with the same sampled
`now < due` result. The follower's shared ticket and timeout are observed
through static atomic words. These proofs do not model concurrent memory
ordering, a full 256-entry queue or live Redis.

The unfiltered Kani run did not complete in this follow-up: `coalesced`
reached its 30-second harness timeout, and other root harnesses had separate
cover, unwind or report issues. The focused results above do not clear those
remaining harnesses.

### Review follow-up

The [offline commands](#static-audit-and-isolated-rust) passed with the
proof sources committed as `6e8fdf88e32d2a5646a1cfa80d3ad2bc246bdb30`.
Both runs used Rust 1.100.1, one private target, proof-file formatting,
locked offline Clippy with warnings denied and the isolated library tests.

| Input | Last test output (Brisbane) | Deterministic tests | Expected Rust failures |
| --- | --- | ---: | ---: |
| `d7223d51`, also `b4375418` and `4eaec5c4`, blob `3fe79a82ab03b8dfac53b6a0ccdf20287a28c5a4` | `2026-12-28T13:09:46+10:00` | 15 passed, 0 ignored | 10/10 |
| `356dab14`, blob `c6d14c738591544df3ef0d47a5603a6c21d3ecd5` | `2026-12-28T13:10:58+10:00` | 15 passed, 0 ignored | 12/12 |

All 52 synthetic report cases matched their expected outcomes. A separate
comparison with the reader from `53dcdcb5` agreed on 51. Only the catalog
check rejected a named failure accompanied by a second ordinary assertion.
Both readers rejected the unreachable helper and the collateral unwind.
Source checks rejected changed bytes and missing or duplicate items. All
four adapter mutations propagated into the projection. A separate Rust
metadata check used stand-ins for Kani inputs and cover macros to type-check
both projections and all 20 mutations each. It did not execute a harness.

The `6e8fdf88` run counted Kani coverage sites without invoking the
solver or running the combined Lean comparison. The negative Rust controls
exercise both adapter deadlines, adapter and sink offsets and counts,
lost EXEC, reordered
ordinary values, skipped middle answer and missing sentinel. The second
snapshot adds removal of each count check.

### Historical combined run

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

### Kani completeness follow-up

On the `dff33ed7` baseline with Kani 0.69.0 and CBMC 6.11.0, request proofs
use the four-slot inline vector model. Reply-pair and reply-three use standard
`Vec` storage and the exact extracted `distribute` body. The source audit
accepted 60 synthetic reports and checked all 15 harnesses, 43 cover sites and
20 Kani mutation sites.

All 15 positive harnesses completed in individual timeout groups or a focused
diagnostic run. Every required cover was reached:

| Harness | Covers | Solver seconds |
| --- | ---: | ---: |
| `fifo::boundary` | 3 / 3 | 4.537 |
| `fifo::live_pipeline` | 2 / 2 | 1.085 |
| `fifo::refused_pipeline` | 2 / 2 | 1.453 |
| `fifo::follower` | 3 / 3 | 1.624 |
| `ticket` | 4 / 4 | 3.501 |
| `first_poll` | 2 / 2 | 0.117 |
| `reset` | 2 / 2 | 1.556 |
| `admission` | 6 / 6 | 20.562 |
| `reply_pair` | 4 / 4 | 3.218 |
| `reply_three` | 2 / 2 | 19.028 |
| `coalesced` | 2 / 2 | 81.586 |
| `atomic_pipeline` | 2 / 2 | 55.429 |
| `adapter_pipeline` | 4 / 4 | 13.743 |
| `adapter_single` | 3 / 3 | 6.957 |
| `ordinary_pipeline` | 2 / 2 | 205.008 |

`ordinary_pipeline` timed out at 120 seconds in the grouped run, then passed
with both covers in a focused 240-second run. The committed default cap is
240 seconds from that measurement. The full `--only kani --negative` run
stopped before mutation controls because of the grouped timeout. Therefore all
positive properties and covers have passed, but the 20 Kani mutation controls
remain unverified in this follow-up. The host's free space fell below the
pinned helper's 7 GiB start gate during the parent workspace Rust run, so no
further solver invocation was started here.
