# Redis client proofs

These local checks are opt-in. They concern the shared connection in
[redis-transport](../../crates/redis-transport/src/shared.rs) and the lane in
[redis-twin](../../crates/redis-twin/src/driver.rs). They use synthetic inputs
and never connect to Redis. Neither verifier changes the relay configuration.

## Reproduce

Use a fresh private directory outside the checkout. The installer needs
11 GiB free, including 6 GiB reserved for other work. Use a host with
`rustup`, Python 3.9 or later, curl, tar, zstd and shasum. Run at the
repository root in a fresh shell.

```sh
set -eu
work=$(mktemp -d "${TMPDIR:-/tmp}/redis-formal.XXXXXXXX")
export CARGO_TARGET_DIR="$work/target" TMPDIR="$work"
export CARGO_BUILD_JOBS=1
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0
test ! -e "$CARGO_TARGET_DIR"
cargo check --locked --manifest-path crates/redis-transport/loom/Cargo.toml --lib
test -f "$CARGO_TARGET_DIR/CACHEDIR.TAG"
sh formal/redis/install.sh "$work/tools"
python3 -I -B formal/redis/verify-lean.py "$work/tools" --negative
python3 -I -B formal/redis/verify-kani.py "$work/tools" --negative \
  --harness transport_claim --harness transport_partial_refund \
  --harness transport_reservation --harness transport_withdrawals
```

The initial Cargo check builds only the empty Loom library. This lets
Cargo create and tag the target before a verifier stages files there.
With Rust 1.100.1, `cargo clean` refused to remove a target first created
by the runner because it lacked `CACHEDIR.TAG`.

The first Kani command selects four checks and the corresponding byte-limit
control. Omit all `--harness` arguments for the full inventory. Use
`--crate redis-transport` or `--crate redis-twin` for one client, including
the standalone timer checks with Twin. Omit `--negative` for positive checks
only. A selection must match exactly and must include a control if requested.
By default `--negative` includes every control for the selected harnesses.
For a short run, add one or more `--control` names to select individual
mutations. For example, append `--negative --control transport_collect.bytes`
to a run with `--harness transport_collect`. Use `--help` for all names.
The solver limit defaults to 45 seconds per harness, including controls.
`--timeout-seconds` changes the wall limit without changing the proof bounds.
A timeout fails the command and leaves that proof inconclusive.
Cargo uses its regular dependency cache. For an already populated cache,
set `CARGO_NET_OFFLINE=true` before checking. Neither tool is required for
ordinary Rust builds or tests.

After all verification processes finish, clean the dedicated directory from
the same shell and then exit that shell.

```sh
test "$CARGO_TARGET_DIR" = "${work:?}/target"
cargo clean --locked --target-dir "$CARGO_TARGET_DIR"
test ! -e "$CARGO_TARGET_DIR"
unset TMPDIR CARGO_TARGET_DIR
rm -r -- "$work"
```

[install.sh](install.sh) checks the release archive digests for
[Lean 4.22.0](https://github.com/leanprover/lean4/releases/tag/v4.22.0) and
[Kani 0.69.0](https://github.com/model-checking/kani/releases/tag/kani-0.69.0).
Kani ships CBMC 6.11.0 and requires its own Rust beta dated 2026-12-22. The
script uses an isolated rustup home and checks the compiler against the
release. The project keeps its pinned Rust 1.100.1. The tools directory is
local to the run and must stay in place until all checks finish. The release
pins cover Apple Silicon, Intel macOS and x86-64 Linux. The recorded runs
used Apple Silicon.

## What Lean proves

The Lean files are executable specifications. The correspondence to Rust is
manual. The checker requires every named theorem to pass `#print axioms`
with no dependencies and treats warnings as errors. It builds imports in a
private directory. Seven controls change temporary copies. They must fail the
corresponding proof when a timeout requeues dispatched work, a stale hint
retires a live owner, rejection emits a dispatch, removal releases a slot
with debt, a refund leaves the charge available to return again, the
last publisher loses the FIFO drain cutoff, or collecting a notification
clears the drain deadline.

| Specification | Rust correspondence and guarantee |
| --- | --- |
| [Lifecycle](lean/Lifecycle.lean) | One submission from its wait for capacity through `Driver::gather` or `Request::commit_at`, expiry, receiver loss, a final frame or disconnect. For any finite event list the independent emission counts agree with the phase. At most one admission, handoff and terminal outcome occur. A terminal outcome survives any suffix. A pre-dispatch timeout is unsent. A dispatched timeout is uncertain, including a final frame sampled exactly at the deadline. Withdrawal records the caller leaving, without promising a notification to that caller. |
| [Drain](lean/Drain.lean) | `Room::shorten`, `drain_notice.hear`, `until` and the first `finish`. For any finite interleaving of deadline updates and notification collection, a sample is on time exactly when it precedes the request deadline and every published drain deadline. `Lifecycle.deadline` then classifies late dispatch attempts as unsent and late replies as uncertain. A late drain converts success to timeout and preserves prior errors. |
| [Credit](lean/Credit.lean) | Transport `Taken` charges commands and bytes, with zero caller charge in this abstraction. Twin `Capacity` charges one item, encoded bytes and a caller slot. A queue return and a later slot return are separate events. At every legal prefix, each charge total equals returned plus held and held never exceeds its limit. A closed gate rejects future admissions even after refunds. |
| [Owned](lean/Owned.lean) | Each successful admission adds a fresh logical ticket. Queue, caller or combined refunds can return only the ticket's remaining components. For arbitrary finite action lists, held credit equals the sum of outstanding tickets and stays within each limit. Other tickets are unchanged by a refund, even with equal charges. A returned component stays zero across every suffix. |
| [Cleanup](lean/Cleanup.lean) | For any finite sequence of command, drain and sweep mail, the driver and final publisher can split FIFO rejection at any position. Carrying the cutoff across that split preserves the ordered owners, commands, bytes and timeout classification. A successful exact refill followed by failed command-only and byte-only probes determines both original charges. The example with 13 bytes left shows why another full PING is insufficient. |
| [Reuse](lean/Reuse.lean) | Twin `Driver::withdraw`, `Deadlines::disarm`, `remove` and `vacant`. A waiting index can be released on confirmed withdrawal. This model alone requires the driver to delay removal of a dispatched index until its debt is drained. Arbitrary stale hints and earlier owners' withdrawals leave a replacement live. After removal the old owner can never reoccupy the index. |
| [Wire](lean/Wire.lean) | Transport `Owed.left` and optional parcel, Twin `replies`, `Target::Pipeline.count` and optional producer. Expiry detaches a consumer without deleting a physical position. Expanding grouped requests into one owner per reply commutes with every finite schedule of dispatch, expiry, complete frames and connection loss. Draining one group emits exactly one delivery for a live owner or none for an expired one, and leaves the suffix intact. An independent count of deliveries across interleaved events is bounded by the number of submissions for that identity. Fresh identities exclude duplicate delivery. Excluding a late delivery also requires zero future dispatches for the expired identity. An observed unsolicited frame ends the connection. |
| [Bridge](lean/Bridge.lean) | For one logical submission and arbitrarily interleaved other groups, only a lifecycle commit creates a wire position. Either withdrawal wins and there are no sends or handoff wins and there is exactly one. Terminal stability implies zero further dispatches, which gives zero deliveries from a retired queue. At most one delivery occurs from an empty queue. Rejection at the deadline also precludes later delivery. |
| [Debt](lean/Debt.lean) | For one active index, expiry or a confirmed withdrawal detaches the recipient. While connected, `Wire.consume` must consume the final frame before the index can be reused, even with arbitrary intervening attempts to remove or install. The next installation advances the epoch. Closing discards the index permanently. |
| [Script](lean/Script.lean) | `Shared::script` and Twin `Call::use_source`. Only a complete top-level Redis `NOSCRIPT` authorizes a source attempt, at most once. An unknown result never authorizes another attempt. |

### How to interpret the models

- `Drain` starts with no limit or pending notice. Ticks have already
  been clamped and ordered relative to the clock origin. The model uses
  one sequential observation order up to the first seal. It excludes the
  atomic encoding and races between recording and publishing a notice.
  The Kani clock check covers the encoded boundaries and repeated seals.
- A submission has a fresh logical identity distinct from a reusable storage
  index. `Reuse` labels successive owners with a logical epoch. Rust's bitmap
  stores only an index and the waiting or active bit. We assume a withdrawal
  marks its own `Cell` and the driver consults the current owner's flag.
  `Debt` tracks one group's complete frames in FIFO order. It models the guard
  on removal. Applying this result to Rust depends on correct frame boundaries,
  routing, counts and driver removal decisions.
- The standalone `Credit.legal` premise only bounds a refund by the aggregate
  balance. `Owned` derives that bound for each return from the remaining
  components on the selected ticket. Matching a Rust drop or a summed batch
  refund to the correct tickets remains a correspondence obligation.
  `Cleanup` assumes at most one position per accepted request and that
  every active publisher finishes. A command before the first drain notice
  receives the timeout if the connection timed out. A command after that
  notice receives closure. The notice itself costs no queue credit.
- `Bridge` distinguishes physical frames from caller observations. It assumes
  one ordered RESP2 reply per command. A late completion is modeled
  by detaching the recipient before consuming the frame. Rust may parse
  that frame first and observe expiry in `deliver`. A successful
  handoff is the point of possible execution even
  before the first socket write. An error reply counts as an answer. A dropped
  receiver is abstracted as detached even if Transport keeps its parcel until
  a failed send. The proof does not reconstruct caller observations from bytes.
- A script fallback is a separate submission subject to admission and the
  original deadline. Assume a matching script and identifier, and reserve
  top-level `NOSCRIPT` for a genuine Redis miss before any script effect.
  The model begins after error parsing. Twin splits on ASCII whitespace,
  while Transport splits on a space. For example, Twin recognizes
  `NOSCRIPT\tmessage` with a tab and Transport rejects it.
- Closing the gate means the driver has stopped admitting work. It does not
  reverse earlier claims. Once a pre-admission failure or withdrawal is
  observed, a later refund cannot revive that submission. Transport's
  `Room::enter` can reserve temporary space past a wall-clock deadline.
  Its driver samples the deadline again before handing off.

Temporary occupancy past the deadline is possible. No proof covers liveness,
Tokio scheduling, application side effects, exactly-once execution at Redis
or recovery across connections.

## What Kani checks

[verify-kani.py](verify-kani.py) copies the two clients' source trees to a
temporary workspace in the dedicated target. It preserves `Cargo.toml`, `Cargo.lock`,
the workspace membership and the path dependencies. In each selected private
module it appends one child module pointing at a checked-in proof. Nineteen
harnesses call production methods directly in the two library crates. Twenty-six
more check the Transport caller and driver and the Twin handoff, cache and deadlines
with the abstractions below. The normal build has no proof feature or test
hook. A local Cargo wrapper supplies `--locked` for Kani's own Cargo invocations.

| Proof source | Production boundary and symbolic cases |
| --- | --- |
| [Transport words](kani/redis-transport/words.rs) | `Taken` compares actual packed admission with independent command and byte limits through the configured maxima of 2²⁰ and 2³⁹ − 1. One existing charge and one candidate cover immediate and waiter admission, joint release and refill. A partial return leaves a second live charge intact. `Gone` admits one decision across both orders and repeated attempts, then resets under exclusive ownership. `Left` coalesces notifications over four arbitrary tell or hear operations. |
| [Transport errors](kani/redis-transport/error.rs) | `Gone` is reset before reuse. The harness selects the loss constructor given the sent marker and timeout or closure. Unsent and unknown remain distinct and neither permits script fallback. The loss harness supplies the branch decision. The driver checks below exercise the actual timeout decisions. The caller check exercises disconnection separately. A separate check passes `NOSCRIPT` and `NOSCRIPX` through `Error::answered` and `is_noscript`. |
| [Transport driver](kani/redis-transport/shared.rs) | `Driver::gather` charges one PING to the output only after winning a live claim strictly before both deadlines. Both copy and swap paths return the exact queue charge. Separate `expire` checks cover one queued or one sent request, repeated sent expiry and retained reply debt. `deliver` must classify an expired answer as unknown and take the return sender before publication. |
| [Transport drain](clock.rs) | Three calls to `Room::shorten` retain the earliest deadline with one pending notice. A shorter deadline after collection wakes the driver again. The request deadline remains binding. `finish` rechecks the cutoff, publishes once and seals the result. |
| [Transport caller](caller.rs) | The real `Shared::run` resets a previous sent marker, publishes once, refunds a refusal without signalling loss, and observes explicit parcel loss as unsent or unknown. A pending future owns its receiver until cancellation. Only a winning withdrawal with no earlier notice publishes a sweep. |
| [Transport collection](mailbox.rs) | `Driver::collect` must detect an abandoned command even after its coalesced notification was consumed. A sweep reclaims only cancelled work. A drain notice seals the waiting queue while allowing earlier deadline notices. Later commands are rejected as unsent. The credit probes preserve an unrelated reservation. |
| [Transport shutdown](shutdown.rs) | Driver drop closes the line and signals the head, preserving prior causes. `end` must distinguish unanswered from queued work and skip detached recipients. A timeout with open admission must publish `SILENT`. Cleanup can resume on a second ordinary poll or transfer the remaining FIFO rejection and credit to the last publisher on drop. Timeout or protocol failure survives interruption. An unfinished normal cleanup reports closure. |
| [Transport reply debt](replies.rs) | A detached pipeline owes one or two more frames before the next live caller. `Driver::answer`, `settle`, `deliver` and `progress` must consume the debt, renew the byte budget at the group boundary, return only the next owner's result once and reject a surplus frame. A drain at equality changes the outcome without changing frame ownership. |
| [Transport replies](kani/redis-transport/reply.rs) | `Scanner::fits`, `whole` and `renew` match widened arithmetic for two lengths, an optional request boundary and element costs of one or three bytes. `value_ends` decrements two nested array counts and reports a complete reply only on the final element of both. `Values::next` on a fixed status pair consumes only its allowed prefix of zero or one frame, even on repeated calls after exhaustion. |
| [Twin capacity](kani/redis-twin/capacity.rs) | The harness calls `Capacity::claim` with preloaded queue, byte, slot, waiter and closure fields, including up to 65,536 items, 2³² − 1 bytes and 67,585 caller slots. The oracle checks the exact queue or slot wait reason, component limits, rollback of provisional wide credit, separate queue and permit drops and `Waiting` cleanup. Two accumulated reservations refund at once with three older slots held. A new full-size request waits for a caller slot. |
| [Twin cancellations](kani/redis-twin/cancel.rs) | `Window::callers` and `Cancellations::new` compute a bitmap size covering all indices within the validated queue and batch bounds. Given one initialized word, `mark` and `drain` preserve distinct waiting and active marks, coalesce duplicates and defer when the poll budget is short. |
| [Twin handoff](kani/redis-twin/handoff.rs) | A pre-index withdrawal or wrong parked position blocks `Producer::commit_at`. After a wrong position the current live owner can still commit. A successful commit resists a second attempt. `Target::withdrawn` on a single reply reports the current owner’s cancellation bit and ignores a detached target. `Exchange::take_result` classifies missing packets using dispatch state and moves an arbitrary owned integer out of a completed packet. |
| [Twin indexed withdrawal](kani/redis-twin/handoff.rs) | After parking, withdrawal either wins or follows a dispatch attempt. A commit requires a future deadline and no prior cancellation. One complete cancellation scan must produce a single mark for the correct index and the correct waiting or active map. Equality is too late, and a second commit fails. |
| [Twin retained view](recycle.rs) | Transferring a reusable ticket to a response keeps the caller slot occupied. Dropping the response releases it exactly once. A producer reference or a trim before return or between the check and the push prevents caching. |
| [Twin checkout](checkout.rs) | Checkout of a previously sent, completed cell must clear its packet, output, buffer and ready state. A wake on the old signal with no task installed leaves it pending. Only the first fresh dispatch can succeed. |
| [Twin expiry](kani/redis-twin/lane.rs) | With the producer and value abstractions below, `Target::expire` detaches a single reply or a pipeline, discards partial values and releases the producer exactly once across two expiries and final drop. The count of 1 through 1,024 and the remaining byte budget survive both expiries. |
| [Twin scripts](kani/redis-twin/script.rs) | `Call::use_source` permits one source attempt on a hash miss. Cases cover success, unsent, unknown, server `BUSY` and server `NOSCRIPT`, including another miss after fallback. |
| [Twin bulk replies](kani/redis-twin/wire.rs) | After a validated one-byte bulk, `ArrayLayout::observe` and `following` see an arbitrary seven-byte candidate, then a valid frame. The fast path must stop at a mismatch or truncation for every cut of that suffix. This checks which complete replies qualify for batching. The driver supplies the separate group and byte limits. |
| [Twin deadlines](timers.rs) | A standalone crate includes the production `Deadlines` index directly with ordered `u8` ticks in place of `tokio::time::Instant`. Two out-of-order insertions at ticks 2 and 1, repeated disarm, removal and reuse at tick 3 must preserve the correct owner and due result for every observation tick. |
| [Twin driver hints and expiry](timers.rs) | `Driver::withdraw` sees a delayed active or waiting mark after both maps reuse the same index. Only a currently withdrawn owner in the indicated map may be retired. `Driver::expire` with one unit of work must handle the earlier of a queued and a dispatched request, choosing the latter on a tie. Both paths disarm the active deadline without losing its count, byte budget or occupied index. |
| [Twin reply debt](drain.rs) | `Driver::read` consumes at most one buffered frame of an expired group with 1 to 1,024 outstanding replies and a remaining byte allowance from 0 through 2³² − 1. The driver must leave the following owner intact. Only a complete final reply makes the index available. Too little credit returns `OutcomeUnknown` without advancing the queue. |

The Transport drivers are partial structs. The runner copies production
items from [shared.rs](../../crates/redis-transport/src/shared.rs) and
[request.rs](../../crates/redis-transport/src/request.rs). It checks every
selected header for a unique match before compiling. The models substitute
the surrounding channels, clock and observers. They do not start a runtime.

- **Dispatch and expiry.** The original `Parcel`, its methods and destructor,
  `Owed`, `gather`, `expire` and `deliver` use real deques, buffers, charge
  packing, the sent marker and error constructors. Space is preallocated
  for one batch. A counter sums queue refunds. A sender with fixed receiver
  state records every attempt and rejects a parcel still carrying its own
  sender. A live receiver distinguishes `Some(parcel)` from the explicit
  `None` sent on loss. An open receiver may outlast the withdrawal claim.
  Dispatch and delivery sample tick 1 against independent request and
  optional drain deadlines in 0 through 255. Expiry samples the request
  deadline at a symbolic tick, at or after dispatch for sent work. Its
  optional second sent sweep repeats that tick. Only the sent harness
  seeds and inspects an owed entry. Both run the common refund, deadline
  and outcome checks. These snapshots exclude timer scheduling and
  concurrent withdrawal.
- **Drain clock.** The copied `Room::shorten`, `drain_deadline`,
  `decode_deadline`, `until`, `check_drain` and `finish` use the real
  atomic minimum, zero and maximum sentinels and `Left` word. Nanoseconds
  are modeled by ordered integers, with origin 0 and now 1. A sequential
  `OnceCell` and notification counter stand in for terminal publication
  and wakeup. The clock proof varies three drain deadlines and the request
  deadline over all `u64` ticks. It excludes conversion to platform time.
- **Caller ownership.** The four single-poll checks use `Shared::run`,
  `publish`, `Room::enter`, `Caller` with six of its methods including
  `come_back`, `Waits::drop` and the parcel methods and destructor. A
  14-byte PING has immediate credit behind another reservation. A real
  weak reference to an owner marker must be upgraded across the modeled
  send. A fixed byte slice stands in for the caller buffer. The receiver
  consumes one loss signal or remains pending. The mailbox retains pending
  parcels through caller drop, checks receiver closure before a sweep,
  then drops its parcel and checks that the closed channel accepted no
  notification. The observer starts empty and records either a single
  `None` send or a single pool return with a parcel and no sender. A
  duplicate, a mixed return, an actual answer or a dirty parcel makes the
  observation permanently invalid. Each caller harness checks its expected
  event. Only refusal runs the exact refund and independent excess probes.
  Its cover requires both a clean return and the measured refill. Decoding
  an answer fails these loss-only checks. They exclude blocking admission,
  full reply decoding, the thread-local pool and refunds of accepted work
  by the driver.
- **Collection.** The original `Mail` enum, `Driver::collect`, queue methods
  and `Taken` operate on a one-message receive followed by pending. A
  single slot moves the arrival out of the input buffer. Waiting uses a
  real deque. Parcels carry a closure snapshot. Checks cover a coalesced
  cancellation after the last sweep, a live or cancelled waiting owner,
  a drain notice with no surviving caller and a late publication.
  The command and byte probes run independently after the expected
  refill, preserving the unrelated reservation.
- **Termination.** The original `Driver::poll`, `end`, `Drop`, `poll_last`,
  `Room::reject`, `reject_mail`, `close`, `queue_failure`, `Remaining`
  and `Publishers::drop` run with one slot per waiting and owed queue.
  The model supplies a single terminal result from `step`. The real poll
  method records that result across a pending receive. The inbox has one
  ready position and one possible publication gap.
  In `transport_resume` the first ordinary poll rejects a waiter and
  encounters a gap. Open admission must become `SILENT` and report
  `TimedOut`. A prior drain keeps admission `CLOSED` and reports `Closed`
  for a later command, while the earlier waiter still sees `TimedOut`.
  The model makes the command visible before the second ordinary poll.
  The driver must reuse the saved timeout, return exactly the remaining
  command and byte credit, and complete once before drop. An independent
  reservation remains charged at each refill. No publisher handoff occurs.
  In the separate drop path, release of the last real `Arc` makes the
  delayed message available to `try_recv`.
  The modeled publication guard uses a sequential cell, and the poll
  wrapper imposes no task budget. We assume all active publishers finish.
  Receipt tags observe a single rejection per owner. The model excludes
  the Tokio queue internals and does not establish scheduling progress.
  [Driver schedules](../../crates/redis-transport/src/shared/schedules.rs)
  and [runtime-drop tests](../../crates/redis-transport/tests/shared.rs)
  exercise the real channels.
- **Reply debt.** The original `answer`, `settle`, `deliver` and `progress`
  consume two groups in one or two batches. Four-byte status frames are
  already delimited. Real `Scanner::whole` and `renew` charge a 12-byte
  budget. A tag checks the live recipient, one append, one completion
  and the effect of a drain arriving before the final read. The check
  excludes dynamic buffers, partial frames, `answer_in_place`, the adaptive
  window and downstream channel delivery.

For the Twin expiry proof, `stage_transitions` copies `enum Group`, `enum Target`
and `impl Target` verbatim from [lane.rs](../../crates/redis-twin/src/lane.rs)
into the proof module. It reuses the real array layout. The transition never
inspects a stored owned value, so the harness represents one by a byte.
A modeled producer has a cancellation flag and increments a counter on drop.
This assumes passive payloads and non-panicking destructors. The count
measures ownership release. It cannot establish when a task wakes or what
the real packet destructor publishes.

The proofs use a 64-bit host. They cover finite sequential transitions with
the unwind bounds in each harness. Kani models atomics sequentially. It can
warn about unsupported operations present in the program. Verification must
still rule out reaching those operations. The bitmap check begins **after**
allocation because Kani does not support the standard library's `ptr_mask`
path during lazy initialization. The direct handoff checks use an empty waker
and stop before recycling. They use `ManuallyDrop` to exclude exchange
destruction. An attempted access to the detached cache would fail verification.

The indexed case uses verbatim `Request::commit_at` from
[lane.rs](../../crates/redis-twin/src/lane.rs) and `Exchange::withdraw` from
[handoff.rs](../../crates/redis-twin/src/handoff.rs). It uses the actual
`Producer`, shared cell and signal with no result posted. The partial request
samples tick 1 against an arbitrary ordered byte deadline. Only the initialized
bitmap is supplied as cache state. Both indices range independently from 0 to
31. The real `Cancellations::mark` and `drain` run with a full word of budget.

Two separate checks examine return and checkout with a one-slot
`Capacity` and the real permit transfer. Both assume passive payloads.

- The return check starts after `take_result` marked the exchange reusable.
  It copies `Response`, `Exchange`, `response`, `recycle`, `Drop` and
  `Cache::store` verbatim. An `Arc` represents the ownership of a cell with
  an integer view and no retained bytes. The idle bank is a single sequential
  entry. A trim advances the generation. One case resumes `recycle` just
  after the first generation check to exercise the second check.
- The checkout check starts with an exclusively owned cell in the bank.
  It copies the actual `Cell`, `Exchange`, `Cache::checkout` and producer
  access and commit methods. It uses the real signal, ready byte and buffer.
  The old output is an occupancy tag and dispatch metadata is absent.
  The proof ends before the new producer or ticket is destroyed.

The two snapshots assume the bank transfers the correct cell. There is no
proof of the concurrent queue, full send and wake path, or a complete second
exchange. The [handoff regressions](../../crates/redis-twin/src/handoff.rs)
exercise repeated real checkouts and late notifications after producer loss.

The standalone timer checks copy `Slot`, `Driver::withdraw` and `Driver::expire`
from [driver.rs](../../crates/redis-twin/src/driver.rs) along with the same
`Target` transitions. The waiting and active maps use real `Deadlines` with
ordered byte ticks. Cancellation flags vary independently. Each active
replacement starts with two replies and 16 bytes left. A flag represents
the producer and a marker stands in for a retained layout. Prior completion
and removal are supplied by the harness.

The Twin reply check copies the entire `Driver::read` method into the same
standalone proof crate. A disarmed pipeline precedes a live single caller
in a real index and deque. Two four-byte status frames are already buffered.
The decoder reports one whole frame or a short prefix. A one-frame poll
budget forces a yield before the second frame, which can still belong to
the pipeline. Any socket read, delivery, payload copy or batch completion
fails this check. It covers one driver step with a fixed clock and watchdog,
excluding frame parsing, real I/O and the bulk fast path.

### Report validation

Run the [private synthetic fixtures](test_verify_kani.py) and
[staging checks](test_staging.py) without Cargo, a verifier installation
or any service. Use a temporary directory outside the checkout.

```sh
python3 -I -B formal/redis/test_verify_kani.py
python3 -I -B formal/redis/test_staging.py
```

The staging tests compare the manifest, lockfile and both client source
trees with their private copies, allowing only proof imports. They check
the harness names and the production `owed.left` call. For each control
they check the selected harness, mutation and copied excerpts, then
interrupt the runner immediately before Kani and verify restoration.
The tests cannot establish that the proof adapters type-check or that
any cover or assertion is reachable.

The [pinned Kani export](https://github.com/model-checking/kani/blob/64ba3483a3c3383f5d6d1b2fc3360fc9b2799567/kani-driver/src/frontend/schema_utils.rs)
gives a success count and lists the other property IDs. The runner checks
the selected inventory, status buckets, failure IDs, counts and summary.
It requires **zero unreachable checks** for a positive run, including in
helpers, nested modules and standalone timer functions. It cannot infer
from a function name that an unreachable check is immaterial. Each declared
cover needs a distinct satisfied `.cover.N` ID. The validator checks each
unsupported-operation guard against its `.unsupported_construct.N` ID and
rejects non-list diagnostics. A misplaced unwind or unsupported ID cannot
supply coverage or a successful guard.

Both modes reject incomplete runs, caveats, warnings including truncation,
unresolved statuses, failed or unresolved unsupported-operation guards and
collateral unwinding failures. A guard marked `SUCCESS` means the operation
was excluded. The runner lists these guards and requires other successful
checks for a proof. A changed diagnostic or new unreachable property needs
review before counting the run.

With `--negative` the runner mutates a private copy of one production
module at a time. It requires the named Rust panic or assertion to fail.
Multiple ordinary assertions can fail together, for example when a lost
budget reset also prevents the next answer. A mutant can stop downstream
assertions and covers. The runner lists any such unreachable checks and
credits only the named counterexample. A compile error, timeout, unsupported
operation or different assertion cannot substitute for that failure.

- Transport controls exceed admission by one byte, lose a claim, skip
  abandoned mail, bypass cancellation coalescing, drop a reservation
  refund or a terminal refund, miss a shutdown wake, or retain a reply
  budget across groups. Four further controls refund either one extra
  byte or one extra command on a cancelled arrival or refused publication.
  Others retain a sender on refusal or return, lose the explicit loss
  signal, ignore an earlier drain deadline, confirm a late answer, discard
  a protocol failure, forget the pending result or lose the FIFO cutoff
  on handoff. The three `transport_resume` controls force `CLOSED` on
  timeout, repeat `step` on the second poll, or substitute `Closed` for
  the saved timeout.
- Twin controls accept a stale hint, free an index early, cache a shared
  cell, retain a ready signal, mark the wrong index, reverse the sent-bit
  classification or leave a producer attached at expiry.

The runner regenerates the copied transitions after each mutation.
Kani prints `FAILED` for the deliberate counterexamples. The runner checks
them separately from the positive harness results.

These checks do not explore scheduling, task wakeup races, the Tokio
clock, full RESP decoding, the entire driver loop, or every path to the
checked states. Use the existing client tests and Loom checks alongside them.

### Limits observed while developing the proofs

The old extraction failed against `6c128114` at `Driver::deliver`. The first
updated caller runs timed out after 45 seconds per harness. A refusal-only
trial also timed out at 42 seconds. The current checks separate acceptance
from refusal and the two cancellation outcomes. They reject any access
to the reply decoder on the loss paths. A combined copy and swap dispatch
experiment was inconclusive at 44 seconds. Both paths have the same
assertions and separate coverage targets.

On the local Mac, trials with a fragmented RESP scanner and arbitrary server
error text exceeded 70 seconds. A two-item Transport iterator trial exceeded
120 seconds. The larger three-slot timer experiment was stopped before a
verdict. An early Twin script run hit an unwind assertion in byte comparison.
The checked-in bound of ten covers the eight-byte code with unwinding checks
still enabled. The initialized bitmap assumption above avoids a separate
unsupported operation.

A single Transport harness combining the queue sweep, handoff and both
expiry sweeps exceeded 120 seconds. With the checks split, a bound of two
hit a loop in Rust's byte swap. With a larger bound, the dispatch trial
and an expiry trial with symbolic selection between queued and sent
snapshots each exceeded 240 seconds on a busy machine.
These checks use five with unwinding assertions enabled, separate initial
queues and space already allocated for the batch. An earlier repeated
queued-expiry trial exceeded 300 seconds. Its retry was interrupted without a
verdict. The repeated queued case again timed out after 36 seconds on the
joined driver. Only one queue sweep is checked in Kani. Two sent sweeps
remain covered. The driver regression tests exercise real Tokio channels.

A collection trial with a dynamically allocated arrival vector timed out
at 32 seconds. The one-slot input above preserves the reviewed single
arrival schedule. It excludes batches of arrivals. A trial of the reply
debt check with dynamic payload buffers was inconclusive at 30 seconds.

An indexed withdrawal trial constructing the full Twin cache was incomplete
at 24 seconds. The checked version supplies only its initialized bitmap.
A combined publication and cache trial reached a 52-second outer limit.
A return trial with the full packet timed out at 32 seconds and a checkout
trial with it timed out at 28 seconds. Combining the modeled return and
checkout paths was also inconclusive at 31 and 32 seconds. The two checks
above have separate entry conditions.

Trials of the full concrete pipeline type exceeded 120 and 300 seconds.
Even a detached group exceeded 300 seconds. These timeouts establish no
result for those concrete paths. The counted producer, deadline index and
exclusive handoff checks have separate boundaries. The ordinary Twin test
`expired_retained_group_drains_only_its_remaining_wire_positions` also
exercises the real driver with late replies.

## Companion checks

Use the same dedicated target and project Rust toolchain before cleanup.
The shell lint step also uses ShellCheck.
These commands exclude Transport's live Redis suite and leave Twin's
live cases ignored. The shared contract probes use in-memory streams and
a paused clock. Lease acquisition and return are outside the formal proof scope.

```sh
cargo --locked fmt --all -- --check
rustfmt --edition 2024 --config skip_children=true --check formal/redis/kani/*/*.rs formal/redis/*.rs
sh -n formal/redis/install.sh
shellcheck formal/redis/install.sh
cargo clippy --locked -p redis-transport -p redis-twin --all-targets -- -D warnings
cargo test --locked -p redis-transport --lib --test connect --test lease --test shared -- --test-threads=1
cargo test --locked -p redis-twin --lib --test redis -- --test-threads=1
cargo test --locked -p redis-transport -p redis-twin --doc -- --test-threads=1
cargo run --locked --manifest-path tests/redis-transport-contract/Cargo.toml
cargo run --locked --manifest-path tests/redis-transport-contract/Cargo.toml --features transport
cargo --locked fmt --manifest-path crates/redis-transport/loom/Cargo.toml -- --check
cargo clippy --locked --manifest-path crates/redis-transport/loom/Cargo.toml --all-targets -- -D warnings
cargo test --locked --manifest-path crates/redis-transport/loom/Cargo.toml --tests -- --test-threads=1
python3 -I -B formal/redis/verify-loom.py --negative
```

Clippy covers the normal crate targets. Kani compiles the injected proof
modules, which need the separate formatting check. The existing Loom suite
uses the Transport words with Loom atomics. Its three-caller case has a
preemption bound of two. The two-thread
[claim and mailbox tests](../../crates/redis-transport/loom/tests/claims.rs)
exercise both dispatch winners and reuse after the previous owner has exited.
The mailbox test assumes one reservation for B and one for C. It uses a
release/acquire publication bit for C, an independent receiver-closed bit,
and a final collection after publication. It requires witnesses for a
delayed coalesced cancellation, an already visible coalesced cancellation,
and a separate notification. It models the driver's decisions around the
real `Left`, `Taken` and `Gone` words. Tokio's mailbox and scheduling are
outside Loom. See [AU-FORMAL-01 in the task tracker](../../docs/tasks.md)
for local evidence and the revisions checked.

[verify-loom.py](verify-loom.py) runs both claim models on the original
source, then with `--negative` tests two private copies of `words.rs`.
The first replaces the dispatch compare-and-exchange with a load and
a conditional store. Both the caller and driver must report winning in
one execution. The second changes `Left::tell` from `AcqRel` to `Acquire`.
The sweep must then miss a cancelled caller in one execution. The runner
requires each specific test and assertion to fail, then runs both original
models again. Each Cargo invocation has a 45-second limit. Run the ordinary
Loom suite first to populate the build cache.

## Local verification

### Pending checks on `c5e60ea9`

The join at `6e42b35a` includes the driver at `95915fec`. Comparing the
14 staged Rust files at the two production revisions changed only the
call in `Driver::answer` to `self.scanner.scan(rest, owed.left)?`.
The lease changes are outside these excerpts. With `transport_resume`,
all 30 mutation sites matched once and restaging restored the original
excerpts. The scanner adapters and actual parser verification are separate
from this comparison.

At `f05213e57633e8a2021446ed5dbf02ccae4a07ff` the Transport and Twin
source trees are `174c9ff8e03863dbd96349811f3eee79172db91e` and
`443498979dbe24cad4f247fcba7a892fa3e35630`. The inventory requests
27 Transport harnesses, 77 covers and 23 controls, plus 18 Twin harnesses,
56 covers and seven controls. **Solver verification remains pending.**
A private Rust type check at that revision reproduced four `E0061` errors
in the Transport proofs. Three `Scanner::whole` calls still lack the debt
argument and `Frames::scan` still accepts only the input slice. The count
passed through both adapters must include the current frame and only the
remaining top-level replies of that same request. Only the final frame
can use the last byte. Recheck the adapters and the extra nonfinal cover
before running the solver. Full parser behavior is separate.

The [synthetic fixtures](test_verify_kani.py) exercise the report reader
only. A private native fixture with concrete inputs exercised the two
resumption paths and detected each of the three mutations. It supplies a
terminal step and a delayed publication, with no executor, I/O or solver.
To check both paths and the three mutations with the pinned verifier, use
the reproduction environment above and run

```sh
python3 -I -B formal/redis/verify-kani.py "$work/tools" --negative \
  --harness transport_resume
```

A separate native check exercised the caller and expiry harnesses with
the two proof-side scanner modules excluded. In a private stage it supplied
concrete inputs in place of symbolic values, logged the cover labels and
recorded entry to each explicit `assert!` in the selected functions before
evaluating it. The counts below are per harness. They include shared send,
setup and result checks in the respective caller or expiry model. They
exclude production assertions, compiler checks, panic paths, dependencies
and any other helpers. They cannot certify Kani reachability.

| Harness | Inputs | Distinct cover labels | Selected assertion sites visited |
| --- | --- | --- | --- |
| `transport_caller_loss` | both claim states | 2 | 16/16 |
| `transport_caller_refusal` | one refused send | 1 | 21/21 |
| `transport_caller_drop` | both prior notice states | 2 | 19/19 |
| `transport_sent_drop` | both prior notice states | 2 | 19/19 |
| `transport_queued_expiry` | deadline and tick (2,2), (1,2), (2,1) | 3 | 10/10 |
| `transport_owed_expiry` | deadline, tick and repeat (2,2,0), (2,3,1), (2,1,0), (2,2,1) | 3 | 13/13 |

All six registered caller mutations failed at the named assertion in
these samples. Three additional local mutations duplicated the loss
signal, published a sweep before receiver close or skipped the pool
return on refusal. Each was detected. An earlier draft detected a retained
sender only at the later signal check. Testing the return event first
restored the named failure without dropping either check.

**Client checks.** On the same sources, ordinary workspace formatting,
standalone proof formatting, Transport library Clippy and Twin all-target
Clippy passed with Rust 1.100.1 and warnings denied. Six focused Twin
tests passed. The normal filtered Transport test build hit its 38 s cap
compiling a development dependency before any test ran.

A private test binary then ran 19 existing Transport tests. Its entry
point used `src/lib.rs` plus the shared integration tests as a separate
module, the unchanged client sources and the workspace lockfile.
`cargo rustc --locked --offline` passed `--test` to that binary with
Tokio's `test-util` and `rt-multi-thread` features, without the test-only
TLS provider build. The final build used `clippy-driver` as workspace
wrapper with `-D warnings -D clippy::all` and took 10.02 s under a 23 s
cap. A single test thread passed the following cases in 0.04 s under
an 8 s cap.

- Eleven shared schedules covered withdrawal, loss before and after
  dispatch, publication refusal, driver drop and interrupted cleanup.
- Two shared integration tests covered silence and timeout classification.
- One in-place reply test kept the budget with its request. Five budget
  tests covered exact fills, splits, an expired owner, the input cap and
  mandatory bulk trailers, using in-memory streams or a direct scanner.

No live Redis or full workspace test ran. A new solver run is pending.
The results below predate both the new harness and the stricter checks
on helpers and collateral diagnostics.

### Driver at `6c128114`

The checked revision was `9947c02e4a897282b049003a264896a639cc9f9e`.
The Transport and Twin client sources and the shared contract tests match
`6c128114fd2ba0d1de3770e0c142226e1f160245` (includes `d7223d51`).
The source tree IDs under `crates/redis-transport/src` and
`crates/redis-twin/src` are `bb975e211433d833d101b9cf28931d5de6a9dc80` and
`443498979dbe24cad4f247fcba7a892fa3e35630`, respectively.
The checks ran on macOS 27.0 arm64 with project Rust 1.100.1, one build job,
one test thread, a single target and the isolated verifier versions above.
The client checks had a 75 s outer cap, Lean 45 s, Loom 65 s and the
contract pair 65 s. The Lean runner allows 30 s per source file.
A separate staging comparison matched the manifest, lockfile, original
source bytes apart from proof imports, and 67 full excerpts. All 27
mutation sites matched once and were restored after extraction.

| Check | Local result | Run |
| --- | --- | --- |
| Lean | All 77 theorems passed the axiom audit. All seven mutations were rejected. | `leanFinal-20261228T021707Z-42432` |
| Loom | Seven models passed. Both claim models passed before and after the two expected counterexamples. Formatting and strict all-targets Clippy passed for the standalone crate. | `loomFinal-20261228T021647Z-41445` |
| Clients | 92 Transport and 138 Twin tests passed, including two Twin doctests. The two live Twin tests stayed ignored. Workspace and proof formatting, shell syntax, ShellCheck and strict all-targets Clippy for both clients passed. | `clientFinal-20261228T021627Z-40738` |
| In-memory contract | 78 passing probes per client on paused time. | `contractFinal-20261228T021722Z-42996` |

Kani verified all 44 distinct harnesses and reached all 130 coverage
targets. Transport accounts for 26 harnesses, 74 covers and 20 mutations.
Twin accounts for 18 harnesses, 56 covers and seven mutations.
Each mutation failed at its specified assertion. In particular, both
`transport_collect` and `transport_caller_refusal` rejected each of the
`.bytes` and `.commands` mutants independently.

To reproduce a row, pass one `--harness` per name to the Kani command
above. Use `--negative` when the control count is nonzero. The two
refusal runs repeat the same positive case, counted once in the totals.
For `finalK16` select `--control transport_caller_refusal.bytes` and
`--control transport_caller_refusal.commands`. For `finalK17` use
`--control transport_caller_refusal` and `--control transport_caller_refusal.sender`.
The two limits are the per-harness `--timeout-seconds` value and an outer
wall cap on the whole group (GNU timeout, three-second kill grace).
The longest time is Kani's reported verification time for a single case
in the group, including controls, rounded to milliseconds.

`finalK13-20261228T023019Z-73053` was inconclusive at 45 s. The caller
retry below used the same sources, assertions, covers and unwind bounds.
Only completed runs appear in this table.

| Run | Selected harnesses | Covers | Controls | Limits (s) | Longest (s) |
| --- | --- | ---: | ---: | ---: | ---: |
| `finalK01-20261228T021737Z-43586` | `transport_lost_reply`, `transport_reservation`, `transport_partial_refund`, `transport_claim`, `transport_withdrawals` | 12 | 1 | 45 / 94 | 2.126 |
| `finalK02-20261228T021753Z-44278` | `transport_script_code` | 2 | 0 | 45 / 94 | 26.860 |
| `finalK03-20261228T021822Z-45383` | `transport_reply_budget`, `transport_reply_cursor`, `transport_nested_reply` | 9 | 0 | 45 / 94 | 6.197 |
| `finalK04-20261228T021836Z-45950` | `transport_collect` | 3 | 3 | 45 / 112 | 28.914 |
| `finalK05-20261228T022025Z-49168` | `transport_shutdown`, `transport_notices`, `transport_drain` | 11 | 2 | 45 / 98 | 32.645 |
| `finalK06-20261228T022141Z-53111` | `transport_gap` | 2 | 2 | 45 / 106 | 26.628 |
| `finalK07-20261228T022304Z-57521` | `transport_terminal`, `transport_interrupted` | 4 | 2 | 45 / 108 | 30.724 |
| `finalK08-20261228T022434Z-62562` | `transport_dispatch` | 5 | 1 | 45 / 100 | 34.725 |
| `finalK09-20261228T022604Z-65647` | `transport_dispatch_swap` | 5 | 0 | 45 / 94 | 38.292 |
| `finalK10-20261228T022709Z-66665` | `transport_queued_expiry`, `transport_owed_expiry` | 6 | 0 | 45 / 102 | 28.171 |
| `finalK11-20261228T022826Z-68697` | `transport_ready_reply` | 4 | 2 | 45 / 108 | 7.475 |
| `finalK12-20261228T022904Z-70087` | `transport_reply_debt` | 4 | 1 | 45 / 94 | 39.014 |
| `finalK13-20261228T023533Z-88695` | `transport_caller_loss` | 2 | 1 | 55 / 118 | 43.059 |
| `finalK14-20261228T023634Z-90816` | `transport_caller_drop` | 2 | 1 | 55 / 118 | 39.066 |
| `finalK15-20261228T023749Z-96107` | `transport_sent_drop` | 2 | 0 | 55 / 75 | 30.795 |
| `finalK16-20261228T023824Z-96816` | `transport_caller_refusal` | 1 | 2 | 45 / 118 | 30.011 |
| `finalK17-20261228T024000Z-99793` | `transport_caller_refusal` | 1 | 2 | 45 / 118 | 32.346 |
| `finalK18-20261228T023112Z-74722` | `twin_hint_bounds`, `twin_hint_drain`, `twin_claim`, `twin_batch_refund` | 12 | 0 | 45 / 94 | 7.686 |
| `finalK19-20261228T023147Z-76655` | `twin_commit`, `twin_lost_reply`, `twin_owned_delivery`, `twin_hint_owner` | 9 | 1 | 45 / 94 | 3.478 |
| `finalK20-20261228T023209Z-77772` | `twin_recycle`, `twin_checkout` | 7 | 2 | 45 / 102 | 7.252 |
| `finalK21-20261228T023253Z-80013` | `twin_indexed` | 4 | 1 | 45 / 106 | 33.512 |
| `finalK22-20261228T023404Z-85194` | `twin_expiry`, `twin_script_fallback`, `twin_bulk_prefix` | 10 | 1 | 45 / 94 | 2.600 |
| `finalK23-20261228T023421Z-86241` | `twin_timer_withdrawal`, `twin_timer_priority` | 7 | 1 | 45 / 94 | 7.895 |
| `finalK24-20261228T023449Z-87677` | `twin_timer_retirement` | 4 | 0 | 45 / 94 | 7.610 |
| `finalK25-20261228T023458Z-87829` | `twin_reply_debt` | 3 | 1 | 45 / 94 | 13.342 |

The formal results exclude the [incomplete experiments](#limits-observed-while-developing-the-proofs),
lease acquisition and return, and progress for a publisher that never
completes. The 13 ordinary Transport lease tests are part of the client
count. This run used no live Redis, autoscaling, full workspace tests or
hosted CI.

### Earlier driver on `d9e25628`

The table records runs at `9ab938809b48352833a9240d29d084bf9b5bd84d`.
Both production clients and the contract probes match
`d9e25628466ed971cf52cef4483a483111601c05`. These were local runs on
Apple Silicon with macOS 27.0, Rust 1.100.1, one build job and one test
thread. The formal tools used the pins above.

| Check | Result | Run |
| --- | --- | --- |
| Lean | 62 named theorems without axiom dependencies in eight files. All five mutations broke the expected proofs. | `leanFinal-20261228T012703Z-19080` |
| Kani | 36 harnesses passed and all 109 coverage targets were reached. Each client had 18 harnesses. Transport reached 53 targets and Twin reached 56. Kani detected seven mutations per client. | Groups below |
| Loom | Two claim and mailbox models plus all five word models passed. Formatting and strict Clippy passed for the isolated crate. | `loomFinal-20261228T012647Z-18936` |
| Client tests | Transport passed 74 tests and Twin passed 140, including two doctests. The run included the ignored loopback tests with Redis 8.10.3. Workspace formatting, proof formatting, ShellCheck and strict all-targets Clippy for both clients passed. | `rustFinal-20261228T012439Z-18107` |
| Contract | 78 cases passed in each client mode. | `contractFinal-20261228T012654Z-18993` |

The follow-up revision `897b4e95357e6b1ce8de7a774baabf9ef4f91147`
added the Loom control runner and documentation. It left the clients,
models, Lean and Kani checks unchanged. In
`loomControlFinal-20261228T013824Z-42534` the runner detected both
mutations at the intended assertions. Both claim models passed before
and after mutation. Formatting, strict Clippy and all seven Loom tests
passed again.

Kani ran serially with a 45-second limit per harness. To repeat a group
use the command under [Reproduce](#reproduce) with one `--harness` for
each name in its row. Include `--negative` only for rows with controls.
The counts below include each registered harness and control exactly once.

| Run | Harnesses | Covers | Controls |
| --- | --- | ---: | ---: |
| `finalK01-20261228T012713Z-19188` | `transport_reservation`, `transport_withdrawals`, `transport_claim`, `transport_partial_refund`, `transport_lost_reply` | 12 | 1 |
| `finalK02-20261228T012729Z-19675` | `transport_script_code` | 2 | 0 |
| `finalK03-20261228T012758Z-20786` | `transport_reply_cursor`, `transport_reply_budget`, `transport_nested_reply` | 9 | 0 |
| `finalK04-20261228T012817Z-23391` | `transport_collect`, `transport_shutdown` | 7 | 2 |
| `finalK05-20261228T012859Z-24354` | `transport_dispatch` | 5 | 1 |
| `finalK06-20261228T012942Z-24854` | `transport_queued_expiry`, `transport_owed_expiry`, `transport_ready_reply` | 9 | 0 |
| `finalK07-20261228T013014Z-25179` | `transport_reply_debt` | 3 | 1 |
| `finalK08-20261228T013044Z-25652` | `transport_caller_loss` | 3 | 1 |
| `finalK09-20261228T013134Z-26205` | `transport_caller_drop` | 3 | 1 |
| `finalK10-20261228T013215Z-27019` | `twin_claim`, `twin_batch_refund`, `twin_hint_bounds`, `twin_hint_drain` | 12 | 0 |
| `finalK11-20261228T013241Z-29927` | `twin_commit`, `twin_lost_reply`, `twin_owned_delivery`, `twin_hint_owner` | 9 | 1 |
| `finalK12-20261228T013307Z-31034` | `twin_recycle`, `twin_checkout` | 7 | 2 |
| `finalK13-20261228T013340Z-32807` | `twin_indexed` | 4 | 1 |
| `finalK14-20261228T013430Z-34311` | `twin_expiry`, `twin_script_fallback`, `twin_bulk_prefix` | 10 | 1 |
| `finalK15-20261228T013455Z-35523` | `twin_timer_priority`, `twin_timer_withdrawal` | 7 | 1 |
| `finalK16-20261228T013523Z-36463` | `twin_timer_retirement` | 4 | 0 |
| `finalK17-20261228T013534Z-36823` | `twin_reply_debt` | 3 | 1 |

The results cover the stated transitions and assumptions. The
[incomplete experiments](#limits-observed-while-developing-the-proofs)
remain open. At that revision uncharged drain markers could accumulate
and dispatch could precede the check for an expired drain. The later
[drain schedules](../../docs/testing.md#shared-redis-drain-schedules)
address both observations. These runs excluded the full workspace test
suite and hosted CI.
