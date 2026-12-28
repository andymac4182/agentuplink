# Redis connection lease accounting

AU-REDIS-LEASE-01 covers the dedicated connection pool in
`crates/redis-transport`. The reference driver is
`95915fecacef80e77f2e7010e56546c40090b6a4`. This branch starts at
`a83fe18a`, which still has the three earlier behaviors below. Use the
reference commit when reading the Rust map.

**The acquisition mailbox and the owner's line are separate.** With
`waiting = 1`, at most one caller can be admitted and at most one message
can occupy the mailbox. Two abandoned entries can also be in the owner's
line just before a sweep. The order guarantee starts when a caller
registers for the publication turn.

## Reproduce locally

From the repository root, set `LEAN` to the absolute path of an isolated
Lean 4.22.0 binary. With the four commit objects already local, run

```sh
python3 -I -B formal/redis/lease/verify.py "$LEAN" --negative \
  --driver a83fe18acf54e68d09cea907d7f9fb57aa4933b0 \
  --driver 988dcc82b91455e2d1b65f2bcb3b6bb6f187c581 \
  --driver 86ce8c551003268f6bdaccebc801d82c540f1280 \
  --driver 95915fecacef80e77f2e7010e56546c40090b6a4
```

The verifier is offline. It checks the working client and lockfile against
`HEAD`, then checks the client tree and locked Tokio 1.54.2 at each selected
commit. Unknown trees fail closed. Omit earlier snapshots to check only
`HEAD` and the reference. A historical-only run explicitly says so.
The hashes detect drift. Correspondence to Rust is a manual review.

| Driver | Git tree at `crates/redis-transport` | Scope |
| --- | --- | --- |
| `a83fe18a` | `02d1e52f8db330cf477c82ce7b0b8906a88bfcc0` | Bounded acquisitions and guarded returns |
| `988dcc82` | `22a03062784da85b19c055dd160858d2445c654a` | Ordered transaction replies |
| `86ce8c55` | `24113a176e4ac3546479af8957f33df943b49f89` | Assignment and receipt deadlines |
| `95915fec` | `c84599241562fb0e8a7e93ca7a9da4b31fddcd50` | Single publication turn, full model |

The tool pin follows `485bff3e974a032e60a78963d35104d53dc6663d`.
The Lean release commit is `ba2cbbf09d4978f416e0ebd1fceeebc2c4138c05`.
For the tested macOS arm64 setup, put the
[official archive](https://github.com/leanprover/lean4/releases/download/v4.22.0/lean-4.22.0-darwin_aarch64.tar.zst)
at `$ARCHIVE`. Run the following from the repository root in a subshell.
It checks the archive first and removes only its own new directory on exit.

```sh
(
  set -eu
  umask 077
  work=$(mktemp -d "$PWD/formal/redis/lease/.lean.XXXXXXXX")
  trap 'rm -r -- "$work"' EXIT
  export TMPDIR="$work"
  sha=84b21a78dc2d3b08b235178faeee4da5c650dad5a9fcafb121022a697d6c56e2
  printf '%s  %s\n' "$sha" "$ARCHIVE" | shasum -a 256 -c -
  zstd -dc "$ARCHIVE" | tar -C "$work" --exclude='*.a' --exclude='*.ilean' \
    --exclude='*/src/*' --exclude='*/include/*' -xf -
  LEAN="$work/lean-4.22.0-darwin_aarch64/bin/lean"
  python3 -I -B formal/redis/lease/verify.py "$LEAN" --negative \
    --driver 95915fecacef80e77f2e7010e56546c40090b6a4
)
```

[verify.py](verify.py) uses only the Python standard library, Git and Lean.
It sets a fresh home, temporary directory and import path inside this folder.
Each module is built with `-j1 -DwarningAsError=true`. The verifier checks
the exact theorem inventory and requires `#print axioms` to report no
dependencies for every theorem and generated observation. No Lake, Cargo or Kani step
is involved.

## Map to production decisions

Read paths below under `crates/redis-transport/src/` at `95915fec`, for example
`git show 95915fec:crates/redis-transport/src/lease.rs | nl -ba`.
[Tickets](Tickets.lean) proves induction over arbitrary finite event lists.
A ticket is a ghost index for one admission or checkout. Indices are never
reused. The Rust implementation moves values and keeps no such history.
Impossible input events generally leave the state unchanged.

| Rust decision | Lean result |
| --- | --- |
| `lease.rs` 148–163 and `inbox.rs` 43–56 | `Tickets.clamp` and `sameCapacity` cover both clamps, including zero and requests above Tokio's maximum. |
| `lease.rs` 189–217 and 229–252 | [Waiting](Waiting.lean) proves exact charge and slot sums, refusal, expiry and one refund on cancellation. [Backlog](Backlog.lean) adds the owner's receive and sweep cadence from lines 345–381 and 392–428. |
| `lease.rs` 218–239, 338–342 and 369–380 | [Order](Order.lean) proves a single turn held through publication, FIFO across the mailbox and line, removal without reordering and gate closure independent of the paused head. |
| `lease.rs` 62–89, 230–248 and 392–454 | [Deadline](Deadline.lean) proves the first live selection, ordered sweep, earliest surviving deadline, receipt rule and preservation of established errors. [Service](Service.lean) joins the stream probe, line head, pool checkout and possible loss of the reply in `handoff`. |
| `lease.rs` 291–307, 357–389 and 403–438 | [Pool](Pool.lean) proves the pool sum, available return space, one publication, preservation during preemption and the single charge removed on collection. |
| `line.rs` 75–89 and 118–205, `connect.rs` 176–210 | [Line](Line.lean) checks the busy flag and ordered command/reply pairs. [Idle](Idle.lean) tracks original and received flags in a newest-first deque, including factory checks, return, eviction and the quiet probe. |
| `inbox.rs` 18–41 and 59–123 | [Guard](Guard.lean) checks permit acquisition, weak upgrade, publication, close, stopping at the first pending poll, handoff and final release. [Link](Link.lean) matches both open inboxes to the ticket models and admits arbitrary close races. |

The corresponding Rust tests in `lease/schedules.rs` include
`parked_owner_bounds_cancelled_acquisitions`,
`a_full_pool_has_room_for_every_clean_and_discarded_return`,
`a_late_clean_return_closes_while_another_lease_is_still_live` and
`the_last_active_return_releases_both_late_connections`. In `inbox.rs`,
`drop_stops_at_the_first_pending_publication` exercises the drain boundary.

## What the bounds mean

Let `W` be configured waiting, `M > 0` be Tokio's maximum, `B` be
`clamp(W, 1, M)` and `C` be the similarly clamped connection limit.

* **Admission.** `Waiting.bounded` gives `live ≤ W` and
  `messages ≤ occupied ≤ min(W, M)` even when the owner never runs.
  `W = 0` admits nobody. The raw relaxed counter includes refusals between
  `fetch_add` and their guard's `fetch_sub`. It can exceed `W`. A caller
  answered but never polled or dropped still holds its logical charge.
  `Waiting.cancellation` refunds that charge once. A posted request stays
  physical until collected. An unpublished permit can be released.
* **Line.** Given a sweep between owner receives that discards at least
  entries already abandoned at sweep start, the retained line has at most
  `W` entries after a sweep and `W + 1` before the next. Cancellations racing
  the sweep may leave stale entries. `Backlog.combined` gives a conservative
  bound of `W + 1 + B` for line plus mailbox. The tighter mailbox bound is
  independent of this sweep condition.
* **Order.** `Order.order` puts offers, line, mailbox, current holder and
  turn waiters in registration order with omissions. `noBypass` proves that
  every offer while a distinct ticket remains outstanding comes from its
  predecessors. A whole served cohort has exact FIFO order. This uses
  Tokio's fair one-permit queue, a holder through send and FIFO delivery.
  The scheduler may delay a holder indefinitely. Progress needs polling,
  wakes, a running owner, available quiet connections and time remaining.
  An offer can still lose its receiver. Future creation, admission, reply
  observation and work completion have no corresponding order guarantee.
* **Return.** `Pool.reachable` gives `inUse + idle + making ≤ C`.
  A held ticket contributes one charge and no return slot. Removing it
  from both sums proves strict space even when every peer is returning
  (`room`, `Link.actualSpace`). While open, reserve and send leave the
  charge intact. A paused reservation survives arbitrary unrelated work.
  `collection` decrements once for either `Some` or `None`. `atMostOnce` and
  `lifetime` cover arbitrary suffixes. No eventual drop is presumed.
* **Reuse.** Interruption sticks as busy. The ordered scan treats attempted
  starts conservatively. Only the corresponding `DISCARD +OK` or `EXEC`
  array, null array or exact `EXECABORT` clears a transaction.
  `UNWATCH +OK` can clear a watch outside a transaction. A later start can
  dirty the line again. A dirty ticket sends a vacancy. `Idle.checkout`
  proves both sets of flags are clear at every actual checkout.
* **Close.** A raw permit holds no strong reference. After close it can
  still upgrade if another strong reference survives. A protected sender
  remains counted through the end of send, even after queue visibility.
  Weak outboxes held by other leases do not count. The owner drops ready
  heads and parks the receiver on the first pending poll. A terminal empty
  read has the same empty outcome. `Guard.pollBound` allows at most
  `capacity + 1` owner drain polls including concurrent sends. Either the
  owner or a publisher can release the last reference. Once detached with
  zero guards, every posted message has been removed and the queue stays
  empty (`sealedForever`, `Link.shutdown`). A suspended guard can delay this.
  Closed returns can be refused and destroyed locally.

## Deterministic schedules and limits

[Schedules.lean](Schedules.lean) uses kernel reduction on synthetic inputs.
The following current schedules are source-derived. No Rust execution is
claimed here.

1. **Three physical entries with one waiting slot** (`threePhysical`).
   Hold the only connection. A publishes, the owner appends A and sweeps.
   A cancels. B publishes and cancels. Choose the incoming branch of
   `select!` before the cancellation wake and pause just after pushing B at
   `lease.rs` 370. C enters and publishes into the freed slot. The line holds
   A and B, the mailbox holds C, and only C is charged. Resume the sweep
   to drop A and B. Even before B cancels, A in the line plus B in the
   mailbox already gives two entries (`separateLine`).
2. **Admission can precede registration** (`delayedRegistration`). With
   two places, pause A after its increment at line 204. B increments,
   registers and takes the turn. A registers next. B publishes and is
   offered first. For deadlines, pause after the sample at line 230 or
   403 until the deadline. The following send can occur late. The owner
   and caller check at their own decision points. A pause after the
   successful sample at line 245 can also delay observation.
3. **Last reference** (`rawAlone`, `racingUpgrade`, `insideSend`). Pause
   a raw permit before upgrade. Close, observe pending and drop the
   owner. Alone, that permit fails upgrade. With a second protected
   publisher, the upgrade can succeed. Finish both and the last releases
   both messages, even if the first publisher temporarily hid a later
   entry. A different live lease need never drop (`lateWithHeld`).

The Rust cases are under `src/lease/schedules/`. The driver records these regressions in
`git show 95915fec:docs/testing.md` under “Redis lease lifecycle correspondence”.
The Lean schedules isolate the affected decisions. Earlier snapshots are
historical controls.

| Earlier driver | Schedule and corrected outcome |
| --- | --- |
| `a83fe18a` | In a one-connection pool, send `MULTI`, `DISCARD extra`, `UNWATCH` and receive `+OK`, `-ERR wrong arguments`, `+QUEUED`. The last predicted end masked the failed discard and allowed reuse. At `988dcc82`, the line remains in `Multi`. Drop closes it and the next checkout uses generation 2 (`oldAndOrdered`, `transactions.rs`). |
| `988dcc82` | Hold the only lease. Poll A and B once, due at 1 s and 2 s. Poll the owner. Advance to 1 s or 1 s + 1 ns. Return the lease and poll only the owner. A could take it and block B. Separately assign before advancing the clock and first observe the ready answer at 1 s for a late success. At `86ce8c55` the owner skips A at equality and a late receipt returns once (`deadlines.rs`). The model uses synthetic ticks 9, 10 and 11 around cutoff 10 (`unpolledHead`, `lateReceipt`). |
| `86ce8c55` | Fill two slots with cancelled requests. A then B observe a free turn. A resumes out of budget, finds the mailbox full and takes the turn. Free one slot. B uses its stale observation and sends. Free the second slot and A sends. B gets the first reply. At `95915fec` A holds the only path to publication (`oldProbe`, `fifo.rs`). The serial out-of-budget schedule already passed before this fix. |

## Evidence and remaining checks

At `2026-12-28T12:53:58+10:00` the four-snapshot command above passed at
proof commit `61d2b5946a702fd34a74e0cd48c07036a1ae51ba` on macOS 27.0 arm64
with Python 3.14.5 and the pinned Lean release. All 153 named theorems
across 12 modules (including 36 deterministic schedules) and 26 original
observations had no axiom dependencies. All 26 mutations were rejected
at the expected theorem with the changed result independently checked.
The local setup used about 1.9 GiB including the archive. No Rust build,
live Redis test or hosted CI run is part of this evidence.

The negative suite works on temporary copies. Each original observation
must reduce to its expected value. Each changed rule must independently
compile with a proof of the **wrong** value, then fail first in the named
theorem of the complete module. A parse error, unrelated theorem failure,
timeout or changed witness fails the verifier. Controls include early
refund of physical slots, stale turns, incorrect cutoffs, double return,
early decrement, dirty reuse, loss of a reply and incorrect cleanup.

The model uses unbounded naturals, decoded top-level command/reply pairs,
individual clock samples and interleavings of the listed decisions.
It relies on representable Rust counters, correct command tagging and
decoding, single ownership, Tokio channel and semaphore semantics, Arc
and Weak lifetimes and destruction of the saved receiver draining queued
values. The channel correspondence covers counts at operation boundaries.
The guard model separately allows preemption inside an operation.
Waiting permits arbitrary collection order for the capacity proof. Order
allows arbitrary removal for the FIFO proof. Service joins reachable
order and pool states at a single owner decision. These are hand-written
projections, without a Rust refinement proof, memory model, executor
liveness proof or claim about server-side effects.

The open question is whether the public `waiting` documentation at
`lease.rs` 41–43 intends an aggregate limit. First reproduce
`threePhysical` with a deterministic pause before `serve` and clarify
the intended bound. Holding a separate credit until owner removal would
enforce an aggregate limit and change backpressure. A targeted test
between raw reservation and weak upgrade could also check both last
reference orders with the locked runtime. This work changes no driver
behavior or defaults.
