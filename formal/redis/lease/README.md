# Redis connection lease accounting

AU-REDIS-LEASE-01 covers the dedicated connection pool in
`crates/redis-transport`. This revision joins main
`4eaec5c41a066bde21a9e36015fb266da58a858f` and the reference driver
`72d9d269657d9284e5324d10d572371e41a51b60`. The driver change since
`95915fec` documents admission and adds backlog tests. The production
decisions are unchanged.

**Static review only.** The Rhea14 revisions below await a fresh Lean
4.22.0 check, axiom reports and mutation run. The statements and expected
reductions describe the proposed model. [Earlier evidence](#evidence-and-remaining-checks)
applies only to the earlier source.

**The acquisition mailbox and the owner's line are separate.** With
`waiting = 1`, at most one caller can be admitted and at most one message
can occupy the mailbox. Two abandoned entries can also be in the owner's
line just before a sweep. The order guarantee starts when a caller
registers for the publication turn.

## Reproduce locally

From the repository root, set `LEAN` to the absolute path of an isolated
Lean 4.22.0 binary. With the reference commit already local, run

```sh
python3 -I -B formal/redis/lease/verify.py "$LEAN" --negative
```

To check the four historical source pins as well, use

```sh
python3 -I -B formal/redis/lease/verify.py "$LEAN" --negative \
  --driver a83fe18acf54e68d09cea907d7f9fb57aa4933b0 \
  --driver 988dcc82b91455e2d1b65f2bcb3b6bb6f187c581 \
  --driver 86ce8c551003268f6bdaccebc801d82c540f1280 \
  --driver 95915fecacef80e77f2e7010e56546c40090b6a4
```

The offline verifier requires the working client and lockfile to match
`HEAD`. Both `HEAD` and the exact reference commit must have the target
client tree. The join keeps main’s lockfile, which differs from the
driver’s. The verifier checks for Tokio 1.54.2 in both and at every
selected commit.
Extra pins only check historical source identities. The Lean model runs
once against the current decisions. The hashes detect drift. Correspondence
to Rust is a manual review.

| Driver | Git tree at `crates/redis-transport` | Scope |
| --- | --- | --- |
| `a83fe18a` | `02d1e52f8db330cf477c82ce7b0b8906a88bfcc0` | Bounded acquisitions and guarded returns |
| `988dcc82` | `22a03062784da85b19c055dd160858d2445c654a` | Ordered transaction replies |
| `86ce8c55` | `24113a176e4ac3546479af8957f33df943b49f89` | Assignment and receipt deadlines |
| `95915fec` | `c84599241562fb0e8a7e93ca7a9da4b31fddcd50` | Single publication turn |
| `72d9d269` | `b751b95b17a845139444fea547493ca96b61ebc6` | Current target, separate line and mailbox bounds |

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
  python3 -I -B formal/redis/lease/verify.py "$LEAN" --negative
)
```

[verify.py](verify.py) uses only the Python standard library, Git and Lean.
It sets a fresh home, temporary directory and import path inside this folder.
Each module is built with `-j1 -DwarningAsError=true`. The verifier checks
the exact theorem inventory and requires `#print axioms` to report no
dependencies for every theorem and generated observation. No Lake, Cargo or Kani step
is involved.

## Map to production decisions

Read paths below under `crates/redis-transport/src/` at `72d9d269` with
`git show 72d9d269:crates/redis-transport/src/lease.rs | nl -ba`.
[Tickets](Tickets.lean) supplies induction over arbitrary finite event lists.
An acquisition ticket pairs its caller ID with its absolute deadline.
Pool indices name checkouts independently. Use fresh IDs for distinct
callers. Rust moves values and keeps no such history.
Impossible input events generally leave the state unchanged.

| Rust decision | Lean statements under review |
| --- | --- |
| `lease.rs` 158–173 and `inbox.rs` 43–56 | `Tickets.clamp` and `sameCapacity` cover both clamps, including zero and requests above Tokio's maximum. |
| `lease.rs` 41–53, 199–227 and 239–262 | [Waiting](Waiting.lean) tracks charge and slot sums, refusal, expiry and one refund on cancellation. [Backlog](Backlog.lean) adds the receive and sweep cadence from lines 355–391 and 402–438. |
| `lease.rs` 228–249, 348–352 and 379–390 | [Order](Order.lean) holds a single turn through publication. `send` uses `Waiting.submit` on the granted ticket. The sent history, mailbox, owner line and offers contain complete tickets in registration order with omissions. Closing wakes followers independently of the paused head. |
| `lease.rs` 72–99, 240–258 and 402–464, `error.rs` 181–183 | [Deadline](Deadline.lean) covers head eligibility, the ordered sweep, timer and preservation of established errors. [Service](Service.lean) uses the actual head's deadline after the quiet probe. Its reply carries the same ticket into receipt. `expiredReply` distinguishes an attempted `TimedOut / Lease / No` from an already closed receiver. |
| `lease.rs` 355–450 | [Owner](Owner.lean) joins the FIFO and pool projections for short schedules. One selected input starts service. The owner exhausts probes, retains live entries at a common sample and starts missing dials before selecting again. `reachable` bounds simultaneous line and idle counts. |
| `lease.rs` 301–317, 367–399 and 413–448 | [Pool](Pool.lean) tracks the pool sum, available return space, one publication, preservation during preemption and the single charge removed on collection. |
| `line.rs` 75–89 and 118–205, `connect.rs` 176–210 | [Line](Line.lean) checks the busy flag and ordered command/reply pairs. [Idle](Idle.lean) tracks original and received flags in a newest-first deque, including factory checks, return, eviction and the quiet probe. |
| `inbox.rs` 18–41 and 59–123 | [Guard](Guard.lean) separates permit acquisition, weak upgrade, publication, close, first pending poll, handoff and final release. [Link](Link.lean) matches both open inboxes to the ticket models. Publication leaves a live guard until an independent `finish`, including after collection and reissue. |

The corresponding Rust tests in `lease/schedules.rs` include
`parked_owner_bounds_cancelled_acquisitions`,
`a_full_pool_has_room_for_every_clean_and_discarded_return`,
`a_late_clean_return_closes_while_another_lease_is_still_live` and
`the_last_active_return_releases_both_late_connections`. In `inbox.rs`,
`drop_stops_at_the_first_pending_publication` exercises the drain boundary.
The [backlog tests](../../../crates/redis-transport/src/lease/schedules/backlog.rs)
and [lease acquisition counts](../../../docs/testing.md#lease-acquisition-counts)
now specify the separate bounds for a parked or preempted owner.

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
  bound of `W + 1 + B` for line plus mailbox. For positive `W`, `B = min(W, M)`.
  With zero waiting the admission history stays empty. The tighter
  mailbox bound is independent of the sweep condition.
* **Order.** `Order.order` puts offers, line, mailbox, current holder and
  turn waiters in registration order with omissions. `noBypass` states that
  every offer while a distinct ticket remains outstanding comes from its
  predecessors. A whole served cohort has exact FIFO order. This uses
  Tokio's fair one-permit queue, a holder through send and FIFO delivery.
  The scheduler may delay a holder indefinitely. Progress needs polling,
  wakes, a running owner, available quiet connections and time remaining.
  An offer can still lose its receiver. Future creation, admission, reply
  observation and work completion have no corresponding order guarantee.
* **Return.** `Pool.reachable` gives `inUse + idle + making ≤ C`.
  A held ticket contributes one charge and no return slot. Removing it
  from both sums gives strict space even when every peer is returning
  (`room`, `Link.actualSpace`). While open, reserve and send leave the
  charge intact. A paused reservation survives arbitrary unrelated work.
  `collection` decrements once for either `Some` or `None`. `atMostOnce` and
  `lifetime` cover arbitrary suffixes. No eventual drop is presumed.
* **Reuse.** Interruption sticks as busy. The ordered scan treats attempted
  starts conservatively. Only the corresponding `DISCARD +OK` or `EXEC`
  array, null array or exact `EXECABORT` clears a transaction.
  `UNWATCH +OK` can clear a watch outside a transaction. A later start can
  dirty the line again. A dirty ticket sends a vacancy. `Idle.checkout`
  requires both sets of flags to be clear at every actual checkout.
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
  Closed returns can be refused and destroyed locally. The poll bound
  does not bound live guards. Recycle one slot `n` times with each sender
  paused after publication. `Link.independent` gives zero occupied slots,
  `n` surviving guards and `n + 1` strong references including the owner.

## Rhea14 correspondence changes

The following cases replace gaps in `61d2b594`. Control numbers refer to
the one-based output of [verify.py](verify.py).

| Gap | Decision and expected schedule | Mutations |
| --- | --- | --- |
| A caller could publish with deadline 10 and later supply 20. An expired head could disappear silently. | `publishedDeadline` publishes at 9. Assignment at 10 attempts `TimedOut / Lease / No` and leaves the connection idle. Assignment at 9 followed by receipt at 11 posts one return, still counted until collection. `closedBeforeExpiry` sends nothing to an already closed receiver. `sweptDeadline` checks the same timeout without idle capacity. | 27–29 and 40 change the deadline at publication, assignment, receipt or in the buffered reply. 30–32 and 39 replace the error with `Closed` or omit it on a head probe or sweep. |
| Four waiting callers could face two idle connections before a probe. | `consecutiveCompletions` blocks the second completion. In `ownerPasses`, four arrivals each get a service pass with a two-connection limit. Discard the first noisy connection at 9 and sweep. Accept the next completion at 10, expire A and offer to B. Sweep, then drop B's unread answer. Collect B at 11, offer to C, observe C at its cutoff 21, collect at 22 and deliver D at 23. `Owner.reachable` states that at every prefix the line length or the idle count is at most one. | 33–34 allow another selection or an early sweep while service is due. 37–38 accept a nonexistent completion or consume two dials in one step. |
| A single publication step had already released the guard before collection. | `collectBeforeFinish` pauses A after its return is visible. The owner collects it and reissues the connection to B. In `earlierTailLast`, B reserves the sole slot, the owner closes and parks the receiver, then B sends and finishes. A's guard still owns cleanup of B's queued return. Only A's finish drains it. `twoTailsOneSlot` collects twice with both publishers paused. | 35–36 release the guard at publication or leave it behind on finish. |

## Deterministic schedules and limits

[Schedules.lean](Schedules.lean) specifies reductions on synthetic inputs.
These schedules are source-derived. No Rust execution is claimed here.

1. **Three physical entries with one waiting slot** (`threePhysical`).
   Hold the only connection. A publishes, the owner appends A and sweeps.
   A cancels. B publishes and cancels. Choose the incoming branch of
   `select!` before the cancellation wake and pause just after pushing B at
   `lease.rs` 380. C enters and publishes into the freed slot. The line holds
   A and B, the mailbox holds C, and only C is charged. Resume the sweep
   to drop A and B. Even before B cancels, A in the line plus B in the
   mailbox already gives two entries (`separateLine`).
2. **Admission can precede registration** (`delayedRegistration`). With
   two places, pause A after its increment at line 214. B increments,
   registers and takes the turn. A registers next. B publishes and is
   offered first. For deadlines, pause after the sample at line 240 or
   413 until the deadline. The following send can occur late. The owner
   and caller check at their own decision points. A pause after the
   successful sample at line 255 can also delay observation.
3. **Last reference** (`rawAlone`, `racingUpgrade`, `insideSend`). Pause
   a raw permit before upgrade. Close, observe pending and drop the
   owner. Alone, that permit fails upgrade. With a second protected
   publisher, the upgrade can succeed. Finish both and the last releases
   both messages, even if the first publisher temporarily hid a later
   entry. A different live lease need never drop (`lateWithHeld`).

The Rust cases are under `src/lease/schedules/`. The driver records these regressions in
[Redis lease lifecycle correspondence](../../../docs/testing.md#redis-lease-lifecycle-correspondence).
The Lean schedules isolate the affected decisions. Earlier snapshots are
historical controls.

| Earlier driver | Schedule and corrected outcome |
| --- | --- |
| `a83fe18a` | In a one-connection pool, send `MULTI`, `DISCARD extra`, `UNWATCH` and receive `+OK`, `-ERR wrong arguments`, `+QUEUED`. The last predicted end masked the failed discard and allowed reuse. At `988dcc82`, the line remains in `Multi`. Drop closes it and the next checkout uses generation 2 (`oldAndOrdered`, `transactions.rs`). |
| `988dcc82` | Hold the only lease. Poll A and B once, due at 1 s and 2 s. Poll the owner. Advance to 1 s or 1 s + 1 ns. Return the lease and poll only the owner. A could take it and block B. Separately assign before advancing the clock and first observe the ready answer at 1 s for a late success. At `86ce8c55` the owner skips A at equality and a late receipt returns once (`deadlines.rs`). The model uses synthetic ticks 9, 10 and 11 around cutoff 10 (`unpolledHead`, `lateReceipt`). |
| `86ce8c55` | Fill two slots with cancelled requests. A then B observe a free turn. A resumes out of budget, finds the mailbox full and takes the turn. Free one slot. B uses its stale observation and sends. Free the second slot and A sends. B gets the first reply. At `95915fec` A holds the only path to publication (`oldProbe`, `fifo.rs`). The serial out-of-budget schedule already passed before this fix. |

## Evidence and remaining checks

**Current revision, static only.** The source inventory contains 187 named
theorems in 13 modules, including 43 schedules, and 40 mutation rules.
The declaration list, source locations for the controls and target tree
were inspected. No current proof, observation, mutation or Rust test has
run for this revision. The next check is the pinned `--negative` command
after the testing hold ends. Keep the tracker open until it passes.

**Historical evidence only.** At `2026-12-28T12:53:58+10:00` the earlier
four-snapshot verifier passed through `95915fec` at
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
values. These are hand-written projections, without a Rust refinement
proof, memory model, executor liveness proof or claim about server effects.

* `Waiting` permits arbitrary collection order for the capacity argument.
  `Order` allows arbitrary removal for FIFO. Its registration stores the
  ticket used for the sample, send, line and offer. `Owner.projections`
  supplies both the order and pool invariants to `Service.handoff` for a
  joint prefix. `Owner.queued` ties the buffered ticket to the registration
  and publication histories. `observedHead` consumes the buffered action
  and checkout index at receipt.
* `Owner` drives a narrower set of schedules. It groups uncontended
  publication and receipt by the owner, uses successful dial completions
  and posted returns, and consumes replies in order for these examples.
  Caller polling in Rust can be out of order. Samples and receiver closure
  are inputs. No clock progress, notification delivery or eventual return
  follows. The driver can also select timers, cancellations and dial errors.
* `Link` separates visible sends and guard release for both open inboxes.
  It counts guards without recording thread identity. Raw permits, weak
  upgrade and preemption inside a send are separate steps in `Guard`.
  After the paired prefix, `shutdown` reasons about the guard trace alone.
  A last release requires the outstanding publishers to resume.

The separate limits in `lease.rs` 41–53 resolve the earlier question about
an aggregate waiting limit. Narrow follow-ups are to run the driver's
offline backlog cases and check both last-reference orders with a pause
between raw reservation and weak upgrade. A second pause after send
visibility would exercise collection before guard release on the locked
runtime. This work changes no driver behavior or defaults.
