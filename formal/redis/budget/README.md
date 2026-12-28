# REDIS-RS-07 reply budget checks

**Implemented against the parser at `59c18880` in `7279fcc9`, joined with
`541b9080`. Kani execution is pending.** This is the
[bounded proof handoff](../../../tests/redis-transport-contract/upstream/README.md#pipeline-reply-budget-redis-rs-07).
At `29662714`, two PINGs with a nine-byte budget could wait for a deadline
after just `:123456\r\n`. The first reply was complete and the second
could never fit. The regression requires `Limit` from that very call to
`scan`. With one reply owed, the identical bytes must succeed.

At `c5e60ea9` even a positive byte balance could leave a request waiting
until its deadline for a reply that could never fit. An MGET of one
missing key returns `*1\r\n$-1\r\n`. With a 32-byte cap and two value
slots, that leaves 23 bytes and **zero slots**. A PONG with a nine-byte
cap leaves one slot under a two-slot cap but only **two bytes**. If a
second reply is due, both cases require an immediate `Limit`.

## What is checked

The [runner](verify.py) stages an isolated, standalone Rust crate. It
appends [scanner.rs](scanner.rs) inside the current checkout's
[reply module](../../../crates/redis-transport/src/reply.rs). Every byte
passes through the real `Scanner::scan`, including its fast path, partial
states, array stack and header checks. No hook is added to a normal build.
The inputs are synthetic RESP2 byte strings. Byte and value limits are
per request. Depth retains its default and these fixtures nest at most
one array deep. Only `suffix` varies the line cap.

| Harness | Unwind | Required covers | Inputs and checks |
| --- | ---: | ---: | --- |
| `reply::held_open` | 10 | 2 | One scan of the original nine bytes, with one or two replies owed. |
| `reply::exhausted_values` | 10 | 2 | One scan of the MGET reply at 32 bytes and two slots. Same final-versus-nonfinal control. |
| `reply::suffix` | 10 | 6 | Every single split of PONG, the MGET array or the shortest status. Line cap four for PONG and zero otherwise. Spare bytes 0–6, plus 23 for MGET. Spare slots 0–2. Feed 0–2 shortest replies after admission. |
| `reply::bulk_header` | 9 | 5 | After a four-byte reply, every single split before the last LF of a zero, three, padded three or nested three-byte bulk header. Allow the payload plus 0–2 trailer bytes. On an exact fit, read the rest. |
| `reply::read_cap` | 6 | 5 | After a four-byte reply, remaining cap four or five. Each reachable split of `:123x`, `+abc\n`, `:12\rx` or `:12\r\n`. The last byte may determine syntax, framing or success only at cap five. |
| `reply::clipped_child` | 6 | 2 | Array header then `:1\r\n` with three or four bytes left. Inspect the open array count to detect fast-path lookahead even when a late debit would also report `Limit`. |
| `reply::pair` | 6 | 2 | Coalesced `:2\r\n:30\r\n` succeeds at nine bytes. `:2\r\n:0000` fails in the second scan. |
| `reply::integer_cut` | 10 | 4 | Arbitrary cuts of the nine-byte integer, optionally followed by a colon in the same read. Debt 1–3. |
| `reply::pipeline` | 6 | 6 | First one, two or three frames of `:2\r\n:30\r\n+\r\n`. All cuts, byte limits 1 through length plus one and slots 1 through count plus one. |
| `reply::array` | 11 | 6 | Arbitrary cuts of `*2\r\n+\r\n+\r\n` with up to two shortest statuses trailing. Debt 1–3, bytes 1–17, slots 1–6. At byte four the header requires six more bytes and reserves two child slots. The first child ends at seven and the outer reply at ten. |
| `reply::shapes` | 10 | 5 | Arbitrary cuts of the nine-byte status, server error, bulk and array with a null child in [the contract](../../../tests/redis-transport-contract/tests/upstream/wire.rs). Debt 1–3, cap nine. |
| `shared::silent` | 11 | 4 | Both shared paths, two replies owed. Integer, PONG, MGET or the valid exact pair. Live or cancelled receiver, or detached parcel on the buffered path. |
| `shared::neighbour` | 11 | 3 | Cuts at two and six, then the exact pair's tail and a different caller's reply together. Check remaining bytes, debt, renewal, owner and delivery attempts. |
| `leased::blocked` | 11 | 3 | Early integer, PONG or MGET with the write pending and two or three replies owed. Immediate protocol failure. |
| `leased::flush` | 11 | 5 | Every early prefix of the exact pair, lengths 0–9. Flush with no new input, then supply any suffix. Check bytes, cursor and remaining debt at each step. |
| `leased::three` | 11 | 2 | Two-child array then `+X\r\n` before flush. The first reply admits two minimum replies at caps 16 and 17. Only 17 can still fit the third reply after the second. Five slots. |
| `dispatch` | 4 | 2 | Given `Protocol(Limit)` at `Stage::Reply`, an owed shared call or any positive leased write is `Sent::Unknown` and maps to `OutcomeUnknown`. Zero leased bytes maps to `NotDispatched`. |

### How the cuts compose

For each arbitrary-cut case, `Frame::edge` checks one nonempty fragment
between symbolic offsets. The known fixture boundaries determine the next
outer end independently of the scanner. The pipeline replays earlier whole
frames and charges them to the same request. A canonical prefix reaches
the start of the fragment. The caller supplies the entire read, even
when it extends past the cap. The expected end uses the smaller of the
available bytes and the distance to the next known boundary. Exclude
starts after exhaustion, a refused header or an impossible suffix at an
earlier boundary. The transitions **into** those failures are checked.

- `More` consumes the entire fragment, leaves positive byte credit and must
  produce the same continuation as reading the prefix in one piece.
  Compare limits, byte and value balances, parser state, depth and the
  live array count. The reference starts with the same prior charges.
  A top-level marker spends one slot. An array header prepays its direct
  children. An unfinished prepaid child may have zero unused slots.
- `Whole(n)` charges only the bytes up to the outer end in this fragment.
  The scanner must be back at a marker with depth zero. Unused array
  slots are overwritten on entry. A coalesced suffix remains for its owner.
- All three calls to `Scanner::whole` must debit the actual fragment
  before testing the suffix. The oracle adds `3 * (owed - 1)` bytes and
  `owed - 1` slots to the known frame costs. Production divides remaining
  bytes by three. Equality must succeed, including zero on the last
  reply. The check reserves no future bytes or slots. `suffix` actually
  consumes the admitted `+\r\n` replies and checks both balances again.
- Return `Violation::Limit` on the same call if the suffix cannot fit
  or the byte cap is reached inside a frame. Length headers can fail
  earlier. For a non-null bulk the body and both trailer bytes must fit
  at the header LF, even for an empty body. Charge only received bytes.
  No failure requires a further marker, EOF or clock advance.

These local equalities let the next fragment start from the canonical
prefix again, including after repeated one-byte reads. Composition across
cuts is a manual argument over these finite fixtures. Kani checks the
individual transitions. Only the pipeline follows subsequent frame starts.
Other arbitrary-cut cases stop at the first outer end.

### Where debt and dispatch are decided

`owed` includes the current top-level reply. The scanner takes it by value.
The following checks exercise the code that owns and changes it.

- [Shared](shared.rs) uses `Owed`, `Driver::answer`, `answer_in_place` and
  `settle` from [shared.rs](../../../crates/redis-transport/src/shared.rs).
  Only a whole reply reduces debt. Only settlement renews the budget.
  A cancelled receiver may keep its parcel. Expiry is modeled by clearing
  the parcel while retaining its FIFO position. Delivery records attempts,
  bytes and recipient tags. Time and adaptive batching are inert.
- [Leased](leased.rs) uses `Turn` and `Turn::poll` from
  [line.rs](../../../crates/redis-transport/src/line.rs). A write is already
  partial. The harness chooses pending or flushed, supplies buffered bytes
  before each poll and makes the next read pending. The ready write error
  that can win before a scan is outside this model. Buffers have space
  reserved. Neither path checks allocation policy.
- [Dispatch](budget.rs) supplies the cause separately. It uses the owed
  return loop from `Driver::end`, the failure branch of `Line::run`, the
  production error types and constructors, and the [test adapter's
  mapping](../../../tests/redis-transport-contract/src/adapter.rs). It
  excludes the TLS I/O conversion. Parsing alone cannot establish dispatch.

The cap probes cover just the listed bytes and a private array-count
observation on error. No claim covers general malformed input, arbitrary
RESP data, greater nesting, larger counts, full driver scheduling,
cancellation races, timers, sockets, lease reuse, retirement after error,
server effects or retry safety. The
[driver regressions](../../../crates/redis-transport/src/reply/budget.rs)
and held-open contract cover separate behavior. No Redis process, upstream
test credit, production change or hosted result is involved.

## Static checks

From the repository root, use Python 3.9+ and local Git objects for
`29662714`, `c5e60ea9` and `53dcdcb5`. Staging checks source extraction,
explicit unwind attributes, cover counts and unique mutation sites.
The tests compare all eight contract literals, the ten native silent-peer
cases and the two historical `whole` transitions. They also exercise the
pinned shared report tests in memory.

```sh
python3 -I -B formal/redis/budget/verify.py --static
python3 -I -B formal/redis/budget/test_verify.py -v
rustfmt --edition 2024 --config skip_children=true --check formal/redis/budget/*.rs
```

Static staging reports 17 harnesses, 64 declared covers and 29 mutations.
For the three pipeline lengths the Python test enumerates 114,256
combinations of partitions, byte caps and slot caps. These reach exactly
3,188 combinations of request length, both caps, start and read end. This
checks the domain arithmetic without executing the scanner. A separate
Rust 1.100.1 metadata check passed for the staged crate and all mutations
with `-Dwarnings --edition=2024 --crate-type=lib --emit=metadata=-`.
It removed proof attributes in temporary copies and supplied type-only
declarations for `any`, `assume` and `cover!`. Kani expansion, unwinding,
actual coverage and counterexamples remain unverified.

## Controlled Kani run after the hold

Wait for an exclusive solver slot after the matched performance tests.
Set `work` to the absolute path of this worktree's own pre-provisioned
private directory with the dedicated target and pinned install described
in `git show 53dcdcb5:formal/redis/README.md`. Do not use another session's
tools or target. The pins are Kani 0.69.0, CBMC 6.11.0 and Rust beta
2026-12-22 on a 64-bit host. These commands install nothing and invoke
the standalone driver without Cargo.

The item extractor, driver invocation and JSON validator come from the
local Git object `53dcdcb5ce72cd821e4f8cc7dafa946850f83907:formal/redis/verify-kani.py`.
The runner reads it in memory even if a different checkout copy exists.
It stages only this inventory. Run the groups serially from the root.

```sh
set -eu
test -x "${work:?set the private work directory}/tools/kani-0.69.0/bin/kani-driver"
export CARGO_TARGET_DIR="$work/target" TMPDIR="$work" CARGO_BUILD_JOBS=1
test -f "$CARGO_TARGET_DIR/CACHEDIR.TAG"
git rev-parse HEAD
V=formal/redis/budget/verify.py
python3 -I -B "$V" --tools "$work/tools" --timeout-seconds 45 --negative \
  --harness reply::held_open --harness reply::exhausted_values
python3 -I -B "$V" --tools "$work/tools" --timeout-seconds 45 --negative --harness reply::suffix
python3 -I -B "$V" --tools "$work/tools" --timeout-seconds 45 --negative \
  --harness reply::bulk_header --harness reply::read_cap --harness reply::clipped_child
python3 -I -B "$V" --tools "$work/tools" --timeout-seconds 45 --negative \
  --harness reply::pair --harness reply::integer_cut --harness reply::pipeline \
  --harness reply::array --harness reply::shapes
python3 -I -B "$V" --tools "$work/tools" --timeout-seconds 45 --negative \
  --harness shared::silent --harness shared::neighbour
python3 -I -B "$V" --tools "$work/tools" --timeout-seconds 45 --negative \
  --harness leased::blocked --harness leased::flush --harness leased::three
python3 -I -B "$V" --tools "$work/tools" --timeout-seconds 45 --negative --harness dispatch
```

Each group checks the positives first, then changes one staged production
site per control. For a shorter first group, append `--control old_whole
--control old_values`. This omits the separate fast-exit control.

- `old_whole` restores the `29662714` transition. `old_values` restores
  the `c5e60ea9` byte-only guard. Each must trip its own named assertion
  with a single scan, two replies owed and no further input.
- Three controls drop debt at individual fast, number and text/body exits.
  Others weaken or tighten byte and slot minima, skip a charge, precharge
  a suffix or trailer, refuse a prepaid prefix, count children incorrectly,
  shorten a trailer, look beyond the cap or accept an incomplete value.
- Driver controls drop debt, miss renewal of bytes or slots, renew too
  soon or rewind at flush. Three classification controls report an
  unknown operation as unsent.

Require a complete, consistent report with every requested proof, enabled
unwind and reachability checks, zero unreachable positive checks including
helpers, and all declared covers satisfied. Each mutation requires its
exact named assertion or panic. Other ordinary assertions can also fail
in that run. Mutant covers earn no credit. Timeouts, warnings, unresolved
results, collateral unwind failures and failed unsupported-operation
guards leave the check open. Record the revision, host, bounds, covers
and control results before assigning verification credit.
