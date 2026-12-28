# REDIS-RS-07 reply budget checks

**Implemented against `39ba9f39`. Kani execution is pending.** This is the
[bounded proof handoff](../../../tests/redis-transport-contract/upstream/README.md#pipeline-reply-budget-redis-rs-07).
At `29662714`, two PINGs with a nine-byte budget could wait for a deadline
after just `:123456\r\n`. The first reply was complete and the second
could never fit. The regression requires `Limit` from that very call to
`scan`. With one reply owed, the identical bytes must succeed.

## What is checked

The [runner](verify.py) stages an isolated, standalone Rust crate. It
appends [scanner.rs](scanner.rs) inside the current checkout's
[reply module](../../../crates/redis-transport/src/reply.rs). Every byte
passes through the real `Scanner::scan`, including its fast path, partial
states, array stack and header checks. No hook is added to a normal build.
Only the byte cap varies. Other limits retain their defaults.

| Harness | Unwind | Required covers | Inputs and checks |
| --- | ---: | ---: | --- |
| `reply::held_open` | 10 | 2 | One scan of the original nine bytes, with one or two replies owed. |
| `reply::pair` | 6 | 2 | Coalesced `:2\r\n:30\r\n` succeeds at nine bytes. `:2\r\n:0000` fails in the second scan. |
| `reply::integer_cut` | 10 | 4 | Arbitrary cuts of the nine-byte integer, optionally followed by a colon in the same read. Debt 1–3. |
| `reply::pipeline` | 6 | 5 | First one, two or three frames of `:2\r\n:30\r\n+\r\n`. All cuts and byte limits from 1 through request length plus one. |
| `reply::array` | 11 | 4 | Arbitrary cuts of `*2\r\n+\r\n+\r\n` with up to four trailing bytes of `:7\r\n`. Debt 1–3, limits 1–11. At byte four the header requires six further bytes. The first child ends at seven. The outer reply ends at ten. |
| `reply::shapes` | 10 | 5 | Arbitrary cuts of the nine-byte status, server error, bulk and array with a null child in [the contract](../../../tests/redis-transport-contract/tests/upstream/wire.rs). Debt 1–3, cap nine. |
| `shared::silent` | 11 | 3 | Both shared paths, two replies owed, nine-byte integer, live or cancelled receiver, or detached parcel on the buffered path. |
| `shared::neighbour` | 11 | 3 | Cuts at two and six, then the exact pair's tail and a different caller's reply together. Check remaining bytes, debt, renewal, owner and delivery attempts. |
| `leased::blocked` | 11 | 2 | Early nine-byte integer while writing is stalled, two or three replies owed. Immediate protocol failure. |
| `leased::flush` | 11 | 5 | Every early prefix of the exact pair, lengths 0–9. Flush with no new input, then supply any suffix. Check bytes, cursor and remaining debt at each step. |
| `leased::three` | 11 | 2 | Two-child array and two empty statuses. First child before flush, outer end and second reply together, third after flush. Caps 13 and 16. |
| `dispatch` | 4 | 2 | Given `Protocol(Limit)` at `Stage::Reply`, an owed shared call or any positive leased write is `Sent::Unknown` and maps to `OutcomeUnknown`. Zero leased bytes maps to `NotDispatched`. |

### How the cuts compose

For each arbitrary-cut case, `Frame::edge` checks one nonempty fragment
between symbolic offsets. The known fixture boundaries determine the next
outer end independently of the scanner. The pipeline replays earlier whole
frames and charges them to the same request. A canonical prefix reaches
the start of the fragment. Starts after exhaustion or a refused header
are excluded. The transitions **into** those failures are checked.

- `More` consumes the entire fragment, leaves positive credit and must
  produce the same continuation as reading the prefix in one piece.
  Compare limits, byte and value balances, parser state, depth and the
  live array count. The reference starts with the same prior charges.
- `Whole(n)` charges only the bytes up to the outer end in this fragment.
  The scanner must be back at a marker with depth zero. Unused array
  slots are overwritten on entry. A coalesced suffix remains for its owner.
- Excess or exact exhaustion with any unfinished reply must return
  `Violation::Limit` immediately. There is no assumption that a peer sends
  another byte. Early rejection at the array header is allowed and required.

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
  before each poll and makes the next read pending. Buffers have space
  reserved. Neither path checks allocation policy.
- [Dispatch](budget.rs) supplies the cause separately. It uses the owed
  return loop from `Driver::end`, the failure branch of `Line::run`, the
  production error types and constructors, and the [test adapter's
  mapping](../../../tests/redis-transport-contract/src/adapter.rs). It
  excludes the TLS I/O conversion. Parsing alone cannot establish dispatch.

No claim covers arbitrary RESP data, malformed input diagnostics, greater
nesting, full driver scheduling, cancellation races, timers, sockets, lease
reuse, retirement after error, server effects or retry safety. The
[driver regressions](../../../crates/redis-transport/src/reply/budget.rs)
and held-open contract cover separate behavior. No Redis process, upstream
test credit, production change or hosted result is involved.

## Static checks

From the repository root with Python 3.9+ and local Git objects for the two
reference revisions, run the following. The first command checks source
extraction, explicit unwind attributes, cover counts and mutation sites.
The tests compare all eight contract literals, compare the guard deletion
with the old transition, check mutation isolation and reject mixed failures.

```sh
python3 -I -B formal/redis/budget/verify.py --static
python3 -I -B formal/redis/budget/test_verify.py -v
rustfmt --edition 2024 --config skip_children=true --check formal/redis/budget/*.rs
```

Static staging reports 12 harnesses, 39 declared covers and 13 mutation
sites. All five Python tests and formatting passed locally. For the three
pipeline lengths the cut test enumerated 29,224 combinations of partitions
and byte limits. They reach exactly the 1,098 combinations of request
length, cap, start and read end in the stated domain. This checks the
domain arithmetic without running the scanner. There is no solver verdict
or unwind evidence yet.

## Controlled Kani run after the hold

Use only this checkout's own private, pre-provisioned work directory with
the pinned install and dedicated target described in
`git show 9947c02e:formal/redis/README.md`. Set `work` to its absolute path.
Wait for the other verifier session to finish. The runner uses the shared
`verify-kani.py` item extractor, driver invocation and JSON checks. Until
that file is integrated it reads the same script from local Git object
`9947c02e` in memory. It never installs tools or stages other proof suites.
The pins are Kani 0.69.0, CBMC 6.11.0 and Rust beta 2026-12-22 on a
64-bit host. The standalone crate needs no Cargo invocation.

The shared proof inventory at `9947c02e` still calls `Scanner::whole` with
one argument and supplies a one-argument `Frames::scan`. Those signatures
need reconciliation with `39ba9f39` when joining the shared suite. This
entry point imports only the verifier helpers and runs its own inventory.

```sh
set -eu
test -x "${work:?set the private work directory}/tools/kani-0.69.0/bin/kani-driver"
export CARGO_TARGET_DIR="$work/target" TMPDIR="$work" CARGO_BUILD_JOBS=1
test -d "$CARGO_TARGET_DIR"
git rev-parse HEAD
V=formal/redis/budget/verify.py
python3 -I -B "$V" --tools "$work/tools" --timeout-seconds 45 --negative \
  --harness reply::held_open --harness reply::pair
python3 -I -B "$V" --tools "$work/tools" --timeout-seconds 45 --negative \
  --harness reply::integer_cut --harness reply::pipeline --harness reply::array --harness reply::shapes
python3 -I -B "$V" --tools "$work/tools" --timeout-seconds 45 --negative \
  --harness shared::silent --harness shared::neighbour
python3 -I -B "$V" --tools "$work/tools" --timeout-seconds 45 --negative \
  --harness leased::blocked --harness leased::flush --harness leased::three
python3 -I -B "$V" --tools "$work/tools" --timeout-seconds 45 --negative --harness dispatch
```

Run serially. Each group checks the positives first, then mutates one
staged production site per control. `old_whole` removes the non-final
exhaustion guard. Only the exact two-reply silent witness can trigger
its named assertion. Other controls refuse a valid final fit, accept an
unfinished value, skip a partial charge, ignore detached, in-place or
leased debt, renew too soon or too late, rewind at flush, or report an
unknown operation as unsent at one of three classification sites.

Require every named harness, all covers, enabled unwinding assertions
and the expected failure for each mutation. A timeout, unwind failure,
missing result, additional failed assertion or unsupported reachable
operation leaves the check open. Record the tested revision, host, bounds,
observed covers and control results before assigning verification credit.
