# Redis client proofs

These local checks are opt-in. They concern the shared connection in
[redis-transport](../../crates/redis-transport/src/shared.rs) and the lane in
[redis-twin](../../crates/redis-twin/src/driver.rs). They use synthetic inputs
and never connect to Redis. Neither verifier changes the relay configuration.

## Reproduce

Use a fresh private directory outside the checkout. The installer needs
11 GiB free, including 6 GiB reserved for other work. Use a host with
`rustup`, Python 3, curl, tar, zstd and shasum. Run at the repository root.

```sh
work=$(mktemp -d "${TMPDIR:-/tmp}/redis-formal.XXXXXXXX")
export CARGO_TARGET_DIR="$work/target" TMPDIR="$work"
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0
sh formal/redis/install.sh "$work/tools"
python3 -I -B formal/redis/verify-lean.py "$work/tools" --negative
```

[install.sh](install.sh) checks the release archive digests for
[Lean 4.22.0](https://github.com/leanprover/lean4/releases/tag/v4.22.0) and
[Kani 0.69.0](https://github.com/model-checking/kani/releases/tag/kani-0.69.0).
Kani ships CBMC 6.11.0 and requires its own Rust beta dated 2026-12-22. The
script uses an isolated rustup home and checks the compiler against the
release. The project keeps its pinned Rust 1.100.1. The tools directory is
local to the run and must stay in place until all checks finish.

## What Lean proves

The Lean files are executable specifications. The correspondence to Rust is
manual. The checker requires every named theorem to pass `#print axioms`
with no dependencies and treats warnings as errors. Two controls change private copies.
Requeuing a timed-out dispatched request must break lifecycle accounting.
Letting a stale hint retire a live owner must break the reuse proof.

| Specification | Rust correspondence and guarantee |
| --- | --- |
| [Lifecycle](lean/Lifecycle.lean) | One submission from its wait for capacity through `Driver::gather` or `Request::commit_at`, expiry, receiver loss, a final frame or disconnect. For any finite event list the independent emission counts agree with the phase. At most one admission, handoff and terminal outcome occur. A terminal outcome survives any suffix. A pre-dispatch timeout is unsent. A dispatched timeout is uncertain, including a final frame sampled exactly at the deadline. Withdrawal records the caller leaving, without promising a notification to that caller. |
| [Credit](lean/Credit.lean) | Transport `Taken` charges commands and bytes, with zero caller charge in this abstraction. Twin `Capacity` charges one item, encoded bytes and a caller slot. A queue return and a later slot return are separate events. At every legal prefix, each charge total equals returned plus held and held never exceeds its limit. A closed gate rejects future admissions even after refunds. |
| [Reuse](lean/Reuse.lean) | Twin `Driver::withdraw`, `Deadlines::disarm`, `remove` and `vacant`. A waiting index can be released on confirmed withdrawal. A dispatched index must survive until its debt is drained. Arbitrary stale hints and earlier owners' withdrawals leave a replacement live. After removal the old owner can never reoccupy the index. |
| [Wire](lean/Wire.lean) | Transport `Owed.left` and optional parcel, Twin `replies`, `Target::Pipeline.count` and optional producer. Expiry detaches a consumer without deleting a physical position. Expanding grouped requests into one owner per reply commutes with every finite schedule of dispatch, expiry, complete frames and connection loss. Draining one group emits exactly one delivery for a live owner or none for an expired one, and leaves the suffix intact. An independent count of deliveries across interleaved events is bounded by the number of submissions for that identity. With fresh identities this excludes duplicate delivery and any delivery after expiry. An observed unsolicited frame ends the connection. |
| [Script](lean/Script.lean) | `Shared::script` and Twin `Call::use_source`. A hash call may fall back to source once, only on a complete top-level Redis `NOSCRIPT`. An unknown result never authorizes another attempt. |

A submission has a fresh logical identity, distinct from a reusable storage
index. Reuse labels successive owners with a logical epoch. The Rust bitmap
stores only an index and the waiting or active bit. The argument assumes each
withdrawal marks its own `Cell`, the driver checks the current owner's flag,
and only the driver removes an active slot after the last frame or on close.
A script fallback is a separate submission. Assume genuine cache misses
before any script effect, one ordered RESP2 reply per command and correct
identification of complete frames. `Credit.legal` requires that each return
fits the current aggregate balance. Individual ownership of the credit is a
caller obligation. The model samples deadlines at the driver's decisions.
For a late frame the FIFO model processes expiry before consuming that frame.
It treats dispatch as possible execution even before a successful socket write
and counts an error reply as an answer. It abstracts a dropped receiver as a
detached target even if Transport keeps its parcel until a failed send. Closing the gate means the
driver has stopped admitting new work. It does not reverse claims made before
closure was observed. Once a pre-admission failure or withdrawal is observed,
a later refund cannot revive that logical submission. Transport's `Room::enter`
can reserve temporary space past a wall-clock deadline. Its driver checks
expiry again before handing off. The model makes no claim of zero temporary
occupancy past the deadline. No proof covers scheduling, liveness, application
side effects, exactly-once execution at Redis or recovery across connections.
