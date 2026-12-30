# HTTP body reservations

The suite checks chunk, stream, connection and shared limits, including
rollback on refusal and release when the last owner drops a charge.

## Correspondence with production

[Proof.rs](Proof.rs) includes the production
[atomic helper](../../../crates/mesh-cache/src/budget.rs).
[source.py](source.py) pins the extracted source items from
[mesh-http](../../../crates/mesh-http/src/lib.rs) by SHA-256. It checks the
projection before verification. The only adaptations specialize the
`SharedByteBudget` field and both constructors to the fixture's `CheckedLimit`.
The shared harness enters through `new`, which calls `from_arc`. A native
test also checks that two independent streams keep the same limiter
allocation and roll back a refusal against the shared counter.
The reserve, error and drop paths retain their production source. Run
`python3 -I -B formal/workspace/mesh-http/source.py --self-test` to check
that changes to the source or projection are detected.

The native tests call the real trait object. Kani uses the same
[fixture and assertions](../../../crates/mesh-http/src/budget_checks.rs)
with concrete dispatch. Run `cargo test --locked -p mesh-http --lib budget_checks`
to enumerate both domains in Rust.

| Kani harness | Bounded domain | Assertions |
| --- | --- | --- |
| `body_reservation_bounds_both_counters_and_rolls_back_refusal` | Six independent inputs in 0–7, 262,144 cases, unwind 5 | Check the order and fields of chunk, stream and connection errors. A connection refusal rolls back the stream charge. Success increments both counters until drop. |
| `shared_refusal_or_final_release_restores_every_counter` | Length, prior use and maximum in 0–7 with prior use at most maximum, 288 cases, unwind 6 | Local limits admit the chunk. A shared refusal restores both local counters. A retained charge delays release until the final owner drops it. Zero bytes skip both shared callbacks. |

[Lean](Proof.lean) models the local and shared transitions over natural
numbers. It proves connection rollback, accepted local bounds, shared
rollback, the zero-byte rule and restoration of all three counters on
release. The two Kani harnesses have four cover sites each.

## Limits of the evidence

The model checks sequential atomic operations. It does not establish
concurrent scheduling, arbitrary implementations of the shared limiter,
machine overflow outside the bounded domains, direction closure, parsing,
body copying, request dispatch or stream lifecycle. Lean uses a transition
model. Kani does not verify the dynamic dispatch machinery.
