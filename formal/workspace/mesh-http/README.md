# `mesh-http` initial formal coverage

This suite checks per-chunk, per-stream, and per-connection body reservations
and the release of an accepted charge.

## Properties and correspondence

`Proof.rs` directly includes `mesh-cache/src/budget.rs`. Its pinned projection
from `crates/mesh-http/src/lib.rs` contains `LimitExceeded`, `BodyBudget`,
`BodyBudget::reserve`, `BodyCharge`, `BodyCharge::drop`, and `reserve_counter`.
`source.py` verifies the exact extracted items against SHA-256 pins and checks
that each projection equals production source. Its self-test rejects changed
source and changed projection.

| Property | Kani harness and domain | Lean statement |
| --- | --- | --- |
| Chunk refusal occurs before counter reservation; stream refusal changes neither counter; connection refusal rolls the stream counter back; accepted charge increments both and `Drop` restores both. | `body_reservation_bounds_both_counters_and_rolls_back_refusal`: all six initial values and limits are in `0..=7`; unwind 5; four cover sites. It invokes the projected production reserve/drop code and the directly included production atomic helper. | `connection_refusal_rolls_back_stream` and `accepted_state_respects_both_limits` model the counter transitions over mathematical natural numbers. |

The small Kani domain avoids machine overflow and is exhaustive over those
bounded values. The production source projection includes the actual error
fields and precedence used by the harness.

## Gaps

No concurrent reservation or drop schedule is proved. Kani's atomic execution
here is sequential. The proof does not cover `direction_closed` transitions,
HTTP parsing, body copying, request dispatch, stream lifecycle, or arbitrary
`usize` overflow. Lean is a transition model, not an extraction of the Rust
body.

## Local evidence

`source.py --self-test` passed, including changed-source and
changed-projection negative controls. Lean 4.22.0 compiled both listed
theorems. Kani 0.69.0 / CBMC 6.11.0 completed the one listed harness and
reached all four cover sites.
