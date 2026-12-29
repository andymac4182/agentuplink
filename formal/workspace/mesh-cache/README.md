# `mesh-cache` initial formal coverage

This suite covers the bounded admission primitive and earliest-expiry hint.
It is an initial proof slice, not a proof of cache behavior as a whole.

## Properties and correspondence

| Property | Rust evidence | Lean statement |
| --- | --- | --- |
| `try_reserve_acq_rel` succeeds only when the checked sum is at most the limit; success stores that sum and refusal leaves the counter unchanged. | `Proof.rs` imports the production `budget.rs` by `#[path]`. `reserve_acq_rel_never_overbooks_or_changes_rejected_state` uses arbitrary `usize` values, including addition overflow. | `reserve_success_is_bounded` and `reserve_rejection_is_over_limit` state the mathematical natural-number rule. Lean `Nat` has no machine overflow; the Rust harness checks it. |
| Repeated expiry observations retain the minimum; a deadline is due at equality. | `Proof.rs` imports production `expiry.rs`. `expiry_hint_tracks_the_minimum_and_uses_an_inclusive_cutoff` checks four symbolic `u8` deadlines and a symbolic `u8` current time. | `observing_two_deadlines_records_the_minimum`, `deadline_is_due_at_equality`, and `deadline_is_not_due_before_it`. |

Both Rust modules are the crate source, not copied models. The harness bounds
are four deadlines and `#[kani::unwind(5)]`. The reservation harness exercises
one invocation of the production compare-exchange loop. Kani's atomic model is
sequential here; this does not prove concurrent interleavings or memory-model
behavior.

## Gaps

No cache key/value behavior, eviction, invalidation, backend, cancellation,
multi-reservation schedule, or cross-process accounting is covered. The Lean
reservation model omits machine overflow and atomic execution; use the Rust
harness for those bounded properties.

## Local evidence

Lean 4.22.0 compiled all five listed theorems. Kani 0.69.0 with CBMC 6.11.0
completed both listed harnesses with all five cover sites reached. Kani emitted
its expected warning that concurrent execution is unsupported. These results
apply to the checked-out source revision only.
