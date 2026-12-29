# Peer silence detection

Kani compiles the production progress classifier and checks two bounded
histories. The first uses the default policy and arbitrary 16-bit
millisecond RTT values, checking the notice boundary without any
follow-up question. The second exercises a shortened policy with
every combination of a follow-up and observed receive progress.
Both use arbitrary 64-bit initial receive and question counters.

Lean proves the decision properties for arbitrary natural time values
and an optional follow-up age. The stateful Rust harness also checks
the timing with which observations become eligible follow-ups. These
checks cover the shared decision. Carrier observations, queue and
socket cleanup and multi-peer isolation are integration obligations.

## Carrier preference backoff

The Lean source states that the retry interval never exceeds twenty times its
initial value, does not shrink during repeated retries, and resets after a
recovered carrier stays healthy beyond the cap. Kani harnesses target the
production `Duration` transition, including saturating arithmetic. Neither
proof runner was executed on this revision. Real carrier tests still own dial
ordering, deadline sharing, loser cancellation and the boundary between
connection setup and application dispatch.
