# Redis contract probe

This suite checks the acceptance predicate used by `write_cuts` in
`tests/redis-transport-contract/src/main.rs`. The path-imported Rust function
requires the observed write count to match the selected cut and stay within
the request. A `NotDispatched` answer is accepted only for the zero-byte cut;
`OutcomeUnknown` is accepted for any valid cut, including a complete request
whose flush failed. The seven Kani covers exercise the empty, partial, full,
ambiguous, definite non-dispatch, wrong-count and out-of-range cases.

Lean proves that predicate and its two safety consequences without extra
axioms. This is a proof of the probe's acceptance rule. It does not prove the
redis-twin or redis-transport write state machines, the asynchronous socket
behavior, the later-request retirement behavior, or the timing checks. Those
remain covered by the runnable probe and the underlying Rust tests. The
existing CSV case names and measurements are unchanged.
