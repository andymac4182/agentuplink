# Peer record allowance

Lean proves that a successful reservation computes the exact balance and
requires it to fit the allowance. Kani compiles the arithmetic called on
each atomic compare-and-exchange attempt and checks every native counter
value against widened accounting, including overflow and an exact fill.

The crate's resource tests cover the reservation lifetime and shared
counters. This suite covers arithmetic at the admission check, with races,
cancellation and release exercised by the runtime tests.
