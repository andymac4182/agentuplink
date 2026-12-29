# Refusal log windows

Lean proves the policy for a fresh or continuing window and the bound
on every admitted count. Kani compiles the packed-word transition used
by the production refusal logger. It checks all prior words, all
configured durations, and clock values and bursts within the 40-bit
and 24-bit limits applied by the logger.

This suite checks eligibility and packing for one atomic update. It
does not model concurrent updates, suppression counters or the
fixed-label registry. The logger's Rust tests exercise those callers.
