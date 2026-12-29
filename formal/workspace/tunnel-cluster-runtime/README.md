# Relay load-balancing release allowance

Lean proves that a release respects the caller's remaining allowance and
retention floor, and that departures cannot restore spent allowance. Kani
compiles the exact production functions used when the actor admits a batch
and when the balancing round observes departures. It checks every machine
word input for the batch and every 32-bit count for the update.

This suite uses the computed retention floor and budget as inputs. The
cluster runtime tests cover how peer readiness, freshness and membership
changes affect those inputs.
