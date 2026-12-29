# Supervisor health verdicts

Lean proves that dispatch permission requires a working verdict and that
a started or unhealthy process cannot qualify on lifecycle alone. Kani
compiles the production verdict methods and checks each lifecycle state
and failure variant. The harness treats probe evidence and failure
payloads as opaque representative values.

The suite checks how a verdict is consumed. The synthetic health and
supervisor tests cover probe selection, classification and how the
supervisor associates evidence with a running backend.
