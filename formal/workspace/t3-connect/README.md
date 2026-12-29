# Host request retention

Lean specifies which pending network supplies the eviction candidate when
the address has reached its limit. It checks that the incoming request
counts toward the sender's group and that a smaller network keeps its own
requests when it would still have fewer entries.

Kani compiles the production comparison and checks it for every pair of
machine-size counters, without wrapping at the largest count. The mailbox
owner groups pending requests and selects the oldest entry in the chosen
group. This proof suite covers the count comparison used for that choice.
