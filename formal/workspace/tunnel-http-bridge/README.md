# HTTP transport progress budgets

Kani compiles the production progress-budget builders and exercises all
four setters for every representable Rust duration. It checks acceptance,
error selection, exact assignment to the selected field and preservation
of the other fields. The projection keeps the single error variant these
builders construct. Covers reach the zero, one nanosecond, ten minute
and ten minute plus one nanosecond boundaries.

Lean proves the corresponding update and rejection properties over
natural nanosecond counts. The assertions and theorem statements use the
same bounds independently. The bridge's timer, freeze accounting and
carrier behavior remain separate verification obligations.
