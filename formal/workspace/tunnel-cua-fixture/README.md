# CUA fixture correctness suite

Kani compiles the exact synthetic fault encoding and dispatch-boundary rules
in `crates/tunnel-cua-fixture/src/fault.rs`, plus the production pointer-effect
counter in `src/ledger_rules.rs`. It checks round trips for all fault kinds
and all 16-bit pre-dispatch statuses, saturation of malformed atomic words,
the rule that only pre-dispatch rejection and unavailability skip the effect
ledger, and the one-command/two-click `double_click` case.

Lean proves the corresponding finite fault table, status behavior, ledger
boundary and effect-count rules independently. This suite never starts the
fixture server, opens a socket, captures a screen or sends input. It does not
prove HTTP parsing/framing, response classification in `tunnel-cua`, atomic
ledger persistence across processes, lease checks or real backend behavior.
