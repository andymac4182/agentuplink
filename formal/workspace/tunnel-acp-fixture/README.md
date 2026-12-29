# ACP fixture correctness suite

Kani compiles the exact production rules in
`crates/tunnel-acp-fixture/src/correctness.rs`. One harness ranges over all
byte strings of length 0 through 4 and checks the empty-name and CR/LF guard.
A second checks representative accepted and refused ledger records, including
that an accepted name plus newline is sent in one write. The remaining
harnesses check typed JSON-RPC waiter-key prefixes and exhaust the
cancellation/rejection truth table used to select the ACP v1 stop reason.

Lean proves the corresponding namespace separation, stop-reason priority and
line-record shape independently. These suites do not prove JSON parsing,
waiter-map concurrency, permission deadlines, subprocess supervision, file
durability, SSE delivery, or relay behavior. The append behavior proof uses
fixed representative UTF-8 strings; the separate byte guard proof ranges over
arbitrary four-byte names.
