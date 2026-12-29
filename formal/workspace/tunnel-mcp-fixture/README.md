# MCP fixture correctness suite

Kani compiles the production route parser in
`crates/tunnel-mcp-fixture/src/detach_route.rs` and the production soak marker
parser and field bounds in `src/receipt.rs`. It checks both supported detach
spellings, rejects malformed spellings, exercises every receipt worker index,
and proves the full `u32` sequence domain is accepted only for
`1..=1,000,000`. Marker examples cover all three prefixes, empty and
nondecimal values, leading zeroes, unknown prefixes, overflow and values above
the sequence limit.

Lean proves the independent route and numeric-bound specifications. The suite
does not model process creation, escape success, subscription scheduling,
Streamable HTTP or stdio framing, session lifecycle, timing races, or relay
behavior. Kani invokes only these pure rules and synthetic strings; it starts
no process and opens no socket.
