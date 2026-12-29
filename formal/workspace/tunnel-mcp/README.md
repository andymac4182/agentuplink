# MCP body limit proof

Kani compiles the exact production `McpLimits` implementation in
`crates/tunnel-mcp/src/limits.rs` and checks its constructor for all `u64`
inputs. The harness proves that zero limits, values above each ceiling, and a
JSON response limit above the SSE limit are rejected; accepted values are
returned unchanged.

Lean proves the corresponding boundedness and ordering specification
independently. Profile routing, header and JSON validation, body collection,
child capacity, and transport behavior are outside this suite.
