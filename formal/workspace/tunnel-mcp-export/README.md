# MCP export resource limit proof

Kani compiles the exact numeric guard functions in
`crates/tunnel-mcp-export/src/resource_limits.rs`. It checks child-count and
session-idle bounds for arbitrary `usize` and `u64` inputs, including both
inclusive endpoints and the configured defaults.

Lean proves the same bounds independently. Path and URL checks, environment
validation, profile selection, semaphore behavior, and the HTTP or stdio
backend lifecycles remain outside this suite.
