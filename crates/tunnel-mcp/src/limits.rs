//! Finite per-exchange body limits for an MCP export.

/// Default finite JSON-RPC request body limit (1 MiB).
pub const DEFAULT_REQUEST_BODY_LIMIT: u64 = 1 << 20;
/// Default finite `application/json` response body limit (8 MiB).
pub const DEFAULT_JSON_RESPONSE_LIMIT: u64 = 8 << 20;
/// Default cumulative `text/event-stream` response limit (64 MiB).
pub const DEFAULT_SSE_RESPONSE_LIMIT: u64 = 64 << 20;
/// Ceiling on the request limit (16 MiB).
pub const MAX_REQUEST_BODY_LIMIT: u64 = 16 << 20;
/// Ceiling on the JSON response limit (64 MiB).
pub const MAX_JSON_RESPONSE_LIMIT: u64 = 64 << 20;
/// Ceiling on the SSE cumulative limit (1 GiB).
pub const MAX_SSE_RESPONSE_LIMIT: u64 = 1 << 30;

/// Finite per-exchange body limits for an MCP export.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct McpLimits {
    request_body: u64,
    json_response_body: u64,
    sse_response_body: u64,
}

impl Default for McpLimits {
    fn default() -> Self {
        Self {
            request_body: DEFAULT_REQUEST_BODY_LIMIT,
            json_response_body: DEFAULT_JSON_RESPONSE_LIMIT,
            sse_response_body: DEFAULT_SSE_RESPONSE_LIMIT,
        }
    }
}

/// A rejected limit configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct McpLimitsError;

impl core::fmt::Display for McpLimitsError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(
            "MCP limits must be non-zero, within their ceilings, and the JSON response limit must not exceed the SSE limit",
        )
    }
}

impl std::error::Error for McpLimitsError {}

impl McpLimits {
    /// # Errors
    /// Zero, above a ceiling, or a JSON limit above the SSE limit.
    pub const fn new(
        request_body: u64,
        json_response_body: u64,
        sse_response_body: u64,
    ) -> Result<Self, McpLimitsError> {
        if request_body == 0
            || request_body > MAX_REQUEST_BODY_LIMIT
            || json_response_body == 0
            || json_response_body > MAX_JSON_RESPONSE_LIMIT
            || sse_response_body == 0
            || sse_response_body > MAX_SSE_RESPONSE_LIMIT
            || json_response_body > sse_response_body
        {
            return Err(McpLimitsError);
        }
        Ok(Self {
            request_body,
            json_response_body,
            sse_response_body,
        })
    }

    #[must_use]
    pub const fn request_body(&self) -> u64 {
        self.request_body
    }

    #[must_use]
    pub const fn json_response_body(&self) -> u64 {
        self.json_response_body
    }

    #[must_use]
    pub const fn sse_response_body(&self) -> u64 {
        self.sse_response_body
    }
}
