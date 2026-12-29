#[path = "../../../crates/tunnel-mcp/src/limits.rs"]
mod limits;

use limits::{MAX_JSON_RESPONSE_LIMIT, MAX_REQUEST_BODY_LIMIT, MAX_SSE_RESPONSE_LIMIT, McpLimits};

#[kani::proof]
fn limits_enforce_nonzero_ceiling_and_order() {
    let request: u64 = kani::any();
    let json_response: u64 = kani::any();
    let sse_response: u64 = kani::any();

    let expected_valid = request != 0
        && request <= MAX_REQUEST_BODY_LIMIT
        && json_response != 0
        && json_response <= MAX_JSON_RESPONSE_LIMIT
        && sse_response != 0
        && sse_response <= MAX_SSE_RESPONSE_LIMIT
        && json_response <= sse_response;
    let actual = McpLimits::new(request, json_response, sse_response);
    assert_eq!(actual.is_ok(), expected_valid);
    if let Ok(limits) = actual {
        assert_eq!(limits.request_body(), request);
        assert_eq!(limits.json_response_body(), json_response);
        assert_eq!(limits.sse_response_body(), sse_response);
    }

    kani::cover!(request == 0);
    kani::cover!(request > MAX_REQUEST_BODY_LIMIT);
    kani::cover!(json_response == 0);
    kani::cover!(json_response > MAX_JSON_RESPONSE_LIMIT);
    kani::cover!(sse_response == 0);
    kani::cover!(sse_response > MAX_SSE_RESPONSE_LIMIT);
    kani::cover!(json_response > sse_response);
}
