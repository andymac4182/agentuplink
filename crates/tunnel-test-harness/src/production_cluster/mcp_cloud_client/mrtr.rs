//! Real-cluster coverage for the 2026-07-28 MRTR request and retry.

use rmcp::model::CallToolRequestParams;
use serde_json::json;
use tokio::time::timeout;

use super::{Combo, Gate, MrtrEvidence, Result, WAIT, arguments, text_of};

pub(super) async fn run(gate: &Gate<'_>, combo: &Combo) -> Result<MrtrEvidence> {
    let label = combo.label("mrtr");
    let invocations_before = combo.invocations(tunnel_mcp_fixture::mrtr::TOOL_NAME);
    let (client, handler, ledger) = gate.connect(combo).await?;
    let params = CallToolRequestParams::new(tunnel_mcp_fixture::mrtr::TOOL_NAME)
        .with_arguments(arguments(json!({"label": label})));
    let response = timeout(WAIT, client.call_tool(params)).await;
    Gate::close(client, &ledger).await;
    let response = response
        .map_err(|_| crate::HarnessError::Timeout("MRTR request timed out".into()))?;

    let current = combo.current();
    let expected = tunnel_mcp_fixture::mrtr::completion(&label);
    let expected_input_key = tunnel_mcp_fixture::mrtr::input_key(&label);
    let expected_handler_id = serde_json::to_string(&expected_input_key)
        .map_err(|error| crate::HarnessError::Process(format!("MRTR input key: {error}")))?;
    let input_request_handler_id_exact =
        current && handler.server_request_ids() == vec![expected_handler_id];
    let follow_up_result_exact = current
        && response
            .as_ref()
            .is_ok_and(|result| text_of(result).as_deref() == Some(expected.as_str()));
    let legacy_profile_refused = !current
        && matches!(
            &response,
            Err(rmcp::service::ServiceError::McpError(error))
                if error.code == rmcp::model::ErrorCode::INVALID_REQUEST
                    && error.message
                        == "InputRequiredResult requires negotiated protocol version 2026-07-28 or newer"
        );
    Ok(MrtrEvidence {
        tool_invocations: combo
            .invocations(tunnel_mcp_fixture::mrtr::TOOL_NAME)
            .saturating_sub(invocations_before),
        follow_up_result_exact,
        input_request_handler_id_exact,
        legacy_profile_refused,
        wire: ledger.counts(),
    })
}
