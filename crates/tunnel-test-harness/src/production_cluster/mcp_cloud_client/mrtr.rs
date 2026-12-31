//! Real-cluster coverage for the 2026-07-28 MRTR request and retry.

use rmcp::model::CallToolRequestParams;
use serde_json::json;
use tokio::time::timeout;

use super::{Combo, Gate, Result, WAIT, WireCounts, arguments, text_of};

/// The 2026 input-required round trip and the 2025 profile refusal.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct MrtrEvidence {
    /// The fixture runs once for the initial request and once for the retry
    /// on 2026; the legacy profile must stop after its initial request.
    pub tool_invocations: u64,
    /// The fixture emits this completion only after validating the matching
    /// `inputResponses` entry and the exact echoed `requestState`.
    pub follow_up_result_exact: bool,
    /// Exactly one callback per key for 2026, or no callbacks for 2025.
    pub handler_ids_match_profile: bool,
    /// Whether the 2025 profile refused the 2026-only intermediate result.
    pub legacy_profile_refused: bool,
    pub wire: WireCounts,
}

impl MrtrEvidence {
    pub(super) fn check(&self, name: &str, current: bool) -> (String, bool) {
        let tool = "tools/call:mrtr";
        let calls = if current { 2 } else { 1 };
        let outcome = if current {
            "correlated follow-up"
        } else {
            "legacy refusal"
        };
        (
            format!("{name} MRTR: {outcome}"),
            self.tool_invocations == calls
                && self.follow_up_result_exact == current
                && self.handler_ids_match_profile
                && self.legacy_profile_refused != current
                && self.wire.post(tool) == calls
                && self.wire.result(tool) == if current { 2 } else { 0 }
                && self.wire.error(tool) == u64::from(!current),
        )
    }
}

pub(super) async fn run(gate: &Gate<'_>, combo: &Combo) -> Result<MrtrEvidence> {
    let label = combo.label("mrtr");
    let invocations_before = combo.invocations(tunnel_mcp_fixture::mrtr::TOOL_NAME);
    let (client, handler, ledger) = gate.connect(combo).await?;
    let params = CallToolRequestParams::new(tunnel_mcp_fixture::mrtr::TOOL_NAME)
        .with_arguments(arguments(json!({"label": label})));
    let response = timeout(WAIT, client.call_tool(params)).await;
    Gate::close(client, &ledger).await;
    let response =
        response.map_err(|_| crate::HarnessError::Timeout("MRTR request timed out".into()))?;

    let current = combo.current();
    let expected = tunnel_mcp_fixture::mrtr::completion(&label);
    // In 2026 rmcp uses the keys of inputRequests as the callback IDs.
    // An older client must never dispatch even one of these callbacks.
    let handler_ids_match_profile = [
        ("sampling", handler.server_request_ids()),
        ("elicitation", handler.elicitation_request_ids()),
        ("roots", handler.root_request_ids()),
    ]
    .into_iter()
    .all(|(kind, ids)| {
        if current {
            ids == [json!(format!("synthetic-{kind}:{label}")).to_string()]
        } else {
            ids.is_empty()
        }
    });
    let follow_up_result_exact = current
        && response.as_ref().is_ok_and(|result| {
            result.is_error != Some(true)
                && result.content.len() == 1
                && text_of(result).as_deref() == Some(expected.as_str())
        });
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
        handler_ids_match_profile,
        legacy_profile_refused,
        wire: ledger.counts(),
    })
}
