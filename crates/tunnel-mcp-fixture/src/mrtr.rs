//! Stateless fixture for the 2026-07-28 multi-round-trip request flow.

use std::collections::BTreeMap;

use rmcp::ErrorData;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, InputRequest,
    InputRequests, InputRequiredResult, InputResponses,
};

pub const TOOL_NAME: &str = "mrtr";

fn input_key(kind: &str, label: &str) -> String {
    format!("synthetic-{kind}:{label}")
}

fn request_state(label: &str) -> String {
    format!("synthetic-mrtr-v1:{label}")
}

/// The expected completed tool text for a synthetic label.
#[must_use]
pub fn completion(label: &str) -> String {
    format!("mrtr-complete:{label}")
}

/// Handles one stateless round of the fixture tool.
pub fn handle(request: &CallToolRequestParams) -> Result<CallToolResponse, ErrorData> {
    let label = request
        .arguments
        .as_ref()
        .and_then(|arguments| arguments.get("label"))
        .and_then(serde_json::Value::as_str)
        .filter(|label| !label.is_empty() && label.len() <= 64)
        .ok_or_else(|| ErrorData::invalid_params("mrtr requires a short synthetic label", None))?;

    let state = request_state(label);
    match (
        request.request_state.as_deref(),
        request.input_responses.as_ref(),
    ) {
        (None, None) => {
            let input_requests = input_requests(label)?;
            Ok(InputRequiredResult::new(Some(input_requests), Some(state)).into())
        }
        (Some(received_state), Some(responses)) => {
            if received_state != state || *responses != expected_input_responses(label)? {
                return Err(ErrorData::invalid_params(
                    "mrtr follow-up did not match its requested input",
                    None,
                ));
            }
            Ok(CallToolResult::success(vec![ContentBlock::text(completion(label))]).into())
        }
        _ => Err(ErrorData::invalid_params(
            "mrtr follow-up requires both requestState and inputResponses",
            None,
        )),
    }
}

#[allow(deprecated)]
fn input_requests(label: &str) -> Result<InputRequests, ErrorData> {
    let params = rmcp::model::CreateMessageRequestParams::new(
        vec![rmcp::model::SamplingMessage::user_text(format!(
            "synthetic input for {label}"
        ))],
        16,
    )
    .with_system_prompt(format!("synthetic:{label}"));
    Ok(BTreeMap::from([
        (
            input_key("sampling", label),
            InputRequest::CreateMessage(rmcp::model::CreateMessageRequest::new(params)),
        ),
        (
            input_key("elicitation", label),
            InputRequest::Elicitation(rmcp::model::ElicitRequest::new(super::form_input(label)?)),
        ),
        (
            input_key("roots", label),
            InputRequest::ListRoots(rmcp::model::ListRootsRequest::default()),
        ),
    ]))
}

#[allow(deprecated)]
fn expected_input_responses(label: &str) -> Result<InputResponses, ErrorData> {
    let sampling = serde_json::to_value(rmcp::model::CreateMessageResult::new(
        rmcp::model::SamplingMessage::assistant_text(format!("answer:{label}")),
        format!("synthetic-model:{label}"),
    ))
    .map_err(|_| ErrorData::internal_error("synthetic sampling response encoding failed", None))?;
    Ok(BTreeMap::from([
        (input_key("sampling", label), sampling),
        (
            input_key("elicitation", label),
            serde_json::json!({
                "action": "accept",
                "content": {"label": label, "answer": format!("synthetic-answer:{label}")},
            }),
        ),
        (
            input_key("roots", label),
            serde_json::json!({
                "roots": [{"uri": "file:///synthetic-mcp-root"}],
            }),
        ),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn params(
        label: &str,
        request_state: Option<String>,
        input_responses: Option<BTreeMap<String, serde_json::Value>>,
    ) -> CallToolRequestParams {
        let mut arguments = serde_json::Map::new();
        arguments.insert("label".to_owned(), json!(label));
        let mut params = CallToolRequestParams::new(TOOL_NAME).with_arguments(arguments);
        params.request_state = request_state;
        params.input_responses = input_responses;
        params
    }

    #[test]
    #[allow(deprecated)]
    fn follows_the_requested_input_with_matching_state_and_response() {
        let label = "stdio-mcp-2026";
        let required = handle(&params(label, None, None)).expect("input required");
        let CallToolResponse::InputRequired(required) = required else {
            panic!("first round must ask for input");
        };
        let expected_state = request_state(label);
        assert_eq!(
            required.request_state.as_deref(),
            Some(expected_state.as_str())
        );
        let requests = required.input_requests.expect("input requests present");
        assert_eq!(requests.len(), 3);
        assert!(matches!(
            requests.get(&input_key("sampling", label)),
            Some(InputRequest::CreateMessage(_))
        ));
        assert!(matches!(
            requests.get(&input_key("elicitation", label)),
            Some(InputRequest::Elicitation(_))
        ));
        assert!(matches!(
            requests.get(&input_key("roots", label)),
            Some(InputRequest::ListRoots(_))
        ));

        let response = expected_input_responses(label).expect("synthetic input responses");
        let completed = handle(&params(label, Some(request_state(label)), Some(response)))
            .expect("matching follow-up completes");
        let CallToolResponse::Complete(completed) = completed else {
            panic!("follow-up must complete");
        };
        let expected_completion = completion(label);
        assert_eq!(
            completed
                .content
                .first()
                .and_then(|block| block.as_text())
                .map(|text| text.text.as_str()),
            Some(expected_completion.as_str())
        );
    }

    #[test]
    fn rejects_missing_extra_relabelled_or_corrupt_inputs_and_stale_state() {
        let label = "stdio-mcp-2026";
        let state = request_state(label);
        let expected = expected_input_responses(label).expect("synthetic input responses");
        let reject = |responses| {
            let error = handle(&params(label, Some(state.clone()), Some(responses))).unwrap_err();
            assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        };
        for key in expected.keys() {
            let mut responses = expected.clone();
            let value = responses.remove(key).expect("known input");
            reject(responses.clone());
            responses.insert("other-input".into(), value);
            reject(responses);
            let mut corrupt = expected.clone();
            corrupt.insert(key.clone(), json!({}));
            reject(corrupt);
        }
        let mut extra = expected.clone();
        extra.insert("unexpected".into(), json!({}));
        reject(extra);
        assert!(handle(&params(label, Some(state), None)).is_err());
        assert!(handle(&params(label, None, Some(expected.clone()))).is_err());
        assert!(handle(&params(label, Some(request_state("other")), Some(expected))).is_err());
    }
}
