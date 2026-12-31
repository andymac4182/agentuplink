//! Stateless fixture for the 2026-07-28 multi-round-trip request flow.

use std::collections::BTreeMap;

use rmcp::ErrorData;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, InputRequest,
    InputRequests, InputRequiredResult,
};

pub const TOOL_NAME: &str = "mrtr";

/// The input request key that the completed tool call requires in
/// `inputResponses`.
#[must_use]
pub fn input_key(label: &str) -> String {
    format!("synthetic-sampling:{label}")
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

    let key = input_key(label);
    let state = request_state(label);
    match (
        request.request_state.as_deref(),
        request.input_responses.as_ref(),
    ) {
        (None, None) => {
            let input_requests = input_requests(key, label);
            Ok(InputRequiredResult::new(Some(input_requests), Some(state)).into())
        }
        (Some(received_state), Some(responses)) => {
            let expected_response = expected_input_response(label)?;
            let correlated_response = responses.len() == 1
                && responses
                    .get(&key)
                    .is_some_and(|response| response == &expected_response);
            if received_state != state || !correlated_response {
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
fn input_requests(key: String, label: &str) -> InputRequests {
    let params = rmcp::model::CreateMessageRequestParams::new(
        vec![rmcp::model::SamplingMessage::user_text(format!(
            "synthetic input for {label}"
        ))],
        16,
    )
    .with_system_prompt(format!("synthetic:{label}"));
    BTreeMap::from([(
        key,
        InputRequest::CreateMessage(rmcp::model::CreateMessageRequest::new(params)),
    )])
}

#[allow(deprecated)]
fn expected_input_response(label: &str) -> Result<serde_json::Value, ErrorData> {
    serde_json::to_value(rmcp::model::CreateMessageResult::new(
        rmcp::model::SamplingMessage::assistant_text(format!("answer:{label}")),
        format!("synthetic-model:{label}"),
    ))
    .map_err(|_| ErrorData::internal_error("synthetic sampling response encoding failed", None))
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
        assert_eq!(requests.len(), 1);
        assert!(matches!(
            requests.get(&input_key(label)),
            Some(InputRequest::CreateMessage(_))
        ));

        let response = BTreeMap::from([(
            input_key(label),
            expected_input_response(label).expect("synthetic response serializes"),
        )]);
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
    fn rejects_a_follow_up_with_a_wrong_input_key_or_state() {
        let label = "stdio-mcp-2026";
        let expected = expected_input_response(label).expect("synthetic response serializes");
        let responses = BTreeMap::from([("other-input".to_owned(), expected.clone())]);
        assert!(handle(&params(label, Some(request_state(label)), Some(responses),)).is_err());

        let responses = BTreeMap::from([(input_key(label), expected)]);
        assert!(
            handle(&params(
                label,
                Some("synthetic-mrtr-v1:other".to_owned()),
                Some(responses),
            ))
            .is_err()
        );
    }
}
