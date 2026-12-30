//! ACP v1 session setup options, validated with the pinned schema.
//!
//! `sessionCapabilities.options` is advertised by the agent's `initialize`
//! result. `configOptions` is then legal on `session/new` only when that
//! capability was advertised. The session setup response carries the values
//! the agent actually applied, which can differ from the request when it uses
//! defaults or ignores an unknown option/value.

use std::collections::HashSet;

use agent_client_protocol::v1::schema::{
    InitialSessionConfigOption, InitializeResponse, NewSessionResponse,
};
use serde_json::Value;

/// Whether one ACP connection's agent advertised session configuration options.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SessionOptions {
    advertised: bool,
}

/// Why a `session/new` setup containing `configOptions` was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionOptionsError {
    /// Session setup parameters must be an object.
    ParamsNotObject,
    /// The agent did not advertise `sessionCapabilities.options`.
    NotAdvertised,
    /// A present `configOptions` field must be an array, including when empty.
    ConfigOptionsNotArray,
    /// An array item did not deserialize as the pinned v1 schema type.
    InvalidConfigOption,
    /// The request repeated a `configId`.
    DuplicateConfigId,
}

impl SessionOptions {
    /// Read this connection's advertisement from the agent's actual
    /// `initialize` result. Malformed or absent capability fields use the
    /// pinned schema's default-on-error behavior and therefore do not grant
    /// support.
    #[must_use]
    pub fn from_initialize_response(result: &Value) -> Self {
        let advertised =
            serde_json::from_value::<InitializeResponse>(result.clone()).is_ok_and(|response| {
                response
                    .agent_capabilities
                    .session_capabilities
                    .options
                    .is_some()
            });
        Self { advertised }
    }

    /// Whether the agent advertised `sessionCapabilities.options`.
    #[must_use]
    pub const fn advertised(self) -> bool {
        self.advertised
    }

    /// Validate one `session/new` parameter object before it reaches the
    /// agent. A missing `configOptions` field remains valid without the
    /// capability. Present values are parsed by the pinned schema type, and
    /// duplicate configuration IDs are refused.
    pub fn validate_session_setup(&self, params: &Value) -> Result<(), SessionOptionsError> {
        let params = params
            .as_object()
            .ok_or(SessionOptionsError::ParamsNotObject)?;
        let Some(config_options) = params.get("configOptions") else {
            return Ok(());
        };
        if !self.advertised {
            return Err(SessionOptionsError::NotAdvertised);
        }
        if !config_options.is_array() {
            return Err(SessionOptionsError::ConfigOptionsNotArray);
        }

        let parsed =
            serde_json::from_value::<Vec<InitialSessionConfigOption>>(config_options.clone())
                .map_err(|_| SessionOptionsError::InvalidConfigOption)?;
        let mut config_ids = HashSet::with_capacity(parsed.len());
        if parsed
            .iter()
            .any(|option| !config_ids.insert(option.config_id.clone()))
        {
            return Err(SessionOptionsError::DuplicateConfigId);
        }
        Ok(())
    }

    /// Return only the agent's schema-valid `configOptions` from its actual
    /// `session/new` response, when this connection negotiated support.
    /// Typed deserialization drops unrelated response fields and applies the
    /// pinned schema's handling of invalid response entries; request values
    /// are never used as a fallback.
    #[must_use]
    pub fn new_session_config_options(self, result: &Value) -> Option<Value> {
        if !self.advertised {
            return None;
        }
        let response = serde_json::from_value::<NewSessionResponse>(result.clone()).ok()?;
        let config_options = response.config_options?;
        serde_json::to_value(config_options).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::{SessionOptions, SessionOptionsError};
    use serde_json::{Value, json};

    #[test]
    fn reads_the_agent_advertisement_with_the_pinned_schema() {
        assert!(
            SessionOptions::from_initialize_response(&json!({
                "protocolVersion": 1,
                "agentCapabilities": {"sessionCapabilities": {"options": {}}}
            }))
            .advertised()
        );

        for result in [
            json!({"protocolVersion": 1, "agentCapabilities": {}}),
            json!({"protocolVersion": 1, "agentCapabilities": {"sessionCapabilities": {"options": null}}}),
            json!({"protocolVersion": 1, "agentCapabilities": {"sessionCapabilities": {"options": true}}}),
            json!({"protocolVersion": 1, "agentCapabilities": {"sessionCapabilities": {"options": []}}}),
            json!({"protocolVersion": 1, "agentCapabilities": {"sessionCapabilities": "options"}}),
        ] {
            assert!(
                !SessionOptions::from_initialize_response(&result).advertised(),
                "malformed or absent advertisement must not grant support: {result}"
            );
        }
    }

    #[test]
    fn validates_setup_omission_advertisement_schema_and_duplicate_ids() {
        let unsupported = SessionOptions::default();
        assert!(
            unsupported
                .validate_session_setup(&json!({"cwd": "/workspace"}))
                .is_ok()
        );
        assert_eq!(
            unsupported.validate_session_setup(&json!({"configOptions": []})),
            Err(SessionOptionsError::NotAdvertised)
        );

        let supported = SessionOptions::from_initialize_response(&json!({
            "protocolVersion": 1,
            "agentCapabilities": {"sessionCapabilities": {"options": {}}}
        }));
        for (params, error) in [
            (
                json!({"configOptions": null}),
                SessionOptionsError::ConfigOptionsNotArray,
            ),
            (
                json!({"configOptions": {}}),
                SessionOptionsError::ConfigOptionsNotArray,
            ),
            (
                json!({"configOptions": "model=fast"}),
                SessionOptionsError::ConfigOptionsNotArray,
            ),
            (
                json!({"configOptions": ["model"]}),
                SessionOptionsError::InvalidConfigOption,
            ),
            (
                json!({"configOptions": [{"value": "fast"}]}),
                SessionOptionsError::InvalidConfigOption,
            ),
            (
                json!({"configOptions": [{"configId": "model"}]}),
                SessionOptionsError::InvalidConfigOption,
            ),
            (
                json!({"configOptions": [{"configId": "model", "type": "boolean", "value": "true"}]}),
                SessionOptionsError::InvalidConfigOption,
            ),
            (
                json!({"configOptions": [
                    {"configId": "model", "value": "fast"},
                    {"configId": "model", "value": "slow"}
                ]}),
                SessionOptionsError::DuplicateConfigId,
            ),
        ] {
            assert_eq!(
                supported.validate_session_setup(&params),
                Err(error),
                "{params}"
            );
        }

        assert!(
            supported
                .validate_session_setup(&json!({"configOptions": []}))
                .is_ok()
        );
        assert!(
            supported
                .validate_session_setup(&json!({"configOptions": [
                    {"configId": "model", "value": "fast"},
                    {"configId": "safe-mode", "type": "boolean", "value": false}
                ]}))
                .is_ok()
        );
        assert_eq!(
            supported.validate_session_setup(&Value::Array(vec![])),
            Err(SessionOptionsError::ParamsNotObject)
        );
    }

    #[test]
    fn exposes_only_the_agents_actual_schema_valid_config_options() {
        let supported = SessionOptions::from_initialize_response(&json!({
            "protocolVersion": 1,
            "agentCapabilities": {"sessionCapabilities": {"options": {}}}
        }));
        let result = json!({
            "sessionId": "session-1",
            "fixturePrivate": "must not be forwarded",
            "configOptions": [
                {
                    "id": "model",
                    "name": "Model",
                    "type": "select",
                    "currentValue": "agent-default",
                    "options": [{"value": "agent-default", "name": "Default"}],
                    "extra": "discarded by schema"
                }
            ]
        });
        let actual = supported
            .new_session_config_options(&result)
            .expect("agent returned config options");
        assert_eq!(
            actual,
            json!([{
                "id": "model",
                "name": "Model",
                "type": "select",
                "currentValue": "agent-default",
                "options": [{"value": "agent-default", "name": "Default"}]
            }])
        );
        assert!(
            SessionOptions::default()
                .new_session_config_options(&result)
                .is_none()
        );
        assert!(
            supported
                .new_session_config_options(&json!({"sessionId": "session-2"}))
                .is_none(),
            "missing agent values are not synthesized from setup requests"
        );
    }
}
