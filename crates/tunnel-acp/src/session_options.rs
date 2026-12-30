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
use serde::Deserialize;
use serde_json::Value;

#[path = "session_options_policy.rs"]
mod policy;

use policy::{SetupOptionsAdmission, select_applied_options, setup_options_admission};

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
    /// `initialize` result. Require both the wire object and a schema-valid
    /// advertisement on this connection.
    #[must_use]
    pub fn from_initialize_response(result: &Value) -> Self {
        // Serde also accepts a positional sequence for a struct. ACP's
        // capability is an object on the wire, so [] must not enable it.
        let advertised = result
            .pointer("/agentCapabilities/sessionCapabilities/options")
            .is_some_and(Value::is_object)
            && InitializeResponse::deserialize(result).is_ok_and(|response| {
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
        let config_options =
            match setup_options_admission(self.advertised, params.get("configOptions")) {
                SetupOptionsAdmission::Omitted => return Ok(()),
                SetupOptionsAdmission::RefuseUnadvertised => {
                    return Err(SessionOptionsError::NotAdvertised);
                }
                SetupOptionsAdmission::Validate(config_options) => config_options,
            };
        let entries = config_options
            .as_array()
            .ok_or(SessionOptionsError::ConfigOptionsNotArray)?;
        let mut config_ids = HashSet::with_capacity(entries.len());
        for entry in entries {
            let option = InitialSessionConfigOption::deserialize(entry)
                .map_err(|_| SessionOptionsError::InvalidConfigOption)?;
            if !config_ids.insert(option.config_id) {
                return Err(SessionOptionsError::DuplicateConfigId);
            }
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
        let config_options = select_applied_options(self.advertised, || {
            let response = NewSessionResponse::deserialize(result).ok()?;
            response.config_options
        })?;
        serde_json::to_value(config_options).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::{SessionOptions, SessionOptionsError, select_applied_options};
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
    fn setup_option_admission_uses_each_connections_own_advertisement() {
        let supported = SessionOptions::from_initialize_response(&json!({
            "protocolVersion": 1,
            "agentCapabilities": {"sessionCapabilities": {"options": {}}}
        }));
        let unsupported = SessionOptions::default();
        let params = json!({"configOptions": []});

        assert!(supported.validate_session_setup(&params).is_ok());
        assert_eq!(
            unsupported.validate_session_setup(&params),
            Err(SessionOptionsError::NotAdvertised)
        );
        assert!(
            unsupported
                .validate_session_setup(&json!({"cwd": "/workspace"}))
                .is_ok()
        );
    }

    #[test]
    fn applied_option_selection_stays_lazy_and_has_no_request_fallback() {
        let mut parsed = false;
        let refused = select_applied_options(false, || {
            parsed = true;
            Some("agent value")
        });
        assert_eq!(refused, None);
        assert!(!parsed, "unadvertised responses must not be parsed");

        let requested = "requested value";
        let mut parsed = false;
        let missing = select_applied_options(true, || {
            parsed = true;
            None::<&str>
        });
        assert_eq!(missing, None);
        assert!(
            parsed,
            "an advertised connection parses the actual response"
        );
        assert_ne!(missing, Some(requested));

        let actual = select_applied_options(true, || Some("agent default"));
        assert_eq!(actual, Some("agent default"));
        assert_ne!(actual, Some(requested));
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
