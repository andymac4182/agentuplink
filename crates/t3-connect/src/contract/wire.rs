//! Request and response bodies of the relay API.

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::contract::text::Text;

/// `Schema.NullOr` without `optional`: `null` is a value, absence is not.
pub fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManagedEndpoint {
    pub http_base_url: Text,
    pub ws_base_url: Text,
    pub provider_kind: ProviderKind,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    T3Relay,
    /// An address of the host's own, whatever it calls the way there.
    #[serde(other)]
    Manual,
}

impl ManagedEndpoint {
    /// The endpoint of a hostname this server's edge serves.
    pub fn for_hostname(hostname: &str) -> Option<Self> {
        Some(Self {
            http_base_url: Text::new(format!("https://{hostname}/"))?,
            ws_base_url: Text::new(format!("wss://{hostname}/ws"))?,
            provider_kind: ProviderKind::T3Relay,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Origin {
    pub local_http_host: Text,
    pub local_http_port: Port,
}

/// 1 to 65535.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(try_from = "u16", into = "u16")]
pub struct Port(u16);

impl Port {
    pub fn get(self) -> u16 {
        self.0
    }
}

impl TryFrom<u16> for Port {
    type Error = &'static str;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        if value == 0 {
            return Err("a port is 1 to 65535");
        }
        Ok(Self(value))
    }
}

impl From<Port> for u16 {
    fn from(value: Port) -> Self {
        value.0
    }
}

/// An environment's description of itself.  Clients decode it against their
/// own, usually newer, schema, so it is passed on as it came; only what this
/// server reads is typed.
#[derive(Clone, Debug, PartialEq)]
pub struct Descriptor {
    pub environment_id: Text,
    pub label: Text,
    pub raw: Value,
}

impl<'de> Deserialize<'de> for Descriptor {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Required {
            environment_id: Text,
            label: Text,
            #[serde(rename = "platform")]
            _platform: serde_json::Map<String, Value>,
            #[serde(rename = "serverVersion")]
            _server_version: Text,
            #[serde(rename = "capabilities")]
            _capabilities: serde_json::Map<String, Value>,
        }
        let raw = Value::deserialize(deserializer)?;
        let required = Required::deserialize(&raw).map_err(serde::de::Error::custom)?;
        Ok(Self {
            environment_id: required.environment_id,
            label: required.label,
            raw,
        })
    }
}

/// What the three link switches ask for.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct LinkCapabilities {
    pub notifications_enabled: bool,
    pub live_activities_enabled: bool,
    pub managed_tunnels_enabled: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkRequest {
    pub proof: Text,
    #[serde(flatten)]
    pub capabilities: LinkCapabilities,
    /// A host restart may renew its existing link, but cannot create a link
    /// that a user removed. Absent and null retain ordinary linking behavior.
    #[serde(default)]
    pub renew_only: Option<bool>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkChallengeResponse {
    pub challenge: String,
    pub expires_at: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EndpointRuntime {
    pub provider_kind: ProviderKind,
    pub connector_token: String,
    pub tunnel_id: String,
    pub tunnel_name: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkResponse {
    pub ok: bool,
    pub cloud_user_id: String,
    pub environment_id: String,
    pub endpoint: ManagedEndpoint,
    pub endpoint_runtime: Option<EndpointRuntime>,
    pub relay_issuer: String,
    pub environment_credential: String,
    pub cloud_mint_public_key: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvironmentRecord {
    pub environment_id: String,
    pub label: String,
    pub endpoint: ManagedEndpoint,
    pub linked_at: String,
    /// Optional in the pinned T3 Code contract. An app connects to a cloud
    /// machine when someone opens it, and to everything else by itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cloud_machine_id: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectRequest {
    #[serde(default)]
    pub device_id: Option<Text>,
    /// The older name of the next field.
    #[serde(default)]
    pub client_key_thumbprint: Option<Text>,
    #[serde(default)]
    pub client_proof_key_thumbprint: Option<Text>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectResponse {
    pub environment_id: String,
    pub endpoint: ManagedEndpoint,
    pub credential: String,
    pub expires_at: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusResponse {
    pub environment_id: String,
    pub endpoint: ManagedEndpoint,
    pub status: &'static str,
    pub checked_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub descriptor: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint_failure: Option<EndpointFailure>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offline_reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
}

/// Which part of the way to an environment failed.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointFailure {
    TunnelDown,
    OriginUnreachable,
    Dns,
    Tls,
    Refused,
    Timeout,
    InvalidResponse,
    Unknown,
}

/// An environment's answer to a health request.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthResponse {
    pub environment_id: Text,
    pub status: Text,
    pub descriptor: Descriptor,
    pub checked_at: Text,
    pub proof: Text,
}

/// An environment's answer to a mint request.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MintResponse {
    pub credential: Text,
    pub expires_at: Text,
    pub proof: Text,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelRecoveryRequest {
    pub cloud_user_id: Text,
    pub origin: Origin,
    pub proof: Text,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelRegistrationRequest {
    pub cloud_user_id: Text,
    pub tunnel_id: Text,
    pub origin: Origin,
    pub proof: Text,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelRecoveryResponse {
    pub endpoint: ManagedEndpoint,
    pub endpoint_runtime: EndpointRuntime,
}

#[derive(Clone, Debug, Deserialize)]
pub struct PublishRequest {
    #[serde(deserialize_with = "present")]
    pub state: Option<AgentActivityState>,
    pub proof: Text,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Starting,
    Running,
    WaitingForApproval,
    WaitingForInput,
    Completed,
    Failed,
    Stale,
}

impl Phase {
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentActivityState {
    pub environment_id: Text,
    pub thread_id: Text,
    pub project_title: Text,
    pub thread_title: Text,
    pub phase: Phase,
    pub headline: Text,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<Text>,
    pub model_title: Text,
    pub updated_at: Text,
    pub deep_link: Text,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivityRow {
    pub environment_id: String,
    pub thread_id: String,
    pub project_title: String,
    pub thread_title: String,
    pub model_title: String,
    pub phase: Phase,
    pub status: &'static str,
    pub updated_at: String,
    pub deep_link: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivityAggregate {
    pub title: &'static str,
    pub subtitle: &'static str,
    pub active_count: usize,
    pub updated_at: String,
    pub activities: Vec<ActivityRow>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    Ios,
    Android,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DevicePreferences {
    pub live_activities_enabled: bool,
    pub notifications_enabled: bool,
    pub notify_on_approval: bool,
    pub notify_on_input: bool,
    pub notify_on_completion: bool,
    pub notify_on_failure: bool,
}

/// A phone that registers.  Its push tokens are read past and not kept: this
/// server has no push credentials to use them with.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", try_from = "UncheckedDevice")]
pub struct DeviceRegistration {
    pub device_id: Text,
    pub label: Text,
    pub platform: Platform,
    pub ios_major_version: Option<u32>,
    pub android_api_level: Option<u32>,
    pub app_version: Option<Text>,
    pub preferences: DevicePreferences,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UncheckedDevice {
    device_id: Text,
    label: Text,
    platform: Platform,
    #[serde(default)]
    ios_major_version: Option<u32>,
    #[serde(default)]
    android_api_level: Option<u32>,
    #[serde(default)]
    app_version: Option<Text>,
    #[serde(default)]
    aps_environment: Option<Value>,
    #[serde(default)]
    push_to_start_token: Option<Value>,
    preferences: DevicePreferences,
}

impl TryFrom<UncheckedDevice> for DeviceRegistration {
    type Error = &'static str;

    fn try_from(device: UncheckedDevice) -> Result<Self, Self::Error> {
        let consistent = match device.platform {
            Platform::Ios => device.ios_major_version.is_some(),
            Platform::Android => {
                device.android_api_level.is_some()
                    && device.ios_major_version.is_none()
                    && device.aps_environment.is_none()
                    && device.push_to_start_token.is_none()
            }
        };
        if !consistent
            || device.ios_major_version.is_some_and(|version| version < 18)
            || device.android_api_level.is_some_and(|level| level < 24)
        {
            return Err("the platform and its fields disagree");
        }
        Ok(Self {
            device_id: device.device_id,
            label: device.label,
            platform: device.platform,
            ios_major_version: device.ios_major_version,
            android_api_level: device.android_api_level,
            app_version: device.app_version,
            preferences: device.preferences,
        })
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveActivityRegistration {
    pub device_id: Text,
    #[serde(rename = "activityPushToken")]
    pub _activity_push_token: Text,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceRecord {
    pub device_id: String,
    pub label: String,
    pub platform: Platform,
    pub ios_major_version: Option<u32>,
    pub android_api_level: Option<u32>,
    pub app_version: Option<String>,
    pub notifications: DeviceNotifications,
    pub live_activities: Enabled,
    pub updated_at: String,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceNotifications {
    pub enabled: bool,
    pub notify_on_approval: bool,
    pub notify_on_input: bool,
    pub notify_on_completion: bool,
    pub notify_on_failure: bool,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct Enabled {
    pub enabled: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostRequestStatus {
    Pending,
    Approved,
    Linked,
    Rejected,
    Cancelled,
    Expired,
}

impl HostRequestStatus {
    pub fn is_active(self) -> bool {
        matches!(self, Self::Pending | Self::Approved)
    }
}

/// What a machine says about itself; clients label it "reported".
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportedHost {
    pub host_name: String,
    pub platform: Text,
    pub arch: Text,
    pub version: Text,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostRequestView {
    pub request_id: String,
    pub status: HostRequestStatus,
    pub expires_at: String,
    pub challenge: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostRequestRecord {
    pub request_id: String,
    pub status: HostRequestStatus,
    pub environment_id: String,
    pub environment_public_key: String,
    pub host_key_thumbprint: String,
    pub managed_tunnels_enabled: bool,
    pub reported: ReportedHost,
    /// This server does not look addresses up, so it never has anything to
    /// say here.
    pub observed: Option<Value>,
    pub created_at: String,
    pub last_seen_at: String,
    pub expires_at: String,
    pub decided_at: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ProofBody {
    pub proof: Text,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApproveHostRequest {
    pub host_key_thumbprint: Text,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkPreferences {
    pub hold_webhooks_while_offline: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveActivityPreference {
    pub cloud_user_id: String,
    pub live_activities_enabled: bool,
}

#[derive(Clone, Debug, Deserialize)]
pub struct MintKeyReadiness {
    pub generation: u64,
    pub keys: Vec<Text>,
}

/// The token exchange form.
#[derive(Clone, Debug, Deserialize)]
pub struct TokenRequest {
    pub grant_type: String,
    pub subject_token: Text,
    pub subject_token_type: String,
    pub requested_token_type: String,
    pub resource: Text,
    pub scope: Text,
    pub client_id: String,
}

pub const TOKEN_EXCHANGE_GRANT: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
pub const JWT_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:jwt";
pub const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
pub const MOBILE_CLIENT_ID: &str = "t3-mobile";
pub const WEB_CLIENT_ID: &str = "t3-web";

#[derive(Clone, Debug, Serialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub issued_token_type: &'static str,
    pub token_type: &'static str,
    pub expires_in: i64,
    pub scope: String,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_descriptor_keeps_fields_this_server_does_not_know() {
        let raw = json!({
            "environmentId": "e", "label": "Laptop", "platform": {"os": "linux", "arch": "x64"},
            "serverVersion": "1", "capabilities": {
                "connectSessionRenewal": true,
                "gitHubIssueSummaries": true,
                "guestShareList": true,
                "somethingNew": true
            }, "later": 3
        });
        let descriptor: Descriptor = serde_json::from_value(raw.clone()).unwrap();
        assert_eq!(descriptor.raw, raw);
        assert_eq!(descriptor.label.as_str(), "Laptop");
        let mut missing = raw;
        missing.as_object_mut().unwrap().remove("capabilities");
        assert!(serde_json::from_value::<Descriptor>(missing).is_err());
    }

    #[test]
    fn a_link_request_keeps_ordinary_linking_as_the_default() {
        let capabilities = json!({
            "proof": "p",
            "notificationsEnabled": false,
            "liveActivitiesEnabled": false,
            "managedTunnelsEnabled": false
        });
        let ordinary: LinkRequest = serde_json::from_value(capabilities.clone()).unwrap();
        assert_eq!(ordinary.renew_only, None);
        let nullable: LinkRequest = serde_json::from_value(json!({
            "proof": "p",
            "notificationsEnabled": false,
            "liveActivitiesEnabled": false,
            "managedTunnelsEnabled": false,
            "renewOnly": null
        }))
        .unwrap();
        assert_eq!(nullable.renew_only, None);

        let renewal: LinkRequest = serde_json::from_value(json!({
            "proof": "p",
            "notificationsEnabled": false,
            "liveActivitiesEnabled": false,
            "managedTunnelsEnabled": false,
            "renewOnly": true
        }))
        .unwrap();
        assert_eq!(renewal.renew_only, Some(true));
    }

    #[test]
    fn state_may_be_null_but_not_absent() {
        let ok: PublishRequest =
            serde_json::from_value(json!({"state": null, "proof": "p"})).unwrap();
        assert!(ok.state.is_none());
        assert!(serde_json::from_value::<PublishRequest>(json!({"proof": "p"})).is_err());
    }

    #[test]
    fn a_device_must_match_its_platform() {
        let preferences = json!({
            "liveActivitiesEnabled": true, "notificationsEnabled": true, "notifyOnApproval": true,
            "notifyOnInput": true, "notifyOnCompletion": true, "notifyOnFailure": true
        });
        let device = |extra: Value| {
            let mut body = json!({"deviceId": "d", "label": "Phone", "preferences": preferences});
            body.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            serde_json::from_value::<DeviceRegistration>(body)
        };
        assert!(
            device(json!({"platform": "ios", "iosMajorVersion": 18, "pushToken": "t"})).is_ok()
        );
        assert!(device(json!({"platform": "ios"})).is_err());
        assert!(device(json!({"platform": "ios", "iosMajorVersion": 17})).is_err());
        assert!(device(json!({"platform": "android", "androidApiLevel": 24})).is_ok());
        assert!(
            device(json!({"platform": "android", "androidApiLevel": 24, "iosMajorVersion": 18}))
                .is_err()
        );
    }

    #[test]
    fn a_port_is_never_zero() {
        assert!(
            serde_json::from_value::<Origin>(
                json!({"localHttpHost": "127.0.0.1", "localHttpPort": 0})
            )
            .is_err()
        );
        assert!(
            serde_json::from_value::<Origin>(
                json!({"localHttpHost": "127.0.0.1", "localHttpPort": 65536})
            )
            .is_err()
        );
    }
}
