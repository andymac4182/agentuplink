//! Claims of the JWTs in [`crate::contract::jwt`].

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::contract::{
    text::Text,
    wire::{AgentActivityState, Descriptor, ManagedEndpoint, Origin, ReportedHost},
};

pub const CAPABILITY_ACTIVITY: &str = "agent_activity_notifications";
pub const CAPABILITY_TUNNELS: &str = "managed_tunnels";

pub const SCOPE_CONNECT: &str = "environment:connect";
pub const SCOPE_STATUS: &str = "environment:status";
pub const SCOPE_MOBILE: &str = "mobile:registration";
pub const ALL_SCOPES: [&str; 3] = [SCOPE_CONNECT, SCOPE_STATUS, SCOPE_MOBILE];

/// `t3-env:{environment id}`, an environment as issuer or audience.
pub fn environment_principal(environment_id: &str) -> String {
    format!("t3-env:{environment_id}")
}

/// Signed by the environment: "link me to whoever holds this challenge".
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkProof {
    pub sub: Text,
    pub jti: Text,
    pub iat: i64,
    pub exp: i64,
    pub challenge: Text,
    pub descriptor: Descriptor,
    pub environment_id: Text,
    pub environment_public_key: Text,
    pub endpoint: ManagedEndpoint,
    pub origin: Origin,
    pub scopes: Vec<Capability>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    AgentActivityNotifications,
    ManagedTunnels,
}

/// Issued to a signed-in user, returned inside [`LinkProof`].
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkChallenge {
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub jti: String,
    pub iat: i64,
    pub exp: i64,
    pub notifications_enabled: bool,
    pub live_activities_enabled: bool,
    pub managed_tunnels_enabled: bool,
}

/// The DPoP-bound access token of a client.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AccessToken {
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub jti: String,
    pub iat: i64,
    pub exp: i64,
    pub client_id: String,
    pub scope: String,
    pub cnf: Confirmation,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Confirmation {
    pub jkt: String,
}

/// Sent to an environment to mint a credential for one client key.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MintRequest {
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub jti: String,
    pub iat: i64,
    pub exp: i64,
    pub environment_id: String,
    pub client_proof_key_thumbprint: String,
    pub cnf: Confirmation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    pub nonce: String,
    pub scope: [&'static str; 1],
}

/// Sent to an environment to ask how it is.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthRequest {
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub jti: String,
    pub iat: i64,
    pub exp: i64,
    pub environment_id: String,
    pub nonce: String,
    pub scope: [&'static str; 1],
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MintResponseProof {
    pub sub: Text,
    pub exp: i64,
    pub environment_id: Text,
    pub client_proof_key_thumbprint: Text,
    pub request_nonce: Text,
    pub credential: Text,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthResponseProof {
    pub sub: Text,
    pub environment_id: Text,
    pub request_nonce: Text,
    pub status: Text,
    pub descriptor: Value,
    pub checked_at: Text,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivityProof {
    pub sub: Text,
    pub jti: Text,
    pub iat: i64,
    pub exp: i64,
    pub environment_id: Text,
    pub thread_id: Text,
    #[serde(deserialize_with = "crate::contract::wire::present")]
    pub state: Option<AgentActivityState>,
}

/// Both tunnel proofs.  `tunnel_id` is present exactly for `register`.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelProof {
    pub sub: Text,
    pub jti: Text,
    pub iat: i64,
    pub exp: i64,
    pub action: TunnelAction,
    pub environment_id: Text,
    pub cloud_user_id: Text,
    #[serde(default)]
    pub tunnel_id: Option<Text>,
    pub origin: Origin,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum TunnelAction {
    Register,
    Recover,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostRequestCreateProof {
    pub sub: Text,
    pub jti: Text,
    pub iat: i64,
    pub exp: i64,
    pub environment_id: Text,
    pub environment_public_key: Text,
    pub action: Text,
    pub address: Text,
    pub managed_tunnels_enabled: bool,
    pub reported: ReportedHost,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostRequestActionProof {
    pub sub: Text,
    pub jti: Text,
    pub iat: i64,
    pub exp: i64,
    pub environment_id: Text,
    pub action: Text,
    pub request_id: Text,
}

/// Lets an environment trust the delivery id and time of a webhook.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HookDelivery {
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub jti: String,
    pub iat: i64,
    pub exp: i64,
    pub environment_id: String,
    pub delivery_id: String,
    pub received_at: String,
    pub hook_id: String,
}
