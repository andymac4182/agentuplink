//! `/openapi.json`: the operations this server has.
//!
//! The shapes of requests and answers are T3 Code's contract
//! (`packages/contracts/src/relay.ts`), which this document names and does
//! not repeat.

use serde_json::{Map, Value, json};

/// Every operation of the contract, its paths written as the contract's own
/// document writes them.
const OPERATIONS: [(&str, &[&str]); 39] = [
    ("/health", &["get"]),
    ("/v1/cloud-mint-keys", &["get"]),
    ("/.well-known/oauth-authorization-server", &["get"]),
    ("/.well-known/oauth-protected-resource", &["get"]),
    ("/v1/mobile/devices", &["post"]),
    ("/v1/mobile/devices/{deviceId}", &["delete"]),
    ("/v1/mobile/live-activities", &["post"]),
    ("/v1/mobile/agent-activity", &["get"]),
    ("/v1/environments", &["get"]),
    ("/v1/client/devices", &["get"]),
    ("/v2/client/devices", &["get"]),
    ("/v1/client/environment-links", &["post"]),
    ("/v1/client/environment-link-challenges", &["post"]),
    ("/v1/client/environment-links/{environmentId}", &["delete"]),
    (
        "/v1/client/environment-links/{environmentId}/tunnel",
        &["delete"],
    ),
    ("/v1/client/host-requests", &["get"]),
    ("/v1/client/host-requests/{requestId}/approve", &["post"]),
    ("/v1/client/host-requests/{requestId}/reject", &["post"]),
    ("/v1/client/t3chat-link", &["get", "delete"]),
    ("/v1/client/t3chat-link-requests", &["post"]),
    ("/v1/client/dpop-token", &["post"]),
    ("/v1/client/managed-device", &["post"]),
    ("/v1/environments/{environmentId}/connect", &["post"]),
    ("/v1/environments/{environmentId}/status", &["post"]),
    (
        "/v1/environments/{environmentId}/tunnel/recovery",
        &["post"],
    ),
    ("/v1/environments/{environmentId}/tunnel", &["post"]),
    (
        "/v1/environments/{environmentId}/threads/{threadId}/agent-activity",
        &["post"],
    ),
    (
        "/v1/environments/{environmentId}/link-preferences",
        &["post"],
    ),
    (
        "/v1/environments/{environmentId}/live-activity-preference",
        &["post"],
    ),
    (
        "/v1/environments/{environmentId}/mint-key-readiness",
        &["post"],
    ),
    ("/v1/environments/{environmentId}/hooks/wake", &["post"]),
    ("/v1/sealed-push/messages", &["post"]),
    ("/v1/host-requests", &["post"]),
    ("/v1/host-requests/{requestId}/poll", &["post"]),
    ("/v1/host-requests/{requestId}/cancel", &["post"]),
    ("/v1/host-requests/{requestId}/link", &["post"]),
    (
        "/v1/hooks/{endpointKey}/{hookId}/{token}",
        &["post", "put", "patch", "get"],
    ),
    ("/v1/mobile/observe/{projectId}/v1/{signal}", &["post"]),
    ("/v1/webhooks/clerk", &["post"]),
];

/// These answer 501 `not_supported`.
const UNSUPPORTED: [&str; 3] = [
    "/v1/client/t3chat-link-requests",
    "/v1/mobile/observe/{projectId}/v1/{signal}",
    "/v1/webhooks/clerk",
];

pub(crate) fn document(relay_url: &str) -> Value {
    let mut paths = Map::new();
    for (path, methods) in OPERATIONS {
        let answer = if UNSUPPORTED.contains(&path) {
            json!({ "501": { "description": "Not supported by this server" } })
        } else {
            json!({ "default": { "description": "As T3 Code's RelayApi contract has it" } })
        };
        let parameters = path
            .split(['{', '}'])
            .skip(1)
            .step_by(2)
            .map(|name| {
                json!({
                    "name": name, "in": "path", "required": true,
                    "schema": { "type": "string" },
                })
            })
            .collect::<Vec<_>>();
        let operations = methods
            .iter()
            .map(|method| ((*method).to_owned(), json!({ "responses": answer })))
            .chain([("parameters".to_owned(), parameters.into())])
            .collect::<Map<_, _>>();
        paths.insert(path.to_owned(), operations.into());
    }
    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "T3 Connect server on Agent Uplink",
            "version": env!("CARGO_PKG_VERSION"),
        },
        "servers": [{ "url": relay_url }],
        "paths": paths,
    })
}
