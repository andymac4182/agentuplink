# Brokered gateway credentials for Rust exits

This guide describes the opt-in credential layer for `tunnel-exit-node` and
Rust hosts using `tunnel_exit_node::connect`. It lets a TLS-terminating HTTPS
gateway authenticate a short-lived service or staff credential while the
device continues to authenticate to the relay with mTLS or protocol key proof.
The gateway credential does not replace either device proof or the data
attachment ticket.

## Security boundary

The exit sends the credential in the fixed
`X-Agent-Uplink-Gateway-Credential` header on a device WebSocket upgrade. It
requests a fresh value before every control or data handshake, including a
rotation candidate, retained recovery and a later reconnect. The value is
limited to the exact configured WSS origin and its device control/data paths.
The request has no query or fragment. The credential source receives the
normalized origin, exact path and socket role so a host broker can select the
appropriate audience.

The gateway must validate the credential and remove the header before handing
the request to the relay. For a gateway-generated credential refusal, return
`401` or `403` with
`X-Agent-Uplink-Gateway-Credential-Denial: rejected`. Do not add this marker to
relay responses. Do not forward the request header to local exports or other
origins. The `Authorization` header remains reserved for the relay's one-use
data attachment ticket and is not changed by gateway credential support.
Every device socket still carries its mTLS identity or completes the existing
key-proof exchange.

During initial connection a gateway `401` or `403` is terminal `CREDENTIAL_ERROR` only when
the response also has the gateway denial marker. This distinguishes a gateway
refusal from a relay `401` or `403` for device authentication. The client does
not retry a marked gateway refusal anonymously. During rotation, a refused
candidate must leave the working data socket in place. A later candidate
requests another credential. A source outage or a value that expires before
the bounded handshake ends is a retryable transport failure. Cancellation
drops an in-flight callback future. The provider, DNS/TLS connection and
WebSocket upgrade share the existing 10-second handshake deadline.

Credential values are printable ASCII, at most 4096 bytes, have no leading or
trailing whitespace or comma, and contain no more than one space. This permits
one scheme plus one value, such as `Bearer synthetic-gateway-example`, while
refusing list syntax and ambiguous input. Values are marked sensitive and are
not included in diagnostics or `Debug` output.

## Owner-only broker file

The CLI accepts an absolute `gateway_credential_file` path in the profile.
The profile stores only the path. The file is
read afresh for each handshake. On Unix it must be a regular, non-symlink file
owned by the running user, owner-readable, non-executable, and with no group,
other or special permissions. Use a private parent directory and mode `0600`
for the file. This file source is currently supported on Unix only.

Start with the [exit example](../examples/m1-client.toml). Put the file path
at the top level before the first TOML table. For a
[single proxy origin](proxy-terminated-deployment.md), use the following
settings in the exit profile.

```toml
gateway_credential_file = "/run/user/1000/agentuplink/gateway.json"

[connection]
transport = "websocket"
device_auth = "key-proof"
```

For a direct device TLS listener use `mtls`. For an edge and origin that
require [both proofs](protected-proxy.md), use `mtls-and-key-proof`.
Run `tunnel-exit-node config check --config client.toml --json` to check
the profile offline. The first handshake checks the actual file, its
permissions, the destination and the remaining credential lifetime.

The broker file has exactly these fields. `origin` must equal the normalized
WSS origin reported to the callback for the configured `relay_url`, including
any non-default port. A file issued for a previous or different origin is
rejected before the credential can reach a socket.

```json
{
  "origin": "wss://relay.example.test",
  "value": "Bearer synthetic-gateway-example",
  "expires_at_unix_seconds": 1893456000
}
```

The value is synthetic documentation data. A deployment broker obtains the
real value using its own approved authorization flow, such as ASAP or staff
authentication. The tunnel engine does not implement or depend on a
platform-specific issuer. Set the expiry to the issuer's absolute expiry and
leave enough lifetime for a complete device handshake.

To refresh safely, create a new temporary file in the same protected
directory, write the full JSON object, flush it, set owner-only permissions,
then atomically rename it over the configured path. Do not edit the live file
in place: a handshake must observe one complete value and its matching expiry.
The client checks that the path did not change during open and rejects symlinks,
oversized files, unknown or duplicate fields and invalid values.

## Host callback

This synthetic broker accepts only the origin and socket paths of the
[exit example](../examples/m1-client.toml). It creates a fresh test value
on each call. In a deployment, replace the UUID and synthetic expiry with
an asynchronous call to your issuer for that origin, path and role. Use
the issuer's absolute expiry. Map a temporary outage to
`GatewayCredentialError::Unavailable`. Keep issuance bounded and let
cancellation drop the pending future.

```rust
use std::{sync::Arc, time::{Duration, SystemTime}};
use tunnel_exit_node::{
    ConnectConfig, ConnectOptions, GatewayCredential, GatewayCredentialError,
    GatewayCredentialFuture, GatewayCredentialProvider, GatewayHandshakeRequest,
    GatewaySocketRole,
};

struct ExampleBroker;

impl GatewayCredentialProvider for ExampleBroker {
    fn issue(&self, request: GatewayHandshakeRequest) -> GatewayCredentialFuture<'_> {
        Box::pin(async move {
            let expected = match request.role() {
                GatewaySocketRole::Control => "/v1/tunnel/control",
                GatewaySocketRole::Data => "/v1/tunnel/data",
            };
            if request.origin() != "wss://relay.example.test" || request.path() != expected {
                return Err(GatewayCredentialError::Invalid);
            }
            GatewayCredential::new(
                format!("Bearer synthetic-{}", uuid::Uuid::new_v4()),
                SystemTime::now() + Duration::from_secs(60),
            )
        })
    }
}

fn connect_options(config: ConnectConfig) -> ConnectOptions {
    ConnectOptions::new(config).with_gateway_credential_provider(Arc::new(ExampleBroker))
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let request = |role| GatewayHandshakeRequest::new(
        "wss://relay.example.test".into(), "/v1/tunnel/data".into(), role,
    );
    let broker = ExampleBroker;
    assert!(broker.issue(request(GatewaySocketRole::Data)).await.is_ok());
    assert!(matches!(
        broker.issue(request(GatewaySocketRole::Control)).await,
        Err(GatewayCredentialError::Invalid)
    ));
}
```

Run the examples with `cargo test --locked -p tunnel-exit-node --doc`.
The synthetic broker uses Tokio and the `uuid` crate with its `v4` feature.
Choose either a callback or a broker file.

For automatic reconnects, pass the same broker to the supervisor. The
supervisor holds the broker across attempts and fetches a fresh credential
for every socket. The broker stays out of profile serialization and status
events.

```rust
use std::sync::Arc;
use tunnel_exit_node::GatewayCredentialProvider;
use tunnel_exit_node::supervisor::{
    Observer, StopSource, SupervisorError, SupervisorOptions,
    run_with_gateway_credential_provider,
};

async fn supervise(
    options: SupervisorOptions,
    broker: Arc<dyn GatewayCredentialProvider>,
    stop: &mut impl StopSource,
    observer: &mut impl Observer,
) -> Result<(), SupervisorError> {
    run_with_gateway_credential_provider(options, broker, stop, observer).await
}
```

The CLI and embedded hosts using a file can continue to use
`supervisor::run` with `gateway_credential_file` in the profile.

## Verification contract

The acceptance fixture in `crates/tunnel-test-harness/tests/e1_key_proof_client.rs`
uses generated device/server credentials and synthetic gateway values. It
exercises pairing and echo, credential renewal on data rotation and reconnect,
gateway stripping before the relay, provider outage, expiry, explicit denial
and cancellation. The fixture records the origin, path, socket role, header
counts and a synthetic sequence number. It discards the credential value.

Run the focused fixtures and the workspace checks on an isolated qualification
host:

```sh
cargo test --locked -p tunnel-exit-core -p tunnel-exit-node gateway_
cargo test --locked -p tunnel-test-harness --test e1_key_proof_client gateway_
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

To see the broker operate alongside a service verifier, run the
[combined stock process gate](deployment-extensions.md#exercise-the-combination-locally).
It replaces the broker file while a delegated user's WebSocket stays open
and checks both echoes on the same device session.

For a callback combined with viewer mTLS and device key proof, run the
[two-hop acceptance fixture](protected-proxy.md#local-acceptance). The
edge consumes each gateway credential. A second proxy passes on the viewer
certificate and data attachment ticket, and refuses a leaked edge credential.
