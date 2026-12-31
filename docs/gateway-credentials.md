# Gateway credentials for Rust exits

An exit can authenticate to a TLS-terminating gateway with a separate client
certificate, a brokered service or staff credential, or both. The relay still
checks device identity and the one-use ticket on every data attachment.

## Separate viewer certificate

Use [this exit profile](../examples/viewer-mtls-client.toml) when the
gateway accepts a conventional TLS client certificate such as P-256 and
the embedded relay or [single HTTP origin](proxy-terminated-deployment.md)
requires an ML-DSA-65 device proof. The gateway must require and verify
the viewer chain and authorize its identity on each TLS connection.
Terminate the viewer identity there. Remove incoming identity assertions
and forward the WebSocket subprotocol and data ticket over the protected
origin connection. The relay needs no viewer certificate header.

```toml
[connection]
transport = "websocket"
device_auth = "key-proof"

[viewer_mtls]
client_certificate = "credentials/viewer-cert-chain.pem"
client_key = "credentials/viewer-key.pem"
```

Keep the normal `[credentials]` entries. The device signs fresh challenges
with its own key. Its `server_ca` bundle verifies the gateway's TLS server
certificate for the host in `relay_url`. For DNS names that host also
provides SNI. The viewer issuer belongs in the gateway's client trust
store. Adding it to the exit's server roots would expand server trust.
The [protected proxy profile](protected-proxy.md) serves a different use
case where the relay checks the forwarded device certificate itself.

The CLI and Rust host load a leaf-first PEM chain (up to 256 KiB) and
one matching, unencrypted PEM key (up to 16 KiB). Use a regular file owned
by the exit's effective user, mode `0400` or `0600`, in a private directory.
Symlinks for the key and platforms without Unix ownership checks fail
closed. Use separate files and keys for the viewer and device. The exit
checks the chain's validity window and key match before connecting.
The gateway enforces issuer, usage, expiry and revocation on each handshake.
The Node binding takes device credentials in memory and rejects both the
viewer profile and the broker file. Use the Rust host or CLI for these
options.

With this table present, `ConnectConfig::load` resolves both sets of paths
from the profile. A host parsing a TOML string should call
`resolve_relative_to` with its profile directory. A Rust host constructing
an exit directly can also install the pair before connecting.

```rust
use tunnel_exit_node::{ConnectConfig, ConnectOptions, ViewerMtlsConfig};

fn exit_options(mut config: ConnectConfig) -> ConnectOptions {
    config.connection.device_auth = tunnel_exit_node::DeviceAuth::KeyProof;
    config.connection.transport = tunnel_exit_node::ConnectionTransport::WebSocket;
    config.viewer_mtls = Some(ViewerMtlsConfig {
        client_certificate: "/etc/uplink/viewer-chain.pem".into(),
        client_key: "/etc/uplink/viewer-key.pem".into(),
    });
    ConnectOptions::new(config)
}
```

The exit checks the exact WSS origin and control or data path before
contacting a proxy, dialing a candidate or asking a broker. The same
restriction applies to replacements, recovery and reconnect. Export
traffic uses its own connections. No viewer secret goes in a URL, header
or export. No broker is needed. Configure one only if the gateway also
requires a token.

### Migration and renewal

1. Provision a viewer certificate for each exit and install its issuer at
   the gateway. Keep the old admission route available during the rollout.
2. Upgrade exit binaries before adding the table. Run `tunnel-exit-node
   config check --config client.toml` for syntax and `tunnel-exit-node
   doctor --config client.toml --json` for local credentials. Check
   `result.viewer_mtls` and `result.expiry.viewer_certificate.expires_at_unix`.
   Neither check establishes gateway authorization.
3. Restart a canary exit. Confirm both sockets, an echo, a data rotation
   and a reconnect. Remove the old broker setting for certificate-only
   clients once the gateway accepts them without a token. Enforce viewer
   mTLS for the remaining exits after migrating them.
4. Monitor the earliest expiry in each chain independently. Stage a new
   viewer pair in a separate directory, update both paths together and
   restart the supervisor before expiry. It pins both identities across
   reconnects. Device credential renewal leaves the viewer pair untouched.
   An expired pair may prevent a new connection even while an old socket
   is alive. Overlap viewer trust until all exits have switched, then
   retire the previous credential. To roll back, restore the earlier
   working gateway policy and matching profile and restart the exit.

## Brokered credentials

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
    ClientExtensions, ConnectConfig, ConnectOptions, GatewayCredential, GatewayCredentialError,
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

fn connection(config: ConnectConfig) -> (ConnectOptions, ClientExtensions) {
    let extensions = ClientExtensions::default()
        .with_gateway_credential_provider(Arc::new(ExampleBroker));
    (ConnectOptions::new(config), extensions)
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

Pass the returned options and extensions to `tunnel_exit_node::connect_with_extensions`.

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
The `viewer_mtls` tests use a loopback TLS gateway, independent P-256 and
ML-DSA-65 keys and an embedded relay. They cover both sockets, rotation,
reconnect, independent server trust, viewer refusal, device refusal and
origin isolation. One case removes the viewer files before cutting the
connection and checks that the reconnect uses the pinned viewer identity
and fresh broker values.

The stock CLI case loads the [example](../examples/viewer-mtls-client.toml)
from another working directory, checks key permissions and certificate
expiry reporting, echoes through both authenticated sockets and stops
through local supervisor IPC.

Run the focused fixtures and the workspace checks on an isolated qualification
host:

```sh
cargo test --locked -p tunnel-exit-core -p tunnel-exit-node gateway_
cargo test --locked -p tunnel-test-harness --test e1_key_proof_client gateway_
sh scripts/verify-viewer-mtls.sh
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
