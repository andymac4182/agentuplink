# OAuth device authorization in a Rust client

A command-line application can sign a person in with
[`tunnel_exit_node::oauth::DeviceCodeClient`](../crates/tunnel-exit-node/src/connector/oauth.rs).
It implements the [OAuth device authorization grant](https://www.rfc-editor.org/rfc/rfc8628)
for public clients. The application supplies its registration and prompts the
person. No passkey configuration is required in the client or embedded relay.
The identity provider decides how the person signs in.

## Use the built-in client

```rust
use tunnel_exit_node::oauth::{AuthError, DeviceCodeClient, DeviceCodeSession};

async fn login() -> Result<DeviceCodeSession, AuthError> {
    let client = DeviceCodeClient::new(
        "https://login.example.org/device",
        "https://login.example.org/token",
        "terminal",
    )?
    .with_audience("reports")?
    .with_scope("offline_access http:invoke")?;

    client.sign_in("https://relay.example.org", |prompt| {
        eprintln!("Open {} and verify code {}",
            prompt.verification_uri, prompt.user_code);
    }).await
}
```

Use trusted configuration for both issuer endpoints and the resource origin.
The audience and scope are optional. Use `with_tls` instead of `new` to supply
a verified HTTP/1.1 TLS configuration for a private issuer. Avoid sharing the
device's TLS identity with an unrelated authorization server.

The prompt exposes the verification URL, optional complete URL with fallback,
and user code. Always show the code for comparison. The polling secret stays
inside the client. The client uses bounded form POSTs over HTTPS, follows no
redirects, respects the polling interval, slows down when asked and stops at
the deadline. Dropping the future cancels the sign-in.

## Plug in another provider

Both the built-in `DeviceCodeSession` and a host adapter to an existing
credential store can implement the same `AccessTokenProvider` interface.
A host can use it for an authenticated HTTP call.

```rust
use tunnel_exit_node::oauth::AccessTokenProvider;
use tunnel_caller::{CallRequest, Caller};

async fn request(
    caller: &Caller,
    auth: &mut dyn AccessTokenProvider,
) -> Result<CallRequest, Box<dyn std::error::Error>> {
    let origin = format!("https://{}", caller.origin().authority());
    let access = auth.access_token(&origin, false).await?;
    Ok(CallRequest::get("/reports")?.with_bearer_token(access.expose())?)
}
```

Send the request with the same caller. The token provider must check the
resource origin before releasing a bearer. The built-in session checks the
scheme, host and effective port, refreshes near expiry and accepts a rejection
signal to obtain a fresh token. A rejected or expired token without refresh
requires a new sign-in. Never replay an operation with an uncertain outcome.

For a TCP or UDP forwarder, use `Forwarder::open_with_auth` or
`associate_with_auth`. The provider receives the TLS destination of the
handshake. The forwarder retries a rejected handshake at most once before
application data starts. It leaves the built-in sign-in file alone. The default
forwarder uses the same device grant with its own tenant, registration and
locked credential file. The standard public CONNECT listener still requires
its own tenant grant. Giving a client a different issuer does not add that
issuer to a server's trust policy.

## Storage and verification

`sign_in` keeps a session in memory. For a host-managed vault, use
`authorize` and `refresh` directly. Keep credentials separate by issuer,
client ID, audience, scope, resource and profile. Serialize refreshes, save
rotated credentials atomically, and clear an invalid grant. A refresh response
that omits a replacement retains the previous refresh token. Inspect granted
scopes before use. Keep credentials out of logs and command arguments.

An embedded deployment supplies [caller verification](caller-authentication.md)
on the relay, including issuer, audience, expiry, scope and grant checks.
Device authentication still uses [its own proof and gateway policy](exit-gateway.md).
The library never adds a person's OAuth token to device sockets or local
workload requests. Existing browser approval and passkey configurations
continue to work.

The [HTTP integration test](../crates/tunnel-test-harness/tests/embedded_http_mount.rs)
uses a synthetic issuer and a real exit. The
[forwarding tests](../crates/tunnel-relay/tests/public/connect.rs) exercise
built-in and injected credentials over both CONNECT and WebSockets.
