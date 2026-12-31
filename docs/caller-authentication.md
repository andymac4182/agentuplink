# Caller authentication in a Rust host

The default relay verifies OIDC tokens. An embedding application can also
supply one verifier per trust boundary. Both alternatives below use the same
catalog, scope checks, ownership fencing and per-service grants as OIDC.
Neither lets the provider select a tenant or create a grant. The relay never
tries a second provider after refusal.

## Portable bearer credentials

Implement `tunnel_catalog::CallerAuthenticator` for an application-owned
verifier and construct `CallerVerifier::from_authenticator(issuer, audience,
provider)`. Pass the result in an `Arc` to `RelayOptions::new` or an
[embedded mount](embedded-http-mounts.md). `CallerVerifier` is an alias
for the existing verifier type, so existing OIDC code keeps working.

The synchronous `verify` function receives the bare token and the configured
issuer and audience. Use bounded local verification. Validate the signature,
issuer, audience, validity interval, revocation and any required proof of
delegation. Reject unknown keys and ambiguous or partial credentials. Return
`None` on failure. The relay calls the provider again when it needs fresh
authentication. It does not put provider results in the OIDC token cache.
Never print the token, attach it to tracing fields or forward it to a workload.

For cross-relay routing, configure the owner's relay policy for the same
trust domain. The authenticated peer carries the [verified caller context](caller-auth.md#remote-owners-and-credential-handling)
to the owner. The owner independently checks that context against its policy,
the current catalog membership and the service grant. A mount-specific
verifier runs at its ingress. Reserve `local-request-v1.` for the relay's
private request handles.

## Verified request context

Use this path for local HTTP requests when verification needs asynchronous
I/O, a mutually authenticated connection or more than one credential.
`RequestCredentials::new` returns a capability for the host and its matching
verifier for the relay. Keep the capability private. A new pair is isolated
even when the issuer and audience are identical.

```rust,ignore
use std::sync::Arc;
use axum::http::StatusCode;
use tunnel_catalog::{RequestCredentials, VerifiedCaller};
use tunnel_relay_engine::EmbeddedHttpMount;

let (credentials, verifier) =
    RequestCredentials::new("https://identity.example.org", "reports")?;
let mount = EmbeddedHttpMount::new(
    "/reports", device_id, service_id, Arc::new(verifier),
)?;
let exports = proxy_exports.with_embedded_http_mounts(vec![mount])?;
// Supply exports in ListenerSocketOptions when starting the embedded relay.
// This host has mounted the relay at the root. Only protected requests
// reach this branch. The host's authenticated transport supplies HostProof.
let ingress = ingress.with_caller_context(credentials, |mut head| async move {
    let path = head.uri.path();
    if path != "/reports" && !path.starts_with("/reports/") {
        return Ok((head, None));
    }
    let proof = head.extensions.remove::<HostProof>()
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let verified = proof.verify_for("reports").await
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    let caller = VerifiedCaller::new(
        verified.actor, verified.effective_scopes, verified.expires_at,
    );
    Ok((head, Some(caller)))
});
```

`HostProof` is an application type. Authenticate the incoming transport
before accepting any assertion about its client. Consume every external
credential, remove identity headers, and reject duplicates and conflicting
sources. Returning an error ends dispatch. Return `None` only for routes
that should continue unchanged. Install the returned ingress on **every**
dispatch path. An earlier clone does not inherit its layers. The last layer
installed runs first. Use `admit_request` or `serve_io` for the shared
connection limit and bound the host's own request parsing.

Verification has a five-second deadline and cannot read the body or change
the method or URI. A verified request carrying leftover Authorization,
Proxy-Authorization or Cookie fields is refused. The sensitive handle used
inside dispatch has no meaning after the request future ends, in spawned
tasks, under a different verifier or on another relay. A remote owner is
refused before a peer envelope is built. Use a portable bearer when ownership
can move. This mechanism does not create a signing key or mint a JWT.

## Services and delegated users

Choose an issuer namespace that cannot collide with other identity providers.
A direct service uses its stable actor ID. For a service acting for a user,
prove both identities and their binding, intersect their allowed scopes and
use the earlier expiry. Call `VerifiedCaller::new(actor, scopes, expires_at)
.on_behalf_of(user)`. The service and each delegated pair have distinct
catalog subjects. Provision the identity using `caller.catalog_subject()?`
and grant only the services it needs. An unmapped pair never inherits the
service's grants. Do not silently fall back to direct service authority when
a required user proof is missing or invalid.

See the [catalog tests](../crates/tunnel-catalog/tests/caller_authentication.rs)
and [embedded HTTP tests](../crates/tunnel-relay/tests/e1_embedded_ingress.rs)
for executable examples with synthetic identities.
