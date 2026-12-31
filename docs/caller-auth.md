# Provider-neutral caller authentication

The relay accepts a caller only after one route policy verifies its credential
or consumes an explicitly trusted in-process context. OIDC remains the
standalone default. A provider never gets selected from an unverified token,
and a failed provider never falls through to another verifier.

## Public API

`tunnel_catalog` owns the provider and catalog-binding API:

- `CallerIdentityProvider` verifies one request and returns `VerifiedCallerContext`.
- `CallerPrincipal` keeps the actor kind, issuer namespace, and subject
  separate. Kinds are `User`, `Service`, `Staff`, and `Device`.
- `VerifiedCallerContext` carries the actor, optional separately verified delegated
  user, effective permissions, and the earliest expiry that bounds the result.
- `CallerAuthPolicy` chooses the exact provider or trusted-context source for
  one route and limits credential fields, actor kinds, delegation, upgrades,
  issuer namespaces, and permissions.
- `CallerAuth` holds the immutable route table and bounds provider work. The
  default is 32 concurrent verifications and two seconds per request; callers
  may choose at most 256 in flight and a timeout no longer than 20 seconds.
- Either credential field is limited to 8 KiB. Verified identities carry at
  most 32 permissions of 64 bytes each. Issuer allowlists carry at most 16
  names.

Catalog lookup uses the exact `(issuer_namespace, subject)` pair. Tenant
claims, group membership, email, and asserted account headers never create a
membership. The current catalog membership, grant, operation, revocation,
ownership, and stream deadlines remain authoritative after provider
verification. A `Device` actor cannot resolve as a consumer principal.

## Embedding a verifier

Implement the public trait with a cancellable future. The request borrows
credential fields only for the lifetime of that future. Verify every
credential consumed by the selected policy and return only the fully verified
result. Do not fetch a key URL or issuer named by token input. The `deadline`
is fixed by `CallerAuth`; an adapter must not extend it or detach provider work
from cancellation.

This local example is synthetic and accepts one fixed value. It demonstrates a
second provider without introducing a token format or private service:

```rust
use std::{collections::BTreeSet, sync::Arc};
use chrono::{Duration as ChronoDuration, Utc};
use tunnel_catalog::{
    CallerAuth, CallerAuthError, CallerAuthLimits, CallerAuthPolicy,
    CallerIdentityProvider, CallerPrincipal, CallerRoute, CallerVerificationError,
    CallerVerificationFuture, CallerVerificationRequest, CallerKind, VerifiedCallerContext,
};

struct LocalSecondVerifier;

impl CallerIdentityProvider for LocalSecondVerifier {
    fn verify<'a>(
        &'a self,
        request: CallerVerificationRequest<'a>,
    ) -> CallerVerificationFuture<'a> {
        Box::pin(async move {
            if tokio::time::Instant::now() >= request.deadline {
                return Err(CallerVerificationError::Unavailable);
            }
            if request.credentials.authorization != Some("Bearer local:alice") {
                return Err(CallerVerificationError::InvalidCredential);
            }
            let actor = CallerPrincipal::new(
                CallerKind::User,
                "local-synthetic://caller-auth-example",
                "alice",
            )
            .map_err(|_| CallerVerificationError::Rejected)?;
            VerifiedCallerContext::new(
                actor,
                None,
                BTreeSet::from(["echo:invoke".to_owned()]),
                Utc::now() + ChronoDuration::minutes(1),
            )
            .map_err(|_| CallerVerificationError::Rejected)
        })
    }
}

fn relay_options() -> Result<tunnel_relay::RelayOptions, CallerAuthError> {
    let limits = CallerAuthLimits::new(8, std::time::Duration::from_secs(1))?;
    let policy = CallerAuthPolicy::provider(Arc::new(LocalSecondVerifier))
        .with_actor_kinds(BTreeSet::from([CallerKind::User]))
        .with_actor_issuer_namespaces([
            "local-synthetic://caller-auth-example".to_owned(),
        ])
        .with_principal_issuer_namespaces([
            "local-synthetic://caller-auth-example".to_owned(),
        ])
        .with_required_permissions(["echo:invoke".to_owned()]);
    let auth = CallerAuth::deny_by_default(limits)?
        .with_route_policy(CallerRoute::Unary, policy)?;
    Ok(tunnel_relay::RelayOptions::new_with_caller_auth(Arc::new(auth)))
}

let options = relay_options().expect("valid offline caller policy");
```

Use `RelayOptions::new(oidc)` for OIDC alone. To override selected routes,
build the policy table with `CallerAuth::oidc(verifier)` and call
`with_route_policy` on that table before passing it to the relay. A refusal
on an overridden route never selects OIDC as a fallback. Start with
`deny_by_default` when a listener should expose only a few explicit routes.

`CallerRequestContext` gives a provider the route, canonical operation,
upgrade state, and optional `VerifiedTransportIdentity`. The latter is
transport metadata already verified by the relay's client-TLS adapter; it is
not an identity by itself. A host that authenticates before the relay may
insert `TrustedCallerContext` into the request extensions. There is no
identity-header fallback. Ordinary peer input cannot create that request
extension.

For a provider that redeems a proof, select
`CallerAuthPolicy::with_single_use_credentials()`. The relay retains that
verified result only within the current request, across bounded waits for
readiness, relay capacity or an exit. Expiry and current catalog grants
still apply after each wait. The default repeats verification against
current provider keys. The [local verifier guide](caller-verification.md)
covers the stock configuration, wire format and runnable example.

## Accept a caller already verified by the host

If a Rust host authenticates a request before passing it to
`EmbeddedIngress::router()`, it can hand over the resulting identity in
memory. For example, a host that lets signed-in users list inventory can set
`CallerAuthPolicy::trusted_context_only([CallerKind::User].into())` on
`CallerRoute::Discovery` for its verified user identities. Restrict both
issuer lists and set `with_required_permissions(["inventory:read".to_owned()])`.
This route covers both device and service lists. Choose a permission that
allows both, or use a provider that checks the requested operation separately.

1. Authenticate the request in the host. Construct a fresh `VerifiedCallerContext`
   from the verified identity, effective permissions and original expiry.
   Preserve the service actor separately when a user is delegated.
2. Reject conflicting credentials. Remove the consumed `Authorization`
   and `User-Context` fields and any private identity assertions before
   calling the router. Attach the result with
   `request.extensions_mut().insert(TrustedCallerContext::new(caller)?)`.
3. Pass that request directly into the router. A new request needs its own
   context. The relay rejects a missing context, credentials presented
   alongside it, an unknown catalog member or a missing permission.

An HTTP header cannot carry a request extension. For a separate process
or an upgraded connection handed over as bytes, use a [verifier](caller-verification.md)
that can check the credential on the request itself.

## Service, delegation, and staff policies

A service-only policy can allow only `CallerKind::Service` and forbid
delegation. A delegated route should require both credentials, allow the
service actor kind, and require a verified delegated user. The provider must
bind that user to the service, intersect service delegation permissions with
the user's permissions, and return the earliest credential expiry. Catalog
grants still narrow the final authority. The core does not prescribe a UCT
format or a service-assertion format.

Staff access is a separate opt-in route policy. A staff credential does not
replace a required delegated user. Keep a service actor, staff actor,
delegated user, and device actor as different principals for authorization
and audit.

### Keep OIDC and require delegation on the echo WebSocket

This example accepts the host's verifier for the `Streaming` route. The
verifier must check both credentials, bind the user to the service and
return only the allowed `echo:invoke` permission. Other public routes
continue to use the supplied OIDC verifier.

```rust
use std::sync::Arc;
use tunnel_catalog::{
    CallerAuth, CallerAuthError, CallerAuthPolicy, CallerCredentialRules,
    CallerIdentityProvider, CallerKind, CallerRoute, CredentialRequirement,
    DelegationPolicy, OidcVerifier, UpgradeRequirement,
};
use tunnel_relay::RelayOptions;

fn mixed_options(
    oidc: Arc<OidcVerifier>,
    verifier: Arc<dyn CallerIdentityProvider>,
) -> Result<RelayOptions, CallerAuthError> {
    let oidc_issuer = oidc.config().issuer.clone();
    let service = "urn:example:workloads".to_owned();
    let user = "urn:example:people".to_owned();
    let streaming = CallerAuthPolicy::provider(verifier)
        .with_single_use_credentials()
        .with_credentials(CallerCredentialRules {
            authorization: CredentialRequirement::Required,
            user_context: CredentialRequirement::Required,
        })
        .with_upgrade_requirement(UpgradeRequirement::Required)
        .with_actor_kinds([CallerKind::Service].into())
        .with_actor_issuer_namespaces([service.clone()])
        .with_principal_issuer_namespaces([user.clone()])
        .with_delegation(DelegationPolicy::Required)
        .with_required_permissions(["echo:invoke".to_owned()])
        .with_permission_ceiling(["echo:invoke".to_owned()]);
    let peer = CallerAuthPolicy::trusted_context_only(
        [CallerKind::User, CallerKind::Service].into(),
    )
    .with_actor_issuer_namespaces([oidc_issuer.clone(), service])
    .with_principal_issuer_namespaces([oidc_issuer, user])
    .with_delegation(DelegationPolicy::Optional);
    let auth = CallerAuth::oidc(oidc)?
        .with_route_policy(CallerRoute::Streaming, streaming)?
        .with_route_policy(CallerRoute::PeerForwarded, peer)?;
    Ok(RelayOptions::new_with_caller_auth(Arc::new(auth)))
}
```

Use the same issuer namespaces in the verifier and catalog. For a single
relay, omit the `peer` policy and its override. For a relay group, configure
every ingress and owner. The default OIDC peer policy only admits the OIDC
issuer. Here the peer policy admits both direct users and delegated calls.
The owner's second check against the original route still requires a
delegated user on `Streaming`.

## Remote owners and credential handling

The ingress sends the owner a `ForwardedCallerContext` bound to the exact
owner token. It carries no bearer or user-context credential. The owner checks
the `PeerForwarded` policy and the original public route policy, then repeats
the current catalog membership, tenant, permission, grant, and owner checks
before allocating a stream. The destination tenant comes from the fenced
owner token and catalog read, never from the caller context.

Every relay authorized to originate these peer requests is trusted to
verify public credentials and report the caller accurately. The owner
authenticates the sending relay with peer mTLS. It cannot independently
repeat the original credential check or redeem a one-use reference.
Only join ingress relays that share this trust boundary. Give the owner
explicit issuer, actor, delegation and permission limits for each route.

The relay removes its own `Authorization` and `User-Context` inputs.
It also strips private proxy assertions, gateway credentials and viewer
certificate fields before dispatch. The [workload credential contract](http-proxy.md)
is opt-in. A copy of the caller or delegation credential is refused.
Caller contexts and input credentials are redacted in `Debug`. Provider
errors use bounded reason codes.

The private [request envelope](cluster.md#internal-request-contract) uses
schema version 2. Version 1 carried a raw bearer in consumer requests.
Update relay peers as one cluster unit. A version mismatch fails closed
before consumer bytes reach a device.

The HTTP proxy's group selector uses the distinct `ExitGroup` policy route;
ordinary HTTP forwarding uses `HttpForward`. The selected route remains in the
owner envelope so the owner can recheck that exact policy.
The echo WebSocket stream uses `Streaming`, while the filesystem session uses
`WebSocketUpgrade`; both identify their upgrade state to the selected provider.

## Stock and embedded use

`tunnel_relay::startup::caller_auth` builds the policies in a serving
configuration. A Rust host with an existing verified provider can also pass
its own `Arc<CallerAuth>` into `RelayOptions::new_with_caller_auth`,
`consumer_router_with_caller_auth` or `router_with_caller_auth`. Use
`peer_ingress_handler_with_caller_auth` for the matching private owner
callback. Configure the same public route checks at the owner.

See [Deploying behind a gateway](deployment-extensions.md) for the
single-origin setup, the pinned handoff and the local process gates.
