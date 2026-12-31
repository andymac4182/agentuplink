# Embedded HTTP mounts

An embedded relay can expose selected `http-proxy-v1` services at fixed host
routes. A mount pins a device or an exit group, one service and a
[caller policy](caller-authentication.md) to a literal path prefix. Requests can
carry an origin-form path and query beneath that prefix. The caller cannot
select another device, group or service.

## Configuration

Use `EmbeddedHttpMount::new` with a device ID, service ID and
`Arc<OidcVerifier>`, or `new_with_caller_auth` with an `Arc<CallerAuth>`.
For a fixed group, configure the group and service in the host and allow
`CallerRoute::ExitGroup` in the caller policy.

```rust,ignore
let mount = EmbeddedHttpMount::new_group_with_caller_auth(
    "/api/reports", group_id, service_id, caller_auth,
)?
.with_owner_discovery_wait(std::time::Duration::from_secs(10))?;
let exports = exports.with_embedded_http_mounts(vec![mount])?;
```

Use only the `http-proxy-v1` profile. Pass the exports to embedded startup.
For a cluster, `tunnel_relay::startup::start_embedded_with_inputs` accepts
the validated serve configuration, relay options, shared Redis catalog and
exports. The owner needs policies for the original route and
`CallerRoute::PeerForwarded`. Each member must independently authorize
the caller for the selected service and operation.

The path is a literal prefix made of non-empty unreserved URL segments. It
cannot contain a trailing slash, query, wildcard, parameter, percent escape,
or dot segment. Mounts cannot overlap each other at a segment boundary. The
relay reserves its health, version, device API, metrics, and protected
resource metadata paths, including the device WebSocket routes. A second mount
cannot claim a reserved path or a parent or child of another mount.

The device's service record must still authorize the `http-proxy-v1` profile.
The verified identity must map to a catalog consumer with the required HTTP
operation scope and a matching grant for the selected device and service. A mount does not create or widen a grant. Profile
body limits, deadlines, bridge limits, admission limits, owner routing, and
device-side validation are the same as the ordinary HTTP proxy path.
Fixed-mount mode preserves the regular device and service discovery, echo,
stream, and filesystem routes. It does not install the proxy's catch-all route
or the dynamic generic HTTP forwarding route. An HTTP caller cannot add a
selector header or use another relay HTTP route to choose a proxy target.

Consumer identity and destination authorization remain separate. The configured
caller policy authenticates the consumer. The catalog binds that consumer to a
tenant and checks the grant for the selected device and service. When the
selected owner is remote, the existing private peer path verifies the peer's
mutual TLS identity and membership, and the owner repeats service profile and
grant authorization before opening the device stream. A mount does not
authorize a peer or trust a caller-supplied identity header.

## Waiting for an owner

Group mounts normally return a refusal immediately if the verified group
has no online member or an owner's membership cannot be established.
`with_owner_discovery_wait` opts into a bounded wait during initial group
selection. Choose a positive duration up to 30 seconds. Leave time for both
discovery and origin work in the client deadline. The operation timeout
also bounds discovery. Allow for the exit's reconnect delay after the leave
window. With `rolling-update` and `exit_group_move`, a group member that has
claimed ownership but explicitly refuses an OPEN while its data connection
recovers can use the rest of the two-second move budget. A transport failure
after dispatch does not qualify.

The relay takes a bounded peer waiting place and releases its general
permit between reads. Without a peer runtime or a free waiting place it
returns the original refusal. Each new selection reads the current group
and verifies the owner. The relay rechecks caller identity and permissions
before dispatch. If a current, ready directory proves that a member's
owner is outside this relay's network, the group can immediately use a
different, independently authorized, reachable exit. The old owner keeps
its lease. Without an eligible exit the bounded discovery wait still
applies. A failed trust check for a listed peer, an unreadable grant or
a malformed owner fails closed. Direct device routes still require the
exact owner. A 503 alone cannot prove a write is safe to repeat.

See [the external consumer test](../scripts/consumer-smoke/README.md) for
a pending POST and revocation during discovery.

## Request boundary

The host can use a [request policy](embedded-ingress-policy.md) to restrict
methods, authenticate its upstream and consume private credentials on the
original path. Each mount uses its own caller verifier. A failed check
cannot fall through to another mount. The default remains OIDC.

A mount rejects caller-selected device, service, group and destination
fields, duplicate Authorization fields, Cookie, Proxy-Authorization,
X-Authorization and X-Api-Key. It also refuses CONNECT and WebSocket upgrades.
The host must consume any other private credentials before dispatch.

The relay authenticates the caller, resolves the configured destination
and strips custom fields. It retains host and framing information long enough
to validate the request and form protected-resource metadata. Only the
profile's ordinary request fields can reach the service. These are `accept`,
`content-type`, `accept-language`, `if-modified-since`, `if-none-match`
and `range`.

## Paths and metadata

The mount prefix is removed before the service sees the request path. The
outer embedded relay prefix, when configured, remains part of the public
resource path used in authorization challenges. Protected resource metadata
is served at the RFC 9728 well-known location corresponding to each mount and
its requested suffix. Each mount's metadata names the issuer and scopes from
that mount's verifier.

The mount routes are available through `EmbeddedIngress::router`,
`EmbeddedIngress::admit_request`, and `EmbeddedIngress::serve_io`. The host
must still apply its own routing, request limits, and authentication policy
before handing requests to the embedded relay.

## Run the local example

Run `cargo test --workspace --locked --test embedded_http_mount` to exercise
the [synthetic host and exit](../crates/tunnel-test-harness/tests/embedded_http_mount.rs).
The test generates a viewer identity and a separate device key, builds a
local TLS listener and attaches a real exit. A GET proves the query reached
the origin with a nonce generated there. A binary POST tests the response
status and byte stream. The test counts origin requests before and after
invalid credentials, path traversal, target overrides and grant revocation.
