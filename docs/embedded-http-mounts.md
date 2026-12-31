# Embedded HTTP mounts

An embedded relay can expose selected `http-proxy-v1` services at fixed host
routes. A mount pins one device, one service, and one [caller verifier](caller-authentication.md) to a
literal path prefix. Requests can carry an origin-form path and query beneath
that prefix. The caller cannot select another device or service.

## Configuration

Create an `EmbeddedHttpMount` with its path, fixed device ID, fixed service
ID, and an `Arc<CallerVerifier>`. Add one or more mounts to
`HttpForwardExports` with `with_embedded_http_mounts`. The export set must
serve `http-proxy-v1` as its only profile. `Relay::start_embedded` is the only
start mode that accepts mounts. A socket listener, a mixed profile set, or a
mount without the proxy profile is refused before the relay starts.

The path is a literal prefix made of non-empty unreserved URL segments. It
cannot contain a trailing slash, query, wildcard, parameter, percent escape,
or dot segment. Mounts cannot overlap each other at a segment boundary. The
relay reserves its health, version, device API, metrics, and protected
resource metadata paths, including the device WebSocket routes. A second mount
cannot claim a reserved path or a parent or child of another mount.

The device's service record must still authorize the `http-proxy-v1` profile.
The consumer's verified token must still identify a catalog consumer, include
the required HTTP operation scope, and have a matching catalog grant for the
fixed device and service. A mount does not create or widen a grant. Profile
body limits, deadlines, bridge limits, admission limits, owner routing, and
device-side validation are the same as the ordinary HTTP proxy path.
Fixed-mount mode preserves the regular device and service discovery, echo,
stream, and filesystem routes. It does not install the proxy's catch-all route
or the dynamic generic HTTP forwarding route. An HTTP caller cannot add a
selector header or use another relay HTTP route to choose a proxy target.

Consumer identity and destination authorization remain separate. The OIDC
verifier authenticates the consumer. The catalog binds that consumer to a
tenant and checks the grant for the mount's fixed device and service. When the
selected owner is remote, the existing private peer path verifies the peer's
mutual TLS identity and membership, and the owner repeats service profile and
grant authorization before opening the device stream. A mount does not
authorize a peer or trust a caller-supplied identity header.

## Request boundary

The host can use a [request policy](embedded-ingress-policy.md) to restrict
methods, authenticate its upstream and consume private credentials on the
original path. Each mount uses its own caller verifier. A failed check
cannot fall through to another mount. The default remains OIDC.

A mount rejects caller-selected device, service, group and destination
fields, duplicate Authorization fields, Cookie, Proxy-Authorization,
X-Authorization and X-Api-Key. It also refuses CONNECT and WebSocket upgrades.
The host must consume any other private credentials before dispatch.

The relay checks one bearer, sets the fixed device and service identifiers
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
