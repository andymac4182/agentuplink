# Service, delegated user and staff authentication

An operator can run a verifier next to the stock relay or supply a Rust
provider to the embedded relay. The verifier authenticates credentials. The
relay selects the policy and operation. Redis resolves the caller's identity,
membership, grants and current device owner. The verifier cannot supply a
tenant, choose a device, issue a grant or enroll a user.

Start with [the relay profile](../examples/caller-relay.toml) and
[its initial catalog](../examples/caller-catalog.toml). All names and IDs in
these examples are synthetic. The relay needs a separate device CA, server
certificates and the usual [Redis authority](redis-tls.md). Check the profile
without connecting to Redis, reading credentials or calling the verifier.

```sh
cargo run --locked -p tunnel-relay --bin tunnel-relay -- \
  check-serve-config --config examples/caller-relay.toml
```

## Run the local example

On a Unix host, point the [acceptance script](../scripts/verify-caller-auth.sh)
at a disposable plaintext Redis on loopback. It builds the relay, exit and
[example verifier](../crates/tunnel-relay/examples/caller_verifier/server.rs).
The fixture wraps Redis in TLS, generates a device identity, configures
the local socket and UID, and signs synthetic requests. No account at an
identity provider is needed.

```sh
TEST_REDIS_URL=redis://127.0.0.1:6379/ scripts/verify-caller-auth.sh
```

To run just the verifier under the relay's OS account, use a private
directory. Set `caller_verification.socket` to the resulting socket path and
`verifier_uid` to the output of `id -u`. Keep keys and fixtures outside
the checkout. Stop the verifier with Ctrl-C and remove the directory after
the test.

```sh
umask 077
work=$(mktemp -d /tmp/caller.XXXXXXXX)
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$work/private.pem"
openssl pkey -in "$work/private.pem" -pubout -out "$work/public.pem"
cargo build --locked -p tunnel-relay --example caller_verifier
example=${CARGO_TARGET_DIR:-target}/debug/examples/caller_verifier
"$example" --generate-fixtures "$work/fixtures.json"
"$example" --socket "$work/verifier.sock" --public-key "$work/public.pem" \
  --fixtures "$work/fixtures.json"
```

The example accepts only RS256 with issuer `workload.example`, key ID
`workload.example/key-1`, audience `relay.example`, a unique `jti` and a
maximum 60-second lifetime. It uses one configured public key and never
fetches keys. Replacing the key and restarting the verifier removes the old
key from trust. Its in-memory table rejects a second use of a token or a
new token when all 4,096 slots are occupied. A restart clears this table.
Use a shared atomic replay store for a one-use policy across processes or
restarts. Review outstanding credentials before restarting.

The fixture file contains random five-minute references. Use
`user_context.credential` for the `User-Context` header and
`staff.credential` for a separate staff bearer. For a gateway run, pass
`--proxy-spki-sha256` with the gateway pin during generation.
`proxy.credential` authorizes one service echo and
`proxy.delegated_credential` authorizes one delegated echo upgrade with the
matching user context. The mock runs sequentially and stores all decisions
in memory. A deployment supplies its own verifier, key lifecycle, user
context checks and handoff store.

## Decide who can call each route

Without `[caller_verification]`, the stock relay uses its existing bearer
OIDC policy. With that table, unassigned routes are closed. The relay chooses
one policy before reading any credential. Duplicate credentials, a missing
context, a provider error or an invalid signature never select another policy.

| Example routes | Required identity | What the relay looks up |
| --- | --- | --- |
| `unary`, `http_forward` | Service bearer from `workload.example` | The service issuer itself |
| `streaming` (echo WebSocket) | Service bearer plus one `User-Context` | The user verified by `people.example`, with the service recorded separately |
| `discovery` | Direct staff bearer | An employee ID from `staff.example` |
| `files`, `websocket_upgrade` (file sessions), `exit_group` | No policy in this example | Denied |

Change the lists to match the deployment. To allow OIDC on particular routes
alongside the verifier, add e.g. `oidc_routes = ["files"]` under
`[caller_verification]` and supply the usual top-level `oidc_issuer`,
`oidc_audience` and `oidc_jwks_path`. A route can occur only once. Omit all
three OIDC settings for a verifier-only listener. Use distinct upstream
issuer names for different roles, mechanisms and OIDC.

The relay requires the exact operation in all applicable scope sets. For a
delegated call this means the operator's policy, the service's delegation
rights and the user's permissions. Catalog membership and the current grant
still apply. A caller never gets a union of those permissions. The effective
expiry is the earliest applicable service, user, proxy certificate and grant
expiry. Keep clocks synchronized. A long-lived connection does not extend
the credentials that authorized it.

The verifier adapter logs a debug event after it verifies an identity and
before the catalog authorizes the operation. Its `actor_key` correlates the
same service across different delegated users. The event includes the route,
actor kind and whether delegation was present. It omits raw credentials,
issuer names and user subjects. Keep this correlation key out of access
decisions. The event alone does not establish that a grant allowed the call
or that an exit ran it.

The external adapter redeems a proof once per request. A readiness or
capacity wait retains the verified result only for that request. Before
dispatch the relay checks its expiry and current catalog access again.
The verifier must refuse a second request that reuses a one-time reference.
For a reusable credential such as the default OIDC bearer, the relay also
repeats provider verification after a wait to detect key withdrawal.
Embedded providers can select this behavior per route using
[`CallerAuthPolicy::with_single_use_credentials`](caller-auth.md).

## Provision identities

Use [the operator workflow](operator.md) with the same relay configuration
for activation, provisioning and subsequent changes. The first example
creates one service principal and grants it only `echo:invoke`. An operator
can add a delegated user with the following `user.toml`.

```toml
[user]
tenant = "11111111-1111-4111-8111-111111111111"
id = "55555555-5555-4555-8555-555555555555"
display_name = "Trial user"
external_identity = { issuer = "people.example", subject = "user-1" }
```

Use a separate grant document for the device and service.

```toml
[grant]
tenant = "11111111-1111-4111-8111-111111111111"
user = "55555555-5555-4555-8555-555555555555"
device = "33333333-3333-4333-8333-333333333333"
service = "44444444-4444-4444-8444-444444444444"
operations = ["echo:invoke"]
```

```sh
tunnel-relay add-user --config relay.toml --records user.toml --dry-run
tunnel-relay add-user --config relay.toml --records user.toml
tunnel-relay set-grant --config relay.toml --records grant.toml
```

For a staff member use a new UUID and the pair `staff.example`, `staff-1`.
Use exactly one of `external_identity` and `oidc_subject`. The configured
issuer must match literally. For services the subject must equal the service
issuer. A JWT subject, email address, group or caller-supplied account header
can never stand in for the required user credential.

The external catalog key is the pair
`(urn:agentuplink:caller:v1:<role>:<mechanism>:<issuer>, subject)`. Role is
`service`, `user` for a delegated user, or `staff`. A mechanism is an
operator-chosen name made of letters, digits, dots, underscores and hyphens.
Keep these names stable across proxies, restarts and owners. Changing a
mechanism creates a different namespace. Review and provision bindings before
switching, then revoke obsolete grants. OIDC bindings keep their existing key.
Embedding code can use `provisioning::plan_provisioning_for_config` and
`catalog_changes::plan_add_user_for_config` to produce the same records.

## Implement a local verifier

The [versioned Rust messages](../crates/tunnel-relay/src/caller_verification/protocol.rs)
describe the complete wire format. A service written in another language can
implement it with a Unix stream socket and JSON. Use a private directory
owned by the service accounts, restrict the socket to the relay and verify
the connecting relay's OS identity. The relay checks the connected peer's
UID against `verifier_uid` before writing any credentials. Keep unrelated
processes out of both accounts.

1. Accept one connection per verification. Read a four-byte unsigned
   big-endian length followed by exactly that many bytes of UTF-8 JSON.
   Cap request bodies at 65,536 bytes. Never log the frame.
2. Require version 1. The relay supplies a fresh `request_id`, `route`,
   `operation`, `is_upgrade`, `mode`, `kind`, `mechanism`, `audience` and the
   opaque `credential` from the one Authorization bearer field. A delegated
   request also contains `user_context`. Requests to a [fixed HTTP mount](deployment-extensions.md#mount-a-fixed-http-export-on-the-same-listener)
   include `original_path`, the public path before prefix removal and
   without the query string. A verifier can use it to select the policy for
   the mount. Only proxy mode includes
   `proxy_spki_sha256`. Compare these requirements with the verifier's own
   allowlist. They describe what must be proven.
3. Authenticate the actor and any delegated user independently. Validate
   the audience, validity window and service binding before responding.
   Limit the service scopes to the delegation rights for this user and
   operation. Decline any unsupported method, route, upgrade or credential.
4. Send one length-prefixed JSON reply of at most 16,384 bytes. Echo the
   version and request ID. A denial contains just those two fields and
   `"accepted": false`. A success also returns the verified `mode`,
   `mechanism`, `audience`, `actor` and, only for delegation, `user`.
   Each identity has `issuer`, `subject`, `not_before`, `expires_at` and
   `scopes`. The user must also have `audience` and `delegated_by` equal
   to the destination and service issuer respectively. Use integral Unix
   seconds with an exclusive expiry and actor windows of at most one hour.
   Omit all credential material. Close the connection.

The relay accepts at most 8 KiB per credential field, including the bearer
scheme. The local adapter requires a nonempty credential after the first
space in `Authorization`. That credential and any `User-Context` must use
visible ASCII without spaces, commas, double quotes or backslashes.
Use a single field for each credential.

The default exchange deadline is 500 ms and the default in-flight cap is
32. Set `timeout_ms` in 1–5000
and `max_in_flight` in 1–256. Excess work is refused immediately. The relay
does not retry, cache successful decisions or follow token-supplied URLs.
On cancellation or timeout it closes the socket. A one-use credential may
have been consumed even when no reply arrived. Obtain a fresh credential
for a new attempt.

### Test a verifier in another language

[Download the version 1 JSON example](../examples/caller-verifier-v1.json)
for a delegated echo upgrade. It contains three separate messages and a
fixed clock. Only send the individual messages over the socket.

1. In a local test, set your verifier's clock to `at_unix_seconds` and use
   a stub that recognizes the two synthetic inputs. The values `synthetic`
   and `context` are placeholders. Never accept them in a live verifier.
2. Encode `request` as UTF-8 JSON, prefix the **byte count** as a four-byte
   big-endian integer and send the frame. The relay has already removed
   the `Bearer ` prefix. Compare your framed reply with `success` as JSON.
   The service can invoke HTTP, but the user and route only allow echo.
   The effective permission is `echo:invoke` and it expires after 30 seconds.
3. On a separate connection, use a fresh request ID and have the stub
   decline the user context. Expect `denial` with that same fresh ID.
   A real verifier must authenticate both inputs and enforce its replay
   policy even when the service alone could access a different route.

The relay checks the example with a local Unix socket and the shipped
route policy. Run it without Redis or any signing keys.

```sh
cargo test --locked -p tunnel-relay --lib documented_verifier_exchange
```

### Service bearer

In `mode = "bearer"` pass the original credential to the local verifier.
For [ASAP](https://s2sauth.bitbucket.io/spec/), use an established verifier
with an approved algorithm, exact destination, issuer-bound key ID,
signature, time and replay checks. Constrain key sources independently of
the token. Reject missing, stale and revoked keys. Bound refresh time,
response size and concurrency. Keep different token types' trust stores
and validation rules separate as described by [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725.html).
The service identity comes from the verified issuer. Its optional subject
never authenticates a delegated user. Use the deployment's own user-context
library or protected verification service for that step.

### Authenticating gateway

If a trusted gateway consumes the bearer, use a dedicated consumer listener.
Set `consumer_tls_client_ca` to its client CA at the top level, change
`caller_verification.mode` to `"proxy"` and provide `proxy_spki_sha256` in
that table. Supply the lower-case 64-digit hex SHA-256 of each allowed
client leaf's DER SubjectPublicKeyInfo. One pin is enough. During rotation
allow the old and new pins together, then retire the old pin. This listener
requires a valid client certificate and an allowed key for every connection,
including OIDC routes on a mixed listener. Use distinct roots for device
and gateway authentication.

The gateway removes incoming identity assertions and replaces the bearer
with a short-lived opaque reference. Through a separate authenticated
channel it deposits a single-use decision with the verifier, bound to the
observed proxy pin, mechanism, service issuer, destination, route and
operation. The verifier atomically redeems the reference and checks all
bindings. For delegation, also bind and check the independently supplied
user context. A raw issuer, forwarded certificate header, address or Host
value is insufficient. An mTLS connection authenticates the proxy alone.
An unavailable verifier, unauthenticated hop or missing decision closes
admission. Do not send a handoff reference over a plain origin listener.
