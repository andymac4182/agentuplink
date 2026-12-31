# Deploying behind a gateway

Choose how the relay receives traffic, how it identifies callers and how
each exit proves its device identity. These decisions are independent of
the number of Redis primaries or relay peers.

## Connect your identity services

| Deployment need | Stock process | Embedded Rust host |
| --- | --- | --- |
| Verify a service bearer, delegated user context or staff credential | Implement the [local verifier protocol](caller-verification.md#implement-a-local-verifier) over a Unix socket | Implement [`CallerIdentityProvider::verify`](caller-auth.md#embedding-a-verifier) and pass the route policies to `RelayOptions::new_with_caller_auth` |
| Reuse a login checked before the request reaches the relay | Use a [pinned gateway handoff](caller-verification.md#authenticating-gateway) and redeem a one-use reference | Attach a [trusted request context](caller-auth.md#accept-a-caller-already-verified-by-the-host) in the host's HTTP router |
| Authenticate the exit to a gateway on every socket | Have an external broker refresh an [owner-only file](gateway-credentials.md#owner-only-broker-file) | Implement [`GatewayCredentialProvider::issue`](gateway-credentials.md#host-callback) and register it on `ConnectOptions` or the reconnect supervisor |
| Require a gateway client certificate without a bearer | Start with the [viewer mTLS exit profile](../examples/viewer-mtls-client.toml) | Set [`ConnectConfig.viewer_mtls`](gateway-credentials.md#separate-viewer-certificate) and keep the device key proof |

For example, a deployment using ASAP and User Context Tokens can keep its
key discovery, replay decisions and delegation checks in its verifier. The
relay checks the resulting identity and permissions against the current
catalog. Use the [sample JSON exchange](caller-verification.md#test-a-verifier-in-another-language)
to check a verifier in any language. The exit broker only authorizes the
gateway handshake.

**Upgrading a relay cluster.** Move all peers together, including peers
that use only OIDC. [Private request schema version 2](caller-auth.md#remote-owners-and-credential-handling)
carries verified caller context to the owner. Peers running version 1
cannot exchange these requests. Plan rollback for the entire peer group.

## Choose a listener

| Where TLS ends | Start with | How an exit authenticates |
| --- | --- | --- |
| At the relay | [Direct listeners](../examples/m1-relay.toml) | Device mTLS on the dedicated device listener |
| At a reverse proxy in front of one stock relay | [One HTTP origin](../examples/proxy-terminated-relay.toml) | A fresh protocol key proof on every WebSocket |
| At a viewer mTLS edge followed by one or more gateways | [Protected device ingress](../examples/protected-proxy-relay.toml) | The relay verifies the viewer chain supplied by a pinned final TLS hop. It can also require the same key to sign a fresh challenge. |
| In an application hosting the relay | [Embedded ingress](embedding.md) | Protocol key proof, with the public names fixed by the host |

Keep the single HTTP origin private. Restrict network access to the
terminator, configure exact source networks and public names, and forward
the original Host and WebSocket subprotocol. Source networks decide who
may connect. They do not authenticate a caller or a device.
The [one-origin guide](proxy-terminated-deployment.md) covers provisioning,
health probes, rotation, reconnect and shutdown.

For a viewer certificate crossing several hops, follow the
[protected proxy contract](protected-proxy.md) at every hop. This requires
a dedicated TLS device listener. Strip viewer-supplied assertions at the
edge and keep device, gateway and consumer trust roots separate. Do not
send viewer certificate headers to the plain HTTP origin.

## Select the caller policy

Use the default OIDC settings if every caller already presents a supported
bearer token. To admit services, delegated users or employees, connect a
[local verifier](caller-verification.md) or implement the
[Rust provider interface](caller-auth.md).

For one stock origin that receives the original bearer from the proxy,
combine [the proxy example](../examples/proxy-terminated-relay.toml) with
the verifier policy from [the caller example](../examples/caller-relay.toml).
Run this offline check from the unpacked release or the repository root,
with `tunnel-relay` on your PATH. In an unpacked release, add its `bin/`
directory to PATH first. The check creates a temporary profile and opens
no listener.

```sh
(
  set -eu
  profile=$(mktemp "${TMPDIR:-/tmp}/uplink-origin.XXXXXXXX")
  trap 'rm -f "$profile"' EXIT
  {
    sed '/^oidc_/d' examples/proxy-terminated-relay.toml
    printf '\n'
    sed -n '/^\[caller_verification\]$/,$p' examples/caller-relay.toml
  } > "$profile"
  tunnel-relay check-serve-config --config "$profile"
)
```

Keep `mode = "bearer"`. Replace the example verifier socket, process UID,
audience, trusted issuers, public hostname, proxy CIDR and credential paths
with the values for the deployment. The audience is a verifier requirement,
independent of the public Host header. Provision the catalog using the same
profile. Set the exit's `device_auth = "key-proof"` under `[connection]`
and dial the public WSS name.

The example has three distinct policies.

| Request | Proof | Principal whose grant is checked |
| --- | --- | --- |
| Unary echo | Verified service bearer | The service issuer |
| Echo WebSocket | Verified service bearer and one bound `User-Context` | The delegated user, limited by the service's delegation rights |
| Device and service discovery | Staff bearer | The employee |

Provision explicit identities using [the catalog example](../examples/caller-catalog.toml)
and the [add-user and grant instructions](caller-verification.md#provision-identities).
An employee credential never fills a missing user context. To keep selected
OIDC routes, declare them in `oidc_routes` and retain the issuer, audience
and JWKS configuration. Keep the route sets disjoint. Embedded hosts can
use the [mixed OIDC and delegation example](caller-auth.md#keep-oidc-and-require-delegation-on-the-echo-websocket)
to apply the same policy at ingress and on remote owners.

If the gateway consumes the bearer, choose a dedicated **consumer mTLS**
listener and the [pinned handoff](caller-verification.md#authenticating-gateway).
The gateway deposits a short-lived decision with the verifier and passes
a one-use reference. The verifier checks the authenticated gateway key,
service, destination, route, operation and any delegated context. A plain
origin cannot provide that client certificate.

## Mount a fixed HTTP export on the same listener

Start from the [proxy-terminated relay profile](../examples/proxy-terminated-relay.toml).
Add one entry per public mount and replace both UUIDs with the enrolled
device and its `http-proxy-v1` service. Configure the exit's [fixed
origin](http-proxy.md#relay-and-device-configuration) separately and grant
the verified caller `http:invoke` for that exact service.

```toml
[http_forward]
profiles = ["http-proxy-v1"]

[[http_forward.mounts]]
path_prefix = "/internal/services/"
device_id = "33333333-3333-4333-8333-333333333333"
service_id = "88888888-8888-4888-8888-888888888888"
```

Mount paths are literal, end with a slash, and are relative to the
listener's optional `path_prefix`. For example, on a listener rooted at
`/tunnel`, the verifier sees `/tunnel/internal/services/records` and the
origin receives `/records` with the accepted query. Keep mounts disjoint
and clear of the health, discovery and device routes. Run
`tunnel-relay check-serve-config --config relay.toml` before starting it.

The stock relay uses the listener's `http_forward` caller policy. Assign
that route to a policy with `http:invoke`. For delegated traffic, use
`kind = "delegated"` with a configured user issuer and send the service
bearer plus `User-Context`. An external verifier can distinguish mounts
using `path` before returning a decision.
Embedded Rust hosts can use `HttpProxyMount::with_caller_auth` for a
distinct `CallerAuth` on each mount and register the mount through
`HttpForwardExports::with_proxy_mount`. The catalog checks the effective
caller's current grant in either case.

Send ordinary HTTP requests and the credentials required by the caller
policy. The mount rejects target selectors, workload credentials,
CONNECT and upgrades. Caller credentials, cookies and proxy assertions
are removed before the request reaches the exit. The exit's configured
origin supplies the response.

## Connect through an authenticating gateway

If the gateway accepts a P-256 certificate and the relay requires ML-DSA-65,
use a [separate viewer certificate](gateway-credentials.md#separate-viewer-certificate).
The gateway verifies the TLS client and forwards the upgrade to an embedded
relay or the single HTTP origin. The relay independently challenges the
device. This path needs no staff or service token.

For a gateway that checks a short-lived token, use the
[exit credential broker](gateway-credentials.md). A host callback or
private broker file supplies a fresh, origin-bound credential for control,
data, replacement and reconnect handshakes. The gateway consumes its own
header. Preserve the relay's separate data attachment ticket and device
proof. A gateway login grants no consumer access.

## Place catalog data

Use the usual [standalone TLS Redis endpoint](redis-tls.md) for one
primary. To distribute independent realms across primaries, configure one
[Redis Cluster partition](redis-cluster.md) per realm. Each listener selects
one partition. Give that partition its own provisioning, owner fences and
recovery approval. A primary change requires reconciliation before that
realm can serve traffic again. Peer membership is a separate choice.

To run without a membership authority server, see [Redis membership](cluster.md#redis-membership). Only choose this mode if registry writers may admit relay peers.

For relay groups using the online membership authority, test the authority's
state volume under the write load you expect during rollout and recovery.
The one-second checkpoint limit includes creating the temporary file,
writing and syncing it, replacing the old state and syncing the directory.
If relays start returning 503, check the [authority's write diagnostics](authority.md#diagnose-a-failed-authority-write)
before retrying anything. A late write may have consumed a version.

Test each relay's local volume too. When the relay saves the highest
accepted membership versions, its [local persistence limit](cluster.md#relay-trust-bootstrap-and-redis-key-distribution)
is two seconds. A warning with `phase=membership_version_state_save`
breaks out the read, write, sync and scheduling delays. If a save runs
late, peer admission closes for that pass even if the write completes.
Check readiness before moving traffic to that relay.

## Exercise the combination locally

Run from the repository root on Unix. Start a dedicated disposable Redis
instance bound only to loopback and substitute its port below. Keep database
0 and omit Redis credentials for the local M7 authorization proxy. Use this
setup only for the tests.

The caller gate generates synthetic credentials and runs the stock binaries.
Its `caller-origin ok` case combines the single origin, a real exit, a service
call and a delegated upgrade. The device broker replaces its file while the
delegated stream is open. The gateway requires the new value on the next
data socket, consumes its own header and preserves the relay ticket. A second
echo on the same stream confirms the rotation. The other cases exercise a
pinned consumer gateway and disjoint OIDC routes.

```sh
export TEST_REDIS_URL=redis://127.0.0.1:63790/0
export TUNNEL_CATALOG_REDIS_URL="$TEST_REDIS_URL"
sh scripts/verify-caller-auth.sh
sh scripts/m7-proxy-terminated-verify.sh
cargo test --locked -p tunnel-test-harness --test e1_key_proof_client gateway_
sh scripts/verify-viewer-mtls.sh
cargo run --locked -p tunnel-test-harness -- verify-protected-proxy
```

To run the full relay regression suite with these settings, use
`sh scripts/m7-harness-verify.sh`. Its restart tests also require Docker.
Check `python3 --version` first. The authority fault check uses Python
3.10 or newer.
For the separate multi-primary gate, run
`python3 -B scripts/verify-redis-cluster.py`. It creates its own TLS cluster.
These fixtures use synthetic identities and exercise no private issuer,
gateway or managed Redis account.
