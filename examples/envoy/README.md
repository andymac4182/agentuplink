# Local Envoy HTTP-proxy fixture

This directory is a synthetic, local-only acceptance fixture for the
`http-proxy-v1` export. It exercises a real relay, two independently enrolled
`tunnel-exit-node` processes, two pinned Envoy containers, and two local
virtual hosts:

```text
caller (curl or the Node SDK)
        │ HTTPS, loopback only
        ▼
relay consumer ── Redis catalog and grants
        │
        ├── exit A ──┐
        └── exit B ──┼── Envoy 1 or Envoy 2
                    │       ├── orders.demo.internal
                    │       └── reports.demo.internal
                    └── synthetic ext_authz and HTTP services
```

Each exit has the same two-origin `upstreams` pool. A new request can move to
the next Envoy when connection, TLS, or HTTP/1 readiness fails before the
request is handed to Envoy. Once the request is sent, that handoff is final:
the exit does not replay it on another origin. The verifier stops Envoy 1 to
exercise this pre-handoff fallback, then stops exit A to check group selection
with exit B. It does not claim that an in-flight request or an upstream side
effect is retryable.

## What the fixture proves

`envoy.yaml` defines two virtual hosts. `orders.demo.internal` routes to the
orders service and `reports.demo.internal` routes to the reports service. The
Envoy HTTP filter chain calls the local ext_authz service before the router.
The check service validates the synthetic RS256 workload JWT and returns a
one-use, service/path-scoped opaque token. Envoy replaces `Authorization` with
that token before the request reaches the backend. The backend accepts only
the opaque token and the expected virtual host.

This is an authenticated exchange in a local fixture, not AWS STS. It does
not call AWS, assume an IAM role, expose an issuer endpoint, or use cloud
credentials. The issuer, audience, subject, key and tokens are synthetic and
exist only for the process run. A production ext_authz deployment needs its
own reviewed issuer and credential boundary; do not treat this Node service as
an STS implementation.

## Header and credential boundary

The caller sends the relay access token and routing metadata to the relay:

```http
Authorization: Bearer <relay-access-token>
X-Exit-Node-ID: <device-uuid>
X-Service-ID: <service-uuid>
```

For an active-active group, replace `X-Exit-Node-ID` with exactly one
`X-Exit-Node-Group-ID`. Never send both. An optional application credential is
separate:

```http
X-Authorization: Bearer <synthetic-workload-jwt>
```

The relay consumes the public `Authorization` header for OIDC and Redis
authorization. That relay bearer is never sent to the exit, Envoy, ext_authz,
or an upstream service. `X-Authorization` is admitted only when both the
device export and the catalog service have the explicit
`forward_authorization = true` opt-in. It remains a separate field through
the tunnel; only the exit maps it to the upstream `Authorization` header.
Envoy then exchanges it for its scoped opaque token. Selectors and
`X-Service-ID` are consumed by the relay and are never forwarded.

Destination overrides, including `X-Destination-Host` and
`X-Destination-Scheme`, are rejected. The caller cannot choose a host, scheme,
port, or path prefix.

The source Node client at [`packages/sdk/client.js`](../../packages/sdk/client.js)
builds the same boundary without exposing raw routing headers:

```js
const fs = require('node:fs');
const {createRelayClient} = require('./packages/sdk/client.js');
const relay = createRelayClient({
  origin: 'https://127.0.0.1:<consumer-port>',
  token: () => process.env.RELAY_TOKEN,
  ca: fs.readFileSync(process.env.RELAY_CA),
});
await relay.call({
  exitNodeGroupId: '<group-uuid>',
  serviceId: '<service-uuid>',
  path: '/status?detail=1',
  workloadToken: process.env.WORKLOAD_TOKEN,
});
```

The SDK's access-token provider supplies the relay `Authorization` value;
`workloadToken` becomes the separate `X-Authorization` value. Do not put real
tokens in source files or shell history.

## The three opt-ins

The example has three independent gates. All are required for the workload
credential exchange:

1. The relay consumer is dedicated to this profile:

   ```toml
   [http_forward]
   profiles = ["http-proxy-v1"]
   ```

   `http-proxy-v1` cannot be mixed with another consumer profile or used by an
   embedded listener. The relay applies the bounded request/response limits.

2. Each exit has a fixed export. A single origin may use `upstream`; the
   Envoy fixture uses a bounded pool:

   ```toml
   [exports."<service-uuid>"]
   type = "http-forward"

   [exports."<service-uuid>".proxy]
   upstreams = ["http://127.0.0.1:<envoy-1-port>", "http://127.0.0.1:<envoy-2-port>"]
   host_header = "orders.demo.internal"
   forward_authorization = true
   ```

   `upstreams` must contain two to eight distinct origins of one scheme. The
   pool is configuration-only; a request header cannot add or replace a
   member.

3. The matching Redis service record is explicit:

   ```toml
   type = "http-forward"
   http_forward_profile = "http-proxy-v1"
   operations = ["http:invoke"]
   exit_node_group_id = "<group-uuid>"
   forward_authorization = true
   ```

   The tenant grant is still per user, device and service. A group identifier
   does not grant access, and `forward_authorization` is not a replacement for
   the normal grant. Omit `forward_authorization` in both the export and
   service record when the application credential must not be accepted.

## Upstream Host and SNI

`host_header` controls only the HTTP `Host` authority. DNS resolution, TCP
dialing and HTTPS certificate/SNI selection always use each configured
`upstream` authority. In this fixture the origins are plain HTTP loopback
addresses, so there is no TLS or SNI; `host_header` selects the Envoy virtual
host. For a real HTTPS origin, configure an `https://` upstream whose host is
covered by its certificate. A different `host_header` does not make that
certificate valid and must not be used to route around TLS identity checks.

Credential forwarding is permitted only to HTTPS or to a loopback HTTP origin.
The example's HTTP origins are safe only because the entire run is synthetic
and loopback-bound.

## Run the offline service tests

From the repository root, use Node 20 or newer (Node 24 is also supported):

```sh
node --test examples/envoy/test-services.cjs
```

The test imports only Node built-ins and `services.cjs`. It binds ephemeral
`127.0.0.1` listeners and tests JWT validation, vhost routing, one-use scoped
tokens, selector rejection, expiry and the two service profiles. It makes no
external network request.

## Run the real relay and Envoy verifier

The verifier must be run from the repository root. Prepare the Rust binaries
first:

```sh
cargo build --locked -p tunnel-exit-node -p tunnel-relay
python3 -B examples/envoy/verify.py
```

The verifier requires Python 3.11 or newer, Node 26, OpenSSL 3.5 or newer, `redis-server`, `curl`,
Docker Engine and a running Docker daemon. The exact pinned Envoy and Node
image references are in `gateways.py`; the verifier uses `--pull=never`, so
the images must already be present locally. It checks them before launching
the containers. Pull or import those digests out of band and verify them
against the file before a run.

For example, inspect the exact references printed in `gateways.py` before
starting the verifier:

```sh
docker image inspect envoyproxy/envoy@sha256:56da5afd7df364350ff92de4fb49a9b09957c17295f2899f0a31cd12c28770c2
docker image inspect node@sha256:9d266751ca3d7fdbe651c878ffd5ad0a42fed49a18c283509267c97f025b7496
```

The script creates a mode-`0700` temporary tree under `/tmp/uplink-envoy-*`,
generates synthetic keys and certificates, starts a temporary TLS Redis
instance, and invokes `deploy/aws/local_demo.py` through its real relay and
catalog setup. The Envoy containers publish only ephemeral loopback ports,
run read-only with dropped capabilities and no-new-privileges, and mount only
the public fixture files. The script removes the temporary tree during normal
cleanup. It does not contact AWS, CloudFront, a live issuer, or a live device.

For the smaller relay-only active-active check, the exact companion command is:

```sh
python3 -B deploy/aws/local_demo.py --check
```

That command also builds a fresh local TLS Redis and catalog; it does not use
`TEST_REDIS_URL` or an operator's Redis database.

## Security assumptions and limits

This fixture is intentionally not a deployment template. It uses demo claims,
loopback HTTP origins, temporary private keys, local Docker containers and a
synthetic Redis catalog. Keep it on a disposable development host. Do not put
real bearer tokens, workload credentials, private keys or customer payloads
in the fixture files or its logs. The verifier checks that credential bytes do
not appear in responses, but that check does not make a real credential safe.

CloudFront, direct public mTLS, hosted Redis ownership, remote relay routing,
and AWS STS are outside this local test. See [`docs/http-proxy.md`](../../docs/http-proxy.md)
for the catalog contract and [`docs/cloudfront.md`](../../docs/cloudfront.md)
for the separate CloudFront WebSocket trust policy.
