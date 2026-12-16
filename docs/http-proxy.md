# HTTP proxy

The HTTP-only profile carries one request through `curl -> relay HTTPS :8443 -> established device WebSocket -> tunnel-client -> one fixed HTTP origin`. The relay authenticates the caller and selects the device and service from the request headers. The device uses the configured origin, so the caller cannot choose an upstream host, scheme, port, or path prefix.

Use the [interactive walkthrough](https://agentuplink.dev/docs/http-proxy) and the checked-in [`cloudfront-relay.toml`](../examples/cloudfront-relay.toml), [`http-proxy-client.toml`](../examples/http-proxy-client.toml), and [`m6-catalog-proxy.toml`](../examples/m6-catalog-proxy.toml) examples.

## Before you start

- Run the relay consumer listener on `8443` and device listener on `9443`.
- Enrol the device with one `http-forward` service UUID and fixed origin, and give the tenant principal one Redis grant with the `http:invoke` operation for that device and service.
- Configure the OIDC issuer, audience, JWKS and TLS identities. The caller checks the relay server certificate. The client checks the CloudFront distribution certificate.

See the [operator guide](operator.md), [CloudFront guide](cloudfront.md), and [AWS deployment guide](../deploy/aws/README.md).

## Relay and device configuration

Enable the dedicated listener with the standalone profile

```toml
consumer_bind = "0.0.0.0:8443"
device_bind = "0.0.0.0:9443"

[http_forward]
profiles = ["http-proxy-v1"]
```

`http-proxy-v1` is the only profile accepted on this listener. Its deployed limits are `1 MiB` per request and `16 MiB` per response. Codec bounds are `16 MiB` per request and `1 GiB` per response, while this standalone proxy is pinned to the smaller defaults. Request and response bodies stream through the bounded bridge.

The relay needs the consumer HTTPS certificate and device-listener certificate, private key, and client CA. A CloudFront origin deployment also uses an origin client CA and expected origin SPKI hash. Keep private keys and OIDC material outside source control.

The device fixes the service origin

```toml
[exports."88888888-8888-4888-8888-888888888888"]
type = "http-forward"

[exports."88888888-8888-4888-8888-888888888888".proxy]
upstream = "https://api.example.com"
```

The origin is an absolute `http` or `https` origin with authority and no credentials, query, fragment, or non-root path prefix. HTTPS uses configured public roots and the origin server name. The relay removes the bearer token, cookies, and proxy selectors before the origin request. The consumer accepts HTTP/1.1 and HTTP/2, while the device-side origin request uses HTTP/1.1.

## Selectors, headers, and paths

Send one service ID and exactly one client or client group. A direct call uses

```text
X-Client-ID: 33333333-3333-4333-8333-333333333333
X-Service-ID: 88888888-8888-4888-8888-888888888888
```

The relay checks both UUIDs, tenant, OIDC identity, `http:invoke`, and Redis grant before dispatch. Selectors are consumed by the relay and do not reach the device origin. `X-Destination-Host` and `X-Destination-Scheme` are rejected.

The exact request allowlist is `accept`, `content-type`, `accept-language`, `if-modified-since`, `if-none-match`, and `range`. The exact response allowlist is `content-type`, `content-language`, `etag`, `last-modified`, `accept-ranges`, `content-range`, `cache-control`, and `retry-after`. Each is singleton. `Host` comes from the fixed origin. Cookies, authorization, proxy credentials, upgrades, redirects, and arbitrary forwarding headers are unavailable.

Use GET, HEAD, POST, PUT, PATCH, DELETE or OPTIONS. The target is a path beginning with `/`. Root, trailing slashes, nested paths, safe percent-encoded data and ordinary non-credential query keys retain their original bytes. Absolute URLs, authority-form targets, `*`, backslashes, controls, encoded traversal or delimiters, ambiguous paths, and credential query names fail closed. Avoid form-style `+` and `;` in queries.

Without routing headers, `/readyz` and `/livez` are relay health probes. With both selectors they go to the chosen service and require the same authorization as every other proxied request.

## Safe curl request

Read the token without putting it in a process argument. The heredoc supplies the authorization header on standard input

```sh
read -r -s TOKEN
printf '\n'
curl 'https://relay.example.test:8443/status?detail=1' \
  -H 'X-Client-ID: 33333333-3333-4333-8333-333333333333' \
  -H 'X-Service-ID: 88888888-8888-4888-8888-888888888888' \
  -H @- <<EOF
Authorization: Bearer $TOKEN
EOF
unset TOKEN
```

The token needs the configured tenant OIDC issuer and audience and the `http:invoke` scope. `/status?detail=1` reaches the fixed `https://api.example.com` origin. A non-success origin status streams back and a redirect is not followed.

## Active-active client groups

Give A and B separate [device identities](device-certificate-lifecycle.md).
For the same logical service, each device exports the same service UUID.
The two exports can point to different instances of the same application.
Each device maintains its own control and data sockets and rotates them
independently. The relay controls group membership through service records.

| Device | Catalog device UUID | Service UUID | Eligible when |
| --- | --- | --- | --- |
| A | `33333333-3333-4333-8333-333333333333` | `88888888-8888-4888-8888-888888888888` | A is online and this caller can invoke the service on A |
| B | `44444444-4444-4444-8444-444444444444` | `88888888-8888-4888-8888-888888888888` | B is online and this caller can invoke the service on B |

Under `[service]` in each catalog record, use the same group UUID

```toml
type = "http-forward"
id = "88888888-8888-4888-8888-888888888888"
http_forward_profile = "http-proxy-v1"
client_group_id = "77777777-7777-4777-8777-777777777777"
operations = ["http:invoke"]
```

For the first device, uncomment the group in the [bootstrap example](../examples/m6-catalog-proxy.toml).
For each additional member, use `add-device` with its own certificate, then
`add-service` with the tenant, that device, a display name and the fields
above. Use `set-grant` separately for each user, device and service. A group
never grants access. An existing direct-only service can stay in place while
you register a new shared service on each client.

Replace the direct client header in the curl example with the group header

```sh
read -r -s TOKEN
printf '\n'
curl 'https://relay.example.test:8443/status?detail=1' \
  -H 'X-Client-Group-ID: 77777777-7777-4777-8777-777777777777' \
  -H 'X-Service-ID: 88888888-8888-4888-8888-888888888888' \
  -H @- <<EOF
Authorization: Bearer $TOKEN
EOF
unset TOKEN
```

Each ingress relay rotates through authorized, eligible devices in UUID order
for this tenant, caller, group and service. The relay checks fresh ownership,
uses its local session state or a verified peer route, and rechecks the
selected service and grant before opening a stream. A remote lease may still
be converging on a disconnect. A last-moment disconnect can therefore fail
one call. The next request makes a fresh selection. No accepted request is
replayed on a sibling. A group balances new requests and never migrates an
in-flight response.

- With one eligible member, all new calls go to that member. With no eligible
  online member, an authorized caller receives HTTP 503 before dispatch.
- With no visible authorized member, the relay returns HTTP 404. Mixed or
  duplicate selectors are rejected. Direct calls never fall over to a sibling.
- The relay checks at most 32 visible members per request. Larger groups are
  refused before dispatch. An authority failure or timeout also fails closed.
  Each relay keeps up to 1,024 independent round-robin positions. A restart
  or eviction resets the position. Sessions, grants and bearer tokens are
  never cached in that table.

Try the [interactive group walkthrough](https://agentuplink.dev/docs/http-proxy#groups).
For a disposable local run on a Unix host with Python 3.11+, OpenSSL 3, curl
and a TLS-enabled Redis server, run

```sh
cargo build --locked -p tunnel-client -p tunnel-relay
python3 -B deploy/aws/local_demo.py --check
python3 -B deploy/aws/local_demo.py --interactive
```

The local demo creates fresh test keys and uses direct loopback mTLS. It
starts a relay, private Redis, two clients and two synthetic services. Press
Enter to call the group, `a` or `b` to call a client directly, `1` or `2`
to toggle a client and `q` to stop.
The [AWS demo](../deploy/aws/README.md) adds CloudFront in front of the device
listener.

## Provisioning

For a new namespace, validate, activate the first deployment incarnation, dry-run the catalog, write it, and start the relay

```sh
tunnel-relay check-serve-config --config /etc/agent-tunnel/relay.toml
tunnel-relay activate-first-incarnation --config /etc/agent-tunnel/relay.toml
tunnel-relay provision-catalog --config /etc/agent-tunnel/relay.toml \
  --records /etc/agent-tunnel/catalog.toml --dry-run
tunnel-relay provision-catalog --config /etc/agent-tunnel/relay.toml \
  --records /etc/agent-tunnel/catalog.toml
tunnel-relay serve --config /etc/agent-tunnel/relay.toml
```

The service record uses `type = "http-forward"`, `http_forward_profile = "http-proxy-v1"`, and `operations = ["http:invoke"]`. The grant gives the tenant user that one operation for the service. Keep its UUID equal to the device export UUID.

For another fixed upstream while `serve` runs, dry-run and apply a new service record and grant

```sh
tunnel-relay add-service --config /etc/agent-tunnel/relay.toml \
  --records /etc/agent-tunnel/service-api.toml --dry-run
tunnel-relay add-service --config /etc/agent-tunnel/relay.toml \
  --records /etc/agent-tunnel/service-api.toml
tunnel-relay set-grant --config /etc/agent-tunnel/relay.toml \
  --records /etc/agent-tunnel/grant-api.toml --dry-run
tunnel-relay set-grant --config /etc/agent-tunnel/relay.toml \
  --records /etc/agent-tunnel/grant-api.toml
```

Add the new service UUID and fixed origin to the device export. The caller changes only `X-Service-ID` and sends no destination header.

## Retry rules and limitations

The relay and device do not replay an accepted request. A break or timeout can leave an upstream side effect ambiguous. A refusal marked retryable may include a bounded hint for an admission or rotation condition. Retry only before dispatch and only when the application can prove replay is safe. The client never follows redirects or forwards cookies or credentials. A grant covers all supported methods and paths on the selected origin. Expose only a service suitable for that caller.

## Local verification

Run the synthetic gate against a disposable local Redis instance

```sh
export TEST_REDIS_URL=redis://127.0.0.1:6379/
cargo run --locked -p tunnel-test-harness -- verify-http-proxy
```

It exercises two devices, multiple services, authorization and identity isolation, fixed routing, request shape, selector and credential stripping, redirect refusal, unavailable upstream handling, and a synthetic CloudFront origin path. It does not contact AWS or prove a hosted CloudFront deployment.
