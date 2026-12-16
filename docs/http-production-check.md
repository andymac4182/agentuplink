# HTTP production smoke check

[`scripts/http-production-check.py`](../scripts/http-production-check.py) is a
small, read-only operator probe for a deployed `http-proxy-v1` listener. It
calls the relay's consumer HTTPS listener directly. Each authenticated
request uses the group or one specified exit node. In the
[AWS profile](aws-http-production.md), the existing exit-node tunnels
carry the request through CloudFront.

The check performs exactly these GET requests, in order:

1. The group request without a bearer must return HTTP `401`.
2. The same request with the bearer must return HTTP `200`.
3. Each direct `X-Exit-Node-ID` request must return HTTP `200`.

There are no retries, writes, request bodies, redirect following or response
body output. A transport failure or an unexpected status fails the command.
The command exits `0` only when every probe passes and prints only a fixed
success line. Failures use a fixed stage code and do not print exception
text, headers, payloads, credentials, IDs or URLs.

## Requirements and TLS boundary

Use Python 3 from the standard library and a `curl` executable on `PATH` that
reports curl 8.4.0 or newer linked with OpenSSL 3.5 or newer. Python's standard
`ssl` API does not provide a portable TLS 1.3 named-group restriction, so this
checker fails closed instead of claiming that a Python connection was strict.
The checker uses [curl’s transfer limit](https://curl.se/docs/manpage.html#--max-filesize) for both fixed-length and streaming responses. Every request passes all
of the following:

```text
TLS 1.3 only
X25519MLKEM768 only
HTTPS protocol only
environmental HTTP(S) proxies bypassed
curl retries: 0
redirects: disabled
```

The strict group is the caller-to-relay connection. CloudFront's separate
origin mTLS connection and the exit-node-to-service TLS connection have their
own policies; a passing caller probe does not attest to either of those
connections. An explicit `--ca` can point at a PEM bundle when the relay
certificate is not in the host trust store. The command does not accept a
client certificate or private key and does not replace CloudFront's viewer
certificate or origin-mTLS checks.

The checker accepts only these fixed, read-only status targets:

```text
/status
/status?detail=1
```

It rejects arbitrary paths, absolute URLs, fragments, traversal and other
targets before starting curl. The origin must be a bare `https://host[:port]`
authority (an optional trailing slash is normalized); it cannot contain
userinfo, a path, query or fragment.

## Run it

Keep the token on standard input. Do not put it in an option, environment
variable, shell history or log. For an interactive terminal, enter it without
echo and pipe one line to the checker:

```sh
read -r -s TOKEN
printf '\n'
printf '%s\n' "$TOKEN" | python3 -B scripts/http-production-check.py \
  --origin https://relay.example.test:8443 \
  --path '/status?detail=1' \
  --service-id 88888888-8888-4888-8888-888888888888 \
  --group-id 77777777-7777-4777-8777-777777777777 \
  --exit-node-id 33333333-3333-4333-8333-333333333333 \
  --exit-node-id 44444444-4444-4444-8444-444444444444 \
  --ca /etc/agent-uplink/consumer-ca.pem
unset TOKEN
```

Omit `--ca` when the public relay certificate is trusted by the host. The
service UUID must be the same fixed HTTP service exported by every group
member. The token must be an OIDC bearer with the tenant's `http:invoke`
grant for that service on every direct member. `X-Service-ID` and exactly one
of `X-Exit-Node-Group-ID` or `X-Exit-Node-ID` are consumed by the relay and
are not sent to the fixed service origin.

## Interpreting the result

A successful group request proves that one eligible member could serve one
new request at that instant. It does not prove that the group selected every
member, that all members are online, or that a response came from a specific
member. The direct requests are independent checks addressed to the supplied
UUIDs; they provide status evidence for those IDs but do not turn the group
request into a per-member attribution test.

The check does not inspect or print the status payload, so it cannot identify
an optional Envoy instance or prove an upstream workload-authorization
exchange. Use the separately reviewed Envoy fixture and service-side metrics
for that boundary. A `401` in the first probe is the expected unauthenticated
refusal; an authenticated `404`, `403`, `503`, redirect, TLS failure or
oversized response is a failed smoke check and should be investigated without
blindly retrying an ambiguous request.

This command is a bounded pilot smoke check, not a production readiness gate.
It makes no catalog changes, does not enroll or revoke devices, and does not
exercise rotations, Redis recovery, peer routing, CloudFront distribution
deployment, certificate renewal or Envoy failover.
