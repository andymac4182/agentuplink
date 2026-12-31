# Single-node deployment behind an HTTPS proxy

The opt-in `[proxy_terminated]` profile runs the stock Rust `tunnel-relay`
process behind one HTTPS-terminating reverse proxy. The proxy owns the public
certificate and forwards HTTP/1.1, including WebSocket upgrades, to one plain
origin listener. This profile is a single node: it opens no relay peer
listener, needs no host application, and does not enable cluster membership.
Direct mTLS and `[embedded]` deployments keep their existing paths.

Start from [the example configuration](../examples/proxy-terminated-relay.toml).
Supply the OIDC issuer and audience used by the existing caller verifier, and
keep `device_tls_client_ca` as the public CA bundle used to verify protocol
key proofs. The certificate and private key for public HTTPS stay at the
terminator. Do not add the direct listener certificate fields to this profile.

The origin listener checks two independent values before routing a request:
the TCP peer must fall inside a configured `trusted_proxy_cidrs` entry, and
the HTTP `Host` must name one of `relay_hostnames`. CIDR `/0` entries are
refused. Configure the origin firewall or security group to admit only the
same proxy source ranges; forwarded headers never establish trust. A `Host`
value does not select a device CA or a key-proof trust root.

The default caller policy uses OIDC. The same protected origin can pass
original credentials to a [local verifier](deployment-extensions.md#select-the-caller-policy).
Set the device profile's connection mode to
`device_auth = "key-proof"` and set its `relay_url` to the public `wss://`
address. The terminator forwards the WebSocket subprotocol and bytes without
rewriting the key-proof transcript. Both the control socket and each
replacement data socket prove the device key against a fresh relay challenge.

If the proxy also requires a client certificate, give the exit a separate
[`[viewer_mtls]` pair](gateway-credentials.md#separate-viewer-certificate).
The proxy verifies this certificate on each TLS connection and strips
incoming identity assertions. A proxy can accept P-256 for that check
while the relay verifies an ML-DSA-65 device proof. The HTTP origin
requires neither a forwarded certificate nor a gateway token.

The Redis endpoint is supplied through the owner-only `redis_url_path` file.
That file contains one `rediss://` URL with the active primary hostname and
port. Mount or render it at deployment time from the endpoint settings and
secret store; keep passwords and ACL credentials outside the image and
configuration template. `activate-first-incarnation`, `provision-catalog`,
`check-serve-config`, and `serve` consume the same configuration path. Keep
`redis_namespace` and `deployment_incarnation` stable across replacements of
this single node. Leave `boot_id` absent to get a fresh process boot identity.

`GET /livez` reports process liveness. `GET /readyz` follows the existing
single-relay Redis authority check: a Redis outage makes readiness return
`503` while liveness remains `200`. The listener and relay keep their
existing bounded HTTP, queue, rotation, and graceful-shutdown behavior.

## Provision and start

1. Mount the config, JWKS, device CA, and Redis endpoint file with the relay
   user's required read permissions. Configure the proxy source network and
   origin firewall to match `trusted_proxy_cidrs`.
2. Run `tunnel-relay check-serve-config --config /etc/agent-tunnel/relay.toml`.
   This is an offline check: it reads no credentials and contacts no Redis.
3. Run `tunnel-relay activate-first-incarnation --config ...` once for a new
   stable namespace, then `tunnel-relay provision-catalog --config ...
   --records ...` using the operator's reviewed records.
4. Run `tunnel-relay serve --config ...` under the deployment supervisor. An
   activated but unprovisioned namespace refuses startup. On `SIGTERM`, the
   process stops taking origin requests and then runs the relay's ordinary
   drain.

The ignored real-process gate uses a disposable plaintext Redis behind a
synthetic TLS Redis terminator, a synthetic HTTPS terminator in front of the
stock relay, a generated OIDC signing key, and the shipped exit-node binary.
It checks config preflight, unprovisioned startup refusal, source CIDR
refusal, an unauthenticated caller, a real echo, two data rotations, Redis
readiness loss and recovery, device reconnect after the proxy is restarted,
and clean `SIGTERM` shutdown. It does not use production credentials.
Run it with:

```sh
TEST_REDIS_URL=redis://127.0.0.1:63790/ \
  scripts/m7-proxy-terminated-verify.sh
```

Run the same gate on the target Linux ARM64 host with that host's stock Rust
toolchain and disposable Redis to prove the published binary path there.
