# Device WebSockets through CloudFront

An enrolled exit node opens two outbound WebSockets to the distribution on
443. CloudFront connects to the relay’s device listener on 9443. Each new
WebSocket, including a replacement during rotation, repeats authentication.
Once connected, the relay can send requests back over the open data socket.
The caller uses a separate HTTPS listener on 8443.

[Walk through one HTTP request](https://agentuplink.dev/docs/http-proxy)
or use the [single-host AWS deployment](../deploy/aws/README.md).
The [HTTP proxy](http-proxy.md) is one application of this device ingress.
The direct [WebSocket and MASQUE](device-transports.md) configurations
remain available on other listeners. [Public addresses](public-services.md#behind-cloudfront)
has a listener and a distribution of its own, without viewer certificates.

## What the CloudFront exception covers

The CloudFront exit-node profile requires TLS 1.3 and `X25519MLKEM768`
on the viewer leg. It uses the P-256 client key that the edge can request,
including on every replacement WebSocket. Direct deployments instead require
[ML-DSA-65 credentials](direct-pki.md). The authenticated origin connection
negotiates separately. Its TLS group cannot be inferred from the viewer.
See the [AWS support brief](aws-pqc-compatibility.md) for the measurements,
the remaining signature limits and the questions for AWS.

## Trust on each connection

| Connection | Proof and decision |
| --- | --- |
| Exit node → CloudFront | The exit node validates the distribution hostname and certificate. In the configured passthrough mode, CloudFront requests the client certificate but leaves the viewer trust decision to the relay and forwards the RFC 9440 fields. A connection with no certificate is not authorized. |
| CloudFront → relay | CloudFront verifies the public origin server certificate and presents a dedicated client certificate from ACM in Northern Virginia. The relay requires the origin client CA and an allowed SHA-256 public key pin before it serves HTTP/1.1. |
| Viewer → relay via that connection | CloudFront replaces incoming certificate fields. The relay validates the viewer certificate chain, time, client usage and device URI for **each request**. It consumes the fields before routing. A missing or invalid chain returns 403. |
| Relay → Redis | On control HELLO the relay checks enrollment, device, active credential and key binding. The data upgrade also requires the one-use ticket and same device identity. Revocation and ownership checks still apply. Use a dedicated Redis trust root and authenticated TLS. |
| Caller → relay | The caller verifies the relay HTTPS hostname. For the HTTP proxy the relay validates the signed bearer token and requires the tenant’s exact device, service and operation grant. CloudFront never handles this bearer token. |
| Exit node → service | The exit node selects the configured origin. For HTTPS it checks the server name and public certificate chain. Plain HTTP has no TLS protection. The proxy supplies no upstream credentials unless the separately opted-in workload mapping is enabled. |

CloudFront terminates TLS. It can read the tunnel and is trusted to report
viewer identity accurately. A certificate header alone cannot prove key
possession. Keep the distribution, origin private key, ACM permissions and
origin configuration under the same administrative control. Use the
CloudFront origin-facing prefix list as a network restriction in addition
to authentication. A shared address range cannot identify a distribution.
Do not share the pinned certificate with any other origin client.

### Direct TLS versus CloudFront

These are separate trust policies, not interchangeable deployment switches.
With direct device TLS, the exit node verifies the relay's hostname and
certificate and the relay terminates device mTLS itself, including the device
identity and protocol key proof. No CloudFront certificate headers are
accepted or needed. The caller's HTTPS connection to the consumer listener is
also direct to the relay (or to a separately reviewed TLS terminator).

With CloudFront, the relay instead authenticates a dedicated CloudFront
origin-client certificate and SPKI pin, then validates the per-request viewer
certificate headers. The distribution is trusted to report the viewer
certificate and is therefore part of the device identity boundary. This mode
is restricted to the dedicated HTTP/1.1 WebSocket origin; it is not direct
mTLS and it does not carry the public HTTP/3/MASQUE device transport. Keep
`device_masque = false` and do not combine CloudFront with `[embedded]`.

For another TLS terminator or a gateway/sidecar between the edge and relay,
use the separately selectable [protected proxy profile](protected-proxy.md).
It reuses the request certificate parser while pinning the actual final TLS
hop. The CloudFront origin profile remains the direct CloudFront-to-relay
configuration described below.

## Configuration

Start with `examples/cloudfront-relay.toml`. The two issuer files have
different jobs. `device_tls_client_ca` verifies the **device**. The
`origin_client_ca` in `[cloudfront]` verifies **CloudFront**. The server
chain and key in `device_tls_cert_chain` and `device_tls_private_key`
must serve the public DNS name configured on the custom origin.

Compute the origin client leaf pin from its DER SubjectPublicKeyInfo.

```sh
openssl x509 -in origin-client-cert.pem -pubkey -noout |
  openssl pkey -pubin -outform DER | openssl dgst -sha256
```

Set `origin_client_spki_sha256` to an array containing the 64 lower-case
hex digits. To rotate, load the current and next distinct pins, deploy
the new certificate at CloudFront, wait for deployment and reconnect the
devices, then remove the old pin. Restart the relay to load changed
credentials. Existing connections need a fresh session.

Configure the distribution with these settings.

- Enable viewer [mTLS passthrough](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/mtls-validation-modes.html)
  without a viewer trust store. Use HTTPS only, the managed
  `CachingDisabled` policy everywhere, and no Origin Shield, Lambda@Edge
  or viewer HTTP/3.
- Use an HTTPS-only custom origin with a [publicly trusted server certificate](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/origin-certificate-management-certificate-manager.html)
  and [origin mTLS](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/origin-enable-mtls-distributions.html).
  Import the dedicated TLS client certificate and its issuer chain into
  ACM in `us-east-1`. Keep the device CA and private keys out of the template.
- Forward `Client-Cert`, `Client-Cert-Chain`, the [WebSocket negotiation headers](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/distribution-working-with.websockets.html)
  and [Authorization](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/add-origin-custom-headers.html)
  for the short-lived data ticket. Keep logs free of headers and payloads.
  Let CloudFront set the origin host. Preserve both `/v1/tunnel/control`
  and `/v1/tunnel/data`.
- Use `examples/http-proxy-client.toml` with the distribution name,
  trusted public viewer server roots, `transport = "websocket"` and
  `device_auth = "mtls"`. Keep `device_masque` disabled and omit
  `[embedded]` on this relay. The private HTTP/3 peer listener uses
  different identities and stays off the public distribution.

The CloudFront and HTTP-proxy gates are independent. A relay serving the
proxy must also have this dedicated consumer profile; do not mix it with MCP,
ACP or another public consumer profile:

```toml
[http_forward]
profiles = ["http-proxy-v1"]
```

Each selected catalog service must use `type = "http-forward"`,
`http_forward_profile = "http-proxy-v1"` and `operations = ["http:invoke"]`.
If a workload credential is needed, set `forward_authorization = true` in
both that service record and the matching fixed device export, then grant the
tenant user that service on each eligible device. This does not forward the
relay bearer: `Authorization` on the caller's consumer request is consumed by
the relay, while `X-Authorization` is carried separately and mapped to
upstream `Authorization` only by the exit. CloudFront sees only the short-lived
device WebSocket ticket on the device listener; it must never be used as a
place to pass the caller's relay bearer or an origin credential.

The relay accepts a single [RFC 9440](https://www.rfc-editor.org/rfc/rfc9440.html)
`Client-Cert` byte sequence and an optional ordered list of intermediates
in one or more `Client-Cert-Chain` fields. The combined limit is four
certificates, 32 KiB of encoded certificate values and 16 KiB of decoded DER.
See the [measured ML-DSA certificate sizes](aws-pqc-compatibility.md#certificate-size-and-transport-constraints). A previous
viewer on the same origin connection cannot authorize the next request.

The live CloudFront distribution percent-encodes `+`, `/` and `=` inside
the base64 data. The relay recognizes only those three escapes, once,
after checking the original header sizes and the list and byte-sequence
delimiters. Plain RFC 9440 byte sequences remain valid. Both forms
require the same pinned origin, trusted chain and device authorization.

## Check the deployment

```sh
tunnel-relay check-serve-config --config examples/cloudfront-relay.toml
tunnel-exit-node config check --config examples/http-proxy-client.toml
```

These commands check structure. They cannot establish live trust or
network reachability. For a local integration test, set `TEST_REDIS_URL`
to a disposable Redis database and run the following from the checkout.

```sh
cargo test --locked -p tunnel-transport --test origin_pinning
cargo test --locked -p tunnel-test-harness --test cloudfront_origin
cargo run --locked -p tunnel-test-harness -- verify-cloudfront
cargo run --locked -p tunnel-test-harness -- verify-http-proxy
```

The tests use a synthetic edge, real TLS sockets and test identities.
For a hosted check, confirm the distribution is deployed, a request
without a device certificate is refused, both authenticated sockets
connect and a caller with the correct grant receives the expected
service response. Check that an ungranted request never reaches the
service. Keep certificate material, request bodies and tokens out of
the verification record.
