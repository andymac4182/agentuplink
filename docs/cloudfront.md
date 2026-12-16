# Device WebSockets through CloudFront

An enrolled client opens two outbound WebSockets to the distribution on
443. CloudFront connects to the relay’s device listener on 9443. Each new
WebSocket, including a replacement during rotation, repeats authentication.
Once connected, the relay can send requests back over the open data socket.
The caller uses a separate HTTPS listener on 8443.

[Walk through one HTTP request](https://agentuplink.dev/docs/http-proxy)
or use the [single-host AWS deployment](../deploy/aws/README.md).
The [HTTP proxy](http-proxy.md) is one application of this device ingress.
The direct [WebSocket and MASQUE](device-transports.md) configurations
remain available on other listeners.

## Trust on each connection

| Connection | Proof and decision |
| --- | --- |
| Client → CloudFront | The client validates the distribution hostname and certificate. CloudFront requests the client certificate and checks proof of possession during TLS. Passthrough leaves certificate trust to the relay. CloudFront can forward a request with no certificate. |
| CloudFront → relay | CloudFront verifies the public origin server certificate and presents a dedicated client certificate from ACM in Northern Virginia. The relay requires the origin client CA and an allowed SHA-256 public key pin before it serves HTTP/1.1. |
| Viewer → relay via that connection | CloudFront replaces incoming certificate fields. The relay validates the viewer certificate chain, time, client usage and device URI for **each request**. It consumes the fields before routing. A missing or invalid chain returns 403. |
| Relay → Redis | On control HELLO the relay checks enrollment, device, active credential and key binding. The data upgrade also requires the one-use ticket and same device identity. Revocation and ownership checks still apply. Use a dedicated Redis trust root and authenticated TLS. |
| Caller → relay | The caller verifies the relay HTTPS hostname. For the HTTP proxy the relay validates the signed bearer token and requires the tenant’s exact device, service and operation grant. CloudFront never handles this bearer token. |
| Client → service | The client selects the configured origin. For HTTPS it checks the server name and public certificate chain. Plain HTTP has no TLS protection. The proxy supplies no upstream credentials. |

CloudFront terminates TLS. It can read the tunnel and is trusted to report
viewer identity accurately. A certificate header alone cannot prove key
possession. Keep the distribution, origin private key, ACM permissions and
origin configuration under the same administrative control. Use the
CloudFront origin-facing prefix list as a network restriction in addition
to authentication. A shared address range cannot identify a distribution.
Do not share the pinned certificate with any other origin client.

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

The relay accepts a single [RFC 9440](https://www.rfc-editor.org/rfc/rfc9440.html)
`Client-Cert` byte sequence and an optional ordered list of intermediates
in one or more `Client-Cert-Chain` fields. The combined limit is four
certificates and 32 KiB of encoded certificate headers. A previous
viewer on the same origin connection cannot authorize the next request.

The live CloudFront distribution percent-encodes `+`, `/` and `=` inside
the base64 data. The relay recognizes only those three escapes, once,
after checking the original header sizes and the list and byte-sequence
delimiters. Plain RFC 9440 byte sequences remain valid. Both forms
require the same pinned origin, trusted chain and device authorization.

## Check the deployment

```sh
tunnel-relay check-serve-config --config examples/cloudfront-relay.toml
tunnel-client config check --config examples/http-proxy-client.toml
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
