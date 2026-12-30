# Protected viewer ingress through a TLS gateway

If only the gateway needs the viewer identity, use a
[separate viewer certificate](gateway-credentials.md#separate-viewer-certificate)
with a key-proof relay. Use the configuration below when the relay must
authenticate the device from the viewer certificate forwarded by the edge.

Use `[protected_proxy]` when an edge terminates viewer TLS and a trusted
gateway or sidecar makes the final TLS connection to the stock relay. The
profile keeps the viewer certificate and the actual final-hop connection in
the same request's authorization decision.

```text
Exit node ──viewer mTLS──▶ Edge / TLS terminator
                                │ authenticated viewer assertion headers
                                ▼
                         Trusted gateway
                                │ TLS 1.3 + mTLS + pinned gateway SPKI
                                ▼
                         Stock relay device listener
                                │ active catalog credential and owner checks
                                ▼
                            Exit session
```

The relay authenticates the gateway's client certificate against
`last_hop_client_ca` and pins its SPKI before HTTP. For each WebSocket request,
it validates the viewer certificate chain, role, validity period and device
identity. It binds that identity to the SPKI of the mTLS connection that
carried the request, removes both assertion headers, then runs the usual
control or data admission and Redis credential checks. Replacements repeat
the same checks. There is no fallback to header-only trust or protocol key
proof on this listener.

The gateway is trusted to preserve the viewer assertion accurately. Every
earlier TLS terminator must also be inside that trust boundary. At the first
terminator, remove caller-supplied `Client-Cert` and `Client-Cert-Chain`
fields, then create new fields only from the certificate presented on that
viewer TLS connection. Do not trust source IP, `Host`, forwarded-address
fields, or a certificate header by itself. Restrict network access to the
gateway as an additional filter. The relay requires both mTLS and a pin.

## Configuration

Start with [the relay profile example](../examples/protected-proxy-relay.toml).
The two CA files establish separate trust decisions.

| Setting | Trust decision |
| --- | --- |
| `device_tls_client_ca` | Verifies the viewer/device certificate carried in the request headers. The normal device credential is still resolved from Redis. |
| `protected_proxy.last_hop_client_ca` | Verifies the final gateway's TLS client certificate. |
| `protected_proxy.last_hop_spki_sha256` | Pins one active gateway key, or two distinct keys during a bounded certificate rotation. |

The relay rejects overlapping trust-root SPKIs between the viewer/device and
last-hop CA bundles. The pin is the lower-case SHA-256 digest of the gateway
client certificate's DER SubjectPublicKeyInfo. Compute it from the leaf.

```sh
openssl x509 -in gateway-client-cert.pem -pubkey -noout |
  openssl pkey -pubin -outform DER | openssl dgst -sha256
```

Copy the 64 lower-case hex digits into `last_hop_spki_sha256`. For key
rotation, configure the current and next distinct pins, deploy the new
gateway certificate, confirm new device connections, then remove the old
pin. Restart the relay to load changed CA and pin configuration. A failed
TLS or pin check closes the request before the relay serves HTTP.

`viewer_certificate_format` selects the input representation.

- `"rfc9440"` accepts [RFC 9440](https://www.rfc-editor.org/rfc/rfc9440.html)
  structured-field byte sequences.
- `"cloudfront"` accepts those byte sequences and [CloudFront's](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/mtls-validation-modes.html) `%2B`, `%2F`
  and `%3D` escapes inside base64 data.

The leaf uses `Client-Cert`. An optional ordered chain uses
`Client-Cert-Chain`, as a comma-separated list or repeated field values. The
relay caps the chain at four certificates, all encoded certificate headers at
32 KiB, and aggregate decoded DER at 16 KiB. Duplicate certificates,
ambiguous leaf fields, malformed structured fields, unsupported escapes and
invalid chains are refused with a static 403. Intermediates must match the
verified path in leaf-to-root order. The chain may end with the selected
device trust anchor. The relay rechecks the final hop certificate's validity
for each request on a pooled connection. It removes the evidence headers
before routing and excludes their values from diagnostics.

This is a separate ingress profile from `[cloudfront]`. Do not configure both
profiles, `[embedded]`, or `device_masque` on the same relay. It requires a
dedicated relay-owned device listener serving HTTP/1.1 WebSockets. The
consumer listener and private HTTP/3 peer listener keep their own trust
settings. With no `[protected_proxy]`, direct device mTLS and embedded
key-proof defaults are unchanged.

## Require proof at both the edge and relay

For deployments with ML-DSA-65 device and server identities, the relay can
require the exit to sign a fresh challenge after every upgrade. Add the
following line inside the relay's existing `[protected_proxy]` table.

```toml
key_proof_relay_hostnames = ["relay.example.test"]
```

Use one to sixteen public hostnames without ports. These are the names
the exit dials. They come from operator configuration. The relay never
derives them from an HTTP host header.

On the exit, set the matching WebSocket mode.

```toml
[connection]
transport = "websocket"
device_auth = "mtls-and-key-proof"
```

The exit pins a single credential snapshot for both proofs. The gateways
must preserve the WebSocket subprotocol and subsequent challenge frames.
The relay matches the proof's verified identity, public key, serial number
and validity window to this request's viewer identity before acknowledging
the proof or consuming a data ticket. A missing proof, a different key for
the same device ID, or a replacement socket offering only mTLS is refused.
Omitting the relay setting keeps viewer-only admission. This option does
not enable the classical CloudFront credential exception.

## Local acceptance

The fixture uses synthetic certificates, loopback TLS proxies, a real Rust
exit client, the relay's Redis catalog and synthetic echo data. It does not need a
CloudFront distribution or other private CDN account. Point it at a disposable
Redis instance, then run:

```sh
tunnel-relay check-serve-config --config examples/protected-proxy-relay.toml
TEST_REDIS_URL=redis://127.0.0.1:6379/15 cargo run --locked -p tunnel-test-harness -- verify-protected-proxy
```

The gate covers both header formats, header replacement, missing/malformed,
expired and unregistered viewer credentials, catalog revocation, an untrusted
or unpinned final hop, direct-origin refusal, real echo, a data rotation and a
gateway cut followed by exit reconnect. The stock client supervisor must
establish a new session and echo a new call over a fresh consumer stream.
An interrupted operation is never replayed as proof of recovery.
The gate also exercises the optional dual proof across rotation and refuses a
different credential for the same device. A further run combines both proofs
with a [gateway credential callback](gateway-credentials.md). The edge requires
a fresh value for control, data and the replacement. It strips that value,
preserves the data ticket and forwards the actual viewer certificate. The
second hop rejects any leaked gateway credential. The original consumer stream
must still echo after rotation.
