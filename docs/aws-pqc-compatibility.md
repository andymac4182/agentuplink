# AWS support brief for post-quantum TLS

Reviewed 16 December 2026 UTC. Workload in us-east-1. This brief can be shared with AWS without account identifiers, distribution names, certificate material or application data.

## Text for an AWS Support case

**Subject** · CloudFront viewer and origin mTLS with ML-DSA-65, plus hybrid TLS for ElastiCache for Valkey

We run long-lived WebSockets with CloudFront viewer mTLS in passthrough mode. CloudFront authenticates to our custom origin over a second TLS connection. Our exit nodes require TLS 1.3 with `X25519MLKEM768` and use ML-DSA-65 for direct deployments. The CloudFront viewer handshake selected the hybrid group, but the edge requested only RSA and ECDSA client signatures. We currently need a separate P-256 identity to connect.

1. **CloudFront and ACM** — Can the edge accept `mldsa65` for viewer proof of possession, forward an ML-DSA chain intact and use ML-DSA-65 for both server and origin client certificates? What are the rollout dates and size limits?
2. **CloudFront origin TLS** — How can we require and audit TLS 1.3 and `X25519MLKEM768` independently on both connections, including after a WebSocket reconnect? Please clarify how the `TLSv1.2` origin API setting relates to TLS 1.3 negotiation.
3. **ElastiCache for Valkey** — When will hybrid exchange, ML-DSA server certificates and client mTLS be supported? Please distinguish application-to-cache and node-to-node connections.

Hybrid key exchange protects session keys. Certificate signatures authenticate identities. A TLS version or AES cipher name alone establishes neither property.

## Findings and requests for the service teams

| Boundary | Evidence | What we need from AWS |
| --- | --- | --- |
| Exit node → CloudFront, key exchange | **Measured on our distribution.** OpenSSL 4.1.0 negotiated TLS 1.3, `X25519MLKEM768` and `TLS_AES_128_GCM_SHA256`. The distribution uses the default CloudFront hostname, viewer mTLS passthrough and HTTP/1.1 WebSocket upgrades. | Provide a distribution policy that requires hybrid key exchange with viewer mTLS. Can we filter on it before completing the handshake? [Viewer TLS capabilities](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/secure-connections-supported-viewer-protocols-ciphers.html) |
| Exit node → CloudFront, client identity | **Measured.** The TLS 1.3 `CertificateRequest` offered RSA and ECDSA schemes only. It omitted [`mldsa65` (`0x0905`)](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-signaturescheme). The exit node therefore cannot prove possession of an ML-DSA-65 client key at this edge. Passthrough forwards a certificate after the viewer handshake. It still depends on the signature schemes the edge requests. | Accept ML-DSA-65 viewer certificates and signatures in passthrough and verify modes. Document maximum DER chain sizes and encoded forwarding header limits. Confirm the origin can retrieve the complete leaf and chain without truncation. [Viewer mTLS](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/mtls-authentication.html) |
| CloudFront → viewer, server identity | **Measured and documented.** The CloudFront server presented an RSA-2048 leaf and RSA-PSS/SHA-256 TLS signature. The CloudFront certificate requirements list RSA and ECDSA. | Offer a post-quantum server chain for CloudFront hostnames and alternate domains, including ACM issuance/import and compatible-client selection. [CloudFront certificate requirements](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/cnames-and-https-requirements.html) |
| CloudFront → relay, origin mTLS client identity | **Documented limitation.** Origin client certificates require RSA-2048 or ECDSA P-256 in ACM. This is a different client identity from the exit-node certificate carried in `Client-Cert`. | Support ACM import, association, rotation and use of ML-DSA-65 client keys and certificates with the client-auth EKU for custom origins. [Origin certificate management](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/origin-certificate-management-certificate-manager.html) |
| CloudFront → relay, origin server authentication and key exchange | **Separate negotiation.** AWS lists classical origin curves and RSA/ECDSA certificates. The origin protocol API lists values through `TLSv1.2`. Our template sets that value and the relay accepts only TLS 1.3. The configuration value does not prove a TLS 1.2 handshake. The public viewer measurement gives no evidence of the origin group. | Confirm the origin hybrid rollout and the meaning of the API setting. Add explicit TLS 1.3-only and hybrid-only configuration, origin-side ML-DSA-65 validation, and origin handshake telemetry. [Origin capabilities](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/secure-connections-supported-ciphers-cloudfront-to-origin.html) and [OriginSslProtocols API](https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_OriginSslProtocols.html) |
| ACM certificate import and issuance | **Documented limitation.** ACM lists RSA and ECDSA in its [import requirements](https://docs.aws.amazon.com/acm/latest/userguide/import-certificate-prerequisites.html) and [public certificate algorithms](https://docs.aws.amazon.com/acm/latest/userguide/acm-certificate-characteristics.html). ML-DSA is absent from both lists. | Enable ML-DSA-65 for private certificate import and eligible CloudFront associations. Identify prerequisites for public certificates, including browser trust. |
| Relay → ElastiCache for Valkey | **Documented limitation, no managed cache deployed for this test.** AWS states that hybrid post-quantum exchange and mTLS are unsupported. A TLS-enabled cluster with server verification and ACL authentication can still use classical exchange. | Add `X25519MLKEM768` for client and node-to-node TLS, expose the negotiated group, and clarify plans for ML-DSA server chains and optional client mTLS. [ElastiCache encryption in transit](https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/in-transit-encryption.html) |

AWS Private CA's [IssueCertificate API](https://docs.aws.amazon.com/privateca/latest/APIReference/API_IssueCertificate.html) lists `ML_DSA_65`. CA issuance alone does not establish support at a TLS terminator or in an ACM association. No Private CA is required for this demo.

## Certificate size and transport constraints

* **Measured locally.** In three runs of our [direct PKI example](direct-pki.md) with OpenSSL 4.1.0, the ML-DSA-65 exit-node leaf was 5,682 DER bytes. One [structured-field `Client-Cert` value](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/mtls-validation-modes.html) would need 7,578 bytes with padded base64 and the two colons, before the header name or any additional escaping. The sample issuer was 5,554 DER bytes. The trust root is normally omitted from the wire. This calculation estimates the space needed, without claiming that CloudFront accepted that certificate.
* **Limits to confirm.** The [CloudFront quotas](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/cloudfront-limits.html) describe chain depth and CA-bundle limits. Please confirm the independent viewer leaf, combined chain and forwarded-header budgets for passthrough on a WebSocket upgrade. Our [relay](../crates/tunnel-relay/src/http/cloudfront.rs) limits encoded certificate values to 32 KiB. Its [chain verifier](../crates/tunnel-identity/src/tls.rs) allows at most four certificates totaling 16 KiB DER, including the leaf. A long chain can exceed our byte limit before the count limit.
* **Protocol scope.** CloudFront [does not support viewer mTLS on HTTP/3](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/enable-mtls-distributions.html). The demo uses WSS. Direct MASQUE and private relay HTTP/3 operate outside this edge. The HTTP/3 limitation is separate from the supported TLS signature schemes.

## Other connections to account for

These are application, runtime or outside-provider considerations. They should be tracked separately from the AWS requests.

* **Public web front ends.** Before the upgrade, our public docs site negotiated the hybrid group with an RSA certificate. The phone UI on port 443 and consumer API on port 8443 on our own EC2 host each accepted TLS 1.3 with X25519 and an ECDSA P-256 leaf but rejected a hybrid-only offer. The process on the host terminates these connections. The phone server used Node 18.19.1 linked to the host's OpenSSL 3.0.13. EC2 does not choose their TLS algorithms.
* **Public roots and third parties.** Browser support, the issuing public CA, HTTPS JWKS providers, upstream HTTPS services and any embedded TLS terminator each determine their own signatures and supported groups. A post-quantum tunnel cannot upgrade those separate handshakes. Browser-visible certificates still need a chain trusted by those clients.
* **Local demo dependencies.** The demo uses its own TLS Redis, separate from ElastiCache. Before the upgrade the host ran Redis 7.0.15 linked to OpenSSL 3.0.13 with an EC server certificate. The same Ubuntu 24.04 Arm package passed a [disposable compatibility test](../deploy/aws/verify-redis-tls.py) with a private OpenSSL 3.5.10 build, an ML-DSA-65 CA and both client and server leaves. The test required TLS 1.3 with `X25519MLKEM768` and verified refusal of a missing client certificate and classical-only exchange. This is a runtime choice under the EC2 operator’s control. Our separate local Valkey 8.1.13 checks exercised TLS 1.2 alone and TLS 1.2/1.3 enabled, including ACLs, certificate verification and restart recovery. They do not establish hybrid support in the managed service.
* **Hardware and application signatures.** Our Secure Enclave and TPM backends sign with P-256. The [direct software profile](device-certificate-lifecycle.md#certificate-profiles) uses ML-DSA-65. Requiring hardware for direct ML-DSA-65 currently fails closed. OIDC tokens and catalog approvals use their own signing algorithms. Changing certificate issuance does not change their signatures.
* **Other test environments.** The Fly rehearsal uses a separately pinned Redis 8.4.0 Alpine image. Its OpenSSL 3.5.5 accepted an ML-DSA-65 server leaf and returned a verified TLS 1.3 PONG in a disposable container. Older SDK, browser, Python, curl, third-party proxy and managed-cache compatibility tests can still use classical consumer or cache certificates. Those fixtures do not change the direct exit-node or relay-peer requirement.
* **Local HTTP traffic.** The demo’s Envoy listeners, authorization service and synthetic backends use HTTP over loopback. There is no TLS handshake to assess on those hops. Across machines, configure and validate a separate protected connection for each hop. The authorization example exchanges application tokens and does not issue certificates.

## What we can already measure

* **Viewer handshake.** CloudFront can forward [`CloudFront-Viewer-TLS-Details`](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/adding-cloudfront-headers.html) under an origin request policy. The `keyExchange` field identifies the viewer group. A resumed handshake may have no signature information. This field does not give the list of schemes the edge requested from the client. The demo forwards only the upgrade and certificate fields, so the independent check below is the source of the viewer observation.
* **Viewer policy.** Agent Uplink’s CloudFront profile now offers only `X25519MLKEM768` with TLS 1.3. A successful upgrade with this exit-node build confirms that group for the viewer session. The origin server can still negotiate a different group.
* **Origin handshake.** The relay records the TLS version and group after authenticating the pinned origin client. It omits certificate bytes, session material and HTTP headers. Use those values for the origin leg alone.

## How to reproduce the viewer observation

Use an operator-controlled test distribution. No application request, private key or token is necessary to observe the server's requested schemes. An incomplete client-authentication handshake is expected if a certificate is required. Preserve only the selected protocol, group, cipher, signature type and requested schemes.

```sh
openssl version
openssl s_client -connect "$EDGE:443" -servername "$EDGE" -tls1_3 \
  -verify_return_error -verify_hostname "$EDGE" -groups X25519MLKEM768 \
  -no_ticket </dev/null 2>&1 |
  grep -E '^(Requested Signature Algorithms|Peer signature type|Negotiated TLS1.3 group|New, TLSv1.3|Verification:|Verify return code:)'
```

For a successful migration, verify a complete viewer mTLS handshake with an ML-DSA-65 leaf, verify the forwarded identity at the relay and measure the origin handshake independently. Repeat after client certificate rotation and after reconnecting a replacement data WebSocket. A viewer-only check cannot certify the whole route.
