# AWS support brief for post-quantum TLS

Reviewed 16 December 2026 UTC. Workload in us-east-1. This brief can be shared with AWS without account identifiers, distribution names, certificate material or application data.

**Request for AWS.** We run long-lived, mutually authenticated WebSockets through a CloudFront distribution in viewer passthrough mode, with a second, authenticated connection from CloudFront to a custom origin. We want to require TLS 1.3 with `X25519MLKEM768` on both legs, and `ML-DSA-65` for certificate keys, chain signatures and TLS proof of possession. We also need the hybrid exchange on ElastiCache for Valkey. Which service configurations support these requirements, which features are planned, and how can we audit the negotiated group on each leg?

Hybrid key exchange protects session keys. Certificate signatures authenticate identities. A successful TLS 1.3 connection or an AES cipher name alone establishes neither property.

## Findings and requests for the service teams

| Boundary | Evidence | What we need from AWS |
| --- | --- | --- |
| Exit node → CloudFront, key exchange | **Measured on our distribution.** OpenSSL 4.1.0 negotiated TLS 1.3, `X25519MLKEM768` and `TLS_AES_128_GCM_SHA256`. The distribution uses the default CloudFront hostname, viewer mTLS passthrough and HTTP/1.1 WebSocket upgrades. | Provide a distribution policy that requires hybrid key exchange with viewer mTLS. Can we filter on it before completing the handshake? [Viewer TLS capabilities](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/secure-connections-supported-viewer-protocols-ciphers.html) |
| Exit node → CloudFront, client identity | **Measured.** The TLS 1.3 `CertificateRequest` offered RSA and ECDSA schemes only. It omitted `mldsa65` (`0x0905`). The exit node therefore cannot prove possession of an ML-DSA-65 client key at this edge. Passthrough forwards a certificate after the viewer handshake. It still depends on the signature schemes the edge requests. | Accept ML-DSA-65 viewer certificates and signatures in passthrough and verify modes. Document maximum DER chain sizes and encoded forwarding header limits. Confirm the origin can retrieve the complete leaf and chain without truncation. [Viewer mTLS](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/mtls-authentication.html) |
| CloudFront → viewer, server identity | **Measured and documented.** The CloudFront server presented an RSA-2048 leaf and RSA-PSS/SHA-256 TLS signature. The CloudFront certificate requirements list RSA and ECDSA. | Offer a post-quantum server chain for CloudFront hostnames and alternate domains, including ACM issuance/import and compatible-client selection. [CloudFront certificate requirements](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/cnames-and-https-requirements.html) |
| CloudFront → relay, origin mTLS client identity | **Documented limitation.** Origin client certificates require RSA-2048 or ECDSA P-256 in ACM. This is a different client identity from the exit-node certificate carried in `Client-Cert`. | Support ACM import, association, rotation and use of ML-DSA-65 client keys and certificates with the client-auth EKU for custom origins. [Origin certificate management](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/origin-certificate-management-certificate-manager.html) |
| CloudFront → relay, origin server authentication and key exchange | **Separate negotiation.** AWS lists classical origin curves and RSA/ECDSA certificates. The origin protocol API lists values through `TLSv1.2`. Our template sets that value and the relay accepts only TLS 1.3. The configuration value does not prove a TLS 1.2 handshake. The public viewer measurement gives no evidence of the origin group. | Confirm the origin hybrid rollout and the meaning of the API setting. Add explicit TLS 1.3-only and hybrid-only configuration, origin-side ML-DSA-65 validation, and origin handshake telemetry. [Origin capabilities](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/secure-connections-supported-ciphers-cloudfront-to-origin.html) and [OriginSslProtocols API](https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_OriginSslProtocols.html) |
| Relay → ElastiCache for Valkey | **Documented limitation, no managed cache deployed for this test.** AWS states that hybrid post-quantum exchange and mTLS are unsupported. A TLS-enabled cluster with server verification and ACL authentication can still use classical exchange. | Add `X25519MLKEM768` for client and node-to-node TLS, expose the negotiated group, and clarify plans for ML-DSA server chains and optional client mTLS. [ElastiCache encryption in transit](https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/in-transit-encryption.html) |

AWS Private CA's [IssueCertificate API](https://docs.aws.amazon.com/privateca/latest/APIReference/API_IssueCertificate.html) lists `ML_DSA_65`. CA issuance alone does not establish support at a TLS terminator or in an ACM association. No Private CA is required for this demo.

## Other connections to account for

These are application, runtime or outside-provider considerations. They should be tracked separately from the AWS requests.

* **Public web front ends.** Before the upgrade, our public docs site negotiated the hybrid group with an RSA certificate. The phone UI on port 443 and consumer API on port 8443 on our own EC2 host each accepted TLS 1.3 with X25519 and an ECDSA P-256 leaf but rejected a hybrid-only offer. The process on the host terminates these connections. The phone server used Node 18.19.1 linked to the host's OpenSSL 3.0.13. EC2 does not choose their TLS algorithms.
* **Public roots and third parties.** Browser support, the issuing public CA, HTTPS JWKS providers, upstream HTTPS services and any embedded TLS terminator each determine their own signatures and supported groups. A post-quantum tunnel cannot upgrade those separate handshakes. Browser-visible certificates still need a chain trusted by those clients.
* **Local demo dependencies.** The demo uses its own TLS Redis, separate from ElastiCache. Before the upgrade the host ran Redis 7.0.15 linked to OpenSSL 3.0.13 with an EC server certificate. The same Ubuntu 24.04 Arm package passed a [disposable compatibility test](../deploy/aws/verify-redis-tls.py) with a private OpenSSL 3.5.10 build, an ML-DSA-65 CA and both client and server leaves. The test required TLS 1.3 with `X25519MLKEM768` and verified refusal of a missing client certificate and classical-only exchange. This is a runtime choice under the EC2 operator’s control. Our separate local Valkey 8.1.13 checks exercised TLS 1.2 alone and TLS 1.2/1.3 enabled, including ACLs, certificate verification and restart recovery. They do not establish hybrid support in the managed service. The two Envoy listeners, the authorization service and synthetic backends use plain HTTP on loopback. No TLS exchange takes place on those HTTP legs. Use verified TLS with separately provisioned identities when moving services onto different hosts.
* **Hardware and application signatures.** Existing Secure Enclave and TPM P-256 implementations are classical. A hardware-only policy must fail if the requested algorithm is unavailable. OIDC tokens and catalog approvals use their own signing algorithms. Changing certificate issuance does not change their signatures.

* **Other test environments.** The Fly rehearsal uses a separately pinned Redis 8.4.0 Alpine image. Its OpenSSL 3.5.5 accepted an ML-DSA-65 server leaf and returned a verified TLS 1.3 PONG in a disposable container. Older SDK, browser, Python, curl, third-party proxy and managed-cache compatibility tests can still use classical consumer or cache certificates. Those fixtures do not change the direct exit-node or relay-peer requirement.
* **Local application traffic.** The demo’s Envoy listeners, authorization service and synthetic backends use HTTP over loopback. There is no TLS handshake to assess on those hops. Across machines, configure and validate a separate protected connection for each hop. The authorization example exchanges application tokens and does not issue certificates.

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
