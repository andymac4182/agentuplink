# Direct ML-DSA-65 identity provisioning

This is the current direct-device and private-peer certificate profile. It is
separate from the classical CloudFront viewer-compatibility profile. Direct
WebSocket, MASQUE, and private relay H3 identities use AWS-LC, TLS 1.3,
ML-DSA-65 certificates, and the `X25519MLKEM768` hybrid key exchange. A
CloudFront credential must not be reused as a direct credential, and a direct
credential must not be installed in the CloudFront compatibility path.

The repository does not ship a certificate authority. Keep the issuer key in
an offline operator-controlled location with an owner-only ACL and a tested
backup/rotation procedure. Never put it, a device private key, or an
unredacted CSR/certificate bundle in Git, a release archive, a log, or a chat.
The device creates its private key locally; the issuer receives only the CSR.

## Bounded local walkthrough

OpenSSL 3.5 or newer is required for the ML-DSA-65 command-line provider. A
built `tunnel-exit-node` binary is also required; no Redis, relay, account, or
network endpoint is used. From the repository root, run:

```bash
./scripts/direct-pki-walkthrough.sh \
  --client-bin ./target/debug/tunnel-exit-node
```

The binary defaults to `target/debug/tunnel-exit-node`, or can be selected with
`TUNNEL_EXIT_NODE_BIN`. The script checks the OpenSSL version and algorithm,
creates a `0700` temporary directory under `TMPDIR` (or `/tmp`) with `umask
077`, and removes it on every exit path. It never prints key, CSR, or
certificate bytes. Its single success line means that it generated and
verified all three leaf profiles, ran OpenSSL chain/purpose checks, used the
real `credentials create` and `credentials import` commands, and ran local
`doctor`; it does not claim catalog enrollment or a live socket acceptance.

The synthetic run deliberately covers:

| Material | Required identity and usage | What the walkthrough checks |
| --- | --- | --- |
| Direct device-listener server | DNS SAN `relay.direct-pki.test`; `serverAuth` | ML-DSA-65 public key and issuer signature, chain, and `sslserver` purpose |
| Private relay peer | URI SAN `urn:agent-tunnel:peer:relay-direct-pki`, plus a name used by private H3; `clientAuth,serverAuth` | ML-DSA-65 chain, exact peer role marker, and both TLS purposes |
| Exit-node device | URI SAN `urn:agent-tunnel:device:<device UUID>`; `clientAuth` | ML-DSA-65 CSR/key, issuer signature, UUID role, key match, validity, and atomic CLI import |

The server and peer keys/CSRs in this drill are created by OpenSSL. The device
key and CSR are created by the existing exit-node CLI, so the drill also
exercises the production key policy rather than substituting an OpenSSL key
for the device key. The script's issuer is an ML-DSA-65 root used only for the
temporary run; production deployments normally use separate CA/trust bundles
for the device listener, the relay server certificate, and private peers.

## Certificate profile enforced by the code

The role URI is an identity label, not a trust decision. The relay still
authorizes the certificate's SPKI and role against Redis catalog records (or
the configured private-peer membership), and the TLS verifier checks the
issuer, validity, key usage, and chain.

* A device certificate has exactly one
  `urn:agent-tunnel:device:<id>` URI SAN. `credentials import` and the relay
  compare `<id>` to the configured/catalog UUID; use the canonical device UUID
  in the profile. A `peer` URI, a missing role URI, or a different UUID is
  refused.
* A private peer certificate has exactly one
  `urn:agent-tunnel:peer:<node-id>` URI SAN. The peer identity loader requires
  that role, verifies the chain against `cluster.peer_tls_client_ca`, and
  checks that a replacement keeps the node ID and approved DNS/IP server
  names. Give the certificate both `clientAuth` and `serverAuth`, because the
  same identity dials and accepts private H3.
* A direct device-listener certificate is a TLS server certificate. Its DNS or
  IP SAN must cover the host in the device's `wss://` URL; use `serverAuth` and
  keep the private key with the relay. It does not need a device role URI.
* Every certificate in a direct chain, including the issuer certificate, must
  have ML-DSA-65 for both its public-key and certificate-signature algorithms.
  The direct loaders reject a classical chain before a socket is opened. The
  direct provider restricts the handshake to TLS 1.3 and
  `X25519MLKEM768`.

The corresponding runtime paths are `device_tls_cert_chain` and
`device_tls_private_key` for the relay listener, `device_tls_client_ca` for
device-client authentication, and `cluster.peer_tls_*` for private relay
identities. The device trusts the relay with its imported `server_ca` bundle.
Do not use the device issuer as a general-purpose trust root unless that is an
intentional, documented deployment decision.

## Issuance and installation lifecycle

1. Create the device profile with the catalog UUID and run
   `tunnel-exit-node credentials create --config PROFILE --csr-out DEVICE.csr`.
   The CLI generates the ML-DSA-65 private key locally, creates the owner-only
   credential directory and key file, and refuses to overwrite an existing
   pending key or CSR.
2. Transfer only the CSR to the issuer. Inspect the request out of band,
   check the expected device UUID with the enrollment record, and sign it as a
   v3 certificate with `basicConstraints=CA:FALSE`, critical digital-signature
   key usage, `clientAuth`, and the exact device URI SAN. Keep the issuer key
   off relay and desktop hosts. Return the leaf and any required issuer chain;
   never return or copy the device private key.
3. Import the signed chain and the CA bundle that authenticates the relay's
   server certificate:

   ```text
   tunnel-exit-node credentials import --config PROFILE \
     --certificate DEVICE-CERT-CHAIN.pem --server-ca RELAY-SERVER-CA.pem
   ```

   Import verifies the pending key/certificate SPKI match, direct algorithm
   policy, v3/validity, UUID role, and non-empty trust bundle before atomically
   installing the certificate and server CA. Run `tunnel-exit-node doctor`
   locally afterward. A successful local import does not enroll the device;
   the operator must still publish the matching device/credential/service/grant
   records with the Redis-backed provisioning flow described in
   [operator.md](operator.md#23-tenant-scoped-authorization-and-the-first-incarnation).
4. For renewal, run
   `tunnel-exit-node credentials renew --config PROFILE --csr-out SUCCESSOR.csr`.
   This creates a new pending ML-DSA-65 key and CSR beside the current pair.
   Have the issuer sign the successor with the same device UUID and a later
   expiry, reconcile it with `add-credential` and its bounded overlap, then
   install it with `credentials renew --certificate SUCCESSOR.pem` (or the
   equivalent import flow). Restart `connect` so a new session epoch presents
   the successor. Keep the predecessor catalog record until its planned
   overlap ends; do not silently replace it in Redis.

Relay listener and peer identities follow the same offline issuance rule, but
their private keys are installed on the relay hosts named by the serving and
cluster configuration. A peer certificate is accepted only when its peer CA,
role/node ID, key, and approved server-name coverage all match the current
node. Certificate rotation does not change the node ID or broaden the private
endpoint policy.

## CloudFront is a separate exception

CloudFront viewer mTLS passthrough is an explicit classical compatibility
profile. Its viewer certificate is validated from the forwarded RFC 9440
headers at the relay edge and its origin/client identity is pinned according
to the CloudFront configuration. It is not a fallback for direct mTLS, does
not use the direct `X25519MLKEM768` profile, and must not share the direct
device or peer CA. See [cloudfront.md](cloudfront.md) for that boundary and
use the CloudFront-specific credential creation path when it is explicitly
configured.
