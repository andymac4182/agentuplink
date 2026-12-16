# Device enrollment and certificate renewal

**Today an operator approves the first device.** A certificate signing request (CSR)
proves that its creator could sign with a key. It doesn't tell the operator who
owns the machine, which tenant it belongs to, or which services it may expose.
A trusted issuer signs the device certificate. The relay admits only a device
whose issued identity also has an active catalog registration.

## First connection today

1. An operator authenticates the owner through a separate trusted channel,
   assigns a fresh device UUID in that tenant and supplies the relay URL and
   server trust bundle. Verify that trust bundle independently. Use a different
   ID for every member of an [active-active group](http-proxy.md#active-active-client-groups).
2. The device runs `tunnel-client credentials create --config client.toml --csr-out device.csr`.
   It keeps the private key locally and sends just the CSR to the operator.
3. The operator checks the CSR signature and compares the SHA-256 fingerprint
   of its public key against the fingerprint displayed locally by the intended
   device over the separate channel. The operator confirms the owner and
   device ID against inventory. Reject an unexpected request even if it has a
   valid signature. For a PEM CSR the local checks are

   ```sh
   set -o pipefail
   openssl req -in device.csr -verify -noout
   openssl req -in device.csr -pubkey -noout |
     openssl pkey -pubin -outform DER |
     openssl dgst -sha256
   ```

4. The device CA issues a non-CA X.509 v3 leaf for TLS client authentication,
   with the approved URI SAN `urn:agent-tunnel:device:<device-uuid>`. Build
   the subject and role from the approved inventory. Never copy arbitrary CSR
   extensions. Compare the issued leaf's public key to the approved one.
   The CA signing key stays with the issuer. Neither the CA nor the relay
   needs the device private key.
5. The operator registers that public certificate under the approved tenant,
   owner and device with `add-device`, then configures each service and grant
   with `add-service` and `set-grant`. Use `provision-catalog` for a new
   namespace. Follow the [operator guide](operator.md) for dry runs, record
   formats and recovery after an uncertain write. Deliver the chain and
   verified server roots to the [device](join-relay.md) for import.
6. The client authenticates both tunnel sockets. The relay checks the chain,
   device role, validity, exact public-key registration and device identity.
   A unique catalog mapping for the public key prevents registering the same
   key under another device in the deployment. Ownership fencing controls
   which session can serve a device. The consumer still needs a valid token
   and an exact service grant.

With [CloudFront passthrough](cloudfront.md), CloudFront terminates viewer
TLS and passes the client certificate to a separately authenticated origin
connection. The relay accepts this evidence only from the pinned origin client
and validates the device chain and registration itself.
[AWS describes the validation modes](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/mtls-validation-modes.html).
Keep the device issuer, peer trust, origin identity and public web certificates
separate. The phone tester's code authorizes a brief test session only. It
cannot issue certificates, enroll clients, or grant services.

## Guided demo enrollment

The [AWS walkthrough](../deploy/aws/README.md#try-the-guided-demo) adds a
separate admin session on the phone site. A random operator password
authenticates a 15-minute session. The normal phone test and the QR code
confer no enrollment rights. Keep the password on the operator side.

1. The admin reserves a random device UUID for the configured tenant,
   test user and HTTP service. Group membership is established when the
   invitation is created. The server stores a digest of a single-use
   code with a ten-minute deadline. The enrolling user needs only this
   invitation, never the admin password.
2. The helper consumes the invitation over HTTPS. It generates a local
   P-256 key and submits only the signed CSR for the assigned UUID.
   Compare the full public-key fingerprint and ID independently. The
   short matching code is a prompt to check the intended computer.
3. On approval, a separate local instance of `tunnel-relay demo-enrollment`
   verifies the CSR again. The pinned public key can be registered only
   once in this demo, even across different invitations. The issuer limits
   the leaf lifetime to one hour and creates a device record and an
   equally bounded HTTP grant. The private device key never travels to it.
   Redis authorizes each actual service request. Local receipts record
   decisions and prevent duplicate issuance after a restart.
4. The client imports the certificate, connects via CloudFront and serves
   only the sample HTTP service on loopback. A short test token stays on
   the server. The admin can revoke the client and test other members.
   A failed or ambiguous issuance must be reconciled before another try.

An issued certificate is distinct from an online tunnel. If the terminal
is closed, reopen the private profile with the helper's `--resume` option
before expiry. After expiry enroll again with a fresh key. There is no
unattended hourly renewal here. Pre-provisioned hosted clients and the
operator's original test client use the separate fixed demo credentials.
This single-host password flow is for the demo. The production design
below requires stronger approval and separation of signing authority.

## A separate approval path for automated enrollment

**Proposal.** Keep the device tunnel mTLS-only. Add an HTTPS enrollment
endpoint authenticated to the device with the server's trusted TLS certificate.
Use an independent operator session with MFA and an enrollment permission
limited to the intended tenant. A public CSR submission never confers access.

| Phase | Who acts | What must hold |
| --- | --- | --- |
| Pending | Device | Generate a fresh local key. Submit the CSR, a signature over the server challenge and request context, and any required attestation. Rate-limit requests and expire them within minutes. |
| Review | Operator on a second channel | Open a trusted console independently. Compare the short matching code and key fingerprint shown on the device. Check the requested owner and hardware evidence. Choose the device ID, services and grants from inventory. |
| Approved | Enrollment service | Bind a single-use decision to the tenant, owner, device, CSR digest, key, policy, approver, nonce and expiry. Refuse changed, denied, consumed or expired requests. A QR code can identify a pending request but never authorize it. |
| Issued | Restricted issuing CA | Sign only the approved identity. Use a dedicated issuing intermediate under an offline root. Register the exact issued public identity through the normal catalog checks before opening access. |
| Collected | Device | Prove possession again to collect the chain. Match the leaf key, role and device ID locally. Connect with mTLS. A retry for the same approved transaction recovers its result without issuing another credential. |

Keep approval decisions and revocations auditable. Record identifiers, public
fingerprints, policy, expiry and outcomes. Exclude secrets, pairing codes,
raw enrollment requests and attestation payloads from logs. Reconcile uncertain
issuance or registration against the transaction ID before resuming. Bound the
number of pending records per tenant and globally. [EST](https://www.rfc-editor.org/rfc/rfc7030.html)
describes enrollment and re-enrollment over TLS.

## What one device means

Every active-active member has its own key, leaf, UUID and owner epoch. Group
membership never supplies proof of possession. Copying a public certificate alone
is harmless for authentication. Copying a software private key with its leaf
can impersonate the same device. A single live owner cannot prove which physical
machine used that key.

For higher assurance, generate a non-exportable key in a TPM or Secure Enclave
and require the issuer to verify fresh, trusted evidence bound to that key and
challenge before assigning a hardware-verified policy. A client-reported backend
name or a normal CSR cannot establish hardware provenance. Support depends on
the platform and management environment. See
[Apple Managed Device Attestation](https://support.apple.com/guide/security/sec8a37b4cb2/web)
and [Microsoft TPM key attestation](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/tpm-key-attestation).
A compromised process able to ask the hardware to sign may still use the key.
Explicitly label software enrollments and restrict their grants as appropriate.

## Renewal and revocation

**Today** follow the [operator's replacement procedure](operator.md). Generate a
fresh key and CSR with `credentials renew --csr-out`, sign externally, register
with `add-credential` during the current credential's lifetime, then install
with `credentials renew --certificate`. Each client process pins the pair it
started with. Restart one member at a time and confirm a new owner epoch,
working service and independent sibling before retiring the old credential.
Socket rotation alone never switches the pinned certificate.

**Proposed one-hour policy.** Issue 60-minute leaves at enrollment. Start renewal
at a randomized age of 35–40 minutes. Authenticate with the still-active
credential and prove possession of a fresh key. Recheck the device, tenant,
revocation state and hardware policy at commit. Allow at most one successor
and a short overlap, for example five minutes after the new pair is ready to
install. Confirm the new session and retire the predecessor early. Bound
retries by the overlap and expiry. An expired or revoked device must go back
through independent approval. Never convert a renewal into an unauthenticated
first enrollment.

Two current constraints must be addressed before unattended hourly renewal.

- The successor must expire later than its predecessor. Moving a long-lived
  demonstration credential directly to a 60-minute one usually fails that
  check. Enroll new identities or prepare a carefully timed migration.
- The default catalog admits 1,024 credential records over a device lifetime.
  At a 40-minute cadence the limit is reached in about 28 days. Implement
  bounded active history with durable retired-key fingerprints and audit
  records before sustained rollout. Never erase reuse protection to make room.

Revoke a single retired credential after a planned rotation. If a key may
have been copied or the device is lost, revoke the device and all its access,
inspect successors, then re-enroll independently. The authoritative catalog
can withdraw access before certificate expiry. Active sessions are rechecked
in batches, normally up to 64 every 500 ms. Validate revocation under load.
Use signed, freshness-checked [CRLs](https://www.rfc-editor.org/rfc/rfc5280.html)
for other relying parties that need them. A CRL cannot close an established
tunnel or replace per-request authorization.
