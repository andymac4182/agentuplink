# Join an existing relay (testers)

**Invited to see the AWS demo?** Open the [live tester](https://demo.agentuplink.dev/)
and choose **Try the hosted exit nodes**. You can try the HTTP proxy without
installing anything. To enroll your own exit node behind CloudFront, follow
the [invitation steps](https://demo.agentuplink.dev/enroll).

The direct echo setup below requires a matching operator-managed relay.
Current direct builds use [ML-DSA-65 certificates](direct-pki.md).
Check the deployment profile and release with your operator first.

Status: written for task row M6-C103 on 2026-09-25 against `origin/main` at
`f9f7abf`. Every command was checked against the published pre-release
`v0.1.0-main.36116938623.f9f7abfc5946` (`aarch64-apple-darwin`): its archive
layout, its `--help`, and a local rehearsal of sections 1 to 4 with a
throwaway CA standing in for the operator. Sections 5 and 6 (connect and echo)
match the live relay smoke check of 2026-09-25 (M6-C103). This page is **not**
executed by the docs check that runs [operator.md](operator.md).

This page assumes your operator **already runs a direct echo relay**.
Install the exit node on a Linux or macOS desktop or server, request
a certificate and connect it. Then call the synthetic echo service
through the relay. For the separate CloudFront HTTP service, use the
[AWS operator guide](aws-http-production.md).

Windows can run `tunnel-exit-node` but cannot create or import device credentials
in this alpha, so this page needs Linux or macOS.

## 0. What you exchange with the operator

| When | From | What |
| --- | --- | --- |
| Before you start | Operator | The **exit-node URL**, for example `wss://relay.example.test:9443/v1/tunnel/control`, and the **caller URL**, for example `https://relay.example.test:8443` |
| Before you start | Operator | The **relay CA certificate** (`relay-ca.pem`). The relay uses a private CA, so nothing connects without it |
| Before you start | Operator | Your **device UUID** and your echo **service UUID** |
| Before you start | Operator | The **release tag** to install. Device and relay should run the same version |
| Section 3 | You | Your certificate signing request, `device.csr`. **Never send the private key** |
| Section 4 | Operator | Your signed **device certificate** (`device-cert.pem`) after the operator registers your user, exit node, service and grant in the [catalog](operator.md) |
| Section 6 | Operator | A way to get a **consumer token**: a short-lived token, or access to their identity issuer. It must carry your user's `sub` and `echo:invoke` in `scope` |

All of these are placeholders below: `<device UUID>`, `<service UUID>`,
`<relay host>`. None of them is secret except the token. The private key never
leaves your computer.

## 1. Download and verify a release

Current GitHub prereleases cover `aarch64-apple-darwin`,
`x86_64-apple-darwin`, `aarch64-unknown-linux-gnu`, `x86_64-unknown-linux-gnu`
and `x86_64-pc-windows-msvc`. Earlier builds may lack ARM Linux.
Download the tag your operator names. List available builds with
`gh release list -R andymac4182/agentuplink`.
On an Apple silicon Mac:

```text
mkdir -p ~/agentuplink && cd ~/agentuplink
gh release download <tag> -R andymac4182/agentuplink -p '*aarch64-apple-darwin*'
shasum -a 256 -c agentuplink-*.tar.gz.sha256
```

On Linux choose `-p '*x86_64-unknown-linux-gnu*'` for x86-64 or
`-p '*aarch64-unknown-linux-gnu*'` for ARM64. Use `sha256sum -c`. Expect
`agentuplink-<tag>-<target>.tar.gz: OK`. You can also download both files from
the releases page, `https://github.com/andymac4182/agentuplink/releases`, or
through the [downloads page](https://agentuplink.dev/docs/downloads).

**The checksum proves the download is intact, not who built it.** The
`.sha256` file comes from the same release page as the archive, so anyone who
could replace one could replace both.

**The build attestation says where it was built.** Releases built after the
release-hardening change (M6-C114) carry a GitHub build-provenance attestation
for every archive and every `.sha256` file. Check the archive with the GitHub
CLI, using exactly this command; each flag narrows what passes:

```text
gh attestation verify agentuplink-*.tar.gz -R andymac4182/agentuplink --signer-workflow andymac4182/agentuplink/.github/workflows/release.yml --source-ref refs/heads/main
```

A pass means GitHub's Sigstore-backed signing service recorded that a file with
exactly this SHA-256 was produced by a run of the release workflow
(`release.yml`) in `andymac4182/agentuplink`, running on `main`. The commit the
output names is **main's tip when the release ran**. This can be later than the
commit the archive was built from, because the release starts after CI finishes
on main. The source identity is `sourceSha` in the archive's `release.json`,
not the attested commit.

It does **not** mean the source was reviewed or is safe. It is not code signing,
which the archive's `README.txt` speaks of. Anyone with write access
to the repository's workflows can produce an attestation. Older releases have no
attestation, and the command fails with `HTTP 404` for them; for those, the
checksum is the only check.

The archive has **no top-level folder**; it unpacks `LICENSE`, `README.txt`,
`bin/`, `examples/`, `notices/` and `release.json` into the current directory
(archives built after M6-C50 also carry `docs/`). Unpack it into an empty
directory:

```text
mkdir release && tar -xzf agentuplink-*.tar.gz -C release && cd release
cat release.json
```

`release.json` names the `version`, the `sourceSha` it was built from, the CI
run and the `target`. `notices/` holds the third-party licence texts.
Archives built after M6-C102 carry every example the shipped documents name
(the Windows archive carries the client profile only). Older archives hold only
`m1-client.toml` and `m1-relay.toml`; for those, every other example is in the
repository at `sourceSha`:
`https://github.com/andymac4182/agentuplink/tree/<sourceSha>/examples`.
Newer archives' `README.txt` says to start with `docs/operator.md`. That guide
is for running a relay; as a tester joining one, ignore that pointer and follow
this page, which those archives also carry as `docs/join-relay.md`.

**On macOS**, check your organization's application policy before
installation. The archive's `README.txt` says whether its programs are signed and
notarized by Apple; without that, macOS stops a copy that a browser downloaded.
If macOS blocks a binary, use an approved distribution from your operator.
See [Apple's guide to opening apps safely](https://support.apple.com/en-us/102445).

Keep the binaries in `bin/` together. `tunnel-exit-node` looks for
`tunnel-deadman` beside itself. Put `bin/` on your `PATH`, in each terminal you
use below:

```text
export PATH="$PWD/bin:$PATH"
tunnel-exit-node --version
```

This prints `tunnel-exit-node 0.1.0`. The heading of `tunnel-exit-node --help` in
releases up to `f9f7abf` still reads "Agent Tunnel M1 connector" and calls
rotation and resume future work; that text is stale, and the client rotates its
data socket and reconnects by itself. In releases built after the D6 fix,
`--help` after any subcommand (for example `tunnel-exit-node connect --help`)
prints the usage and exits `0`; older releases print it and exit `2`, so use
`tunnel-exit-node --help` there.

## 2. Write the device profile

Keep the profile, key and certificates in their own owner-only directory,
outside any repository. Start from the example profile and put the relay CA the
operator sent beside it:

```text
mkdir -m 700 ~/agentuplink-device
cp examples/m1-client.toml ~/agentuplink-device/client.toml
cp /path/to/relay-ca.pem ~/agentuplink-device/relay-ca.pem
```

Edit `~/agentuplink-device/client.toml` and change **three values**, leaving
the rest of the example (credential paths, limits and rotation) as it is:

```toml
device_id = "<device UUID>"
relay_url = "wss://<relay host>:9443/v1/tunnel/control"

[exports."<service UUID>"]
type = "echo"
device_canary = "my-device"
```

`device_id` and the export's table name must be exactly the UUIDs the operator
gave you, or the relay refuses the device or every call. `device_canary` is
any short string; the echo returns it in front of your payload. Then:

```text
tunnel-exit-node config check --config ~/agentuplink-device/client.toml
```

Expect `Runtime client configuration is valid.`

## 3. Create your key and certificate request

```text
tunnel-exit-node credentials create --config ~/agentuplink-device/client.toml --csr-out device.csr
```

Paths in a profile, and paths given to `credentials`, resolve from the
profile's own directory. Expect `Created local credential request at
.../agentuplink-device/device.csr and private key at
.../agentuplink-device/credentials/device-key.pem.` The key is written
owner-only (`0600`) and the command never overwrites one. **Send the operator
`device.csr` only.** Keep `credentials/device-key.pem` on this computer.

## 4. Import your signed certificate

Save the certificate the operator sends back as
`~/agentuplink-device/device-cert.pem`, then:

```text
tunnel-exit-node credentials import --config ~/agentuplink-device/client.toml --certificate device-cert.pem --server-ca relay-ca.pem
tunnel-exit-node doctor --config ~/agentuplink-device/client.toml
```

Check the imported certificate counts. On a healthy profile, `doctor`
confirms the key match, file permissions and expiry. It also reports the
state of the local supervisor socket, which may be absent before the
first connection. Add `--json` for details. This local check never contacts
the relay.

`credentials import` refuses a certificate that is X.509 v1, has no device-role
URI SAN, names another device, or does not match your key, and says which.
Each one needs the operator to sign again ([operator.md section
2.1](operator.md#21-device-credentials)).

## 5. Connect

```text
tunnel-exit-node connect --config ~/agentuplink-device/client.toml --json
```

It runs in the foreground. Within about a second it prints a line with
`"state":"ready"` and then a `connect-status` line with `"phase":"active"`.
Leave it running. Every 300 seconds it replaces its data socket, and the log
shows `preparing`, `quiescing`, `draining`, `retiring` and `active`. If the
network drops it reconnects by itself, with backoff that grows after repeated
drops (up to 60 seconds between attempts); `--no-reconnect` makes it exit on
the first failure instead. Ctrl-C stops it in an orderly way and it exits `0`.

The device dials out on TCP port 9443, so the network must allow that
outbound. When `connect` exits, its status says why
([runtime.md](runtime.md#client-exit-codes)):

| Exit | Code | What to do |
| --- | --- | --- |
| `7` | `OWNER_BUSY` | Another `connect` for this device is still running, here or on another computer. Stop it (`pgrep -fl "tunnel-exit-node connect"`) and run again. After a relay crash the old session holds the device for up to 30 seconds |
| `3` | `CREDENTIAL_ERROR` | The relay refused this device's identity. Check `device_id` and the export UUID with the operator; they must match the catalog |
| `4` | `TRANSPORT_ERROR` | With `--no-reconnect`: the relay was unreachable or the session was lost. Check the URL, port 9443 and `relay-ca.pem` |
| `1` | `PROTOCOL_ERROR` | Check the relay and exit-node versions and send the operator the error code. Reconcile any interrupted operation before retrying it |

## 6. Call the echo

Use Bash and a curl build linked to OpenSSL 3.5 or newer with hybrid TLS
support. Set `CALLER_URL`, `DEVICE_ID` and `SERVICE_ID` to the public values
your operator gave you. Verify the hostname before pasting the token at
the hidden prompt. The header travels through standard input.

```bash
(
  set +x
  set -euo pipefail
  : "${CALLER_URL:?set the HTTPS origin}" "${DEVICE_ID:?set the exit UUID}" "${SERVICE_ID:?set the service UUID}"
  read -rs -p 'Short-lived caller token > ' TOKEN
  printf '\n'
  printf 'Authorization: Bearer %s\n' "$TOKEN" |
    curl -q --proto '=https' --tlsv1.3 --curves X25519MLKEM768 \
      --cacert ~/agentuplink-device/relay-ca.pem --max-time 30 \
      -H @- --data-binary hello \
      "${CALLER_URL%/}/v1/devices/$DEVICE_ID/services/$SERVICE_ID/echo"
)
```

A working tunnel answers `200` with the device canary followed by the payload:
`my-devicehello`. Add `-w ' http=%{http_code}\n'` to see the status.
Use the table to interpret other answers.

| Status and code | Meaning |
| --- | --- |
| `503` `DEVICE_OFFLINE`, `"execution":"not_dispatched"` | The device is not connected. Start `connect` (section 5) |
| `401` | No token, or a token the relay did not accept: expired, wrong issuer, audience or key, or a `sub` with no catalog user |
| `403` | A valid token without `echo:invoke` in its `scope` (M6-C53). A relay built before M6-C53 answers `401` for this too; `main-77bfd28`, which served `agentuplink-relay.fly.dev` on 2026-09-25, is one |
| `404` `SERVICE_NOT_FOUND` | Wrong service UUID, or no grant for your user |
| `503` `RESOURCE_EXHAUSTED`, `"execution":"not_dispatched"` | Seen for about half a second at a data-socket rotation, every 300 seconds. The request never ran; repeat it (M6-C103) |
| `503` `DEVICE_REJECTED`, `"execution":"not_dispatched"` | The device refused the request (for example its connector does not allow this service). It never ran. An `http-forward/1` request gets this body; an echo stream or filesystem WebSocket closes 1011 with reason `DEVICE_REJECTED`, and one refused for the device's capacity closes 1013 with reason `RESOURCE_EXHAUSTED` (M6-C215, also through another relay, M6-C213) |
| `503` `PEER_UNAVAILABLE`, `"execution":"not_dispatched"` | The relay that owns your device is not ready, or lost the device while checking your request (M6-C214). It never ran; repeat it after `retry_after_ms` |
| `503` `REVERSE_CHANNEL_INTERRUPTED`, `"execution":"unknown"` | The connection broke with the request in flight, so it may or may not have run. Repeating an echo is harmless; for any service with side effects, check before repeating |
| `503` `REVERSE_CHANNEL_INTERRUPTED`, `"execution":"not_dispatched"` | The wait ended (the operation timeout, or the device session ended) before the relay sent the request to the device, so it did not run; repeat it (M6-C205) |
| `503` `ROTATION_FREEZE`, `"execution":"not_dispatched"` | A data-socket rotation outlasted the relay's short admission hold, or the device refused the request because the rotation stopped its admission. The request never ran; repeat it after `retry_after_ms` (M3-15, M6-C204; a stream refused this way after its upgrade: an `http-forward/1` request gets this body, an echo stream or filesystem WebSocket closes 1013 with reason `ROTATION_FREEZE`, M6-C210) |
| curl error `60` | `--cacert` is missing or names the wrong CA |

## 7. When you are done

Stop `connect` with Ctrl-C and ask the operator to revoke your device. A
revoked device cannot be reactivated; a later test needs a new device UUID and
key. Delete `~/agentuplink-device` to remove the private key.
