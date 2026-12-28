# Operator guide (private alpha)

For the optional single-host HTTP demo, see the
[guided enrollment procedure](device-certificate-lifecycle.md#guided-demo-enrollment)
before issuing or revoking a demo certificate. Phone pairing and admin
approval grant different permissions.

Historical evidence header: this guide was written for task row M6-02 on
2026-09-23 against `origin/main` at
`dd12b1c`; section 2.3 (catalog provisioning and first incarnation activation)
added for task row M6-C21 on 2026-09-23 against `0da55ac`; sections 3.1 and
4 (reconnect, service units, upgrade) revised for M6-C23 on 2026-09-23
against `da2a24d`; section 2.3 extended to MCP, ACP and filesystem services for
M6-C57 on 2026-09-23 against `721ed2a`; section 2.5 (day-2 catalog changes)
added for M6-C31 on 2026-09-24 against `6091f4c` and merged forward to
`8f486bf`. The current checkout is pinned to Rust 1.100.1; the dated rows and
run identifiers below are historical evidence, not current hosted verification.
This is the guide
an outside tester follows to **run a relay**. A tester who only connects a
computer to a relay someone else runs follows
[Join an existing relay](join-relay.md) instead (M6-C103). This guide covers what to download and verify, device
credentials, catalog provisioning, relay configuration, readiness, and the
diagnostics the binaries have today. **Where the alpha cannot do something,
this guide says "not supported in this alpha" and names the task row, instead of
describing a procedure the code does not have.**

For first enrollment, see [device approval and certificate renewal](device-certificate-lifecycle.md).
For two independent devices serving the same HTTP endpoint, see
[active-active groups](http-proxy.md#active-active-client-groups).

> **Same-device credential replacement (M6-C56).** The earlier limitation was
> deferred by owner decision on 2026-09-25; it is superseded by the operator
> `tunnel-relay add-credential` flow. This is not self-service enrollment.
> Keep the current credential, device, service and grant inventory while the
> issuer prepares a fresh key and certificate:
>
> 1. On the device, use `tunnel-exit-node credentials renew --config PATH --csr-out successor.csr`.
>    Send only the CSR to a trusted issuer. Request an X.509 v3 client
>    certificate with the same device UUID role SAN. Leave the pair pending.
>    The public key must be new and the certificate's expiry must extend the
>    predecessor credential's catalog expiry. For an embedded relay, use
>    [PEM credentials and where they come from](../docs/embedding-guide.md#63-pem-credentials-and-where-they-come-from).
> 2. Reconcile the current tenant, device, owner membership, predecessor
>    credential ID, services and grants against the operator inventory. Write
>    a `[credential]` records document with `tenant`, `device`, `owner`,
>    `previous_credential`, a fresh `id`, `certificate` and `overlap_until`.
>    `overlap_until` must be in the future, no more than 24 hours ahead, and no
>    later than either certificate expiry. Save the new ID before dispatch. Run
>    `tunnel-relay add-credential --config PATH --records PATH --dry-run` first;
>    it validates the chain, client usage, device SAN, identifiers and overlap
>    without contacting Redis. It uses the local clock. Redis checks the time
>    again at commit, so leave margin on both sides of the deadline.
> 3. Before the predecessor expires, and while it remains active and
>    unrevoked, run the same command without `--dry-run`. The atomic catalog
>    write revalidates the owner, device, predecessor, active incarnation,
>    uniqueness and SPKI, rejects a second live overlap, requires the new
>    expiry to extend the old one, adds the successor and shortens the old
>    credential to `overlap_until`. Services and grants are unchanged. Keep the
>    output's predecessor and successor IDs in the operator inventory.
> 4. After confirming registration, use `tunnel-exit-node credentials renew --config PATH --certificate successor.pem`.
>    Restart `connect` with the same profile. The fresh process claims
>    a new control/data session and a greater owner epoch; verify both in
>    `tunnel-exit-node status --config PATH --json` and verify the existing service
>    and grant still work. Old-key registrations fail at the overlap deadline
>    or on earlier revocation. The owner retires an existing session on its
>    next credential check, normally every 500 ms for up to 64 sessions per
>    tick. Stop the incumbent deliberately before the deadline.
> 5. Keep a count of every registration for this device, including its initial
>    key and expired or revoked records. Each rotation checks this history.
>    The default Redis catalog limit is 1,024 credentials per device. Arrange
>    re-enrolment before reaching that limit. Preserve historical records.
> 6. A lost private key does not prevent replacement while its catalog
>    credential is still active: the operator needs its recorded predecessor
>    ID, not possession of the old key. If the predecessor is expired or
>    revoked, or its current catalog state cannot be reconciled, `add-credential`
>    refuses. Re-enrol with a new device UUID using `add-device`, `add-service`
>    and `set-grant`, retain the original records as migration inventory,
>    reconcile revoked users/grants explicitly, switch callers to the new
>    device/service IDs, and revoke the old device if it is still active.
>
> [deploy-fly.md section 6.5](deploy-fly.md#65-certificate-expiry-and-rotation)
> describes the same path on Fly. The earliest expiry this affects is the
> dogfood credential's catalog expiry, 2026-12-22; complete the replacement
> before certificates issued to testers approach expiry.

## How this guide is tested

Every command in a `console` block below is executed, as written, by
`scripts/m6-release-artifact.py verify --check docs` against an unpacked
release bundle. All of those blocks form **one shell session**, in document
order: it starts in an empty directory that holds only the downloaded archive,
with `PATH` narrowed to the system directories, so each step depends on the
steps before it exactly as it does in your terminal. Lines without a `$ `
prompt are output the command must print, in order; `...` stands for text
within a line that varies between runs, and a line that is only `...` is
refused. Commands that print nothing (`cd`, `mkdir`, `tar -xzf` and the like)
are checked by exit status alone; every command that runs a `tunnel-*` binary
must also show output. A command whose documented exit status is non-zero is
written `...; echo "exit=$?"` and the status is part of the checked output.
The check goes red when a command fails, when it stops printing what is shown,
when a fence carries any tag other than `console`, `sh shape-only` or a named
prose tag, or when a section's number of commands, output lines or shape-only
commands moves from the count pinned in the script.

**The first step is only as real as the archive the check is given.** Run as
`verify --bundle agentuplink-bundle.tar.gz`, the check copies that archive and
the `.sha256` file beside it into the session untouched, so the checksum step
below checks a real download. Run against an unpacked directory, it has to
build an archive and a checksum itself, and it says in its output that the
first step then could not have failed for a real download's reason.

Commands marked **shape-only** need a live deployment or private authority
state. The check exercises their argument parsers with a missing configuration. Only the explicit `DOCS_SHAPE_ONLY_PERMITTED`
allowlist in `scripts/m6-release-artifact.py` may be marked that way:
`tunnel-relay serve`, `tunnel-exit-node connect`, `tunnel-relay recovery-observe`,
`tunnel-relay recover`, `tunnel-relay rebind-redis-run`,
`tunnel-authority approve-redis-restart`, the provisioning commands
`tunnel-relay activate-first-incarnation` and `tunnel-relay provision-catalog`,
and the day-2 catalog commands of section 2.5 (never with `--dry-run`, which
contacts no Redis and is executed below). It
checks only that the real binary accepts the documented subcommand and flags;
**their runtime behaviour is not checked by `--check docs`.** A second check,
`verify --check docs-redis --redis-url redis://HOST:PORT`, executes them
against the same bundle with a disposable Redis you supply (task row M6-C33):
it runs this guide's session, then, in the directory the session left, runs
the shape-only provisioning and day-2 commands of sections 2.3 and 2.5 in
document order, with `/etc/agent-tunnel/...` mapped to the rehearsal's own
files, checks that `serve` refuses the namespace before `provision-catalog`
(section 2.3), then runs `serve` and `connect` and one echo through them and
stops both with SIGTERM. The relay's listener certificate and the identity
issuer are stand-ins it makes with `openssl`. Without `--redis-url` it
reports DID NOT RUN, never a pass. It skips `recovery-observe`, `recover`,
`rebind-redis-run` and `approve-redis-restart`. `scripts/m6-provisioning-verify.sh`
also runs the provisioning and day-2 commands, `serve` and `connect` end to end
with cargo-built binaries (sections 2.3 and 2.5), and
`scripts/m6-reconnect-verify.sh` runs `connect`'s reconnect across a relay
restart (section 3.1).

M6-C233 adds a bounded re-enrolment drill to `m6-provisioning-verify.sh`
and Linux acceptance. It uses one configured relay, a disposable Redis
namespace and synthetic issuer credentials. The old certificate really
expires after 120 seconds; live old-device revocation must be observed
before that expiry. Two existing users' grants move to a new device and
service without broadening policy, and the replacement must serve after
client and relay restarts and beyond the old expiry. At the time of this
historical run it was not a live tester credential rehearsal, a CA rollover,
multi-relay acceptance or same-device renewal; the `add-credential` flow is
documented above now. The local drill and four independent negative controls
passed on 2026-10-31; repository task M6-C233 records the exact evidence.
Hosted execution of this gate is tracked separately and is not claimed as
current hosted verification here.

The same check also compares the client exit-code table in
[runtime.md](runtime.md#client-exit-codes) with the `Cause` mapping in
`crates/tunnel-exit-node/src/supervisor.rs`, and goes red if they disagree.

## What the alpha can and cannot do today

Read this first. With the release bundle, a Redis server that speaks TLS, an
identity issuer and a certificate issuer, an outside tester can bring up **one
relay and one device** and serve one service through them: the synthetic echo,
an MCP server, an ACP agent, a fixed HTTP origin or a filesystem export. Further
users, devices, services and grants are added to that relay, and revoked,
while it runs (section 2.5). Anything larger is not supported yet:

The CI entries in the table below describe historical or configured coverage
only; this guide does not assert a current hosted result.

| Capability | State in this alpha | Row |
| --- | --- | --- |
| Download, checksum, provenance and licence notices | Recorded full maintainer-bundle acceptance: `aarch64-apple-darwin` only. CI separately runs seven unpacked-archive checks on native runners for all advertised targets; this does not establish maintainer source-parity or the full operator session on other platforms | M6-01, M6-C13 |
| Device key, CSR, certificate import, local `doctor` | Supported | — |
| Relay and cluster configuration dry runs, local state initialization | Supported | — |
| Creating one tenant, user, device, credential record, service and grant in the Redis catalog | Supported, once per namespace, with `tunnel-relay provision-catalog` (section 2.3) | M6-C21 |
| Service types `provision-catalog` can create | The synthetic echo (`echo`), an MCP server, an ACP agent or a fixed HTTP origin (`http-forward`, by `http_forward_profile`), and a filesystem export (`fs`), one per namespace (section 2.3); any other type is refused by the dry run | M6-C57 |
| First activation of a deployment incarnation in a new Redis namespace | Supported with `tunnel-relay activate-first-incarnation` (section 2.3) | M6-C21 |
| Adding users, devices, services and grants after the first provisioning, replacing a grant, replacing a device credential, and revoking a grant, device or credential | Supported while `serve` runs, with `add-user`, `add-device`, `add-credential`, `add-service`, `set-grant`, `set-body-zstd`, `revoke-grant`, `revoke-device` and `revoke-credential` (section 2.5); a second tenant, changing or deactivating a user, and any other change to a service, are **not supported in this alpha** | M6-C31, M6-C56 |
| Cluster membership publishing and the HTTPS checkpoint authority | Separate `tunnel-authority serve` with independent durable approval and mandatory mTLS; deployment and recovery acceptance remain open | M6-C22, M6-C234 |
| Device certificate replacement | Supported for an existing active device with `add-credential`: a fresh key and certificate, an explicit future overlap of no more than 24 hours, a new expiry beyond the predecessor, operator validation/reconciliation, and a fresh `connect` epoch; an expired or revoked predecessor requires new-device re-enrolment | M6-C56 |
| Windows | **Client-only**: `tunnel-exit-node` and `tunnel-deadman` build and pass the locked checks; the relay, `credentials create` and `credentials import` refuse there, and the M1 real-socket acceptance runs on Linux and macOS only (section 1) | M1-04 |
| Automatic reconnect of `connect` after a relay restart or a network loss | Supported, with bounded jittered backoff (section 3.1) | M6-C23 |
| Service installation | Example systemd units (relay and client) and a launchd agent (client) in `examples/service/`, checked but not packaged in the bundle (section 4); **Windows service: not supported in this alpha** | M6-C23 |
| Upgrade | Stop, replace the binaries from one bundle, start (section 4); **rolling or mixed-version upgrade: not supported in this alpha** in general. One piece is nonetheless mixed-version safe by design: the statuses a cluster owner uses to refuse a forwarded device session, so a new relay never turns an older one's transient refusal into a terminal device exit ([runtime.md](runtime.md), M6-C38) | M6-C23 |
| Supervisor IPC, `status` | Supported on Linux and macOS: `tunnel-exit-node status` reads a redacted snapshot over an owner-only Unix socket ([runtime.md](runtime.md#supervisor-status-ipc)); **not on Windows** | M6-06, M6-C206 |
| Backup and restore of the Redis catalog | Operator's Redis tooling; recovery approvals can be signed with `tunnel-authority`, with independent fencing and revocation reconciliation still required | M6-C22 |
| A Redis restart in place that keeps its data (one relay) | Supported: a serving relay with `redis_restart_continuity_seconds` re-binds by itself on a durable Redis (`appendfsync always`); a relay started after the restart does so with its witness file, and needs `tunnel-relay rebind-redis-run` once without it (section 4). A Redis that came back empty or older than the relay's last token is refused. **Failover to a replica, or a restore: not supported this way** | M6-C65 |
| A Redis restart in place that keeps its data (a group) | [Opt-in group recovery](#a-group-after-a-redis-restart) requires an explicitly enabled relay, fencing the old run and two operator commands. By default a running relay stays pinned. | M6-C950 |
| Metrics and audit log | Metrics: a minimal, opt-in, unauthenticated listener on a loopback or private address (`metrics_bind`, section 5). Audit log: **not supported in this alpha** | M6-C24 |
| One relay and its Redis on Fly.io | Dockerfiles, `fly.toml` files, a runbook and a cost list in [deploy-fly.md](deploy-fly.md), proved with Docker on one machine and run on Fly: one relay serves from an image built from `main`, measured end to end from a Mac (reconnect through a relay restart included) | M6-C70 |

## 1. Download and verify

**There are two archive formats, and this section executes only one.** The
archives most testers download are the CI archives on the GitHub
pre-releases, `https://github.com/andymac4182/agentuplink/releases`:
`agentuplink-<tag>-<target>.tar.gz` (`.zip` for Windows) with a `.sha256` file
beside it. A CI archive unpacks **flat, with no top-level folder**, into
`LICENSE`, `README.txt`, `bin/`, `examples/`, `notices/` and `release.json`
(archives built after M6-C50 also carry `docs/`). It has no `SHA256SUMS`,
`PROVENANCE.txt`, `NOTICE` or `Cargo.lock`: `release.json` names the source
commit (`sourceSha`), CI run and target, and `notices/` holds the licence
texts. So the `cd agentuplink-bundle`, `SHA256SUMS`, `PROVENANCE.txt` and
`NOTICE` steps below do not apply to it. Download, check and unpack a CI
archive with section 1 of [Join an existing relay](join-relay.md), put its
`bin/` on your `PATH`, and continue at section 2 here. The rest of this
section is the **maintainer bundle**, the format the docs check runs
(M6-C103).

The declared release targets live in `[workspace.metadata.release]
advertised-targets` in the root `Cargo.toml`: `aarch64-apple-darwin`,
`x86_64-apple-darwin`, `x86_64-pc-windows-msvc` and
`x86_64-unknown-linux-gnu`. The release workflow is configured to build all four
on native runners and verify each unpacked archive with
`scripts/verify_release_archive.py`: checksum, layout, target, notices, assets,
CLI and portability checks. Successful main-branch runs publish those archives
as GitHub prereleases; pull-request runs retain workflow artifacts. This
describes the configured workflow, not a current hosted verification result.

One more target is built, verified the same way, attested and published with
each release without being advertised: `aarch64-unknown-linux-gnu`, declared in
`additional-targets` in the same table (task row E1-77). Its archive is a full
Unix archive with the same four executables as the `x86_64-unknown-linux-gnu`
one, built on the arm image of the same Ubuntu 24.04 release. "Not advertised"
means only that the downloads page does not require it: a release is shown
whether or not it has this archive, and releases cut before the target was
added do not have it.

Those seven CI archive checks are separate from the maintainer-bundle checks
below, including source parity, build receipts and the complete operator-guide
session. Recorded full maintainer-bundle acceptance exists for
`aarch64-apple-darwin`; equivalent maintainer-bundle proof for the other declared
platforms remains outstanding (M6-C13). A maintainer creates that bundle with
`scripts/m6-release-artifact.py bundle`.

**The Windows bundle has no relay.** The relay runs on Linux and macOS only.
`x86_64-pc-windows-msvc` ships `tunnel-exit-node` and `tunnel-deadman`, the
device half, and a Windows build of `tunnel-relay` exits 2 at once with
`tunnel-relay: the relay runs only on Linux and macOS; on Windows, run the
device binaries (tunnel-exit-node) instead` (task row M6-C83).
**Windows is a client-only, locked-checks target** (task row M1-04, owner
decision 2026-09-25): the CI workflow is configured to run the formatter,
strict Clippy and workspace tests there, but the relay and `credentials create`/`credentials
import` refuse to run on Windows, so the M1 real-socket acceptance is run on
the Unix targets (Linux and macOS) only.

**The bundle carries this guide** as `docs/operator.md`, with every document
it links beside it in `docs/`, all listed in `SHA256SUMS` (M6-C50). Read the
copy in the bundle: it describes the same commit as the binaries. A link in
those documents to a file the bundle does not carry points at that file on
GitHub at the bundle's `commit` (the `commit` line of `PROVENANCE.txt`).

A bundle is one `.tar.gz` plus a `.sha256` file beside it. This guide calls
them `agentuplink-bundle.tar.gz` and `agentuplink-bundle.tar.gz.sha256`;
substitute your file names. Check the archive before unpacking it, then check
every file inside against `SHA256SUMS`:

```console
$ shasum -a 256 -c agentuplink-bundle.tar.gz.sha256
agentuplink-bundle.tar.gz: OK
$ tar -xzf agentuplink-bundle.tar.gz
$ cd agentuplink-bundle
$ shasum -a 256 -c --quiet SHA256SUMS; echo "exit=$?"
exit=0
$ ls docs/operator.md
docs/operator.md
```

`shasum -c` checks only the files `SHA256SUMS` lists. The release check also
fails on any file that is present and **not** listed; a maintainer runs it with
`python3 scripts/m6-release-artifact.py verify --bundle agentuplink-bundle.tar.gz`.

`PROVENANCE.txt` says what produced the bytes: the source commit, the target,
the pinned toolchain, and which binaries the build receipt attests. A bundle is
evidence for its own `target` line and for no other platform:

```console
$ grep -E '^(commit|target|rustc_version|receipt_attested_binaries):' PROVENANCE.txt
commit: ...
target: ...
rustc_version: rustc 1.100.1 ...
receipt_attested_binaries: tunnel-authority,tunnel-deadman,tunnel-exit-node,tunnel-relay
```

`NOTICE` carries the full text of every third-party licence, not just their
names. It is generated from the `Cargo.lock` shipped beside it:

```console
$ grep -E '^(registry_crates|embedded_licence_texts):' NOTICE
registry_crates: ...
embedded_licence_texts: ...
```

Keep `tunnel-exit-node` and `tunnel-deadman` together. `tunnel-deadman` is not a command
you run: the client looks for it beside its own executable to contain
supervised child processes, and `doctor` reports whether it found it. Install
`tunnel-relay` on relay hosts and `tunnel-authority` on a separate operator host;
private authority keys never belong on relay hosts. For this local rehearsal,
put the bundle's `bin/` on your `PATH`:

```console
$ export PATH="$PWD/bin:$PATH"
$ tunnel-exit-node --version
tunnel-exit-node 0.1.0
$ tunnel-relay --help
Usage: tunnel-relay [--help | --version | check-serve-config --config PATH | check-credentials --config PATH | initialize --config PATH | recovery-initialize --config PATH | recovery-observe --config PATH [--fleet] [--unpublished-group-index] | recover --config PATH ... | rebind-redis-run --config PATH --redis-restarted-in-place [--old-redis-unreachable] | rebuild-exit-node-group-index --config PATH --writers-stopped | recheck-devices --config PATH ... | serve --config PATH [--allow-group-redis-restart] | demo-enrollment --settings PATH ...]
```

Compare `tunnel-relay --version` with `PROVENANCE.txt` before changing a relay.

`examples/` holds the configurations this guide uses: `m1-client.toml` and
`m1-relay.toml` are the device and relay starting points, `m6-catalog*.toml`
are the catalog records of section 2.3, and `m7-cluster-relay.toml` is the
cluster relay of section 3.3. `client.toml` and `relay.toml` are older
configuration-only starters that hold rotation settings alone; this guide does
not use them, and neither connects anything.

The public [downloads page](https://agentuplink.dev/docs/downloads) describes a
second archive format, produced by `scripts/package_release.py` for the release
workflow. It carries this guide and the documents it links under `docs/`, but
no `PROVENANCE.txt` or `SHA256SUMS`, and none of the checks above cover it
(M6-C11, M6-01).

## 2. Credential provisioning

Four kinds of credential are involved. The device credential and the catalog
records that authorize it can be provisioned with the shipped binaries; the
relay's listener identities and the Redis credentials are files you supply.

### 2.1 Device credentials

WebSocket is the default transport. A relay terminating device mTLS can
also accept [MASQUE over UDP and TCP](device-transports.md) on its device
port. Enable the relay before choosing `transport = "auto"` under
`[connection]` in the client profile. Keep WebSocket for embedded relays
and [CloudFront](cloudfront.md). For the [HTTP proxy](http-proxy.md), use
`examples/http-proxy-client.toml` on the device, `examples/cloudfront-relay.toml`
on the relay and `examples/m6-catalog-proxy.toml` for provisioning. These three
examples replace the echo setup below. They need real certificates and an
issuer. Each HTTP service fixes its origin in the device configuration.

Direct WebSocket and MASQUE device profiles use AWS-LC, TLS 1.3, a strict
ML-DSA-65 device chain, and only the `X25519MLKEM768` hybrid exchange. The
CloudFront WebSocket path is the explicit classical-mTLS compatibility
exception. The executable is `tunnel-exit-node`, its Rust library import is
`tunnel_exit_node`, and `tunnel_core` is only the legacy configuration import.

The device creates its private key locally and never sends it anywhere. Your
issuer signs a certificate signing request (CSR), and the client imports the
certificate only if it matches the pending key. Start from the example profile.
Relative paths in a profile resolve from the profile's own directory.

For Secure Enclave or TPM deployment, set `key_policy` in `[credentials]`
before the first CSR. See [device key storage](device-certificate-lifecycle.md#where-the-device-key-lives)
for platform requirements and fallback behavior. The default uses software.
A hardware client keeps a private provider reference in the configured key
file. Backing up that file cannot move the key to another device.

**Three values in the profile must match the catalog records of section 2.3,
or the relay will not serve the device:** `device_id` is the catalog device
UUID (the relay refuses anything else), the certificate must carry the URI SAN
`urn:agent-tunnel:device:<that UUID>`, and each `[exports."<id>"]` table is
named by the catalog service UUID. The example profile and
`examples/m6-catalog.toml` share synthetic placeholder UUIDs; generate your own
with `uuidgen` and change both files together. Before M6-C30 the example
profile used `m1-device-a` and an export named `echo`, and could never be
served. `credentials import` refuses a certificate whose SAN names a device
other than `device_id`. It compares them as UUIDs, as the relay does, so case
and hyphens do not matter. If the profile or the catalog changes afterwards, the
relay refuses the session and `connect` exits `3` with a non-retryable
`CREDENTIAL_ERROR`, "the relay refused this device's identity" (M6-C32). The
relay gives the same refusal for a certificate key the catalog does not hold,
and it does not say which check failed; its log does (section 5). `doctor`
catches the profile half locally: a `device_id` that no longer names the
certificate's device fails its `device_identity` check with
`CREDENTIAL_DEVICE_MISMATCH`, exit `3`, compared as UUIDs as the relay compares
them (M6-C44). A credential whose catalog
`not_before` is still in the future is different. That is clock skew, not a
wrong identity, so `connect` reports it as a retryable `TRANSPORT_ERROR` and
retries it with backoff until the credential is valid (section 3.1). A cluster
relay now gives an unknown key the same `1008 DEVICE_IDENTITY_REJECTED` close
before routing, and turns an owner relay's refusal of a forwarded session into
the same close the owner itself would send (M6-C43, M6-C38). That cluster path
is covered by unit tests of the mapping and has not been run in a cluster
process gate. A relay that does not speak the client's protocol major closes
the control socket `1002 PROTOCOL_UNSUPPORTED`, and `connect` exits `1` with a
non-retryable `PROTOCOL_ERROR` instead of retrying (M6-C38). A wrong export
name still makes every call fail with `DEVICE_REJECTED`:

```console
$ mkdir trial
$ cp examples/m1-client.toml trial/client.toml
$ tunnel-exit-node config check --config trial/client.toml
Runtime client configuration is valid.
$ tunnel-exit-node doctor --config trial/client.toml --json; echo "exit=$?"
{"schema_version":1,"command":"doctor","ok":false,...,"process_containment":{"status":"ok","code":"PROCESS_CONTAINMENT_SENTINEL_PRESENT"},...},"error":{"code":"CREDENTIAL_MISSING",...}}
exit=3
$ tunnel-exit-node credentials create --config trial/client.toml --csr-out device.csr
Created local credential request at trial/device.csr and private key at trial/credentials/device-key.pem.
```

`credentials create` never overwrites. It writes the key owner-only (`0600`)
inside an owner-only (`0700`) directory, and refuses if the key or CSR already
exists. A device with a key and no certificate cannot connect yet, and says so:

```console
$ tunnel-exit-node connect --config trial/client.toml --json; echo "exit=$?"
{"schema_version":1,"command":"connect","ok":false,"result":null,"error":{"code":"CREDENTIAL_ERROR",...}}
exit=3
```

**Use a private issuer for direct connections.** Install an `openssl` command
with ML-DSA-65 support (OpenSSL 3.5 or newer) before starting this rehearsal.
The system LibreSSL on macOS cannot sign these requests. The
[OpenSSL and CLI walkthrough](direct-pki.md) separately checks the server,
peer and exit-node profiles without running Redis or contacting an endpoint.

The next four commands stand in for an issuer so this rehearsal can finish on
one machine. They create a throwaway, synthetic CA that is valid for two days.
Do not use it for anything else. The certificate must be X.509 v3 and carry the
device's role SAN, which is why the extensions file is there. A CSR alone does not guarantee that the issuer will copy the required role SAN. `credentials import` refuses both before installing
anything, and names the fault each time (M6-C25): "client certificate is X.509
v1; the relay accepts only v3 certificates", "client certificate has no device
role URI SAN", or, for a SAN naming another device, "names device ... in its
role SAN but the profile's device_id is ...". Only a certificate whose public
key is not the pending key's is reported as "does not match its private key".
`provision-catalog` also refuses a certificate without the SAN before it
writes anything (section 2.3):

```console
$ mkdir -m 700 trial-ca
$ openssl req -x509 -newkey ML-DSA-65 -nodes -days 2 -subj "/CN=Synthetic trial CA" -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -addext subjectKeyIdentifier=hash -keyout trial-ca/ca-key.pem -out trial-ca/ca.pem
$ printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\nsubjectAltName=URI:urn:agent-tunnel:device:33333333-3333-4333-8333-333333333333\n' > trial-ca/device-ext.cnf
$ openssl x509 -req -in trial/device.csr -CA trial-ca/ca.pem -CAkey trial-ca/ca-key.pem -CAcreateserial -days 1 -extfile trial-ca/device-ext.cnf -out trial/device-cert.pem
$ openssl x509 -in trial/device-cert.pem -noout -subject
...device/33333333-3333-4333-8333-333333333333
```

The CA's three extensions matter to clients outside this bundle: Python 3.13
and later verify strictly and refuse a CA without `basicConstraints` or
`keyUsage`, and a certificate whose authority key identifier carries no key
ID. macOS's own `openssl` (LibreSSL) writes the identifier without the key ID
unless the CA has a subject key identifier (M6-C137). Certificates you sign from this CA for a server should
also carry `subjectKeyIdentifier=hash` and `authorityKeyIdentifier=keyid` in
their extension file.

Import the signed certificate with the CA bundle that the device should trust
for the **relay's** device listener. In a real deployment that is a separate
CA from the device issuer; this rehearsal uses one CA for both. Paths given to
`import` also resolve from the profile's directory:

```console
$ tunnel-exit-node credentials import --config trial/client.toml --certificate device-cert.pem --server-ca ../trial-ca/ca.pem
Imported 1 client certificate(s) and 1 server CA certificate(s).
$ tunnel-exit-node doctor --config trial/client.toml --json; echo "exit=$?"
{"schema_version":1,"command":"doctor","ok":true,"result":{"config":{"status":"ok"},"credential_key_match":{"status":"ok"},"permissions":{"status":"ok","private_key":{"status":"ok","mode":"0600"},"credential_directory":{"status":"ok","mode":"0700"}},...
exit=0
```

A healthy local `doctor` does **not** mean the relay will admit the device. The
relay also needs the device's CA in its `device_tls_client_ca` file, and a
matching device and credential record in the Redis catalog, which section 2.3
creates. Self-service enrollment is not implemented (`enroll` in
[runtime.md](runtime.md#proposed-cli-surface)). The **device half** of
renewal is (M0-07): `credentials renew` writes a new key and CSR beside the
current pair and later swaps an issued certificate in, crash-safely
([runtime.md](runtime.md#credential-renewal)). For same-device admission,
complete that local work with the operator flow in [section
2.5](#25-day-2-catalog-changes-more-users-and-devices-grants-revocation):
issue a fresh key and certificate, run `add-credential`'s dry run, reconcile
the live owner/device/predecessor inventory, then publish the successor before
the old catalog credential expires. The command verifies the configured device
CA, client usage and device SAN before Redis, and its atomic write checks the
active owner, predecessor, overlap and extended expiry. After publication, install the
issued chain with `credentials renew --certificate` on the same profile.
Restart `connect` to present the new credential in a fresh epoch.
If the predecessor is lost but still active, its recorded ID is sufficient;
if it is revoked or expired, use the new-device re-enrolment fallback in
section 2.5.

`connect` reads its certificate, private key **and server CA file** once, when
it starts, and uses those bytes for its whole life (M0-07). A change to any of
the three -- a renewal, or a relay server-CA rollover written into the
profile's `server_ca` file -- takes effect only when `connect` is stopped and
started again; plan a CA rollover so the new bundle is in place, then restart.

`credentials import` never leaves the profile half-updated by a **refusal**
(M6-C55). It checks both destinations before writing either, writes each under
a staging name beside it (`.<file>.import-<pid>-<n>`), and links it into place
without replacing anything, so a refusal -- `refusing to overwrite` either
file, or anything else -- leaves the profile exactly as it was. A **crash**
between the two links can leave the certificate installed without the CA; run
the same import again. It treats a destination that already holds exactly the
file being imported as installed, installs the other, and removes staging
files an earlier crash left behind. The install uses hard links; on a
filesystem without them (exFAT, some SMB or FUSE mounts) it writes each file
directly instead, still never overwriting one, and a crash mid-write there can
leave a partial file that the next import refuses by name. It refuses a certificate
that is already past its `notAfter` on this host's clock, which `connect` would
only refuse later. A certificate whose `notBefore` is still ahead is imported
with a warning on stderr naming that time, because a host whose clock is behind
sees every fresh certificate that way and `connect` retries it until it is
valid (M6-C54).

### 2.2 Relay listener identities

The relay reads PEM files named in its configuration. It generates none of
them, and `check-serve-config` validates the names without reading the files.
See `examples/m1-relay.toml`:

| Setting | What it holds |
| --- | --- |
| `consumer_tls_cert_chain`, `consumer_tls_private_key` | Server certificate and key for the public consumer HTTPS listener |
| `consumer_tls_client_ca` (optional) | CA for consumer client certificates, only if consumers must also use mTLS |
| `device_tls_cert_chain`, `device_tls_private_key` | Server certificate and key for the device mTLS listener |
| `device_tls_client_ca` | CA that issued device certificates (section 2.1) |
| `oidc_issuer`, `oidc_audience`, `oidc_jwks_path` | Your consumer identity issuer, accepted audiences, and either a local JWKS file or one to eight distinct HTTPS JWKS URLs |

**What the relay accepts from your identity issuer** (M6-C51; the rules below
are read from the source and were met by a hand-made issuer in a dogfood run,
not tested one by one). `oidc_jwks_path` may be a local JSON file
`{"keys":[...]}` or one HTTPS URL, or a TOML array of **1..=8 distinct HTTPS
URLs**. Each approved key is RSA with a non-empty `kid`, `n` and `e`, and an
`alg` that is `RS256` or absent. Local documents containing another key type
make `serve` refuse to start; remote providers may publish extra non-signing
keys, which are ignored while the approved RS256 set is parsed. Remote sources
are downloaded at startup and refreshed every five minutes; a failed refresh
keeps the last complete snapshot for at most 15 minutes. A local file is read
at startup and is not watched, so rotate it by replacing the file and
restarting `serve`.
The preferred field name is `oidc_jwks_path`; the compatibility aliases
`jwks_path` and `oidc_jwks_urls` remain accepted by the TOML parser.
A token is accepted only if its header has `alg` `RS256` and a `kid` from that
file, and its claims have `iss` equal to `oidc_issuer` **byte for byte**
(including any trailing `/`), an `aud` in `oidc_audience`, a non-empty `sub`,
and an unexpired `exp`. `nbf` is checked if present. **`nbf` has a 60 s clock
leeway; `exp` has none** (M7-C174, coordinator decisions under the owner's
delegation, 2026-09-27; before them there was no leeway at all). A token whose
`nbf` is up to 60 s ahead of the relay's clock is accepted, because the
failure seen in practice is a freshly minted token refused as not yet valid
by a relay whose clock is behind the issuer's. A token is refused from the
second its signed `exp` passes on the relay's clock, by the verifier and by
every dispatching route alike, and an admitted request or stream ends at the
signed `exp`: tolerating expired tokens would only stretch credentials and
stream deadlines, and clients refresh 300 s tokens before they expire. `iat`
is not checked. The leeway is not configurable in `relay.toml`; the verifier
refuses one above 60 s. It is separate from the 5 s cluster clock-skew bound
([cluster.md](cluster.md), M7-C173), which governs relay-to-relay and
relay-to-Redis comparisons.
`scope` is one space-separated string. A request with no bearer token gets
`401` "a consumer access token is required". Every refusal of a token that was
sent -- malformed, badly signed, an unknown `kid`, a claim above, or a `sub`
without a catalog user -- gets `401` "the consumer access token was not
accepted", and a token that passes all of them but lacks the route's scope gets
`403` (M6-C53). Every consumer route says the same for the same cause; the
filesystem route uses its contract's codes (`UNAUTHENTICATED`,
`ACCESS_DENIED`) for the same statuses and messages. The response never says
which check failed. The relay's log does: one `consumer request refused` line
per refusal, naming the route and the stage (section 5, M6-C52). The project
ships no issuer and no token tool.

The relay checks a token's signature, issuer, audience and expiry before the
request takes one of its places (M6-C944). So on a full relay a request without a
valid token still gets `401`, and only a valid one gets `429 ADMISSION_LIMIT`.
Whether the user is known and the token has the route's scope needs the catalog,
so that is said only to a request with a place.

Keep private keys owner-only and outside source control. Use separate CAs for
server identity, device clients and cluster peers
([runtime.md](runtime.md#device-authentication-contract)).

**Use the TLS profile for the listener.** Direct device sockets and private
relay-peer HTTP/3 are strict AWS-LC/TLS 1.3 profiles: the certificate chain
must be ML-DSA-65 and the only permitted key exchange is the
`X25519MLKEM768` hybrid group. Do not substitute an RSA or ECDSA certificate,
or a classical-only exchange, for either direct profile. The public consumer
listener and checkpoint-authority HTTPS use the AWS-LC provider and TLS 1.3
but are not the direct-device mTLS profile. CloudFront viewer passthrough is
the explicit classical-mTLS exception and is limited to its WebSocket/HTTP/1.1
compatibility path; it must not be generalized to direct device or peer TLS.

The following handshake comparison is historical evidence from the old
Rust-1.95/ring-era compatibility profile, not a current provider or certificate
recommendation: RSA-2048 measured 604--607 µs and ECDSA P-256 78--79 µs on one
Apple M1 Pro run. Reproduce only when comparing that historical profile with
`cargo run --release --locked -p tunnel-transport --example handshake_cost -- CERT.pem KEY.pem LABEL`.
A P-256 key and certificate from OpenSSL (for a classical consumer listener,
not direct device/peer TLS; use `keyUsage=digitalSignature`; `keyEncipherment`
is for RSA):

```text
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -subj "/CN=relay.example" -keyout relay-server-key.pem -out relay-server.csr
```

then sign the CSR with your server CA as for an RSA key. The relay loads the
PKCS#8 P-256 key OpenSSL 3 writes (tested with the historical example above).
Use such a classical certificate only for a consumer compatibility listener or
the explicit CloudFront origin profile. Direct `device_tls_*` and peer identity
files must follow the ML-DSA-65 direct profile. The JWKS rule above (RSA keys
only) is about consumer identity signatures and is unrelated to TLS
certificates.

### 2.3 Tenant-scoped authorization and the first incarnation

Tenants, users, devices, device credential registrations, services and grants
are records in the Redis catalog ([cluster.md](cluster.md#decisions-and-deployment-boundary)).
`serve` refuses to start on a namespace until a deployment incarnation has been
activated there: it exits `1` with `Redis catalog connection failed;
stage=authority_identity class=catalog`. Two `tunnel-relay` commands bring an **empty**
namespace to the point where one relay serves one device (task row M6-C21).
Both read the relay's own serving configuration, so they reach Redis exactly as
`serve` will: the same `redis_url`, TLS files, `redis_namespace` and
`deployment_incarnation`, and the user's identity is bound to its
`oidc_issuer`.

The records are one TOML document: one tenant, one user with the `sub` claim
your identity issuer gives them, one device and its certificate, one service,
and one grant. `examples/m6-catalog.toml` is a complete example whose UUIDs
match the example client profile. Put it beside the device certificate, because
its `certificate` path is relative to the document. In the rehearsal, set
`device_tls_client_ca` to the public trial CA in a new relay configuration.
The original example and the private issuer key stay in place.
The relay reads its configuration, the records, the issuer and the certificate, applies every
rule the write applies, and contacts no Redis. It derives the credential's
SPKI pin and validity from the certificate with the parser the relay's device
listener uses, and refuses a certificate whose role SAN does not name
`device.id`. Operation names are matched exactly. There are no wildcards, so
the dry run refuses any name containing `*` with "wildcards are not
supported" (M6-C36). Before that change, `operations = ["*"]` was accepted
and provisioned a grant that authorized nothing:

```console
$ sed 's|^device_tls_client_ca = .*|device_tls_client_ca = "trial-ca/ca.pem"|' examples/m1-relay.toml > trial/direct.toml
$ cp examples/m6-catalog.toml trial/catalog.toml
$ tunnel-relay provision-catalog --config trial/direct.toml --records trial/catalog.toml --dry-run
Provisioning records are valid for namespace agent-tunnel-m1: tenant=11111111-1111-4111-8111-111111111111 user=22222222-2222-4222-8222-222222222222 device=33333333-3333-4333-8333-333333333333 credential=... service=44444444-4444-4444-8444-444444444444 service_type=echo spki_sha256=... grant_operations=echo:invoke. This dry run contacted no Redis authority and wrote nothing.
```

**Service types (M6-C57).** The records document provisions one service, of
one of these types; the dry run refuses any other type, and refuses a service
of these types that the relay could not serve, naming the field:

* `type = "echo"`, operation `echo:invoke`: the synthetic echo above.
* `type = "http-forward"`, operation `http:invoke`, with `http_forward_profile`
  naming the application protocol: `mcp-2025-11-25` or `mcp-2026-07-28` for an
  MCP server, `acp-http-v1` for an ACP agent, or `http-proxy-v1` for a fixed
  HTTP origin. The last profile requires its own consumer listener with
  no other profiles. The relay configuration given
  with `--config` must list the same profile in `[http_forward] profiles`,
  because the relay answers a service whose profile it does not serve with
  `404`, so the dry run refuses it.
* `type = "fs"`, operations `fs:connect` (admits a session, required in the
  grant) and at least one of `fs:read`, `fs:list`, `fs:write` and `fs:delete`,
  with `fs_case_sensitivity` stating how the device's export directory treats
  letter case: `insensitive-preserving` for a default macOS volume, `sensitive`
  for a case-sensitive one.
  **A filesystem export is served only by a device on a Unix host (Linux or
  macOS).** On Windows, `tunnel-exit-node config check` and `connect` refuse a
  client profile with an `[exports.<service>.fs]` table:
  `filesystem exports are unsupported on this host` (task row M6-C80).

Before M6-C57 the dry run accepted any `type`, but the write recorded only the
operation names. So an MCP, ACP or filesystem service was provisioned without
the field the relay serves it by, and every request got `404`.
`examples/m6-catalog-mcp.toml`, `m6-catalog-acp.toml` and `m6-catalog-fs.toml`
are complete records documents, one per type, with the same tenant, user and
device as `m6-catalog.toml`. Each one's comment shows the export table the
device's client profile needs. Their service and grant tables, and dry runs
against a relay configuration that serves both HTTP profiles:

```console
$ cp examples/m6-catalog-mcp.toml examples/m6-catalog-acp.toml examples/m6-catalog-fs.toml trial/
$ sed -n '/^\[service\]/,$p' trial/m6-catalog-mcp.toml
[service]
id = "55555555-5555-4555-8555-555555555555"
type = "http-forward"
display_name = "Trial MCP server"
operations = ["http:invoke"]
http_forward_profile = "mcp-2025-11-25"
[grant]
operations = ["http:invoke"]
$ tunnel-relay provision-catalog --config trial/direct.toml --records trial/m6-catalog-mcp.toml --dry-run; echo "exit=$?"
tunnel-relay: invalid provisioning records: service.http_forward_profile "mcp-2025-11-25" is not served by this relay: add it to the [http_forward] profiles of the relay configuration given with --config
exit=1
$ cp trial/direct.toml trial/relay.toml
$ printf '\n[http_forward]\nprofiles = ["mcp-2025-11-25", "acp-http-v1"]\n' >> trial/relay.toml
$ tunnel-relay provision-catalog --config trial/relay.toml --records trial/m6-catalog-mcp.toml --dry-run
Provisioning records are valid for namespace agent-tunnel-m1: ... service=55555555-5555-4555-8555-555555555555 service_type=http-forward http_forward_profile=mcp-2025-11-25 spki_sha256=... grant_operations=http:invoke. This dry run contacted no Redis authority and wrote nothing.
$ sed -n '/^\[service\]/,$p' trial/m6-catalog-acp.toml
[service]
id = "66666666-6666-4666-8666-666666666666"
type = "http-forward"
display_name = "Trial ACP agent"
operations = ["http:invoke"]
http_forward_profile = "acp-http-v1"
[grant]
operations = ["http:invoke"]
$ tunnel-relay provision-catalog --config trial/relay.toml --records trial/m6-catalog-acp.toml --dry-run
Provisioning records are valid for namespace agent-tunnel-m1: ... service=66666666-6666-4666-8666-666666666666 service_type=http-forward http_forward_profile=acp-http-v1 spki_sha256=... grant_operations=http:invoke. This dry run contacted no Redis authority and wrote nothing.
$ sed -n '/^\[service\]/,$p' trial/m6-catalog-fs.toml
[service]
id = "77777777-7777-4777-8777-777777777777"
type = "fs"
display_name = "Trial files"
operations = ["fs:connect", "fs:read", "fs:list"]
fs_case_sensitivity = "insensitive-preserving"
[grant]
operations = ["fs:connect", "fs:read", "fs:list"]
$ tunnel-relay provision-catalog --config trial/relay.toml --records trial/m6-catalog-fs.toml --dry-run
Provisioning records are valid for namespace agent-tunnel-m1: ... service=77777777-7777-4777-8777-777777777777 service_type=fs fs_case_sensitivity=insensitive-preserving spki_sha256=... grant_operations=fs:connect,fs:list,fs:read. This dry run contacted no Redis authority and wrote nothing.
$ sed 's/^type = "echo"/type = "files"/' trial/catalog.toml > trial/unsupported.toml
$ tunnel-relay provision-catalog --config trial/relay.toml --records trial/unsupported.toml --dry-run; echo "exit=$?"
tunnel-relay: invalid provisioning records: service.type "files" is not a type provision-catalog can create; it creates echo, http-forward (selected by http_forward_profile) and fs
exit=1
```

The relay you run with `serve` must then use the same `[http_forward]` table.
`scripts/m6-provisioning-verify.sh` provisions each of the three examples with
the shipped commands and runs `serve` and `connect` against a real Redis, with
the export each example's comment shows. The backends are the repository's
synthetic MCP server and ACP agent and a temporary directory holding one
generated file. For each type it checks that the device-side backend answers
one real request through the relay: an MCP `initialize` and a `tools/call`, an
ACP `initialize`, and a 9P read of the file.

Then, against your Redis, activate the relay's incarnation and write the
records, in that order. `serve` refuses a namespace that has been activated
but not provisioned: it exits `1` with `Redis catalog connection failed;
stage=authority_identity class=unprovisioned` before it writes anything, so
starting it too early costs nothing and you run `provision-catalog` next
(M6-C34). A `tunnel-relay` built before M6-C34 does not refuse; do not start
one of those until `provision-catalog` has succeeded, because provisioning
refuses a namespace holding any key other than the incarnation binding.

**With a membership authority (cluster mode), both commands come before the
authority first serves** (task row E1-76). `tunnel-authority serve` writes its
membership records into the same namespace as soon as it starts; after that
`activate-first-incarnation` is refused (`namespace is not empty; first
activation requires an empty namespace`) and `provision-catalog` is refused
(`namespace holds records other than its active incarnation`). The order is:
`tunnel-relay initialize`, `activate-first-incarnation`, `provision-catalog`,
then `tunnel-authority initialize-membership` and `serve`, then the relays.
`tunnel-authority check-config` fails until `initialize-membership` has run.
The order is not relaxed: an empty namespace is how first activation knows it
is not overwriting a deployment. Found by running it by hand on 2026-12-11;
whether `tunnel-relay initialize` may also run after activation was not tried.

**One tenant per namespace.** `provision-catalog` creates the namespace's one
tenant and there is no command that adds another to a live deployment; the
day-2 commands (section 2.5) add users, devices, credentials, services and
grants to that tenant. A second tenant needs its own namespace and relay
deployment today.
**Shape-only:** both write Redis, which `--check docs` does not have.
`--check docs-redis` runs them with this bundle's binaries against a
disposable Redis ("How this guide is tested"), and
`scripts/m6-provisioning-verify.sh` runs them, `serve`, `connect` and an echo
end to end with cargo-built binaries and the two examples:

```sh shape-only
tunnel-relay activate-first-incarnation --config /etc/agent-tunnel/relay.toml
tunnel-relay provision-catalog --config /etc/agent-tunnel/relay.toml --records /etc/agent-tunnel/catalog.toml
```

`activate-first-incarnation` prints `Activated deployment incarnation ... as the
first incarnation of namespace ...`. It refuses a namespace that holds any key
at all, including one that already has an incarnation: changing an
incarnation is recovery's job (section 4), and this command cannot be used to
skip it. `provision-catalog` prints `Provisioned namespace ...` with the
identifiers it wrote. It refuses a namespace without an active incarnation.
It writes every record, and the reservation that makes it run once, in **one
Redis script** (M6-C35): a refusal found part-way, such as a grant whose
`expires_at` has already passed, or a Redis error part-way is rolled back in
that script, so the namespace is either fully provisioned or exactly as
activated. After a failure, fix the cause and run the same command again on
the same namespace. Once it has succeeded, a second run is refused
("namespace was already provisioned"). No identifier it prints is secret; it
prints no certificate, key or token.

Because an interrupted write cannot be undone, neither command stops part-way
on the first SIGTERM or Ctrl-C: it says it received the signal, finishes (each
Redis step is bounded), and prints and exits with its own outcome. A second
signal abandons it at once with exit `130` and says the outcome is unknown.
Because each command is one Redis script, the namespace is then either
written completely or untouched: run the command again, and "namespace
already has a deployment incarnation" or "namespace was already provisioned"
means the abandoned run completed. `initialize`, `recovery-initialize` and
`recover` behave the same way (M6-C23).

The activation also binds the namespace to the Redis server's run id, and
Redis draws a new run id **every time it starts**. The binding is a fence: a
Redis that restarted may have come back without data, from an older backup, or
as a stale replica, and a relay must not serve authorization from that. So
after a Redis restart `serve` refuses the namespace with
`stage=authority_identity class=run_changed` until something proves the data
survived, even with persistence on and every key intact. A single relay has
two ways back, both keeping the same namespace with nothing reprovisioned
(M6-C65, section 4, "Redis restarts"): a serving relay configured with
`redis_restart_continuity_seconds` re-binds by itself when a durable Redis
still holds the last token it wrote, and after any other in-place restart the
operator runs `tunnel-relay rebind-redis-run` once. Neither is a path through
a failover or a restore. A second activation is still refused
("namespace already has a deployment incarnation; changing it requires
recovery").

Once `serve` and `connect` are running (section 3.1), a consumer calls
`POST /v1/devices/<device.id>/services/<service.id>/echo` on the consumer
listener with `Authorization: Bearer <token>`. The token must be issued by
`oidc_issuer` for one of `oidc_audience`, carry `sub` equal to `oidc_subject`,
and have `echo:invoke` in its `scope`. The reply is the export's
`device_canary` followed by the request body.

The other types use other routes on the same listener, with the same token
rules, and each needs its own operation in the token's `scope`:

* **HTTP proxy** on a dedicated listener. Send both `X-Exit-Node-ID` and
  `X-Service-ID` and a bearer token with `http:invoke`. The URL carries
  the upstream path and query. For additional services use `add-service`,
  `set-grant` and a matching device export. Use `add-device` and its own
  credential before provisioning another device.
* **MCP**: `/v1/devices/<device.id>/services/<service.id>/http/mcp`, scope
  `http:invoke`, speaking MCP's Streamable HTTP. The relay drops a request's
  `User-Agent`, `Accept-Encoding`, `Accept-Language` and `Sec-Fetch-Mode`
  headers rather than refusing it. That covers what curl, Python `httpx` and
  Node's built-in `fetch` send by default. Any other header the profile does
  not list gets `400 HTTP_INVALID_HEAD` with the header's name in the body's
  `header` field (M6-C58); a browser, which also sends `Origin`, is still
  refused.
* **ACP**: `/v1/devices/<device.id>/services/<service.id>/http/acp`, scope
  `http:invoke`, over **HTTP/2** only. An HTTP/1.1 request gets `501
  HTTP_UNSUPPORTED_FEATURE`. As for MCP, the same four headers are dropped
  and any other unlisted header is refused by name (M6-C58).
* **Filesystem**: `/v1/devices/<device.id>/services/<service.id>/fs`, scope
  `fs:connect`. A `GET` returns the export's descriptor. A WebSocket upgrade
  with subprotocol `agent-tunnel.9p.v1` opens a 9P2000.L session
  ([filesystem-api.md](filesystem-api.md)). The bundle ships no client for it.

Further users, devices, services and grants, grant changes and revocations
are section 2.5's commands, run against the same namespace while `serve` runs
(M6-C31). A cluster also needs the authorities in section 3.3 (M6-C22).

### 2.4 Redis credentials

The relay connects over `rediss://`. Set `redis_url_path` to an owner-only
file for a secret URL, or set `redis_url` in the profile. You can supply
separate CA and client-certificate files. [redis-tls.md](redis-tls.md) gives the
fields and the file rules. If the URL carries a password, the relay redacts it
from its errors, but the URL is still in the configuration file, so protect that
file like a key. Use the provider's writable primary DNS endpoint with Redis
cluster mode disabled (and database 0 where required); the relay rejects
ElastiCache `clustercfg`, serverless and read-only endpoints and does not
perform automatic promotion. **Do not disable Redis's `default` user when the append-only
file is on** (M6-C66): with `user default off` and the relay on its own ACL
user, Redis 8.4.0 refused to replay the relay's `MULTI`/`EXEC` transactions from
the append-only file on restart (1,298 `NOPERM` errors in its log) and came back
with 5 keys, none of them a tenant, device or credential. With `default`
enabled behind the same password, the same file replayed to 69 keys. No least-privilege Redis ACL for the relay has been derived or
tested; the Redis durability settings the design needs are in
[cluster.md](cluster.md#redis-durability-backup-and-recovery).

When `serve`, `activate-first-incarnation`, `provision-catalog`,
`recovery-observe` or `recover` cannot open Redis, the error names where and
how it failed, in fixed words only (M6-C72): `Redis catalog connection failed;
stage=STAGE [lane=N/10] class=CLASS`. It never prints the URL, a host name, a
password or text from Redis. The relay opens one connection and then ten lane
connections; `lane=` appears only when a lane failed, so `lane=3/10` means the
first connection and two lanes worked. `stage` is one of `tls_setup`,
`connection_establishment` (DNS, TCP, TLS handshake and `AUTH`), `ping`,
`primary_identity` (`INFO server`), `authority_profile` or
`authority_identity` (the incarnation check). `class` is `timeout`, `dns`
(the Redis host name did not resolve), `refused`, `io`, `tls_certificate` (the server certificate was rejected, for
example a wrong CA), `tls_alert` (Redis refused the handshake, for example a
missing or unaccepted client certificate), `tls`, `auth` (wrong user or
password), `noperm` (the ACL user may not run the command, for example
`INFO`), `reply`, `invalid_reply`, `run_id_conflict`, `unbound` (the
namespace has no incarnation or run binding: never activated, or Redis came
back without its data), `run_changed` (the namespace is bound to an earlier
Redis run: Redis restarted; section 4, "Redis restarts"), `continuity` (Redis
restarted without the serving relay's last continuity token: it came back
older than that token), `persistence` (the restarted Redis does not show
`appendonly yes`, `appendfsync always` and `no-appendfsync-on-rewrite no`, or
refused `CONFIG GET`), `config` (the configuration was rejected before any
exchange) or `catalog`.
The recovery commands print `recovery Redis connection failed;` followed by
the same `stage=` and `class=` words.

Each Redis connection the relay opens at startup, and each recovery
connection, gets **10 seconds** to open, covering the DNS lookup, TCP
connect, TLS handshake and `AUTH`. After that, each command gets 2 seconds
(M6-C73). A lane that reconnects inside a running relay, for example after a
Redis restart, gets the same 10 seconds for the whole reconnect, DNS lookup
included, and runs it outside the lane lock: other callers on that lane are
not queued behind it and still fail closed after their own 2 seconds while it
runs (M6-C74). A relay built before M6-C74 gave a lane reconnect only 2
seconds. On a fresh Fly machine the first lookup of a `.internal`
name took about 2 seconds. Before M6-C73 the connection budget was redis-rs's
one-second default, so that lookup alone failed `activate-first-incarnation`
with `stage=connection_establishment class=timeout`.

<a id="redis-transport"></a>
#### The client that talks to Redis (REDIS-01)

`redis_transport`, a top-level key, decides which of the relay's connections to
Redis go over the workspace's own client,
`redis-transport`, in place of redis-rs:

- `"off"`, the same as no key: none.
- `"maintenance"`: the two that renew owners and check devices.
- `"authorization"`: those, and the four that authorize.

**Leave it off for now.** The comparison is still in progress. Redis holds
the same data either way, and the relays of a cluster can differ.

To change it while the relay serves, edit the key and send `SIGHUP`. No device
is disconnected and no call fails for it. The relay logs `Redis transport in
use: maintenance`. If a new connection isn't good, those that have none stay as
they were and the line says so. An answer that the new client can't read ends
that connection, the one that takes its place is redis-rs's again, and the
relay logs it. Without `[cluster]`, put the key in the file before the start,
even as `"off"`: otherwise `SIGHUP` ends the relay, as it always has.

### 2.5 Day-2 catalog changes: more users and devices, grants, revocation

`provision-catalog` runs once per namespace. After that, the day-2
`tunnel-relay` commands change the catalog **while `serve` is running**, with
no restart (task rows M6-C31 and M6-C56). This is how each further tester gets
their own user and device on your relay:

| Command | What it does |
| --- | --- |
| `add-user --records USER.toml` | Adds one user, bound to the `sub` your identity issuer gives them, as a member of an existing tenant |
| `add-device --records DEVICE.toml` | Adds one device, owned by an existing member, with the credential of its issued certificate |
| `add-credential --records CREDENTIAL.toml` | Adds a fresh key/certificate to an existing active device, keeps `previous_credential` through an explicit overlap of no more than 24 hours, and requires the new certificate expiry to extend the predecessor |
| `add-service --records SERVICE.toml` | Adds one service to an existing device, of the types in section 2.3 |
| `set-grant --records GRANT.toml` | Adds the grant of one user on one service, or replaces it (the revision goes up) |
| `set-body-zstd --tenant T --device D --service S --state on\|off` | Allows or refuses [compressed bodies](http-proxy.md#compress-bodies-inside-the-tunnel) for one `http-proxy-v1` service of a device |
| `revoke-grant --tenant T --user U --device D --service S` | Revokes one grant |
| `revoke-device --tenant T --device D` | Revokes a device, every credential and grant it has, and its owner lease |
| `revoke-credential --tenant T --device D --credential C` | Revokes one credential of a device, for example a lost key |
| `recheck-devices` | Changes no record: every relay reads the record of each connected device once more (see below). Takes `--config` only |

Each command also takes `--config`, the relay's own serving configuration,
exactly as `provision-catalog` does, and `--dry-run`. A dry run applies every
rule the write applies to the records themselves and contacts no Redis: the
service types and operations of section 2.3, the device certificate's SAN and
validity, and the no-wildcard rule. What depends on what the namespace already
holds (the tenant exists, the device's owner is an active member, every
identifier is new, the service a grant names has those operations) is checked
by the write. Each write is one Redis script, so it happens completely or not
at all. It refuses a namespace `provision-catalog` has not run on, a relay
configuration whose incarnation is not the active one, and any duplicate: an
existing user, `sub`, device, certificate key or service is refused by name and
nothing is overwritten. None of the commands changes the incarnation. Records
documents refuse unknown fields, like section 2.3's.

**Replacing one device credential.** Use `add-credential` only while the
predecessor is active, unrevoked and not expired. Create a fresh key and
certificate using the pending CSR above, then write a records document with `[credential]`
fields `tenant`, `device`, `owner`, `previous_credential`, a fresh `id`,
`certificate` and `overlap_until`. The certificate must be a leaf-first PEM
chain trusted by the relay's configured device CA and must carry the existing
device's role SAN. `overlap_until` must be future, no more than 24 hours ahead,
and no later than the earlier certificate expiry. The live write requires the
new expiry to extend the predecessor's catalog expiry. Run
`tunnel-relay add-credential --config PATH --records CREDENTIAL.toml --dry-run`
before reconciling and applying the live write. The dry run contacts no Redis;
the live atomic script rechecks the owner, device, predecessor, active
incarnation, duplicate credential/SPKI, existing overlap and expiry. It adds
the successor and shortens the predecessor to the overlap without changing
services or grants. A lost reply means the new credential may already be
registered. Check the stored ID and the signed public credential with
`relay.isDeviceCredentialActive` on a trusted embedded host, or reconcile
the operator inventory with authoritative state before another operation.
Never replay a write with an unknown outcome. Install the certificate and
restart `connect` only after confirmation, then verify a fresh session and epoch. A lost private key is still
replaceable while its catalog record is active because `previous_credential`
is an inventory ID; an expired or revoked predecessor is not. In that case
re-enrol with a new device UUID through `add-device`, `add-service` and
`set-grant`, reconciling the retained user/grant inventory first.

A second tester, in the tenant of `examples/m6-catalog.toml`. Their user:

```console
$ printf '[user]\ntenant = "11111111-1111-4111-8111-111111111111"\nid = "88888888-8888-4888-8888-888888888888"\ndisplay_name = "Second tester"\noidc_subject = "second-tester"\n' > trial/user-2.toml
$ tunnel-relay add-user --config trial/direct.toml --records trial/user-2.toml --dry-run
Catalog change is valid for namespace agent-tunnel-m1: add-user tenant=11111111-1111-4111-8111-111111111111 user=88888888-8888-4888-8888-888888888888 role=member. This dry run contacted no Redis authority and wrote nothing.
```

Their device is set up exactly as in section 2.1, with its own `device_id` and
export name, and its certificate is signed by the same issuer. The records
document names the owner and the certificate; like section 2.3's, the path is
relative to the document. The dry run refuses a certificate issued for another
device:

```console
$ mkdir trial-2
$ sed -e 's/33333333-3333-4333-8333-333333333333/99999999-9999-4999-8999-999999999999/' -e 's/44444444-4444-4444-8444-444444444444/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/' examples/m1-client.toml > trial-2/client.toml
$ tunnel-exit-node credentials create --config trial-2/client.toml --csr-out device.csr
Created local credential request at trial-2/device.csr and private key at trial-2/credentials/device-key.pem.
$ printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\nsubjectAltName=URI:urn:agent-tunnel:device:99999999-9999-4999-8999-999999999999\n' > trial-ca/device-2-ext.cnf
$ openssl x509 -req -in trial-2/device.csr -CA trial-ca/ca.pem -CAkey trial-ca/ca-key.pem -CAcreateserial -days 1 -extfile trial-ca/device-2-ext.cnf -out trial-2/device-cert.pem
$ printf '[device]\ntenant = "11111111-1111-4111-8111-111111111111"\nowner = "88888888-8888-4888-8888-888888888888"\nid = "99999999-9999-4999-8999-999999999999"\ndisplay_name = "Second tester device"\ncertificate = "device-cert.pem"\n' > trial-2/device.toml
$ tunnel-relay add-device --config trial/direct.toml --records trial-2/device.toml --dry-run
Catalog change is valid for namespace agent-tunnel-m1: add-device tenant=11111111-1111-4111-8111-111111111111 device=99999999-9999-4999-8999-999999999999 owner=88888888-8888-4888-8888-888888888888 credential=... spki_sha256=... credential_valid=.... This dry run contacted no Redis authority and wrote nothing.
$ sed 's/"device-cert.pem"/"..\/trial\/device-cert.pem"/' trial-2/device.toml > trial-2/wrong-device.toml
$ tunnel-relay add-device --config trial/direct.toml --records trial-2/wrong-device.toml --dry-run; echo "exit=$?"
tunnel-relay: invalid device certificate: its urn:agent-tunnel:device: SAN must name device.id 99999999-9999-4999-8999-999999999999
exit=1
```

Its service and the second tester's grant on it. The grant document names the
user, device and service; `set-grant` with the same four identifiers later
replaces it:

```console
$ printf '[service]\ntenant = "11111111-1111-4111-8111-111111111111"\ndevice = "99999999-9999-4999-8999-999999999999"\nid = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"\ntype = "echo"\ndisplay_name = "Second tester echo"\noperations = ["echo:invoke"]\n' > trial-2/service.toml
$ tunnel-relay add-service --config trial/direct.toml --records trial-2/service.toml --dry-run
Catalog change is valid for namespace agent-tunnel-m1: add-service tenant=11111111-1111-4111-8111-111111111111 device=99999999-9999-4999-8999-999999999999 service=aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa service_type=echo operations=echo:invoke. This dry run contacted no Redis authority and wrote nothing.
$ printf '[grant]\ntenant = "11111111-1111-4111-8111-111111111111"\nuser = "88888888-8888-4888-8888-888888888888"\ndevice = "99999999-9999-4999-8999-999999999999"\nservice = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"\noperations = ["echo:invoke"]\n' > trial-2/grant.toml
$ tunnel-relay set-grant --config trial/direct.toml --records trial-2/grant.toml --dry-run
Catalog change is valid for namespace agent-tunnel-m1: set-grant tenant=11111111-1111-4111-8111-111111111111 user=88888888-8888-4888-8888-888888888888 device=99999999-9999-4999-8999-999999999999 service=aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa grant_operations=echo:invoke. This dry run contacted no Redis authority and wrote nothing.
```

Revocations take identifiers, not a document. `add-device` prints the
credential identifier `revoke-credential` needs:

```console
$ tunnel-relay revoke-grant --config trial/direct.toml --tenant 11111111-1111-4111-8111-111111111111 --user 88888888-8888-4888-8888-888888888888 --device 99999999-9999-4999-8999-999999999999 --service aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa --dry-run
Catalog change is valid for namespace agent-tunnel-m1: revoke-grant tenant=11111111-1111-4111-8111-111111111111 user=88888888-8888-4888-8888-888888888888 device=99999999-9999-4999-8999-999999999999 service=aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa. This dry run contacted no Redis authority and wrote nothing.
$ tunnel-relay revoke-device --config trial/direct.toml --tenant 11111111-1111-4111-8111-111111111111 --device 99999999-9999-4999-8999-999999999999 --dry-run
Catalog change is valid for namespace agent-tunnel-m1: revoke-device tenant=11111111-1111-4111-8111-111111111111 device=99999999-9999-4999-8999-999999999999. This dry run contacted no Redis authority and wrote nothing.
```

Then, against your Redis, the writes. **Shape-only:** they write Redis, which
`--check docs` does not have; `--check docs-redis` runs the commands shown
below in this order with this bundle's binaries. The same-device
`add-credential` handoff is covered by the M6-C56 process gate described in
the runtime guide. `scripts/m6-provisioning-verify.sh` runs
the four additions, `revoke-grant` and `revoke-device` end to end against a
real Redis while `serve` is running, and `revoke-credential`'s refusal of a
credential that is no longer active:

```sh shape-only
tunnel-relay add-user --config /etc/agent-tunnel/relay.toml --records /etc/agent-tunnel/user-2.toml
tunnel-relay add-device --config /etc/agent-tunnel/relay.toml --records /etc/agent-tunnel/device-2.toml
tunnel-relay add-service --config /etc/agent-tunnel/relay.toml --records /etc/agent-tunnel/service-2.toml
tunnel-relay set-grant --config /etc/agent-tunnel/relay.toml --records /etc/agent-tunnel/grant-2.toml
tunnel-relay set-body-zstd --config /etc/agent-tunnel/relay.toml --tenant 11111111-1111-4111-8111-111111111111 --device 99999999-9999-4999-8999-999999999999 --service aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa --state off
tunnel-relay revoke-grant --config /etc/agent-tunnel/relay.toml --tenant 11111111-1111-4111-8111-111111111111 --user 88888888-8888-4888-8888-888888888888 --device 99999999-9999-4999-8999-999999999999 --service aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa
tunnel-relay revoke-device --config /etc/agent-tunnel/relay.toml --tenant 11111111-1111-4111-8111-111111111111 --device 99999999-9999-4999-8999-999999999999
tunnel-relay revoke-credential --config /etc/agent-tunnel/relay.toml --tenant 11111111-1111-4111-8111-111111111111 --device 99999999-9999-4999-8999-999999999999 --credential bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb
```

Each addition prints `Added to namespace ...:` and the identifiers it wrote.
**Keep `add-device`'s output:** the `credential=` identifier it prints is
what `revoke-credential` needs, and no command lists credentials.
`set-grant` prints `Added grant` or `Replaced grant` with the grant's
`revision=`. Each revocation prints what it revoked. A refusal exits `1` and
names the record, for example `add-user refused for user ...: catalog
conflict: user already exists`, `set-body-zstd refused for service ...` for the
echo service above, which has nothing to compress, or `revoke-grant refused: no grant (...) in
this namespace`. `set-grant` refuses a revoked device ("the device is
revoked"). A revoked device's identifier cannot be added again, because
its lease fence must never go backwards, so give a replacement device a new
UUID. As with `provision-catalog`, a first SIGTERM or Ctrl-C lets a command
finish, and a second abandons it with exit `130` and an unknown outcome.

**When a change takes effect.** The relay caches no catalog record. Every
device connection looks up its certificate's key, and every consumer request
looks up the user and authorizes the grant, in Redis. So:

* **A new user, device, service or grant** is used by the next connection or
  request, with no restart. Measured in 8 runs of the end-to-end gate at
  `72ae080`, with `serve` running throughout: the first request after
  `set-grant` was served every time, 16 to 226 ms after the command exited
  (six of the eight under 30 ms), and the second device's first echo was
  served 131 to 145 ms after its `connect` started.
* **`revoke-grant`**: the next request is refused (`403` or `404`). Measured:
  the first request after the command was refused every time, 9 to 26 ms
  after it exited. A request already admitted keeps the authorization it was
  given for at most 5 seconds.
* **`revoke-device` and `revoke-credential`**: the next request is refused,
  and the relay also **closes the device's live session** at its next
  maintenance check, with close reason `AUTHORIZATION_REVOKED`. That holds
  even when a lease renewal lands on the same check: `revoke-device` deletes
  the device's owner lease, and before the M6-C31 review such a check
  reported `OWNER_FENCED` instead. Every 500 ms each relay asks Redis which
  devices changed, and reads those first, so the bound is about 500 ms plus
  two Redis round trips, however many devices are connected (M6-C900). A
  revocation by a tool of a release before that names no device; the relay
  then reads all its devices, a quarter every 500 ms, so within about 2 s. Measured for `revoke-device`: the first request after it was
  refused every time, and the session closed 102 to 486 ms after the command
  exited; the device then reported the refused reconnect, `connect` exiting
  `3` with a non-retryable `CREDENTIAL_ERROR`. `revoke-credential` uses the
  same maintenance check but its session close was not measured.

**A record changed in Redis by hand** tells no relay about it, and a revoked
device could stay connected for 45 to 75 seconds, until its record is read
again in turn. Use the commands above instead. If it has happened, or if you
restored data into a Redis that kept running, have every relay read all its
devices now (within about 2 s):

```sh shape-only
tunnel-relay recheck-devices --config /etc/agent-tunnel/relay.toml
```

**Not supported in this alpha:** a second tenant, changing or deactivating a
user or a membership, changing a service's type or operations, and
reactivating a revoked device or credential. A revoked or expired predecessor
cannot be passed to `add-credential`; re-enrol it as a new device after
reconciling the current inventory. Since M6-C35 `provision-catalog` cannot
leave a namespace partly provisioned; one left partly written by an earlier
`tunnel-relay` can take these additions, but it is still not repaired.

## 3. Deployment

Redis is the only coordination store. There is no second store and no local
catalog. One Redis primary serves every relay; use its managed primary DNS name
with cluster mode off, not a cluster-mode/read-only/failover endpoint; there is
no automatic failover.

For end-user deployments, keep Redis, `tunnel-relay`, `tunnel-authority` and
any public Node/HTTP server on controlled server hosts. Install
`tunnel-exit-node` (or `@agentuplink/client-napi`) on each enrolled desktop;
the desktop opens outbound control/data connections and retains its private
key. The relay and server do not receive desktop private keys. Computer-use
acceptance belongs on a dedicated disposable VM, not an operator's active
desktop.

### 3.1 One relay

Validate the serving configuration first. `check-serve-config` applies every
rule `serve` applies to the document, but it opens no socket, contacts no
Redis, and reads no credential file:

```console
$ tunnel-relay check-serve-config --config trial/direct.toml
Relay serving configuration is valid: consumer_bind=127.0.0.1:8443 device_bind=127.0.0.1:9443 cluster=absent recovery=absent. ...
$ tunnel-relay check-serve-config --config trial/client.toml; echo "exit=$?"
tunnel-relay: invalid relay TOML: unknown field `credentials` ...
exit=1
```

The relay exits `0` or `1`, and `130` when a stop request ends `serve` before an orderly completion or a second one abandons a writing command (section 4). It does not otherwise use the client's exit-code table.
`examples/m1-relay.toml` sets no `boot_id`, and neither should you (bundles
from before M6-C40 shipped `boot_id = "replace-with-a-unique-boot-id"`: if
your configuration was copied from one, **delete that line**). A `boot_id`
must be fresh for every process ([cluster.md](cluster.md)), so a fixed value
written into a configuration file is reused on every restart. Without the line,
`serve` generates a fresh one each time it starts (measured: `check-serve-config`
and `serve` both accept a configuration without it; M6-C61). A fixed value
also turns off the recovery below after a crash: a restarted relay takes its
dead predecessor's devices over only when its `boot_id` differs (M6-C40).

Then start it. **Shape-only:** this command needs your provisioned files and a
provisioned Redis namespace (section 2.3). `scripts/m6-provisioning-verify.sh`
runs it end to end:

```sh shape-only
tunnel-relay serve --config /etc/agent-tunnel/relay.toml
```

Once in each `rotation.interval_seconds`, the device's data socket rotates.
Around that moment a new request can be refused with `503`
`{"code":"PEER_UNAVAILABLE",...,"retryable":true,"retry_after_ms":250}`, even on
a single relay. Consumers must retry it. In a 32-minute run this happened at 4
of 7 MCP rotations (M6-C64; what a consumer should see there is still open as
M3-15).

`serve` stops on SIGTERM or SIGINT (Ctrl-C), the same way for both: it prints
`tunnel-relay stopping: signal=SIGTERM`, drains its listeners and, in a
cluster, its peer and membership tasks, prints `tunnel-relay stopped:
signal=SIGTERM` and exits `0` (measured on a one-node cluster; M6-C23; and on
a one-node relay without `[cluster]`, for both signals, in a dogfood run; M6-C60). A stop
request during startup exits `130` with nothing bound. It logs JSON lines to
stderr; set `RUST_LOG` (default `info`) to change the level.

The device side runs in the foreground until it stops. **Shape-only:**

```sh shape-only
tunnel-exit-node connect --config /etc/agent-tunnel/client.toml --json
```

`connect` **reconnects by itself** (M6-C23). When the relay cannot be
reached, or a session ends because the relay restarted or the network
dropped, it waits and tries again: about 1 s, then doubling to a 60 s cap,
each delay jittered so devices that lost the same relay do not return
together. Under `--json` it prints a `disconnected` and a `backoff` event for
each failure, `reconnecting` when it tries again and `reconnected` (then the
usual `ready`) when a new session is up. Causes no retry can fix -- a bad
profile, a relay certificate your `server_ca` does not trust, a relay that
refuses the device certificate, a device certificate that has expired -- exit
at once with their own status. A certificate that is only not yet valid on
somebody's clock is clock skew and is retried, with a message saying so. The
full classification and its reasons are in
[runtime.md](runtime.md#reconnecting-connect). The profile's `[reconnect]`
table sets the policy. This rehearsal gives up after one retry so it ends:

```console
$ sed 's#wss://relay.example.test/#wss://127.0.0.1:9/#' trial/client.toml > trial/unreachable.toml
$ printf '\n[reconnect]\ninitial_delay_ms = 100\nmax_delay_ms = 200\nmax_attempts = 1\n' >> trial/unreachable.toml
$ tunnel-exit-node connect --config trial/unreachable.toml --json; echo "exit=$?"
{"schema_version":1,"command":"connect","ok":true,"result":{"state":"disconnected","attempt":1,"sessions":0,"code":"TRANSPORT_ERROR","message":"websocket handshake failed"},"error":null}
{"schema_version":1,"command":"connect","ok":true,"result":{"state":"backoff","attempt":1,"sessions":0,"code":"TRANSPORT_ERROR","delay_ms":...},"error":null}
{"schema_version":1,"command":"connect","ok":true,"result":{"state":"reconnecting","attempt":1,"sessions":0},"error":null}
{"schema_version":1,"command":"connect","ok":false,"result":null,"error":{"code":"TRANSPORT_ERROR","message":"websocket handshake failed (gave up after 1 consecutive reconnect attempts)","retryable":true}}
exit=4
```

With `--no-reconnect` (or `enabled = false` in `[reconnect]`) the first
failure is the exit, as it was before M6-C23, for a supervisor that prefers
to own restarts:

```console
$ tunnel-exit-node connect --config trial/unreachable.toml --json --no-reconnect; echo "exit=$?"
{"schema_version":1,"command":"connect","ok":false,"result":null,"error":{"code":"TRANSPORT_ERROR",...,"retryable":true}}
exit=4
```

When the relay is stopped or restarted (SIGTERM or SIGINT), the relay logs
the session closed with reason `SHUTDOWN`, but the device sees only
`{"code":"TRANSPORT_ERROR","message":"control read failed","retryable":true}`,
the same as a network failure (measured in a dogfood run; M6-C60). With
reconnect on, that is a `disconnected` event and the device reconnects when
the relay returns (measured: under a second after an orderly restart); with
`--no-reconnect` it is the exit, status `4`, and restarting it is up to
whatever runs it (section 4). A `connect` started again straight after a
relay restart was admitted at once. A second `connect` for a device whose
session is still live exits `7` with `OWNER_BUSY`.

**After a network change while the relay stays up** -- a laptop waking on
another network, a NAT or VPN change -- the relay notices within a stated
bound (M6-C68). It sends a WebSocket Ping on every device control socket
every **10 s** and ends a session from which nothing at all -- no message,
no Ping, no Pong -- has arrived for **30 s**; its log line carries
`phase="control_liveness_timeout"` and the closure is counted under cause
`liveness_timeout` in the relay's task-closure diagnostics. That releases the
device's owner slot exactly as a device's own close does, so the client,
refused `OWNER_BUSY` meanwhile, is readmitted at its next attempt: measured
at about 30 s after the path was cut, well inside the client's 60 s
`OWNER_BUSY` window. The bound is 30 s from the device's last frame plus the
relay's 5 s disconnect hand-off; neither value is configurable (both are
`tunnel-protocol` constants, `DEVICE_CONTROL_PING_INTERVAL` and
`DEVICE_CONTROL_IDLE_TIMEOUT`). A healthy idle device is not affected: it
answers each Ping. Anything between a device and the relay -- a load
balancer or proxy in TCP passthrough, as on Fly -- sees a control frame at
least every 10 s, so an idle timeout of 30 s or more there never reaps a
live control session. The same 30-second inbound deadline applies when the
device's control socket enters through a non-owner relay: the ingress cancels
both halves of its private control stream, allowing the remote owner to release
the session. The local three-relay CLI gate measures old-owner release within
35 seconds and a second ready event from the same process within 40 seconds
with its retry delay capped at one second. Full candidate acceptance remains
tracked under M6-C68.

Two limits (runtime.md has the detail). **After a relay crash**, the relay's
claim on the device outlives it in Redis for up to the owner lease (30 s by
default). **A restart in place recovers at once** (M6-C40): the restarted
relay, with the same `node_id` and a fresh `boot_id`, takes its dead
predecessor's devices over as they reconnect, so a device is back at its next
attempt after the relay is listening, as after an orderly stop (measured:
172 to 290 ms in five runs with the gate's 1 s backoff ceiling; the gate
bounds it at 10 s and requires that no reconnect was refused `OWNER_BUSY`;
before this the device waited out the lease, about 30 s). **A relay that
stays dead still costs its lease:** until it lapses the device is refused
`OWNER_BUSY` by every other relay, because a dead relay cannot be told from
an unreachable one any sooner. The same mechanism means **only one process
may run with a given `node_id`**: start a second one and it takes the
devices, while the first logs `phase="node_fenced"` once, ends its sessions,
answers `/readyz` `503` and refuses everything for as long as the second
runs; it does not exit ([cluster.md](cluster.md), "Node boot fence"). It
serves again by itself, logging `phase="node_fence_recovered"`, when the
second is gone: within about 5 s after the second stops with SIGTERM, and
within about 67 s after the second is killed, or stops without finishing
its shutdown (its marker in Redis has to lapse first). A second process that
**crash-loops** takes the devices away again at every restart: the first
logs `phase="node_fenced"` and `phase="node_fence_recovered"` in turn and
`node_fence_recoveries_total` rises; stop the failing process. `/healthz` stays `200` throughout, so a liveness probe
does not restart it; restarting it would make *it* the newest process and
take the devices back. **A refusal after TLS** -- a revoked or
inactive catalog credential, a `device_id` that does not match the
certificate, a protocol version the relay does not speak -- looks to the
client like a relay that dropped the connection, and is retried (M6-C38).
On a single relay the identity refusals -- a revoked, expired or unknown
credential, a `device_id` mismatch -- now close with a typed reason and exit
`3` without a retry (M6-C32, measured with reconnect on); a protocol-version
refusal and a cluster relay's unknown-key refusal (M6-C43) are still retried. Each retry prints its `disconnected` and `backoff` events with
the cause, and `attempt` counts them; set `max_attempts` if a supervisor
should see it fail.

### 3.2 Health endpoints and load balancers

The consumer listener serves two unauthenticated endpoints. Their bodies are
deliberately minimal:

| Endpoint | Answers | Meaning |
| --- | --- | --- |
| `GET /livez` | `200 {"status":"live"}` | The process answers HTTP. It consults nothing else. |
| `GET /readyz` | `200 {"status":"ready"}` or `503 {"status":"unready"}` | Whether this relay should receive new public work |

A relay without `[cluster]` is ready only while its Redis authority can
serve (M6-C67). A background check runs once a second: the same read-only
active-incarnation and Redis-run check `serve` makes at startup, on the
relay's ordinary Redis connection, bounded at 5 s. `/readyz` only reads the
last result and never reaches Redis itself. The relay answers `503
{"status":"unready"}` within one check (at most about 6 s) of Redis stopping
answering, being stopped, or coming back refused, and `200` again after the
first check that succeeds. A refused namespace stays `503`:
`class=run_changed` (Redis restarted and nothing re-attested it: run
`rebind-redis-run`, section 4, and the same process is ready again within
about a second; a relay with `redis_restart_continuity_seconds` re-binds by
itself when it may), `class=unbound` (Redis came back without its data),
`class=continuity` or `class=persistence`. Each change to not ready is logged
once, in fixed words, as `relay Redis authority unavailable; not ready` with
that `class`, at `warn`. Before M6-C67 such a relay answered `200` on
`/readyz` while every request got `503` `AUTHORIZATION_UNAVAILABLE`, and
builds without that fix still do. Measured locally with the shipped binaries
and a Redis container paused, stopped, restarted and replaced by an empty
one (`scripts/m6-redis-restart-verify.sh`). A cluster relay
is ready only while its membership is current, each required peer route is
probed reachable or its peer is confirmed stopped by a lapsed liveness beacon
(E1-14; see [cluster.md](cluster.md#relay-liveness-beacon-and-the-absent-peer-excuse)),
it has capacity, **and its set of approved peer keys is not
empty** (M7-C89). Before M7-C89, a relay whose membership went unready had the
set emptied and already reported `unready`; the fault was on **recovery**: when
membership returned to ready, nothing republished the set until the next peer
refresh tick, so for that interval (`min(membership_reconcile_seconds, 5 s)`
plus any probe pass in flight) the relay answered `ready` while refusing every
request that needed another relay. `/readyz` and public admission are now the
same check and it reads the set every peer dial reads. **A non-empty set is
necessary for a peer dial, not sufficient:** a set that lacks one peer's key
still reads ready, and a dial to that peer then fails its TLS pin check.

**Clock offset (M7-C175).** Every relay, with or without `[cluster]`, also
answers `503` while its wall clock is more than **5 s** from the Redis server
clock, the cluster clock-skew bound ([cluster.md](cluster.md), M7-C173). A
background task reads Redis `TIME` every 5 s (bounded at 5 s) and publishes
the offset on the metrics listener (section 5). Above 2 s it logs `relay clock
offset from Redis is above the warning threshold` at `warn` with `offset_ms`
and stays ready; above 5 s it logs `relay clock offset from Redis exceeds the
cluster clock-skew bound; not ready` and answers `503` until a measurement is
back within 5 s (`relay clock offset back within the bound; readiness
restored`). Each is logged once per change. Readiness changes only after two
consecutive samples on the other side of 5 s, in either direction, and a
sample whose round trip exceeds 750 ms is discarded. A failed `TIME` read
changes nothing but a counter.

Three consequences to plan for:

- **The bounds are not symmetric.** `/readyz` goes `503` beyond 5 s either
  way, but the Redis authority accepts a caller timestamp up to 5 s ahead of
  Redis and up to 7 s behind it (its 2 s reply deadline plus the skew). So a
  relay 5-7 s behind Redis is out of rotation while its authority reads still
  succeed; a relay more than 5 s ahead is out of rotation and also refused by
  Redis.
- **Redis's clock is the reference for the whole fleet.** A step in the Redis
  host's clock, or a failover to a Redis whose clock differs by more than 5 s,
  makes every relay's offset exceed the bound at once and takes the whole
  fleet out of rotation until Redis's clock is corrected. Keep the Redis
  host's clock disciplined exactly like the relays'.
- **`max_clock_skew_seconds` does not change this check.** A stricter
  `[cluster]` `max_clock_skew_seconds = 1` tightens signed membership
  verification only; the Redis authority scripts and this readiness check
  stay at the fixed 5 s bound.

Fix the host clock (NTP) rather than the bound. This is exercised with an injected clock
(`crates/tunnel-relay/src/clock_offset_tests.rs`) and against the local Redis
for `TIME` itself; it was not exercised by stepping a real host clock.

What a load balancer should do:

- Route new public traffic only to relays that answer `200` on `/readyz`.
  Leave `/livez` to the process supervisor for restart decisions. Do not use
  it for routing.
- Expect short `503` episodes during ordinary operation. A single relay goes
  `503` for as long as its Redis authority is unavailable, which is exactly
  when it could serve nothing. After a membership
  change, readiness can stay `503` until the next peer refresh tick
  (`min(membership_reconcile_seconds, 5 s)` plus any probe pass in flight);
  M7-C91 would shorten this. Mark a relay down only after several consecutive
  failures.
- Health checks prove nothing about the private HTTP/3 peer path, which runs
  over UDP between relays ([runtime.md](runtime.md#debugging-and-deployment-contract)).
- The default device listener requires direct TLS or layer-4 passthrough and
  the strict AWS-LC/TLS-1.3/ML-DSA-65 direct profile with the
  `X25519MLKEM768` hybrid exchange. The separate [CloudFront profile](cloudfront.md)
  authenticates the origin peer and verifies the viewer certificate on every
  WebSocket upgrade as an explicit classical-mTLS compatibility exception. A
  generic HTTP proxy cannot supply this proof. [deploy-fly.md](deploy-fly.md)
  uses layer-4 passthrough on Fly.io with TCP
  services that have no handlers, for the consumer listener as well, because
  the relay terminates consumer TLS itself.

A relay that is not ready refuses public work with `503` and
`not_dispatched`, so nothing is executed and lost. Open rows on this path:
M7-C86 and M7-C90 (when a relay withdraws peer trust) and M7-C80, M7-C81 and
M7-C83 (membership re-signs).

**Connection limit (M6-C153).** Each public listener serves at most
`listener_max_connections` connections at once (a top-level key, default 64,
`1..=4096`, applied to the consumer and device listeners separately). A
keep-alive connection counts for as long as it stays open. A connection over
the limit is answered, not reset:

```text
HTTP/1.1 503 Service Unavailable
retry-after: 1
connection: close
{"code":"CONNECTION_LIMIT","execution":"not_dispatched",
 "message":"relay listener connection limit reached",
 "retryable":true,"retry_after_ms":1000}
```

Nothing was dispatched, so a client may retry after `Retry-After`. The relay
does this TLS work for at most `listener_refusal_margin` extra connections at
a time (default 16, `0..=256`), each for at most 5 s. Beyond that it stops
accepting and the kernel's listen backlog holds further connections until a
slot frees; `0` means no work over the limit, only the backlog. The relay logs
`refusing connection over the listener connection limit` at `info` with
`phase=listener_capacity` and the `listener`, rate limited per listener.
A health check that lands while the listener is full gets this `503` too;
tell it from `/readyz`'s `503 {"status":"unready"}` by the body, or give
health checks headroom by raising the limit. Before M6-C153 such a connection
was dropped before TLS and the client saw a connection reset. Design and
rationale: [runtime.md](runtime.md#connections-over-the-limit-m6-c153).

**Clients must honour `retry_after_ms` (M6-C194).** A client that reconnects
at once after `CONNECTION_LIMIT` costs the relay a TLS handshake per attempt,
and without back-off those refusals took about two thirds of a relay's CPU on
a saturated host (M6-C182) and raised other users' latency about 17×
(M6-C183); with back-off the served rate held within 5% of its plateau. Every
client must wait at least the refusal's `retry_after_ms` (or `Retry-After`,
in seconds) before its next attempt. The shipped clients: `tunnel-exit-node
connect` treats a `CONNECTION_LIMIT` refusal of its WebSocket upgrade as a
retryable transport failure and never retries sooner than the hint (it adds
its own backoff to `retry_after_ms`, which it caps at 300 s, so that everyone
who was refused at once comes back spread out; since M7-C176 it reads `Retry-After` as digits only and takes a body's code from either a flat `code` or the filesystem contract's `error.code`, so a contract-shaped `503` such as `ROTATION_FREEZE` is never mistaken for a connection limit). The Rust demo clients
(`mcp-demo-client`, `acp-demo-client`) have no retry loop of their own: a
refusal ends the demo with an error. The TypeScript
client (`packages/client`) retries nothing itself; since M6-C200 it reports
the refusal as its own code, `CONNECTION_LIMIT`, with `retryAfterMs` read the
same way (body, then `Retry-After`, then 1 s, capped at 300 s), and a caller or
SDK wrapper that retries a fresh connect after it must wait `retryAfterMs`
first (`packages/client/README.md` in the source tree; the release archive
does not carry the TypeScript client). The soak harness (`scripts/m6-soak.py`) deliberately
does not back off unless given `--honor-retry-after`: it models a misbehaving
client.

**Turnover while full (M6-C193).** While the consumer listener is full (a
connection arrived with every permit held within the last second), a served
keep-alive connection is closed after its current response once it has lived
between half and all of `listener_turnover_max_age_seconds` (default 10,
`1..=3600`; drawn per connection) or served `listener_turnover_max_requests`
(default 1000, `1..=1000000`) since that pressure began: `Connection: close` on HTTP/1.1, a graceful GOAWAY on HTTP/2.
No response or upgraded connection is cut. Each connection's age limit is
drawn between 50% and 100% of `listener_turnover_max_age_seconds`, so
connections are recycled continuously rather than in bursts. A connection over
the limit waits for a freed permit, see below. Clients must therefore expect a
keep-alive connection to be closed after a complete response while the relay
is busy, and reconnect; every HTTP client library does. The device listener
never does this. Outside pressure nothing changes. This bounds how long a
late client is shut out, not each user's share: see
[runtime.md](runtime.md#turnover-while-the-consumer-listener-is-full-m6-c193).
The consumer listener also resumes TLS 1.3 sessions (stateless tickets, no
early data) unless `consumer_tls_client_ca` is set, so these reconnects are
cheaper for clients that resume.

A connection without work is closed too while the listener is full, once it had
none for `listener_turnover_max_age_seconds` (M6-C945). Work is a request that is
being answered, an answer that waits for its own source, such as a quiet event
stream, or an answer of which the client takes at least 16 KiB in that time.

**Who gives way first (M6-C946).** A connection that arrives at a full listener
gets a place in this order:

1. The place of a connection that hasn't shown yet who it is from. On the
   consumer listener a request with a valid token shows it, on the device
   listener a client certificate. Such a connection is closed at once, but never
   within two seconds of the start of its handshake, or half a second while 256
   wait. The address with the most of them gives way first, and of these the
   oldest. An IPv6 address counts as its /64.
2. On the consumer listener, the place of a connection without work, as above.
3. There too, the place of a caller with a valid token whose client has stopped
   taking an answer, such as a paused download. That happens only once no new
   connection has got a place for three times
   `listener_turnover_max_age_seconds`, 30 s by default. The download ends early
   then.

`tunnel_relay_listener_made_room_total{listener}` counts the first, and
`tunnel_relay_listener_untaken_answers_total{listener}` the answers that ended
early. To give paused downloads longer, raise
`listener_turnover_max_age_seconds`. If a listener is often full, raise
`listener_max_connections`. While it has room, nothing is closed for any of this.

Until a place is free a new connection waits, 10 seconds at most and 256 at one
time on each listener. A free place goes to the address that holds and waits for
the fewest. If callers with valid tokens, or devices, hold every place and none
comes free, `503 CONNECTION_LIMIT` follows after half a second or more.

Each new connection costs a handshake, so while thousands a second arrive calls
are slower: with a relay on two cores a typical one took 53 ms in place of 4.

The relay goes by the address that it sees. Behind a proxy or a content network
that is the front's own address, and callers of one office or mobile network
share one too. They then have no better place than any other from there. So let
the front limit connections for each client itself.

**Open-file limit (M6-C155).** The two public TCP listeners can hold
`2 x (listener_max_connections + listener_refusal_margin)` sockets
(160 with the defaults), and each 256 more that wait for a place. The startup check also reserves
`2 x max_devices + 8` for upgraded sockets, including scheduled replacements.
At the default 1,024 devices this adds 2,056, for a total of **2,728**.
Enabling MASQUE adds one shared QUIC socket. Each of its HTTP/2 connections
keeps a place in the device TCP pool, or one of its device's, until it is
closed. The default warning threshold becomes **2,729**. `[public]` adds 4,096
connections for its listener and as many for `[public.connect] bind`; its
devices are among `max_devices`. A relay for public addresses alone counts only
these and its devices, **6,152** with the defaults.
[MASQUE listener capacity](device-transports.md#size-a-direct-masque-listener)
also constrains the number of concurrent sessions. Allow
extra capacity for Redis, private peers, metrics and open files. At startup the relay prints `tunnel-relay
warning: open-file soft limit N is below the M descriptors ...` when the soft
`RLIMIT_NOFILE` is lower. Raise it before raising `listener_max_connections`:
`ulimit -n 8192` in the shell that starts the relay, or `LimitNOFILE=` in the
systemd unit. If descriptors still run out, `accept` fails with `EMFILE` or
`ENFILE`. The relay no longer exits when that happens (before M6-C155 it
did). It logs `accept failed; backing off and continuing to serve` at `warn`
with `phase=accept_error` and a fixed `class` (rate limited per class), waits
100 ms and keeps serving. `ENOBUFS` and `ENOMEM` are handled the same way. A
client that aborts or resets before the relay accepts it (`ECONNABORTED`) is
not an exhaustion signal: the relay retries at once, without a pause, and
logs only at `debug`. On macOS the kernel closes the connection whose
accept failed; on Linux it stays queued.

### 3.3 A cluster

**A cluster requires a separately operated authority and deployment-specific trust**
(M6-C22). The combined service is described in [Online authority](authority.md). Each
relay also needs:

- a peer certificate and key, and the CA for other relays' peer certificates;
- the public keys of your **membership publisher**, which signs every relay's
  membership record and writes it to Redis;
- an **HTTPS checkpoint authority** that returns a signed, nonce-bound
  checkpoint when the relay starts.

`tunnel-authority serve` supplies both functions from one independent durable
approval state. The deployment/operator/recovery acceptance remains open; a
local process gate does not establish a production rollout. The contract is in
[cluster.md](cluster.md#relay-trust-bootstrap-and-redis-key-distribution).

The checkpoint client supports mTLS through the paired
`cluster.checkpoint_authority_client_cert_chain` and
`cluster.checkpoint_authority_client_private_key` paths shown in the example.
Use this relay's HTTPS client identity; keep publisher and CA signing keys off
relay hosts. Set the client key to mode 0600 on Unix; it must be a regular file
without group/other permissions or symlink path components. A missing or invalid
configured identity refuses startup; the client never falls back to an anonymous request. Both
paths may be omitted for compatibility with an existing external authority,
but `tunnel-authority serve` requires mTLS and current node/SPKI approval.

The configuration and the relay's local state can still be prepared and checked.
`examples/m7-cluster-relay.toml` is a complete placeholder configuration. Note
that it has no `boot_id`: cluster mode refuses one and generates a fresh one per
process:

```console
$ tunnel-relay check-serve-config --config examples/m7-cluster-relay.toml
Relay serving configuration is valid: ... cluster=configured recovery=configured. ...
```

Each relay keeps two local state files that must survive restarts and
upgrades, and must **never** be reset or restored from an older copy. Both are
created once, explicitly, in an owner-only directory. `serve` opens them and
never creates them:

```console
$ mkdir -m 700 state
$ tunnel-relay initialize --config examples/m7-cluster-relay.toml
Initialized membership version state for deployment example-deployment node relay-a.
$ tunnel-relay initialize --config examples/m7-cluster-relay.toml; echo "exit=$?"
tunnel-relay: membership state already exists
exit=1
$ tunnel-relay recovery-initialize --config examples/m7-cluster-relay.toml
Initialized recovery approval fence for deployment example-deployment namespace agent-tunnel-cluster.
```

`membership_version_state_path` records the highest membership version the
relay has accepted, so a restarted relay cannot be fed an older signed snapshot.
`recovery.fence_path` records the highest recovery approval consumed. Starting
each relay is the `serve` command from section 3.1.

#### 3.3.1 External authorities and offline recovery signing

Run authority operations under a separate operator identity and on a separate
host from ordinary relays. Membership publisher, recovery approval and CA
private keys stay outside Redis and normal relay configuration. Install only
public verification material on relay hosts. A signature does not grant device
enrolment or consumer permissions.

The three authority wire formats use schema version 1, Ed25519 signatures and
the library's canonical compact JSON, with no trailing newline. The signed body
includes `publisher_key_id` and every claim except `signature`; the signature
is base64url without padding. Use the existing encoders, because arbitrary JSON
sorting or reformatting changes the canonical bytes. Records are at most 16 KiB
with at most a 60-second lifetime and five-second verifier clock skew. Recovery
activation additionally enforces the window strictly against Redis `TIME`.

The membership publisher signs `MembershipRecord` with
`tunnel_cluster::membership::sign_membership_bytes`. Its fields are
`schema_version`, `deployment_id`, `deployment_incarnation`, `node_id`,
`record_version`, `roles`, `peer_endpoint`, `server_name`, `keys`, `issued_at`,
`not_before`, `expires_at`, followed by `publisher_key_id` and `signature`.
The initial role is `relay_peer`; endpoints must be approved private HTTP/3
addresses. A deployment permits at most 32 nodes, with at most two keys per
node. Each key has `key_id`, lower-case `spki_sha256`, `not_before`, `expires_at`
and `revoked`. The publisher uses authenticated Redis TLS and a separate ACL
restricted to `tunnel-catalog:<namespace>:membership:operator:*`. Its atomic
directory update uses `EVAL` with `HGET`, `HLEN`, `HSET` and `EXPIRE` on those
keys. Use `RedisMembershipPublisher::publish_signed_membership_for_node`;
ordinary relays must not have this write permission. An attempted publication
spends the version even when its reply is lost: sign a higher version for the
next attempt.

The checkpoint client POSTs JSON with `deployment_id`,
`deployment_incarnation` and its fresh `nonce` to the configured HTTPS URL.
HTTP 200 must carry exact `SignedMembershipCheckpoint` bytes. Its fields are
`schema_version`, `deployment_id`, `deployment_incarnation`,
`checkpoint_version`, `nonce`, `minimum_versions`, `issued_at`, `not_before`,
`expires_at`, followed by `publisher_key_id` and `signature`.
`minimum_versions` is an ordered map of authorized node IDs to minimum record
versions. The authority signs only the current operator-approved state for the
requested deployment/incarnation and binds it to the request nonce; the caller
cannot choose its own authorized version map. Use
`tunnel_cluster::membership::sign_checkpoint` and its encoder. HTTPS CA trust
is separate from Ed25519 signing trust. The current client uses the AWS-LC
provider with TLS 1.3 and HTTP/1.1, with TLS resumption and early data
disabled. This authority HTTPS client is server-authenticated and distinct
from the strict ML-DSA-65 direct device and private-peer profiles.

`tunnel-authority serve` combines continuous publishing and the checkpoint
responder with a private durable allocator (M6-C234). Follow [Online authority](authority.md)
for explicit initialization, stop/approve/restart updates, separate credentials,
the stable lock and fixed trust lifetimes. It requires both HTTPS client paths
above; invalid identities never fall back to anonymous requests. Recovery signing
below remains offline and uses a different private key. M6-C22 remains open for
the complete three-relay deployment, operator and recovery acceptance.

Unix server bundles include `tunnel-authority` for the offline recovery part: `generate-key` and
`sign-recovery-approval`. It cannot observe Redis, reconcile a restored catalog,
prove quiescence or activate an incarnation. Generate a recovery-only key on the
authority host. The private file is strict PKCS#8 v2 Ed25519 DER; ordinary
OpenSSL PKCS#8 v1 output is not accepted by the existing parser. The generated
public file has schema `{"schema_version":1,"keys":[{"key_id":"ID","public_key":"HEX"}]}`,
where `HEX` is a 64-character lower-case public key. Install only this public
file at the relay's recovery trusted-keys path.

An unsigned recovery approval has exactly these fields:

| Field | Requirement |
| --- | --- |
| `schema_version` | `1` |
| `deployment_id`, `redis_namespace`, `redis_run_id`, `deployment_incarnation` | Exact values from the independently reviewed `recovery-observe` output |
| `catalog_digest` | The observation's 64-character lower-case digest |
| `approval_version` | Nonzero and higher than every consumed or uncertain attempt |
| `nonce` | Independently chosen fresh random nonce, 16–128 permitted characters |
| `issued_at`, `not_before`, `expires_at` | RFC3339 UTC instants defining a current window of at most 60 seconds |

The signer accepts the unsigned JSON, the separate observation file and an
independently supplied expected nonce. It checks every scope field, the digest,
nonce and time window with the same verifier used by `recover`, then emits the
exact canonical signed bytes. An observation's `quiescence` must remain
`unproven`; accepting its format never certifies reconciliation or fencing.

All inputs are bounded regular files owned by the invoking user, with mode
0600 and no hard links. Their immediate parent directories must be owned by
that user with mode 0700. Symlinks in any path component and `..` traversal are
refused. New files use mode 0600 and never replace an existing path. These
protections use Unix descriptor-relative file operations. On macOS, use the
physical directory path (`pwd -P`) rather than an ancestor symlink.

The following is an offline rehearsal with synthetic scope and a fixed test
nonce. It does not authorize a real catalog. The Python command creates fresh
timestamps for this rehearsal; production approvals need the independently
reviewed observation, an actual monotonic approval version and a random nonce.

```console
$ mkdir -m 700 authority-trial
$ tunnel-authority generate-key --key-id recovery-trial --private-key authority-trial/key.der --public-keys authority-trial/public.json
Created private signing key and public recovery trust document.
$ python3 -c 'import datetime,json,os; os.umask(0o077); now=datetime.datetime.now(datetime.timezone.utc); observed=dict(schema_version=1,deployment_id="rehearsal",redis_namespace="rehearsal",redis_run_id="rehearsal-run",deployment_incarnation="rehearsal-incarnation",catalog_digest="a"*64,catalog_generation="1",key_count=0,byte_count=0,quiescence="unproven"); approval={k:observed[k] for k in ("schema_version","deployment_id","redis_namespace","redis_run_id","deployment_incarnation","catalog_digest")}; approval.update(approval_version=1,nonce="rehearsal-nonce-123456",issued_at=now.isoformat(),not_before=now.isoformat(),expires_at=(now+datetime.timedelta(seconds=60)).isoformat()); [json.dump(value,open("authority-trial/"+name,"x")) for name,value in (("observation.json",observed),("unsigned.json",approval))]'
$ tunnel-authority sign-recovery-approval --key authority-trial/key.der --key-id recovery-trial --observation authority-trial/observation.json --approval authority-trial/unsigned.json --expected-nonce rehearsal-nonce-123456 --output authority-trial/signed.json
Created canonical signed recovery approval.
$ tunnel-authority sign-recovery-approval --key authority-trial/key.der --key-id recovery-trial --observation authority-trial/observation.json --approval authority-trial/unsigned.json --expected-nonce rehearsal-nonce-123456 --output authority-trial/signed.json; echo "exit=$?"
tunnel-authority: output already exists or cannot be created
exit=1
$ python3 -c 'from pathlib import Path; data=Path("authority-trial/signed.json").read_bytes(); assert not data.endswith(b"\n"); print("Signed approval has no trailing newline.")'
Signed approval has no trailing newline.
```

For actual recovery, first fence old primaries and relays and independently
reconcile durable authorization and revocation state. Observe the candidate
catalog and keep it quiescent, transfer that observation to the authority host,
prepare and review the unsigned approval, and invoke the signing command with
your real paths and independent nonce. Transfer the exact signed file to the
recovery host and use the commands in section 4. Do not reformat the JSON or
append a newline. Never read the expected nonce out of the signed document.

The relay observes Redis again and enforces the actual run ID, catalog digest
and durable approval-version fence. An unknown outcome or failure after fence
consumption needs a fresh approval at a higher version. Never reset that fence
or restore an older copy. The signer neither knows nor changes the relay's
fence; keep an independent record of issued versions.

Generation writes two files and cannot make them one filesystem transaction.
Ordinary errors clean up this invocation's uncommitted files; a crash can leave
incomplete files. Inspect outputs after failure and use fresh paths. Never
automatically overwrite or reuse a key or approval. Exit 2 means invalid command
syntax; exit 1 means a refused operation; exit 0 means success. Diagnostics
contain no private keys or signed approval bytes.

This offline slice does not complete M6-C22 or establish a deployable cluster.
Recovery currently requires `[cluster].deployment_id` in relay configuration;
the signer alone does not make the single-relay Fly restore procedure turnkey.


### 3.4 Rotating a relay's peer key without a restart

A cluster relay can replace its private HTTP/3 peer certificate and key while
it serves (task rows M8-C45, M8-C46; the design is in
[cluster.md](cluster.md#certificate-and-key-lifecycle)). Like the rest of
section 3.3 it needs the separately operated membership publisher: the relay
stages and serves a successor, but only an approved inventory revision can
authorize it. See [Online authority](authority.md) for the stop/approve/restart
workflow and its publication gap.

1. Issue the successor certificate for the **same node** under the same relay
   peer CA, covering the same server names. Put its chain and key where the
   relay can read them and name them in the relay's `[cluster]` section, then
   restart once so the configuration is loaded (or set them before the
   relay's next planned start):

   ```toml
   peer_tls_next_cert_chain = "/etc/agent-tunnel/peer-next-chain.pem"
   peer_tls_next_private_key = "/etc/agent-tunnel/peer-next-key.pem"
   # Optional; these are the defaults.
   # peer_rekey_convergence_seconds = 65   # record lifetime + clock skew (5 s)
   # peer_rekey_overlap_seconds = 600
   ```

2. Send the relay `SIGHUP`. It reads the two files, validates them, and logs
   the successor's public digest; nothing is served with it yet:

   ```console
   $ kill -HUP "$(pgrep -f 'tunnel-relay serve')"
   tunnel-relay: peer identity staged: staged_spki_sha256=<64 hex>; it serves once a signed membership record approves it for 61s
   ```

   A refusal names why (`peer rekey refused: ...`) and changes nothing.
   `SIGHUP` on a relay with no `peer_tls_next_*` configured logs that and
   changes nothing. A relay without `[cluster]` handles `SIGHUP` only if its
   configuration has [`redis_transport`](#redis-transport), and every relay that
   handles it reads that key again too.
   A relay embedded in a Node server installs no signal handler; its host
   calls `relay.reloadPeerKeys()`, which runs this same step and returns the
   digest ([embedding.md](embedding.md#rotating-the-peer-key)).

3. Publish the relay's signed record approving **both** keys. After the hold,
   the relay logs `peer identity switched` and new handshakes in both
   directions present the successor; connections already open keep serving.
4. Publish the record approving **only** the successor. The relay logs
   `previous peer identity retired` with `cause="withdrawn"` and stays Ready;
   peers close their connections under the old key, so a stream riding one is
   interrupted and must be retried.
5. Before the relay's next restart, point `peer_tls_cert_chain` and
   `peer_tls_private_key` at the successor's files and remove
   `peer_tls_next_*` (a restarted relay serves what `peer_tls_cert_chain`
   names, and would fail closed on the retired key).

Do not publish the successor-only record before step 3's switch: a relay whose
**served** key the record stops approving fails closed, as it always has. The
trigger, the hold and the overlap are applied by default pending owner
confirmation (2026-09-25).

## 4. Service installation, upgrade, backup and recovery

**Example service units are in `examples/service/` of the source tree**
(M6-C23): `tunnel-relay.service` and `tunnel-exit-node.service` for systemd, and
`local.agent-tunnel.tunnel-exit-node.plist`, a launchd agent for the client on
macOS. They are examples: adjust the paths, the account and the hardening
lines, and they are **not** in the release bundle. **Windows service
installation is not supported in this alpha**: Windows builds handle Ctrl-C
only, and no service wrapper is shipped. How the units were checked:
`systemd-analyze verify` (systemd 257, in a Debian container) accepts both
systemd units with no warning, and `plutil -lint` accepts the plist, by
`scripts/m6-service-units-check.sh`, which also proves each check can fail by
running it on broken copies. Its `--live` mode boots systemd in a privileged
container with a Linux build of `tunnel-exit-node` and **measured the client
unit**: against an unreachable relay the service stays active while the
client backs off, and `systemctl stop` records exit `130` as a clean stop
(`Result=success`; a failure without `SuccessExitStatus=130`); an invalid
profile exits `2` and is not restarted (restarted five times without
`RestartPreventExitStatus`). The relay unit is checked statically only
(running it needs Redis), and the launchd agent was linted, not loaded.

Every setting follows from how the binaries stop and reconnect
([runtime.md](runtime.md#stopping-connect-and-serve)):

- **`KillSignal=SIGTERM`, `KillMode=mixed`.** Both binaries treat SIGTERM as an
  orderly stop in every phase. `mixed` sends it to the main process only, so
  `connect` ends its supervised MCP/ACP children itself instead of racing
  systemd for them; whatever is left at the timeout gets SIGKILL.
- **`SuccessExitStatus=130`.** A stop before a session is ready, while
  `connect` waits to reconnect, or while `serve` is still starting exits `130`
  `CANCELLED`. That is a clean stop, not a failure. A stop with a live
  session, or of a serving relay, exits `0`.
- **`TimeoutStopSec=`** is the real bound on a stop. `connect` bounds its own
  drain at `rotation.handshake_timeout_seconds + rotation.overlap_seconds`
  (40 s by default) plus 5 s for the child reap and 5 s for blocking work, so
  its unit allows 60 s. `serve`'s drain has no deadline of its own, so its
  unit's 45 s is the bound. Raise them together with those settings.
- **`Restart=` complements reconnect; it does not replace it.** The client
  retries relay restarts and network loss inside the process, with backoff
  (section 3.1), so the unit restarts it only for what the process cannot
  handle: a crash, an internal failure (exit `1`), `OWNER_BUSY` (exit `7`), or
  an attempt limit you set (exit `4` or `5`), after `RestartSec=30s`. **`RestartPreventExitStatus=2 3 9`**
  keeps a configuration or credential error (a certificate refused on either
  side), or a second `connect` on a profile another one already holds (exit
  `9`, M6-06), from restarting in a loop: the unit stays failed and
  `journalctl -u tunnel-exit-node` shows the error. If your supervisor should own
  every restart instead, add `--no-reconnect` to `ExecStart`. The relay does
  not retry its own startup (an unreachable Redis exits `1`), so its unit
  restarts it on failure after 10 s, and stops after five starts in ten
  minutes.
- **The client unit has no start limit (`StartLimitIntervalSec=0`), and exit
  `7` is restarted, deliberately.** Before M6-C68, when a device's network
  path vanished while its relay stayed up, the relay kept the old session and
  refused every reconnect `OWNER_BUSY` until it was itself restarted
  (measured by the M6-C23 review: exit `7` after 60.7 s). A relay with the
  M6-C68 fix ends such a session within 30 s of the device's last frame
  (section 3.1), inside the client's 60 s `OWNER_BUSY` window, so the client
  reconnects without exiting. Since LOSS-09 a client that has served in this
  process does not exit over `OWNER_BUSY` at all; it asks less often after
  60 s of refusals. The unit settings stay, because they are what
  keeps the state visible and self-healing wherever the relay does not let
  go in time -- an older relay, or a device attached through a non-owner
  cluster relay (not yet covered): a restart cannot help while the relay
  holds the session, since a fresh process's first `OWNER_BUSY` is terminal.
  With the usual start limit the unit would be **failed and quiet** about
  three and a half minutes after the network change, and would stay failed
  after the relay recovered; with `7` in `RestartPreventExitStatus` it would
  fail at once. Instead it retries every 30 s, each attempt writes the
  `OWNER_BUSY` refusal to the journal, `systemctl status` shows it
  restarting, and it reconnects by itself once the relay lets go. If this
  happens, restarting the **relay** (SIGTERM) clears it.
- **launchd** sends SIGTERM and waits `ExitTimeOut` seconds (default 20; the
  plist sets 60, for the same reason as `TimeoutStopSec`) before SIGKILL.
  `KeepAlive` with `SuccessfulExit = false` restarts the client after an
  unsuccessful exit, at most every `ThrottleInterval` (30 s). launchd has no
  equivalent of `RestartPreventExitStatus`, so a configuration or credential
  error is retried every 30 s: read the log file the plist names. Whether
  launchd resets the signal dispositions it starts a job with was not checked
  here; the binaries override an inherited `SIG_IGN` anyway.

A non-cluster `serve` stopped while serving, with a device connected,
printed its `stopping` and `stopped` lines and exited `0` for both SIGTERM
and SIGINT (dogfood run; M6-C60). SIGHUP is not handled by `connect`, nor by a non-cluster `serve` without [`redis_transport`](#redis-transport); a cluster `serve` handles it only to stage a configured successor peer identity (section 3.4) and to read `redis_transport` again. Neither binary reloads the rest of its configuration.
runtime.md lists what is measured and what is not; in short, the handshake,
startup and backoff phases, a live stop and a reconnect across a relay
restart are measured on the real binaries, the second-signal and bound logic
of `connect`'s waits only by unit tests.

**Upgrade.** What the code supports is **stop, replace, start**:

Before step 1, run the **new** binary's `tunnel-relay check-credentials
--config PATH` on the host. It loads the serving certificates and keys as
`serve` does, opens no socket and contacts no Redis, and exits 1 naming each
certificate the new version refuses, the algorithm found and the one required.
A newer relay can refuse credentials an older one accepted: a direct device
listener now requires ML-DSA-65 for every certificate in its chain, where a
relay built before that accepted RSA and ECDSA. Without this check the first
sign is a relay that exits on every start. `check-serve-config` does not
cover it, because it reads no credential.

**Older exit nodes (DEP-25).** A client built before the direct listener
required the hybrid key exchange can retry with only `TRANSPORT_ERROR` and
`websocket handshake failed`. Upgrade that client and check its credentials
against section 2.1. Reissue old RSA or ECDSA credentials for the direct
listener. A key exchange mismatch can happen before any certificate is
checked. Changing the trusted CA alone cannot add a missing key exchange.
For relay-side evidence, see the optional TLS diagnostics in section 5.

With [public addresses](public-services.md), also run the new binary's
`tunnel-relay public check --config PATH`. A tenant's settings are kept in
Redis, and a newer relay may know one of them no longer. It then starts without
that tenant, whose machines stay away. The check names each such tenant and why,
exits 1, and changes nothing, so the older relay can go on serving. A relay that
starts anyway prints `public WARNING: not serving`, and `public list` shows the
tenant as `not-open`.

**Save the settings for cloud machines once more (T3C-61).** This is only for a
tenant whose admin set up [cloud machines](cloud-machines.md) before providers
described their own sizes. After the machine manager's upgrade nobody of that
tenant can start a new machine until an admin opens **Machines and limits** in
T3 Code's settings, looks at the sizes and presses **Save**, or sends the
settings again with `PUT /v1/machine-settings`. Until then the apps say so, and
the call that starts a machine answers `settings_outdated`. Machines that exist
go on, and can be paused, resumed and deleted. Upgrade the apps too: an older
one that asks for a size of a name that is gone gets `size_gone`.

**Look for settings that no longer load (M6-C899).** A relay or an exit node
whose file still has one of these refuses to start. Before step 1 run the
**new** binaries' `tunnel-relay check-serve-config --config PATH` on the relay
host and `tunnel-exit-node config check --config PATH` on each device host;
both refuse such a file and change nothing.

- `subscribe_ms`, in an exit node's `[exports.ID.acp.deadlines]`: set
  `connection_subscribe_ms` and `session_subscribe_ms` to its value. The error
  gives the line and not the name.
- `[adapter.clerk]` in a customer's settings (T3C-54): sign people in with
  `[passkeys]` or a `[provider]`. The relay uses the copy that `public add` or
  `public update` put into Redis, and starts without that customer. The new
  binary's `public check`, as above, names each customer that has it.
- The commands `tunnel-relay check-config` and `tunnel-exit-node check-config`
  are gone from both programs. The two commands above check the files that are
  used; `tunnel-authority check-config` stays.
- 23 second names in a relay's `[cluster]`. The error gives the name:

| Set this | It no longer loads as |
|---|---|
| `peer_bind` | `peer_udp_bind`, `private_peer_bind` |
| `peer_tls_cert_chain` | `peer_cert_chain` |
| `peer_tls_private_key` | `peer_private_key` |
| `peer_tls_client_ca` | `peer_client_ca` |
| `membership_signer_public_key_path` | `membership_signer_public_key`, `membership_public_key_path` |
| `membership_signer_key_id` | `membership_signer_public_key_id`, `membership_publisher_key_id` |
| `membership_signer_trust_path` | `membership_signer_trust_bundle`, `membership_signer_trust_bundle_path`, `membership_trust_bundle_path` |
| `checkpoint_authority_endpoint` | `checkpoint_authority_url` |
| `checkpoint_authority_trust_path` | `checkpoint_authority_trust_bundle`, `checkpoint_authority_trust_bundle_path` |
| `membership_version_state_path` | `membership_state_path`, `membership_version_state_file` |
| `endpoint_policy` | `private_endpoint_policy`, `signed_endpoint_policy` |
| `node_id` | `node_identity` |
| `membership_refresh_seconds` | `membership_refresh_interval_seconds` |
| `membership_reconcile_seconds` | `membership_revalidation_seconds` |
| `checkpoint_timeout_seconds` | `checkpoint_request_timeout_seconds` |

1. Stop the service (`systemctl stop`, or `launchctl bootout`). Stopping a
   relay ends the device sessions it owns; the devices back off and
   reconnect by themselves when it returns (measured: under a second after
   an orderly restart, and at the first reconnect attempt after a crashed
   relay is started again; M6-C40). In-flight operations on those sessions end with them,
   and a mutation's outcome can be unknown ([protocol.md](protocol.md)).
2. Replace the installed binaries from one bundle: keep `tunnel-exit-node` and
   `tunnel-deadman` together on device hosts, replace `tunnel-relay` on relay
   hosts, and update `tunnel-authority` separately on its operator host.
   Preserve signing keys, public trust and durable version fences.
3. Start it again with the same configuration.

**Take newer settings out before you go back.** An older relay, exit node or
authority refuses to start on a setting that it does not know, and an older
relay does not serve a customer whose stored settings hold one: its log says
that they cannot be read. Without a setting the older version does what it did
before that setting existed.

1. While the newer relay still runs, take the settings below out of each file.
   For a customer's file use the newer program's `tunnel-relay public update`.
2. Check each file with the **older** programs: `tunnel-relay check-serve-config
   --config PATH`, `tunnel-relay public check --config PATH --tenant FILE` and
   `tunnel-exit-node config check --config PATH`. They change nothing, so they
   can run beside the newer ones.
3. Install the older bundle and start it.

When rolling back to a version without [quiet TLS](quiet-tls-refusals.md),
remove `device_quiet_tls` even if its value is `false`. That version rejects
the key itself. The separate refusal diagnostics option is a build feature
and has no file key to remove.

<!-- settings-since: written by scripts/settings-since.py --write -->
New since 69a34bf1:

| File of the | Take out | What it does |
| --- | --- | --- |
| customer | `http_proxy.connect` | Open connections to where a caller says, as far as the device's owner allows (`connect_policies`). |
| exit node | `connection.follow_network` | Act as soon as this host reaches the relay from another address, as after a change of Wi-Fi network, instead of waiting for silence. |
| exit node | `connection.tcp_congestion` | How this exit's operating system paces WebSocket and HTTP/2 uploads to the relay: `"system"` (default, whatever the host uses), `"cubic"` or the opt-in `"bbr"`. |
| exit node | `exports.ID.proxy.connect_allow` | With `options.connect`, what may be opened through this service, such as `tcp:5900` for this device (docs/connect.md). |
| exit node | `exports.ID.proxy.keep_idle_seconds` | How many seconds an unused connection to the service is kept for the same caller, at most 60; 0 keeps none. |
| exit node | `exports.ID.proxy.options.connect` | Open connections to where a caller says, as far as the device's owner allows (`connect_policies`). |
| exit node | `limits.http_open_renew` | Offer to keep a permission offer fresh for 30 seconds after a call, with one small message a second. |
| relay | `device_follow_network` | Keep up with a device that changes network. |
| relay | `device_quiet_tls` | Use unbuffered TLS on the relay's device TCP listener. |
| relay | `device_tcp_congestion` | How the relay's operating system paces WebSocket and HTTP/2 replies to exits on the relay's own device listener: `"system"` (default), `"cubic"` or the opt-in `"bbr"`. |
| relay | `exit_group_list_ms` | How long in milliseconds, `0..=1000`, the relay may choose from what it last read of a group. |
| relay | `exit_group_move` | Whether a group's call may go to another exit, once, when the way to its exit's relay failed before anything of the request was sent. |
| relay | `exit_groups` | Which exit of a group a call goes to: `"even"`, all in turn wherever they are, or `"local-first"`, one of this relay unless it is overloaded beside another. |
| relay | `http_body_zstd_max_busy_percent` | Leave the bodies of new calls plain while this relay's threads are at least this busy, in percent, `1..=100`. |
| relay | `http_open_renew` | Keep an offer fresh for the exits in use. |
| relay | `max_waiting_calls` | Calls that may wait up to 2 seconds for one of the relay's own `max_pending_operations` places, `0..=8192`. |
| relay | `redis_transport` | Which connections to Redis `redis-transport` carries in place of redis-rs: `"off"`, `"maintenance"` or `"authorization"`. |
| relay | `share_exit_between_callers` | Keep places on an exit free for callers with few calls open there. |
<!-- settings-since: end -->

For any other version run `python3 scripts/settings-since.py COMMIT` in a
checkout with its history.

**Drain HTTP/3 links before switching bundles.** On a link with 127
paused 64 KiB uploads, an older sending relay can use the last of its
8 MiB body allowance on the next upload. A simultaneous response can then
fail with `BodyTooLarge`. If that sender ends an incomplete frame, the
entire connection can close and interrupt unrelated calls. A fresh
connection can serve later calls. It cannot confirm whether an interrupted
write took effect. Check the result at the owner before retrying a write.

**What carries over:** the Redis catalog (tenants, devices, credential
records, grants, the active incarnation), the relay's configuration and
`state/` files (section 3.3; keep them), and the device's profile, key and
certificate. **What does not:** sessions, owner leases, attachment tickets
and supervised MCP/ACP child processes -- every device starts a new session
with new children. **Not supported in this alpha:** an in-place or rolling
upgrade without ending sessions; relays of different versions against one
Redis namespace, or a client and a relay from different bundles -- nothing
versions the catalog records, and the only version check is the protocol
major, which a relay refuses at HELLO without a reason the client can read,
so a mismatched client retries it (M6-C38); and a downgrade. A relay that
dies instead of stopping leaves its devices' owner records behind. **A
restart in place recovers at once:** the restarted relay takes them over
(M6-C40, section 3.1; this needs the new relay to be from a bundle with the
node boot fence, and no fixed `boot_id`). **A relay that stays dead still
costs its lease** (up to 30 s) before another relay can serve its devices.
SIGTERM remains the right way to stop a relay: it drains and releases, where
a kill ends in-flight work with an unknown outcome. **Rolling back to a
bundle from before M6-C40:** stop the newer relays with SIGTERM first, or
wait 60 s after the last one is gone, before you run that older bundle's
recovery or backup commands against the namespace. A newer relay keeps a
`coord:fence:...` key in Redis while it runs (deleted by an orderly stop,
lapsed within 60 s after a kill), and the older recovery tooling rejects a
namespace containing a key it does not know (`malformed Redis key`) instead
of snapshotting it. The older *relay* is not affected: it ignores the key.

**Backup and restore.** Only the Redis catalog holds durable state. Back it up
with your Redis tooling, using the durability settings in
[cluster.md](cluster.md#redis-durability-backup-and-recovery). Leases, presence
and tickets are not recoverable state. A restore or any doubt about which
Redis is authoritative requires fenced recovery. A verified in-place restart
has separate procedures below for a single relay and for
[a group](#a-group-after-a-redis-restart).

Relays notice an older copy by themselves when they next ask, within half a
second: Redis is another run, or its device change number went back. They can't
notice data from elsewhere, or edited data, that a Redis which kept running
loaded at the same number. After any restore into a running Redis, run
`tunnel-relay recheck-devices` at once (section 2.5). Without it, a device that
the loaded data has as revoked can stay connected for up to 75 seconds.

**A short gap in Redis (M6-C906).** If Redis is silent, hangs or can't be
reached for a few seconds, connected devices stay connected and the relay
confirms them all when Redis answers again. No setting is needed, and it holds
for one relay and for a group. A Redis that *restarted* must also be accepted,
which is the next paragraph's subject: a group of relays, and a single one
without `redis_restart_continuity_seconds`, still refuse it, and their devices
end.

| While Redis gives no answer | What happens |
| --- | --- |
| A connected device | Stays, for a gap of up to about 11 seconds. In a longer one it ends between 11 and 21 seconds after the gap began, and joins again when Redis is back |
| A new request | Refused with 503 until Redis answers. Nothing is let in without it |
| An open request or download | Goes on through a gap of about a second. In a longer one it ends, at the latest about 3 seconds after Redis last confirmed it. The device stays |
| A device that joins, or lost its own connection | Waits until Redis answers |
| A device with an echo under way, one that is just resuming a lost data connection, or one that is taking over from another session | May end, and joins again |

How long a gap may be, and how soon the next may come, was measured with 20,000
devices and a Redis 2 ms away: three gaps of 8 and 10 seconds in a row, with
Redis answering for 12 seconds after each, ended none. A Redis that falls silent
for 3 seconds again and again, and answers for a third of a second in between,
leaves no time to renew that many leases: most of the devices end 21 to 30
seconds after it began.

A device that you revoke while the relay hears nothing gets nothing new. What it
has open ends within those 3 seconds, and its connection with the first answer,
usually within a second or two. If no answer comes, the connection ends like any
other: as a rule 21 seconds after Redis last renewed its lease, and after 30 at
most. Neither time can be set in `relay.toml`. A program that embeds the relay
can choose `challenge_interval` (2 seconds, 5 at most), which makes the 3 seconds
up to 6, and `owner_lease` (30 seconds, 18 at least).

**Redis restarts (one relay, M6-C65).** Redis draws a new run id every time it
starts, and the namespace is bound to the run it was activated or last
re-bound on (section 2.3), so after a restart the relay needs proof that Redis
came back with its data. This covers **one Redis restarting in place from its
own AOF** (a restart, a crash, a host reboot, a redeploy on the same volume).
It is not a failover path: a promoted replica, a restored backup or a new
volume must go through recovery or a new namespace. What the relay accepts, by
case:

| Redis came back | A relay with `redis_restart_continuity_seconds` that serves, or that starts afterwards with its [witness file](#the-restart-witness) | A relay started afterwards without the file, or one without continuity |
| --- | --- | --- |
| From its own AOF, with every write it acknowledged, and durable (`appendonly yes`, `appendfsync always`, `no-appendfsync-on-rewrite no`) | Re-binds by itself and serves again; it prints `tunnel-relay: Redis authority restarted; namespace re-bound to the new Redis run`, or when it starts `tunnel-relay: Redis restarted with everything this relay last wrote; namespace re-bound to the new Redis run` | Refused, `stage=authority_identity class=run_changed`, until you run `rebind-redis-run` once |
| The same, but not durable, or `CONFIG GET` refused | Refused, `class=persistence`; it tries again on every token | Refused, `class=run_changed`; with continuity set, `serve` refuses to start, `class=persistence` |
| From a copy older than the relay's last token (an earlier snapshot or backup, a replica that had not received it) | Refused, `class=continuity`; one that serves keeps refusing that run, even after `rebind-redis-run`, and one that starts takes it then: do **not** run it | Refused, `class=run_changed`; do **not** run `rebind-redis-run` |
| Empty | Refused, `class=unbound` | Refused, `class=unbound`, and `rebind-redis-run` refuses too |

`redis_restart_continuity_seconds = N` (a top-level key, `1..=60`) makes a
relay without `[cluster]` write a random token (a UUID v4, 122 random bits)
into its namespace every `N` seconds and remember the last one Redis
acknowledged. After a restart, a lane that reaches the new Redis run re-binds
the namespace only if all of these hold: Redis holds that token (or one whose
write outcome the relay could not learn); the token was acknowledged at most
`N` seconds plus the command deadlines (5 s) before the relay's last reply
from the old run, so a token loop that stopped or kept failing while Redis
still answered does not count; and `CONFIG GET` on the new run shows
`appendonly yes`, `appendfsync always` and `no-appendfsync-on-rewrite no`.
`serve` checks the same three settings when it starts and refuses to start
with continuity on a Redis that does not show them, or whose ACL user may not
run `CONFIG GET` (grant `+config|get`). The relay also reads the three
settings on the **running** Redis after every token it writes, and counts a
token only while they hold: a runtime `CONFIG SET appendfsync everysec` (not
written back with `CONFIG REWRITE`) comes back as `always` after a crash, so
the new run's check alone would miss the window in which acknowledged writes
were not durable. The relay logs `class=persistence` at once, and a restart
more than one interval plus 5 s after the downgrade is refused as
`run_changed` until you re-attest it. A crash inside that bound is still
accepted and can lose about the last second of writes; do not change these
settings at runtime. If the token loop ever ends while the
relay serves, the relay prints `Redis restart continuity task ...; token
re-binding is off` and a later restart needs `rebind-redis-run`.

Why that is enough for an in-place restart: AOF replay restores a prefix of
the command history, so a Redis holding the relay's last acknowledged token
holds every write acknowledged before it, and with `appendfsync always` (also
during an AOF rewrite) nothing acknowledged after it is lost by a restart or
a crash. **What it does not catch:** the token only proves Redis is not older
than the relay's last token. An asynchronous replica promoted after a failover
usually holds that token and can still lack writes the old primary
acknowledged after it; a restore or snapshot taken within about `N` seconds
before Redis went away (plus any time the token loop was failing) holds it
too and can lack writes acknowledged after it -- including a `revoke-grant`,
`revoke-device` or `revoke-credential` you ran in that window. So do not set
it on a replicated or failover Redis, and never restore a backup under it. It
is refused with `[cluster]`. The [group procedure](#a-group-after-a-redis-restart)
requires both operator commands. A single relay stays up across the restart;
device sessions end with `AUTHORITY_UNAVAILABLE` and the devices reconnect by
themselves. Measured with the shipped binaries on an AOF Redis
(`scripts/m6-redis-restart-verify.sh`): the echo was served again 0.3 to 54 s
after a `docker restart` or a `docker kill` and start; the long cases are the
previous session's owner lease (M6-C40), the short one a device session that
survived the restart.

<a id="the-restart-witness"></a>
**The restart witness (T3C-47).** An update or a reboot restarts Redis and the
relay together, so the token has to outlive the relay. Set
`redis_restart_witness_path` to a file on the relay's own disk, in a directory
that exists and that the relay may write. With `[public]` it is
`redis-restart-witness` in `state_dir` without being set. The relay writes each
token there, synced, before it sends it to Redis. A relay that starts and finds
a new Redis run accepts it if Redis holds a token of the file and shows the
three settings above. Otherwise it refuses with the class of the table.

- The file is no secret, but whoever can write it decides which Redis is
  accepted. It is made readable for the relay's user alone.
- An operator's command that changes the catalog removes the file first. If no
  relay runs then, the next Redis restart needs `rebind-redis-run`: a copy of
  Redis from before the change would otherwise pass for the one after it. A
  relay that serves writes the file again within one interval. A command that
  cannot remove the file changes nothing and says so. Run such commands on the
  relay's machine, as its user and with its configuration: one from another
  machine cannot remove the file.
- **Remove the file yourself before you start a relay whose machine or volume
  was restored** from a snapshot. The file and Redis are then equally old and
  agree with each other, and nothing on the machine can tell. The same holds
  when you copy the file to another machine.
- Without `redis_restart_continuity_seconds`, a relay that starts removes the
  token from Redis and the file from its usual place in `state_dir`. A file
  that `redis_restart_witness_path` named is yours to remove.
- A relay that cannot write the file that `redis_restart_witness_path` names
  refuses to start. One that cannot write to `state_dir`, and one that already
  serves, says so once and goes on without the file.
- What the token does not catch, above, it does not catch from a file either:
  a replica that was promoted, and a restore of a copy taken after the relay's
  last token.

<a id="an-existing-server"></a>
**What to change on an existing server (M6-C82).** Updating the relay alone
changes nothing: it needs these settings once.

1. Redis: `appendonly yes`, `appendfsync always` and
   `no-appendfsync-on-rewrite no`. The demo on AWS has them.
2. The relay's configuration, at the top, before any `[table]`:

   ```toml
   redis_restart_continuity_seconds = 5
   redis_restart_witness_path = "/var/lib/agentuplink-relay/redis-restart-witness"
   ```

3. A directory that the relay may write. With `ProtectSystem=strict`, as in
   the units of `deploy/aws`, the relay may write nowhere, not even in
   `state_dir`. Add a drop-in with `systemctl edit agentuplink-relay`:

   ```ini
   [Unit]
   StartLimitIntervalSec=0

   [Service]
   StateDirectory=agentuplink-relay
   StateDirectoryMode=0700
   ```

   `StartLimitIntervalSec=0` keeps systemd trying. A relay with `[public]`
   waits for Redis by itself; one without it ends and has to be started again.
4. Restart the relay once while Redis runs, and check that the file is there.
   From then on both may restart together, in either order. The first restart
   protects nothing yet: if Redis restarted before the file existed, run
   `rebind-redis-run` once.

Watch [`/health`](public-services.md#is-the-relay-well) if the relay has
`[public]`, or `/readyz`.

A relay without a file to compare
refuses the namespace, and you re-attest it once, after checking that Redis
restarted from its own data directory (not a restore, not a new or replaced
volume, not a promoted replica):

```sh shape-only
tunnel-relay rebind-redis-run --config /etc/agent-tunnel/relay.toml --redis-restarted-in-place
```

It prints `Re-bound namespace NS (deployment incarnation INC) from Redis run
OLD to NEW, on the operator's declaration that Redis restarted in place; not
verified.`, or `... is already bound to Redis run RUN; nothing changed.`, and
`serve` then starts on the same namespace. A relay that is still running and
has not refused that run for continuity picks the new binding up at its next
Redis command, with no restart (measured by the gate after a runtime
downgrade and a crash). Run ids are Redis's own random server
identifiers, not secrets. It refuses a namespace with no incarnation or run
binding (`class=unbound`: Redis came back empty; nothing is written), a
namespace whose incarnation is not the configured one, and any run
without `--redis-restarted-in-place`. A `[cluster]` configuration needs a second
flag, [below](#a-group-after-a-redis-restart). **What it cannot check:** Redis restored
from an older consistent backup, or a promoted replica, looks exactly like
Redis restarted in place, so the flag is your declaration, as `recover`'s
fencing flags are. After a restore, re-binding would bring back whatever the
backup had, such as a revoked credential or grant; use recovery or a new
namespace instead.

<a id="a-group-after-a-redis-restart"></a>
**A group after a Redis restart (M6-C950).** Plan for downtime. Ordinary
`serve`, embedded relays and older releases stay pinned to their original
Redis run while running. An in-place restart makes them lose readiness.

To opt in, start each participating standalone relay with
`tunnel-relay serve --config /etc/agent-tunnel/relay.toml --allow-group-redis-restart`.
The flag requires a `[cluster]` configuration. It also enables generation
checks while the relay has no devices. Omit it from older binaries. At least
one opted-in member must be running or started after approval to finish
the transition. With no such member use fenced recovery.

Before either command, verify both conditions independently.

1. Redis restarted from its own durable data directory with every acknowledged
   write intact. A restore, copy, promoted replica or replacement needs fenced
   recovery.
2. The old Redis has stopped and no relay, authority or other program can
   reach another copy.

Run this once with a group member's configuration.

```sh shape-only
tunnel-relay rebind-redis-run --config /etc/agent-tunnel/relay.toml \
  --redis-restarted-in-place --old-redis-unreachable
```

The relay's Redis user needs `GET`, `SET`, `HLEN`, `HGETALL` and `HGET` for
the binding, group transition and membership checks. Keep the publisher's
separate ACL unchanged. This command stages both run IDs and the highest
directory version in `meta:group_restart`. **The binding stays on the old
run.** Even a supervisor restarting an older relay cannot make it accept
the new run at this point.

Stop the authority if it is still running. On its host, substitute the
previous and expected IDs printed by the relay.

```sh shape-only
tunnel-authority approve-redis-restart --config /var/lib/agentuplink-authority/secrets/authority.toml \
  --previous-redis-run-id OLD --expected-redis-run-id NEW \
  --redis-restarted-in-place --old-redis-unreachable
```

Restart the authority. The first opted-in relay to observe a fresh
publication for its own node commits the new binding. Each opted-in member
needs a publication newer than the staged version and must pass the usual
signed membership and checkpoint checks. After the binding commits, restart
pinned members, including older binaries. Their startup clears only the
single-relay witness. Check `/readyz` on every member and verify a new call
through the recovered group. Devices configured to reconnect can rejoin.

**If interrupted on the same run**, check `meta:redis_run_id` and
`meta:group_restart`. A command can commit even when its reply is lost.
Repeat the relay command on that run to see the outcome. It preserves both
IDs and the version. Check `expected_redis_run_id` in the stopped authority's
state before retrying approval. If it names NEW, skip approval. If it still
names OLD, issue the command above.

**If Redis restarts again**, distinguish two cases.

- If the first binding never moved from A to B, stop and use fenced recovery.
  This applies even if the authority already approved B.
- If Redis committed B but a relay lost that reply, the relay can still
  remember A. It will refuse a B to C transition even after the authority
  approves C and publishes a fresh round. If no participating relay observed
  B, the binding stays on B. Pinned members cannot finish the transition.

In the second case, independently verify that the first binding committed,
both restarts preserved every acknowledged write in the same incarnation,
and neither A nor B is reachable. For the next restart, use the two commands
above with B as OLD and C as NEW. If already staged or approved, follow the
same-run checks above. Confirm the B to C record, the authority's approval
of C and a fresh publication on C. Only then stop the stale relay and start
it cold with `--allow-group-redis-restart`, keeping its membership version
state. Wait for the binding to reach C before restarting pinned members.
Check every member's readiness and a new call through the group.

If these checks fail, the record is damaged or the history is uncertain,
stop and use fenced recovery. Never edit a run ID or delete a record to
force adoption. Approved activation of a new incarnation retires the group
record, including an empty or truncated value. The recovery user needs
`MSET` and `DEL` for this step.

A relay that could not give a device free while Redis was away ends with exit
status 1 when it is stopped later, and logs `left an owner release unsettled`:
an alarm from its supervisor then is no new fault, since the lease ended that
ownership within 30 seconds.

**If the second condition is wrong**, some relays work with one Redis and some
with the other. Two relays can then own the same device, and a device or a
person you revoke in one is still let in through the other. **If the first is
wrong**, whatever the old copy held is valid again, such as a revoked
credential. A running relay rejects a generation below the highest one it
has observed (`class=continuity`) and requires a transition from its own
previous run. This cannot detect writes lost since its last observation.
A restarted relay loses that observation. In either case stop the relays
and use the recovery below.

For a large tenant, size [sessions and descriptors](exit-fleets.md#plan-the-relay-budget)
and see the [group index upgrade](exit-fleets.md#upgrade-an-existing-namespace)
before restarting the relay. The [fleet recovery options](recovery-cli.md#large-catalogs-and-unpublished-group-indexes)
control snapshot limits and the separately signed unpublished-index case.

**Recovery** is three commands, specified in [recovery-cli.md](recovery-cli.md).
`recovery-initialize` is shown in section 3.3. The other two need a live Redis,
and `recover` needs an approval signed on the separate authority host using
`tunnel-authority` (section 3.3.1). **Shape-only:**

```sh shape-only
tunnel-relay recovery-observe --config /etc/agent-tunnel/relay.toml
tunnel-relay recover --config /etc/agent-tunnel/relay.toml \
  --approval /etc/agent-tunnel/recovery/approval.json \
  --expected-nonce NONCE-FROM-YOUR-RECOVERY-AUTHORITY \
  --acknowledgement-id CHANGE-RECORD-ID \
  --old-primary-fenced --old-relays-fenced
```

`recovery-observe` is read-only and reports `quiescence: "unproven"`. The two
`--old-*-fenced` flags are your declaration that the old Redis primary and the
old relays are stopped; the relay cannot verify it.

## 5. Metrics, logs and audit retention

**There is no audit log in this alpha, and metrics are a minimal, opt-in,
private surface** (M6-C24). Both are the alpha's stated scope, decided on
2026-09-28 under the owner's delegation: the series listed below are the
alpha's metrics set, and an audit log is post-alpha work (M6-C218). Until
then the relay's JSON log on stderr, which names tenants, devices and
operations by identifier and carries no payloads, is the record to keep. The
public consumer and device listeners do not
serve `/metrics`, and a gate asserts that it stays off them
(`crates/tunnel-test-harness/src/production_cluster/i04_fail_closed.rs`).

**Private metrics listener.** Set `metrics_bind` at the top level of the relay
configuration, for example `metrics_bind = "127.0.0.1:9464"`, to open a
separate plain-HTTP listener that serves only `GET /metrics` in the Prometheus
text format; every other path is `404`. It is off by default. It has **no
authentication**, so `serve` and `check-serve-config` refuse any address that
is not loopback (`127.0.0.0/8`, `::1`) or private (`10.0.0.0/8`,
`172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`, which includes Fly's `fdaa::`
private network), refuse `0.0.0.0` and `::`, and refuse the consumer or device
address. Keep it reachable only by your scraper. `serve` prints
`tunnel-relay metrics listening: metrics=ADDRESS`. One scrape runs at a time (a
concurrent one gets `503`), and each waits at most 2 s for the relay's
snapshot. The listener holds at most 4 connections and closes any beyond
that at once; each must send its request within 2 s, serves one request
(no keep-alive) and is closed after 10 s at most, so an idle client cannot
hold one open. **A relay binary older than this change refuses a configuration
that names `metrics_bind`** (unknown field), so remove the key before rolling
back. That includes the Fly image `main-77bfd28`; the image deployed there
since 2026-09-27, `main-a8f105d`, contains this change
([deploy-fly.md](deploy-fly.md)).

**An embedded relay has no metrics listener.** `metrics_bind` beside
`[embedded]` is refused at load (`[embedded] opens no listener: remove
metrics_bind; the host process serves the relay's metrics itself`). The host
scrapes the same router with `relay.metrics()` and serves the text on a
private route of its own ([embedding.md](embedding.md#metrics)).

The series, all prefixed `tunnel_relay_`: `build_info{version,commit}`, `certificate_not_after_seconds{certificate}`, `ready`
(what `/readyz` answers), and on a relay without `[cluster]`
`authority_ready`, `authority_checks_total` and
`authority_check_failures_total{class}` (section 3.2); on every served relay
the clock offset from Redis (M7-C175, section 3.2): the signed gauge
`clock_offset_milliseconds` (this relay's clock minus Redis `TIME`, absent
before the first measurement; the only sample that can be negative),
`clock_offset_ready`, `clock_offset_measurements_total` and
`clock_offset_measurement_failures_total`; and the node boot fence (M6-C40,
section 3.1): the gauge `node_fenced` (`1` while another process with this
relay's `node_id` holds the node's fence: this process ended its sessions
and is not ready; alert on it, because two processes are running with one
`node_id` or one just died), `node_fence_refreshes_total`,
`node_fence_refresh_failures_total` and `node_fence_recoveries_total` (times
this process served again after the other was gone); on a relay with `[cluster]`,
`membership_readiness{state}` (M0-03): one sample per fixed signed-membership
state -- `starting`, `ready`, `unknown_authority`, `checkpoint_expired`,
`catalog_unavailable`, `membership_rejected`, `missing_local_membership`,
`missing_local_key`, `persistence_unavailable`, `cancelled` -- exactly one of
them `1`, which says *why* a cluster relay's `/readyz` answers `unready` after
bootstrap (the same words `serve` prints when bootstrap itself fails); the gauges
`device_sessions`, `device_sockets`, `streams`, `sessions_rotating`,
`sessions_owner_write_unknown`, `queue_bytes` and `replay_bytes` over the live
sessions this relay owns; the counters `application_dispatches_total`,
`control_registration_conflicts_total` (devices refused `owner_busy`),
`consumer_write_timeouts_total`, `consumer_refusals_total{route,stage}` (the
refusal stages below, counted even when their log line was rate limited, for
the whole process, plus stage `rotation_freeze`: a request this relay, as the
device's owner, refused `ROTATION_FREEZE` on the `echo`, `stream`,
`http-forward` or `fs` route, counted without a log line, including a unary
echo whose roster OPEN the connector refused `GOAWAY` during the freeze
(M6-C204) and a local echo stream, `http-forward/1` stream or filesystem
session refused that way (M6-C210); a freeze refusal for
a request that reached the owner through a peer hop is a peer fault with cause
`rotation_freeze` instead), `peer_faults_total{stage}` and
`peer_fault_causes_total{cause}`. The single relay actor, which every device
and tenant on the relay shares, has `actor_commands_total`,
`actor_busy_microseconds_total` (wall time spent handling commands; its rate
over an interval is a **lower bound** on the actor's busy fraction, because
only the command branch is timed, not terminal-cleanup drains, held-OPEN
deadline service or owner-backlog offers; a value near 1 means the actor is
the relay's bottleneck, a low value does not fully rule it out), and the gauges `actor_queue_depth` and
`actor_queue_capacity` (task rows M6-C182, M6-C183). Each public listener
(`listener` `consumer` or `device`) has the gauge `listener_under_pressure`
(1 while a connection arrived with every permit held within the last second)
and the counters `listener_pressure_episodes_total`,
`listener_capacity_refusals_total` (connections sent to the over-capacity
path before TLS), `listener_fairness_handoffs_total` (connections over the
limit served with a permit freed while they waited) and
`listener_fairness_recycled_total` (keep-alive connections closed for
turnover) (task rows M6-C153, M6-C193). The owner's admission hold across a
data-rotation freeze (M3-15; [protocol.md](protocol.md), "Quiesce
admission") has its own series: `rotation_freeze_hold_held_total` (new OPENs
held), the gauge `rotation_freeze_hold_current`,
`rotation_freeze_hold_admitted_total` (held OPENs admitted once the hold
ended), `rotation_freeze_hold_released_total{outcome}` (`commit`, `abort`,
`recovery`, `session_loss`),
`rotation_freeze_hold_released_with_deferred_writes_total`,
`rotation_freeze_hold_refused_total{reason}` (`after_bound`: held past the
bound; `hold_full`: never held because the hold was full; both answered
`ROTATION_FREEZE`; `revocation`: the consumer's grant was revoked while it was
held (M3-16), answered as a revocation, not a freeze),
`rotation_freeze_hold_cancelled_total` (the consumer went away while held) and
the gauge `rotation_freeze_hold_max_wait_ms`. **Do not add
`consumer_refusals_total{stage="rotation_freeze"}` to
`rotation_freeze_hold_refused_total`:** the two overlap without either containing the
other. A request this relay refuses as owner because the hold's bound passed or
the hold was full is counted in both, so their sum counts it twice. Only the
hold counts such a refusal for a request that reached the owner through a peer
hop (the ingress relay counts it as a peer fault), and only
`consumer_refusals_total` counts a request released from one hold into a
freeze that has begun again, which is refused without being held twice. Read
the first for which local route was refused and the second for why the hold
refused. Every held OPEN leaves the hold
exactly once, so `held_total` equals `current` plus every `released_total`,
`refused_total{reason="after_bound"}`, `refused_total{reason="revocation"}`
and `cancelled_total`; a scrape where it
does not is a relay defect worth reporting. Every value is a count, a gauge or a byte
total, and every label value is a fixed word from a closed set: **no tenant,
device, session, connection, stream or request identifier, subject, issuer,
token, URL, path, endpoint, error text or payload is ever in a scrape.** A
unit test seeds canaries into every identifier field of the relay snapshot
and a process test sends a canary payload and a canary subject through a real
relay, and both fail if any of them reaches the scrape (both were shown red by
a deliberate leak). Counters restart from zero with the process.

This covers only part of the metrics list in
[runtime.md](runtime.md#debugging-and-deployment-contract): rotation duration,
overlap time, credit stalls, peer RTT and request latency are not measured
yet. Device session refusals are logged only. The peer-fault series count
only what the relay's diagnostics already record.

**Optional TLS diagnostics (DEP-25).** Build `tunnel-relay` with
`--features tls-refusal-diagnostics` to include
`tunnel_relay_tls_handshakes_refused_total{listener,reason}` on the private
scrape. The default build omits this family. Each classified TLS failure on
`device` or `consumer` increments one process-wide counter, even when the
listener is full or the log line is suppressed. Series appear on first use.
Bare closes, timeouts and failures without a classified reason are excluded.
Viewer TLS terminated upstream is outside this count.
A rejected connection can increment both the capacity counter and the
TLS counter. The capacity decision precedes the handshake. A completed
handshake followed by HTTP `503 CONNECTION_LIMIT` adds only to capacity.
The [listener acceptance notes](quiet-tls-refusals.md) explain how to
distinguish a handshake failure from an HTTP capacity refusal and how to
check the separate `device_quiet_tls` file setting.

### Compressed HTTP bodies

[HTTP proxy services](http-proxy.md#compress-bodies-inside-the-tunnel) send compressed bodies on the tunnel leg unless you turn it off (M6-C867). Read there first which services must not. The relay's series, all prefixed `tunnel_relay_http_body_zstd_`:

| Series | Counts |
| --- | --- |
| `raw_bytes_total{direction}`, `wire_bytes_total{direction}`, `records_total{direction}` | Compressed records, before and after compression. In a relay, `compress` is requests and `expand` is responses |
| `misses_total{reason}` | Pieces tried and sent plain. `little_saving`: saved less than a sixteenth. `over_ratio`: shrank beyond the 32:1 limit, as very repetitive content does. `compressor_failed`: zstd failed here, usually for lack of memory. `unexpected_frame`: zstd wrote a form that the receiver would refuse |
| `untried_total{reason}` | Sent plain without trying. `short_body`: the body declares under 512 bytes. `compressed_type`: an image, archive or other compressed format. `short_chunk`: the source gave under 512 bytes at once, as a stream of chat tokens does. `private`: a sign-in, token or key call, an answer with `Set-Cookie`, or a short answer or an event stream with `no-store` |
| `failures_total{reason}` | Received records that ended their call. `corrupt`: bad content. `header`: a size or ratio limit was broken. `not_negotiated`: the stream had not agreed to compressed records. `local`: this process could not make a decompressor, usually for lack of memory |
| `sessions_total{outcome}` | New exit sessions: `selected`, `relay_off`, `no_rotation`, `not_offered`, `offered_twice` |
| `streams_total{outcome}` | HTTP streams this relay opened as owner: `selected`, `not_allowed`, `session_off`, `near_exit`, `busy_relay` |
| `hops_total{role,outcome}` | Streams forwarded between relays, at the `ingress` and at the `owner`. `busy_relay` at the ingress: it was too busy to ask for compression |

- Byte totals cover the whole process. There is no figure for one tenant or stream, because it would show how well that content compressed. A process that hosts a relay and an exit reports both together.
- If nothing compresses, read `sessions_total` first (`relay_off` or `not_offered`), then `streams_total` (`not_allowed` means that the service's record refuses it, that the service is not an `http-proxy-v1` one, or that the relay in front of the owner has its switch off; `near_exit` means that the exit is closer than `http_body_zstd_min_rtt_ms`, and `busy_relay` that the relay was busier than `http_body_zstd_max_busy_percent`).
- If streams are `selected` and `records_total` still does not move, read `untried_total` and `misses_total`. They say whether the content was too small, already compressed or not worth it. A relay compresses requests, and only at the relay that the client called. Exits compress responses, so for those read the same counts in the exit's status.
- A steady rise of `busy_relay` means that the relay runs near its limit. Give it more cores or add a relay. The log has a line with the phase `http_body_zstd_busy` for each change, with `busy`.
- A rising `corrupt`, `header` or `not_negotiated` count means a defective or hostile peer. Its calls fail with `HTTP_BAD_RECORD`. To find it, search the relay log for the phase `http_body_zstd_refused`. Each line has the tenant, device, reason, `role` and `direction`, with the session and stream at the relay that owns the exit, and the `request_id` of a forwarded call. `direction="response"` points at that device's exit; `request` points at the relay in front of the owner. Update or isolate that peer. There is no need to switch the feature off for everyone.
- The relay writes at most 20 of these lines per reason in 10 seconds, and `suppressed` counts the rest. `AGENT_TUNNEL_HTTP_EXCHANGE_LOG=1` writes every one, and also adds `body_zstd` to each failed-exchange record.
- An exit that refuses a request record prints `http-body-zstd-refused` on stderr with its session, stream and service, at most 5 lines per session in 10 seconds.
- The exit reports its side in `connect-status` ([fields](runtime.md)).

**After a zstd security advisory**, switch it off at both ends, because each end expands what the other sends:

1. Set `http_body_zstd = false` in every relay configuration and restart the relays. They then neither select the feature nor expand a record.
2. Set `limits.http_body_zstd = false` on exits that connect to a relay you do not control, and restart them.

Calls carry on with plain bodies. No service record has to change.

What an operator can read today:

| Surface | Where | Content |
| --- | --- | --- |
| Relay log | stderr of `tunnel-relay serve`, JSON lines, level from `RUST_LOG` | Bounded warnings and errors, session admission and closure, and one line per refusal (below). No retention or rotation: that is your log shipper's job |
| `/livez`, `/readyz` | Consumer listener | Section 3.2 |
| `/metrics` | The private `metrics_bind` listener, when configured | Aggregate counters and gauges, above |
| `connect --json` | stdout of `tunnel-exit-node connect` | One JSON object per lifecycle change: session, epoch, generation, connection IDs, rotation and recovery progress and deadlines, and the **local socket addresses** of the control, active and candidate connections. No payloads or credentials |
| `doctor --json` | Section 6 | Local checks only |

**Refusals are logged at the default level** (M6-C52), one bounded line each,
carrying fixed labels and identifiers only -- never a token, a claim, a path,
a certificate or a body. The refusals anyone can cause without a credential
-- every `consumer request refused` stage except `grant`, and every `TLS
handshake refused` line -- are **rate limited**: at most 20 lines per stage or
label in any 10 s, and the next line written for that stage carries
`suppressed=N`, the number it replaced. `grant` refusals and `device session
refused` lines come after authentication and are not limited:

- `consumer request refused`, with `route` (`devices`, `services`, `echo`,
  `stream`, `http-forward`, `fs`), `stage` and `status`. The stage is
  `bearer` (no token), `token` (malformed or badly signed), `algorithm`,
  `kid`, `claims` (`iss`, `aud`, `sub`, `exp` or `nbf`), `identity` (no
  catalog user), `scope`, `identity_lookup_unavailable` (the catalog could not
  be read) or `grant` (authenticated, but no grant for the service; with
  `tenant_id`, `device_id` and `service_id`).
- `device session refused`, with `stage` (`control_hello`, `control_route`
  on a cluster relay, `control_forwarded`), `refusal` (`identity_rejected`,
  `credential_not_active`, `protocol_major_unsupported`, `owner_busy`) and
  `certificate_device`, the UUID in the TLS-verified certificate's role SAN.
  A refused key proof (`stage` `control_proof` or `data_proof`, `refusal`
  `proof_...`) has no verified certificate: it carries
  `claimed_device_unverified` instead, the device identifier the proof
  claimed, present only when that claim is a UUID. Treat it as a hint, not
  as an identity: anyone can put any device's identifier there.
- `TLS handshake refused`, with `listener` (`consumer` or `device`) and
  `refusal`: `client_certificate_missing`,
  `..._expired`, `..._not_yet_valid`, `..._unknown_issuer`,
  `..._bad_signature`, `..._revoked`, `..._wrong_purpose`, `..._invalid`, or
  `peer_refused_server_certificate` (with `_unknown_ca` or `_expired` when the
  peer's alert says so). With `tls-refusal-diagnostics` the same rate-limited
  `info` log also reports `no_common_key_exchange`, `no_common_signature_scheme`,
  `no_common_cipher_suite`, `no_common_tls_version` and `required_extension_missing`
  when the relay detects those problems. A `peer_protocol_version_alert` or
  `peer_handshake_alert` records an alert from the peer. A generic alert
  cannot identify the failed algorithm or diagnose a certificate. The metric
  uses the same labels as the log. The log budget for each reason is shared
  across listeners. Other failures, such as a bare TCP close, stay at
  `debug`. The optional build also limits these rejection lines and omits
  the underlying error text.
- `connector rejected an OPEN` (`phase="connector_rejected"`, M7-C160), one
  line per connector `REJECTED` for a live session, which is what a consumer
  sees as `503 DEVICE_REJECTED` (or `RESOURCE_EXHAUSTED`, or for a unary
  echo refused `GOAWAY` during a frozen rotation attempt `ROTATION_FREEZE`,
  M6-C204; a refused stream is answered the same way, M6-C210 and M6-C215,
  also across a peer hop, M6-C213, although its `relay_code` stays
  `stream_closed`; a refused echo stream or filesystem session closes 1013
  `ROTATION_FREEZE` or `RESOURCE_EXHAUSTED`, or 1011 `DEVICE_REJECTED`). Fields:
  `tenant_id`, `device_id`, `session_id`, `epoch`, `stream_id`,
  `operation_id` (`unmatched` unless it equals the relay's own record),
  `rotation_phase` (`none`, `active`, `preparing`, `quiescing`, `draining`,
  `committing`, `retiring`, `aborting`, `recovering` or `closed`), `matched`
  (`unary`, `stream` or `none`), `connector_code`, `reason_category`,
  `connector_code_len`, `reason_len`, `relay_code` (what the consumer was
  told: for a unary echo `DEVICE_REJECTED`, `RESOURCE_EXHAUSTED` or
  `ROTATION_FREEZE`; otherwise `stream_closed` or `none`), and `session_suppressed`,
  `tenant_suppressed` and `suppressed` (lines each budget dropped since its
  last written line).
  The code and reason come from the device, so neither is written: a code or
  reason from the connector's fixed refusal table
  (`tunnel_protocol::open_refusal`) is logged as its code and category, and
  anything else as `other` with its byte length. **Rate limited three ways,
  each over 10 s:** at most 5 lines per device session, at most 10 per tenant
  across all of its sessions, and at most 200 for the whole relay. The tenant
  budget is what isolates tenants: no number of devices or forged REJECTEDs
  in one tenant can silence another tenant's lines. A tenant's budget is kept
  while any of its sessions is live, so reconnecting some devices does not
  reset it; it may be dropped once the tenant has no live session. The relay-wide
  200 is only an I/O backstop, reached only when 20 or more tenants are each
  at their own limit in the same 10 s (the windows are fixed and not aligned,
  so a tenant can straddle two of its windows and place up to 20 lines in one
  backstop window; 10 such tenants at the least), and then lines are dropped
  for everyone. A line refused by a later budget does not lose an earlier
  budget's `..._suppressed` count; it is reported on the next written line. Within one tenant, a device's
  forged REJECTEDs spend the same budget as its genuine ones.
  On the device, `connect --json` counts the refusals it sent in each
  `connect-status` event's `open_refusals_sent`, one counter per fixed code
  and no reason text (M7-C167; [runtime.md](runtime.md), "Events"), so a
  `503 DEVICE_REJECTED` can be attributed from the device side as well. A
  device run without `--json` reports the same counts through its supervisor:
  `tunnel-exit-node status --json` carries them as `session.open_refusals_sent`,
  and plain `status` prints an `OPEN refusals sent:` line with the non-zero
  codes (M7-C168; [runtime.md](runtime.md#supervisor-status-ipc)).

The device listing (`GET /v1/devices`) reports `last_seen_at`: the relay
writes it when it admits the device's session and at every owner-lease renewal
while the session lives, so it trails a connected device by at most one
renewal interval (M6-C63).

**Redaction.** These guarantees are claimed and tested today. The
`connect --json` events are **not** among them beyond carrying no payloads or
credentials: they include local socket addresses and deadline timestamps.

- `doctor` output holds only fixed codes, statuses, permission modes,
  certificate counts and timestamps, never a path or credential body.
- A transport error message is pinned by a test to a bounded label with no
  path, certificate or endpoint (M0-03).
- Public error responses carry a code from an allowlist, which the
  fail-closed gate asserts (M7-I04), rather than backend error text.

Two harness gates check that diagnostics carry no payloads.
`verify-m7-c11-diagnostics` covers the M7 gates, and
`scripts/m0-payload-scan.py` (M0-04, M0-08) covers the M1, M2, M3, M4 and M8
gates. Each gate's synthetic credentials, payloads, paths and endpoints are
recorded, and the relay's own logs are searched for them, in several encodings, at `trace`. That
is evidence for the paths those gates drive with synthetic data, not a proof
for every input or log level. Computer-use (M5) is not part of this alpha, so
no shipped path handles typed text. Treat logs as sensitive regardless.

## 6. Diagnostics

`doctor` checks the local profile: the configuration, whether the certificate
matches the key, owner-only permissions, certificate expiry, and whether
`tunnel-deadman` is beside the client. It opens no network connection. Since
M6-06 it also asks the profile's running `connect`, if any, through the local
supervisor socket (`supervisor_ipc`: `ok`, `not_running`, or `failed` with a
code); that never changes its exit status. **It
always prints its full `result`, even when it fails** (M6-C07), so a
half-provisioned machine can still see which checks passed. `not_run` means a
check could not be attempted, which is different from `failed`. Since M6-C44
`result` also carries `device_identity`, an additive field (the report's
`schema_version` stays `1`): `failed` with `CREDENTIAL_DEVICE_MISMATCH` means
the profile's `device_id` does not name the certificate's device:

```console
$ tunnel-exit-node doctor --config trial/absent.toml --json; echo "exit=$?"
{"schema_version":1,"command":"doctor","ok":false,"result":{"config":{"status":"failed","code":"INVALID_CONFIG"},"credential_key_match":{"status":"not_run"},...,"process_containment":{"status":"ok","code":"PROCESS_CONTAINMENT_SENTINEL_PRESENT"},...},"error":{"code":"INVALID_CONFIG",...}}
exit=2
```

`doctor` exits `0` when every local check passes, `2` for a configuration it
cannot read, and `3` for a credential, permission or expiry failure (the two
earlier runs in section 2.1). `PROCESS_CONTAINMENT_SENTINEL_MISSING` or
`..._UNUSABLE` means `tunnel-deadman` is absent or unusable. That degrades
cleanup of supervised child processes but does not change the exit status.

**`status`** (M6-06) reads the running `connect`'s redacted status through
an owner-only Unix socket beside the client key (`[supervisor] ipc_path`
moves it): state, session and rotation phase, generations, queue and drain
counters, certificate expiry, export names. It only reads; it starts nothing.
With no `connect` running for the profile it exits `8`
(`SUPERVISOR_ABSENT`); a socket other users could reach is refused with `3`
(`IPC_UNAUTHORIZED`); and a second `connect` on a profile whose supervisor is
running exits `9` (`SUPERVISOR_RUNNING`): the profile lock is an exclusive
`flock` on `supervisor.lock` beside the socket, and a `connect` that cannot
take it does not start. [runtime.md](runtime.md#supervisor-status-ipc)
has the fields and the authorization. `doctor --network` is not implemented
and is refused rather than ignored:

```console
$ tunnel-exit-node status --config trial/client.toml; echo "exit=$?"
tunnel-exit-node: no supervisor is running for this profile (start `tunnel-exit-node connect`)
exit=8
$ tunnel-exit-node doctor --config trial/client.toml --network; echo "exit=$?"
tunnel-exit-node: usage: tunnel-exit-node doctor --config PATH
exit=2
```

**Client exit codes** are in the table in
[runtime.md](runtime.md#client-exit-codes). That table is checked against the
code by this guide's check. This guide runs real processes that exit `0`, `2`,
`3`, `4` and `8`. Exit `7` (`OWNER_BUSY`, `RESOURCE_EXHAUSTED`) and `130`
(`CANCELLED`) need a live relay, so this guide's check does not run them.
`OWNER_BUSY`, exit `7`, was measured by hand against a live relay: a second
`connect` for a device that already has a live session (M6-C60). Exit `6`
has no producer today. With `--json`, `config check` and `connect` print
exactly one result object:

```console
$ tunnel-exit-node config check --config trial/client.toml --json
{"schema_version":1,"command":"config check","ok":true,"result":{"state":"valid"},"error":null}
```

Where to look next: [runtime.md](runtime.md#error-and-incident-vocabulary)
has the error vocabulary and the runbook questions, and
[cluster.md](cluster.md) has cluster failure behaviour.
