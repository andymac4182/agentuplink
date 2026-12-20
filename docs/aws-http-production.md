# Run a small HTTP proxy on AWS

Use this guide for one operator-managed relay, a few exit nodes and low-volume
traffic that can tolerate a restart. Use the [launch checklist](https://agentuplink.dev/docs/production)
to record the results for **your** host. A passing demo does not approve a
different account, identity provider, network or workload.

For thousands of persistent exits, plan [file descriptors, ownership and
rotation throughput](exit-fleets.md) separately. A small demo host is a
functional example and cannot establish capacity for that deployment.

**Just looking for the demo?** Open the [live tester](https://demo.agentuplink.dev/)
or share the [one-page guest guide](../site/agent-uplink-demo.pdf). It uses
synthetic services. The operator approves an eight-digit code and the guest
gets up to ten minutes. No guest needs an administrator password.

## Choose the boundary

```text
caller ─── HTTPS 8443 ──▶ EC2 relay ─── private TLS ──▶ durable Redis
                              ▲
                  origin mTLS │ 9443
                          CloudFront
                              ▲
       two outbound WSS connections per exit on 443
                     ╱                ╲
             exit node A           exit node B
                     ╲                ╱
       fixed service or either of two Envoy instances
```

Traffic flows both ways over each established tunnel. Each exit node
opens a control socket and a data socket. A replacement data socket can
overlap briefly while the old one drains. Calls go straight to the relay.
CloudFront handles **exit-node connections**. It never needs the caller's
relay token. The relay can route a new group call to another authorized,
connected exit. It cannot move an in-flight write or prevent downtime if
the relay, Redis or a shared host fails.

Keep concurrency bounded at each caller. A grant permits access without
reserving a share of relay capacity. A busy caller can cause another caller
to receive a refusal even on a different exit. Test your normal load and
one burst before relying on the deployment. Honor a retry delay only when
the operation is safe to repeat and its result permits a retry. See the
[measured limits](production-readiness.md#shared-capacity).

Start with a separate AWS account or isolated environment, an operator-owned
hostname, encrypted durable storage and private administration. Put exits on
different hosts when possible. The [one-machine demo stack](../deploy/aws/README.md)
also includes a guest portal, local issuer and test services. Leave these out
of the deployment. Keep its DNS, Redis namespace, issuer, CA keys and
credentials separate from your installation.

## Pin one verified build

Use [`v0.1.0-main.50117198555.dcd40ed9a770`](https://github.com/andymac4182/agentuplink/releases/tag/v0.1.0-main.50117198555.dcd40ed9a770)
to reproduce the [release checks](production-readiness.md#verified-http-build).
Use the same version on the relay and exits for the first rollout. These
are GitHub development prereleases. Record the commit, source CI run,
platform, archive digest and previous working version. Check subsequent
builds independently before changing the pin.

```bash
SHA=dcd40ed9a7706d0dba30673d35e8a20333d6c851
RUN=50117198555
```

### Verify the Linux archive

On a matching native Linux host with GitHub CLI, Python and the source
checkout, run this in the same Bash session as the two variables above.
Use `x86_64-unknown-linux-gnu` for Intel/AMD hosts.

```bash
set -euo pipefail
: "${SHA:?set the full reviewed commit}" "${RUN:?set the source CI run ID}"
[[ $SHA =~ ^[0-9a-f]{40}$ && $RUN =~ ^[0-9]+$ ]]
repo=andymac4182/agentuplink
target=aarch64-unknown-linux-gnu
tag="v0.1.0-main.$RUN.${SHA:0:12}"
file="agentuplink-$tag-$target.tar.gz"
dir=$(mktemp -d)
gh release download "$tag" -R "$repo" -D "$dir" -p "$file" -p "$file.sha256"
for asset in "$file" "$file.sha256"; do
  gh attestation verify "$dir/$asset" -R "$repo" \
    --signer-workflow "$repo/.github/workflows/release.yml" --source-ref refs/heads/main
done
python3 -I -B scripts/verify_release_archive.py --archive "$dir/$file" \
  --target "$target" --sha "$SHA" --run "$RUN"
```

Only install after all checks succeed. The native archive verifier runs
binaries. Verify provenance first. For containers, follow the
[distroless image guide](../deploy/docker/README.md) and keep the exact
image digests. Run the [two-exit image check](../deploy/docker/verify-http-proxy.md)
on a separate test network. Check CloudFront independently in either case.

### Pin the container images

These are the [published](https://github.com/andymac4182/agentuplink/actions/runs/50143338721)
**Linux platform digests** for the same build. Use the pair for your runner
or host. The [two-exit check](../deploy/docker/verify-http-proxy.md) reads
`RELAY` and `EXIT_NODE`. Set both in the same shell.

```bash
# Linux arm64 (AWS Graviton)
RELAY=ghcr.io/andymac4182/agentuplink/tunnel-relay@sha256:83bda86237da11d6ef927396b020ba375ed0551915122a6e6c62f2e341a75de3
EXIT_NODE=ghcr.io/andymac4182/agentuplink/tunnel-exit-node@sha256:9948e8e274502e9de0cb7a4c23a3e17d1d07ff720da6fc82c94625bf25bcee16
```

```bash
# Linux amd64 (Intel or AMD)
RELAY=ghcr.io/andymac4182/agentuplink/tunnel-relay@sha256:4bce46403f461f31e902169704aee8ceda66ff5c685a29116383b38f984a5a93
EXIT_NODE=ghcr.io/andymac4182/agentuplink/tunnel-exit-node@sha256:7503fbb6c4fee488952dcbfbcdb5ea2f037dbcd6ea79fcff0170e1c719ed009c
```

For a new build, recheck the release and source tags, provenance and
binary contents. Select the digest for your architecture. Do not reuse
these pins with a different source commit.

## Prepare the relay and edge

1. Start with [cloudfront-relay.toml](../examples/cloudfront-relay.toml).
   Use absolute paths and a unique stable `node_id`, `redis_namespace`
   and `deployment_incarnation`. Run as a dedicated unprivileged account.
   Keep credentials and relay configuration outside the checkout. Restrict
   keys and any file containing a Redis URL with credentials to that account.
2. Allow callers to reach HTTPS 8443. Restrict HTTPS 9443 to the AWS
   CloudFront origin-facing prefix list and require origin mTLS. Keep Redis,
   metrics, host administration and any peer listeners private. Use
   `metrics_bind = "127.0.0.1:9464"` with a local scraper or protected forwarder.
3. Configure the [CloudFront distribution and two client issuers](cloudfront.md).
   Use viewer mTLS passthrough, caching disabled, WebSocket upgrade headers,
   the data ticket and forwarded certificate fields. Point the HTTPS origin
   at the public DNS name on the relay certificate. Import the dedicated
   origin **client** identity in ACM in `us-east-1`. Pin its leaf SPKI at the
   relay and trust its issuing CA independently of the exit-node CA.
   Set `profiles = ["http-proxy-v1"]` under `[http_forward]`. Leave MASQUE and embedded termination disabled.
4. Configure one authoritative, durable [TLS Redis primary](redis-tls.md).
   Before upgrading to a relay with [catalog script reuse](production-readiness.md#catalog-work-on-the-http-path),
   check that its Redis user can run both `EVAL` and `EVALSHA` and the
   commands inside the scripts. The relay checks the current grant and
   owner on every request. An ACL refusal stops admission.
   For a self-managed primary require client authentication, loopback or a
   private subnet, a dedicated ACL, `noeviction`, `appendonly yes`,
   `appendfsync always` and `no-appendfsync-on-rewrite no`. Monitor free disk
   during AOF rewrite. Take encrypted off-host backups and rehearse a fenced
   restore. A reachable Valkey endpoint alone does not establish durability,
   restart continuity or the negotiated key exchange.
5. Set your actual OIDC issuer, audience and signing key source in the
   top-level relay settings. Keep the issuer's exact trailing slash.
   Only combine URLs trusted to sign for the **same** issuer.

```toml
oidc_issuer = "https://identity.example.com/"
oidc_audience = ["uplink-production"]
oidc_jwks_path = ["https://identity.example.com/.well-known/jwks.json"]
```

The relay accepts one local JWKS file or one to eight distinct HTTPS sources.
Use an RS256 JWT with a matching `kid`, `iss`, `aud`, `sub` and valid `exp`.
Remote sources refresh every five minutes. A failed refresh can use the
last complete snapshot for at most 15 minutes. Check startup and key
rollover against your real IdP. Keep clocks synchronized.

## Enroll two independent exits

Use the [CloudFront exit profile](../examples/http-proxy-client.toml) on
each Linux server or Mac. Configure the actual distribution name as
`wss://dexample.cloudfront.net/v1/tunnel/control`, replacing
`dexample.cloudfront.net` with the assigned distribution hostname. Use WebSocket transport with mTLS. Give A
and B separate UUIDs, private keys and client certificates. Configure the
same service UUID on both. Fix the destination in each export. Every allowed
caller can reach all supported methods and paths on that origin, so expose
only a purpose-built origin or enforce a narrower policy at the gateway.

```sh
tunnel-exit-node config check --config exit.toml
tunnel-exit-node credentials create --config exit.toml --csr-out exit.csr
# After the approved issuer returns a signed leaf and any intermediates
tunnel-exit-node credentials import --config exit.toml \
  --certificate exit-chain.pem --server-ca viewer-roots.pem
```

Run in the directory containing each private config. Generate the key on
that exit. Send only the CSR to the approved issuer. Verify the requester
and approved UUID independently. Issue a client-auth leaf with a URI SAN
of `urn:agent-tunnel:device:<exit UUID>`. The viewer roots verify CloudFront.
Give the catalog operator the public leaf. See the
[credential lifecycle](device-certificate-lifecycle.md) for key storage,
renewal, overlap and revocation. Arrange issuer automation and test a
real renewal before relying on short lifetimes. A 300-second data rotation
does not renew a certificate.

Use the [operator procedure](operator.md) while the predecessor is active.
The replacement record needs both `previous_credential` and a fresh `id`,
even on builds whose help omits the second field. Restart one exit at a
time during the overlap. Check its direct route and its sibling before
retiring the previous credential. The default catalog retains up to 1,024
registrations per device, including expired and revoked keys. Continuous
40-minute renewal would reach that limit in about 28 days. Plan controlled
re-enrollment before that point. Invited demo exits receive a one-hour
certificate and need a fresh invitation after expiry.

The CloudFront exception uses P-256 viewer credentials with TLS 1.3 and
`X25519MLKEM768`. The origin handshake has a separate policy. The
[AWS compatibility record](aws-pqc-compatibility.md) lists each limit.
Use [ML-DSA-65](direct-pki.md) for new direct tunnels.

## Authorize the first service

Work from a private directory on the relay. Adapt the [first service
records](../examples/m6-catalog-proxy.toml) for A. Set the tenant and user,
match `oidc_subject` to the caller's subject, supply A's public leaf,
uncomment `exit_node_group_id` and grant `http:invoke`. Use the operator's
actual UUIDs. The standalone provisioning CLI creates **one tenant per
namespace**. Additional users have independent subjects and grants.

Run first activation **only in a new, empty namespace**. A dry run validates
input locally. It does not check the state of Redis.

```sh
set -eu
tunnel-relay check-serve-config --config relay.toml
tunnel-relay provision-catalog --config relay.toml --records catalog.toml --dry-run
tunnel-relay activate-first-incarnation --config relay.toml
tunnel-relay provision-catalog --config relay.toml --records catalog.toml
```

Run `tunnel-relay serve --config relay.toml` under your service manager.
For B use three separate files with the following sections, following the
[day-two record examples](operator.md) and [group example](http-proxy.md#active-active-client-groups).

| File | Required entries |
| --- | --- |
| `exit-b.toml` | `[device]` with `tenant`, `owner`, new `id`, `display_name` and `certificate` for B |
| `service-b.toml` | `[service]` with `tenant`, `device` for B, the same service `id` and `exit_node_group_id` as A, `display_name`, `type = "http-forward"`, `http_forward_profile = "http-proxy-v1"` and `operations = ["http:invoke"]` |
| `grant-b.toml` | `[grant]` with `tenant`, `user`, `device` for B, `service` and `operations = ["http:invoke"]` |

```sh
set -eu
for operation in add-device add-service set-grant; do
  case "$operation" in
    add-device) records=exit-b.toml ;;
    add-service) records=service-b.toml ;;
    set-grant) records=grant-b.toml ;;
  esac
  tunnel-relay "$operation" --config relay.toml --records "$records" --dry-run
done
tunnel-relay add-device --config relay.toml --records exit-b.toml
tunnel-relay add-service --config relay.toml --records service-b.toml
tunnel-relay set-grant --config relay.toml --records grant-b.toml
```

Each command commits independently. Reconcile a partial run before resuming.
Start `tunnel-exit-node connect --config exit.toml --json` on **each** exit.
A desktop must stay awake and connected to take traffic. An always-on server
uses the same binary. Use supervised startup, bounded restart backoff and
owner-only directories. Record how to stop the service before rotating files.

## Check routing and optional Envoy

The caller sends `Authorization: Bearer <relay JWT>`, `X-Service-ID` and
exactly one of `X-Exit-Node-ID` or `X-Exit-Node-Group-ID`. The relay checks
the user, membership and grant on the selected device against Redis, and
consumes these headers. The path and query go to the fixed export. No caller
can choose an arbitrary destination. Use the
[bounded status check](http-production-check.md) with a harmless status
service and a short-lived grant on both exits.

For [two Envoys](../examples/envoy/README.md), configure the same two
`upstreams` on both exits. Set `host_header` for the virtual host when it
differs from the connection target. Keep HTTPS server verification tied to
the configured origin. Use `forward_authorization = true` on the catalog
service and matching export only when needed. A **different** workload token
in `X-Authorization` becomes `Authorization` at the exit. The gateway's
`ext_authz` service must verify the workload issuer, audience, lifetime and
authorized claims before supplying a downstream credential. Fail closed on
refusal, timeout or missing credentials. Replace the synthetic issuer and
backend before using it with real users.

## Decide whether to take traffic

Use a test tenant or isolated namespace and a non-mutating endpoint for
each exercise. Record times, versions, counts and decisions. Omit tokens,
private key material, certificate contents, request bodies and user data.

First [measure the selected binaries](http-load.md) on a disposable server
with the same CPU and memory limits. Compare short bursts, large transfers
and traffic across a data-socket rotation. Then repeat representative
requests on the intended staging path. The shared AWS and laptop modes
exercise only the synthetic demo. For a 1,000 requests/s target on each
exit, run the [pinned and group capacity checks](http-load.md#check-1000-successful-requests-per-second-per-exit)
on the isolated host. Keep the two per-exit rates, error counts, one-second
dips, tail latency, rotation and CPU observations with the binary digests.
Budget for the real tunnel RTT, service time, transfer sizes and any
Envoy authorization exchange separately. Do not direct the capacity
workload at the shared CloudFront demo.

For large bodies over a delayed tunnel, test [larger windows](http-load.md#measure-larger-http-windows)
on isolated, matching builds first. The pinned build above predates
this option. Leave the new fields out of that bundle. Even a 20 MiB
allowance covers only 5 ms of 4 MiB replies at 1,000/s per exit.

For an active-active rollout, start one exit and verify a pinned call
before starting its sibling. [Test both simultaneous and staggered
rotations](http-load.md#compare-simultaneous-and-staggered-rotations).
Restarts can align the two rotation clocks. Each exit can hold at most
eight new calls during handover. Count `ROTATION_FREEZE` refusals and
check dispatch outcomes before considering a retry. Never replay a POST
whose outcome is unknown.

| Exercise | Required observation |
| --- | --- |
| Authentication | Anonymous calls get 401. Missing grants and invalid device trust produce no upstream call. Removing a grant takes the affected member out of authorized routing. |
| Availability | Both direct calls and repeated group calls succeed. Stop one exit at a time, verify the other serves new requests, then restore it. If using Envoy, prove all four exit/gateway pairings and test an auth refusal. |
| Rotation | Watch each exit return to two steady sockets after data rotation. Renew an exit credential and confirm the replacement works and the predecessor stops working at the intended boundary. |
| Capacity | Exercise representative concurrency and response sizes on a separate host. Record p95 latency, refusal rate, queue pressure, memory, Redis and disk use. Confirm counters recover after traffic stops. |
| Operations | Route the [monitoring rules](production-monitoring.md) to a human. Check DNS and certificate expiry, an external status request, missed backups and disk pressure independently. Test an alert and recovery. |
| Recovery | Rehearse a planned relay stop, a Redis restart with original storage and an isolated backup restore. Verify a previously revoked identity stays revoked. Record the measured downtime and backup age you accept. |

If a check fails, hold traffic on the old version or stop admission. A
transport acknowledgement cannot prove a write completed. Reconcile an
interrupted request with the application before considering any retry.

## Restart and rollback

Drain callers, stop the exits and let the relay shut down cleanly. Keep a
copy of the previous binaries, configuration, grants, revocation record and
encrypted backup. Upgrades use a complete stopped bundle replacement.
Start the updated relay first, then connect matching exits. Confirm one
pinned call to each exit and one group call before reopening admission.
An [older relay can overrun a small exit queue](production-readiness.md#mixed-versions)
during simultaneous uploads.
There is no supported in-place downgrade. If a rollout fails, keep admission
closed and reconcile the **current** catalog, credentials and revocations
before proceeding with a compatible recovery. Check config and readiness,
reconnect the exits, repeat the status checks and only then reopen traffic. The former
client selectors and Redis group fields need a coordinated
[migration](../deploy/aws/README.md). Never mix incompatible field names.

For a single primary restarted from its own intact, current AOF, follow
the [in-place restart procedure](operator.md) only after establishing
continuity. A snapshot, promotion, missing data or uncertain history
requires a different procedure. Fence every previous writer, reconcile
grants and revocations, run `tunnel-relay recovery-observe --config relay.toml`
and use the [approved recovery procedure](recovery-cli.md)
with a new incarnation. Keep the durable catalog. Do not reactivate an
empty namespace to get past an error.

The [broader release record](production-readiness.md) tracks other protocols,
multi-relay availability and fleet-scale acceptance separately.
