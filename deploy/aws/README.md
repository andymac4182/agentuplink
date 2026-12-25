# One-month HTTP proxy on AWS

> This page is the one-instance demo. For three relays in three zones with a
> checked deploy and rollback, see [docs/deployment.md](../../docs/deployment.md), "AWS".

[Follow a request](https://agentuplink.dev/docs/http-proxy) · [Configure the HTTP profile](../../docs/http-proxy.md) · [Check CloudFront TLS](../../docs/cloudfront.md) · [Direct ML-DSA PKI](../../docs/direct-pki.md)

This demo uses one Ubuntu 24.04 Arm instance, an encrypted 8 GiB gp3
volume, a public IPv4 address and your existing Route 53 public zone. The
relay listens for callers on HTTPS 8443. It accepts exit-node WebSockets
only from CloudFront on 9443, with a dedicated origin mTLS identity.
Redis runs on loopback with TLS 1.3, ML-DSA-65 identities, mandatory client
certificates and AOF.
The optional phone app serves the guided test and a password-protected
enrollment page on HTTPS 443. The registration command accepts only a
local socket. No SSH rule, load balancer or NAT gateway is needed.

Hosted A and Hosted B have separate exit-node IDs and certificates. They
share the group’s status service UUID. Both connect out through CloudFront
and can serve the walkthrough while the optional laptop exit node is offline.
The laptop has its own identity and a separate service. All hosted processes
share one EC2 instance, so a host outage interrupts the demo.

## Try the guided demo

Open the stack’s `PhoneUrl` in a browser on a phone or laptop. The QR code
on the walkthrough contains only the demo URL. The relay and both exit nodes
are the standard release binaries. The profile chooses the HTTP-only
consumer listener and WebSocket mTLS through CloudFront. Every exit node
initiates its own outbound connections, including those on the demo host.

Before sharing the URL, run `agentuplink-check` on the prepared operator Mac
or double-click **Check hosted demo.command**. It pairs one temporary session,
checks the group and both AWS exit nodes, then signs out. When the two Envoys
are configured, it also checks live status and both token exchange routes.
It never calls the laptop service, approves a guest, or enrolls an exit node.
It verifies the portal API. Use a real browser to check the visual walkthrough.

- **Try the hosted exit nodes.** The browser displays a code for three minutes.
  For a guest, send the [one-page guide](../../site/agent-uplink-demo.pdf)
  or the HTTPS address. Confirm their identity and ask them for the code
  in a private call or message. Keep the browser open for approval.
  On the prepared Mac, run `agentuplink-approve` in Terminal or double-click
  **Approve phone.command** in Finder. Enter the eight digits at the prompt.
  Approval tests the hosted service before activating the
  session. Leave **Hosted group** selected and tap **Run request** twice.
  Compare **Previous reply** with **Latest reply**. The expected status
  services are `aws-demo` on **Hosted A** and `aws-demo-replica` on **Hosted B**.
  Another guest’s requests can affect the selection. Choose each exit
  directly to check both. If one is offline the group can still use the other.
  With the gateways enabled, try **Orders via Envoy** and **Reports via
  Envoy** and compare the service, gateway and token exchange result.
  Open **Routing headers**. The portal sends `Authorization` to the relay
  and adds a separate `X-Authorization` workload token for these two routes.
  The exit node forwards the workload token as `Authorization` to Envoy.
  Envoy uses `ext_authz` to exchange it for a single-use service token.
  The panel hides the values of both tokens. Switch to **Exit node status**
  to see the workload header disappear.
  Sign out when done.
  The browser has at most ten minutes, bounded by the test token lifetime.
  On the prepared Mac, `agentuplink-call` performs the same pair
  of group requests with curl. It requires hybrid TLS 1.3 on the caller
  connection. It pipes the authorization header to curl and keeps the
  bearer token out of the command line.
- **Connect an exit node you own.** Open `/enroll` on the admin phone. On
  the prepared Mac, run `agentuplink-password` or double-click **Copy
  enrollment password.command** in Finder. Paste that password only into the
  trusted admin page, sign in and create an invitation. Choose **This client
  only** or **Join test group**.

  Give the guest the one copyable Bash command below, replacing the example
  hostname with this deployment’s HTTPS hostname. It is the complete guest
  path and does not require a prior visit to the downloads page.

  ```sh
  curl -qfsS https://demo.example.com/enroll.sh | bash
  # Optional hardware-only policy
  curl -qfsS https://demo.example.com/enroll.sh | bash -s -- --key-policy require-hardware
  ```

  The helper downloads one checksum-pinned official exit-node client into a private
  directory, starts the hidden invitation prompt and keeps the private key on
  that computer. It supports Apple Silicon or Intel Mac and Linux x86_64 or
  arm64 with glibc. Optional TPM tools can enable hardware-backed keys. It
  does not support Windows. The default `prefer-hardware` policy can use a
  software key when hardware is unavailable. Compare the exit-node ID, code
  and fingerprint with the admin display before approving. Leave the terminal
  open while testing. The approved certificate lasts one hour, and the
  terminal prints a manual resume command for that window. Run the helper
  again for a new invitation after expiry. No Python, jq, OpenSSL or
  separately downloaded `tunnel-exit-node` is needed on the guest. See
  [key storage](../../docs/device-certificate-lifecycle.md#where-the-device-key-lives)
  and the [official downloads](https://agentuplink.dev/docs/downloads).

  On the prepared Mac, `agentuplink-enroll` or **Enroll a new client.command**
  is a convenience shortcut with the same `prefer-hardware` default. Stop the
  exit node with Control-C, then revoke it from the admin page. Repeat with two
  invitations to exercise a fresh test group.

The hosted group and the enrollment test group use different service IDs
and different principals. An invitation never adds an unknown computer to
the hosted group. The enrollment page tests only the new exit node’s
predefined status service. The hosted tester offers read-only status checks
and, when configured, the two synthetic Envoy routes.
To configure a separate deployment, use the [configuration generator](https://agentuplink.dev/docs/configure).
It generates TOML locally and never submits it to the demo.

### Demonstrate failover on the Mac

Open `Test two clients locally.command` and press Return twice. Look for
`local-demo-a` and `local-demo-b`. Type `1` and press Return to take A
offline. A group request now reaches B. Type `1` again to restore A or `2`
to toggle B. Type `q` to stop the temporary exit nodes, relay and Redis.
This exercise runs entirely on loopback. Use the phone test to demonstrate
the real CloudFront connection.

## T3 Connect

To let this host serve [T3 Connect](../../docs/t3-connect.md) as well, follow
[the runbook](t3-connect.md). It adds a CloudFront distribution in a stack of its
own and no fixed cost.

## Operator load tests

Use the [HTTP load guide](../../docs/http-load.md) for repeatable tests
on the operator Mac, the AWS exit group and the laptop exit. The guest
portal accepts only its status paths. Keep the signing bundle on the
operator Mac. Only the synthetic demo at `demo.agentuplink.dev` uses the
two shared modes.

To [compare WebSocket and MASQUE](../../docs/http-load.md#compare-websocket-with-masque),
run the local matrix from a checkout with the MASQUE feature enabled.
The operator bundle includes the local UDP delay helper. The hosted
AWS and laptop targets use the existing CloudFront WebSocket tunnel.
[Direct transport measurements](../../docs/http-distance.md) describe
the separate synthetic tests.

On the existing two-exit demo host, after installing the replica and
Node runtime, opt in with the two reviewed `scripts/http-load-{origin,demo}.cjs`
files from the same checkout as the installer. From the checkout run

```bash
sudo python3 -I -B deploy/aws/install-load-fixture.py --enable scripts
```

This installs a versioned pair of scripts under `/opt/agentuplink` and a
systemd drop-in for each existing loopback status service. It verifies the
replica before changing the primary, keeps the original service users and
network restrictions and restores the previous drop-ins if checks fail.
Each check verifies status and a small reply. When enabled it also checks
a chunked 1 MiB upload and every byte of a 4 MiB download over loopback.
The only extra routes verify fixed synthetic uploads and generate fixed
responses. No new instance, listener, catalog grant or DNS change is needed.
To restore the original status handlers, run

```bash
sudo python3 -I -B deploy/aws/install-load-fixture.py --disable
```

On the operator Mac, new installs with the hosted group and service include
the shortcut. For an existing prepared bundle, use its group ID and service
ID. This updates only the test files and launcher.

```bash
python3 -I -B deploy/aws/operator.py --load-only --terminal-shortcuts \
  --domain demo.agentuplink.dev --bundle "$B" --group "$GROUP_ID" --service "$SERVICE_ID" \
  --bin /path/to/verified/release/binaries
agentuplink-load recovery --payload upload
agentuplink-load recovery --payload download --concurrency 48 --after-kib 8192 --http-window-kib 1024
agentuplink-load capacity
agentuplink-check
agentuplink-load local
agentuplink-load aws
agentuplink-load laptop
agentuplink-check
```

The [recovery test](../../docs/http-load.md#interrupt-one-data-socket-during-a-transfer)
cuts one local exit's data connection during a transfer. The control
connection stays up. Both recovery and capacity run entirely on the Mac.

Close the interactive laptop demo before the last load test. The driver
checks the laptop profile and starts and stops its own loopback origin
and exit. Each run creates a private report directory and prints its path.
Use the isolated local mode for saturation testing. The `--bin` option
on `--load-only` installs a separate matched pair for the local and capacity
checks. The laptop exit and the public service keep their deployed binaries.
Omit `--bin` to use the existing demo binaries for local tests too.

To test a [fleet on the Mac](../../docs/exit-fleets.md#run-the-disposable-test),
build the three local executables together and include the worker when
updating the shortcut. Only the disposable loopback stack uses the
worker. Hosted and laptop modes keep their existing targets.

```bash
cargo build --release --locked --bins -p tunnel-relay -p tunnel-exit-node
cargo build --release --locked -p tunnel-test-harness --example http_fleet
python3 -I -B deploy/aws/operator.py --load-only --terminal-shortcuts --with-fleet \
  --domain demo.agentuplink.dev --bundle "$B" --group "$GROUP_ID" --service "$SERVICE_ID" \
  --bin target/release
agentuplink-load fleet --connected 32 --registered 1100 --selector group --check-catalog-routes \
  --payload all --seconds 15 --followup-seconds 5 --rate 120 --min-rps 40
agentuplink-load fleet recovery --connected 32 --payload upload
```

With `--check-catalog-routes` the worker verifies all 1,100 individual
HTTP grants and 275 two-member groups in Redis. Only 32 exits connect
in this example. This optional check also works with `fleet recovery`
and finishes before the exit nodes connect or timed requests begin.

The installer selects a private directory by the hashes of the relay,
exit and worker. Updating any executable switches all three together.
An ordinary two-binary install does not copy the worker.

## Budget and lifetime

Northern Virginia list prices checked on 16 December 2026, in USD before tax.

| Item | Monthly estimate |
| --- | ---: |
| [t4g.micro Linux](https://aws.amazon.com/ec2/pricing/on-demand/) with standard CPU credits, 730 hours × $0.0084 | $6.13 |
| [Public IPv4](https://aws.amazon.com/vpc/pricing/), 730 hours × $0.005 | $3.65 |
| [gp3](https://aws.amazon.com/ebs/pricing/), 8 GiB × $0.08 | $0.64 |
| **Fixed estimate** | **$10.42** |

This assumes an existing public zone, a free public TLS certificate and
a pay-as-you-go distribution. [Viewer passthrough](https://aws.amazon.com/about-aws/whats-new/2026/05/amazon-cloudfront-mtls-passthrough/)
and [origin mTLS on WebSockets](https://aws.amazon.com/about-aws/whats-new/2026/11/amazon-cloudfront-origin-mtls-websockets-grpc/)
use ordinary CloudFront pricing. Add [CloudFront usage](https://aws.amazon.com/cloudfront/pricing/),
DNS queries and direct EC2 internet egress after applicable account
allowances. Public traffic, even refused requests, can incur costs.
The estimate is neither a cap nor a measured bill.

The preconfigured demo certificates last 45 days. Certificates for newly
invited exit nodes last one hour. Set a review date when you
create the stack. **Nothing expires the stack automatically.** Delete it
at the end of the pilot. The one-time DNS policy is removed during
distribution creation. There is no automatic certificate renewal.

## Create the host

1. Use an unused subdomain and its own unused ACME challenge name. In
   CloudFormation, create a stack from [http-proxy.yaml](http-proxy.yaml)
   in `us-east-1`. Choose a VPC and public subnet with an internet gateway,
   the regional `com.amazonaws.global.cloudfront.origin-facing` IPv4
   prefix list, the zone ID and the new hostname. Use a subnet that can
   launch a `t4g.micro`. The default Ubuntu SSM image parameter resolves
   at stack create and update. Confirm an update will preserve this host.
2. Leave `OriginClientCertificateArn` empty. Acknowledge `CAPABILITY_IAM`.
   The role has SSM channels and temporary permission to change only
   the challenge TXT record and import a tagged client certificate into
   ACM. `ConsumerCidr` defaults to public IPv4. A single /32 is optional.
   Public HTTPS requires a token and an explicit service grant. Unscoped
   `/livez` and `/readyz` return limited health status.
3. Wait for `CREATE_COMPLETE`, confirm the A record matches `RelayIPv4`
   and check that `InstanceId` is online in Systems Manager. Use Run
   Command or Session Manager only on this fresh host. No inbound port
   is needed for administration. Never send a private key, token or
   certificate signing secret in a command, parameter or stack output.

## Create the certificates and distribution

Use the exact deployment sources from the same checkout as the release.
On the EC2 host run [packages.sh](packages.sh) as root, then stage
`deploy/aws/`, including `build-openssl.sh` and
`install-redis-runtime.sh`, plus the three [examples](../../examples/) in
the same relative layout under `/root/agentuplink-setup/source`. The scripts in
this guide assume a fresh demo host and Python 3.11 or newer. The private
Redis runtime and any direct ML-DSA-65 issuance require OpenSSL 3.5 or newer,
as described in [direct PKI](../../docs/direct-pki.md).
The only necessary examples are `cloudfront-relay.toml`,
`http-proxy-client.toml` and `m6-catalog-proxy.toml`.

Keep the two TLS profiles separate. Direct exit-node WebSockets, MASQUE and
private relay H3 use TLS 1.3 with ML-DSA-65 certificates and the
`X25519MLKEM768` hybrid exchange. This CloudFront demo is the compatibility
exception. Its viewer exit-node certificate path and its CloudFront origin
identity use classical algorithms that the edge accepts, with the
`cloudfront-classical-p256` profile. The public HTTPS certificate is also
classical. Never reuse a direct ML-DSA key, certificate or CA in the
CloudFront path, and do not treat a CloudFront handshake as proof of direct
ML-DSA support. See the [AWS PQC compatibility brief](../../docs/aws-pqc-compatibility.md).

After accepting the [Let’s Encrypt Subscriber Agreement](https://letsencrypt.org/repository/)
set `AGREE_LETS_ENCRYPT_TERMS=yes` and export the variables below. The
DNS hook creates its own challenge and deletes that exact TXT value.
It never overwrites an existing record.

```sh
cd /root/agentuplink-setup
bash source/deploy/aws/install-redis-runtime.sh
export PATH="/opt/agentuplink/runtime/openssl-3.5.10/bin:$PATH"
export DEMO_DOMAIN=demo.example.com DEMO_ZONE=YOUR_HOSTED_ZONE_ID
export DEMO_STACK=agentuplink-http-demo
export AGREE_LETS_ENCRYPT_TERMS=yes
install -m 700 source/deploy/aws/challenge.py challenge.py
sh source/deploy/aws/issue.sh
python3 -B -P source/deploy/aws/prepare.py --role host --output "$PWD/host"
python3 -B -P source/deploy/aws/import_origin.py host
```

The Redis runtime is private to this demo and is prepended only in the
current shell. It installs the OpenSSL libraries under
`/opt/agentuplink/runtime/openssl-3.5.10/lib` and the checked binary under
`/opt/agentuplink/runtime/openssl-3.5.10/bin/openssl`. It is not a system
OpenSSL replacement. The host Redis configuration requires TLS 1.3 and
ML-DSA-65. A pre-upgrade Redis instance that still has classical TLS is a
migration case only, not a valid new demo baseline.

The import command returns the ARN of the dedicated origin client certificate.
Keep the generated private files on this host. Check the certificate is
issued in Northern Virginia with TLS client usage. Update the same stack
using the existing inputs and this ARN. Wait for `UPDATE_COMPLETE` and for
the distribution to report `Deployed`. Verify the temporary certificate
policy is gone. The viewer uses the hostname in `DeviceUrl`. Verify the
origin port, origin certificate, disabled cache, viewer passthrough,
forwarded headers and HTTPS-only policy as in the [CloudFront guide](../../docs/cloudfront.md).

## Prepare the hosted and operator exit nodes

The Bash guest flow above is the normal way to add a new exit node. The
following operator-only preparation creates the original local fixture and
the public material needed to pair the first hosted exit node. From the
repository root, generate a new private directory outside the checkout. The
hostname below is a placeholder.
The viewer root helper selects the four [Amazon Trust Services roots](https://www.amazontrust.com/repository/)
from the installed CA store by their published SPKI hashes. Supply a
current CA file as a second argument if needed.

```sh
umask 077
B="$HOME/.local/share/agentuplink/http-demo"
mkdir -p "$(dirname "$B")"
python3 -B -P deploy/aws/prepare.py --role client --output "$B" \
  --cloudfront-hostname dexample.cloudfront.net --upstream http://127.0.0.1:19485
python3 -B -P deploy/aws/viewer_roots.py "$B"
tunnel-exit-node doctor --config "$B/device/client.toml"
```

Copy **only** the following four files from `$B/relay/` to
`/root/agentuplink-setup/public/` using your authenticated management
channel, preserving their relative paths. Check their hashes. Keep the
issuer and exit-node private keys on your computer.

- `records.toml`
- `credentials/device-ca.pem`
- `credentials/device-cert.pem`
- `credentials/oidc-jwks.json`

On the host run the pairing step once. It generates a separate hosted
exit-node certificate and independent service ID and prints those two IDs.
The hosted exit node receives its own key and service URL. It never receives
an issuer key or the operator’s exit-node key.

```sh
cd /root/agentuplink-setup
python3 -B source/deploy/aws/pair.py host public dexample.cloudfront.net
```

## Install and verify

Use the Linux Arm64 archive built from the chosen commit by the main
release workflow. Check the [release provenance](../../docs/operator.md)
and the adjacent SHA-256 checksum. The installer pins those inputs and
extracts the relay, exit node and deadman.
Verify `release.json` names the expected source commit. The single-service
configuration dedicates the consumer listener to `http-proxy-v1`.

Start the optional external exit node in two terminals on the operator
computer. The included HTTP server binds only to loopback, serves no files
and disables request logging.

```sh
python3 -B deploy/aws/status.py
tunnel-exit-node connect --config "$B/device/client.toml"
```

To call the hosted exit node, set `EXIT_NODE` and `SERVICE` to the two IDs
printed by the pairing step. To call the operator exit node, use the exit-node
and service IDs in `$B/relay/records.toml`. Use the stack’s `ConsumerUrl`.
The signing helper writes a five-minute, single-subject token to a pipe
and refuses to print to a terminal. Keep shell tracing and curl verbosity
off. Use curl linked to OpenSSL 3.5 or newer for the hybrid caller connection.
This is an offline demo issuer. Use your own identity provider and
lifecycle management for real users.

```sh
RELAY=https://demo.example.com:8443
python3 -B -P deploy/aws/prepare.py token --bundle "$B" |
  sed 's/^/Authorization: Bearer /' |
  curl -q --silent --show-error --fail-with-body --max-time 20 --proto '=https' \
    --tlsv1.3 --tls-max 1.3 --curves X25519MLKEM768 \
    -H @- -H "X-Exit-Node-ID: $EXIT_NODE" -H "X-Service-ID: $SERVICE" \
    "$RELAY/status?detail=1"
```

Expect the matching exit-node label, `/status` and `detail=1`. The same
request without the token must be refused. Selecting the laptop-only
service on a hosted exit must also fail. The two hosted group members
intentionally share their group service ID. No destination header is
valid. To reach a different service, configure an export on that exit node
and add its service and grant to the catalog. See [HTTP proxy](../../docs/http-proxy.md).
If the tunnel breaks after dispatch, treat side effects as unknown.

### Routing and authentication boundaries

The caller sends exactly one `X-Exit-Node-ID` or
`X-Exit-Node-Group-ID`, always one `X-Service-ID` and a relay
`Authorization` bearer. The relay consumes the bearer for OIDC and the
tenant-scoped grant, consumes the selectors for routing and never sends them
to the origin. A group is relay-controlled. Its hosted members share the
service UUID, while each member keeps a distinct exit-node identity.

The fixed service export chooses the origin. The caller cannot choose its
scheme, host, port or path prefix. A separate `X-Authorization` workload
credential is rejected unless `forward_authorization = true` is enabled in
both the exit-node export and the matching relay service. Only then does the
exit node map it to the configured origin `Authorization`. The caller’s
relay bearer is never forwarded. CloudFront sees only the short-lived tunnel
proof and its own origin identity, not either caller credential. See the
[HTTP proxy auth model](../../docs/http-proxy.md#selectors-headers-and-paths).

## Install the replica exit node, enrollment and hosted gateways

Run the installation steps only on the dedicated host from
`/root/agentuplink-setup`. First stage the checked source under
`source/deploy/aws/` and the matching examples under `source/examples/`.
Set `DEMO_DOMAIN` to the public origin name and `EDGE_DOMAIN` to the
distribution hostname with no scheme or path. Before installation, use a
release workstation with the GitHub CLI to download the exact Arm64 archive
and adjacent checksum for the chosen release and verify both its SHA-256 and
its GitHub build attestation. A checksum proves integrity. The strict
attestation command proves that GitHub’s release workflow on `main` produced
the exact bytes, not that the binaries are code-signed. Transfer only the
verified pins to the host. Do not install the GitHub CLI or private keys on
the demo host.

```sh
: "${RELEASE_TAG:?set an attestation-verified release tag first}"
mkdir -p release-check
gh release download "$RELEASE_TAG" -R andymac4182/agentuplink \
  -p "agentuplink-$RELEASE_TAG-aarch64-unknown-linux-gnu.tar.gz" \
  -p "agentuplink-$RELEASE_TAG-aarch64-unknown-linux-gnu.tar.gz.sha256" \
  -D release-check
(cd release-check && sha256sum -c *.tar.gz.sha256 &&
  gh attestation verify *.tar.gz -R andymac4182/agentuplink \
    --signer-workflow andymac4182/agentuplink/.github/workflows/release.yml \
    --source-ref refs/heads/main)
```

Set `DEMO_DOMAIN`, `EDGE_DOMAIN`, `RELEASE_TAG`, `SOURCE_SHA` from the
archive’s `release.json`, and `ARCHIVE_SHA256` from the verified checksum.
`install-release.sh` repeats the digest and manifest checks before moving
the relay, exit node and deadman into `/opt/agentuplink`.

```sh
export DEMO_DOMAIN EDGE_DOMAIN RELEASE_TAG SOURCE_SHA ARCHIVE_SHA256
bash source/deploy/aws/install-node-runtime.sh
sh source/deploy/aws/install-services.sh
sh source/deploy/aws/install-release.sh
sh source/deploy/aws/start-relay.sh
python3 -B source/deploy/aws/replica.py --bundle host --edge-domain "$EDGE_DOMAIN" --demo-domain "$DEMO_DOMAIN"
sh source/deploy/aws/install-replica.sh
```

`install-node-runtime.sh` must run before `install-services.sh`. It installs
the pinned Node `v26.15.0` runtime privately under `/opt/agentuplink/runtime`
and does not replace the system Node. The replica is staged and activated
only after the first relay catalog is ready.

The phone portal accepts TLS 1.3 with hybrid or classical exchange to support
browsers. Its own connection to `127.0.0.1:8443` verifies the relay against
the public demo hostname and requires `X25519MLKEM768`. This applies to
pairing, enrollment checks and service calls. The public relay certificate
still uses ECDSA. Upgrade the relay before the phone portal when updating an
older host. A relay that lacks hybrid exchange cannot accept phone requests.

Use `X-Exit-Node-Group-ID` in place of `X-Exit-Node-ID` with the shared service
ID from the first entry in `host/replica/phone/tester.json`. Keep both the
tenant and principal the same. The two exit nodes run as separate OS accounts
with independent identities and status services. They share the EC2 failure
domain. For a high-availability deployment, place them on separate hosts.

On the operator Mac, install the Finder launchers and optional Terminal commands.
Set `RELEASE_BIN` to the verified release's `bin` directory. Set `GROUP_ID`
and `SERVICE_ID` to the two UUIDs from the group target above.

```sh
python3 -B deploy/aws/operator.py --bundle "$B" --domain "$DEMO_DOMAIN" \
  --bin "${RELEASE_BIN:?set the verified bin directory}" \
  --group "${GROUP_ID:?set the hosted group UUID}" \
  --service "${SERVICE_ID:?set the shared status service UUID}" --terminal-shortcuts
```

Omitting both group options leaves out `agentuplink-call`, `agentuplink-check`
and the [operator load shortcut](#operator-load-tests). The load shortcut
is available for the prepared synthetic demo domain only.
The curl shortcut looks for Homebrew curl on Apple Silicon and Intel first.
It checks for OpenSSL 3.5 or newer before asking the demo issuer for a token.
If the Mac has only the bundled LibreSSL build, use `agentuplink-check`
for the guest portal or install a compatible curl for the direct caller.
Omit `--terminal-shortcuts` for Finder only. If `~/.local/bin` is outside
your shell's search path, run `~/.local/bin/agentuplink-approve` or use a
quoted Finder path such as `"$B/Approve phone.command"`. Only approve an
expected code from your own browser or a guest you have identified privately.
The approval enables the demo's configured read-only requests, including
the laptop test service while it is connected. Keep the enrollment password,
private bundle and bearer tokens on the operator side.

| Terminal command | Finder launcher |
| --- | --- |
| `agentuplink-approve` | Approve phone.command |
| `agentuplink-call` | Call hosted group.command |
| `agentuplink-check` | Check hosted demo.command |
| `agentuplink-password` | Copy enrollment password.command |
| `agentuplink-enroll` | Enroll a new client.command |
| `agentuplink-start` | Start local client.command |
| `agentuplink-local-test` | Test two clients locally.command |
| `agentuplink-load` | Test HTTP load.command (pass `local`, `recovery`, `capacity`, `profile`, `fleet`, `aws` or `laptop` in Terminal) |

The operator setup writes the launchers and a random enrollment password into the private bundle.
Transfer **only** `enrollment-verifier.json` from that bundle to the
setup directory on the host as root, mode 0600. Keep the password,
private keys and Mac exit-node profile out of AWS commands and logs.

```sh
export ENROLLMENT_VERIFIER="$PWD/enrollment-verifier.json"
python3 -B source/deploy/aws/prepare-enrollment.py --bundle host --edge-domain "$EDGE_DOMAIN"
sh source/deploy/aws/install-enrollment.sh
```

After the replica and enrollment markers are ready, install and enable the
paired hosted gateways. The runtime script must run from the staged source
root so it can validate `examples/envoy`. The enable step runs from the setup
root and performs its catalog dry run before applying the four fixed gateway
services and grants.

```sh
cd /root/agentuplink-setup/source
bash deploy/aws/install-gateway-runtime.sh
cd /root/agentuplink-setup
bash source/deploy/aws/enable-gateways.sh
```

This creates two loopback-only Envoy paths and switches both hosted exit-node
profiles to the same active-active service set. It requires the private Node
26 runtime and the already verified replica and enrollment stages. It does not
change the caller’s relay bearer boundary or allow an arbitrary destination.

The two live status monitors run independently of their exits. Each polls
the local supervisor every four seconds, records an offline snapshot while
its exit is stopped, and resumes reporting live data when the exit returns.
To update an existing gateway installation with the previous monitor unit,
run these commands from the checked source directory on the host.

```sh
install -o root -g root -m 644 deploy/aws/agentuplink-live@.service /etc/systemd/system/
systemd-analyze verify agentuplink-live@device.service agentuplink-live@replica.service
systemctl daemon-reload
systemctl enable --now agentuplink-live@device.service agentuplink-live@replica.service
```

Keep the paired page visible. Stop one exit, send a status request to the
group, and confirm that the other exit answers. Start the stopped exit and
wait for both cards to show an active connection before testing the second
exit. A successful service response alone cannot confirm the monitor recovered.

The optional installer adds a dedicated test user and two new public trust
entries. Only the separate local issuer account and the root setup directory
hold signing keys. Redis remains authoritative for grants, ownership and
revocation. See [first enrollment](../../docs/device-certificate-lifecycle.md#guided-demo-enrollment)
for the trust boundaries. The first activation, replica registration and
enrollment setup are one-shot operations. If a marker exists after an error,
inspect its local operation result and reconcile the catalog before
continuing. Never reset the namespace or replay ambiguous writes.

### Verify before sharing

On Ubuntu, first run the [private Redis mTLS and refusal checks](../../docs/redis-tls.md#pick-the-tls-policy-for-this-connection).
Run the following local integration tests with a Redis server and a Python SSL
module linked to OpenSSL 3.5 or newer. Linux runners using the private build
need its `lib` directory first on `LD_LIBRARY_PATH` for these tests only.

With a locked debug build of the exit node, relay and deadman, run the
disposable real-Redis test and browser fixtures. The browser checks need
Node 26, Playwright or Playwright Core, Chrome and OpenSSL 3.5.
The [demo workflow](../../.github/workflows/demo.yml) runs both browser
fixtures on loopback with a checksum-pinned Playwright Core package.
The offline preparation and renderer tests do not use AWS or the operator's keys.

```sh
python3 -I -B deploy/aws/verify-enrollment.py
python3 -I -B deploy/aws/test_prepare.py
python3 -I -B deploy/aws/test-prepare-enrollment.py
python3 -I -B deploy/aws/test-verify-enrollment.py
python3 -I -B deploy/aws/test-prepare-gateways.py
python3 -I -B deploy/aws/test-enroll.py
python3 -I -B deploy/aws/test-replica.py
python3 -I -B deploy/aws/test-operator.py
python3 -I -B deploy/aws/test-install-load-fixture.py
python3 -I -B scripts/test_http_load.py
python3 -I -B scripts/test_http_load_delay.py
python3 -I -B scripts/test_http_load_udp.py
python3 -I -B scripts/test_http_load_transports.py
python3 -I -B scripts/test_http_load_matrix.py
python3 -I -B scripts/test_http_load_receipts.py
python3 -I -B scripts/test_http_load_profile.py
python3 -I -B scripts/test_http_load_recovery.py
python3 -I -B scripts/test_http_load_fleet.py
python3 -I -B scripts/test_http_load_summary.py
python3 -I -B scripts/test_http_load_sockets.py
python3 -I -B scripts/test_http_load_replay.py
python3 -I -B scripts/test_http_load_compare.py
node --test scripts/test-http-load*.cjs
python3 -I -B deploy/aws/test-gateway-runtime.py
python3 -I -B deploy/aws/test-live-status.py
python3 -I -B deploy/aws/test-migrate-exit-node-groups.py
bash deploy/aws/test-enroll-bootstrap.sh
node --check deploy/aws/phone/app.js
node --check deploy/aws/phone/enroll.js
node --test deploy/aws/test-phone.cjs deploy/aws/test-enrollment.cjs
node deploy/aws/verify-phone.cjs
node deploy/aws/verify-enrollment.cjs
```

## Operations and cleanup

- A Redis that restarts in place while the relay goes on is taken up again by it
  within half a minute. Its `relay.toml` has to say
  `redis_restart_continuity_seconds = 5`. `prepare.py` writes that since December
  26, 2026; add it above the first table of an older one and restart the relay.
- A relay that starts after Redis did, as after a reboot or a package upgrade that
  restarts both, takes it up again if `redis_restart_witness_path` is set as well
  and [the relay may write there](../../docs/operator.md#an-existing-server).
  `install-services.sh` does both, for a release from `59c81b64` or later.
- An automatic package upgrade must not restart Redis and the relay together.
  `survive-upgrades.sh` tells needrestart to leave Redis alone, has systemd
  keep starting the relay instead of giving up after five tries, and raises the
  relay's open-file limit to 4,096. `install-services.sh` runs it; on a host
  set up before December 26, 2026 run `sh source/deploy/aws/survive-upgrades.sh`
  once, as root. It restarts nothing. Restart Redis on purpose, with the relay
  running, to give it a library that an upgrade replaced.
- For a stopped instance, or a relay without that, first verify continuity. Follow the [operator recovery procedure](../../docs/operator.md) before
  rebinding. Never activate a fresh incarnation over a restored catalog.
- If upgrading an older group catalog, do not edit Redis records or switch
  selectors by hand. Run the bounded migration in dry-run mode first

  ```sh
  python3 -I -B deploy/aws/migrate-exit-node-groups.py \
    --config /etc/agentuplink/relay/relay.toml
  ```

  Stop relay and exit-node writers before applying the capability-only rename
  with `--apply --writers-stopped`. The migration does not rewrite devices,
  services, grants or leases. Reconcile any ambiguous marker before retrying,
  and use its documented `--rollback` only as a planned inverse migration.
  Applying a rename advances the catalog generation. Keep all writers
  stopped, let owner leases drain and run the new relay's
  [offline index rebuild](../../docs/exit-fleets.md#upgrade-an-existing-namespace)
  with the active authority binding. Verify membership before restarting.
  After rollback, reconcile the index appropriate to the restored version.
  A pre-upgrade Redis instance with classical TLS is likewise a migration
  case only. Keep it isolated from a fresh ML-DSA-65 demo and never replace
  the system OpenSSL in place.
- Stop the external exit node and test service. Revoke the demo grants and
  credentials if keeping the catalog. Record the origin certificate ARN.
- When finished, delete **only the demo stack** in CloudFormation. Wait
  for distribution disablement and deletion, then verify removal of the
  instance, encrypted volume, public IPv4, demo A record, IAM profile,
  role and security group. The local catalog is disposable and is lost
  on termination. Stopping the instance alone still incurs charges.
- The imported ACM certificate is outside the stack. Once it has no
  associations, remove that specific certificate separately. Check that
  no challenge TXT record remains. Retire the local demo keys and issuer.
  Keep the existing zone and website.
