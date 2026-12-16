# One-month HTTP proxy on AWS

[Follow a request](https://agentuplink.dev/docs/http-proxy) · [Configure the HTTP profile](../../docs/http-proxy.md) · [Check each TLS identity](../../docs/cloudfront.md)

This demo uses one Ubuntu 24.04 Arm instance, an encrypted 8 GiB gp3
volume, a public IPv4 address and your existing Route 53 public zone. The
relay listens for callers on HTTPS 8443. It accepts device WebSockets
only from CloudFront on 9443, with a dedicated origin mTLS identity.
Redis runs on loopback with TLS, mandatory client certificates and AOF.
The optional phone app serves the guided test and a password-protected
enrollment page on HTTPS 443. The registration command accepts only a
local socket. No SSH rule, load balancer or NAT gateway is needed.

The hosted example and the operator’s computer each have their own device
certificate and service UUID. Both can expose a small local status endpoint.
Only the service configured on that device receives the request. The
hosted client connects out through the distribution just like the external
client. Running that fixture on the same host saves a second instance.
It does not establish high availability or isolation between machines.

## Try the guided demo

Open the stack’s `PhoneUrl` in a browser on a phone or laptop. The QR code
on the walkthrough contains only the demo URL. The relay and both clients
are the standard release binaries. The profile chooses the HTTP-only
consumer listener and WebSocket mTLS through CloudFront. Every client
initiates its own outbound connections, including those on the demo host.

- **Try the hosted clients.** The browser displays a code for three minutes.
  The operator opens `Approve phone.command` on the prepared Mac and types
  the eight digits. Approval tests the hosted service before activating the
  session. Send the same request twice to the hosted group and compare the
  responding clients. The group can use one member if the other is offline.
  Select a specific client to check it independently. Sign out when done.
  The browser has at most ten minutes, bounded by the test token lifetime.
  On the prepared Mac, `Call hosted group.command` performs the same pair
  of requests with curl. It pipes the authorization header to curl and
  keeps the bearer token out of the command line.
- **Connect my own device.** Open `/enroll` on the admin phone. On the
  prepared Mac, open `Copy enrollment password.command` and paste the
  password only on the trusted admin page. Sign in and create an invitation.
  Choose **This client only** or **Join test group**. On the prepared Mac,
  open `Enroll a new client.command`. On another Mac or Linux computer use
  **Already have an invitation?** for the verified client download and the
  Python 3.11 helper. Enter the one-time code at the terminal prompt.
  The prepared command uses `--key-policy prefer-hardware`. Choose
  `--key-policy require-hardware` to refuse software keys. The helper
  reports the selected storage and prints a command to reconnect before
  expiry. See [key storage](../../docs/device-certificate-lifecycle.md#where-the-device-key-lives).
  The key stays on the computer. Compare its ID and public-key fingerprint
  with the admin display before approving the matching code. Leave the
  terminal running, test the client, then stop it with Control-C and revoke
  access. Repeat with two invitations to exercise a fresh test group.

The hosted group and the enrollment test group use different service IDs
and different principals. An invitation never adds an unknown computer to
the hosted group. The browser can request only the predefined status test.
To configure a separate deployment, use the [configuration generator](https://agentuplink.dev/docs/configure).
It generates TOML locally and never submits it to the demo.

### Demonstrate failover on the Mac

Open `Test two clients locally.command` and press Return twice. Look for
`local-demo-a` and `local-demo-b`. Type `1` and press Return to take A
offline. A group request now reaches B. Type `1` again to restore A or `2`
to toggle B. Type `q` to stop the temporary clients, relay and Redis.
This exercise runs entirely on loopback. Use the phone test to demonstrate
the real CloudFront connection.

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

The private demo certificates last 45 days. Set a review date when you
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
`deploy/aws/` and the three [examples](../../examples/) in the same
relative layout under `/root/agentuplink-setup/source`. The scripts in
this guide assume a fresh demo host, Python 3.11 or newer and OpenSSL 3
or newer. The only necessary examples are `cloudfront-relay.toml`,
`http-proxy-client.toml` and `m6-catalog-proxy.toml`.

After accepting the [Let’s Encrypt Subscriber Agreement](https://letsencrypt.org/repository/)
set `AGREE_LETS_ENCRYPT_TERMS=yes` and export the variables below. The
DNS hook creates its own challenge and deletes that exact TXT value.
It never overwrites an existing record.

```sh
cd /root/agentuplink-setup
export DEMO_DOMAIN=demo.example.com DEMO_ZONE=YOUR_HOSTED_ZONE_ID
export DEMO_STACK=agentuplink-http-demo
export AGREE_LETS_ENCRYPT_TERMS=yes
install -m 700 source/deploy/aws/challenge.py challenge.py
sh source/deploy/aws/issue.sh
python3 -B -P source/deploy/aws/prepare.py --role host --output "$PWD/host"
python3 -B -P source/deploy/aws/import_origin.py host
```

The last command returns the ARN of the dedicated origin client certificate.
Keep the generated private files on this host. Check the certificate is
issued in Northern Virginia with TLS client usage. Update the same stack
using the existing inputs and this ARN. Wait for `UPDATE_COMPLETE` and for
the distribution to report `Deployed`. Verify the temporary certificate
policy is gone. The viewer uses the hostname in `DeviceUrl`. Verify the
origin port, origin certificate, disabled cache, viewer passthrough,
forwarded headers and HTTPS-only policy as in the [CloudFront guide](../../docs/cloudfront.md).

## Enroll the devices

On your computer, from the repository root, generate a new private
directory outside the checkout. The hostname below is a placeholder.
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
tunnel-client doctor --config "$B/device/client.toml"
```

Copy **only** the following four files from `$B/relay/` to
`/root/agentuplink-setup/public/` using your authenticated management
channel, preserving their relative paths. Check their hashes. Keep the
issuer and device private keys on your computer.

- `records.toml`
- `credentials/device-ca.pem`
- `credentials/device-cert.pem`
- `credentials/oidc-jwks.json`

On the host run the pairing step once. It generates a separate hosted
device certificate and independent service ID and prints those two IDs.
The hosted client receives its own key and the service URL. It never
receives an issuer key or the operator’s device key.

```sh
cd /root/agentuplink-setup
python3 -B source/deploy/aws/pair.py host public dexample.cloudfront.net
```

## Install and verify

Use the Linux Arm64 archive built from the chosen commit by the main
release workflow. Check the [release provenance](../../docs/operator.md)
and the adjacent SHA-256 checksum. The installer pins those inputs and
extracts the relay, client and deadman.
Verify `release.json` names the expected source commit. The single-service
configuration dedicates the consumer listener to `http-proxy-v1`.

Start the optional external device in two terminals on the operator
computer. The included HTTP server binds only to loopback, serves no files
and disables request logging.

```sh
python3 -B deploy/aws/status.py
tunnel-client connect --config "$B/device/client.toml"
```

To call the hosted client, set `DEVICE` and `SERVICE` to the two IDs
printed by the pairing step. To call the external client, use the device
and service IDs in `$B/relay/records.toml`. Use the stack’s `ConsumerUrl`.
The signing helper writes a five-minute, single-subject token to a pipe
and refuses to print to a terminal. Keep shell tracing and curl verbosity
off. This is an offline demo issuer. Use your own identity provider and
lifecycle management for real users.

```sh
RELAY=https://demo.example.com:8443
python3 -B -P deploy/aws/prepare.py token --bundle "$B" |
  sed 's/^/Authorization: Bearer /' |
  curl --silent --show-error --fail-with-body --max-time 20 \
    -H @- -H "X-Client-ID: $DEVICE" -H "X-Service-ID: $SERVICE" \
    "$RELAY/status?detail=1"
```

Expect the matching client label, `/status` and `detail=1`. The same
request without the token must be refused. Pairing one device ID with
the other device’s service ID must also fail. No destination header is
valid. To reach a different service, configure an export on that client
and add its service and grant to the catalog. See [HTTP proxy](../../docs/http-proxy.md).
If the tunnel breaks after dispatch, treat side effects as unknown.

## Install a second hosted client and enrollment

Run these steps only on the dedicated host from `/root/agentuplink-setup`.
First stage the checked source under `source/deploy/aws/` and the
matching examples under `source/examples/`. Set `DEMO_DOMAIN` to the
public origin name and `EDGE_DOMAIN` to the distribution hostname with
no scheme or path. For initial activation supply the attestation-verified
`RELEASE_TAG`, `SOURCE_SHA` and `ARCHIVE_SHA256` as environment variables.

```sh
export DEMO_DOMAIN EDGE_DOMAIN RELEASE_TAG SOURCE_SHA ARCHIVE_SHA256
sh source/deploy/aws/install-services.sh
sh source/deploy/aws/install-release.sh
sh source/deploy/aws/start-relay.sh
python3 -B source/deploy/aws/replica.py --bundle host --edge-domain "$EDGE_DOMAIN" --demo-domain "$DEMO_DOMAIN"
sh source/deploy/aws/install-replica.sh
```

Use `X-Client-Group-ID` in place of `X-Client-ID` with the shared service
ID from the first entry in `host/replica/phone/tester.json`. Keep both the
tenant and principal the same. The two clients run as separate OS accounts
with independent identities and status services. They share the EC2 failure
domain. For a high-availability deployment, place them on separate hosts.

On the operator Mac, run `python3 -B deploy/aws/operator.py --bundle "$B" --domain "$DEMO_DOMAIN"`.
Use `--bin` to select a verified release's `bin` folder. To install
`Call hosted group.command`, also supply `--group` and `--service` with the
two UUIDs from the group target in `host/replica/phone/tester.json`.
The operator setup writes the
launchers and a random enrollment password into the private bundle.
Transfer **only** `enrollment-verifier.json` from that bundle to the
setup directory on the host as root, mode 0600. Keep the password,
private keys and Mac client profile out of AWS commands and logs.

```sh
export ENROLLMENT_VERIFIER="$PWD/enrollment-verifier.json"
python3 -B source/deploy/aws/prepare-enrollment.py --bundle host --edge-domain "$EDGE_DOMAIN"
sh source/deploy/aws/install-enrollment.sh
```

The optional installer adds a dedicated test user and two new public trust
entries. Only the separate local issuer account and the root setup directory
hold signing keys. Redis remains authoritative for grants, ownership and
revocation. See [first enrollment](../../docs/device-certificate-lifecycle.md#guided-demo-enrollment)
for the trust boundaries. The first activation, replica registration and
enrollment setup are one-shot operations. If a marker exists after an error,
inspect its local operation result and reconcile the catalog before
continuing. Never reset the namespace or replay ambiguous writes.

### Verify before sharing

With a locked debug build of the client, relay and deadman, run the
disposable real-Redis test and browser fixtures. The browser checks need
Node, Playwright, Chrome and OpenSSL. None of these tests uses the AWS
account or the operator's keys.

```sh
python3 -I -B deploy/aws/verify-enrollment.py
python3 -I -B deploy/aws/test-enroll.py
node --test deploy/aws/test-phone.cjs deploy/aws/test-enrollment.cjs
node deploy/aws/verify-phone.cjs
node deploy/aws/verify-enrollment.cjs
```

## Operations and cleanup

- For a Redis restart or a stopped instance, first verify continuity.
  Follow the [operator recovery procedure](../../docs/operator.md) before
  rebinding. Never activate a fresh incarnation over a restored catalog.
- Stop the external client and test service. Revoke the demo grants and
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
