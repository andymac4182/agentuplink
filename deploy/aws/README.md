# One-month HTTP proxy on AWS

[Follow a request](https://agentuplink.dev/docs/http-proxy) · [Configure the HTTP profile](../../docs/http-proxy.md) · [Check each TLS identity](../../docs/cloudfront.md)

This demo uses one Ubuntu 24.04 Arm instance, an encrypted 8 GiB gp3
volume, a public IPv4 address and your existing Route 53 public zone. The
relay listens for callers on HTTPS 8443. It accepts device WebSockets
only from CloudFront on 9443, with a dedicated origin mTLS identity.
Redis runs on loopback with TLS, mandatory client certificates and AOF.
There is no public admin listener, SSH rule, inbound device port, load
balancer or NAT gateway.

The hosted example and the operator’s computer each have their own device
certificate and service UUID. Both can expose a small local status endpoint.
Only the service configured on that device receives the request. The
hosted client connects out through the distribution just like the external
client. Running that fixture on the same host saves a second instance.
It does not establish high availability or isolation between machines.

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
and the adjacent SHA-256 checksum. Extract only the relay and client.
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
