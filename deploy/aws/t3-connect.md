# T3 Connect on the AWS demo

This adds [T3 Connect](../../docs/t3-connect.md) to the [demo host](README.md):
the same instance, relay and Redis, behind a CloudFront distribution of its
own. People use it at `https://andymac4182.t3.agentuplink.dev`, and each linked
machine gets a name like `https://….t3.agentuplink.dev`. No address has a
port. It runs there since 26 December 2026, and nobody has signed in yet; [what was
tested](#what-was-tested) says what was seen there and what on a local copy.

```text
apps, browsers, machines ── 443 ──> CloudFront ── 9444, with a client key ──> relay
```

It deploys a **release built from `main` at `8b7d77aa` or later**, never a build
from a branch. `v0.1.0-main.51823101956.4642aa7a5081` is the first that fits, and
`v0.1.0-main.51872468459.634a94ffe06f` the first that comes back by itself after
Redis and the relay restarted together. A
release from before `8b7d77aa` knows T3 Connect under its old names,
`[t3_connect]` and `tunnel-relay t3-connect`: `enable` stops at it, and it
refuses the tenant of step 5. The demo's stack, its distribution, the phone portal
on 443 and the exit nodes stay as they are.

## Cost

In USD before tax, from AWS's pages as read on 25 December 2026.

| Item | A month |
| --- | ---: |
| Instance, disk, public address, hosted zone | $0. The demo's own. |
| CloudFront to people: [the first 1 TB and 10 million requests](https://aws.amazon.com/cloudfront/pricing/pay-as-you-go/) of the account | $0 below that |
| **Machines to CloudFront** to the relay, [per GB](https://aws.amazon.com/cloudfront/pricing/pay-as-you-go/): $0.020 from North America, $0.080 from Australia | $0.40 for 5 GB from Australia |
| The relay to CloudFront | $0, as from any AWS origin |
| [Origin mTLS](https://aws.amazon.com/about-aws/whats-new/2026/01/amazon-cloudfront-mutual-tls-for-origins/), WebSockets, plain host names (SNI) | $0 extra |
| Certificates: ACM for CloudFront, Let's Encrypt for the relay | $0 |
| [DNS queries](https://aws.amazon.com/route53/pricing/) for names that lead to CloudFront | $0 |
| CloudFormation, Systems Manager | $0 for these |
| **Added** | **under $1 for a few people** |

The third line is the one to watch. Everything a machine shows, also the file
someone downloads from it, first goes from the machine to the relay, and
CloudFront charges for that way in with no free amount. $10 is about 125 GB from
Australia. Past the free amount, the way out costs $0.085 a GB in North America
and $0.114 in Australia. The distribution must stay on pay as you go: the Free
flat-rate plan has no origin mTLS.

## Before you start

- The release is published and `main`'s checks passed.
- `aws sts get-caller-identity` works on the operator machine.
- `agentuplink-check` passes on the operator Mac.
- `dig +short CAA agentuplink.dev` prints nothing, or allows both `amazon.com`
  and `letsencrypt.org`.

No index step is needed, whichever release the demo has now; see
[what was tested](#what-was-tested).

The relay restarts three times below. Each ends the sessions of the demo's
exit nodes for a few seconds, and they reconnect by themselves.

## 1. The client key and the stack, from the operator machine

A separate stack. **Do not update the demo's stack**: its image parameter may
resolve to a newer image and replace the host with its catalog.

```sh
export AWS_REGION=us-east-1
DEMO=agentuplink-http-demo      # the demo's stack
T3=agentuplink-t3-connect
resource() { aws cloudformation describe-stack-resource --stack-name "$DEMO" \
  --logical-resource-id "$1" --query StackResourceDetail.PhysicalResourceId --output text; }
parameter() { aws cloudformation describe-stacks --stack-name "$DEMO" \
  --query "Stacks[0].Parameters[?ParameterKey=='$1'].ParameterValue" --output text; }
output() { aws cloudformation describe-stacks --stack-name "${2:-$DEMO}" \
  --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text; }

# Must print nothing: the names are unused.
aws route53 list-resource-record-sets --hosted-zone-id "$(parameter HostedZoneId)" \
  --query "ResourceRecordSets[?contains(Name, 't3.agentuplink.dev')].Name" --output text

sh deploy/aws/t3-origin.sh
```

`t3-origin.sh` makes the key that CloudFront will show the relay, imports it
into ACM and deletes its own copy. It prints an `ORIGIN_CLIENT_ARN=` line, to set
here, and two `export` lines for step 3, which are no secrets. It is not the
demo's key: a pinned key is for [one client](../../docs/cloudfront.md).

```sh
ORIGIN_CLIENT_ARN=...

aws cloudformation deploy --stack-name "$T3" --template-file deploy/aws/t3-connect.yaml \
  --capabilities CAPABILITY_IAM --no-execute-changeset --parameter-overrides \
  T3Domain=t3.agentuplink.dev "HostedZoneId=$(parameter HostedZoneId)" \
  "VpcId=$(parameter VpcId)" "RelayIPv4=$(output RelayIPv4)" \
  "CloudFrontPrefixListId=$(parameter CloudFrontPrefixListId)" \
  "HostRoleName=$(resource HostRole)" "OriginClientCertificateArn=$ORIGIN_CLIENT_ARN"
```

Read the change set it names. It adds seven things and changes none: three
records, a security group, a certificate, the distribution and a policy for one
TXT record. Execute it with the command it printed. The certificate and the
distribution take some minutes. Until step 4 every name answers 502 or 504.

## 2. Backup, then the new release, on the host

On the operator machine, in a checkout of `main`, with the commit of the release:

```sh
deploy/aws/demo-redeploy.py --commit RELEASE_COMMIT
```

It changes nothing. It checks the AWS sign-in, the release and its attestation
and that the host can be reached, and prints the commands to run with the
release's pins filled in: a backup, the installation, three restarts, two checks
and the way back. Run them, and in the same session on the host first:

```sh
export T3_DOMAIN=t3.agentuplink.dev DEMO_ZONE=...   # DEMO_ZONE: the hosted zone's ID
free -m; df -h /                          # 100 MB and 1 GB free are enough
ss -ltn | grep -w 9444 || echo free
```

**Go on only when both checks pass.** T3 Connect is still off, so a failure here
is the release's: go [back](#back).

Try the way back once now, while nobody depends on the new version:
`sh source/deploy/aws/t3-connect.sh restore DIR`, `agentuplink-check`, and
`install-release.sh` with the three restarts again.

## 3. Certificate, and T3 Connect on

Paste the two `export` lines of step 1, then:

```sh
sh source/deploy/aws/t3-connect.sh certificate
sh source/deploy/aws/t3-connect.sh enable
```

`certificate` gets the relay's own certificate for `*.t3.agentuplink.dev` and
starts a daily timer that renews it, so nothing is due after 90 days. `enable`
checks the new configuration before it replaces the old one, restarts the relay
and sees that the new port refuses whoever is not CloudFront. It also sets
`max_devices_per_user = 64`, because the relay's own 16 is the most that a
tenant can allow a person. With a release from `59c81b64` or later it lets the relay
come back by itself after [Redis and the relay restarted](../../docs/operator.md#the-restart-witness),
as after a reboot or a package upgrade. Run it again after such an update, because
an update alone does not switch that on. It also turns on
[the wide windows](../../docs/public-services.md#the-relay) that far machines
need, unless the relay's own file sets limits. A machine gets them when its
connector is new enough too. Run `agentuplink-check` again.

## 4. Let CloudFront in, from the operator machine

CloudFront's address list counts as 55 of the 60 rules a security group may
have, and the demo's group holds it once already. So the port has a group of
its own, which goes on the instance beside the demo's:

```sh
aws ec2 describe-instances --instance-ids "$(output InstanceId)" \
  --query 'Reservations[].Instances[].SecurityGroups[].GroupId' --output text
# Only if that printed one group, the demo's:
aws ec2 modify-instance-attribute --instance-id "$(output InstanceId)" \
  --groups "$(resource RelaySecurityGroup)" "$(output OriginSecurityGroupId "$T3")"
```

## 5. The tenant

On the host:

```sh
t3=/etc/agentuplink/relay/t3
cat >"$t3/andymac4182.toml" <<'EOF'
label = "andymac4182"
name = "Andy's machines"
max_tunnels_per_user = 64
[passkeys]
[adapter]
kind = "t3-connect"
EOF
chown au-relay "$t3/andymac4182.toml"
cd /etc/agentuplink
t3_connect() { command=$1; shift
  runuser -u au-relay -- /opt/agentuplink/tunnel-relay public "$command" --config relay/relay.toml "$@"; }
t3_connect add --tenant relay/t3/andymac4182.toml
```

It prints the variables for each machine. Then check everything through
CloudFront, from the operator machine:

```sh
T3_DOMAIN=t3.agentuplink.dev RELAY_IPV4="$(output RelayIPv4)" \
  sh deploy/aws/t3-connect-check.sh andymac4182
```

**Invite nobody before all six lines say `ok`.** A passkey belongs to the address
it was made at. Then, on the host:

```sh
t3_connect invite --label andymac4182 --person andy
```

It prints a link that works once, for an hour, for whoever opens it first. Only
Andy gets one. Open it on the phone or computer that should keep the passkey.
`t3_connect people --label andymac4182` shows who has one. With no provider
there is no OAuth app, callback address or client secret.

Back up `$t3` with the same care as the backup: without its `root-secret`, every
machine has to be linked again.

## 6. The first machine

On the machine that runs T3 Code, install T3 Code from
[our fork](https://github.com/andymac4182/t3code), whose hosts can start the exit
node, and the `tunnel-exit-node` of the same release as the relay. Follow
[A host](../../docs/t3-connect.md#a-host). Then, with a phone and no change to
T3's published app:

```sh
t3 auth pairing create
```

prints a code. In the app, add an environment and type the machine's address,
`https://….t3.agentuplink.dev`, and the code. The address is the `hostname` in
the machine's T3 Code log, and `t3_connect addresses --label andymac4182` on the
relay's host shows it too.

## Afterwards

- **Update** as the demo is updated. T3 Connect needs nothing of its own, but see
  step 3 for the first update to a release from `59c81b64` or later.
- **Renewal** of the relay's certificate shows in
  `systemctl list-timers agentuplink-t3-certificate.timer` and, if it failed, in
  `journalctl -u agentuplink-t3-certificate`. The relay reads new files within an
  hour. ACM renews CloudFront's by itself. If the host should not keep the
  right to write that one TXT record, set `RenewCertificate=no` in the stack
  between renewals and disable the timer.
- **Watch** `free -m` and CloudFront's data transfer for the first days. The host
  has 1 GiB of memory for everything on it. A relay with T3 Connect and one
  linked machine took 50 MB in a local check, all of it included, and 35 MB while
  one sent it a large file. The wide windows let it hold up to 64 MiB for one
  machine while a reader is slow; nobody has seen that much. An idle device
  takes about 0.1 MB in the [fleet measurements](../../docs/exit-fleets.md), so
  64 more are no concern. They count against the relay's 1,024 like any other.
- **Change the client key** by running `t3-origin.sh` again and adding the new pin
  beside the old one in `relay.toml`, with both authorities in
  `t3/origin-client-ca.pem`. Restart the relay, deploy the stack with the new ARN,
  and take the old ones out.

## Back

| To undo | Do |
| --- | --- |
| T3 Connect | `t3-connect.sh disable`. The demo goes on; links and keys stay for the next `enable`. |
| The release too | `t3-connect.sh restore DIR`, then `agentuplink-check`. |
| The names and CloudFront | Take the security group off the instance, then delete **only** the T3 stack. |

The catalog is not restored: T3 Connect adds tenants of its own and records of
their addresses, which an older relay does not read while it serves. The tenants
are away until the newer release is back and `enable` has run again. Then their
machines come back by themselves, under the same names.

The older relay's `recover` and `recovery-observe` stop at
[records they do not know](../../docs/public-services-decisions.md). The demo
cannot run either, whichever release it has: they are for a cluster with a
`[recovery]` table. What it may need is `rebind-redis-run`, after Redis restarted,
and that works on the older relay with the records there.

`catalog.rdb` is for a lost disk. Restoring it means
[rebinding the catalog](../../docs/operator.md) and loses every change since.

To remove T3 Connect for good:

1. Run `t3 connect unlink` on each machine.
2. On the host, `t3_connect suspend --label andymac4182`, `t3_connect remove
   --label andymac4182` and `t3-connect.sh disable`. Then
   `systemctl disable --now agentuplink-t3-certificate.timer`, delete the unit's
   two files and `/etc/agentuplink/relay/t3`, and run
   `certbot delete --cert-name t3.agentuplink.dev`.
3. From the operator machine:

```sh
aws ec2 modify-instance-attribute --instance-id "$(output InstanceId)" \
  --groups "$(resource RelaySecurityGroup)"
aws cloudformation delete-stack --stack-name "$T3"
aws cloudformation wait stack-delete-complete --stack-name "$T3"
aws acm delete-certificate --certificate-arn "$ORIGIN_CLIENT_ARN"
```

## What was tested

On AWS, on 26 December, with the release from `4642aa7a`: the stack, the
certificates, the security group, `enable`, the tenant, `t3-connect-check.sh`
through the real CloudFront, and the demo's own check afterwards. The way back
was not tried there.

Locally, on Linux:

- **The host's part of this page**, on 26 December, from the 17 December version
  (`b246d52d`, the last on record) to the release from `4642aa7a`. The copy of
  the demo is `local_demo.py`'s, with both exit nodes and the group, laid out as
  on the host. After each step it passed its own check, failover included. In order:
  `backup`; `t3-origin.sh`; `install-release.sh` with three restarts; the way back
  and the new release again; `certificate`; `enable`, twice; the tenant;
  `t3-connect-check.sh`; an invitation, opened with a passkey in software; a T3
  Code host from our fork, linked, used through its address and paired by a code;
  `disable`, which left the configuration as it had been; `enable`; `restore`, with
  the records in the catalog; a restart of Redis under the older relay; the new
  release and `enable` again; and `t3 connect unlink`, `suspend`, `remove` and
  `disable`.
- **The update of a host that runs T3 Connect**, from the release from `4642aa7a`
  to the one from `634a94ff`, with their published files: `backup`,
  `install-release.sh`, three restarts, `enable`, which added
  what the recovery needs, a restart of Redis and the relay together, after which
  a linked machine answered within 3 seconds, and `restore`. The demo's own check
  and `t3-connect-check.sh` passed after each step.
- **The update after that**, from the published release from `634a94ff` to a build of
  `398ad790`, with a machine linked before it, on the older release's exit node.
  Untouched, it was online 7 seconds after the install began; the passkey signed in
  and an app paired. `enable` changed nothing, and keys, tenant files and
  `relay.toml` stayed as they were. After Redis and the relay restarted together it
  was back within 17 seconds, and within 14 after `restore`. Both checks passed after
  each step. Repeat it with the published files.
- **Stand-ins** took the place of `aws`, `certbot`, `systemctl`, the release's
  download and [CloudFront](../../docs/public-services.md#behind-cloudfront), which
  follows AWS's documentation.
- **An older release.** One from `dca96504` runs the demo, but not steps 3 to 5.
- **The group index.** The new relay served the old exit nodes, and then the new
  ones, without the
  [index step](../../docs/exit-fleets.md#upgrade-an-existing-namespace): a catalog
  this small is searched instead. An earlier build, `512d510f`, also went back
  after the index had been built.
- **The template** passes `cfn-lint` 1.64.0.

Still open: the certificate's first renewal, the way back on the host, and
[everything a person does](../../docs/t3-connect-acceptance.md).
