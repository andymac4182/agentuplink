# T3 Connect on the AWS demo

This adds [T3 Connect](../../docs/t3-connect.md) to the [demo host](README.md):
the same instance, address, relay and Redis. It is for one group of people,
at `https://home.t3.agentuplink.dev:8444`. Nothing here has run against AWS
yet; the relay, its configuration and its commands have been tested locally.

It deploys a **release built from `main`** after the pull request that added
this file was merged, never a build from a branch.

The address has a port because the phone portal has 443 on the host's one
address. It is part of every link a machine gets, so changing it later means
linking each machine again. To have 443 instead, see [Another port](#another-port)
before you start.

## Cost

Northern Virginia, in USD before tax, from AWS's pages read on 24 December 2026.

| Item | A month |
| --- | ---: |
| Instance, disk, public address | $0. The demo's own. |
| [Hosted zone](https://aws.amazon.com/route53/pricing/) | $0. The existing one, far below its 10,000 records. |
| [DNS queries](https://aws.amazon.com/route53/pricing/), $0.40 a million | under $0.10 for a few people |
| Certificate, from Let's Encrypt | $0 |
| [Traffic out](https://aws.amazon.com/ec2/pricing/on-demand/), the first 100 GB of an account free each month | $0 below that |
| CloudFormation, Systems Manager | $0 for these |
| **Added** | **about $0** |

What could add to it is traffic: every page and file a person opens on a
linked machine goes through the host. The price after the first 100 GB was not
on the page read; look it up before moving large files through it. A second
public address for port 443 is 730 hours of
[$0.005](https://aws.amazon.com/vpc/pricing/), **$3.65**.

## Before you start

- The pull request is merged, its release is published, and `main`'s checks
  passed.
- The release has the fix for exits that drop their own data connection under
  many large HTTP/2 MASQUE calls (close reason `too_many_data_frames`). `main`
  at `9d22473f` does not have it. Look for the fix in `git log` between that
  commit and the release's, and wait for a later release if it is not there.
- `agentuplink-check` passes on the operator Mac.
- An OAuth client at the provider people will sign in with. For GitHub, that
  is an OAuth app (Settings → Developer settings) with the callback
  `https://home.t3.agentuplink.dev:8444/oauth/callback`. Its owner creates it
  and its secret.
- The installed version's catalog has the current index. If it is older than
  the [group index](../../docs/exit-fleets.md#upgrade-an-existing-namespace),
  stop here and do that upgrade first, by itself.

The relay restarts three times below. Each ends the sessions of the demo's
exit nodes for a few seconds, and they reconnect by themselves.

## 1. DNS and the port, from the operator machine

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
output() { aws cloudformation describe-stacks --stack-name "$DEMO" \
  --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text; }

# Both must print nothing: the names are unused.
aws route53 list-resource-record-sets --hosted-zone-id "$(parameter HostedZoneId)" \
  --query "ResourceRecordSets[?contains(Name, 't3.agentuplink.dev')].Name" --output text
aws ec2 describe-security-group-rules --filters "Name=group-id,Values=$(resource RelaySecurityGroup)" \
  --query 'SecurityGroupRules[?FromPort==`8444`].SecurityGroupRuleId' --output text

aws cloudformation deploy --stack-name "$T3" --template-file deploy/aws/t3-connect.yaml \
  --capabilities CAPABILITY_IAM --no-execute-changeset --parameter-overrides \
  T3Domain=t3.agentuplink.dev "HostedZoneId=$(parameter HostedZoneId)" \
  "RelayIPv4=$(output RelayIPv4)" "RelaySecurityGroupId=$(resource RelaySecurityGroup)" \
  "HostRoleName=$(resource HostRole)"
```

Read the change set it names. It adds three things and changes none: a wildcard
record, one inbound rule and a policy for one TXT record. Then execute it with
the command it printed.

## 2. Backup, then the new release, on the host

Open a Session Manager session, and become root. Stage `deploy/aws/` of the
release's commit under `source/deploy/aws/` as the demo's guide says, and set
the pins from the [verified release](README.md#install-and-verify):

```sh
cd /root/agentuplink-setup
export DEMO_DOMAIN=demo.agentuplink.dev T3_DOMAIN=t3.agentuplink.dev DEMO_ZONE=...
export RELEASE_TAG=... SOURCE_SHA=... ARCHIVE_SHA256=...
cat /opt/agentuplink/source-sha           # note it: the version to go back to
free -m; df -h /                          # 100 MB and 1 GB free are enough
ss -ltn | grep -w 8444 || echo free

sh source/deploy/aws/t3-connect.sh backup   # prints the backup's directory
sh source/deploy/aws/install-release.sh
systemctl restart agentuplink-relay
systemctl restart agentuplink-device
systemctl restart agentuplink-replica
```

Run `agentuplink-check` on the Mac. **Go on only when it passes.** T3 Connect is
still off, so a failure here is the release's: go [back](#back).

Try the way back once now, while nobody depends on the new version:
`sh source/deploy/aws/t3-connect.sh restore DIR`, `agentuplink-check`, and
`install-release.sh` with the three restarts again.

## 3. Certificate, and T3 Connect on

```sh
sh source/deploy/aws/t3-connect.sh certificate
sh source/deploy/aws/t3-connect.sh enable
```

`enable` checks the new configuration before it replaces the old one, restarts
the relay and asks both parts of it for an answer. Run `agentuplink-check` again.

Then take back the host's permission to change DNS, from the operator machine:
the `deploy` command above without `--no-execute-changeset` and with
`IssueCertificate=no`.

## 4. The tenant

Put the provider's client secret in place without it reaching a command line or
Session Manager's log. Type it after the prompt:

```sh
t3=/etc/agentuplink/relay/t3
read -rs SECRET && printf '%s\n' "$SECRET" | install -m 600 -o au-relay /dev/stdin "$t3/secrets/home"; unset SECRET
```

Write `$t3/home.toml` as in [the guide](../../docs/t3-connect.md#2-a-tenant)
with `label = "home"`, `client_secret_file = "home"` and **only the people who
may sign in** under `[access]`. Then:

```sh
chown au-relay "$t3/home.toml"
cd /etc/agentuplink
runuser -u au-relay -- /opt/agentuplink/tunnel-relay t3-connect add \
  --config relay/relay.toml --tenant relay/t3/home.toml
```

It prints the callback address, which must be the one registered, and the
variables for each machine. Back up `$t3` with the same care as the backup:
without its `root-secret`, every machine has to be linked again.

## 5. The first machine

On the machine that runs T3 Code, follow
[A host](../../docs/t3-connect.md#4-a-host). Build the connector from the
release's commit. On a Mac this is its first run there; tests so far were on
Linux.

Then, with a phone and no change to T3's published app:

```sh
t3 auth pairing create
```

prints a code. In the app, add an environment and type the machine's address,
`https://t3-….t3.agentuplink.dev:8444`, and the code. The part before the domain
is the `tunnelName` in the machine's T3 Code log.

## Afterwards

- **Renew the certificate** before its 90 days are over; nothing does it by
  itself. Set `IssueCertificate=yes` in the T3 stack, run `certificate`, and set
  it to `no` again. The relay reads the new files within an hour.
- **Update** as the demo is updated. T3 Connect needs nothing of its own.
- **Watch** `free -m` and the account's data transfer for the first days. The
  host has 1 GiB of memory for everything on it. A relay with T3 Connect and
  one linked machine took 50 MB in a local check, all of it included.

## Back

| To undo | Do |
| --- | --- |
| T3 Connect | `t3-connect.sh disable`. The demo goes on; links and keys stay for the next `enable`. |
| The release too | `t3-connect.sh restore DIR`, then `agentuplink-check`. |
| The names and the port | Delete **only** the T3 stack. |

The catalog is not restored: T3 Connect adds only records of kinds that the
relay already had, under tenants of its own, and an older relay leaves them
alone. `catalog.rdb` is for a lost disk. Restoring it means
[rebinding the catalog](../../docs/operator.md) and loses every change since.

To remove T3 Connect for good, first run `t3 connect unlink` on each machine,
then `t3-connect suspend` and `remove` with `--label home`, `disable`, and delete
the stack, `/etc/agentuplink/relay/t3` and the certificate
(`certbot delete --cert-name t3.agentuplink.dev`).

## Another port

443 on its own needs a second public address on the instance, for $3.65 a
month: a secondary private address on its interface, an Elastic IP for it, the
portal bound to the first private address and T3 Connect to the second, and the
wildcard record on the new address. `Port` is then 443. It is not scripted. Do
it before linking the first machine, or not at all.
