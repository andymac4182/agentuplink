# Deploying Agent Uplink

This page is the one place to start for a deployment on Fly.io or AWS. It
covers which code a deployment runs and how to prove it, the command
sequence for each platform, certificates, and what is not yet proven. The
platform detail stays in [deploy-fly.md](deploy-fly.md),
[deploy/aws/README.md](../deploy/aws/README.md), [cluster.md](cluster.md)
and [operator.md](operator.md).

Status on 26 December 2026: everything here passed against stand-ins and
local containers. One Fly deploy was attempted and rolled back; nothing has
run against AWS. "What is not proven" lists exactly what that leaves.

## Which code is running

Every deploy path builds from one stated commit that is on `origin/main`,
and the relay carries that commit and reports it:

| Where | What it says |
| --- | --- |
| `tunnel-relay --version` | `tunnel-relay 0.1.0 commit=<40 hex>` |
| First line `serve` logs | `tunnel-relay 0.1.0 commit=<40 hex> starting` |
| `GET /version` on the consumer listener | `{"name":"tunnel-relay","version":"0.1.0","commit":"<40 hex>"}` |
| Metrics | `tunnel_relay_build_info{version,commit} 1` |
| Image label | `org.opencontainers.image.revision` |

The commit has three shapes, so a build that was not made by a deploy path
cannot pass for one:

- 40 hex characters: a deploy path stated it. The release workflow, the Fly
  Dockerfile and `deploy/docker/Dockerfile.source` do.
- `<commit>-local`: built from a checkout with no stated commit. It may hold
  uncommitted changes.
- `unknown`: built with no git history and no stated commit.

Check a deployment against `origin/main`:

```bash
deploy/check-deployment.py --url https://relay.example.com
```

It exits 0 when the relay runs the tip of `origin/main` and its certificate
is valid, 1 on drift, and 2 when the check could not be made. Drift is named:
how many commits behind, ahead of what is pushed, diverged, a `-local` or
`unknown` build, a relay built before commit reporting (it answers 404), or
an expired certificate. `--expect REF` compares with another ref, `--cacert`
names a private CA, and `--binary`, `--image` and `--metrics-url` check a
file, an image or a metrics endpoint the same way.

Alerts `AgentUplinkRelayBuildsDiffer` and `AgentUplinkRelayBuildUnidentified`
in `deploy/monitoring/alerts.yml` report relays of one deployment on
different commits for 30 minutes, and a relay with no stated commit.

## Certificates

A relay keeps running when a certificate it serves expires. It stays up and
ready while every new client refuses the handshake, so nothing else notices.
The Fly demo certificate expired this way on 24 December 2026.

The relay now reads the end date of the device, consumer and peer
certificates it serves and reports them:

- `tunnel_relay_certificate_not_after_seconds{certificate}`, with
  `certificate` one of `device_server`, `consumer_server` and `peer`.
- At start, one line per certificate. Within 14 days of the end it is a
  `WARNING` line, and past the end an `ERROR` line.
- Alerts `AgentUplinkCertificateExpiresSoon` (14 days, warning) and
  `AgentUplinkCertificateExpiryImminent` (3 days, critical).
- `deploy/check-deployment.py`, `deploy/fly/deploy.sh preflight` and
  `deploy/aws/cluster.py preflight` refuse an expired certificate.

The relay reads certificates once, at start. To renew, install the new chain
and key at the configured paths (on Fly, set the two secrets) and restart
the relay. On Fly the steps are [deploy-fly.md](deploy-fly.md) section
6.5.2, and a daily workflow (`.github/workflows/cert-expiry.yml`) reads the
certificate each public listener presents from outside. Renewal itself is
still a manual step on both platforms; row DEP-07 in [tasks.md](tasks.md)
tracks automating it. The metric and the alerts need a Prometheus that
scrapes the relay, which neither platform profile sets up yet (DEP-06).
Until then the start-up lines, the preflight checks and that daily workflow
are the warnings.

Whether the hosted demo relays answer at all is asked from outside every 15
minutes by `.github/workflows/demo-alive.yml`: `GET /readyz` on each, with no
credential. A failed run mails the person GitHub has on record for the
schedule. It proves that a relay serves and can use its Redis, not that a
request reaches a connected machine.

To ask a relay whether it would start with the credentials on a host, run
`tunnel-relay check-credentials --config PATH` with the version you are
about to install. It loads the serving certificates and keys as `serve`
does and exits 1 naming each one it refuses, with the algorithm it found.
Run it before every upgrade ([operator.md](operator.md), "Upgrade").

## Fly.io

Today's Fly profile is one relay and one Redis in one region. It is a
single point of failure by design and is not the tier-1 shape (DEP-03).

First deployment of a new app (certificates, secrets, activation and
provisioning before any relay serves) is
[deploy-fly.md](deploy-fly.md) sections 2 to 6.2. After that, every deploy
is:

```bash
deploy/fly/deploy.sh preflight
```

```bash
deploy/fly/deploy.sh deploy --yes
```

```bash
deploy/fly/deploy.sh check
```

`preflight` changes nothing. It checks the tools, that the commit is on
`origin/main`, the Fly sign-in, that exactly one machine is started with
passing checks, the eight secret names, the Redis app, and the live relay's
version and certificate. It reports every problem in one pass, each with
what to do. Add `--cacert PATH` when the consumer certificate is issued by
your own CA, and `--commit REF` to deploy something other than the tip.

`preflight` also reads the key algorithm of the certificate the live relay
presents. Current `main` starts only with ML-DSA-65 certificates and keys, and
a deploy keeps the secrets, so a relay whose certificates are RSA or ECDSA is
refused before anything changes. The Fly demo is in that state today: its
certificates are RSA, and a deploy on 26 December 2026 left it without a relay
for about eight minutes until the rollback (DEP-11).

`deploy` then tries the live credentials with the new image before it
releases anything: it runs the image once beside the serving relay, with the
app's own secrets, as `tunnel-relay check-credentials`, reads the result and
destroys that machine. If the new relay would refuse a certificate, the
deploy stops there with the certificate, the algorithm found and the one
required, and the serving relay is never touched.

`deploy` builds the image from `git archive` of the commit, so uncommitted
and untracked files cannot reach it, labels it `main-<first 12 of commit>`,
releases it, waits for the machine's checks, and then asks the live relay
which commit it runs. If the answer is not the commit it deployed, it rolls
back to the image that ran before, starts the machine, waits for its checks
and exits 1.

A deploy restarts the one relay. Device sessions end and devices reconnect
by themselves. In the local proof the relay drained and exited in under a
second; Fly kills it at 60 seconds.

Rollback returns the machine to an image that was already released:

```bash
deploy/fly/deploy.sh rollback --image registry.fly.io/agentuplink-relay:main-<12 hex> --yes
```

`preflight` and `deploy` print the current image as the rollback target
before anything changes. Afterwards, confirm what runs with
`deploy/fly/deploy.sh check --commit <the commit of that image>`. An image
built before commit reporting answers 404 for `/version` and cannot be
confirmed that way; today's live image is one of those.

## AWS

There are three AWS paths. Use the third for production.

| Path | What it is |
| --- | --- |
| `deploy/aws/http-proxy.yaml` | One-instance HTTP demo. A host outage is a full outage. |
| `deploy/aws/t3-connect.yaml` | T3 Connect behind CloudFront on one instance. |
| `deploy/aws/cluster.yaml` | Three relays in three zones, one authority, one Redis. |

### AWS: the existing demo

The live demo is the one-instance stack. Redeploy it by replacing the relay
on the host, never by updating its stack: the stack's image parameter may
resolve to a newer image and replace the host with its catalog.

```bash
deploy/aws/demo-redeploy.py
```

This changes nothing. It checks the AWS sign-in first and says what to run
if there is none, checks that the commit is on `origin/main` and has a
release, verifies the release by digest and build attestation, and checks
that Systems Manager reaches the host. It then prints the commands to run,
with the release pinned: the backup, install and three restarts on the
host, the two checks from your machine (`agentuplink-check` and
`deploy/check-deployment.py`), and the restore command if either fails. It
needs a release built from the commit, which the release workflow publishes
only after `main`'s checks pass. It adds no AWS resource and no cost.

To add T3 Connect to the demo, follow
[deploy/aws/t3-connect.md](../deploy/aws/t3-connect.md), which uses the same
script for its release step and says what it adds and costs.

### The cluster and why it has this shape

`cluster.yaml` creates three relay instances, one per zone, behind an
internet-facing Network Load Balancer. It also creates one membership
authority, one Redis, a private DNS zone, and one state volume per host.
Each host's role can read only its own parameters under
`/agentuplink/<stack>/<node>/` in Systems Manager. No key, token or Redis
credential is in the template.

- **Fixed EC2 hosts, not containers or an auto-scaling group.** The set of
  relays is an inventory the authority signs ([cluster.md](cluster.md)).
  Each relay needs a stable peer address, a stable identity and a state
  file that must survive restarts. Fixed instances with their own network
  interface and volume meet that directly.
- **Layer-4 load balancer.** The relay ends consumer TLS and device mutual
  TLS itself, so a load balancer that ends TLS would break both.
- **One Redis you run, with TLS and an append-only file on its own
  volume.** This is the profile the cluster tests use. It is a single point
  of failure for new sessions; recovery is restart and the documented
  cluster recovery (DEP-08).
- **Deploys stop every relay, they are not rolling.** Relays of one cluster
  must run one version against one Redis namespace
  ([operator.md](operator.md), "Upgrade"). So a deploy drains the load
  balancer, stops all three relays, switches every host and starts them
  together. Clients are disconnected for that window and reconnect by
  themselves (DEP-02).

Alternatives, for a decision:

| Alternative | Why it was not the default |
| --- | --- |
| ECS or EKS | Needs stable per-relay identity, address and state on top of the scheduler. More moving parts for a fixed set of three. |
| ElastiCache for Valkey, single node | Documented as a possible Redis profile but never tested here. It removes the Redis host you patch. A managed failover still means cluster recovery. |
| Rolling deploys | Need version negotiation between relays, which does not exist yet. |
| Two relays | Loses a zone of margin; three matches the approved inventory example. |

Rough cost in us-east-1 at on-demand prices, before data transfer: three
`c7g.large` relays about $160 a month, one `m7g.large` Redis about $60, one
`t4g.small` authority about $12, the load balancer about $16 plus usage,
and volumes under $10. That is roughly $260 a month. The private subnets
need an outbound HTTPS route, usually a NAT gateway you may already pay for
(about $33 a month each, plus traffic). Check these against current AWS
pricing before approving.

### AWS: first deployment

You need the AWS CLI signed in, the GitHub CLI signed in, a VPC with three
public and three private subnets in three zones, and a release built from
the commit (the release workflow publishes one for each commit on `main`).

1. Create the hosts. This is the step that starts costing money.

   ```bash
   aws cloudformation deploy --stack-name agentuplink-prod --template-file deploy/aws/cluster.yaml --capabilities CAPABILITY_IAM --parameter-overrides VpcId=vpc-... LoadBalancerSubnetA=subnet-... LoadBalancerSubnetB=subnet-... LoadBalancerSubnetC=subnet-... HostSubnetA=subnet-... HostSubnetB=subnet-... HostSubnetC=subnet-...
   ```

2. Prepare the hosts and put the release on them. Nothing is started.

   ```bash
   deploy/aws/cluster.py setup --stack agentuplink-prod --yes
   ```

   On each relay and the authority this creates the `agentuplink` account,
   formats the state volume only if it is empty and mounts it at
   `/var/lib/agentuplink`, writes and enables the service unit, and installs
   the verified release under `/opt/agentuplink/releases/<commit>/`.

3. Set up Redis on the Redis host with TLS, a password and an append-only
   file on its data volume, as [redis-tls.md](redis-tls.md) and
   [cluster.md](cluster.md) describe. This step has no script yet (DEP-09).

4. Write each host's configuration and credentials under
   `/etc/agentuplink/`: `relay.toml` from `examples/m7-cluster-relay.toml`
   on each relay and `authority.toml` from `examples/authority/` on the
   authority, with certificates that name the hosts in the private zone
   (`relay-a`, `relay-b`, `relay-c`, `authority`, `redis`). Keep
   `membership_version_state_path` under `/var/lib/agentuplink/`. Put
   secrets in the host's own Parameter Store path, never in the stack.
   Then, once per relay, run `tunnel-relay initialize` and the catalog
   activation and provisioning of [operator.md](operator.md) section 3 with
   `/opt/agentuplink/current/tunnel-relay`. This step is manual (DEP-09).

5. Check, then start the cluster.

   ```bash
   deploy/aws/cluster.py preflight --stack agentuplink-prod
   ```

   ```bash
   deploy/aws/cluster.py deploy --stack agentuplink-prod --yes
   ```

   `preflight` names the host and the fix for each problem: a host Systems
   Manager cannot reach, a missing unit, a configuration the relay refuses,
   a missing or expired certificate, a missing membership state file, a
   commit with no release, or a release that fails its digest or build
   attestation.

### AWS: every later deploy

```bash
deploy/aws/cluster.py deploy --stack agentuplink-prod --yes
```

```bash
deploy/aws/cluster.py status --stack agentuplink-prod
```

`deploy` verifies the release by digest and build attestation, installs it
beside the running one on every host, and checks the installed relay
reports the commit before anything stops. It then takes the relays out of
the load balancer, waits for the drain, stops the relays and the authority,
switches each host's `current` link, starts them, waits for each relay to
answer ready with the deployed commit, and registers them again. `status`
exits 1 when the relays run different releases or differ from
`origin/main`.

The window in which clients cannot connect is the drain (60 seconds by
default), the stop (bounded at 45 seconds; under a second in the local
single-relay proof), and the start until the load balancer finds each relay
healthy. The cluster start time has not been measured on AWS.

If a step fails after the relays were stopped, the tool says the service is
down, prints the host's own account of the failure, and gives the two ways
out: run the deploy again, or roll back.

Rollback is the same steps to a commit you name. `status` shows each host's
previous release, and a host that still has it downloads nothing:

```bash
deploy/aws/cluster.py rollback --stack agentuplink-prod --commit <commit> --yes
```

## What is not proven

Proven locally: the relay's reporting, the drift check, both deploy tools
against stand-ins for `fly`, `aws` and `gh`, the alert rules under
`promtool`, and the Fly images in containers. The container proof covers a
real echo, revocation, an orderly stop, a Redis restart, and these failures:
a bound port, a wrong Redis password, an unreachable Redis, a malformed and
a missing secret, and an expired certificate.

Not proven, because it needs a live deployment:

- A successful `deploy/fly/deploy.sh deploy` against Fly. One attempt built,
  released and rolled back (DEP-11); no relay with current code has served there.
- Anything in `deploy/aws/cluster.yaml` and `cluster.py` against AWS. The
  template passes `cfn-lint` only. In particular the load balancer's HTTPS
  health check against the relay's TLS 1.3 consumer listener is untested;
  `ReadinessProtocol=TCP` is the fallback.
- The length of the AWS deploy window.

Known gaps are rows DEP-01 to DEP-14 in [tasks.md](tasks.md).
