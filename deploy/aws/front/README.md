# One front for every shard, on AWS

CloudFront in front of [shards](../../../docs/shards.md), so that a customer's
name says nothing about the shard and stays when they move to another one.
Nothing here has run on AWS yet. [The trial](#the-trial) is what to do first.

```text
andy.t3.example.com ──────> CloudFront: andy is on syd1 ──> origin.syd1.shards.example.com
mac.andy.t3.example.com ─┘
```

| File | What it makes |
| --- | --- |
| [`front.yaml`](front.yaml) | One multi-tenant distribution, the template for all customers, and one connection group, where all their names lead. Once. |
| [`customer.yaml`](customer.yaml) | One customer: a distribution tenant with the shard as its parameter, a certificate and two DNS records. |
| [`trial.yaml`](trial.yaml), [`trial.py`](trial.py) | Two stand-in shards for a few hours, and what asks them. |

What AWS [allows](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/cloudfront-limits.html)
in one account, read on 26 December 2026: 1,000,000 distribution tenants, with
100 names and 5 parameters each. What it
[costs](https://aws.amazon.com/cloudfront/pricing/pay-as-you-go/): 10 tenants for
nothing, $20 a month for up to 200, and $0.10 a month for each one above that,
beside requests and traffic.

## Certificates

A certificate for `*.t3.example.com` covers `andy.t3.example.com` and not
`mac.andy.t3.example.com`. So each customer has one for `andy.t3.example.com` and
`*.andy.t3.example.com`:

- **Free, and renewed by ACM** for as long as its validation record exists. Both
  names share one record, which `customer.yaml` makes.
- **A new customer waits for it.** ACM says "several minutes" to validate, and
  the tenant is made after it. The trial measures it. Make the stack when the
  customer signs up, not when they first connect.
- **An account gets 2,500 of them** until AWS raises
  [the limit](https://docs.aws.amazon.com/acm/latest/userguide/acm-limits.html),
  and 5,000 a year. CloudFront's own certificates do not count there, but they
  cover no wildcard.
- **A shard needs none of them.** CloudFront wants the origin's certificate to be
  for the origin's name or for the forwarded `Host`. The shard's certificate for
  `*.syd1.shards.example.com` is for the first, and a customer who moves brings
  nothing along.

A customer whose machines have names of the older form, `mac--andy.t3.example.com`,
needs each of them as a name of its own, up to 100. A wildcard above them belongs to
one distribution, so it cannot lead different customers to different shards.

## The trial

AWS's pages do not say three things that all of this rests on. The trial asks:

| Question | If the answer is no |
| --- | --- |
| Do WebSockets pass through a multi-tenant distribution? | This front cannot be used. Customers use a shard's own domain. |
| Does it show the shard its client certificate? | The shards need another way to know CloudFront, such as a secret header. |
| How long until a customer who moved is answered by the new shard everywhere? | It is the length of a move's stop. Many minutes would mean moving at night. |

It uses names that nothing else uses, touches neither the demo nor
`t3.agentuplink.dev`, and holds nobody's data. **It costs under $1**: two `t4g.nano`
hosts with a disk and a public address are about $0.02 an hour together, and they end
themselves after 12 hours. The distribution, one tenant, the certificates and the
DNS records cost nothing for so little.

Whoever runs it accepts the terms of Let's Encrypt for two names, with the parameter
`LetsEncryptTerms`. On the operator machine, in a checkout of `main`:

```sh
export AWS_REGION=us-east-1
ZONE=...                                  # the hosted zone of agentuplink.dev
PUBLIC=front-trial.agentuplink.dev
SHARDS=shards-trial.agentuplink.dev
output() { aws cloudformation describe-stacks --stack-name "$1" \
  --query "Stacks[0].Outputs[?OutputKey=='$2'].OutputValue" --output text; }
deploy() { stack=$1; file=$2; shift 2; aws cloudformation deploy --stack-name "$stack" \
  --template-file "deploy/aws/front/$file" --parameter-overrides "HostedZoneId=$ZONE" "$@"; }

# 1. A client key for the trial alone.  Prints the two values used below.
sh deploy/aws/t3-origin.sh
ORIGIN_CLIENT_ARN=...  T3_ORIGIN_CA=...

# 2. Two stand-in shards.  About five minutes until they have certificates.
VPC=$(aws ec2 describe-vpcs --filters Name=is-default,Values=true \
  --query 'Vpcs[0].VpcId' --output text)
SUBNET=$(aws ec2 describe-subnets --filters "Name=vpc-id,Values=$VPC" \
  Name=default-for-az,Values=true --query 'Subnets[0].SubnetId' --output text)
LIST=$(aws ec2 describe-managed-prefix-lists --filters \
  Name=prefix-list-name,Values=com.amazonaws.global.cloudfront.origin-facing \
  --query 'PrefixLists[0].PrefixListId' --output text)
deploy front-trial-shards trial.yaml "VpcId=$VPC" "SubnetId=$SUBNET" \
  "ShardDomain=$SHARDS" "CloudFrontPrefixListId=$LIST" "OriginClientCa=$T3_ORIGIN_CA" \
  "SourceCommit=$(git rev-parse HEAD)" \
  "SourceSha256=$(openssl dgst -sha256 -r deploy/aws/front/trial.py | cut -d' ' -f1)" \
  LetsEncryptTerms=accepted

# 3. The front, and a customer on the first shard.  Note how long the second takes.
deploy front-trial front.yaml "PublicDomain=$PUBLIC" "ShardDomain=$SHARDS" \
  "OriginClientCertificateArn=$ORIGIN_CLIENT_ARN"
customer() { deploy front-trial-andy customer.yaml "Host=andy.$PUBLIC" "Shard=$1" \
  "DistributionId=$(output front-trial DistributionId)" \
  "ConnectionGroupId=$(output front-trial ConnectionGroupId)" \
  "RoutingEndpoint=$(output front-trial RoutingEndpoint)"; }
time customer one

# 4. The first two questions, for a customer's name and a machine's.
python3 deploy/aws/front/trial.py ask "andy.$PUBLIC" "mac.andy.$PUBLIC"

# 5. The third one, both ways.
tenant=$(output front-trial-andy TenantId)
move() { python3 deploy/aws/front/trial.py switch "mac.andy.$PUBLIC" --to "$1" -- \
  sh -c 'aws cloudfront update-distribution-tenant --id "$1" --parameters "Name=shard,Value=$2" \
    --if-match "$(aws cloudfront get-distribution-tenant --identifier "$1" --query ETag --output text)"' \
  move "$tenant" "$1"; }
move two
move one
```

`switch` measures from one place. Run it from a second one as well, such as a phone's
connection, because each of CloudFront's locations changes by itself.

Afterwards, the same day:

```sh
for stack in front-trial-andy front-trial front-trial-shards; do
  aws cloudformation delete-stack --stack-name "$stack"
  aws cloudformation wait stack-delete-complete --stack-name "$stack"
done
aws acm delete-certificate --certificate-arn "$ORIGIN_CLIENT_ARN"
```

ACM's validation records stay in the zone; delete the two below `front-trial`.

## The front itself

After the trial, with real shards as in
[Set up a shard](../../../docs/shards.md#set-up-a-shard):

1. `front.yaml`, once, as in the trial.
2. For each shard, `customer.yaml` with `Host` set to the shard's `relay_name`.
   Its machines connect there, whoever they belong to. A shard adds one record of its
   own, `origin.syd1.shards.example.com`, for CloudFront.
3. For each customer, `customer.yaml` with their address and their shard.

One stack for each customer is meant for the first hundreds: an account has 2,000
stacks. Beyond that, make the same four things with the API. Keep the parameter's
name, and nothing else changes.

A move changes `Shard` and nothing else. See
[Move a customer](../../../docs/shards.md#move-a-customer).

## What the front knows

CloudFront's parameter is a copy. The record of who is on which shard is
[what the shards say](../../../docs/shards.md#who-is-where). To compare the two:

```sh
for id in $(aws cloudfront list-distribution-tenants \
    --query 'DistributionTenantList[].Id' --output text); do
  aws cloudfront get-distribution-tenant --identifier "$id" --output text --query \
    'DistributionTenant.[Domains[0].Domain, Parameters[?Name==`shard`]|[0].Value]'
done | sed 's/\.[^[:space:]]*//' | grep -v '^relay[[:space:]]' > front.txt
python3 scripts/shards.py check shards --front front.txt
```

## What was tested

- `trial.py` against itself, with a TCP switch in CloudFront's place:
  `python3 -m unittest test_trial` in this directory.
- The templates pass `cfn-lint` 1.64.0.
- Two shards of real relays behind a stand-in front, with a customer who moves
  between them: `crates/tunnel-relay/tests/public/shards.rs`.

Nothing on AWS.
