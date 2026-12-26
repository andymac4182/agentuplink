# One front for every shard, on AWS

CloudFront in front of [shards](../../../docs/shards.md), so that a customer's
name says nothing about the shard and stays when they move to another one.
[The first trial](../../../docs/cloudfront-saas-trial.md#the-first-trial) got only 502, and nobody has
run it again since its fault was changed. **It has to pass before this front is used.**

```text
andy.t3.example.com ──────> CloudFront: andy is on syd1 ──> origin.syd1.shards.example.com
mac.andy.t3.example.com ─┘
```

| File | What it makes |
| --- | --- |
| [`front.yaml`](front.yaml) | One multi-tenant distribution, the template for all customers, with its function, and one connection group, where all their names lead. Once. |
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
  names share one record, which `customer.yaml` makes once.
- **A new customer waits for it.** ACM says "several minutes" to validate, and
  the tenant is made after it. One took 350 seconds in all. Make the stack when the
  customer signs up, not when they first connect.
- **An account gets 2,500 of them** until AWS raises
  [the limit](https://docs.aws.amazon.com/acm/latest/userguide/acm-limits.html),
  and 5,000 a year. CloudFront's own certificates do not count there, but they
  cover no wildcard.
- **A shard needs none of them.** CloudFront would ask it for a certificate for the
  forwarded `Host`. The function in `front.yaml` has it ask for the shard's own name
  instead, so the shard's certificate for `*.syd1.shards.example.com` is enough and
  a customer who moves brings nothing along. The name `origin.syd1.shards.example.com`
  may have 64 characters. The function runs for every request, at
  $0.10 for a million.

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

[Its steps](../../../docs/cloudfront-saas-trial.md) are one script, `trial.sh`. It costs well
under $1, touches neither the demo nor `t3.agentuplink.dev`, and removes everything at the end.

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

On AWS, only the first trial, which failed.
