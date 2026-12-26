# The CloudFront trial

Exact steps for one session on the operator machine. The trial asks AWS three
things that its pages do not say, and [the front for all shards](../deploy/aws/front/README.md)
rests on them. Nothing here has run on AWS yet.

| Question | Step | If the answer is no |
| --- | --- | --- |
| Do WebSockets pass through CloudFront's multi-tenant distributions? | 4 | This front cannot be used. Customers use a shard's own domain. |
| Does CloudFront show a shard its client certificate? | 4 | Shards need another way to know CloudFront, such as a secret header. |
| How long until a customer who moved is answered by the new shard? | 5 | It is the length of a move's stop. Many minutes would mean moving at night. |

## Limits

- **Price: about 2 cents an hour, 15 cents at most, and never over $1.** Two `t4g.nano`
  servers, each with a small disk and a public address. The distribution, its one
  customer, the certificates and the DNS records cost nothing for so little.
- **Region:** `us-east-1`, in the account that has the zone `agentuplink.dev`.
- **Names, which nothing else uses:** `front-trial.agentuplink.dev`,
  `andy.front-trial.agentuplink.dev` and every name below it, and
  `origin.one` and `origin.two` below `shards-trial.agentuplink.dev`.
- **Not touched:** the demo, `t3.agentuplink.dev`, their stacks and certificates.
- **Let's Encrypt:** each server opens an account of its own there, accepts the terms
  for its one name and closes the account once it has the certificate. **That is two
  accounts, both without an email address.** Never add one.
- **Timer:** each server ends and is removed six hours after it starts, whoever forgets it.
  The timer removes the servers and their disks alone. Step 6 removes everything else.
- **Stop and run step 6** when any step fails twice, when a line says that a server
  would not go away by itself, or three hours after step 2. Do not repair on AWS by hand.

## Steps

In a clean checkout of `claude/any-relays`, at a commit that is on GitHub, with the AWS CLI
signed in. Each step prints `ok` or `FAIL` and ends with an error when it failed. Allow an hour for all.

```sh
cd deploy/aws/front

# 1. Reads only.  Nothing may have these names yet.
sh trial.sh ready

# 2. Two servers and the front.  5 to 15 minutes.
sh trial.sh start --accept-lets-encrypt-terms

# 3. One customer.  Its time is how long a new customer waits.
sh trial.sh first

# 4. The first two questions.  About 2 minutes.
sh trial.sh second

# 5. The third one, to the other shard and back.  2 to 60 minutes.
sh trial.sh switch

# 6. Always, also after a failure.  10 to 20 minutes.
sh trial.sh end
sh trial.sh gone
```

If step 4 cannot reach a name in the first minutes, wait five and run it once more: the servers
get their certificates two to five minutes after they start, and DNS keeps an answer for up to five.
The timer's time is in a server's console output (`aws ec2 get-console-output --latest`),
where `trial: certificate account closed` shows too.

## Gone at the end

`gone` asks AWS for each of these and fails if one is left or if AWS refuses to answer:

- the three stacks, both servers and their disks
- the distribution, its customer and the connection group
- every certificate for the trial's names, and the client certificate that step 2 imported
- every DNS record that contains `front-trial.` or `shards-trial.`, ACM's proofs included

`end` finds the client certificate by the address that step 2 noted, because the live
relay has one with the same tag. The notes are in `~/.agentuplink-front-trial`, with no
key in them. `gone` moves them aside once nothing is left.

## Report

- the output of steps 3, 4 and 5 as it is, but no account number
- step 5's numbers both ways: the command, the first new answer, the last old one, and
  whether a WebSocket from before the move stayed open
- when step 2 began, when step 6 ended, and the last line of `gone`

Step 5 measures from one place. CloudFront's locations change one by one, so a time
from here is not yet a time for everybody.
