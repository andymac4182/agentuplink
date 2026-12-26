# The CloudFront trial

Exact steps for one session on the operator machine. The trial asks AWS three
things that its pages do not say, and [the front for all shards](../deploy/aws/front/README.md)
rests on them.

**The first trial, on 26 December 2026, answered none of them.** Step 4 got 502 for
every request, twice, so everything was removed. It cost about 1 cent. [What was wrong](#the-first-trial) is
changed here, and nobody has run the new steps. **A second trial needs a new yes.**

| Question | Step | If the answer is no |
| --- | --- | --- |
| Do WebSockets pass through CloudFront's multi-tenant distributions? | 5 | This front cannot be used. Customers use a shard's own domain. |
| Does CloudFront show a shard its client certificate? | 5 | Shards need another way to know CloudFront, such as a secret header. |
| How long until a customer who moved is answered by the new shard? | 6 | It is the length of a move's stop. Many minutes would mean moving at night. |

## Limits

- **Price: about 2 cents an hour, 15 cents at most, and never over $1.** Two `t4g.nano`
  servers, each with a small disk and a public address. The distribution, its one
  customer, the certificates and the DNS records cost nothing for so little. The function on
  the distribution is $0.10 for a million requests, and the trial sends a few thousand.
- **Region:** `us-east-1`, in the account that has the zone `agentuplink.dev`.
- **Names, which nothing else uses:** `front-trial.agentuplink.dev`,
  `andy.front-trial.agentuplink.dev` and every name below it, and
  `origin.one` and `origin.two` below `shards-trial.agentuplink.dev`.
- **Not touched:** the demo, `t3.agentuplink.dev`, their stacks and certificates.
- **Let's Encrypt:** each server opens an account of its own there, accepts the terms
  for its one name and closes the account once it has the certificate. **That is two
  accounts, both without an email address.** Never add one.
- **Timer:** each server ends and is removed six hours after it starts, whoever forgets it.
  The timer removes the servers and their disks alone. Step 7 removes everything else.
- **Stop and run step 7** when any step fails twice, when a line says that a server
  would not go away by itself, or three hours after step 2. Do not repair on AWS by hand.

## Steps

In a clean checkout of `claude/any-relays`, at a commit that is on GitHub, with the AWS CLI
signed in. Each step prints `ok` or `FAIL` and ends with an error when it failed. Allow an hour for all.

```sh
cd deploy/aws/front

# 1. Reads only.  Nothing may have these names yet, and this machine's OpenSSL
#    and Python must be able to do the later steps.
sh trial.sh ready

# 2. Two servers and the front.  5 to 15 minutes.
sh trial.sh start --accept-lets-encrypt-terms

# 3. Each server by itself, from this machine, with no CloudFront.  Up to 10
#    minutes, because the servers get their certificates first.
sh trial.sh origins

# 4. One customer.  Its time is how long a new customer waits.
sh trial.sh first

# 5. The first two questions.  About 5 minutes.
sh trial.sh second

# 6. The third one, to the other shard and back.  2 to 60 minutes.
sh trial.sh switch

# 7. Always, also after a failure.  10 to 20 minutes.
sh trial.sh end
sh trial.sh gone
```

- **Step 3 fails:** the fault is in the servers or their certificates, and CloudFront has
  not been asked. Step 4 does not run before step 3 has passed.
- **Step 5 fails:** it prints CloudFront's own error and headers, then what each server saw:
  the names it was asked for and why a handshake failed. A server that was asked for nothing
  was not reached. `sh trial.sh logs` prints that again.
- **An answer with `FunctionExecutionError`:** the function in `front.yaml` failed. That is
  one more case for `without-host`, below.
- **Step 5 gets 502 although step 3 passed:** CloudFront did not take the shard's name from the
  function. Run `sh trial.sh second without-host` once. It needs no function, because the
  shard is then told its own name, and it still answers the first two questions. Then go on with
  step 6. The relays cannot work that way yet: they need the customer's name.
- **Step 5 cannot find a name:** wait five minutes and run it once more. DNS keeps an answer
  for up to five.

Step 2 lets this machine's own address reach the servers, beside CloudFront's. The timer's time is in a server's console output (`aws ec2 get-console-output --latest`),
where `trial: certificate account closed` shows too.

## Gone at the end

`gone` asks AWS for each of these and fails if one is left or if AWS refuses to answer:

- the three stacks, both servers and their disks
- the distribution, its customer and the connection group
- every certificate for the trial's names, and the client certificate that step 2 imported
- every DNS record that contains `front-trial.` or `shards-trial.`, ACM's proofs included

`end` finds the client certificate by the name in it, `front-trial-client.invalid`, which
nothing else has. It also finds one whose making was never answered. The servers go first,
because they cost, and one thing that stays does not keep the rest. `end` may be run again.

The notes are in `~/.agentuplink-front-trial`, with no key in them, and **the servers' whole
consoles are kept there** by steps 5, 6 and 7. `gone` moves the directory aside once nothing
is left and prints where to.

## Report

- the output of steps 3 to 6 as it is, but no account number
- the `.log` files of the servers, from the directory that `gone` names
- step 6's numbers both ways: the command, the first new answer, the last old one, and
  whether a WebSocket from before the move stayed open
- when step 2 began, when step 7 ended, and the last line of `gone`

Step 6 measures from one place. CloudFront's locations change one by one, so a time
from here is not yet a time for everybody.

## The first trial

CloudFront passes the customer's `Host` on, because the relay needs it. AWS's page on
[origin settings](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/DownloadDistValuesOrigin.html)
says what that asks of the origin: it "must respond with a certificate that matches the
viewer host header", and the answer is 502 where no name matches. The stand-ins had a
certificate for `origin.one.shards-trial.agentuplink.dev` alone, and were asked as
`andy.front-trial.agentuplink.dev`. Other pages of AWS say that the origin's own name is
enough, and the front was built on those. The live T3 Connect distribution never showed
the difference: its wildcard certificate covers both names.

| Asked | Found |
| --- | --- |
| The name CloudFront asks for (SNI) | The forwarded `Host`, unless a function [sets another](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/helper-functions-origin-modification.html) |
| Does the certificate cover it? | No |
| Can asking for a client certificate end the handshake? | Not by itself. The stand-in took one over TLS 1.2 here, and the live relay asks CloudFront for one too. |
| TLS versions | 1.2 on both sides, with an ECDSA certificate and ciphers that AWS [lists](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/secure-connections-supported-ciphers-cloudfront-to-origin.html) |

`front.yaml` now has a function that sets the name to ask for and the name to accept to
the shard's own, and leaves the `Host`. Customers' names stay out of the shards'
certificates, so a move still brings nothing along. **AWS does not say that this works in
a multi-tenant distribution with a parameter in the origin's name.** Step 5 is the proof.

This is the fault that AWS's pages predict and not one that a log showed: the first trial
kept no word from the servers, so a second fault can be behind it. Steps 3 and 5 would tell.

**Which name the shard sees.** The customer's, as now. The relay tells customers apart by the
`Host`, and passkeys and cookies belong to it. The alternatives are worse: certificates for
every customer on every shard, or the shard's own name as `Host` with the customer's in a
header of our own, which the relay would have to learn to believe. The second is what is left
if step 5 shows that the function is not enough.

## What else could go wrong

Gone through for the second trial. Each was tried here, against stand-ins for CloudFront
and for the AWS CLI, unless it says otherwise.

| What | Now |
| --- | --- |
| AWS's page on [tenant parameters](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/saas-specific-logic-function-code.html) writes the call for a parameter without the `cf.` that its other example has | The function takes either. Only AWS shows which is right |
| An OpenSSL or LibreSSL that makes no certificate it accepts, or a Python without public authorities, as some have on a Mac | Step 1 tries both on the machine that runs the trial, before anything costs. Not tried with OpenSSL 4 or LibreSSL here |
| A new server's own updates hold `apt`, or a download breaks off | Waits up to ten minutes, and tries again |
| The proof for a certificate comes before the DNS record | Each server waits a minute and tries four times. Step 3 waits ten minutes for it |
| A WebSocket that is silent for longer than CloudFront waits for an answer (120 s) | Step 5 keeps two silent for 150 s. AWS's [quotas](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/cloudfront-limits.html) say that ten minutes without a byte from the server end one |
| CloudFront speaks HTTP/2 to the servers, which know HTTP/1.1 alone | It does so only [when told to](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/DownloadDistValuesOrigin.html), and `front.yaml` does not |
| A call to AWS fails, or works and its answer is lost | Tried for every call of every step. `end` and `gone` then leave nothing. This found a client certificate that could have stayed |
| The servers' words are lost with them | Kept, see above |
| This machine's address changes between steps 2 and 3, as with a VPN | Step 3 fails after ten minutes and says so. Run step 7 and start again |

Two more things stopped the first trial on the way, and both are changed:

- **Step 2:** `t3-origin.sh` gave the client certificate the subject of its own issuer.
  OpenSSL 4.1 takes such a certificate for a self-signed one and refused it with error 18.
  It has a subject of its own now. OpenSSL 3.0 accepts both, and step 1 tries the new
  one with whatever the machine has.
- **Step 4:** `customer.yaml` asked for the same proof record twice, for the name and for
  its wildcard. It asks once now, as the trial then did. **A new customer took 350 seconds.**
