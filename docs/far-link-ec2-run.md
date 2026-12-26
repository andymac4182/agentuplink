# Fill a 10 Gbit/s link between relays on two rented servers

This run answers what one computer could not ([long links](long-distance-links.md)):
how fast one transfer and several go between two relays when each has processors
of its own and the network is the real one, with 80 ms added. It takes two
servers for at most 2 hours. It has not been run.

| Server | Programs |
| --- | --- |
| first | The callers, Redis, the authority and the first relay |
| second | The second relay, the exit node and its service |

Both are `c7gn.4xlarge`: 16 cores, 32 GB and 50 Gbit/s. Both are in one subnet
of `us-east-1`, on demand, and in no placement group. AWS then gives one
connection at most 5 Gbit/s, and one UDP port counts as one connection. So this
also shows what several connections for each pair of relays are worth.
[The template](../deploy/aws/far-link.yaml) makes everything.

## Limits

* Two servers, 2 hours, and a stop at 5 US dollars. At the price of December
  2026, 0.9984 dollars an hour each, 2 hours are 3.99 dollars. Disks and
  public addresses add about 0.04. Traffic between private addresses of one
  zone is free. **Read the current price first**, and stop if one server
  costs more than 1.10 dollars an hour.
* Both servers shut down 115 minutes after they start, and a shutdown
  terminates them with their disks, whatever became of the session.
* No port is open to the internet. The rule set lets in only its own two
  members. Commands go through Systems Manager.
* Every key and certificate is made for the run and ends with it. Copy no
  credential to the servers: no GitHub token, no AWS key.
* The stack uses nothing of a running relay and changes nothing of one. An
  existing subnet is all it is given.

## 1. Price, then the stack

```sh
export AWS_REGION=us-east-1 STACK=agentuplink-far-link
aws pricing get-products --region us-east-1 --service-code AmazonEC2 --output json \
  --filters Type=TERM_MATCH,Field=instanceType,Value=c7gn.4xlarge \
    Type=TERM_MATCH,Field=regionCode,Value=us-east-1 \
    Type=TERM_MATCH,Field=operatingSystem,Value=Linux \
    Type=TERM_MATCH,Field=tenancy,Value=Shared \
    Type=TERM_MATCH,Field=preInstalledSw,Value=NA \
    Type=TERM_MATCH,Field=capacitystatus,Value=Used |
  jq -r '.PriceList[] | fromjson | .terms.OnDemand[].priceDimensions[] | "\(.pricePerUnit.USD) \(.unit)"'
aws cloudformation deploy --stack-name $STACK --capabilities CAPABILITY_IAM \
  --template-file deploy/aws/far-link.yaml \
  --parameter-overrides VpcId=VPC PublicSubnetId=SUBNET
aws cloudformation describe-stacks --stack-name $STACK --query 'Stacks[0].Outputs' --output table
aws ec2 describe-instances --filters Name=tag:aws:cloudformation:stack-name,Values=$STACK \
  --query 'Reservations[].Instances[].[InstanceId,NetworkInterfaces[0].PrivateIpAddresses[].PrivateIpAddress,BlockDeviceMappings[].Ebs.VolumeId]'
```

The account needs 32 free vCPUs in its quota for standard instances. Note the
time, both instance IDs, both disks and all four addresses: each server has its
own (`FIRST`, `SECOND`) and one for its relay (`FIRST_RELAY`, `SECOND_RELAY`).
Check the rule set and, on **each** server, the timer:

```sh
aws ec2 describe-security-groups --query 'SecurityGroups[].IpPermissions' \
  --filters Name=tag:aws:cloudformation:stack-name,Values=$STACK
aws ssm start-session --target INSTANCE
test -f /run/agentuplink-shutdown-scheduled && shutdown --show; nproc; uname -m
```

Pass: one rule that names the group itself and no address range, a shutdown
within 115 minutes, 16 cores, `aarch64`. Otherwise delete the stack.

## 2. Both servers

As root (`sudo -i`):

```sh
sed -i 's|http://|https://|; s|https://[^ /]*ports.ubuntu.com|https://ports.ubuntu.com|' \
  /etc/apt/sources.list.d/ubuntu.sources
apt-get update && apt-get install -y build-essential cmake clang perl pkg-config git python3 \
  redis-server iperf3 linux-modules-extra-$(uname -r)
systemctl disable --now redis-server
modprobe -a ipvlan vxlan sch_netem tcp_bbr && ip -br addr
```

Pass: the modules load. Note the name of the network device (`ens5` below). If
Ubuntu has set the second address on it by itself, take it off, because the
relay's namespace gets it: `ip addr del FIRST_RELAY/PREFIX dev ens5`, and the
same with `SECOND_RELAY`.

Then the key between the two. On the first server, as root:

```sh
ssh-keygen -q -t ed25519 -N '' -f ~/.ssh/id_ed25519 && cat ~/.ssh/id_ed25519.pub
printf 'Host *\n ControlMaster auto\n ControlPath /root/.ssh/%%C\n ControlPersist 2h\n' >~/.ssh/config
```

On the second server, put that line into `/home/ubuntu/.ssh/authorized_keys`.
On the first one, compare the fingerprint that `ssh ubuntu@SECOND` shows with
`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` in the second one's session.

Pass: `ssh ubuntu@SECOND sudo id -u` prints 0 without a question.

## 3. Build

On the first server, as root:

```sh
curl --proto '=https' -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none
. ~/.cargo/env
git clone --depth 1 --branch claude/fast-far-transfers https://github.com/andymac4182/agentuplink.git /opt/agentuplink
cd /opt/agentuplink && git rev-parse HEAD
cargo build --release --locked -p tunnel-relay -p tunnel-authority -p tunnel-exit-node --bins
cargo build --release --locked -p tunnel-test-harness --example relay_path
tar -C / -c opt/agentuplink/target/release/{tunnel-relay,tunnel-exit-node,examples/relay_path} |
  ssh ubuntu@SECOND sudo tar -C / -x
```

If this is not done 30 minutes after the servers started, delete the stack.

## 4. What the network itself can do

```sh
cat >/root/growing.sh <<'END'
#!/bin/bash
# growing.sh NAME CONNECTIONS ROUND_TRIP_MS RUNS [options of path-bench.py]
name=$1 connections=$2 link=$3 runs=$4; shift 4
cd /opt/agentuplink && exec python3 scripts/path-bench.py --name $name --far relay --link $link:0 \
  --second-host 'ssh ubuntu@SECOND sudo' --link-device ens5 --host-addresses FIRST,SECOND \
  --link-addresses FIRST_RELAY/PREFIX,SECOND_RELAY/PREFIX --out /root/results.jsonl "$@" -- \
  --rounds 1 --runs $runs --relay-settings $'http_flow_window_mib = 128\n' \
  --exit-settings $'[limits]\nhttp_flow_window_mib = 128\n' --cluster-settings \
  "peer_transport = \"http2\"
peer_connections = $connections
peer_accept = [\"http3\", \"http2\"]"
END
chmod +x /root/growing.sh
ssh ubuntu@SECOND iperf3 -s -D
for flows in 1 2 4 8; do iperf3 -c SECOND -P $flows -t 10 -J | jq .end.sum_received.bits_per_second; done
```

Pass: about 5 Gbit/s with one flow, and 10 or more with 4. Lower numbers are
the ceiling for everything below: write them down.

## 5. The measurements

Each line takes less than a minute.

```sh
cd /root; big=down:1000000000
./growing.sh small 2 0 idle:3:1,down:10000000:1
for link in 0 20 80 200; do ./growing.sh distance 4 $link idle:3:1,$big:1,up:1000000000:1; done
for connections in 1 2 4 8; do ./growing.sh connections $connections 80 $big:1,$big:4,$big:8,up:1000000000:8; done
./growing.sh both 4 80 both:1000000000:8
./growing.sh bbr 4 80 $big:1,$big:8 --congestion bbr
```

| What | Pass |
| --- | --- |
| Any line | `"failed": 0`, and it ends by itself |
| `small` | Small calls answer within 10 ms, so the two servers find each other |
| `connections`, 8 at once | 10 Gbit/s (1,250 MB/s) with 4 connections, and no more than 5 with 1 |
| `distance`, one transfer | The same speed at every distance once under way (`later_mb_s`) |
| Small calls beside a transfer | The median within 10 ms of `idle` |

If it is slower, look at `cpu_s_per_gb`: times GB a second, it is how many
cores a program was using. One number near a whole core for each connection
says that processors are the limit and not the network.

## 6. Collect

`/root/results.jsonl` has times and sizes, and no key or name. Copy it from the
session, with its SHA-256, the commit, `uname -r` and the instance type. Do not
copy a `path-bench` folder: it has the keys.

## 7. Remove everything

Do this also when a step failed or the time ran out.

```sh
aws cloudformation delete-stack --stack-name $STACK
aws cloudformation wait stack-delete-complete --stack-name $STACK
aws ec2 describe-instances --instance-ids FIRST_INSTANCE SECOND_INSTANCE \
  --query 'Reservations[].Instances[].State.Name'
aws ec2 describe-volumes --filters Name=volume-id,Values=FIRST_DISK,SECOND_DISK
for what in network-interfaces security-groups launch-templates; do
  aws ec2 describe-$what --filters Name=tag:aws:cloudformation:stack-name,Values=$STACK
done
aws iam list-roles --query "Roles[?starts_with(RoleName, '$STACK')].RoleName"
aws iam list-policies --scope Local --query "Policies[?starts_with(PolicyName, '$STACK')].PolicyName"
```

Pass: both instances are `terminated` or no longer known, and every other list
is empty.
