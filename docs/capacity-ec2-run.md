# Hold 20,000 exits between two rented servers

This run answers what one computer could not ([relay capacity](relay-capacity.md)):
does one relay carry 1,000 calls of 64 KiB a second spread over 20,000 exits,
and how fast is a whole fleet back after the relay crashes, when the exits and
callers do not share its processors? It takes two servers for at most 3 hours.

| Role | Server | Programs |
| --- | --- | --- |
| relay | `c7g.2xlarge`, 8 cores, 16 GB | The relay and its Redis |
| load | `c7g.4xlarge`, 16 cores, 32 GB | 20,000 exits, the callers and the service behind the exits |

Region `us-east-1`, both in one subnet, on demand. The image is Ubuntu 24.04
for arm64, from the public parameter
`/aws/service/canonical/ubuntu/server/24.04/stable/current/arm64/hvm/ebs-gp3/ami-id`.
[The template](../deploy/aws/capacity-fleet.yaml) makes everything: the servers,
a network rule set, a role for Systems Manager and an encrypted 40 GiB disk for
each.

## Limits

* Two servers, 3 hours and under 5 US dollars in all. At the prices of December
  2026, 0.29 and 0.58 dollars an hour, 3 hours are about 2.61 dollars, and
  disks, public addresses and traffic about 0.10 more. **Read the current
  prices first.** Stop and ask if the two servers cost more than 0.95 dollars
  an hour together.
* No port is open to the internet. The rule set lets in only its own two
  members. Commands go through Systems Manager.
* Every key and certificate is made for the run and ends with it. Copy no
  credential to the servers: no GitHub token, no AWS key.
* The stack uses nothing of a running relay and changes nothing of one: no
  shared rule set, role, address, name or Redis. An existing subnet is all it
  is given.
* Both servers shut down 175 minutes after they start, and a shutdown
  terminates them with their disks, whatever became of the session. The rest of
  the stack costs nothing but still has to be deleted.

## 1. Prices, then the stack

```sh
export AWS_REGION=us-east-1 STACK=agentuplink-capacity REF=claude/capacity-ec2
for type in c7g.2xlarge c7g.4xlarge; do
  aws pricing get-products --region us-east-1 --service-code AmazonEC2 --output json \
    --filters Type=TERM_MATCH,Field=instanceType,Value=$type \
      Type=TERM_MATCH,Field=regionCode,Value=us-east-1 \
      Type=TERM_MATCH,Field=operatingSystem,Value=Linux \
      Type=TERM_MATCH,Field=tenancy,Value=Shared \
      Type=TERM_MATCH,Field=preInstalledSw,Value=NA \
      Type=TERM_MATCH,Field=capacitystatus,Value=Used |
    jq -r --arg type $type '.PriceList[] | fromjson | .terms.OnDemand[].priceDimensions[]
      | "\($type) \(.pricePerUnit.USD) \(.unit)"'
done
```

Pass: the two add up to 0.95 dollars or less. The account needs 24 free vCPUs
in its quota for standard instances, and the subnet 30 free addresses and a
route to an internet gateway.

```sh
aws cloudformation deploy --stack-name $STACK --capabilities CAPABILITY_IAM \
  --template-file deploy/aws/capacity-fleet.yaml \
  --parameter-overrides VpcId=VPC PublicSubnetId=SUBNET
aws cloudformation describe-stacks --stack-name $STACK \
  --query 'Stacks[0].Outputs' --output table
```

Note the time, both instance IDs and both addresses. Then check the rule set
and, on **each** server, the timer:

```sh
aws ec2 describe-security-groups --query 'SecurityGroups[].IpPermissions' \
  --filters Name=tag:aws:cloudformation:stack-name,Values=$STACK
aws ssm start-session --target INSTANCE
test -f /run/agentuplink-shutdown-scheduled && shutdown --show; nproc; uname -m
```

Pass: one rule that names the group itself and no address range, a shutdown
within 175 minutes, 8 and 16 cores, `aarch64`. Otherwise delete the stack.

## 2. Both servers

In a session on each, as root (`sudo -i`):

```sh
sed -i 's|http://|https://|; s|https://[^ /]*ports.ubuntu.com|https://ports.ubuntu.com|' \
  /etc/apt/sources.list.d/ubuntu.sources
apt-get update && apt-get install -y build-essential cmake clang perl pkg-config git python3 redis-server
systemctl disable --now redis-server
cat >/etc/sysctl.d/90-fleet.conf <<'END'
net.core.somaxconn = 4096
net.ipv4.tcp_max_syn_backlog = 8192
net.core.rmem_max = 8388608
net.core.wmem_max = 8388608
net.ipv4.ip_local_port_range = 10240 65535
END
sysctl --system >/dev/null
printf 'ubuntu soft nofile 200000\nubuntu hard nofile 200000\n' >/etc/security/limits.d/90-fleet.conf
echo 'RELAY_ADDRESS home.fleet.test relay.fleet.test' >>/etc/hosts
```

`RELAY_ADDRESS` is the relay's private address, on both servers.

On the load server, as root, use the 23 further addresses that the callers come
from. Ubuntu may have set them already:

```sh
token=$(curl -sX PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 300')
meta() { curl -s -H "X-aws-ec2-metadata-token: $token" "http://169.254.169.254/latest/meta-data/$1"; }
mac=$(meta mac); device=$(ip -o route get 169.254.169.254 | sed 's/.* dev \([^ ]*\).*/\1/')
for address in $(meta network/interfaces/macs/$mac/local-ipv4s); do
  ip -4 -o addr show | grep -q " $address/" || ip addr add $address/32 dev $device
done
meta network/interfaces/macs/$mac/local-ipv4s | paste -sd, >/home/ubuntu/sources
```

Pass: `/home/ubuntu/sources` has 24 addresses, and `ip -4 addr` shows them all.

Then the key between the two, as `ubuntu` on the load server (`sudo -iu ubuntu`):

```sh
ssh-keygen -q -t ed25519 -N '' -f ~/.ssh/id_ed25519 && cat ~/.ssh/id_ed25519.pub
```

As `ubuntu` on the relay's server, put that line into `~/.ssh/authorized_keys`.
On the load server, compare the fingerprint that `ssh RELAY_ADDRESS` shows with
`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` in the relay's session.

Pass: `ssh RELAY_ADDRESS 'nproc; ulimit -Hn'` prints 8 and 200000 without a question.

## 3. Build

On the load server, as `ubuntu`. Rust's own installer checks what it downloads:

```sh
curl --proto '=https' -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none
. ~/.cargo/env
git clone --depth 1 --branch claude/capacity-ec2 https://github.com/andymac4182/agentuplink.git
cd agentuplink && git rev-parse HEAD
cargo build --release --locked -p tunnel-relay
cargo build --release --locked -p tunnel-test-harness --features fleet --example relay_fleet
ssh RELAY_ADDRESS mkdir -p agentuplink/target/release/examples agentuplink/scripts
tar cf - scripts/relay-fleet.py target/release/tunnel-relay target/release/examples/relay_fleet |
  ssh RELAY_ADDRESS tar xf - -C agentuplink
```

A Linux arm64 machine with Ubuntu 24.04 can build the same two programs before
the servers start. Copy them here through a Systems Manager port session, and
compare their SHA-256.

Pass: both programs are in the same place on both servers. If the build is not
done 30 minutes after the servers started, delete the stack.

## 4. A small fleet

```sh
cat >fleet.toml <<'END'
max_devices = 21000
max_devices_per_user = 64
max_pending_operations = 4096
listener_max_connections = 1024
http_wide_credit_mib = 2048
END
run() { python3 scripts/relay-fleet.py --relay-ssh RELAY_ADDRESS --host RELAY_ADDRESS \
  --sources "$(cat ~/sources)" --settings "$(cat fleet.toml)" --out ~/results.jsonl --log ~/load-logs "$@"; }
run --ws 50 --h2 50 --h3 50 --t3 50 --calls 100x65536/65536 --call-seconds 5 --idle 3 --restart kill
```

Pass: it ends by itself, every step has `"lost": 0`, the calls have no failure,
and `restarted` counts all 200. Fix nothing else before this passes.

## 5. The two open questions

Run it in `tmux`, so that a session that ends does not end it.

```sh
run --ws 5000 --h2 5000 --h3 5000 --t3 5000 --per-process 1250 --rate 300 --idle 30 \
  --calls 1000x65536/65536 --call-seconds 30 --few 5 --callers 1024 --restart kill
```

| Step | Pass | Otherwise |
| --- | --- | --- |
| `connected` | 20,000 ready, none lost | `took` over 150 s says that a processor is full: see which |
| `idle` | None lost in 30 s | |
| `calls`, `spread` is `many` | Every call answered, 950 or more in the slowest second, p99 under 1 s, none lost | Write down the rate it did reach. That is the answer. |
| `calls`, `spread` is `few` | The same | |
| `restarted` | All 20,000 back within 120 s, none ended for good | `back_seconds` says when each part was |

The run says something about the relay only while the load server is not full.
If `load_machine_cores` is above 14 in a step, its result is a lower bound:
write that beside it. `relay_cores` is the relay alone, and
`relay_machine_cores` is all of its server, with the kernel's work and Redis.

## 6. If more than 50 minutes are left

```sh
run --ws 5000 --h2 5000 --h3 5000 --t3 5000 --per-process 1250 --rate 300 --idle 30 \
  --calls 1000x256/256,1000x4096/16384,2000x256/256 --call-seconds 30 --few 5 --callers 1024 --drop
```

Pass: the first two hold as in step 5, with p99 under 200 ms for 256 bytes. The
third has no mark; it shows what is left. `dropped` ends 1,250 exits at
once: `lost` is 0, so no other exit noticed.

## 7. Collect

`~/results.jsonl` on the load server has a line of JSON for each step. It holds
counts, times and sizes, and no key, address or name. A line is short enough to
copy from the session:

```sh
sha256sum ~/results.jsonl; cat ~/results.jsonl
```

Keep with it the commit, `uname -r` and the instance types. If a step failed,
read the ends of `~/relay-fleet-logs/relay.log` on the relay's server and of the
ones in `~/load-logs` on the load server. Do not copy the fleet's directory: it has the keys.

## 8. Remove everything

Do this also when a step failed or the time ran out.

```sh
aws cloudformation delete-stack --stack-name $STACK
aws cloudformation wait stack-delete-complete --stack-name $STACK
aws ec2 describe-instances --instance-ids RELAY_INSTANCE LOAD_INSTANCE \
  --query 'Reservations[].Instances[].State.Name'
for what in volumes network-interfaces security-groups launch-templates; do
  aws ec2 describe-$what --filters Name=tag:aws:cloudformation:stack-name,Values=$STACK
done
aws iam list-roles --query "Roles[?starts_with(RoleName, '$STACK')].RoleName"
aws iam list-policies --scope Local --query "Policies[?starts_with(PolicyName, '$STACK')].PolicyName"
```

Pass: both instances are `terminated` or no longer known, and every other list
is empty. The disks and interfaces have no tag of the stack, so also check the
two volume IDs that `describe-instances` showed while the servers ran.
