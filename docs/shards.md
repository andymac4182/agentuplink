# Shards: any number of relays

One relay or one cluster stops growing somewhere. A cluster has at most 32
relays, all of them share one Redis, and a fault of that Redis is everybody's. To
go on, run several **shards**. A shard is a whole server of its own: one or more
relays, one Redis, and keys, names and records that no other shard has. Shards know
nothing of each other. A customer (a [tenant](public-services.md#a-tenant)) is on one
of them, and everything of theirs goes straight there.

```text
andy.t3.example.com, mac.andy.t3.example.com ──┐
                                               ├─ front ─┬─> syd1: 3 relays + Redis
bea.t3.example.com ────────────────────────────┘         └─> fra1: 3 relays + Redis
```

So a shard that is lost takes its own customers away and nobody else's, a
shard can be updated alone, and there is no limit on how many there are. Start
the next one when a shard's relays have half of the machines that they can hold, or
where customers are far from the others.

## Names

| Name | Example | Who uses it |
| --- | --- | --- |
| A customer's address | `andy.t3.example.com` | People. It belongs to their passkeys, their sign-in and their machines, so it never changes. |
| A machine's address | `mac.andy.t3.example.com` | People. The older form `mac--andy.t3.example.com` goes on working. |
| A shard's own name | `relay.syd1.shards.example.com` | Machines, which are told it when they connect. It may change. |

**With a front**, all shards have the same `domain`, and something in front sends each
customer's names to their shard. The name of a shard shows in no address, and a
customer can move. [`deploy/aws/front`](../deploy/aws/front/README.md) is one with
CloudFront. **Its first trial on AWS failed, and what was wrong is changed but not tried yet.** Any proxy will do that ends TLS, chooses by
host name, passes WebSockets through and keeps the `Host` header.

**Without a front**, each shard has a domain of its own, such as
`syd1.t3.example.com`, with a wildcard DNS record and certificate. Nothing stands
between a customer and their shard, but the shard's name is in their address for good:
choose one that will still be right, such as a region. Such a customer cannot
move without new addresses and passkeys.

A server that runs today can stay as it is and be the first shard. Its customers
keep their names, also when others with their own domains are added beside it.

## Set up a shard

The same steps everywhere. The table below says what differs.

1. **Name it.** A region and a number, such as `syd1`.
2. **Start its Redis and relays** as for any server, with nothing taken from another
   shard: a new `redis_namespace`, `deployment_incarnation` and, for a cluster, a new
   authority.
3. **Add the `[public]` table.** With a front, every shard has the same first line
   and its own second one:

   ```toml
   [public]
   domain = "t3.example.com"
   relay_name = "relay.syd1.shards.example.com"
   nested_addresses = true
   ```

   Without one, leave `relay_name` out and give `domain` a name of the shard's own.
   `nested_addresses` needs a certificate for each customer, so leave it out there too.
4. **Create its keys** with `tunnel-relay public init`, once. In a cluster, copy
   `state_dir` to its other relays. Back it up. Never copy it to another shard.
5. **Lead its names there.** With a front, `relay_name`, and nothing else yet. Without
   one, the wildcard name.
6. **Add a customer called `check`**, lead its names to the shard, and ask:

   ```sh
   sh scripts/shard-check.sh relay.syd1.shards.example.com check.t3.example.com \
       origin.syd1.shards.example.com:9444
   ```

   Every line has to say `ok`. Only then does the shard get customers. Keep `check`
   for after updates.

| | Redis and relays | Names and TLS |
| --- | --- | --- |
| AWS | One host as in the [demo](../deploy/aws/README.md), or three relays in three zones with [`cluster.yaml`](../deploy/aws/cluster.yaml), which has not run on AWS yet | [`deploy/aws/front`](../deploy/aws/front/README.md), or for one shard alone [`t3-connect.yaml`](../deploy/aws/t3-connect.md) |
| Fly.io | [One relay and one Redis](deploy-fly.md) in the shard's region. Clusters are not supported there. `deploy/fly/relay/relay.toml` has no `[public]` table yet: add it, and a TCP service for its port in `fly.toml` | The relay ends TLS itself, with a certificate from any public CA. The wildcard name leads to the app's own IPv4 and IPv6 addresses |
| A plain server | [`examples/public-relay.toml`](../examples/public-relay.toml) and Redis beside it, or [a cluster](operator.md#33-a-cluster) | The same, or behind a proxy as in [Set up a relay](public-services.md#the-relay) |

## A new customer

Each shard says who is on it. Save what they say in one directory, a file for each
shard, and ask for the shard with the fewest machines:

```sh
tunnel-relay public list --config relay.toml > shards/syd1.txt   # on each shard
python3 scripts/shards.py pick shards
python3 scripts/shards.py pick shards --closed syd1               # if syd1 is full
```

Then `public add` there, and lead the customer's names to it. This happens once.
Nothing chooses a shard while a request is on its way, so a list that is an hour old does
no harm. Someone who wants a region gets that region's shard instead.

## Who is where

**The shards themselves are the record.** What a front knows is a copy, and so are
the lists:

```sh
python3 scripts/shards.py show shards mac.andy.t3.example.com   # a customer or a machine
python3 scripts/shards.py front shards                          # "customer shard" lines
python3 scripts/shards.py check shards --front front.txt
```

- **If the front loses it**, `front` writes the whole of it anew from the lists.
- **If a customer is on two shards**, or on none after a move, `check` says so, and
  `front` leaves them out rather than guess.
- **A name that no shard knows** gets 421 from whichever shard it is sent to, and a front
  that has no such customer answers nothing of ours.

Fetch the lists daily, and keep them with the backups of each shard's `state_dir`.

## Move a customer

The whole customer moves, with a short stop. People stay signed in, passkeys work,
and machines come back by themselves under the same names. Both shards need the
same `domain` and a release that knows `public export`.

```sh
# At the old shard
tunnel-relay public suspend   --config relay.toml --label andy   # the stop begins
sleep 10
tunnel-relay public export    --config relay.toml --label andy --out andy.move
# At the new one, at each of its relays
tunnel-relay public import    --config relay.toml --in andy.move
# Lead the customer's names to the new shard.  Then, at the new one, once
tunnel-relay public resume    --config relay.toml --label andy   # the stop ends
```

`andy.move` **holds the customer's keys.** Send it only over SSH or the like, and delete
it at both ends afterwards. If the tenant's file names a client secret, first copy that file
to the new shard's `secrets_dir` too, and register nothing new at the provider.

- **Never on both.** `export` marks the customer as gone before it writes anything. The
  old shard then refuses `resume`, and closes every machine's session. What `import`
  adds stays suspended until `resume`.
- **Cloud machines stay behind.** They belong to the old shard's machine manager, so
  `export` refuses while the customer has any. Their work moves only by hand.
- **The way back**, until the new shard has resumed: `public take-back` at the old
  shard, and `public suspend` and `remove` at the new one. Afterwards, a way back is a
  move in the other direction, and what happened in between moves with it.
- **When all is well**, `public remove` at the old shard. A customer can't return to a
  shard that has removed them: it remembers their machines as revoked.
- **If the old shard is down**, its customers can't move, because their records are in
  it. Bring it back, or restore its Redis and `state_dir` somewhere else under the same
  names.
- **Going back to an older release** of a shard that received a customer takes that
  customer away: older releases don't know the keys that came along.

How long the stop is depends on three things: 10 seconds in which the old shard lets
go, how long the front takes to change, and how soon machines try again, which is
within 30 seconds. In a test on one computer, with a front that changes at once, a
machine was away for 22 seconds in all. How long CloudFront takes
[has to be measured](../deploy/aws/front/README.md#the-trial).

## Its size, and losing a relay

40,000 machines on three relays is the most that has been worked out. Each relay then
holds about 13,300, and 20,000 when one of the three is lost, which is
[what one relay was measured with](relay-capacity.md). Every relay of such a shard needs:

```toml
max_devices = 21000
max_pending_operations = 4096
```

**Do not leave `max_pending_operations` at 128.** It is the number of calls that a relay
lets wait at once, for all machines together. When a relay is lost, calls for its machines
wait 1 to 1.5 seconds until the others notice. 1,000 calls a second, a third of them for
the lost relay, are about 500 waiting calls, so 128 places would be taken by them and calls
for healthy machines refused. 4,096 also leaves room for 1,000 calls a second that take
4 seconds each. A place costs nothing until it is used. The setting does not follow
`max_devices`, because it depends on how many calls come and how long they take, and 20,000
idle machines need none.

Behind a load balancer that spreads sockets at random, machines that connect over WebSocket
also need `peer_links = 96` under `[cluster]` ([why](cluster.md)). Machines over HTTP/3, or
behind a balancer that keeps a machine on one relay, do not.

**Rolling an update.** Test with `cluster.leave_seconds = 20` on the relays
that will stop. The default is zero. Check version support before adding the
setting to an older binary. Remove one relay from the balancer, stop it, and
wait for the replacement to answer `/readyz` with 200 before adding it back.
Wait for that addition before taking the next relay out. The
[cluster shutdown sequence](cluster.md#relay-liveness-beacon-and-the-absent-peer-excuse)
and [exit reconnect policy](runtime.md) describe the opt-ins.

Historical local runs recorded at `b6f22dc6` reported 0 of 26,203 failed
calls with 20 seconds and 67 of 8,426 with zero. Long transfers and sockets
were still interrupted. A random balancer can concentrate exits on one
survivor. In a separate capacity-limited run, 100 of 3,927 calls failed.
Size for the largest temporary load and check placement before proceeding.
These figures do not verify another release or an upgrade in production.

After an update, [idle exit rebalancing](cluster.md#rebalancing-idle-exits-after-an-update)
can gradually release surplus exits. Set `cluster.even_out_per_second` on
every member after all binaries support it. The default of zero leaves
placement to the balancer. Check that reconnects actually move exits before
increasing this rate. A sticky balancer can send them back to the same relay.

**When the shard is full and a relay crashes**, the lost third comes back while the other
relays carry their own. One surviving relay's share of that, 13,328 idle machines and
6,672 that lost theirs, was run on one 4-core computer with everything on it, over HTTP/3:

| | After the crash |
| --- | ---: |
| Half of the lost machines are back | 47 s |
| 95% | 65 s |
| All | 80 s |
| Machines of the surviving relay that also had to connect again | 10 (0.1%) |
| Calls to all machines in turn that were answered, 60 to 65 s after it | 97% |
| The same, from 75 s on | all |

A machine notices over HTTP/3 after 15 to 25 seconds, because three missed pings could also be
a bad network. The lost relay's claims run out 20 to 30 seconds after the crash, and until then
no other relay may take its machines. Both are what keeps a machine from running in two places.
The rest is the return itself: all four processors were busy, half of them with the machines' own
side, and calls to the other machines took up to 0.9 s at the median meanwhile. Relays on servers
of their own should be faster, and the shard's Redis has twice this many returning. Neither has
been measured. Over WebSocket, 300 machines noticed at once and all were back after 33 s.

```sh
sysctl -w net.ipv4.ip_local_port_range="12000 65535"
target/release/examples/relay_groups --exits 20000 --processes 3 --shares 1,2,0 \
  --placement direct --transport masque --connect-rate 180 --rps 100 --seconds 150 --stop kill \
  --relay-settings 'max_pending_operations = 4096'
```

## What was tested

On one computer, with real relays, Redis, passkeys in software, and T3 Connect
machines (`crates/tunnel-relay/tests/public/shards.rs`):

- Two shards of three relays each, with a customer called `home` on both. Neither
  lets in what belongs to the other. One shard is stopped whole, and the other's
  customer notices nothing.
- A move behind a stand-in front, with the check above, sessions, a passkey, a
  machine that comes back and an old copy of it that stays refused. A move that is
  taken back. Damaged files and wrong shards, which change nothing.
- Machines under both forms of their names.

Not tested: a shard on AWS or Fly, a real front, two shards far from each other,
40,000 machines on one shard, and a customer with thousands of machines.
