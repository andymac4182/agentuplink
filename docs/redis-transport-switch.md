# Redis transport adoption

The relay, catalog, public store and acceptance fixtures now use `redis-transport`.
Existing `redis_transport` settings are accepted during upgrades. The sections
below record the previous opt-in rollout and measurements.

The adopted Redis Twin reply fast path recognizes complete bulk length
headers of one to three digits and nil. Longer or fragmented headers use
the existing parser. The scanner applies the same limits and validates the
payload terminator. On macOS arm64 with Rust 1.100.1, nine interleaved pairs
of optimized parser-only trials measured a median of 10.73 to 9.13 ns per
bulk-heavy input and 6.74 to 6.40 ns on mixed replies. The trials exercised
frame recognition and number parsing in memory.
An equal-width array scan trial saved time on homogeneous replies but
slowed arrays of varying widths. The header optimization is the part adopted
here.

Live public-store tests also found that a command with ten or more arguments
could grow its RESP header on each encoding pass. The encoder now keeps the
written header width when sizing, copying and joining requests. The regression
covers the transitions at ten and one hundred arguments.

For a current checkout, run the locked workspace checks, the native transport
tests against their disposable Redis server, and the catalog integration
tests against a dedicated loopback primary.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test --locked -p redis-transport -- --include-ignored
cargo test --locked -p tunnel-catalog --test redis_catalog --test redis_authority_lost_reply --test redis_lane_reconnect --test redis_connection_stage -- --ignored
cargo test --locked -p tunnel-public --test redis_store -- --ignored
cargo test --locked -p t3-connect --lib records::activity -- --include-ignored
cargo test --locked -p tunnel-relay --test public redis_transport_recovers_with_legacy_configuration -- --ignored
```

Set `TUNNEL_CATALOG_REDIS_URL` to the disposable Redis primary for the catalog,
public store and T3 cases.

## Earlier opt-in rollout

At this stage the new client was off by default. See [the result](#the-result).

The relay talks to Redis over eleven connections, called lanes: four that
authorize, two for maintenance (renewals of owners, checks of devices), four for owner claims and releases, and one
for the rest. [`redis-transport`](../crates/redis-transport/README.md) can
carry the first six. Owner claims, releases and the general lane stay on redis-rs. Everything above stays: the scripts, the keys, who
may bind to a restarted Redis, and what the relay does when an answer is lost.

## What to expect

**Estimates, to be replaced by the 20,000-exit test.** Per command the whole
client process took 14 to 54 us less processor time in our own measurement of
scripts, the more the fewer callers there are. With 20,000 exits and 870 calls
a second the relay sent 5,500 scripts a second and used 1.5 cores, so this is
0.1 to 0.3 cores. The change number (M6-C900) took most of the idle reads away,
so an idle relay gains little. A lone command takes about 40 us less beside
Redis. 2 ms away, 32 callers wait 2.5 ms instead of 4.9. Disk saves and Redis's
own work stay the same, and those limit joins.

## The one place that changes

Callers of a lane hold a `BatchedConnection` (`tunnel-catalog`,
`redis/batch.rs`). It gets a second kind inside. The lane's actor, its
reconnects, `RunBinding`, the witness and all callers keep their code.

| Today | With redis-transport |
| --- | --- |
| redis-rs connects, then PING and INFO | `Factory` connects with the same URL, TLS files and time limits, and its `Verify` does the same PING and INFO. The connection that passed is the one that is used |
| The script that decides on a new Redis run goes first | The same, before any caller has the connection. `rebind` takes any connection, not only redis-rs's |
| `has_sent()` decides "did not run" or "may have run" | `Error::sent()`: only `Sent::No` is definite. No answer at all counts as "may have run" |
| `is_lost()` | `Shared::is_lost()`, the same rule: 2 s of silence, less 50 ms |
| The caller's own timer ends its wait | The connection's task does, at the same deadline. The caller's timer stays 50 ms behind it, and if it fires the answer counts as "may have run" |
| `NOSCRIPT` sends the source once | The same, in the lane as now |
| Answers are `redis::Value` | Translated into it, so every decoder stays. Reading them where they lie comes later, for the two busiest scripts, if it shows in the numbers |

Errors keep their classes: a server's error its code, a lost connection
`BrokenPipe`, a late one `TimedOut`, an unreadable answer `Parse`. The stage
and the DNS class that operators see at a failed start have to come out the
same, and get a test for each.

## The setting

`redis_transport = "off"` in the relay's file, with `"maintenance"` and
`"authorization"` (both kinds) after it. Redis holds the same data either way,
and relays of a group can differ. The lane for the rest stays on redis-rs: it
has a `MULTI`, which a shared connection of ours refuses, and it is not busy.

**It changes in a running relay, both ways, and no machine is disconnected.**
The relay reads this one setting again on `SIGHUP`. Each lane changing clients opens a
connection of the other kind beside its own and checks it as at a start. Only
when it has passed do new commands go there, and the old connection ends once
its last answer is in. If it does not pass, the lane keeps what it has and says
so. If an answer of ours cannot be read, that lane goes back by itself, logs it
once and stays there until someone sets it again.

## Reading lane diagnostics

`RedisCatalog::transport_diagnostics()` reads the two maintenance and four
authorization lanes without sending a Redis command. For each lane, check
the selected carrier, whether a verified connection is present, whether
a reconnect is in flight and the cumulative number of reconnect attempts.
The catalog lane owns reconnect and verifies the primary and run binding
before accepting the connection. Work retains its original deadline.

A connected `redis-transport` lane also reports the current connection's
queue and recovery counters. These reset with the connection. An absent
snapshot means the lane is disconnected or on redis-rs. Use
`returned_to_redis_rs` to distinguish an automatic fallback after a
protocol error from an operator's explicit rollback. The snapshots omit
keys, endpoints, credentials and payloads. They do not establish that a
write with a lost reply committed. Never replay such a write on the basis
of a subsequent successful reconnect.

## Order

1. **The adapter, used by nothing.** The lane's own tests run with both kinds:
   lost answers, stalls, severed connections, `NOSCRIPT`, a slow reconnect,
   run changes. Also `redis_authority_lost_reply`, `redis_lane_reconnect`,
   `redis_connection_stage` and the restart tests on a real Redis.
2. **Maintenance lanes.** First, because a lost answer to a renewal already has
   a meaning of its own, and a fault here shows at once as ended sessions and
   lets nobody in. The device checks share these lanes and come along.
3. **Authorization lanes.** These decide who gets in, so they come after the
   maintenance lanes have passed the judge, with a test that mixes thousands of
   callers and checks that each has the answer to its own question.
4. **On by default** is the owner's decision, with the numbers.

## The judge

`scripts/relay-fleet.py` on one machine and one revision, off and on in turn,
three times each. 1,000 exits first, then 20,000: idle, joins, 1,000 calls a
second spread and on a few exits, and
`--faults redis-restart,redis-cut,redis-pause:2,redis-pause:4,redis-full:3`.

Then the case with the most to gain: Redis 2 ms away, and a crowd that joins
at once after the relay was killed. There "on" should have everybody back
sooner. And a switch on and back off with 20,000 exits connected and calls
running: not one session may end and no call may fail for it.

It passes if, on against off:

- no fault ends more sessions, and none of them takes longer to be back, beyond
  what the three runs of "off" differ among themselves;
- no more renewals end as "may have run";
- the slowest calls and p99 are not higher;
- the relay's processor time is lower.

If only the last fails, the switch isn't worth its risk, and the crate stays for
the programs that need it. The same adapter can carry `redis-twin`, so the two
can be judged in the same runs.

## The result

Historical measurements from Claude’s branch before the eleven-lane join. The original fleet script counted log lines without checking their order. Recheck with the stricter script before relying on the switch counts.

December 27, 2026, one machine with 4 cores for the relay, Redis, all exits and
the callers. "On" is `"authorization"`, so six of the seven lanes. All rows
but the first are on top of `claude/redis-use`.

| | Off | On |
| --- | --- | --- |
| Relay processor, 1,000 exits, 1,000 calls a second (cores, four rounds each) | 1.40 to 1.47 | 1.35 to 1.38 |
| The same with 2,000 exits, 500 calls, Redis beside it (four each) | 1.02 to 1.06 | 1.00 to 1.09 |
| Redis 0.2 ms away (four each) | 1.00 to 1.01 | 0.97 to 1.00 |
| Median call, Redis beside it, 0.2, 1 and 2 ms away (ms) | 4.8, 7.6, 10.2, 11.7 | 4.9, 7.6, 10.7, 11.7 |
| 20,000 exits back after the relay was killed (s, two each) | 114, 143 | 140, 135 |
| The same with Redis 2 ms away (s, two each) | 148, 139 | 145, 144 |
| Sessions lost, 20,000 exits, Redis gone for 3 s (three each) | 0, 0, 238 | 0, 0, 0 |
| Redis stopped for 5 s; stopped again and again for 20 s | 0; 0 | 0; 0 |

Medians are of the runs' medians. 63 changes there and back with 20,000 exits
and 500 calls a second lost no session and failed no call.

**The original comparison found little gain.** up to 5% of the relay's processor time,
and nothing that a caller or an exit would notice. By itself the client does
up to four times the work of redis-rs, but the relay's Redis client is a small
part of what a call costs. That is no reason to turn it on everywhere. It stays
off, and is there when the client's part grows.

Not tried: a relay with many cores and Redis on another machine for real, a
cluster of relays, and days of use.

## Who does what

`redis/lane.rs`, `redis/batch.rs` and the connecting part of `redis.rs` change
here. What a session does without an answer (T3C-60, M6-C905, M6-C906) is in
`tunnel-relay`'s actor and is not touched. Both meet in one thing: **which
error means "no answer"**. The categories have to be the same with both kinds,
`LOADING` included, and the table in [redis-gap.md](redis-gap.md) becomes a test
that runs with each. The judge runs on top of that work, not beside it.

## REDIS-01 local join, 2026-12-27

On macOS arm64 with Rust 1.100.1 and Redis 8.10.3, the join at
`eb9f752e` passed 238 non-ignored catalog and transport tests. The 41
explicit Redis catalog cases included lost single and grouped renewal
answers, malformed replies, ACL and timeout stages, and same-primary
reconnection. A proxy counted 11 initial sockets and no new sockets for
unchanged modes. Switching on opened six. After severing the connections
each of those six reconnected once. During return to maintenance 2,048
mixed grant and denial calls got their expected outcomes. Returning to off
changed the last two lanes. A separate relay process with a TLS Redis
forwarder recovered across a Redis restart and confirmed off on SIGHUP
after removal of the key.

The driver now checks the deadline before handing back either kind of
buffer. Queued callers hear a timeout on silence, and a protocol failure is
visible before a second observer can release the lane. A malformed sibling
probe also restores redis-rs. The 10 s connect budget leaves PING and INFO
their own 2 s each. The fleet checker requires the requested sequence and,
as of `6e7c7bc4`, rejects any logged automatic fallback or failed change.
The command inventory on Redis 8.10.3 exposed BLMOVEM as blocking. It now
requires a lease. The rerun passed all 65 transport tests including six real Redis cases. Both clients passed 78 contract probes each. The release race suite passed 37 tests.

### Short matched comparison

[Raw samples](evidence/redis-01/loopback-evalsha.csv) from the release
contract race on the shared host, one loopback Redis connection per cell,
two Tokio workers, 64 callers, EVALSHA returning three 256-byte values.
Two adjacent rounds reverse the order, each with 200 ms warmup and 1 s
measured. Compare owned replies across all three clients.

| Client | Commands/s by round | p99 ms by round |
| --- | ---: | ---: |
| Catalog redis-rs batcher | 74,857 / 71,525 | 2.343 / 2.311 |
| Redis Twin | 85,014 / 80,214 | 1.999 / 2.968 |
| redis-transport | 52,801 / 83,937 | 4.826 / 2.287 |

All 748,913 operations across owned and view cells succeeded, with no
timeouts or late successes. The spread is too wide to select a winner.
The race exercises the clients directly. It measures neither relay CPU
nor end-to-end call latency. Keep the default off. The full fleet judge,
cluster rollout and hosted checks remain outstanding for this join.

### Original focused checks

These commands record the earlier comparison on the original checkout. It
used a disposable loopback primary, a dedicated `CARGO_TARGET_DIR`, and
disabled incremental builds and dev/test debug info. Use the checks at the
top of this page for the single-client checkout.

```sh
cargo fmt --all -- --check
cargo check --locked --manifest-path crates/redis-transport/measure/Cargo.toml --all-targets
cargo clippy --locked --all-targets -p redis-transport -p tunnel-catalog -p tunnel-relay -p tunnel-test-harness -- -D warnings
cargo test --locked -p tunnel-catalog -p redis-transport --no-fail-fast
cargo test --locked -p tunnel-catalog --test redis_lane_reconnect --test redis_authority_lost_reply --test redis_connection_stage --test redis_catalog --test redis_maintenance_queue -- --ignored --test-threads=2
cargo test --locked -p tunnel-relay --test public redis_transport_switch -- --ignored
cargo test --locked -p redis-transport -- --include-ignored
python3 -B scripts/test_relay_fleet_transport.py
M=tests/redis-transport-contract
cargo run --locked --manifest-path "$M/Cargo.toml"
cargo run --locked --manifest-path "$M/Cargo.toml" --features transport
cargo test --locked --release --manifest-path "$M/race/Cargo.toml"
cargo build --locked --release --manifest-path "$M/race/Cargo.toml"
"$CARGO_TARGET_DIR/release/redis-contract-race" --real --fresh --paired --matched --owned --workloads evalsha --concurrency 64 --rounds 2 --seconds 1
```
