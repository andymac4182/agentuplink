# What an exit group costs

A call can name one exit or a group of exits. See
[active-active client groups](http-proxy.md#active-active-client-groups) for
how to set one up. This page says what the choice costs, how it was measured
and what is left.

## What a call costs

A call that names a group needs what a call that names an exit needs, once for
each member: whether the caller may use it, and which relay it is connected to.

One Redis script reads the caller, up to 32 members, and each member's grant
and owner. It serves a single relay and a cluster of relays, and any options of the
service. The chosen member's record is then judged exactly as the record of a
call that names the exit, so a revoked grant stops the next call as before.
A call that waited for a free place reads its exit again. A group of more than
32 visible members is listed and refused.

The script needs one Redis primary, as the whole catalog does. On a Redis that
is split over several primaries (cluster mode), the catalog's first write is
already refused with `CROSSSLOT`, and a namespace may not contain the hash tag
that would keep its keys together. Tried on three primaries with Redis 7.0.15.
With that rule lifted for the test, the read of 32 members worked there too.

Before, a relay in a cluster asked for the caller, the list, each member's
grant and then its owner with two members at a time, and the chosen one again:
2n + 4 reads, about n + 4 of them one after another.

Three relays 0.5 ms apart there and back, the members spread over them, 100
small calls a second at random moments, everything on one four-core cloud
machine. Delays in milliseconds, processor time for each call:

| Members | Median | Slowest 1% begins at | Redis scripts | Three relays | Redis |
| --- | --- | --- | --- | --- | --- |
| 1 | 6.2 → 5.4 | 10.4 → 8.7 | 7.4 → 2.7 | 4.2 → 3.7 ms | 0.9 → 0.6 ms |
| 2 | 6.3 → 5.5 | 10.3 → 8.7 | 9.4 → 2.8 | 4.4 → 3.9 ms | 1.0 → 0.7 ms |
| 3 | 6.9 → 6.0 | 10.6 → 9.2 | 11.4 → 2.8 | 4.7 → 4.2 ms | 1.1 → 0.8 ms |
| 8 | 9.2 → 5.7 | 15.9 → 9.3 | 21.5 → 2.8 | 7.0 → 3.8 ms | 1.7 → 0.9 ms |
| 32 | 16.0 → 8.3 | 25.3 → 14.2 | 69.8 → 3.3 | 10.0 → 4.6 ms | 3.7 → 2.0 ms |

The scripts include the owner relay's own reads and all background work.
36 callers that ask again at once got 1,324 calls a second instead of 1,008
with three members, and 542 instead of 333 with 32.

With 500 lease renewals a second beside the calls, in bursts of 50, the
renewals' slowest 1% stayed where the bursts and the full machine put it: 16
to 25 ms before and 16 to 27 ms after, with no order between the two.

## What is left

- The read of 32 members holds Redis for about 1.3 ms. Redis runs one script
  at a time, so about 700 such calls a second fill it. A cache inside the
  script, so that no field is read twice, changed nothing: the time goes into
  the number of fields and their way into the script. Prefer several smaller
  groups to one of 32.
- Two of three calls still cross to another relay when the members are spread
  over three, because members take turns. A crossing costs one round trip
  between the relays and about 2 ms of processor time.

## Measure it

```sh
cargo build --release --locked --bins -p tunnel-relay -p tunnel-authority
cargo run --release --locked -p tunnel-test-harness --features masque \
  --example exit_groups -- --relays 3 --exits 8 --peer-delay-us 250 \
  --cases "to=group,rate=100;to=local,rate=100;to=remote,rate=100;to=group,rate=100,renew=500"
```

It starts Redis, the relays, the exits and their services on this machine, and
prints one line for each case. Called without cases, it lists what a case can
say: large bodies, WebSockets, slow or failing services, an exit or a relay
that is lost halfway, and older relays beside new ones.
