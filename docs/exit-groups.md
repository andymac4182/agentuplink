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

## A list kept for a second

The read of a whole group grows with its members. `exit_group_list_ms` in the
relay's file, up to 1000, lets the relay choose from what it last read of the
group for this caller. It is 0 by default, which reads the group for each call.

The list decides only which exit to ask about. Before the call goes out, one
script reads the caller, its grant, that exit's service and its owner afresh,
as for a call that names the exit. The call goes there only if the caller is
the same, the grant still allows it, the exit is still in the group and still
on the same connection. Otherwise the list is thrown away and the group is read
whole, as without a list. So a withdrawn grant or exit stops the next call,
with or without a list. What can be a second late is an exit that joins, or
that connects again: until then it gets no calls from this relay.

From half its time on, one call reads the group again and the others go on
with the list. A call that finds every exit of the list full or offline reads
the group too. A relay keeps up to 1,024 lists with 8,192 members in all, by a
digest of the caller, the group and the service.

Same setup as above, median and where the slowest 1% begins in milliseconds:

| Members | Each call reads the group | With a list | Redis for each call | 36 callers at once |
| --- | --- | --- | --- | --- |
| 3 | 5.9, 9.2 | 5.9, 8.4 | 0.74 → 0.65 ms | 1,482 → 1,661 a second |
| 32 | 8.2, 14.6 | 6.0, 10.7 | 2.00 → 0.76 ms | 563 → 1,362 a second |

A call that names an exit on another relay takes 5.4, 7.8 and 0.63 ms of Redis
there. With an exit or a relay lost halfway through 6 s at 150 calls a second,
at most one call failed, with a list and without.

## Which exit a call goes to

`exit_groups` in the relay's file chooses between two ways. A call that names
an exit always goes to that exit.

| Value | What it does |
| --- | --- |
| `"even"` (default) | Every member in turn, wherever it is connected. |
| `"local-first"` | An exit of the relay that the call entered. Another relay's exit only when the local ones are overloaded and that one is not. |

With `"local-first"` each relay counts, for each exit, the calls that run and
those that have no first byte yet. An open WebSocket or a long download has
been answered, so it takes a place and is no sign of a queue. Neither is an
echo or a filesystem session. Each service at an exit is counted by itself, so
one that is slow or fails moves no calls to the exit's other services.

1. Among the exits of this relay, the one with the fewest unanswered calls
   comes first. Equal ones take turns.
2. A call leaves this relay when that exit has no place left. It also leaves
   when the exit has at least three unanswered calls, at least two more than
   the other, and this call would likely wait there. The relay learns how many
   calls fit side by side: calls that took no longer than a lone one show that
   so many do. The next one waits, or the calls that run fill half of the
   exit's places. Many calls that don't wait for each other are no reason to
   leave, and neither is an exit that is slower even when nothing waits there.
   If the other lately answers in less than half the time that this one needs
   at its quickest, the call need not be likely to wait.
3. The other exit is the less busy one of two picked at random from those with
   a free place, so that many relays do not all send to the same quiet one.
4. An exit comes last while more than half of its latest calls failed (a 5xx
   or a 429), or while it has answered nothing for a second, or for four
   times as long as it usually takes. One call at a time, about one a second,
   finds out whether it works again. Only calls on the exit's own relay do
   that. Another relay comes back to the exit after ten seconds without a call
   to it, when what it knew is old.

The owner of an exit says how busy it is on its answer to each call that
another relay forwards. That header travels only between relays: the entry
relay takes it off, and no caller, exit or service sees it or can set it. A
relay believes it for one second, and only from the exit's present owner. An
older relay says nothing. Its exits then get one call at a time from a relay
whose own exits are overloaded, or more when those are full.

The counts decide only the order. Grants, owners and limits are checked as
with `"even"`. A call is sent once, and an open response never moves.

With all callers on one relay, `"local-first"` leaves the exits of the others
idle until the local one is overloaded. Use `"even"` where every exit should
get the same share, for example to spread a cost.

### What it gains

The same machine, three relays 0.5 ms apart there and back with one exit each,
150 small calls a second at random moments. Each exit's service works 5 ms on
a call and on eight at once unless the row says otherwise. Delays are the
median and where the slowest 1% begins, in milliseconds. Four rows are the
middle of several runs, because calls at random moments make these differ a
lot: eleven where all exits are nearly full, three where the callers are
uneven or all at one relay, two where the exits are half full.

| Case | `even` | `local-first` | Crossed | Relays' processor time for a call |
| --- | --- | --- | --- | --- |
| Callers at all relays | 11.3, 14.3 | 10.7, 13.9 | 67% → 1% | 3.6 → 2.5 ms |
| 1 MB download, 60 a second, no work | 20.9, 59.2 | 10.2, 15.4 | 67% → 0% | 15.1 → 6.8 ms |
| 90 open WebSockets beside 100 calls | 11.7, 16.0 | 10.0, 11.8 | 67% → 0% | 8.7 → 4.1 ms |
| One exit takes 100 ms, four at once | 13.0, 1,614 | 10.7, 107 | 67% → 16% | 4.0 → 2.6 ms |
| Two exits of one relay, 5 and 50 ms | 12.7, 77.0 | 11.5, 58.0 | none | 2.3 → 2.6 ms |
| 120 calls a second, 50 ms, four at once: exits half full | 57.0, 70.1 | 55.4, 83.0 | 67% → 3% | 4.0 → 2.3 ms |
| All callers at one relay, 50 ms, four at once: too much for one exit | 56.9, 76.1 | 58.3, 89.2 | 67% → 48% | 3.7 → 3.1 ms |
| Callers 8:1:1, 20 ms, two at once | 26.8, 40.5 | 28.2, 55.5 | 67% → 21% | 3.4 → 2.7 ms |
| 210 calls a second, 50 ms, four at once: all exits nearly full | 65.1, 129.5 | 71.3, 135.4 | 67% → 12% | 3.4 → 2.4 ms |

| What goes wrong | Failed calls, `even` | `local-first` |
| --- | --- | --- |
| One service answers 500 at once, 4 s | 203 of 608 | 7 of 614 |
| One service closes each connection, 4 s | 194 of 582 | 4 of 600 |
| One service falls silent halfway through 8 s | 228 of 1,286 | 6 of 1,268 |
| One exit is lost halfway through 6 s | 0 of 862 | 0 of 921 |
| One relay is killed halfway through 6 s | 128 of 862 | 1 of 918 |

So `local-first` is quicker and lighter where the exits keep up, and far
better where one of them doesn't. It is slower at the end where the callers'
own exit is short of room and the others are not: 13 to 15 ms for the slowest
1% with calls of 20 and 50 ms. Calls first have to wait there before the relay
can tell, and the next ones leave. Where all exits are nearly full, the
slowest 1% began between 106 and 170 ms with `even` and between 123 and 194 ms
with `local-first`, so these runs don't tell the two apart there; the median
is about 6 ms higher.

With the relays further apart, no added work, the median for a group:

| There and back between relays | `even` | `local-first` |
| --- | --- | --- |
| 0.2 ms | 4.7 | 4.0 |
| 2 ms | 7.2 | 4.2 |
| 5 ms | 9.8 | 4.2 |

What a relay knows of another's exit may be old, and it then chooses wrongly
for a while. In a model of the same rule, not on real relays, that costs
little, because each relay counts its own calls there at once. Slowest 1%
begins at, in milliseconds, 10 ms of work on 16 calls at once:

| Case | `even` | News at once | 50 ms old | 200 ms old | 1 s old |
| --- | --- | --- | --- | --- | --- |
| The local exit is overloaded, the others quiet | 30.2 | 29.3 | 29.7 | 29.3 | 28.9 |
| All are busy | 32.5 | 32.0 | 38.5 | 32.7 | 33.2 |
| Nine relays of ten are busy, one is quiet | 30.5 | 29.7 | 30.2 | 30.7 | 30.4 |
| The quiet ones turn ten times slower halfway | 11,196 | 178 | 193 | 328 | 176 |

An older relay beside two new ones with `local-first`, and a new one beside
two older ones, failed no call.

## What is left

- Without a list, the read of 32 members holds Redis for about 1.3 ms. Redis
  runs one script at a time, so about 700 such calls a second fill it. A cache
  inside the script, so that no field is read twice, changed nothing.
- A list helps callers that call often. One call a second from each caller
  reads the group every time.
- With `"local-first"`, a call whose service sends nothing for a second or
  longer, such as a long poll or a long upload, looks like a silent exit when
  it is the exit's only one. Other calls then go elsewhere, one a second
  excepted, until any call is answered.
- With `even`, two of three calls cross to another relay when the members are
  spread over three. A crossing costs one round trip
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
