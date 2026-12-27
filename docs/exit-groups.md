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

Same setup as above, median and where the slowest 1% begins in milliseconds.
The middle of three runs with 32 members and the mean of two with three, with
and without a list in turn:

| Members | Each call reads the group | With a list | Redis for each call | 36 callers at once |
| --- | --- | --- | --- | --- |
| 3 | 5.9, 9.5 | 5.3, 9.4 | 0.67 → 0.55 ms | 1,239 → 1,438 a second |
| 32 | 8.2, 14.4 | 6.2, 10.9 | 1.65 → 0.64 ms | 568 → 1,160 a second |

A call that names an exit on another relay takes 5.4, 7.8 and 0.63 ms of Redis
there. With an exit lost halfway through 6 s at 150 calls a second, no call
failed, with a list or without. With a relay killed halfway, a list changed
nothing either: taking turns, 128 of 923 calls failed with one and 128 of 895
without, and 2 of 840 with a list and `"local-first"` (one run each; see the
table of lost exits and relays below). [When a call may go to another
exit](exit-groups-lost-relay.md) says why, and what helps.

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
   when the other has fewer unanswered calls and this call would likely wait
   here for longer than the other takes. The relay learns how many calls fit
   side by side for each service: calls that took no longer than a lone one,
   give or take what lone ones differ by, show that so many do. While that is
   not known, a call leaves behind three unanswered ones, if the other has at
   least two fewer. Many calls that don't wait for each other are no reason to
   leave, and neither is an exit that is slower even when nothing waits there.
   One call in 128 stays all the same, and one in eight while that goes well,
   so that an exit that recovers or gets more workers gets its calls back.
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

With `cluster.tolerated_unreachable_peers` above 0, both ways pass over an exit
whose relay is [known to be gone](exit-groups-lost-relay.md), until that relay
answers again.

Known limit of both ways: the choice doesn't know how many
[connections](connect.md) a caller already holds, so a CONNECT whose caller has
as many as it may at the chosen exit is refused, even while another exit of the
group has room.

The counts decide only the order. Grants, owners and limits are checked as
with `"even"`. A call is sent once, and an open response never moves.

With all callers on one relay, `"local-first"` leaves the exits of the others
idle until the local one is overloaded. Use `"even"` where every exit should
get the same share, for example to spread a cost.

Together with `share_exit_between_callers`, which `small-256` turns on:

- The one call that finds out whether a silent exit of this relay answers again
  may do so although its caller holds its share there. It is one call at a time
  for each exit and service, and never takes the exit's last free place that way.
- A caller at its share of all exits that answer waits for a place on one of
  them. It is not sent to a silent one.
- A caller that waits for several full exits leaves some of its tenant's waiting
  places to others, as it does on each exit.

### What it gains

The same machine, three relays 0.5 ms apart there and back with one exit each,
150 small calls a second at random moments. Each exit's service works 5 ms on
a call and on eight at once unless the row says otherwise. Delays are the
median and where the slowest 1% begins, in milliseconds. Four rows are the
middle of several runs, even and local first in turn, because calls at random
moments make these differ a lot: nine where all exits are nearly full, three
where the callers are uneven or all at one relay or the exits half full.

| Case | `even` | `local-first` | Crossed | Relays' processor time for a call |
| --- | --- | --- | --- | --- |
| Callers at all relays | 11.4, 14.3 | 10.2, 13.0 | 67% → 2% | 3.6 → 2.2 ms |
| 1 MB download, 60 a second, no work | 16.8, 39.5 | 9.3, 14.1 | 67% → 0% | 13.5 → 6.1 ms |
| 90 open WebSockets beside 100 calls | 11.6, 15.3 | 10.4, 13.2 | 67% → 1% | 8.1 → 4.9 ms |
| One exit takes 100 ms, four at once | 12.2, 1,611 | 10.6, 107 | 66% → 22% | 3.4 → 2.7 ms |
| Two exits of one relay, 5 and 50 ms | 52.8, 76.5 | 10.6, 56.6 | none | 2.1 → 2.0 ms |
| 120 calls a second, 50 ms, four at once: exits half full | 57.4, 70.9 | 55.7, 72.1 | 67% → 12% | 4.4 → 2.8 ms |
| All callers at one relay, 50 ms, four at once: too much for one exit | 57.0, 71.6 | 56.9, 81.3 | 67% → 59% | 3.8 → 3.6 ms |
| Callers 8:1:1, 20 ms, two at once | 27.4, 42.7 | 26.9, 44.3 | 67% → 33% | 3.9 → 3.2 ms |
| 210 calls a second, 50 ms, four at once: all exits nearly full | 60.3, 108.9 | 66.2, 135.1 | 67% → 22% | 3.6 → 2.6 ms |

| What goes wrong | Failed calls, `even` | `local-first` |
| --- | --- | --- |
| One service answers 500 at once, 4 s | 201 of 602 | 8 of 626 |
| One service closes each connection, 4 s | 187 of 562 | 9 of 587 |
| One service falls silent halfway through 8 s | 202 of 1,181 | 6 of 1,221 |
| One exit is lost halfway through 6 s | 0 of 938 | 0 of 933 |
| One relay is killed halfway through 6 s | 128 of 867 | 2 of 894 |

And 32 exits on two relays, each with two services that work on one call at a
time, one of them ten times slower than the other. Half of the calls go to
each. The middle of three runs, for the quick service and the slow one:

| Case | `even` | `local-first` |
| --- | --- | --- |
| Callers at both relays, 300 a second, 5 and 50 ms | 15.4, 28.6 and 61.2, 107.1 | 14.0, 34.2 and 58.9, 77.4 |
| All callers at one relay, 400 a second, 5 and 50 ms | 18.1, 47.9 and 63.3, 93.4 | 15.5, 39.4 and 60.7, 99.2 |
| All callers at one relay, 280 a second, 10 and 100 ms | 20.2, 35.4 and 110.1, 125.7 | 18.5, 29.0 and 109.0, 175.5 |

So `local-first` is quicker and lighter where the exits keep up, and far
better where one of them doesn't. Its slowest 1% are later where the callers'
own exits are short of room: by 2 to 14% in most of these cases, by a quarter
where all exits are nearly full, and by 40% where all callers are at one relay
whose exits are 90% busy with one long call each. Calls have to wait there
before the relay can tell that they do. That is why `even` is the default.

In two of these runs with `even`, 24 and 165 calls were refused with
`ADMISSION_LIMIT`. That is the limit of the relay that the calls enter, 128 at
once, and not of an exit. It fills when something holds every call up. When
Redis was stopped for 0.4 s, at 400 calls a second, 85 to 170 were refused
with `even`, and 92 to 139 with `local-first`. With `max_pending_operations`
at 512 or at 1,024, in one run each, none was refused, and those calls waited
up to 0.9 s instead.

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
