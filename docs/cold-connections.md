# Cold data connections on a distant link

Status: the short wait and the warmed replacement connection are built.
Tracked as [M6-C824](tasks.md).

**With both, a scheduled rotation at 1,050 calls/s refused no call, and most
cold starts refused none. Calls still slow down for about two seconds in a
rotation, and some cold starts take 10 to 20 seconds to reach full speed.**

## The problem

A new connection starts slowly and speeds up over several round trips. At a
200 ms round trip that takes seconds. Until then each call holds one of the
exit's 256 slots for seconds instead of about 0.2 s. At 1,050 calls/s the slots
run out.

It happens when:

- an exit or a caller connects and gets full load at once
- a scheduled rotation moves full load to a new data connection, every 300 s

## What the tunnel does about it

- **It waits.** A call to a full exit [waits briefly](http-proxy.md#when-an-exit-is-full)
  for a slot, with small limits for each exit and tenant. The relay checks the
  grant again after the wait.
- **It warms the replacement.** Over WebSocket, both ends send filler on the
  new data connection before a rotation switches to it, so that it is already
  fast. Both ends must support [`rotate-warm-candidate-v1`](protocol.md#control-messages).
  MASQUE connections are not warmed.

## Results

One exit on local Linux, 26 December 2026. 200 ms of packet delay on the caller
leg and on the exit leg, 1,050 calls/s from 512 callers, 64 KiB each way, no
loss or bandwidth limit.

| One WebSocket rotation in a 45 s run | Runs | Calls refused in each run |
| --- | ---: | --- |
| Before both changes | 3 | 2,047, 4,456 and 8,125 |
| With both | 5 | 0, 0, 0, 0 and 87 |

The 87 came from a slow start-up in the first ten seconds, not from the
rotation. Two of the three runs before the changes also had a slow start-up,
which adds refusals. In the last two runs the slowest second answered 17 and
297 calls, and the longest call took 2.4 s and 3.6 s.

| Cold start at full load, 20 s | Trials | Refused none | Calls refused in the others |
| --- | ---: | ---: | --- |
| Before the wait | 6 | 0 | 119 to 421 |
| With it | 24 | 20 | 7, 400, 494 and 556 |

Half of the trials used WebSocket and half MASQUE HTTP/2. **The wait stops
refusals. It does not make the connection faster:** the slowest 1% of calls in
a good trial still took 2.6 to 2.9 s.

These runs came just before a merge that added WebSockets and settings for
each service to the proxy. They have not been repeated since.

## Slow start-ups

In 3 of the 24 cold starts the connection stayed slow for 10 to 20 seconds.
Recorded sockets point to Linux's CUBIC congestion control. It ends its fast
start when the round trip rises by about 16 ms at this distance, even when no
packet is lost. In the slow trials it ended after about 0.5 MB. In normal ones
it ended after 53 MB or more. Real long links can vary by that much.

The opt-in [`until-loss` setting](long-distance-links.md#keep-a-cold-connection-ramping-up)
avoids that test on TCP device connections. It [prevented the worst of these
starts](long-distance-links.md#what-the-trials-showed), but not every slow one.

## What callers should do

- Raise the load gradually, and retry on `429` after `Retry-After`.
- Put two or more exits in a group. The relay tries another permitted exit
  when one has no free slot. We have not measured this at 1,000 calls/s.
