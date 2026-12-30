# Local quinn-proto 0.11.19 patch

The upstream crates.io package [`quinn-proto 0.11.19`](https://crates.io/crates/quinn-proto/0.11.19)
has archive SHA-256 `0e750cca55fe4f0439a15d0bb529da9651e79993e8e72c61a899a36d462befbe`.
The unmodified `.cargo_vcs_info.json` records upstream commit
`8192ed399a26a6e8f0aba43d10ec8badaa5b905e`. The upstream license files are retained.

Once half of the advertised IDs are consumed, announce each newly available
stream slot, including a single release smaller than one eighth of the
window. Before that, announce them an eighth at a time as upstream does: one
for each finished stream costs a lone call a packet of its own. The application enforces a fixed cap and cannot rely on additional
requests to free more slots. Re-run the M7 stream-capacity checks when
upgrading or removing this patch.

## Probes of a silent peer

`max_probe_wait` caps the wait between two probes of a peer that
acknowledges nothing. RFC 9002 doubles it each time, so a link that was cut
for 3 s stays silent for 6.6 s. It is unset by default. The peer adapter sets
it to one second only where it notices silent peers (task row M7-C244). When
upgrading, re-run `a_link_that_was_cut_off_for_less_than_four_seconds_is_kept`.

## A close on a full link

Upstream `e556fde4` (#2787), not in a release yet. A close was held back like
data while the congestion window was full, and a closed connection reads no
acknowledgement that would free it. So the peer was never told and waited for
its own timeout. Drop this with the first release that has it.

## Taking back a slowdown that was a false alarm

When every packet that was deemed lost arrives after all, CUBIC goes back to
the window it had before, as RFC 9438 section 4.9 describes and TCP on Linux
does. The idea and most of the code are upstream's (`531ca90e`, in no release
yet). Ours differs where a real loss could have been taken back:

- A packet that hasn't arrived within two probe timeouts confirms the
  slowdown for good. Upstream forgets such a packet, so that a late one after
  it can still take the slowdown back.
- A mark from the network (ECN) and a loss in the handshake confirm it too.
- Several mistaken slowdowns in a row are taken back together. Upstream goes
  back to before the last one only.

## Shared H3 flow control

The opt-in `share_stream_receive_window` extension is local to this
workspace and its sister transport. It assumes a fixed H3 stream count
with only clients initiating bidirectional streams. Set byte windows and
stream counts before connecting. Root Cargo patches must select this
copy of Quinn for both ends to gain the progress guarantee.

The peer adapter opts in only for a configured 256 KiB stream body,
a connection body budget of at least 8 MiB and at most 128 request
streams. Other configurations retain their original initial windows.

Let W be the connection window, N the total number of stream slots and
D the configured stream burst. A sender may predate this patch. Initially
advertise S = min(D, max(1024, floor((W - floor(W/8)) / (N + 1)))) on
all streams. Use the same S in the local receive state. For the default
128 bidirectional and 16 unidirectional streams, W is 8 MiB plus 3 KiB,
D is 258 KiB and S is 50,639 bytes. The first flight accommodates one
ordinary MAX_DATA interval even when other streams stop reading. Tiny
windows can be too small for the floor. Ordinary connections retain their
configured stream limits.

The experimental QUIC transport parameter `0x2a4d455348464c31` carries
version 1 on opted-in links. This is a local convention without an IANA
assignment. Both directions must agree on S, W, version and slot counts.
With compatible fixed-window peers only a conservative sender reserve
is possible. Unknown versions receive no extension. A mismatch in W or
slot counts disables the reserve. Never raise the slot count after setup.

For compatible version 1 peers, reserve B = min(floor(S/3), 16,512)
per bidirectional slot, floor(S/8) per unidirectional slot and floor(S/2)
for MAX_DATA. Let U be W minus this reserve. The fixed additional stream
credit E is U - floor(U/3) - S, capped at 32 MiB. If there is insufficient
space, skip the extension. No new payload queue or timer is needed.

The initiating endpoint sends the response credit with its first write.
For an upload, reading B bytes triggers an extended MAX_STREAM_DATA.
Every extended limit is S + E plus bytes consumed, so an update lost or
coalesced on the wire cannot grant the same bytes twice. The sender
subtracts S + E from that limit, saturating at zero, to estimate bytes
consumed. Only the remaining outstanding bytes count against its local
read-ahead cap. A fully consumed open stream no longer ties up a loan.

On a crowded link where all active first bursts would exceed the send
window, a new writer is limited to 2B until the reader consumes 2B.
The delay target T is the larger of D and W times the minimum RTT
above 3 ms divided by 154 ms, with the RTT contribution capped at W.
A shorter sample can reduce future writes without retracting wire credit.

Let R be the remaining connection credit above the reserve plus this
stream's outstanding bytes. Counting those bytes back into R makes a
stream's allowance independent of how many writes its data is split into.
A stream that has consumed less than D can use spare room above three
quarters of U, or one fifth of R divided among the open send streams,
whichever is larger. Its target is T. After consuming D it may use one
fifth of R and its target is at least U/6. This lets a draining stream
use a short, fast path without front-loading the same credit to every
new reader. Give each allowance a floor of 2B, then take the smallest
of that allowance, the target, S + E and max(2D, bytes consumed).

All these caps are local to the sender. The wire format and absolute
memory limits are unchanged. Already delivered bytes cannot be revoked.
These fractions are workload trade-offs. Test both idle bulk throughput
and latency under pressure on the actual inter-host path.

A write may spend the larger of the remaining connection surplus and
the unused part of this stream's protected share. Ordinary QUIC and
local send limits always apply. MAX_STREAM_DATA, MAX_DATA above the
reserve and cancellation wake blocked writers. The reserve protects
transport progress within a connection. Application-owned buffers and
multiple simultaneous connections need independent budgets.

## STREAM packet assembly and ordered ACKs

Copy a STREAM range directly from the newest segment when possible.
For split frames, walk the send queue once per frame. Ordered ACKs
without gaps advance the front directly. Reordered ACKs still use the
range set. A drained stream can reuse four empty segment descriptors
without retaining any payload. A larger deque shrinks at most once
per ACK. Reset and discard still release the queue.

## Empty writes

Writing nothing only tells whether a stream was stopped or closed. Upstream
puts the stream on the blocked or the pending list even then. The relays ask
this way whether the caller of a waiting request has given up its answer.

Re-run `connection::send_buffer::tests` and the peer stall and loss
tests when updating either vendored copy.

Connection credit wakes only the writers that can use it. Each writer
retains its next surplus threshold, with separate waits for reader credit
and a change in the writer count. A credit-only packet can remember one
MAX_STREAM_DATA and MAX_DATA inline. Additional control frames promote
that record to the full retransmission set. Test mixed packets, loss and
stream completion when updating these changes.

## Switching receive modes

In `src/connection/assembler.rs`, ordered compaction starts at the number of
bytes already delivered. Overlapping retransmissions can otherwise bring a
consumed prefix back when an ordered header read is followed by an unordered
body read. Once unordered, the byte count can include data past a gap, so
compaction still starts at zero. See also the
[upstream ordering fix](https://github.com/quinn-rs/quinn/commit/38b9f52fd7b545cc2d3fa81bc2fbaed072fae0f4).

In `src/connection/streams/recv.rs`, validate the requested mode before
removing the receive stream from the map. A rejected attempt to switch back
to ordered reads must leave the stream, its unread bytes and flow credit
available to a subsequent unordered read. The three regression tests cover
overlap, a gap below the count, and retry after an invalid switch.

`poll_transmit` frees the caller's send buffer when it finds nothing to send
and nothing is in flight. quinn keeps that buffer for the life of a connection
at ten datagrams, 13 KB, so an idle one held it for nothing.

## Compact connection events (AU-QUIC-EVENTS-01)

This local experiment is **off by default**. The upstream crate, revision
and archive digest are recorded above. Inspect the separate Agent Uplink
change with
`git diff 1dc99ff4178880b47cb7b457557877eda4c07b0c 65ce20bb736d8b00cef2a6083595a7243aa97ea2 -- vendor/quinn-proto`.
It boxed non-short headers during partial decoding and boxed any datagram
remainder separately. This implementation takes only the storage idea.

`tunnel-relay/compact-quic-events` forwards through `tunnel-masque` to
`quinn-proto/compact-quic-events`. Cargo unifies this feature for the patched
Quinn used by both device and private HTTP/3 in the same build. Compile the
control and experimental relays separately. No wire setting or matching
remote build is needed.

Only a datagram routed to an existing connection is packed. Short headers
keep the spin bit and destination ID inline. A single long header gets one
box. A coalesced datagram puts its first header and remaining `BytesMut`
handle together in one box. The cursor and bytes move intact. Unpacking
restores the original input to the same receive logic. Pending admissions
drain directly to that logic. Initial admission, rejected packets before
routing and subsequent packet decoding do not pay for queue storage.
`PartialDecode`, `ProtectedHeader`, `Incoming` and all public signatures
stay as before. The public `DatagramEvent::NewConnection` stays inline.

When updating Quinn, check the wrapper and channel block size again. Run
the [layout, allocation and delivery tests](../../docs/testing.md#compact-quic-events)
in both builds. Measure idle relay RSS independently.

## Allocate remote stream entries on first use

The advertised stream counts are credit. They no longer prepopulate the
send and receive maps at connection setup or when a stream closes. A
STREAM, RESET_STREAM, MAX_STREAM_DATA or STOP_SENDING that opens a remote
stream prepares its entries and any lower IDs implicitly opened in the
same direction. Validate the limit before filling the gap. Keep the
allocation cursor after a stream closes so delayed frames cannot recreate it.
Explicit access to a permitted ID can prepare slots before the first frame
without reporting a stream opening, including after 0-RTT rejection.

The first use of a high stream ID can still allocate the full negotiated
window. Map capacity and recycled receive state can remain after a burst.
Run the stream tests, idle layout reports and peer stall checks when updating.

## Single-packet Initial fixtures

With rustls 0.23.49 the default AWS-LC hybrid key share splits the
ClientHello across two Initial packets. The seven padding, amplification,
incoming-buffer and Retry cases that count packets or pending connections
use a test client that offers only X25519 to preserve their single-Initial
precondition. Other tests and all production clients keep their defaults.

## AWS-LC

The default and legacy Rustls features select AWS-LC. This fork also uses
AWS-LC for QUIC tokens and test certificates, without a target-specific
Ring dependency. The standalone H3 tests patch Quinn to this same fork.
Run `python3 scripts/check-crypto-provider.py` after refreshing either crate.

## Refused Initial datagrams

The default AWS-LC ClientHello can span multiple QUIC Initial datagrams.
After an application refuses a connection, the next datagram of the same
flight could claim a newly released slot and wait for a client that had
already received CONNECTION_REFUSED. Preserve the refusal for up to three
seconds using the local and remote addresses, version and both connection
IDs. Only explicit refusals populate the queue, at most 64 per endpoint.
A repeated datagram reuses the normal refusal response without extending
the deadline. A fresh connection ID is immediately eligible for admission.
Run `refused_initial_cannot_claim_a_released_slot` and the manual refusal
and Retry tests on upgrades.

## Reassembled TLS input

Following [mount-rs 39419043](https://github.com/andymac4182/mount-rs/commit/394190438da48a61e59ea416d65626354cbd4d61),
pass the packet number space of each reassembled CRYPTO chunk through
`Session::read_handshake_in_space`. Its default forwards to existing
session implementations. The Rustls adapter calls `read_hs_in_space`
with the original space so Rustls can enforce handshake message alignment.
Legacy callers continue in the most recently reported space, starting
in Initial. Both default and compact event queues must pass the shared
packet space and packet fragmentation tests on the pinned Rustls 0.23.49.
