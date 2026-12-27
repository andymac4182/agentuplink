# Local h3-quinn 0.0.12 patch

The upstream crates.io package [`h3-quinn 0.0.12`](https://crates.io/crates/h3-quinn/0.0.12)
has archive SHA-256 `41dac2c8d40fbb0c18ba9b0293aad69b61d0de96fbdd0b6b286bd83d9392d0cf`.
The unmodified `.cargo_vcs_info.json` records upstream commit
`911f34cd5240f2b581d2fce6c5a5fc27ce23af2b`. The upstream license files are retained.

0.0.12 caches the stream ID but defers a stop while a read is pending.
The peer driver needs to stop a stream even when the peer sends no more
data. Retain the stream directly and poll a cancellation-safe borrowed
`read_chunk` by default or a byte-limited `poll_read` on opted-in links.
Forward a stop synchronously and only once.
Keep the upstream 0-RTT indicator. Recheck idle cancellation, repeated
cancel and independent-stream progress before dropping this patch.

`BidiStream::is_stopped` says whether the peer has sent STOP_SENDING, so that a
request whose caller has given up its answer is not begun. It registers no
waiter, which Quinn would keep until the connection ends if the stream is reset.

A bidirectional send half dropped with a pending frame now resets its own
direction with H3_REQUEST_CANCELLED. Quinn's normal finish on drop would
send FIN after a partial HEADERS or DATA frame, forcing a connection error
for sibling requests. A completed write still finishes normally. A reset
discards the unsent buffer and disarms the drop path. The adapter adds no
new state and leaves unidirectional control streams alone.

A frame goes to Quinn in one write. Upstream writes its header and its payload
apart, and Quinn takes the connection's lock and wakes the connection for each.
The payload is copied behind its header, as Quinn did before. Handing it over
without a copy looks better and is wrong: Quinn keeps it until the peer has
acknowledged it, and our stream budget counts it for as long as it lives, so a
slow reader's stream ended instead of waiting.
`tunnel-masque/src/h3_frames_tests.rs` checks the bytes and that the payload is
let go.

`Connection::with_joined_reads` reads the ordered data already available
in one poll under one Quinn lock. It copies at most the smaller of the
receiver's chunk limit and 47,104 bytes per read. A stalled reader can hold
up to that many bytes outside flow control. Only HTTP/3 links between relays
built with `tunnel-transport/joined-relay-reads` opt in. Zero disables joining.

Quinn can compact thousands of fragments into a single large chunk.
`poll_read` passes the remaining buffer space to its assembler on every
removal, leaving any excess in Quinn under flow control. A reset discards
the rest there. No suffix or unfilled buffer survives in the adapter.
Recheck the compacted-fragment, short-read, stop and mixed-limit tests in
`tunnel-transport/tests/peer_{stalls,carriers}.rs` on upstream changes.
