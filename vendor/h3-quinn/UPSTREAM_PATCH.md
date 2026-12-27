# Local h3-quinn 0.0.12 patch

The upstream crates.io package [`h3-quinn 0.0.12`](https://crates.io/crates/h3-quinn/0.0.12)
has archive SHA-256 `41dac2c8d40fbb0c18ba9b0293aad69b61d0de96fbdd0b6b286bd83d9392d0cf`.
The unmodified `.cargo_vcs_info.json` records upstream commit
`911f34cd5240f2b581d2fce6c5a5fc27ce23af2b`. The upstream license files are retained.

0.0.12 caches the stream ID but defers a stop while a read is pending.
The peer driver needs to stop a stream even when the peer sends no more
data. Retain the stream directly and poll a cancellation-safe borrowed
`read_chunk` by default or `read_chunks` on opted-in links. Forward a stop synchronously and only once.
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

`Connection::with_joined_reads` lets a read join up to 32 chunks that have
already arrived, within the most bytes its caller takes at once. Quinn keeps every packet as a chunk of its own, so a large
body otherwise costs a lock of the connection, a timer and the caller's
accounting for every 1.4 KB. A read never waits for more than the first
chunk, and a chunk alone isn't copied. A stream that is no longer read can
hold those 32 packets outside flow control, where it holds one without the
option. Only HTTP/3 links between relays built with
`tunnel-transport/joined-relay-reads` opt in. The adapter splits any excess
at the requested byte limit and returns the remainder in order before
reading more. Below 2,400 bytes Quinn splits a single chunk directly.
Zero disables joining. Stopping the stream discards any retained suffix.
