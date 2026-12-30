# Local h3 0.0.9 patch

The upstream crates.io package [`h3 0.0.9`](https://crates.io/crates/h3/0.0.9)
has archive SHA-256 `1f4e2c6a913fc1792a3f22d0e4b6f48378956aec17a6dc5a59b52c2e7138944e`.
The unmodified `.cargo_vcs_info.json` records upstream commit
`e67c8802a56c3763a42ffdd888d30506580b4a24`. The upstream license files are retained.

QPACK borrows literal fields and uses a packed Huffman table to compute
the length before writing directly into the output. Only tests retain the
original encoder for byte comparisons. Decoding borrows contiguous input
and joins fragmented compressed strings only when needed. A table derived
from the encoder handles short symbols, falling back to the original bit
decoder for longer ones and padding. The test build exposes the same
state trait as the optional backend to run both feature configurations.

The stateless decoder keeps a single valid field in a one-element
vector after checking the decoded limit. Multi-field requests use the
original vector growth policy. Reserving extra slots for `:method`
reduced allocations but cost throughput in two Linux peer comparisons.
The tests check limits and complete field values at every input split.

The client exposes `wait_for_remote_goaway` for the private peer driver.
It waits for a validated GOAWAY without opening a new stream. Client and
server connections expose `wait_for_peer_settings` to wait for the peer's
initial SETTINGS. The server records that frame while polling its control
stream, so standalone admission can finish HTTP/3 setup before accepting a
request. A control frame that has been read is no longer lost while the
optional GREASE stream waits for room: that stream goes on by itself
(`poll_control`).
`RequestResolver::transport_stream` lends the transport's stream. The error
adapter identifies a clean remote QUIC application close (code zero) and
exposes a typed timeout predicate.
The server's optional rejection guards reset abandoned requests, including
futures dropped before the first poll. `c246-unresolved-request.patch`
contains those guards. Upstream 0.0.9 now creates `RequestEnd` at accept
time, so the previous change to `server/connection.rs` is no longer needed.

Server accept passes the connection state directly to the frame decoder.
Only externally supplied frame streams need their state reassigned. Both
paths share the same connection-wide budget for ignored frames.

Re-run the M7 GOAWAY and request-cancellation tests whenever this changes.

A header block is written from borrowed fields (`Header::iter`, `encode_fields`)
into a buffer with room for a usual message. Upstream copies the name and the
value of every field into buffers of their own first.

Request and response reads skip zero-length DATA under the existing
frame decoder work limit. These frames carry no bytes and leave the body
open for later payload or trailers. Other frame readers still see DATA
and apply their own ordering rules. Run the `empty_data` regressions.

Keep only the buffered receive halves for the two QPACK streams. Release
the temporary stream classification vector once all three critical streams
are present and no partial headers remain. The setup regression sends a
split type alongside the critical streams before completing it.

Receive buffers hold the first chunk inline and allocate a queue only when
two chunks overlap. The client sender count lives in the existing shared
state allocation. Only senders change it, so dropping the last sender still
closes the connection even if streams or the driver retain that state.
Run the buffer and frame tests and `client_close_only_on_last_sender_drop`.

Reuse parsed URI components when reconstructing requests. A status-only
response skips the allocation for regular headers. Run the header tests.

For small sections the regular header map reserves slots only for fields
after the leading pseudo-fields. Every field still goes through the same
validation. Larger sections keep the up-front capacity check on the full
field count. Run `small_requests_size_the_map_for_regular_fields_only`
and `rejects_too_many_header_fields` as well as the ordering tests.

A 200 response with no other fields uses a static three-byte QPACK block.
Only the exact block takes the client shortcut, and both ends still apply
the decoded field section limit. Run
`status_only_ok_matches_the_general_codec_and_limit` after codec changes.
