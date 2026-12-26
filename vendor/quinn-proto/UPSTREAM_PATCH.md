# Local quinn-proto 0.11.19 patch

The upstream crates.io package [`quinn-proto 0.11.19`](https://crates.io/crates/quinn-proto/0.11.19)
has archive SHA-256 `0e750cca55fe4f0439a15d0bb529da9651e79993e8e72c61a899a36d462befbe`.
The unmodified `.cargo_vcs_info.json` records upstream commit
`8192ed399a26a6e8f0aba43d10ec8badaa5b905e`. The upstream license files are retained.

When all advertised IDs are consumed, announce each newly available
stream slot, including a single release smaller than one eighth of the
window. The application enforces a fixed cap and cannot rely on additional
requests to free more slots. Re-run the M7 stream-capacity checks when
upgrading or removing this patch.

## Shared H3 flow control

The opt-in `share_stream_receive_window` extension is local to this
workspace and its sister transport. It assumes a fixed H3 stream count
with only clients initiating bidirectional streams. Set byte windows and
stream counts before connecting. Root Cargo patches must select this
copy of Quinn for both ends to gain the progress guarantee.

Let W be the advertised connection window, S the initial stream window,
N the number of usable request and unidirectional slots, B = floor(S/8)
and U = floor(S/2). On matching peers each stream can advance by B,
which is sufficient to elicit the next MAX_STREAM_DATA. Reserve N times
B, a MAX_DATA increment U, and the outstanding extra stream credit.
Leave S + U outside this reserve for a fresh burst after a prior transfer.
Lend at most 32 MiB in total and always stay within W. An idle connection
allocates no payload buffers for that allowance.

The sender can spend surplus normally. Under pressure the send limit is
the larger of the surplus and this stream's remaining share plus explicit
reader grants, still bounded by real QUIC and local send limits. A locally
paused writer wakes on a sufficient MAX_DATA increase, on new stream
credit, or on cancellation. The receiver grants up to one additional
window after S/32 bytes have been consumed and makes the rest available
after S/2. A borrower that stops reading retains its grant until its
receive half retires. Stopping a read before FIN or reset does not return
the grant early. There is no tenant identity at this layer.

A previous fixed-window Quinn reader can use the sender reserve if its
limits fit, allowing for its larger W/8 credit update. Different aggregate
windows or slot counts retain ordinary QUIC behavior. An old sender can
still stall its traffic direction. Upgrade both endpoints before relying
on progress under full load. Limits on application-owned data are separate.

The first RTT sample enables lending. The target per-stream window is
the connection budget times the minimum observed RTT divided by 160 ms,
clamped between S and W. At the 8 MiB default this keeps the first 258 KiB
on short paths, permits about 512 KiB at 10 ms and makes the full spare
pool available at 80 ms. The 160 ms scale is a policy choice from a
loopback bulk-plus-echo comparison. It is not a rate measurement. A
larger explicit connection budget scales the target. A lower minimum
limits future grants only. Retest concurrent small-request latency and
bulk throughput on the actual inter-host paths before changing it.
