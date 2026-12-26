# Local tungstenite 0.29.0 patch

The upstream crates.io package [`tungstenite 0.29.0`](https://crates.io/crates/tungstenite/0.29.0)
has archive SHA-256 `6c01152af293afb9c7c2a57e4b559c5620b421f6d133261c60dd2d0cdb38e6b8`.
The unmodified `.cargo_vcs_info.json` records upstream commit
`c2921718b76f0ed8c69a895397ed981e4a321f6f`. The upstream license files are retained.

axum's WebSockets, and so every device socket of the relay, use this version.
The exit's own client uses 0.30 from crates.io, unpatched.

Upstream gives each connection its read buffer at the start and never takes one
back that a large message has grown, nor the write buffer. A relay holds
thousands of exits on which nothing moves. The patch changes `src/protocol`:

* The files are upstream's own from its main branch, commit
  `0110ba3bcd13f68624f15190a238045ff73fb8cf` (unreleased 0.30.1). They bring
  writes without moving memory, one random number for each mask and close
  code 1014. Everything outside `src/protocol` stays 0.29.0.
* `frame/buffer.rs` is new. A connection holds a read or write buffer only
  while there is something in it. Its thread lends the buffer and takes it
  back, so nothing is allocated for that. A message is copied out of a buffer
  that is less than a quarter full, so that a small one that is kept for long,
  as for each T3 machine, doesn't hold a whole buffer. For each direction a thread
  keeps one buffer, and others for connections that wait for the rest of a
  frame. `KEPT_SIZE` limits the first one, and the others together: 256 KiB
  here, four times our largest frame. The version prepared for upstream has 2 MiB.
  After 4,096 uses the thread starts with fresh ones, so what a busy time has
  left goes away with the next heartbeats.
* All room is cleared before a stream may write to it, so what one connection
  received does not show up in the buffer of another.
* Frame headers are read and written in fewer steps, which pays for the lending.

Limits on frames and messages are checked as before. Benches, examples and the
TLS features are left out of `Cargo.toml`, with what only they needed.
Recheck an idle connection's buffers after a large message before dropping
this patch.
