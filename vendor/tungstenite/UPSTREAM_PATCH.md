# Local tungstenite 0.29.0 patch

The upstream crates.io package [`tungstenite 0.29.0`](https://crates.io/crates/tungstenite/0.29.0)
has archive SHA-256 `6c01152af293afb9c7c2a57e4b559c5620b421f6d133261c60dd2d0cdb38e6b8`.
The unmodified `.cargo_vcs_info.json` records upstream commit
`c2921718b76f0ed8c69a895397ed981e4a321f6f`. The upstream license files are retained.

axum's WebSockets, and so every device socket of the relay, use this version.
The exit's own client uses 0.30 from crates.io, unpatched.

Upstream gives each connection its read buffer at the start and never takes one
back that a large message has grown, nor the write buffer. A relay holds
thousands of exits on which nothing moves. With the patch, in
`src/protocol/frame/mod.rs`:

* While no frame is on its way a connection has no read buffer. The first read
  of a frame goes to one buffer for the thread and only what arrived is copied.
* Handshake leftover passed to `from_partially_read` keeps only those bytes.
  An empty leftover allocates nothing. After a complete frame, spare read
  capacity beyond the leftover is released.
* An empty write buffer is freed. A later write grows it again on demand.

A server also finishes the Close handshake in `src/protocol/mod.rs` only after
the automatic reply is queued and the underlying stream is flushed. A blocked
Close flush stays pending so a reader or writer can resume without repeating a
prefix. Upstream 0.29.0 treated a successful codec write as the end of the
handshake, which dropped Close bytes held by a buffering writer.

Limits on frames and messages are checked as before. Benches, examples and the
TLS features are left out of `Cargo.toml`, with what only they needed.
Recheck an idle connection's buffers after a large message before dropping
this patch. Recheck a buffered Close after a peer shutdown before dropping the
flush change.

The two unlimited-size fallbacks use the standard `usize::MAX` constant
in place of the deprecated function. Explicit limits are unchanged.
