# External consumer test

Use Python 3.11 or newer, Rust 1.100.1 and Redis 7 or newer with TLS
(`redis-server` and `redis-cli`). Run from the checkout root on Linux or macOS.

```sh
python3 -I -B scripts/consumer-smoke/driver.py --checkout "$PWD"
```

The driver creates a disposable workspace outside this repository. The relay
and exit CLI use the pinned releases from crates.io. The test uses
synthetic credentials on loopback. It starts three TLS Redis primaries and
selects the owner of one hash-tagged catalog partition. The three embedded
relays advertise private TCP listeners and discover one another using Redis
membership. No membership server, shared signing key or pre-issued peer
identity is involved.

The test waits for six reachable routes. A single supervised exit connects
through a TCP pass-through with viewer mTLS and independent device key
proof. The fixture provisions the device and its fixed service group in the
catalog. A synthetic OAuth device flow supplies the HTTP caller token. A group
POST begins before the exit is started. It waits for ownership, then
reaches the origin exactly once. A second pending POST loses its grant
during discovery and never reaches the origin. The test sends GET and binary
POST through a non-owner, then routes authenticated GET requests through a
fixed group mount before and after owner handoff. It
checks caller-selected destination refusals, credential isolation, grant
revocation, and the group route's peer forwarding. The test switches new
connections to a third relay while the first drains. It requires the
in-flight POST to finish once, the original CLI to reconnect, and the new
owner to serve traffic.

Pass `--mode checkout` to test a local source revision. This mode also
keeps a second group member's lease live outside the relay directory while
a binary POST reaches the active exit through a peer. The call has four
seconds to finish and must leave exactly one receipt before the synthetic
lease is released. The relay must also refuse early handoff when the only
reserve belongs to that other directory. With `peer-tunnel-smoke` enabled,
a red ingress tunnels both blue peer targets
(owner and landing) over authenticated WSS, and the landing forwards the
inner peer mTLS and HTTP/2 stream to the approved private listener. The host
verifier rejects a bad synthetic bearer. Checkout mode also checks simultaneous first activation
and exit HTTP measurements. Registry 0.2.0 uses single-host provisioning
and the original embedded startup API. That release predates the new
transport and measurement hooks.

Checkout mode carries the workspace's vendored h3, h3-quinn, quinn-proto
and tungstenite overrides in the disposable manifest. It never modifies
upstream sources. Published mode is the default and resolves dependencies from crates.io. The driver resolves the staged
`agentuplink-*` package names at the version declared by `workspace.metadata.release.registry-library-version`.
The manual registry job fails if any package is unavailable. It generates
a lockfile, rejects non-registry dependencies and builds with `--locked`.
