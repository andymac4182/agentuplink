# Experiment: encryption the relay cannot open

A small test for [the design](https://github.com/andymac4182/agentuplink/blob/main/docs/end-to-end-encryption.md):
TLS 1.3 from a browser to a machine, inside the WebSocket that a public address already carries. It
is not part of Agent Uplink, nobody has reviewed it, and nothing here may be used for anything real.

| Part | What it is |
| --- | --- |
| `core` | The app's end: TLS that trusts one pinned certificate, X25519MLKEM768, HTTP/2 inside |
| `wasm` | The same over a browser's WebSocket |
| `tools`, `terminator` | The machine's end. In a product it is part of `tunnel-exit-node` |
| `tools`, `origin` and `line` | A service to call, and a connection with a distance and a recorder |
| `bench` | Both paths side by side in Chromium, through a relay built from this checkout |

```sh
cargo build --release --locked -p tunnel-relay -p tunnel-exit-node    # in the checkout
cd experiments/e2e
cargo build --release -p e2e-tools
CARGO_TARGET_DIR=target-wasm cargo build --profile wasm -p e2e-wasm --target wasm32-unknown-unknown
wasm-bindgen --target web --out-dir bench/page target-wasm/wasm32-unknown-unknown/wasm/e2e_wasm.wasm
# Chromium, playwright-core and redis-server are yours to bring.
PLAYWRIGHT=/directory/with/node_modules/x.js node bench/run.mjs /path/to/chromium 100 5 4 1
```

The numbers are the distance between CloudFront and the relay in milliseconds each way, the one
from a client to CloudFront, the size of a transfer in MiB, and the rounds. `LAST=660` first keeps
one connection for that many seconds, which is longer than a tunnel's data socket lives.

It fails if the relay could read a marker that the sealed path carried, or if a wrong key gets in.

Known gaps: no pairing, no app key, no compression, no early data. `h2` reads a clock that a browser
does not have when a stream is reset, so a cancelled request would stop the page's connection.
