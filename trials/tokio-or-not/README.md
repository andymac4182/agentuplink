# Trial: one small relay on several async runtimes

Never shipped, outside the product's workspace. It answers one question: what would agentuplink win by leaving tokio?

A caller sends HTTP/1.1 over TLS 1.3, the relay passes the call as a frame over an exit's WebSocket (TLS too), and the
answer comes back in frames with a window of 256 KiB. `wire.rs` (TLS, HTTP heads, frames) is the same code in every lane,
and `body.rs` (one task for each connection) the same in every lane with tasks. No Redis, no sign-in, no HTTP/2.

| Lane | What |
| --- | --- |
| `tokio-today` | tokio's shared workers, with the product's kind of tasks: one owner of all calls, two more tasks for each call |
| `tokio-shared` | tokio's shared workers, one task for each connection |
| `tokio-cores`, `tokio-cores-today` | one current-thread runtime for each core, without and with the product's kind of tasks |
| `compio-uring`, `compio-uring-today`, `compio-epoll` | compio, one runtime for each core |
| `monoio-uring`, `smol-cores` | monoio on io_uring; async-executor with async-io |
| `own-epoll` | a loop of our own on epoll, no tasks and no futures |

    cargo build --release
    # A folder with ca.pem, cert.pem and key.pem for relay.example, in CERTS.
    python3 run.py OUT.jsonl 1.5 8 any 3 tokio-shared,tokio-cores,own-epoll small:closed:64 small:rate:2000:64 mib:closed:4
    python3 table.py OUT.jsonl us calls_s p50 p99
    ./one.sh tokio-shared small:closed:64    # with its system calls a call; needs root and tracefs

The relay runs on processors 0 and 1, callers and exits on 2 and 3. Linux only.
