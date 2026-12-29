# HTTP/2 transport example

`authenticated_http2` is an HTTP/2-only downstream example. It creates
ephemeral synthetic certificates, configures TLS 1.3 with h2 ALPN and required
client certificates, verifies the server trust/name on the client, and checks
the expected client leaf against an explicit caller policy before admitting a
request body. The example binds only `127.0.0.1:0` and does not import relay
code.

Run on Rust 1.95 or newer:

```sh
cargo +1.95.0 run --locked -p mesh-transport --no-default-features \
  --features http2 --example authenticated_http2
```

The adapter limits streams, headers, flow-control windows, chunks and stream
idle time; the handler also caps each request body at 16 KiB and refuses
unrecognized method/path pairs before admitting the body. The example
completes one synthetic echo, then records a synthetic
write before the client cancels its stream. That second result is uncertain:
the example checks the server-side effect and deliberately does not retry it.
Connection and stream operations use one short deadline and graceful shutdown.
The output includes `caller_policy=accepted`, `server_applied=1`,
`client_outcome=unknown`, and `automatic_replay=0`.

This is a fixture policy to make the identity boundary visible. Applications
must supply their own trust roots, client credentials and authorized peer
identity policy.
