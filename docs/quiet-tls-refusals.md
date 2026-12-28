# Quiet device TLS and refusal diagnostics

The two options are independent. Both are off by default.

| Choice | How to select it | What changes |
| --- | --- | --- |
| Device TLS | Top-level `device_quiet_tls = true` in the relay file read by `serve` | The relay uses unbuffered TLS on its own device TCP listener. Omission and `false` keep buffered TLS. Consumer HTTPS stays buffered. |
| Refusal diagnostics | Build the relay with `--features tls-refusal-diagnostics` | The private scrape gains a counter for classified TLS failures on the consumer and device listeners. The default build omits the family. |

The file setting applies at startup. It requires the relay's own device
listener. Embedded and public-only relays cannot enable it. QUIC, peers and
upstream TLS termination are outside this setting. Existing `ServeConfig`
literals and the original `AuthenticatedH2` callback keep the buffered path.
To retain an explicit opt-in, use [`ServeFile` through startup](testing.md#opt-in-idle-tls-on-device-tcp-sockets-au-idle-01).

## Reading the private scrape

Compare `tunnel_relay_tls_handshakes_refused_total{listener,reason}` before
and after a failure on the **same process**. A series first appears on use
and starts again after a restart. Each classified handshake failure counts
once, including a failure while the listener is full or logging is rate
limited. An unclassified close or timeout adds nothing. A successful TLS
handshake followed by HTTP 503 `CONNECTION_LIMIT` leaves TLS counts unchanged.
Check `tunnel_relay_listener_capacity_refusals_total` for admission pressure.

A device `no_common_key_exchange` can precede certificate checks. For an
older client, follow the [upgrade guidance](operator.md#4-service-installation-upgrade-backup-and-recovery)
and check the client version. A consumer
`peer_refused_server_certificate_unknown_ca` reports the peer's alert about the
server chain. A generic peer alert cannot establish the underlying cause.
Use the fixed labels only. Keep certificate data, peer addresses and raw
errors out of metrics and logs.

## Acceptance

The [loopback fixture](../crates/tunnel-transport/src/server/refusals/tests.rs)
drives `accept_tls` and `refuse_connection` directly. For both buffered and
quiet TLS, require one device `no_common_key_exchange` increment per failed
handshake in each path. The over-capacity case also consumes one log slot.
Use the [relay scrape](../crates/tunnel-relay/tests/m6_listener_capacity_metrics.rs)
to verify the public listener names, consumer alert and capacity distinction.
These are synthetic loopback checks, independent of Redis.

Run the [default and typed listener checks](testing.md#opt-in-idle-tls-on-device-tcp-sockets-au-idle-01)
and these focused commands serially in the isolated target when builds resume.

```sh
nice -n 15 cargo test --locked -j 1 -p tunnel-transport --features tls-refusal-diagnostics --lib server::refusals::tests:: -- --test-threads=1
nice -n 15 cargo test --locked -j 1 -p tunnel-relay --test m6_listener_capacity_metrics -- --test-threads=1
nice -n 15 cargo test --locked -j 1 -p tunnel-relay --features tls-refusal-diagnostics --test m6_listener_capacity_metrics -- --test-threads=1
```

## Source check at `9ae63cb9`

The original AU-IDLE-07 review used a disposable copy of the transport
sources and the `e25b7849` diff. The fixture patch at `892aaf9f` applied,
passed formatting and reversed byte for byte. Its three changes now live
in the integrated test. [AU-IDLE-08](tasks.md#idle-connections-on-the-relay)
tracks execution separately from that source review.
