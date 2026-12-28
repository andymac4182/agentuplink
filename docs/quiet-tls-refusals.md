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

Before rolling back, remove the entire `device_quiet_tls` line if the older
relay predates the option. Validate the file with that version of
`tunnel-relay check-serve-config --config PATH`.

## Reading the private scrape

Compare `tunnel_relay_tls_handshakes_refused_total{listener,reason}` before
and after a failure on the **same process**. A series first appears on use
and starts again after a restart. Each classified handshake failure counts
once, including a failure while the listener is full or logging is rate
limited. An unclassified close or timeout adds nothing. A successful TLS
handshake followed by HTTP 503 `CONNECTION_LIMIT` leaves TLS counts unchanged.
The `tunnel_relay_listener_capacity_refusals_total` counter advances when the
listener assigns the connection to the over-capacity path, before TLS. It
can rise alongside the TLS refusal counter. Check the response itself to
confirm that the client received a 503.

A device `no_common_key_exchange` can precede certificate checks. For an
older client, follow the [upgrade guidance](operator.md#4-service-installation-upgrade-backup-and-recovery)
and check the client version. A consumer
`peer_refused_server_certificate_unknown_ca` reports the peer's alert about the
server chain. A generic peer alert cannot establish the underlying cause.
Use the fixed labels only. Keep certificate data, peer addresses and raw
errors out of metrics and logs.

## Acceptance

The [loopback fixture](../crates/tunnel-transport/src/server/refusals/tests.rs)
calls the normal `accept_tls` and over-capacity `refuse_connection` helpers
with both TLS implementations. The consumer quiet case exercises the shared
helper only. Production consumer HTTPS stays buffered with either device
setting.

| Listener | Synthetic failure | Expected reason in each of the four cases |
| --- | --- | --- |
| Device | The client offers no group shared with the device listener | `no_common_key_exchange` |
| Consumer | The client trusts a different issuer | `peer_refused_server_certificate_unknown_ca` |

For each failed handshake, compare the process-wide counters for that
reason before and after both halves finish. Only the expected listener may
increase, by exactly one. Over capacity, also check that the first log
slot was used. The two cases have separate reasons so that an unrelated
certificate test cannot change their deltas.

The [private scrape fixture](../crates/tunnel-relay/tests/m6_listener_capacity_metrics.rs)
starts one relay with the setting omitted and a second with it enabled.
Both use `ServeFile::start` with a two-connection consumer limit. Carry the
expected counts across the two runs in the same test process. Require these
deltas per run, and no extra TLS samples.

| Step | Consumer capacity | Consumer TLS with diagnostics | Device TLS with diagnostics |
| --- | ---: | ---: | ---: |
| Untrusted consumer certificate with room | 0 | +1 | 0 |
| Two held permits and three actual HTTP 503 responses | +3 | 0 | 0 |
| Untrusted consumer certificate with permits still held | +1 | +1 | 0 |
| Device refusals beyond the log burst | 0 | 0 | +22 at the current burst of 20 |

Without diagnostics, require the whole TLS family to be absent at each
scrape. In both builds the consumer client must report an unknown issuer.
The [device socket checks](../crates/tunnel-relay/tests/m6_device_tcp_start_metrics.rs)
continue to use the original typed `ServeConfig::start` entry point.

## Serial checks after build authorization

On macOS use the workspace root, Rust 1.100.1, one low-priority job and one
private target for this worktree. Create the target once at the start of
the authorized run. Reuse it until every authorized check finishes.

```sh
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0
export CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1
CARGO_TARGET_DIR=$(mktemp -d /private/tmp/agentuplink-listeners.XXXXXXXX)
export CARGO_TARGET_DIR
nice -n 15 cargo --locked fmt --all -- --check
nice -n 15 python3 -I -B scripts/settings-since.py --check
nice -n 15 python3 -I -B scripts/test_docs_inventory.py SettingsTable.test_file_only_device_tls_option_belongs_to_the_version_that_reads_it
nice -n 15 python3 -I -B scripts/m6-release-artifact.py docs-inventory
nice -n 15 python3 -I -B deploy/monitoring/validate.py
```

Run the short transport checks first. In the diagnostic build both
`loopback_` tests must run, each with four cases. Check the typed HTTP/2
handoff, pinned origin, capacity refusals, session resumption and permit
release in both builds. The default build must still use the existing
certificate log path.

```sh
(
set -e
test -d "${CARGO_TARGET_DIR:?}"
for mode in default diagnostics; do
    set --
    if [ "$mode" = diagnostics ]; then
        set -- --features tls-refusal-diagnostics
        nice -n 15 cargo test --locked -j 1 -p tunnel-transport "$@" --lib server::refusals::tests:: -- --test-threads=1
    fi
    nice -n 15 cargo test --locked -j 1 -p tunnel-transport "$@" --lib -- --test-threads=1 \
        quiet_tls:: server::accept_error_tests:: \
        server::tests::tls_refusal server::tests::only_certificate \
        server::tests::refusal_phase server::tests::accepted_socket \
        server::tests::invalid_accepted_socket server::tests::invalid_listener_timeouts \
        server::tests::a_connection_refused_for_capacity
    nice -n 15 cargo test --locked -j 1 -p tunnel-transport "$@" --test quiet_tls_listener \
        --test origin_pinning --test m6_listener_capacity \
        --test m6_consumer_resumption --test m6_listener_room \
        --test m7_listener_permits -- --test-threads=1
    nice -n 15 cargo clippy --locked -j 1 -p tunnel-transport "$@" --all-targets -- -D warnings
done
)
```

The [relay scrape](../crates/tunnel-relay/tests/m6_listener_capacity_metrics.rs)
uses an in-memory catalog, synthetic certificates and loopback sockets.
Run this block only when the larger relay checks are authorized. Confirm the
diagnostic family is absent by default. Repeat the
[relay configuration checks](testing.md#opt-in-idle-tls-on-device-tcp-sockets-au-idle-01)
in the same target when authorized.

```sh
(
set -e
test -d "${CARGO_TARGET_DIR:?}"
for mode in default diagnostics; do
    set --
    if [ "$mode" = diagnostics ]; then
        set -- --features tls-refusal-diagnostics
    fi
    nice -n 15 cargo test --locked -j 1 -p tunnel-relay "$@" --lib -- --test-threads=1 \
        tls_refusal_metrics_are_opt_in m6c193_listener_pressure \
        device_quiet_tls_ serve_toml_errors
    nice -n 15 cargo test --locked -j 1 -p tunnel-relay "$@" --test m6_listener_capacity_metrics \
        --test m6_device_tcp_start_metrics -- --test-threads=1
    nice -n 15 cargo clippy --locked -j 1 -p tunnel-relay "$@" --all-targets -- -D warnings
done
)
```

When all work on this target has finished, clean only the directory
created above. Keep the [idle RSS comparisons](idle-exit-measurements.md)
and full WebSocket and HTTP/2 acceptance separate.

```sh
case "${CARGO_TARGET_DIR:?}" in
    /private/tmp/agentuplink-listeners.????????)
        nice -n 15 cargo --locked clean --target-dir "$CARGO_TARGET_DIR"
        ;;
esac
```

## Source check at `9ae63cb9`

The original AU-IDLE-07 review used a disposable copy of the transport
sources and the `e25b7849` diff. The fixture patch at `892aaf9f` applied,
passed formatting and reversed byte for byte. Its three changes now live
in the integrated test. [AU-IDLE-08](tasks.md#idle-connections-on-the-relay)
tracks execution separately from that source review.
