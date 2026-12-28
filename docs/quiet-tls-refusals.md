# Quiet TLS and refusal diagnostics (AU-IDLE-07)

This test-only patch is for a tree containing item 5 at `9ae63cb9` and
item 8 at `e25b7849`. The diagnostic feature and its fixture belong to
item 8. Neither is required for the default listener.

Both `refuse_connection` and `accept_tls` take the transport's acceptor.
The fixture passes a `tokio_rustls::TlsAcceptor` at lines 230 and 241.
Switch the constructor at line 223 to `crate::DeviceTlsAcceptor`, the public
name for the same wrapper the helpers use. Keep the client connector, both
calls and the original typed callback unchanged. The loop covers buffered
and quiet TLS at normal and over-capacity admission.

## Integration checks

After both changes are present, apply the diff below once from the repository
root. If the fixture has moved, check the constructor and loop before applying.

```sh
git apply --check docs/quiet-tls-refusals.md
git apply docs/quiet-tls-refusals.md
git diff --check
```

When builds resume, first run the [default transport checks](testing.md#opt-in-idle-tls-on-device-tcp-sockets-au-idle-01).
Then use the same isolated target and one low-priority job for the feature.

```sh
cargo --locked fmt --all -- --check
cargo test --locked -j 1 -p tunnel-transport --features tls-refusal-diagnostics --lib server::refusals::tests:: -- --test-threads=1
cargo test --locked -j 1 -p tunnel-transport --features tls-refusal-diagnostics --test quiet_tls_listener --test origin_pinning -- --test-threads=1
cargo clippy --locked -j 1 -p tunnel-transport --features tls-refusal-diagnostics --all-targets -- -D warnings
```

In each of the four loopback cases the existing fixture must see the client
fail, the device count for `no_common_key_exchange` increase by exactly one
and the handshake finish within its timeout. Keep the limiter assertion on each
over-capacity attempt. The listener tests must still compile the original
`AcceptedSocketOptions` literal and `AuthenticatedH2` callback and exercise
both `DeviceH2` paths. Keep both the Cargo feature and the relay file setting
off by default.

## Source check at `9ae63cb9`

A disposable directory in this worktree held copies of the transport
manifest, `src/lib.rs`, `src/server.rs` and `src/quiet_tls.rs` at their
repository-relative paths. The commands below use that relative directory
as `$scratch`. Only the three marked lines changed from the item 8 test
file. Reversing the patch restored its original bytes. This checks the patch
and formatting only. Joint compilation and execution are still pending.

```sh
(
set -eu
test -n "$scratch" && test -f "$scratch/crates/tunnel-transport/src/server.rs" || exit 1
git show --format= e25b7849 -- crates/tunnel-transport | git apply --no-index --directory="$scratch"
git apply --no-index --directory="$scratch" --check docs/quiet-tls-refusals.md
git apply --no-index --directory="$scratch" docs/quiet-tls-refusals.md
src="$scratch/crates/tunnel-transport/src"
nice -n 15 rustfmt --check --edition 2024 --config skip_children=true "$src/server/refusals/tests.rs" "$src/lib.rs" "$src/server.rs" "$src/server/refusals.rs"
git apply --no-index --directory="$scratch" --reverse docs/quiet-tls-refusals.md
git show e25b7849:crates/tunnel-transport/src/server/refusals/tests.rs | cmp - "$src/server/refusals/tests.rs"
)
```

## Fixture patch

```diff
diff --git a/crates/tunnel-transport/src/server/refusals/tests.rs b/crates/tunnel-transport/src/server/refusals/tests.rs
--- a/crates/tunnel-transport/src/server/refusals/tests.rs
+++ b/crates/tunnel-transport/src/server/refusals/tests.rs
@@ -8,3 +8,3 @@
 use tokio::net::{TcpListener, TcpStream};
-use tokio_rustls::{TlsAcceptor, TlsConnector};
+use tokio_rustls::TlsConnector;
 use tokio_util::sync::CancellationToken;
@@ -209,3 +209,3 @@
     };
-    for over_capacity in [false, true] {
+    for (quiet, over_capacity) in [(false, false), (false, true), (true, false), (true, true)] {
         let before = count();
@@ -222,3 +222,3 @@
             let (tcp, _) = listener.accept().await.expect("accept");
-            let acceptor = TlsAcceptor::from(server.clone());
+            let acceptor = crate::DeviceTlsAcceptor::new(server.clone(), quiet);
             let cancel = CancellationToken::new();
```
