# Demo: runtime operations gate (M6-06)

What this shows, end to end through a real local relay:

1. `tunnel-exit-node connect` is a supervisor with a local, owner-only status
   socket. `tunnel-exit-node status` and `doctor` read it; nothing else can.
2. Every `tunnel-exit-node` subcommand exits with the status
   [runtime.md](../runtime.md#client-exit-codes) publishes, including the new
   `8` (`SUPERVISOR_ABSENT`) and `9` (`SUPERVISOR_RUNNING`).
3. Neither `status` nor `doctor` prints a path, an endpoint, a key, a token,
   a canary or payload bytes.
4. The client and the relay each receive SIGTERM during eight phases.
   The test checks orderly exit, owner release and the outcome of the
   request in flight.

Everything is synthetic. Run from the repository root on macOS or Linux.

## Part A: the supervisor socket, without a relay (2 minutes)

A profile whose relay is a refused port keeps `connect` alive in its
reconnect loop, which is all the supervisor socket needs.

```sh
repo=$PWD
cargo build --locked -p tunnel-exit-node --bin tunnel-exit-node
target=$(cd "${CARGO_TARGET_DIR:-$repo/target}" && pwd -P) || exit 1
export PATH="$target/debug:$PATH"
demo=$(mktemp -d) && chmod 700 "$demo" && cd "$demo"
cat > client.toml <<'EOF'
device_id = "33333333-3333-4333-8333-333333333333"
relay_url = "wss://127.0.0.1:1/v1/tunnel/control"
[credentials]
client_certificate = "credentials/device-cert-chain.pem"
client_key = "credentials/device-key.pem"
server_ca = "credentials/relay-ca.pem"
[reconnect]
initial_delay_ms = 500
max_delay_ms = 2000
EOF
tunnel-exit-node credentials create --config client.toml --csr-out device.csr
# Self-sign a synthetic device certificate for the pending key (demo only):
# the device role SAN names the profile's device_id.
printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\nsubjectAltName=URI:urn:agent-tunnel:device:33333333-3333-4333-8333-333333333333\n' > device-ext.cnf
openssl x509 -req -in device.csr -signkey credentials/device-key.pem -days 1 \
  -extfile device-ext.cnf -out cert.pem 2>/dev/null
tunnel-exit-node credentials import --config client.toml --certificate cert.pem --server-ca cert.pem
```

No supervisor yet:

```console
$ tunnel-exit-node status --config client.toml; echo "exit=$?"
tunnel-exit-node: no supervisor is running for this profile (start `tunnel-exit-node connect`)
exit=8
```

Start one in another terminal (`tunnel-exit-node connect --config client.toml`)
or in the background, then read it:

```console
$ tunnel-exit-node connect --config client.toml --json > connect.log 2>&1 &
$ tunnel-exit-node status --config client.toml
Supervisor: pid=51234 state=backoff sessions=0
Session: none
Last session end: TRANSPORT_ERROR
$ ls -l credentials/supervisor.sock
srw-------  1 you  staff  0 ... credentials/supervisor.sock
$ tunnel-exit-node doctor --config client.toml; echo "exit=$?"
Local configuration, credential key match, permissions, and expiry are healthy.
Supervisor IPC: ok (SUPERVISOR_IPC_OK)
exit=0
$ tunnel-exit-node status --config client.toml --json
{"schema_version":1,"command":"status","ok":true,"result":{"pid":51234,"state":"backoff","device_id":"33333333-3333-4333-8333-333333333333","sessions":0,"attempt":3,"retry_delay_ms":1947,"last_error_code":"TRANSPORT_ERROR","certificate_expires_at_unix":1790434565,"rotation_policy":{"interval_seconds":300,"handshake_timeout_seconds":10,"overlap_seconds":30},"exports":[{"name":"echo","kind":"echo"}],"session":null,"ipc":{"requests_served":4,"peers_refused":0,"bad_requests":1}},"error":null}
```

The supervisor check in `doctor` is informational: `not_running` when no
`connect` is up, and it never changes the exit status.

The profile lock (an exclusive `flock` on `credentials/supervisor.lock`) refuses a second supervisor, and the socket is owner-only:

```console
$ tunnel-exit-node connect --config client.toml; echo "exit=$?"
tunnel-exit-node: another tunnel-exit-node connect is already supervising this profile
exit=9
$ chmod 666 credentials/supervisor.sock
$ tunnel-exit-node status --config client.toml; echo "exit=$?"
tunnel-exit-node: local supervisor IPC refused: the supervisor socket is accessible to other users
exit=3
$ chmod 600 credentials/supervisor.sock
$ kill -TERM %1; wait %1; echo "exit=$?"     # stopped while waiting to reconnect
exit=130
$ ls credentials/supervisor.sock
ls: credentials/supervisor.sock: No such file or directory
```

A SIGKILLed supervisor cannot remove its socket; `status` reads the stale file
as absent (`8`) and the next `connect` replaces it.

Return to the repository root for the automated tests of the supervisor
socket, output redaction and CLI exit codes.

```sh
cd "$repo"
cargo test --locked -p tunnel-exit-node --test ops_gate_cli -- --test-threads=1
```

## Part B — SIGTERM during rotation and recovery

Run this test against a disposable plaintext Redis on database zero.
The fixture provisions a real relay and a synthetic device with the
shared ML-DSA certificate issuer. It uses a 12 second rotation interval.
The build helper selects the `m606-shutdown-client` executable from
Cargo's output. This target compiles the ordinary CLI entry point with
`test-hooks` enabled and leaves the default `tunnel-exit-node` path alone.
The integration test builds the relay itself. The script clears any
inherited `TUNNEL_RELAY_BIN` so it uses that exact Cargo artifact.

```sh
TEST_REDIS_URL=redis://127.0.0.1:63790/ sh scripts/m6-shutdown-phases-verify.sh
```

For each side, the test observes `active`, `preparing`, `quiescing`,
`draining`, `committing`, `aborting` and `retiring` before sending
SIGTERM to that side. It reads the client phase from `status --json`
and the relay phase from the `tunnel_relay_sessions_by_rotation_phase`
metric. The recovery test cuts the active data connection, holds its
replacement and requires both processes to report `recovering` before
each signal. Holding an ordinary rotation past its deadline can end
the session without entering recovery.

A passing run includes 16 `m606-shutdown ok case=` lines, the two
seven-case summaries, two recovery witnesses, `m606-shutdown recovery
matrix ok cases=2`, `test result: ok. 3 passed` and the final
`m6-shutdown-phases-verify: ok`. Each case reports exit latency,
the in-flight echo outcome and owner re-admission time. The test also
checks that the process group is empty and an echo succeeds after
re-admission.

### Local results on 2026-12-30

At `ef137a128` on macOS arm64 with Rust 1.100.1 and disposable Redis,
all 13 CLI tests and all three process tests passed. Each row below
covers two separate signals. Exit time starts at SIGTERM. Re-admission
has a separate clock. For client stops it starts when launching a fresh
client. For relay stops it starts after the relay restarts and measures
the surviving client’s return to ready. The recovery case also checks
the replacement connections. These observations set no deadlines.

| Phase | Client exit (ms) | Client re-admission (ms) | Client echo | Relay exit (ms) | Relay re-admission (ms) | Relay echo |
| --- | ---: | ---: | --- | ---: | ---: | --- |
| active | 9 | 54 | completed | 11 | 125 | completed |
| preparing | 11 | 53 | completed | 9 | 212 | completed |
| quiescing | 7 | 56 | offline | 9 | 355 | offline |
| draining | 10 | 54 | offline | 11 | 338 | offline |
| committing | 7 | 56 | offline | 10 | 258 | offline |
| aborting | 9 | 50 | rejected | 9 | 305 | offline |
| retiring | 8 | 52 | completed | 13 | 285 | completed |
| recovering | 9 | 57 | offline | 9 | 164 | offline |

Every signalled process exited with status 0 and left an empty process
group. The six completed echoes succeeded. The other ten returned
HTTP 503 with `not_dispatched` and either `DEVICE_OFFLINE` (offline)
or `DEVICE_REJECTED` (rejected). A fresh echo succeeded after each
re-admission. The SHA-256 digest of the ordinary client was unchanged.

### Observing a live rotation

To watch a rotation phase by hand against the same relay, keep the script's
work directory (`M606_KEEP_WORKDIR=1`) and poll
`tunnel-exit-node status --config <workdir>/device/client.toml --json` while a
rotation runs: `result.session.phase` moves through `preparing`, `quiescing`,
`draining`, `committing`, `retiring` and back to `active`, and
`rotations_completed` increments.

## Failure recovery

* `status` says `IPC_PATH_TOO_LONG` or `connect` warns `supervisor status IPC
  unavailable`: the socket path beside the key is over 103 bytes (common
  under macOS's long temporary directories). Set `[supervisor] ipc_path` to a
  shorter path in a directory only you can write.
* `status` exits `3` `IPC_UNAUTHORIZED`: the socket or its directory is
  reachable by other users, or owned by someone else. Find who changed it;
  restart `connect` to recreate it `0600`.
* `connect` exits `9` `SUPERVISOR_RUNNING`: another `connect` holds the
  profile. `tunnel-exit-node status` names its pid.
* The matrix script fails a case: the log names the case, both witnessed
  phases and the client's events. Keep the failed log, record the host load
  and investigate the first failing assertion before rerunning.
* Redis keys: each run uses its own namespace (`m606-<side>-<nonce>`) and
  deletes it however the test ends.
