# Measuring idle relay memory per exit

AU-IDLE-02 is a plan. No fleet or performance run has taken place on this
branch. Using decimal MB, the target is **200,000,000 bytes of resident relay memory with
20,000 ready exits**. That gives each exit 10,000 bytes (9.77 KiB) including
its share of the fixed process cost. Report both the total and the marginal
cost. The latter alone cannot establish the target.

## Compare one change at a time

Use one relay process and the same exit and caller binaries across relay
comparisons. Record each build's commit, feature set, allocator, OS, page
size, CPU assignment and Rust version. Keep the [listener limits](relay-capacity.md#settings-for-20000-exits),
join rate, devices per process, Redis persistence and rotation settings fixed.
All traffic and the dedicated Redis instance stay on loopback. Keep the two
steady device connections and record any temporary third during rotation.

| Case | Control and change | Population and primary measurement |
| --- | --- | --- |
| Default path | `d9e25628` and `9ae63cb9`, omit the new key on both | Direct WebSocket, then HTTP/2. Check the wrapper's cost even when the option is off. |
| Quiet TLS | Same `9ae63cb9` binary, `device_quiet_tls = false` and `true` | Compare WebSocket at 1,000 and 4,000 exits, then HTTP/2 at 500 and 2,000. Measure resident relay bytes per ready exit. Repeat HTTP/3 and T3 as unchanged controls. |
| Smaller QUIC events | Same base, quiet TLS off, compare a control build with a separate opt-in adaptation of `65ce20bb` | HTTP/3 at 500 and 2,000. Check the cost of joining, coalesced packets, busy traffic and re-idling as well as idle RSS. Use WebSocket as an unchanged control. |
| Forwarding client | Same client base, compare its default with an opt-in 16 KiB read buffer from `0c79af10` | Hold one device, first with one forwarding WebSocket, then with 16. Measure the forwarding process per open connection, separately for TCP and UDP. Direct TCP CONNECT bypasses this buffer. Exclude this case from the relay savings. |

For the TLS comparison start the relay via `serve` with the prepared file
and change only the top-level `device_quiet_tls` setting. Check both modes
through [listener acceptance](testing.md#opt-in-idle-tls-on-device-tcp-sockets-au-idle-01)
first. The typed production cluster harness always selects buffered TLS.

[The fleet](../crates/tunnel-test-harness/examples/relay_fleet/exits.rs)
starts device supervisors or T3 connectors. T3 uses the
[public listener](../crates/tunnel-public/src/service.rs). The
[forward command](../crates/tunnel-exit-node/src/connector/forward.rs)
opens a caller's connection on demand. Connecting more idle exits does not
create these forwarding sockets.

Treat the source sizes as hypotheses. Two 4 KiB TLS buffers give 8,192 bytes
per eligible exit. If each of two QUIC queues retains one 32-slot block and
the queued element shrinks from 208 to 128 bytes, the difference is 5,120
bytes per HTTP/3 exit. Verify the actual channel element, block count and
allocator rounding on the measured build. The [historical second mix](relay-capacity.md#measurements)
has 4,400 WebSocket, 1,000 HTTP/2, 10,200 HTTP/3 and 4,400 T3 exits.
Those two estimates together give about 92 MiB for this mix. Even that full
reduction would leave most of the gap from the [historical 1,569 MiB](relay-capacity.md#memory-for-an-exit)
to 190.73 MiB. Profile live allocations by transport after measuring RSS,
especially retained certificates, task sizes, HTTP/2 buffers and QUIC queues.

## Collect comparable samples

1. On a quiet local host, alternate fresh processes in A/B then B/A order.
   Start with small connected counts. For the two sizes above, use the larger
   count of one kind with `--steps 0.25,1 --rate 100 --idle 60` and no calls
   in [relay-fleet.py](../scripts/relay-fleet.py). Supply explicit `--relay`
   and `--program` paths from the isolated target. Keep `--device-host` unset
   for loopback. T3 requires its test names to resolve locally. Check the
   listener address, PID and Redis isolation before counting a run.
2. Sample the ready, empty relay before the first join. For each plateau,
   allow 30 seconds to settle, then retain individual RSS samples every
   second for 30 seconds. The existing script uses Linux affinity and
   `/proc` and reports one rounded MiB endpoint. Add raw sampling before
   running it. On Linux, use the relay PID's `smaps_rollup` Rss in KiB
   multiplied by 1,024. A macOS run needs native process sampling and a
   compatible driver. Keep results by OS separate. Record Redis, exits,
   kernel socket memory, high-water marks and allocator statistics separately.
3. Require the requested ready count for each transport throughout sampling
   and no loss, reconnect, ended exit, pending join or swap. Separate rotation
   intervals from steady state. Preserve failed attempts with their reasons.
   Compute `(median RSS high − median RSS low) / (ready high − ready low)`
   in bytes per additional exit. Compare paired slopes, absolute RSS and
   run-to-run spread. Repeat with a fresh high-count process to check how
   much memory survived the earlier join wave.
4. In separate runs check the first request after idle, exact replies to
   small and 64 KiB transfers both ways, p50/p99, CPU, shutdown, rotation
   and memory after returning to idle. Confirm which exits answered. A
   successful aggregate count alone cannot show that all woke. Only after
   separate comparisons, measure 20,000 direct WebSocket exits and the
   20,000-exit historical mix as distinct populations. Run each applicable
   change alone, then together. Report absolute idle RSS including the empty
   relay, the sample range, the number of ready exits and the gap to target.
5. Keep run IDs, commits, settings, counts and raw samples with the
   [run log](testing.md#current-bootstrap-checks). Record conclusions in
   [the tracker](tasks.md#idle-connections-on-the-relay). Never include
   credentials, payloads or fixture files.

## Candidate checks before measuring

Neither follow-up patch is applied. Both source commits change behavior
unconditionally. Any trial needs a separate opt-in with the current default
unchanged.

- **QUIC.** Keep the four source edits and the
  [quinn-proto patch record](../vendor/quinn-proto/UPSTREAM_PATCH.md)
  together. Preserve earlier patches, both licences, upstream archive
  checksum and VCS commit, version 0.11.19 and both lockfiles. The new
  representation boxes long headers and any coalesced tail. Check both
  conversions, packet space and connection ID, both the initial and the
  established paths for trailing bytes, and unchanged order and byte
  accounting. Check peers as well as devices because the patch applies
  across the dependency graph. The vendor crate is excluded from workspace
  tests. Use `cargo test --locked --manifest-path vendor/quinn-proto/Cargo.toml --lib`
  with the trial feature on and off. Check that the enabled build runs
  `shared::tests::a_queued_event_is_small`. Repeat
  `python3 -I -B scripts/m6-release-checks.py --check provenance` and
  the workspace and network gates. A layout assertion cannot establish RSS.
- **Forwarding.** Keep the [1 MiB message limit](../crates/tunnel-exit-node/src/connector/forward.rs)
  and existing protocol rules. Test split reads at 16 KiB ± 1, a complete
  16 KiB read, message limits, empty and maximum UDP datagrams, exact TCP
  bytes and half-close. Use the local
  [TCP and UDP fixtures](../crates/tunnel-relay/tests/public/connect.rs).
  Compare newly opened, used and re-idled connections. The caller uses
  registry tungstenite 0.30.0. The [relay's 0.29.0 patch](../vendor/tungstenite/UPSTREAM_PATCH.md)
  stays unchanged.
