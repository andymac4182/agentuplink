# Measuring idle relay memory per exit

The full fleet measurement for AU-IDLE-02 remains open. Using decimal MB, the target is **200,000,000 bytes of resident relay memory with
20,000 ready exits**. That gives each exit 10,000 bytes (9.77 KiB) including
its share of the fixed process cost. Report both the total and the marginal
cost. The latter alone cannot establish the target.

The later production target is **500–900 MiB** of relay RSS at 20,000 idle
exits, or 25.6–46.1 KiB per exit. A macOS small sample cannot close either
target.

## Compare one change at a time

Use one relay process and the same exit and caller binaries across relay
comparisons. Record each build's commit, feature set, allocator, OS, page
size, CPU assignment and Rust version. Keep the [listener limits](relay-capacity.md#settings-for-20000-exits),
join rate, devices per process, Redis persistence and rotation settings fixed.
All traffic and the dedicated Redis instance stay on loopback. Keep the two
steady device connections and record any temporary third during rotation.

| Case | Control and change | Population and primary measurement |
| --- | --- | --- |
| Default path | The matching main revision and trial revision, with the new key omitted on both | Direct WebSocket, then HTTP/2. Check the wrapper's cost even when the option is off. |
| Quiet TLS | Same trial binary, `device_quiet_tls = false` and `true` | Compare WebSocket at 1,000 and 4,000 exits, then HTTP/2 at 500 and 2,000. Measure resident relay bytes per ready exit. Repeat HTTP/3 and T3 as unchanged controls. |
| Smaller QUIC events | Same base, quiet TLS off, compare default and `--features compact-quic-events` builds of the same revision | HTTP/3 at 500 and 2,000. Check the cost of joining, coalesced packets, busy traffic and re-idling as well as idle RSS. Use WebSocket as an unchanged control. |
| Forwarding client | Same client base, compare its default with an opt-in 16 KiB read buffer from `0c79af10` | Hold one device, first with one forwarding WebSocket, then with 16. Measure the forwarding process per open connection, separately for TCP and UDP. Direct TCP CONNECT bypasses this buffer. Exclude this case from the relay savings. |
| Idle-parked data socket | Same trial binary, `idle_data_park_seconds = 0` and a positive value, WebSocket exits that advertise `idle-data-park-v1` | After the idle window the parked population holds one control socket per exit. Compare 16 and 48 idle WebSocket exits against the default two-socket path. The first call after park includes authenticated data connection setup. Record the device-socket count with RSS so a parked sample is not confused with a two-socket idle population. |
| Lazy-from-start park | Same trial binary, `idle_data_park_seconds = 5`, WebSocket exits that advertise both `idle-data-park-v1` and `idle-data-park-lazy-v1`, with `device_quiet_tls` off and on | The session starts with one control socket. Confirm `lsof` shows 16 and 48 device sockets from ready, then settle 38 seconds and record `ps`, `footprint`, `vmmap --summary` and `heap --sortBySize`. |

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

The [standalone layout checks](testing.md#compact-quic-events) found 208 bytes
per default event and 112 with the feature on. Each retained 32-slot block
would shrink by 3,072 bytes. Check how many blocks remain, the channel
element stride and allocator rounding on each measured build. Two such blocks
per HTTP/3 exit would save 6,144 bytes. Dropping two 4 KiB TLS buffers
would save 8,192 bytes per eligible WebSocket or HTTP/2 exit.

The [historical second mix](relay-capacity.md#measurements) has 4,400
WebSocket, 1,000 HTTP/2, 10,200 HTTP/3 and 4,400 T3 exits. Under those
assumptions, the two changes together account for about 102 MiB of a
1,378 MiB gap between [historical RSS](relay-capacity.md#memory-for-an-exit)
and the 190.73 MiB target. The estimate says nothing about actual residency.
Profile live allocations by transport after measuring RSS,
especially retained certificates, task sizes, HTTP/2 buffers and QUIC queues.

## Collect comparable samples

For a local WebSocket, HTTP/2 or HTTP/3 device trial with no public listener,
use the fleet example's `prepare --step files`, omit the generated `[public]`
table, and use `prepare --step private-catalog` with zero T3 exits. This
explicit mode skips adding a public tenant. Adding one can trigger provider
discovery even with no T3 exits. Require successful preparation, an empty T3
manifest and the exact device counts. Older examples reject this step.
The ordinary `catalog` step remains necessary for the public and mixed
controls. Label the two populations separately.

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

The [QUIC trial](testing.md#compact-quic-events) is off by default.
Keep the forwarding client separate from these relay comparisons.

- **QUIC.** Preserve earlier patches, both licences, upstream archive
  checksum and VCS commit, version 0.11.19 and both lockfiles. A short
  header stays inline. The queued form stores the first header and its
  coalesced tail in one allocation when both are present. Check both
  conversions, packet space and connection ID, both the initial and the
  established paths for trailing bytes, and unchanged order and byte
  accounting. Check peers as well as devices because the patch applies
  across the dependency graph. The vendor crate is excluded from workspace
  tests. Use `cargo test --locked --manifest-path vendor/quinn-proto/Cargo.toml --lib`
  with the trial feature on and off. Check that both builds run
  `packet::queue_tests::event_layout`. Repeat
  `python3 -I -B scripts/m6-release-checks.py --check provenance` and
  the workspace and network gates. A layout assertion cannot establish RSS.
- **Forwarding.** Keep the [1 MiB message limit](../crates/tunnel-exit-node/src/connector/forward.rs)
  and existing protocol rules. Test split reads at 16 KiB ± 1, a complete
  16 KiB read, message limits, empty and maximum UDP datagrams, exact TCP
  bytes and half-close. Use the local
  [TCP and UDP fixtures](../crates/tunnel-relay/tests/public/connect.rs).
  Compare newly opened, used and re-idled connections. The caller uses
  registry tungstenite 0.30.0. The [relay's 0.29.0 patch](../vendor/tungstenite/UPSTREAM_PATCH.md)
  now also frees an empty write buffer and keeps handshake leftover without
  spare read capacity.

## macOS small-sample baseline

On 2026-12-28 at merge `bde2f2ee`, macOS 27.0 arm64, Rust 1.100.1, this
16 GiB host ran a matched loopback sample of the default relay: quiet TLS
off, compact QUIC events off, and `h2-release-router` off. `scripts/relay-fleet.py`
needs Linux `/proc`, so the run used the fleet example's device-only
`private-catalog` fixture for WebSocket, HTTP/2 and HTTP/3. Each count used
a fresh relay, 30 seconds to settle and 30 one-second `ps` RSS samples.
T3 needs `home.fleet.test` and `relay.fleet.test` in the local resolver;
those names did not resolve, and `/etc/hosts` is not writable here.

| Transport | Empty relay RSS | RSS at 16 exits | RSS at 48 exits | Bytes per additional exit |
| --- | ---: | ---: | ---: | ---: |
| WebSocket | 21,151,744 then 17,973,248 | 23,625,728 | 25,116,672 | 46,592 (45.5 KiB) |
| HTTP/2 | 21,102,592 both runs | 25,346,048 | 31,989,760 | 207,616 (202.75 KiB) |
| HTTP/3 | 21,102,592 then 21,086,208 | 24,100,864 | 30,130,176 | 188,416 (184.0 KiB) |
| T3 | — | — | — | unmeasured |

Projecting the historical mix of 4,400 WebSocket, 1,000 HTTP/2 and 10,200
HTTP/3 exits from these slopes, without T3, gives about 2,226 MiB plus a
20 MiB empty relay. Adding the earlier Linux T3 figure of 39 KiB for 4,400
exits, which this Mac did not remeasure, gives about 2,414 MiB. Both
projections sit above the 500–900 MiB band. A 20,000-exit WebSocket-only
projection from the 45.5 KiB slope is about 909 MiB. These are macOS
small-sample projections, not a Linux 20,000-exit measurement.

## macOS idle-parked data-socket sample

On 2026-12-28, macOS 27.0 arm64, Rust 1.100.1, the same device-only
`private-catalog` fixture compared one trial relay binary with
`idle_data_park_seconds = 0` and `idle_data_park_seconds = 5`. Each count
used a fresh relay, 30 seconds to settle plus the park window, and 30
one-second `ps` RSS samples. Device sockets were counted with `lsof` at
each plateau.

| Case | Device sockets at 16 / 48 | Empty relay RSS | RSS at 16 exits | RSS at 48 exits | Bytes per additional exit |
| --- | --- | ---: | ---: | ---: | ---: |
| Default (`idle_data_park_seconds = 0`) | 32 / 96 | 20,135,936 | 25,804,800 | 27,754,496 | 60,928 (59.5 KiB) |
| Parked (`idle_data_park_seconds = 5`) | 16 / 48 | 20,480,000 | 26,378,240 | 28,180,480 | 56,320 (55.0 KiB) |

The parked run held one device socket per exit, so the idle park itself
worked. The RSS slope fell by 4,608 bytes (4.5 KiB) per exit on this
sample. That is not the half-memory cut a closed data socket would suggest
if the second socket were half of the resident cost, and it is not a
20,000-exit result. An earlier unmatched run without socket counts is not
used here.

## Linux arm64 lazy park sample

Source `91a23401`, Rust 1.100.1, Debian Bookworm in Docker Desktop's
Linux arm64 VM, 4 KiB pages and a four-CPU container quota. Each count used a
fresh relay, the direct WebSocket device-only `private-catalog` fixture, and
loopback Redis 7.0.15. The join rate was 100 exits/s. The table reports median
relay RSS from 30 one-second `smaps_rollup` samples, after 30 seconds at
the requested ready count. Every sample held the expected socket count
with zero exit losses, reconnects or ends. Eager data used
`idle_data_park_seconds = 0`. Lazy parking used `idle_data_park_seconds = 5`.

| Case | Device sockets at 256 / 1,024 | RSS at 256 (MiB) | RSS at 1,024 (MiB) | RSS per additional exit (KiB) |
| --- | ---: | ---: | ---: | ---: |
| Eager data socket · glibc | 512 / 2,048 | 41.7 | 73.3 | 42.1 |
| Lazy parking · glibc | 256 / 1,024 | 36.7 | 52.9 | 21.6 |
| Lazy parking + quiet TLS · glibc | 256 / 1,024 | 35.9 | 49.1 | 17.6 |
| Lazy parking + quiet TLS · mimalloc | 256 / 1,024 | 59.9 | 83.2 | 31.1 |
| Lazy parking + quiet TLS · jemalloc | 256 / 1,024 | 64.9 | 75.7 | 14.3 |

On glibc, lazy parking with quiet TLS reduced the measured RSS slope by
58% from the eager setting. It had the lowest absolute RSS at both counts.
The Linux smoke test completed all four HTTP requests and verified one
socket before demand, two after the cold GET with a 256-byte reply and
the cold POST with 64 KiB in each direction, and one after each park
window.

Production requires 500–900 MiB of relay RSS at 20,000 idle exits. The
[physical shard gate](shard-capacity.md) also requires three distinct relay
hosts sharing one Redis, each with 20,000 live exits and 1,000 verified
small HTTP calls in every common full second. Its checker currently counts
active data carriers. A parked fleet needs evidence of ready authenticated
control sessions alongside the verified calls per host.

## macOS lazy-from-start park sample

On 2026-12-29, macOS 27.0 arm64, Rust 1.100.1, the same device-only
`private-catalog` fixture compared one trial relay binary at 16 and 48
WebSocket exits. Default kept `idle_data_park_seconds = 0`. Lazy park set
`idle_data_park_seconds = 5`; current exits advertise both
`idle-data-park-v1` and `idle-data-park-lazy-v1`, so those sessions started
with one control socket. Each count used a fresh relay, 38 seconds to
settle after ready, then `lsof`, `ps`, `footprint`, `vmmap --summary` and
`heap --sortBySize`. `lsof` counted established device-port sockets at
ready and again after settle.

A first default 16-exit `ps` RSS of 21,659,648 sat below the later lazy
16-exit RSS and was discarded. The default row below is the matched rerun.

| Case | Device sockets at 16 / 48 | `ps` RSS at 16 | `ps` RSS at 48 | RSS bytes per additional exit | `footprint` at 16 | `footprint` at 48 | `footprint` bytes per additional exit |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Default (`idle_data_park_seconds = 0`, quiet TLS off) | 32 / 96 | 26,918,912 | 29,507,584 | 80,896 (79.0 KiB) | 8,750,080 | 11,324,621 | 80,454 |
| Lazy park, quiet TLS off | 16 / 48 | 25,264,128 | 26,836,992 | 49,152 (48.0 KiB) | 7,291,904 | 8,815,616 | 47,616 |
| Lazy park, quiet TLS on | 16 / 48 | 25,460,736 | 26,673,152 | 37,888 (37.0 KiB) | 7,455,744 | 8,635,392 | 36,864 |

| Case | `DefaultMallocZone` ALLOCATED at 16 / 48 | ALLOCATED bytes per additional exit | FRAG SIZE at 16 / 48 | FRAG SIZE bytes per additional exit | `heap` live bytes at 16 / 48 | live bytes per additional exit |
| --- | --- | ---: | --- | ---: | --- | ---: |
| Default | 2,248,704 / 3,709,952 | 45,664 | 2,633,728 / 3,728,384 | 34,208 | 2,258,224 / 3,719,936 | 45,679 |
| Lazy park, quiet TLS off | 1,751,040 / 2,509,824 | 23,712 | 2,230,272 / 3,060,736 | 25,952 | 1,761,088 / 2,519,296 | 23,694 |
| Lazy park, quiet TLS on | 1,685,504 / 2,296,832 | 19,104 | 2,377,728 / 2,880,512 | 15,712 | 1,694,624 / 2,306,432 | 19,119 |

Top growing `heap` size classes from 16 to 48 exits:

| Case | Top growing size classes (count delta) |
| --- | --- |
| Default | 48 B (+801), 64 B (+594), 640 B (+352), 96 B (+192), 128 B (+128), 4 KiB (+64) |
| Lazy park, quiet TLS off | 48 B (+384), 64 B (+238), 640 B (+160), 96 B (+128), 128 B (+96), 4 KiB (+31) |
| Lazy park, quiet TLS on | 48 B (+384), 64 B (+235), 640 B (+160), 96 B (+128), 128 B (+94), 4 KiB (+3) |

Lazy-from-start park held one device socket per exit from ready, so the
sample never opened and tore down an initial data socket. On this small
macOS run the lazy quiet-TLS-on slope was the lowest of the three cases.
This is not a 20,000-exit result.

`std::mem::size_of` on this debug lib test: `DeviceSession=1976`,
`RotationRuntime=1480`, `ControlSocketTask=448`, `ControlOutbound=8`,
`DeviceSocket=200`, `SessionPark=120`.

`rustls` 0.24 is still a pre-release (`0.24.0-dev.4` on 2026-12-18). The
workspace pins `rustls` 0.23.49. Current `tokio-rustls` 0.26.6,
`quinn` 0.11.12, `hyper-rustls` 0.27.11, `rustls-platform-verifier` 0.7.1,
`tokio-tungstenite` 0.29/0.30 and `async-tungstenite` 0.35 all require
`rustls` 0.23. A clean upgrade is not available today.

## macOS WebSocket per-socket sample

On 2026-12-28, the same macOS 27.0 arm64 host, Rust 1.100.1, measured
release `tunnel-relay` builds from this revision with the device-only
`private-catalog` fixture. Each count used a fresh relay, 30 seconds to
settle and 30 one-second `ps` RSS samples. The host was not quiet: swap
was about 9.2 GiB used of 10 GiB, so a first pass compressed some idle
RSS. The table below is the second pass, whose 30 samples stayed within
80 KiB of each other on the default and quiet-TLS relays. `footprint`
dirty totals moved with the same slopes. No 20,000-exit run was made.

Tungstenite idle-buffer release is already the default on this tree, so
that row matches the default relay. Quiet TLS stayed opt-in.
`alloc-mimalloc` and `alloc-jemalloc` are opt-in relay features.

| Variant | Empty relay RSS | RSS at 16 exits | RSS at 48 exits | Bytes per additional exit | Projected RSS at 20,000 exits |
| --- | ---: | ---: | ---: | ---: | ---: |
| Default | 20,447,232 | 26,165,248 | 27,918,336 | 54,784 (53.5 KiB) | 1,116,127,232 (1,064.42 MiB) |
| Quiet TLS on | 20,676,608 | 26,017,792 | 27,885,568 | 58,368 (57.0 KiB) | 1,188,036,608 (1,133.00 MiB) |
| Tungstenite idle-buffer shrink | 20,447,232 | 26,165,248 | 27,918,336 | 54,784 (53.5 KiB) | 1,116,127,232 (1,064.42 MiB) |
| mimalloc | 22,429,696 | 28,508,160 | 32,980,992 | 139,776 (136.5 KiB) | 2,817,949,696 (2,687.41 MiB) |
| jemalloc | 23,871,488 | 30,670,848 | 34,766,848 | 128,000 (125.0 KiB) | 2,583,871,488 (2,464.17 MiB) |
| Best combination | 20,447,232 | 26,165,248 | 27,918,336 | 54,784 (53.5 KiB) | 1,116,127,232 (1,064.42 MiB) |

The best combination on this sample is the default path: system
allocator, quiet TLS off, and the vendored tungstenite idle-buffer
release. Quiet TLS did not reduce the 16-to-48 slope. Both allocators
raised empty RSS and the per-exit slope on this small macOS process.
Keep the system allocator and `device_quiet_tls = false` as defaults.
The 1,064 MiB projection remains above the 500–900 MiB band. This is a
macOS small-sample projection, not a Linux 20,000-exit measurement.
