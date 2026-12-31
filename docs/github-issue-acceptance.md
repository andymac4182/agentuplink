# GitHub issue acceptance

Open issue inventory from 2026-12-29 at `c4d5e38b`. Each GitHub issue
owns its acceptance criteria. Record the verified revision, command or
hosted run, and any remaining criteria on the issue before closing it.
The repository task tracker records local follow-ups and proof coverage.

The links preserve the original baseline, subsequent scope and completed
issues. On 2026-12-31 the open issues were #3–9, #344, #371–372,
#379–389, #403–409 and #411–412. For current status use the closure
receipts below and the
[live GitHub backlog](https://github.com/andymac4182/agentuplink/issues?q=is%3Aissue%20is%3Aopen).

## Workspace-wide acceptance

- **Redis RESP2**. Verify operations through the shared client against
  disposable Redis. The compatibility inventory must cover command
  families, binary request arguments, every RESP2 reply type and
  connection-scoped modes. Record pipeline, error and recovery cases with
  the Redis version and exact source revision. Track the work in
  `REDIS-RESP2-01`.
- **Formal verification**. Every shared crate and every other workspace
  crate requires Lean theorems and Kani harnesses for named production
  invariants. Run both tools against the complete inventory, including
  the separate Redis catalog suite. Track results in `CRATE-13`.
- **Rust build performance**. Check crate dependencies, Cargo feature
  composition and CI entry points for avoidable builds. Compare matched
  cold, warm, and affected-crate Cargo runs with test and proof coverage
  intact. Track the work in `CRATE-BUILD-01`.

## Product milestones

- [#1 M1: Axum multi-user tunnel with CLI mTLS](https://github.com/andymac4182/agentuplink/issues/1)
- [#2 M2: Ordered streams and drain-before-handover rotation](https://github.com/andymac4182/agentuplink/issues/2)
- [#3 M3: MCP stdio and Streamable HTTP adapters](https://github.com/andymac4182/agentuplink/issues/3)
- [#4 M4: Shared filesystem API with Files SDK, Mastra, AI SDK and just-bash](https://github.com/andymac4182/agentuplink/issues/4)
- [#5 M5: CUA computer-use adapter](https://github.com/andymac4182/agentuplink/issues/5)
- [#6 M6: Clustered private alpha reliability and release artifacts](https://github.com/andymac4182/agentuplink/issues/6)
- [#7 M7: HTTP/3 mTLS relay cluster and Redis public-key distribution](https://github.com/andymac4182/agentuplink/issues/7)
- [#8 M8: ACP over HTTP to CLI-supervised desktop agents](https://github.com/andymac4182/agentuplink/issues/8)
- [#9 CLI operations, lifecycle supervision and diagnostics](https://github.com/andymac4182/agentuplink/issues/9)

## Deployment and caller identities

- [#403 Run the stock relay behind an HTTPS reverse proxy](https://github.com/andymac4182/agentuplink/issues/403)
- [#404 Share caller authentication across HTTP and WebSocket admission](https://github.com/andymac4182/agentuplink/issues/404)
- [#405 Admit verified services and trusted proxy assertions](https://github.com/andymac4182/agentuplink/issues/405)
- [#406 Preserve delegated user context alongside service or staff identity](https://github.com/andymac4182/agentuplink/issues/406)
- [#407 Refresh gateway credentials on every device WebSocket handshake](https://github.com/andymac4182/agentuplink/issues/407)
- [#408 Carry viewer mTLS through multiple trusted hops](https://github.com/andymac4182/agentuplink/issues/408)
- [#409 Route the catalog over sharded Redis Cluster or cluster-mode Valkey](https://github.com/andymac4182/agentuplink/issues/409)
- [#411 Bind viewer mTLS to the origin of each device WebSocket](https://github.com/andymac4182/agentuplink/issues/411)
- [#412 Mount fixed-origin HTTP proxy routes beside embedded device sockets and health probes](https://github.com/andymac4182/agentuplink/issues/412)

## Peer transport

- [#336 Accept caller-configured TLS providers for peer connections](https://github.com/andymac4182/agentuplink/issues/336)
- [#337 Expose an HTTP/2 peer adapter over authenticated TCP](https://github.com/andymac4182/agentuplink/issues/337)
- [#338 Expose an HTTP/3 peer adapter over QUIC](https://github.com/andymac4182/agentuplink/issues/338)
- [#339 Apply live certificate pin changes to pooled and in-flight peer connections](https://github.com/andymac4182/agentuplink/issues/339)
- [#340 Enforce per-peer and global admission budgets together](https://github.com/andymac4182/agentuplink/issues/340)
- [#341 Extract bounded silent-peer detection for HTTP/2 and HTTP/3](https://github.com/andymac4182/agentuplink/issues/341)
- [#342 Drain and replace peer connections without losing admitted work](https://github.com/andymac4182/agentuplink/issues/342)
- [#343 Cancel individual peer streams and reclaim their resources](https://github.com/andymac4182/agentuplink/issues/343)
- [#344 Isolate short RPCs from bulk cache transfers under load](https://github.com/andymac4182/agentuplink/issues/344)
- [#345 Allow transport fallback only when dispatch is known to be safe](https://github.com/andymac4182/agentuplink/issues/345)

## Qualification and benchmarks

- [#346 Provide a shared runner and result format for mesh qualification](https://github.com/andymac4182/agentuplink/issues/346)
- [#347 Make concurrent fault schedules deterministic and replayable](https://github.com/andymac4182/agentuplink/issues/347)
- [#348 Property-test coordination state transitions against a reference model](https://github.com/andymac4182/agentuplink/issues/348)
- [#349 Measure end-to-end latency distributions under reproducible load](https://github.com/andymac4182/agentuplink/issues/349)
- [#350 Measure verified throughput and saturation across mesh workloads](https://github.com/andymac4182/agentuplink/issues/350)
- [#351 Extend allocation regression measurements to shared mesh workloads](https://github.com/andymac4182/agentuplink/issues/351)
- [#352 Add reproducible CPU cost measurements for shared mesh workloads](https://github.com/andymac4182/agentuplink/issues/352)
- [#353 Measure origin amplification during simultaneous cold reads](https://github.com/andymac4182/agentuplink/issues/353)
- [#354 Quantify hedge latency and wasted bytes with a slow primary replica](https://github.com/andymac4182/agentuplink/issues/354)
- [#355 Verify bounded cache and coordination behavior during a Redis outage](https://github.com/andymac4182/agentuplink/issues/355)
- [#356 Verify lease fencing and owner recovery across a Redis restart](https://github.com/andymac4182/agentuplink/issues/356)
- [#357 Verify recovery after an abrupt peer process crash](https://github.com/andymac4182/agentuplink/issues/357)
- [#358 Verify peer identity isolation throughout certificate rotation](https://github.com/andymac4182/agentuplink/issues/358)
- [#359 Exercise asymmetric network partitions and safe recovery](https://github.com/andymac4182/agentuplink/issues/359)
- [#360 Prove cancelled transfers release resources and preserve sibling RPCs](https://github.com/andymac4182/agentuplink/issues/360)
- [#361 Measure small-RPC p99 alongside sustained and stalled bulk transfers](https://github.com/andymac4182/agentuplink/issues/361)
- [#362 Check wire compatibility during rolling upgrades and rollback](https://github.com/andymac4182/agentuplink/issues/362)
- [#363 Verify corruption rejection, fallback and repair across cache tiers](https://github.com/andymac4182/agentuplink/issues/363)
- [#364 Verify hard memory and disk limits under concurrent cache pressure](https://github.com/andymac4182/agentuplink/issues/364)

## Cross-component integration

- [#365 Use the managed Redis connection owner in the cache store](https://github.com/andymac4182/agentuplink/issues/365)
- [#366 Connect Redis lease operations to managed connection recovery](https://github.com/andymac4182/agentuplink/issues/366)
- [#367 Bind replica advertisements to the exact lease and object lifetime](https://github.com/andymac4182/agentuplink/issues/367)
- [#368 Use bounded holder discovery without changing replica placement](https://github.com/andymac4182/agentuplink/issues/368)
- [#369 Connect verified large-object staging to coordinated cache fills](https://github.com/andymac4182/agentuplink/issues/369)
- [#370 Exercise the complete cache stack across independent instances](https://github.com/andymac4182/agentuplink/issues/370)
- [#371 Run relay forwarding over the shared peer transport](https://github.com/andymac4182/agentuplink/issues/371)
- [#372 Integrate managed Redis execution with the relay catalog lanes](https://github.com/andymac4182/agentuplink/issues/372)
- [#373 Gate integration candidates on cross-component correctness and wire compatibility](https://github.com/andymac4182/agentuplink/issues/373)
- [#374 Gate integrated releases on measured performance regressions](https://github.com/andymac4182/agentuplink/issues/374)

## Distribution and adoption

- [#375 Version the shared crates independently with SemVer](https://github.com/andymac4182/agentuplink/issues/375)
- [#376 Continuously verify standalone Rust 1.95 consumers](https://github.com/andymac4182/agentuplink/issues/376)
- [#377 Check public Rust APIs and features against the previous supported release](https://github.com/andymac4182/agentuplink/issues/377)
- [#378 Ship runnable examples for the supported mesh configurations](https://github.com/andymac4182/agentuplink/issues/378)
- [#379 Publish versioned API documentation and migration guidance](https://github.com/andymac4182/agentuplink/issues/379)
- [#380 Generate a machine-readable manifest for each shared library release](https://github.com/andymac4182/agentuplink/issues/380)
- [#381 Release an immutable shared library set after qualification](https://github.com/andymac4182/agentuplink/issues/381)
- [#382 Provide and rehearse a rollback path for shared library releases](https://github.com/andymac4182/agentuplink/issues/382)
- [#383 Automate opt-in dependency upgrade pull requests for consumers](https://github.com/andymac4182/agentuplink/issues/383)
- [#384 Update all mount-rs dependency pins and lockfiles as one release](https://github.com/andymac4182/agentuplink/issues/384)
- [#385 Qualify the supported Redis client for mount-rs cache discovery](https://github.com/andymac4182/agentuplink/issues/385)
- [#386 Adopt coordinated cache fills in mount-rs behind the blob cache interface](https://github.com/andymac4182/agentuplink/issues/386)
- [#387 Replace the mount-rs transport fork after proving shared transport parity](https://github.com/andymac4182/agentuplink/issues/387)
- [#388 Adopt the released cache behind an independent gateway storage interface](https://github.com/andymac4182/agentuplink/issues/388)
- [#389 Qualify shared peer transport in an HTTP/2-only gateway](https://github.com/andymac4182/agentuplink/issues/389)

## Verified closures

- [#362](https://github.com/andymac4182/agentuplink/issues/362#issuecomment-8207150395)
  passed 125 relay and 51 standalone shared HTTP/3 checks on independently
  built peers. [Published pins, reports and baseline overlays](mesh-qualification.md#published-mixed-version-matrix).

- [#357](https://github.com/andymac4182/agentuplink/issues/357#issuecomment-8205701714)
  passed ten abrupt lease-holder terminations with real Redis. The
  [recovery measurements](mesh-measurements.md#abrupt-peer-loss) include
  1,117 successful calls to the healthy peer.

- [#354](https://github.com/andymac4182/agentuplink/issues/354#issuecomment-8205701256)
  measured first-byte and midstream stalls over 384 reads. The [paired
  records](mesh-measurements.md#hedge-latency-and-waste) include the extra
  1,024 bytes per hedged midstream read.

- [#370](https://github.com/andymac4182/agentuplink/issues/370#issuecomment-8204676503)
  passed 20 runs with 100 cold readers, a verified peer hit, disk recovery
  during Redis loss and successful reconnect for both original owners.
  [Reproduction and checks](../crates/mesh-cache-distributed/examples/README.md#complete-cache-stack-qualification).

- [#369](https://github.com/andymac4182/agentuplink/issues/369#issuecomment-8202140626)
  passed coordinated large-object staging, H2 and H3 transfer, cancellation
  and budget recovery. [Reproduction and proof scope](mesh-qualification.md#coordinated-large-objects-369).

- [#378](https://github.com/andymac4182/agentuplink/issues/378#issuecomment-8198076110)
  passed all six documented examples, 14 standalone Rust 1.95 profiles, and
  the independent HTTP/2 smoke. The Redis example reconciled an unknown
  completion with zero replay. [Reproduction and evidence](shared-mesh.md#cache-composition).

- [#358](https://github.com/andymac4182/agentuplink/issues/358#issuecomment-8197972112)
  passed ten standalone Rust 1.95 trials on each of H2 and H3. Withdrawn
  identities dispatched no requests over warm, resumed, fresh or in-flight
  connections. The unaffected peer completed.
  [Reproduction and evidence](../tests/peer-identity-rotation/README.md).

- [#377](https://github.com/andymac4182/agentuplink/issues/377#issuecomment-8197736648)
  passed 21 real SemVer profiles against the reviewed immutable baseline,
  14 locked standalone consumer profiles, and additive and incompatible
  controls. The API change detected in Redis transport has 0.2.0 migration
  guidance. [Comparison evidence](shared-mesh.md#source-compatibility).

- [#343](https://github.com/andymac4182/agentuplink/issues/343#issuecomment-8197422139)
  and [#360](https://github.com/andymac4182/agentuplink/issues/360#issuecomment-8197421760)
  covered authenticated H2 and H3 cancellation at queued admission, partial
  transfer and flow control. Sibling RPCs completed, and the resource ledger
  returned to baseline. The integrated code and evidence are at `2c02d6ea`.

- [#339](https://github.com/andymac4182/agentuplink/issues/339#issuecomment-8196609956),
  [#342](https://github.com/andymac4182/agentuplink/issues/342#issuecomment-8196609514)
  and [#345](https://github.com/andymac4182/agentuplink/issues/345#issuecomment-8196609069)
  closed after all 92 M7 stages passed on the integrated carrier sources.
  Both carriers covered revoked peer identities, bounded retirement and
  replacement. The selected-owner interruption executed one mutation and
  did not replay it. The integrated code and evidence are at `40adee33`.

- [#364](https://github.com/andymac4182/agentuplink/issues/364#issuecomment-8196513981)
  Rust 1.95 and strict Clippy passed. Ten pressure trials against the
  production memory and disk stores passed all 42 checks each.
  The reproduction command and charged-resource peaks are recorded at
  `8dbb4a92`.

- [#368](https://github.com/andymac4182/agentuplink/issues/368#issuecomment-8194688279)
  The bounded holder lookup resolved hints to canonical approved peers and
  kept write placement unchanged. At `4fc4d1da`, 120 local Rust 1.95 checks,
  four exact managed Redis cases, two strict Clippy profiles, eight Lean
  theorems and four Kani harnesses passed. The qualification is on main
  at `144c18b3`.

- [#352](https://github.com/andymac4182/agentuplink/issues/352#issuecomment-8193830629)
  Two matched macOS arm64 rounds reported five verified CPU workloads and
  raw repeat variation. The added-work control increased retired
  instructions, and a Linux arm64 test confirmed the unavailable-counter
  result contains no samples. The matched report is on main at `59da9b4a`.

- [#363](https://github.com/andymac4182/agentuplink/issues/363#issuecomment-8193689812)
  The joined corruption fixture verified trusted-length and digest checking,
  peer fallback without origin traffic, replacement-safe cleanup, valid-only
  publication and recovery after disk reopen. The tested source is
  `5e6eadce` and the evidence is on main at `6186da1f`.

- [#367](https://github.com/andymac4182/agentuplink/issues/367#issuecomment-8192977858)
  The replica maintenance worker registers the exact committed version and
  holder, caps expiry, and fences stale renewal and withdrawal. Disposable
  managed Redis cases covered replacement, refused replica writes, paused
  writes with available foreground reads and exact worker shutdown cleanup.
  The tested source is `6021f8d3` and main records it at `e80a1a94`.

- [#366](https://github.com/andymac4182/agentuplink/issues/366#issuecomment-8190894566)
  The managed coordination Owner preserved authority checks, original
  deadlines and mutation certainty. All 23 AOF restart checks passed against
  Redis 8.10.3, including stale-owner fencing and a held old reply arriving
  after successor publication. The opt-in path is on main at `fbe1d0cc`.

- [#365](https://github.com/andymac4182/agentuplink/issues/365#issuecomment-8189810525)
  Shared and managed cache paths passed the same Store contract with
  both script modes against Redis 8.10.3. Scripted faults verified
  bounded replacement, cancellation, original deadlines and uncertain
  SET and DEL outcomes. The opt-in path is on main at `87386b66`.

- [#376](https://github.com/andymac4182/agentuplink/issues/376#issuecomment-8189440767)
  Hosted Rust 1.95 Linux qualification passed all 14 isolated profiles and
  uploaded the [compiler and dependency graph evidence](https://github.com/andymac4182/agentuplink/actions/runs/52535635731/artifacts/18150449811).
  Local controls rejected a newer compiler requirement and optional
  dependency leakage.

- [#351](https://github.com/andymac4182/agentuplink/issues/351#issuecomment-8188316746)
  Matched release measurements covered cache hits, peer body handoff and
  coordination reads. The deliberate extra allocation failed its budget.
- [#356](https://github.com/andymac4182/agentuplink/issues/356#issuecomment-8188803755)
  An actual Redis AOF restart preserved generation history. The separate
  lost-history control stopped before mutation and all fixtures were reaped.
- [#355](https://github.com/andymac4182/agentuplink/issues/355#issuecomment-8187848881)
  Verified bounded Redis outage recovery and a committed mutation with a
  dropped reply. The rebased candidate passed the cache and Redis
  transport checks plus the real Redis lost-acquire-reply control.
- [#336](https://github.com/andymac4182/agentuplink/issues/336#issuecomment-8187663439)
  Caller-owned mutual TLS passed valid, invalid and independent-configuration
  loopback cases. The implementation is on main at `18f60e25`.
- [#337](https://github.com/andymac4182/agentuplink/issues/337#issuecomment-8187663869)
  The shared HTTP/2 adapter passed 85 Rust 1.95 tests and the external
  executable. The relay passed 87 carrier, stall, liveness and GOAWAY tests.
- [#341](https://github.com/andymac4182/agentuplink/issues/341#issuecomment-8187663052)
  Both carriers passed the shared detector's loopback acceptance. The
  evidence records measured notice and closure, recovery, isolation and
  no replay after a persistent blackhole.
- [#1](https://github.com/andymac4182/agentuplink/issues/1#issuecomment-8182416874)
  Merged in #10. The Linux and macOS M1 real-socket Redis jobs passed
  at `8a1dcbc8`, including the Linux AOF restart.
- [#2](https://github.com/andymac4182/agentuplink/issues/2#issuecomment-8182417359)
  The hosted M2 job at `8a1dcbc8` passed the fault suite and three
  rotations in each of the accelerated and actual default modes.
- [#375](https://github.com/andymac4182/agentuplink/issues/375#issuecomment-8183158961)
  Independent mesh library versions and four local versioning controls passed
  at `5960a771`. Rust 1.95 consumer qualification and API compatibility retain
  their separate issue criteria.


- [#347](https://github.com/andymac4182/agentuplink/issues/347#issuecomment-8184171608)
  The bounded scheduler passed all four integration cases and all 12 package
  tests on Rust 1.95.0 with the qualification runner at `89b52fbc`. Replayed
  traces reached the same outcome, changed ordering exercised a different
  branch, and a missing step timed out and released participants.


- [#346](https://github.com/andymac4182/agentuplink/issues/346#issuecomment-8184419471)
  The [hosted smoke](https://github.com/andymac4182/agentuplink/actions/runs/52512188252/job/162464622943)
  passed at `89b52fbc` using Rust 1.95.0. All 12 locked tests and the
  optional real-socket case passed locally. The deliberate failure, timeout
  and unavailable-fixture controls recorded their expected verdict and cleanup.

- [#353](https://github.com/andymac4182/agentuplink/issues/353#issuecomment-8186354591)
  passed both Rust 1.95 qualification cases at `53e027e4`. Each backend
  verified 100 cold reads with one origin fill, 99 followers and zero
  remaining owners. The warm, uncoordinated and identity controls passed.
  The tested package sources and lockfile match published `6ca90039`.

- [#348](https://github.com/andymac4182/agentuplink/issues/348#issuecomment-8186489507)
  passed all three default tests and all four Redis-enabled tests on Rust
  1.95 at `9002e380`. The normal replay verified 77 operations. The
  expected-failure run retained its four-operation witness and passed
  cleanup, omitting the later planned action.

## Work in progress

- [#3](https://github.com/andymac4182/agentuplink/issues/3) passed the five
  local harness scenarios using the `28e191d9` binaries and disposable Redis.
  The non-owner HTTP/3 path served a 16 MiB upload and echo with matching
  digests, and the live rotation scenario completed nine rotations. The
  pinned Rust MCP client passed both profiles and both export types across
  20 rotations with zero leftover processes. The independent isolation gate
  ran two principals, refused all seven cross-tenant probes, and completed
  one call across three rotations with one invocation. The [hosted Linux
  run at `5bd57d27`](https://github.com/andymac4182/agentuplink/actions/runs/52535635731/job/162540969865)
  passed the real-path harness, process-residue tests, pinned TypeScript
  and Python SDKs, and the conformance gate. The [staged local run](evidence/mesh/m3-mcp-b6967e341.json) at
  `b6967e341` checked all 40 cloud-client cases across both transports and
  profiles. One live HTTP backend returned twelve overlapping echoes and
  two progress streams to the correct sessions while request IDs and
  tokens overlapped. It refused seven cross-tenant probes and kept one
  invocation through each of two unknown outcomes. The staged process-residue gate also passed. The registered suite still
  has an intermittent early-response adapter reset in its negotiated-credit
  gate. The same compiled test passed in isolation. See M3-56 in the
  [task tracker](tasks.md#m3--mcp-service-adapter).

- [#4](https://github.com/andymac4182/agentuplink/issues/4) passed the actual
  four-framework rotation at `28e191d9`, including eight held exchanges.
  Fifteen of sixteen filesystem gates passed in that sweep. The real-path
  gate failed with close 1011 after the grant hold and passed in a separate
  diagnostic run. The real TLS adapter demo now verifies Bash copy, Mastra
  advisory read-edit-read and stale refusal, and FilesV4 uploads visible
  through Files SDK and delete. Its host-tampering control failed the byte
  checks as expected. At `a5891b0b` the explicit catalog opt-in and
  the local export setting enabled native Bash rename in the real TLS demo.
  The host and the consumer agreed on the renamed bytes and the absence of
  the old name. The tampering control failed the copy and rename byte checks.
  The [hosted Linux job at `5bd57d27`](https://github.com/andymac4182/agentuplink/actions/runs/52535635731/job/162540969108)
  subsequently passed the full filesystem harness, Linux mount-point
  refusal, and the framework demo. The earlier intermittent real-path
  failure remains open.

- [#8](https://github.com/andymac4182/agentuplink/issues/8) passed the
  local ACP real-path and three-relay rotation scenarios at `28e191d9`.
  The process-based relay rekey gate passed on the earlier `bb30c8c0`
  baseline. Platform process-tree
  cleanup evidence and the joined rerun on the current revision remain
  pending.
- [#9](https://github.com/andymac4182/agentuplink/issues/9) now has a
  retained-recovery SIGTERM case on each side. At `a5891b0b` both witnesses
  and all 14 other rotation-phase cases passed against disposable Redis.
  The client and relay exited in 10 ms and 7 ms respectively. The process
  gate verified an explicit in-flight outcome and re-admission in both cases.

- [#341](https://github.com/andymac4182/agentuplink/issues/341) shares the
  silence transitions across carriers at `f0429f5b`. The production
  transition tests and both solvers passed. The two carrier loopback
  suites passed 59 cases with three opt-in cases ignored. The persistent
  outage was noticed after 1.49 s on HTTP/3 and 1.64–1.66 s across the four
  TCP modes. Connections closed after 5.25 s and 5.44–5.46 s respectively.
  A second peer kept serving before, during and after the outage. The
  one-way interruption matrix also passed with 59 cases and three opt-in cases ignored.
- [#349](https://github.com/andymac4182/agentuplink/issues/349) and
  [#350](https://github.com/andymac4182/agentuplink/issues/350) have a shared
  measurement collector for matched load and raw latency samples. At
  `67dfecac`, Rust 1.95 all-target Clippy passed. Three matched runs per
  variant each verified 64 operations with 66 attempts, two retries and
  4,096 useful bytes in the in-memory fixture. The report keeps wire
  bytes unavailable and records sample adequacy and repeat ranges.
  The [cache and coordination windows](mesh-measurements.md#cache-reads-and-coordinated-fills)
  add 222,202 verified Redis-backed operations. Peer saturation and wider
  acceptance remain open.

- [#380](https://github.com/andymac4182/agentuplink/issues/380) has a
  deterministic generator and verifier. Five synthetic clean-checkout
  controls passed, including changed patch trees, missing crates, dirty
  source and reports for other revisions. A qualified library candidate
  with its published predecessor and the required reports remains pending.

- [#374](https://github.com/andymac4182/agentuplink/issues/374) blocked
  `855c7bd2b` on five latency and seven throughput misses. The
  [measurements, reviewed limits and replay](evidence/mesh/performance-855c7bd2b/README.md)
  reproduce the decision. The candidate manifest resolved both commits
  in a clean consumer checkout. [Staged documentation](mesh-api-docs.md#candidate-documentation-at-855c7bd2b)
  passed its link and selector checks. Keep #379–#381 open for a
  qualified release and the outstanding release exercises.
