# RESP2 reply compatibility and allowance

Lean specifies the minimum wire and value budgets for declared items and
unfinished pipelined replies. Kani compiles both production allowance
functions and checks arbitrary native counters with both scanner item sizes.
It checks their result against widened accounting and reaches exact fit,
shortage, and overflow cases.

The same suite imports the production RESP2 scanner. Kani checks bounded
complete status, error, integer, bulk, null bulk, null array and empty array
replies. It also checks that ten top-level RESP3 markers fail with
`Syntax`. The Rust scanner tests cover nested arrays and split input. The `ErrorLine` and `Violation` definitions in the
harness are small adapters; the scanner, limits and reply-value reader are
the production source. Lean states the exact five-marker RESP2 set and that
the modeled RESP3 markers are disjoint from it.

Redis transport tests feed the full scanner and both connection modes at
different read boundaries. The suite covers allowance arithmetic used by
the scanner and a finite set of reply shapes. It does not prove arbitrary
nesting, all malformed byte strings, the general command classifier, I/O,
subscription delivery, cluster routing, retry scheduling or connection
reuse. The transport tests cover those runtime paths at their stated scope.

The Pub/Sub slice imports the production pure state and wire-label classifier.
Kani candidates cover channel, pattern and shard frame labels, Redis's shared
channel/pattern acknowledgement count versus its independent shard count,
mixed-family transitions, exact acknowledgement order, and the empty-family
null acknowledgement. Kani also checks that active subscriptions and pending
acknowledgements stay within the configured maximum. Lean states the count
split, mixed-family admission, total bound and empty unsubscribe
acknowledgement. Synthetic duplex tests
cover the exclusive pull API, RESP2 pattern and shard frame shapes, bounded
command admission, read-ahead retention, and `PUBLISH` on the shared lane.
The short Redis 8.10.3 supervised trial exercises those shapes against
live Redis. The complete command and applicable-version matrix remains open.

The request arity model checks that measuring an encoded command twice
does not move its body twice. Kani calls the production width calculation at
the 9-to-10 and 99-to-100 transitions and checks repeat measurement. Rust
unit tests exercise the full buffer path, command classification after
measurement, retry copies and pipelining.

The placement harnesses import the production [request rules](../../../crates/redis-transport/src/request/placement.rs).
Kani checks the four lane ranks, monotonicity under a common pipeline prefix
or suffix, and the placement of bounded `XREAD` and `XREADGROUP` commands.
Each fixture has at most nine words, with a 16-step unwind bound. Group and
consumer names may be `BLOCK` or `STREAMS`. Lean proves that a pair of group
operands leaves the classification unchanged and that `BLOCK` matters only
before the stream-name boundary for any list of ordinary and blocking
options. These checks cover the selection rule. They do not prove that every
wire request conforms to the Redis grammar.

The combined local run passed 63 Lean theorems, 42 Kani harnesses and
155 reached covers including these placement checks.

The prior RESP2 base passed 19 Lean theorems and 15 Kani harnesses with 48
covers. The mixed-family Pub/Sub source and its new Lean/Kani inventory are a
later source-only delta and have not been run; the added synthetic and
supervised Redis cases also remain unrun. Do not attribute the base counts to
this delta.

The MONITOR slice imports the production pure connection state into Kani and
checks that startup and each record read own the socket exclusively, while
failure closes it. Lean records the same successful and refused transitions.
Synthetic duplex cases pin the exact `+OK` startup reply, typed Redis errors,
status-only bounded records, cancellation closure, and refusal on generic
shared and leased requests. All 19 Lean theorems and 15 Kani harnesses passed,
with 48 covers reached.

The CLIENT REPLY slice imports the production mode state into Kani. It checks
that `On` needs its acknowledgement, a complete ordinary reply keeps the
socket available, `Off` remains available for `On` or one suppressed write,
and a skipped or suppressed command closes its socket. Lean records the same
transitions. Synthetic duplex cases cover the
exact `ON` acknowledgement, replyless `OFF`/`SKIP` commands, one bounded
suppressed request, generic shared refusal, and cancellation retirement.
The reply-control qualification checked 26 Lean theorems, 16 Kani harnesses and 60 reached covers.

The shutdown harness imports the same decision function that
`Verified::shutdown` uses after a single exchange. It covers every stop
option, explicit abort, exact acknowledgement, closure after dispatch and
other signals. Only an acknowledged abort is confirmed. Lean models the two
request classes and proves both result equivalences. Duplex tests exercise
the exact frames, pre-dispatch deadlines and Redis errors. The disposable
server test checks actual child termination independently of the EOF.

The ASKING mode slice imports the production `mode_contract.rs` into Kani.
It checks that the target has exactly one command, requires the accepted
ASKING reply, and cannot start a second target. Lean states the one-command
predicate. Synthetic duplex cases cover same-line ordering, exact replies,
the original deadline, refusal before wire writes, and retirement on
cancellation or uncertainty. The supervised one-node Redis 8.10.3 Cluster case passed with all three
commands. The combined suite checked 27 Lean theorems and verified 18 Kani
harnesses with 66 reached covers.

The typed `CLIENT` harness imports the production mode encoder. Seven
covers exercise the six ON/OFF combinations of NO-EVICT, NO-TOUCH and
IMPORT-SOURCE plus the single CAPA redirect request. The Lean theorem
states the same argument pairs. The type excludes a CAPA toggle. The
tests on disposable servers check replies and socket scope separately.

The earlier four-case proof covered NO-EVICT and NO-TOUCH. At the verified local revision, the
combined suite checked 47 named Lean theorems and 30 Kani harnesses with 108
reached covers. Its focused Rust, strict Clippy, owned Redis 8.10.3 and audit
results are recorded in the RESP2 tracker.

## Caller-owned Lua debugging

Kani imports `script_debug/state.rs`, the same pure transition model used by
the exclusive API. The four exact harnesses are
`script_debug_modes_preserve_their_persistence_semantics` (3 covers),
`script_debug_end_marker_requires_a_distinct_final_reply` (4 covers),
`script_debug_command_returns_to_output_only_after_one_write` (3 covers), and
`script_debug_uncertainty_keeps_mode_and_exchange_phase` (3 covers). They
cover explicit YES/SYNC/NO persistence mappings, refusal to start EVAL before
an acknowledged setting, the end marker's required separate final reply, one
command at a time, refusal of a mode change after completion, and terminal
uncertainty that retains YES versus SYNC.

Lean's exact inventory is
`RedisScriptDebug.yes_sync_and_no_keep_distinct_persistence`,
`RedisScriptDebug.end_marker_requires_a_separate_final_reply`,
`RedisScriptDebug.final_reply_keeps_the_selected_mode`,
`RedisScriptDebug.one_debugger_command_returns_to_output_phase`, and
`RedisScriptDebug.failure_preserves_mode_and_terminal_phase`.

The combined suite at `1e4a1c64` checked 56 named Lean theorems and 38
Kani harnesses with 135 reached covers. The owned Redis 8.10.3 witness
verified retirement after both forked and synchronous sessions, then
confirmed that an acknowledged NO allows ordinary commands on a fresh
connection before EVAL.

## RESP2 client tracking

The tracking source imports its pure tracking/state.rs into Kani. The harnesses
check positive redirected client IDs, exact one-command admission for OPTIN
and OPTOUT marks, and bounded RESP2 setup sizing before binary broadcast
prefixes are copied. The exact-size harness uses production
`tracking_command_bytes` over arbitrary native prefix lengths, output budgets
and NOLOOP settings. Additional harnesses check that only OPTIN admits YES,
only OPTOUT admits NO, and the invalidation lifecycle preserves its first
terminal reason (`Disabled` or `Lost`). Lean states those mode and lifecycle
properties and the minimum 18-byte framing cost of each PREFIX/value pair.
Synthetic duplex cases cover both verified socket identities, unchanged OPTIN
wire order, default and OPTOUT setup, binary BCAST PREFIX plus NOLOOP, exact
one-command CACHING NO, preflight refusal without writing an oversized prefix,
OFF waking a pending invalidation reader, grouped key and null flush
invalidations, generic-lane refusals, and cancellation/loss of either owned
handle. The current inventory declares 51 named Lean theorems and 34 Kani
harnesses with 122 expected covers. This slice remains source-only: the
focused Rust tests, strict Clippy, Lean, Kani and maintained owned-Redis roster
have not run at this revision.

## Replication bounds

`Proof.rs` imports the production `replication/limits.rs` directly. Kani
checks that accepted snapshot progress never crosses its configured `u64`
limit, that checked addition overflow is rejected, and that a fixed-length
pull never exceeds either the remaining RDB bytes or the caller's pull cap.
The three progress covers distinguish exact-limit, below-limit, and rejected
cases; two more covers exercise empty and nonempty fixed pulls.

`Proof.lean` states the unbounded arithmetic model for those same two bounds.
The Lean model does not model `u64` overflow; the production-linked Kani
harness checks that separately.

These proofs cover only budget arithmetic. They do not prove async cancellation,
TCP/TLS behavior, marker search, Redis compatibility, or replication command
semantics. Synthetic duplex tests cover wire framing, and a live Redis run is a
separate verification gate.

## Replication acknowledgements

The ACK harnesses import the production rules in `replication/ack.rs`.
They check signed offsets, checked progress, rejection of unknown or
undelivered offsets, and monotone acknowledgement history. Lean checks the
corresponding arithmetic bounds. At `ca7d4f42`, the combined replication,
Pub/Sub, and transport suite checked 38 named Lean theorems and 25 Kani
harnesses with 89 reached covers.

The combined suite with the full tracking modes passed 51 named Lean
theorems and 34 Kani harnesses with 122 reached covers. The supervised Redis
8.10.3 trial exercised both tracking sockets and all modes.
