# Redis client test coverage (REDIS-RS-01)

The production client is `redis-transport`. The contract package keeps the
former Redis Twin implementation as an independent, test-only RESP oracle in
[`src/lib.rs`](../src/lib.rs); its integration target is `oracle`. The current
trial selects both targets from the contract manifest. Current audit tables
use `oracle`, `oracle_checks` and `oracle_check_result` for the oracle evidence.

[Redis's Rust guide](https://redis.io/docs/latest/develop/clients/rust/)
identifies redis-rs as a third-party library. Its
[crate manifest](https://github.com/redis-rs/redis-rs/blob/beae89b8cf8880bb69520421cdba8a68344efda3/redis/Cargo.toml)
points to [redis-rs/redis-rs](https://github.com/redis-rs/redis-rs).
We reviewed [beae89b8](https://github.com/redis-rs/redis-rs/commit/beae89b8cf8880bb69520421cdba8a68344efda3),
the public main tip on 2026-12-27 at 09:11 UTC. The reference package
is redis-rs `2.0.0-rc.7`. The workspace lockfile selects `1.8.6`.
The relay's defaults are unchanged. The review pin remains the default
so a checkout containing only that commit still works. We also pinned
[50ff1eb9](https://github.com/redis-rs/redis-rs/commit/50ff1eb9bc9fa41ea6282022769bb3693f592d79),
the public main tip on 2026-12-28 at 00:35 UTC, and checked the entire
tree delta. Both manifests and notices are unchanged.
The [source record](../../../docs/sources.md#redis-client-test-reference-2026-12-27)
includes the manifest and both notice checksums.

## Two-client verification at `266c0ba25`

The [Linux qualification](../../../docs/evidence/mesh/standalone-linux-266c0ba25.json)
ran both pinned redis-rs audits on Linux aarch64 with Rust 1.100.1 and
Redis 8.10.3. It used a fresh registry archive and disposable loopback
servers with external networking disabled. Transport used the root lockfile
for its crate checks. Twin used its own manifest and lockfile at that revision;
its independent oracle code now lives in the contract fixture. The two
contract binaries used the contract fixture's lockfile and their respective
feature selections.

| Source pin | Source rows | Both | Transport only | Twin only | Neither |
| --- | ---: | ---: | ---: | ---: | ---: |
| `beae89b8` | 1,498 | 235 | 276 | 9 | 978 |
| `50ff1eb9` | 1,500 | 235 | 276 | 9 | 980 |

Each pin passed all 520 mapped source rows. Transport covered 511 and Twin
covered 244. These counts overlap across clients and pins. Each audit ran
212 Transport and 128 Twin contract checks, including 12 and 11 local-only
checks respectively. Each client passed all 78 baseline probes. Transport
also passed 297 counted crate checks. The five HOTKEYS cases passed on
each run, including CPU selection, counts and automatic stop.

Every TSV row records `upstream_execution=not_run`. Only the local
adaptations ran. Rows excluded from a client remain excluded even when
a related local check passed. The [reproduction guide](../../../docs/testing.md#redis-contract-fixture-review)
describes the separate process, exact result and fixture cleanup checks.

## Maintained Transport evidence

On 2026-12-30 the two pinned audits ran independently on Linux aarch64 with
Rust 1.100.1, Redis 8.10.3, RedisBloom, RedisJSON and Search. The Transport
sources, audit runner and locked dependencies match `575574744`. The runner
used disposable servers on loopback in a container without external networking.

| redis-rs pin | Source rows | Transport adaptations passed | Excluded with a related check | Excluded without one |
| --- | ---: | ---: | ---: | ---: |
| `beae89b8` | 1,498 | 511 | 609 | 378 |
| `50ff1eb9` | 1,500 | 511 | 611 | 378 |

Each pin covered 399 test bodies and 112 supplemental rows. The 223 passing
contract tests include nine fixture checks and two guard checks. The remaining
212 include 12 local-only tests. The Lua debugger case is mandatory for
Transport and earns no source credit. Each run also passed 294 counted
Transport crate checks and 78 baseline probes. The two source inventories
overlap. Do not add these counts together.

This earlier run covered Transport only. See the [fixture and commands](../../../docs/testing.md#redis-contract-fixture-review)
for the later run with both clients.

### Repeat the focused offline checks

After host clearance use the [private target setup](../../../docs/testing.md#redis-contract-fixture-review)
and [offline checks](../../../docs/testing.md#offline-fixture-checks).
In that shell the isolated selection is

```sh
fixture_trial timeout -k 10s 180s python3 -B "$U/trial.py" offline
```

[The allowlists](trial.py) cover all 65 Transport and 61 oracle scripted
contract checks on Unix. Transport alone has the Bloom, vector schema,
URL and two stream checks. Only the oracle has `runtime::excluded_verbs`.
Both paths run the library checks, including the request, reply, wire
and pool tests. Every case has a separate invocation and residue check.
The [oracle doctest check](../../../docs/testing.md#coordinator-runner-check)
uses the contract manifest, unique line filters and full listed result names.
The offline, live and repeat-live oracle selectors use that manifest, check
artifact provenance and reject any change to the reviewed ignored-test roster.
The repeat stage runs the three disposable fixture cases per pass; the short
live stage runs all five ignored oracle cases. No standalone `redis-twin`
package selector is used.
Other Rust cases keep `--exact`.
The two scripted cleanup workers re-enter their test binary with a
private directory and a held loopback port. They start no Redis and
accept no traffic. No seeded input is supplied. The full audit requires
a fresh run of every registered case.

### Pipeline reply budget (REDIS-RS-07)

The local-only [`wire::pipeline_at_cap`](../tests/upstream/wire.rs)
sends two PINGs with a shared nine-byte reply limit. At `29662714`,
a peer sending only `:123456\r\n` left both Transport paths waiting
for a 100 ms virtual deadline. A second marker exposed the limit at once.
The current test holds the peer open. Twin and Transport must accept
`:2\r\n:30\r\n` and allow reuse. An unfinished second reply, an extra
marker after a full first reply, or a complete first reply that spends
all nine bytes must fail without a timer or EOF. On shared and leased
Transport the test checks `Stage::Reply`, `Protocol(Limit)` and
`Sent::Unknown` before the adapter maps the error to `OutcomeUnknown`.
The next command must be `NotDispatched`. No source row earns credit.

The offline stage above also runs every `reply::budget::` case and
`shared::tests::in_place_budget_is_for_one_request_even_with_a_neighbour`
as separate Transport library checks.

The [driver tests](../../../crates/redis-transport/src/reply/budget.rs)
cover every positive byte limit through three replies with nested arrays,
a null, a server error and a bulk. They also check cancellation, expiry,
one-byte reads and early leased replies under write pressure. The
[in-place test](../../../crates/redis-transport/src/shared.rs) checks
that a separate caller gets a fresh budget after an exact final reply.

**Kani handoff for Auk.** Model one request with `owed` in 1–3 including
the current top-level reply. Drive [`Scanner::scan`](../../../crates/redis-transport/src/reply.rs)
over split and coalesced frames. A successful `More` leaves a positive
byte balance and unchanged debt. The caller decrements debt only on
`Whole(n)`, which spends `n` bytes of this fragment. Using the last
byte with debt remaining must return `Limit` in the same step, even
after cancellation. Check that only the final reply permits renewal,
that an early lease prefix is charged once across flush, and that a
dispatched failure stays unknown. Replay the boundary cases above
against the bounded harness and check the unwind assertions. Kani
verification remains separate.

## Reproduce the source inventory

From the Agent Uplink root with Python 3.10+ and Git, use a new scratch
directory. The inventory reads Git objects at the exact commit and tree,
without building or executing upstream code. Keep the TSV outside Git.

```sh
D=$(mktemp -d)
M=tests/redis-transport-contract
git init -q "$D/redis-rs"
git -C "$D/redis-rs" fetch --depth=1 --no-tags https://github.com/redis-rs/redis-rs.git beae89b8cf8880bb69520421cdba8a68344efda3
python3 -I -B "$M/upstream/inventory.py" "$D/redis-rs" > "$D/inventory.tsv"
cargo run --locked --manifest-path "$M/Cargo.toml"
cargo run --locked --manifest-path "$M/Cargo.toml" --features transport
```

The existing probe has 78 parameter rows for each client. It covers write
cuts and flush failure, short and fragmented replies, an abandoned middle
request, duplex backpressure, progress, idle close and silence. A passing
row there is evidence only for the assertions in that probe.

### Reproduce the newer pin

Run from the same directory with the variables above. The two scripts
accept only the two reviewed commit IDs and verify the corresponding
tree IDs. Each invocation reads just one pin. Never sum the two results.

```sh
REV=50ff1eb9bc9fa41ea6282022769bb3693f592d79
git -C "$D/redis-rs" fetch --depth=1 --no-tags https://github.com/redis-rs/redis-rs.git "$REV"
python3 -I -B "$M/upstream/inventory.py" "$D/redis-rs" --revision "$REV" > "$D/new-inventory.tsv"
python3 -B "$M/upstream/audit.py" "$D/redis-rs" --revision "$REV" > "$D/new-mapping.tsv"
```

## Counting rules

The default inventory inspects 206 tracked files including 142 Rust files. Each
source path plus line is unique, even when sync and async modules reuse
a function name. The complete feature union covers 1,288 test bodies in
73 files, including nine tests ignored by upstream. The macro template
file itself defines no additional test body.

| Package | Inline | Integration |
| --- | ---: | ---: |
| redis | 463 | 743 |
| redis-test | 81 | 1 |

The 997 plain tests, 34 Tokio tests, 209 async test attributes, 26 rstest
functions and 22 QuickCheck registrations include the two parser properties
and 20 numeric macro invocations. Two of the 997 ordinary tests also call
QuickCheck internally (parser lines 1267 and 1565). The four rstest templates in
`test-macros` generate tests for annotated functions. The variant column
expands their runtime, connection and boolean dimensions and the explicit
rstest cases and values (1,636 potential invocations including ignored and
feature-gated tests). Count each source body once regardless of build
matrix, Redis version, argument loop, random samples or thread count.
The eight additional functions named `test_*` without test attributes
are helpers called by tests or an example.

The 210 supplemental rows include 167 documentation fences. Of these,
32 are regular Rust blocks, 128 are no-run examples, one is compile-fail,
five are ignored and one is a non-executable ACL flowchart. The rest
are 15 example programs, both AFL targets, their 24 seed inputs and two
assertions inside Criterion workloads. Count the assertions separately
from unit and integration tests. No performance measurement is implied.
Standalone Markdown, shell and text snippets, support code, the AFL
reproducer and the placeholder Valkey crate do not define additional tests. The extractor is specific to this pin. Recheck
macros, attributes, documentation and fixtures before any update.

The newer pin changes only `redis/src/commands/streams.rs`. It adds two
ordinary inline tests under the streams feature, giving 999 ordinary tests,
546 inline bodies, 1,290 bodies overall, 925 with an explicit feature gate,
1,638 potential invocations and 1,500 rows. The affected decisions use
stable function names. The [two new decisions](cases/50ff1eb9/streams.cases)
exclude the typed conversions on both clients. Transport preserves the
unrecognized integer and null, and Twin refuses the two verbs. Neither
client exposes redis-rs's stream status enums or their parse diagnostics.

### Upstream source conditions

Both TSVs preserve source conditions separately from local results. The
default tree has 923 test bodies gated by an explicit feature and four
more gated only by platform. The reader follows module declarations and
enclosing inline modules, crate and item `cfg` attributes, and Cargo's
`required-features`. See `feature_guards` for the exact expressions and
locations. The common `cfg(test)` is implicit. The `variant_guards` column
keeps per-runtime and connection-manager switches separate, including
those in [test-macros](https://github.com/redis-rs/redis-rs/blob/beae89b8cf8880bb69520421cdba8a68344efda3/test-macros/src/lib.rs).
`source_variants_or_mode` enumerates possible parameterizations or the
source fence's mode. It carries no execution result.

`server_guards` records 105 direct `run_test_if_version_supported!`
checks, 19 direct `skip_if_context_does_not_support!` checks, the
HOTKEYS helper guard on three callers and explicit module selections.
For example, the [INCREX tests](https://github.com/redis-rs/redis-rs/blob/beae89b8cf8880bb69520421cdba8a68344efda3/redis/tests/test_basic.rs#L326)
require Redis CE 8.8. `source_conditions` identifies conditional
assertions such as internal compile switches and vendor-specific
branches. These columns describe the pinned source. They do not resolve
Cargo feature implications, infer server support from a command name,
or substitute for a runtime matrix.

## Attribution

Local tests use independently written scenarios. The four-zero input in
[the DIGEST check](../tests/upstream/strings.rs) comes from the pinned
[Redis test vector](https://github.com/redis-rs/redis-rs/blob/beae89b8cf8880bb69520421cdba8a68344efda3/redis/tests/test_basic.rs#L3619).
The expected server replies were recorded separately with redis-cli. The
upstream tests informed the scenarios. The upstream root and both crate
license links resolve to the same [BSD-3-Clause notice](LICENSE.redis-rs).
The asynchronous cluster directory has a separate [MIT notice](LICENSE.cluster).
Both are retained here and verified against the pin. Preserve the copyright,
conditions and disclaimer with redistributed source, and reproduce them
in accompanying materials for binaries incorporating that code. Do not
use contributor names for endorsement. Preserve the MIT permission and
copyright notice with copies or substantial portions of that subdirectory.

## Opt-in local checks

**After independent review only.** The integration target is disabled by
default and live cases also require opting into ignored tests. Use a current
`redis-server` on PATH. The [fixture](../tests/upstream/server.rs) starts a
fresh instance for each live test, bound to 127.0.0.1 with persistence off.
It never takes a Redis URL. Scripted replies use in-memory duplex streams
and virtual Tokio time. Use Redis 8.10.3 with TLS, plus the matching
RedisBloom, RedisJSON and Search modules on the transport path. The
[fixture](../tests/upstream/server.rs) takes an absolute directory
containing trusted `redisbloom.so`, `rejson.so` and `redisearch.so` from
the local installation. Set the example path below to your install.
Only tests that need a module load it. A missing required module fails
that run. There are no downloads. For slot checks, a single isolated
node binds a second loopback port for its bus. It has no peers.

The [supervisor](../../../crates/redis-transport/tests/support/disposable.rs)
checks the child before and after each TCP dial. Every control socket,
lane and lease must prove the PID and pinned run ID on its own stream.
The same rule applies to a fresh factory connection after a lost lease.
If the default account is off, login precedes the identity check. The
restricted worker keeps its `-info -select` rules and proves identity
before switching users. TLS uses the already checked raw connection.
A replica targets a reserved loopback bridge backed by verified primary
connections. Tests check the result of closing each fixture.

A separate control socket can set up data that a client cannot create,
or observe the effects of an operation. For example, it can configure
stream deduplication before Twin issues XADD, or subscribe before the
transport issues PUBLISH. Only commands exercised through the public
client count in the mapping. The dedicated Transport Pub/Sub API also has
its own binary channel, pattern, shard and mixed-family tests. A control
socket subscription does not credit that API.

Use the [private target setup](../../../docs/testing.md#redis-contract-fixture-review)
and complete the cleared short trial first. The oracle is a test target in the
contract package. From the repository root, for example:

```sh
cargo test --locked --manifest-path tests/redis-transport-contract/Cargo.toml --test oracle --no-run
```

To run all unseeded contracts and the Transport crate independently of the two source audits, use

```sh
export REDIS_CONTRACT_MODULES=/opt/homebrew/lib/redis/modules
fixture_trial timeout -k 10s 180s python3 -B "$U/trial.py" unseeded-live
```

These standalone commands omit the 24 raw inputs. The complete audit uses
`upstream-seeds` and supplies the exact data files from the verified Git
archive in a temporary directory. Each input requires a distinct named
check for both clients, including refusals. No upstream executable runs.

The [integer probe](../tests/upstream/wire.rs) adapts
[the upstream parsing check](https://github.com/redis-rs/redis-rs/blob/beae89b8cf8880bb69520421cdba8a68344efda3/redis/src/parser.rs#L1221).
The local clients follow the [RESP integer grammar](https://redis.io/docs/latest/develop/reference/protocol-spec/#integers).
They accept signed decimal digits, including leading zeroes. They reject
whitespace even though the upstream fallback trims it. A malformed frame
after dispatch is an unknown outcome and the connection is retired.
The separate local check `wire::incomplete_at_cap` keeps the peer open
after 21 bytes and verifies immediate failure if a value is unfinished.
A complete integer of exactly that size succeeds. This limit check adds
no source credit.

The [pipeline budget check](#pipeline-reply-budget-redis-rs-07)
applies the same held-open condition between complete replies.

Null bulks and null arrays remain different values. The [upstream
parser](https://github.com/redis-rs/redis-rs/blob/beae89b8cf8880bb69520421cdba8a68344efda3/redis/src/parser.rs#L163)
accepts negative bulk and array lengths as nil. Both local clients accept
`$-1` and `*-1` and reject `$-2` and `*-2`. Transport accepts `$-01` and
`*-01` as nulls. Twin rejects both. The tests exercise top-level and
nested forms including padded nonnegative lengths and forced read splits.
Both reject negative zero and padded negative two. For a bulk of one
byte or an array of one item, Transport accepts a 19-digit padded
length. The 20th digit alone produces a protocol syntax error with
unknown dispatch outcome. Twin accepts 20 digits and up to 4,096.
Its decoder and driver reject the 4,097th digit. Neither client needs
a line terminator to detect the excess. For an integer ending in 1,
both accept 4,095 leading zeroes. One more zero exceeds Twin's
4,096-byte line limit, while Transport admits it within the overall
byte budget. These two limit comparisons earn no upstream credit.

The [alignment tests](../tests/upstream/wire/alignment.rs) count an empty
array leaf toward the depth limit. They verify an array containing a
LOADING error followed by another complete reply both with and without
EOF. A local-only test dispatches independent GET and PING calls and
then delivers a malformed or unsupported frame followed by a valid PONG.
Both callers have unknown outcomes and the socket is retired.

The [read observer](../tests/upstream/wire/boundary.rs) waits for the
client to consume the entire prefix and poll its socket to `Pending`
before sending the next fragment. Tests check that the final bytes
suffice without advancing virtual time. Other scripted writes alone
make no claim about read boundaries. The generated RESP2 cases use an
independent value oracle. For each generated tree Twin's public
`Decoder::decode_ref` must report every shorter prefix as incomplete,
consume exactly one frame and leave the next reply intact. The tests
cover part of the parser scenarios and
do not reproduce redis-rs's differential comparison with `combine`,
its internal mode and call trace, or any AFL or QuickCheck campaign.

## Reading the mapping

The files in [cases](cases/) are human-reviewed decisions. Under each
pinned path, the first column lists exact function lines, names, doc
opening lines or AFL seed names. There are no pathname wildcards or
catch-all categories. The second column is redis-transport and the third
is redis-twin. An equals sign repeats the transport decision. Each test
name identifies a Rust test in the opt-in target. `probe/` names a family
in the original 78-row binary, and `crate/` names a redis-transport crate
test. Multiple names require **all** those checks to pass. A leading
minus excludes the source assertion for that client. Any tests following
a minus check related boundaries only. The final column explains what
transfers or why the upstream behavior is outside the client API.

The [additional command checks](../tests/upstream/commands.rs) exercise
SREM, ZREM, ZCOUNT, EXPIRE, PEXPIRE and TIME on both clients. They also
verify leased WAIT and shared-lane refusal. WAITAOF runs on a Transport
lease with persistence disabled and is refused by Twin. Redis has no
replica in this fixture. The audit requires six local command tests and
five local parser checks for both clients. Transport also has a mandatory
[owned Lua debugger check](../tests/upstream/scripts.rs) for YES, SYNC and
NO, including read-only evaluation. The audit rejects linking these local
checks to any source row. Twin does not expose a debugger session.

The [batch checks](../tests/upstream/runtime.rs) separate queue depth,
concurrent batches and batch bytes. They construct both lanes with a
queue depth of 100 and a 16 MiB batching target. Transport accepts
128 batches, while Twin accepts 16 and rejects 17 and 128. For the
`runtime::configured_batches` decisions a single GET proves configuration
acceptance and dispatch only. It cannot establish simultaneous occupancy.
Transport defaults to two batches. Twin starts at two and can grow to
eight by default. These settings differ from
redis-rs's optional per-command permits. With one batch in flight and
a 40-byte target, two queued GETs totalling 40 bytes can leave together.
At 41 bytes the second waits for the first answer.

Two pipeline differences affect callers. With a [single failing HSET](../tests/upstream/commands.rs),
Transport returns a server error for the call and Twin returns a
one-element vector with a rejected value. Both preserve the position
of an error among several replies. Transport accepts an [explicit group
of 100 reads](../tests/upstream/group.rs) by default. Twin refuses it
without sending any prefix until its command limit is raised to 100.

For blocking commands the shared lanes reject dispatch. An independent
CLIENT LIST observer verifies that a leased read blocks before its owner
drops and the connection closes. Transport uses BLPOP and XREAD, Twin
uses XREAD. The upstream multiplexed and cluster BLPOP shutdown cases
stay excluded. The offline test keeps a waiting borrower on the same
one-slot pool during cancellation. Transport's interrupted lease stays
dirty until drop and its replacement must pass verification on a fresh
socket. Twin closes the socket on cancellation, retires the slot on
lease drop and wakes the waiter with no dispatch. The live checks have
also been changed to keep the pool. They await combined verification.

An abandoned GET owned by the last handle drains a late complete reply
before closing. With permanent silence or only a partial reply the
two-second watchdog closes the socket. The partial input does not reset
the timer. A separate check keeps a handle alive through expiry.

The Search vector matrix issues each distinct schema once (108 FLAT,
216 HNSW and 420 SVS-VAMANA). Four further targeted positive examples
and the negative cases sit outside those 744 combinations. An [offline
guard](../tests/upstream/search/vector.rs) checks the 748 positive
definitions passed to the live tests for duplicate options, incorrect
argument counts and duplicate schemas regardless of option order. It
does not establish server acceptance or measure elapsed time.

## Verify the case mapping

Use the scratch directory from the inventory step and the module path
from the local checks. Run these commands at the repository root.
For the maintained workspace select `--transport-only` for each pin.
For the combined audit omit that flag. The runner uses the contract manifest
and checks the identity of the resulting oracle test executable.
Use the [private target and wrapper](../../../docs/testing.md#redis-contract-fixture-review)
with both the archive and module settings in the same shell.

```sh
M=tests/redis-transport-contract
python3 -B -m unittest discover -f -s "$M/upstream" -p 'test_*.py'
python3 -B "$M/upstream/audit.py" "$D/redis-rs" > "$D/mapping.tsv"
fixture_trial timeout -k 10s 180s python3 -B "$U/audit.py" "$D/redis-rs" --run --transport-only > "$D/results.tsv"
# After fetching the newer pin above
fixture_trial timeout -k 10s 180s python3 -B "$U/audit.py" "$D/redis-rs" --revision "$REV" --run --transport-only > "$D/new-results.tsv"
```

The first audit resolves every source location, rejects omissions and
duplicates, and emits one TSV row per source with a permalink and the
corresponding decision file and line. A static report uses
`adaptation_mapped` or `excluded`. Only `--run` can return
`local_checks_passed`. Each client's check-result field separately shows
whether checks ran, even for an excluded assertion. The
`upstream_execution` column is always `not_run`.
It runs both original probes, both opt-in integration targets and the
transport crate checks above, all locked. It requires the exact probe
parameter sets, every named check (even on excluded rows) and a mapping
or explicit local-only registration for every opt-in test. The audit lists
the fresh build, requires exactly one named success per invocation and
checks the union against the mapping. Missing, skipped, failed or
ambiguous results fail the audit. Static audits also
reject any link to a local-only check. Logs and totals go to stderr. An
audit that fails does not write a results table.

Both clients have an `upstream` test executable. The runner checks the
manifest, Cargo features and seed registrations. It expects only the oracle
to list `runtime::excluded_verbs` and only Transport to list `setup::urls`.
Before and after each listing and case it compares the executable's
device, inode, size, modification time and change time with the initial
selection. Keep the private target exclusive throughout the run.

The audit also requires the exact supervisor tests for each integration
binary. On Unix there are nine under `server::disposable` for each client
and nine each under `disposable` and `tls_disposable` in Transport. The
module names preserve the supervisor's exact re-entry test and keep the
results unambiguous. The contract checks `setup::guarded_login` and
`server::replacement` are required on both clients. Transport also requires
`cancelled_tls_dial_cannot_redirect_a_reconnect`. These extra checks
carry no redis-rs credit. Listing the tests cannot validate the mapping
against either source tree or demonstrate a successful run.

Each build or probe has a 180-second deadline. Listing has 30 seconds
and one exact case has 60 seconds. The runner checks the private
directory before each case and in a `finally` block. Seed files have
a separate prefix. A timeout, failure or leftover fixture stops all
later cases. On POSIX each command has a fresh session. If it fails, its
wait is interrupted or the deadline expires, the audit kills that group and allows
five seconds to reap the direct child. A temporary log file lets it
report partial output without waiting for pipe EOF. The [offline cleanup
test](test_audit.py) uses a simulated interruption, a timeout and a killed
leader. A FIFO confirms that a synthetic grandchild in the group also
exits. This does not verify live Redis cleanup, removal of interrupted
fixture directories, detached descendants or a hard kill of the audit
itself. On other platforms cleanup targets only the direct child.

Each local pass means that the checks for **the stated scope** passed for
that client. The scope is the behavior observable through a local public
API. A row may cover part of a larger upstream scenario, for example
the returned error and continued socket use without a typed exception,
or RESP2 without RESP3. The checks do not execute upstream code or claim
the entire feature matrix. Many upstream functions repeat scenarios for
sync, async, typed and runtime variants. They share assertions here.
Checks attached only to exclusions never earn credit.

| Source | Both | Transport only | Twin only | Neither | Total |
| --- | ---: | ---: | ---: | ---: | ---: |
| Test bodies | 168 | 231 | 9 | 880 | 1,288 |
| Documentation fences | 45 | 40 | 0 | 82 | 167 |
| Benchmark assertions | 2 | 0 | 0 | 0 | 2 |
| Example programs | 7 | 5 | 0 | 3 | 15 |
| AFL targets | 2 | 0 | 0 | 0 | 2 |
| AFL seeds | 11 | 0 | 0 | 13 | 24 |
| All sources at beae89b8 | 235 | 276 | 9 | 978 | 1,498 |
| All sources at 50ff1eb9 | 235 | 276 | 9 | 980 | 1,500 |

The current static mapping has 408 test bodies and 112 supplements
with at least one adaptation. The [mock queue extension](cases/groups.cases)
at redis-test/src/lib.rs line 1160 is excluded on both clients.
Ordinary SET and GET checks cannot verify adding more mock expectations.
That correction reduces the earlier total from 521 to 520 without
removing a single source row. The [two-client run](#two-client-verification-at-266c0ba25)
verified the mapped scopes against both source revisions.

For example, a scripted redirect reply checks preservation of the
server's code. It gives no credit for cluster discovery, slot routing or
retries. Likewise a rejected subscription checks lane integrity without
covering message delivery. The source-specific limitations in the TSV
apply even when another check on the same row passes.

## Offline verification at 39ba9f39

The [pipeline checks](#pipeline-reply-budget-redis-rs-07) passed.
Both Transport paths returned `Protocol(Limit)` with unknown outcome at
zero elapsed virtual time on the held-open nine-byte reproducer. Both
accepted the complete two-reply control. The three-command test swept
byte budgets 1 through 38, forcing single-byte reads at 4, 25 and 38.
The shared in-place path checked the ends of three replies at 4, 9
and 18 bytes with another caller already dispatched.

The serial run passed 118 Transport tests (library, connect, shared and
lease), 28 Twin library tests and 28 selected offline contracts per
client. Both formatting checks, strict Clippy for both crates and both
contract feature sets, and 16 Python tests passed. The separate test
listings with seeds registered 211 Transport and 128 Twin tests.
The seed tests were not run.

Both inventories and mappings matched `ef168563` byte for byte. Of 520
mapped rows on each pin, this selection observed all linked checks for
14 rows, some for 23 and none for 483. These counts use only this run.
This historical selection left the combined live fixtures and both full audits open. No workspace build, upstream execution or Kani run took place.

## Offline verification at ef168563

Both pinned inventories matched the historical inventories byte for
byte. The only change of disposition was the excluded mock queue
extension. Both sets of registered integration tests matched the
mapping and the eleven local-only checks. The filtered runs below use
the same code and identical seed bytes for both pins. Count them once.

| Client | Crate tests passed | Contract tests passed | Registered contract tests | In-memory probe cases passed |
| --- | ---: | ---: | ---: | ---: |
| Transport | 35 | 81 | 211 | 78 |
| Twin | 28 | 77 | 128 | 78 |

The contract counts include the 24 parser seeds and six local-only
checks per client. The [short commands](#repeat-the-focused-offline-checks)
above are a subset. The broader selection also covered scripted setup,
retained replies, parser framing, command encoding, queue limits and
stream status guards. Both formatting checks, serial strict Clippy for
each client and both standalone feature sets, and 16 Python tests passed.

For each mapped client, intersect the named links in the TSV with
successful test names, the complete probe families and the named
Transport crate tests that ran. The breakdown is the same for both pins.

| Client | All linked checks observed | Some observed | None observed | Mapped |
| --- | ---: | ---: | ---: | ---: |
| Transport | 70 | 25 | 416 | 511 |
| Twin | 67 | 20 | 157 | 244 |

Across clients, 71 of 520 source rows had every linked check observed
for every client mapped to that row. This is a filtered observation.
Neither full audit ran. No live Redis, ignored test, upstream executable
or workspace build ran in this verification. Keep REDIS-RS-01 open for
the combined fixtures. The [pipeline timing gap](#pipeline-reply-budget-redis-rs-07)
was still open at this revision.

## Local verification at 5513f5d9

These historical results predate the mock queue correction and retained
pool tests. They do not verify the current branch or combined fixtures.

Both audits passed independently on Rust 1.100.1 with disposable loopback
Redis 8.10.3 and the modules above. Each audit ran 78 existing probe rows
per client and 195 Transport and 113 Twin integration tests, including
five local-only checks and 24 named seed checks per client. A single
test can support multiple source rows. Zero upstream test binaries or
feature variants ran.

| Pin | Client | Test bodies with local adaptations | All rows with local adaptations | Excluded with a related check | Excluded without a check |
| --- | --- | ---: | ---: | ---: | ---: |
| 50ff1eb9 | Transport | 400 of 1,290 | 512 | 610 | 378 |
| 50ff1eb9 | Twin | 178 of 1,290 | 245 | 775 | 480 |
| beae89b8 | Transport | 400 of 1,288 | 512 | 608 | 378 |
| beae89b8 | Twin | 178 of 1,288 | 245 | 773 | 480 |

The last three columns partition the source rows for that client. For
example, a guard that checks a rejected RESP3 frame counts only under
“Excluded with a related check”. The two typed stream conversions added
at the newer pin account for both increases in that column.

The audits also ran all 95 Transport crate checks, including those
normally ignored. Separately, 140 Twin crate checks passed, including
doctests. The live Twin checks used a dedicated loopback child.
The historical Twin fixture launched its own child. The [combined plan](../../../docs/testing.md#redis-contract-fixture-review)
now runs the oracle's doctests and all contract cases in separate processes,
with formatting and strict Clippy for the fixture package and transport.
That historical run left the combined ignored cases open.

## Explicit replication acknowledgements

The Redis 8.10.3 archive run used Linux aarch64 with the Redis modules and
Rust 1.100.1. Archive revision `4f68da98` contained the replication ACK
implementation and the TLS fixture cleanup control. Each of the two pinned
redis-rs revisions passed 222 corpus checks, nine fixture checks, 255 internal
crate checks and 78 probes. The replication proof run used revision
`ca7d4f42` and checked 38 Lean theorems and 25 Kani harnesses with 89 reached
covers. The integrated production ACK change is `548d59e5`.
