# Redis client test coverage (REDIS-RS-01)

[Redis's Rust guide](https://redis.io/docs/latest/develop/clients/rust/)
identifies redis-rs as a third-party library. Its
[crate manifest](https://github.com/redis-rs/redis-rs/blob/beae89b8cf8880bb69520421cdba8a68344efda3/redis/Cargo.toml)
points to [redis-rs/redis-rs](https://github.com/redis-rs/redis-rs).
We reviewed [beae89b8](https://github.com/redis-rs/redis-rs/commit/beae89b8cf8880bb69520421cdba8a68344efda3),
the public main tip on 2026-12-27 at 09:11 UTC. This pin identifies the
test reference only. The relay's dependency and defaults are unchanged.
The [source record](../../../docs/sources.md#redis-client-test-reference-2026-12-27)
includes the manifest and both notice checksums.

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

## Counting rules

The inventory inspects 206 tracked files including 142 Rust files. Each
source path plus line is unique, even when sync and async modules reuse
a function name. The complete feature union covers 1,288 test bodies in
74 files, including nine ignored by upstream.

| Package | Inline | Integration |
| --- | ---: | ---: |
| redis | 463 | 743 |
| redis-test | 81 | 1 |

The 997 plain tests, 34 Tokio tests, 209 async test attributes, 26 rstest
functions and 22 QuickCheck properties include the two parser properties
and 20 numeric macro invocations. The four rstest templates in
`test-macros` generate tests for annotated functions. The variant column
expands their runtime, connection and boolean dimensions and the explicit
rstest cases and values (1,636 potential invocations including ignored and
feature-gated tests). Count each source body once regardless of build
matrix, Redis version, argument loop, random samples or thread count.
The eight additional functions named `test_*` without test attributes
are helpers called by tests or an example.

The 208 supplemental rows include 167 Rust documentation blocks
(including cfg docs, 128 no-run examples, one compile-fail and five
ignored blocks), 15 example programs, both AFL targets and their 24 seed
inputs. Track these separately from unit and integration tests.
Standalone Markdown, shell and text snippets, Criterion workloads,
support code, the AFL reproducer and the placeholder Valkey crate do not
define additional tests. The extractor is specific to this pin. Recheck
macros, attributes, documentation and fixtures before any update.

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

The new integration target is disabled by default. Run it using a current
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

A separate control socket can set up data that a client cannot create,
or observe the effects of an operation. For example, it can configure
stream deduplication before Twin issues XADD, or subscribe before the
transport issues PUBLISH. Only commands exercised through the public
client count in the mapping. Neither client exposes a subscription API.

```sh
M=tests/redis-transport-contract/Cargo.toml
export REDIS_CONTRACT_MODULES=/opt/homebrew/lib/redis/modules
cargo test --locked --manifest-path "$M" --test upstream --features upstream
cargo test --locked --manifest-path "$M" --test upstream --features upstream,transport
cargo test --locked -p redis-transport -- --include-ignored --test-threads=2
```

The [integer probe](../tests/upstream/wire.rs) adapts
[the upstream parsing check](https://github.com/redis-rs/redis-rs/blob/beae89b8cf8880bb69520421cdba8a68344efda3/redis/src/parser.rs#L1221).
The local clients follow the [RESP integer grammar](https://redis.io/docs/latest/develop/reference/protocol-spec/#integers).
They accept signed decimal digits, including leading zeroes. They reject
whitespace even though the upstream fallback trims it. A malformed frame
after dispatch is an unknown outcome and the connection is retired.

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

## Verify the case mapping

Use the scratch directory from the inventory step and the module path
from the local checks. Run these commands at the repository root.

```sh
M=tests/redis-transport-contract
python3 -B -m unittest discover -s "$M/upstream" -p 'test_*.py'
python3 -B "$M/upstream/audit.py" "$D/redis-rs" > "$D/mapping.tsv"
python3 -B "$M/upstream/audit.py" "$D/redis-rs" --run > "$D/results.tsv"
```

The first audit resolves every source location, rejects omissions and
duplicates, and emits one TSV row per source with a permalink and the
corresponding decision file and line. Only `--run` can award a pass.
It runs both original probes, both opt-in integration targets and the
transport crate checks above, all locked. It requires the exact probe
parameter sets, every named check (even on excluded rows) and a mapping
for every opt-in test. Filtered, ignored, failed or ambiguous results
fail the audit. Logs and totals go to stderr. An audit that fails does
not write a results table.

Each pass means that the checks for **the stated scope** passed for
that client. The scope is the behavior observable through a local public
API. A row may cover part of a larger upstream scenario, for example
the returned error and continued socket use without a typed exception,
or RESP2 without RESP3. The checks do not execute upstream code or claim
the entire feature matrix. Many upstream functions repeat scenarios for
sync, async, typed and runtime variants. They share assertions here.
Checks attached only to exclusions never earn credit.

| Source | Both | Transport only | Twin only | Neither | Total |
| --- | ---: | ---: | ---: | ---: | ---: |
| Test bodies | 170 | 231 | 9 | 878 | 1,288 |
| Rust doc blocks | 45 | 41 | 0 | 81 | 167 |
| Example programs | 7 | 5 | 0 | 3 | 15 |
| AFL targets | 2 | 0 | 0 | 0 | 2 |
| AFL seeds | 11 | 0 | 0 | 13 | 24 |
| All sources | 235 | 277 | 9 | 975 | 1,496 |

For example, a scripted redirect reply checks preservation of the
server's code. It gives no credit for cluster discovery, slot routing or
retries. Likewise a rejected subscription checks lane integrity without
covering message delivery. The source-specific limitations in the TSV
apply even when another check on the same row passes.
