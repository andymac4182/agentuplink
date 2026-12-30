# Local performance decision for `855c7bd2b`

**Promotion blocked.** The [comparison](performance.json) passes the portable
accounting checks. Five of 16 latency cases and seven of ten throughput
cases miss their [reviewed limits](reviewed-budgets.json). All five allocation
cases, five instruction-count cases and six mixed-load cases pass. A passing
mixed-load budget here cannot establish per-pair isolation improvements.

| Measured case | Worst baseline | Worst candidate | Limit |
| --- | ---: | ---: | ---: |
| Cache read, two callers, EVAL, p99 | 302 µs | 1,256 µs | ≤ 378 µs |
| Cache read, two callers, EVALSHA, p99 | 251 µs | 716 µs | ≤ 302 µs |
| Coordination, one caller, EVALSHA, p99 | 1,123 µs | 1,772 µs | ≤ 1,235 µs |
| Coordination, two callers, EVAL, p99 | 1,097 µs | 3,774 µs | ≤ 1,371 µs |
| Coordination, two callers, EVALSHA, p99 | 2,019 µs | 2,391 µs | ≤ 2,321 µs |
| H2 RPC alone, operations/s | 1,035 | 790 | ≥ 828 |
| Cache read, two callers, EVAL, operations/s | 27,624 | 14,631 | ≥ 22,099 |
| Cache read, two callers, EVALSHA, operations/s | 26,012 | 15,354 | ≥ 23,411 |
| Coordination, one caller, EVAL, operations/s | 4,720 | 4,397 | ≥ 4,484 |
| Coordination, one caller, EVALSHA, operations/s | 2,565 | 2,131 | ≥ 2,308 |
| Coordination, two callers, EVAL, operations/s | 7,269 | 4,108 | ≥ 6,542 |
| Coordination, two callers, EVALSHA, operations/s | 3,312 | 2,700 | ≥ 3,146 |

The table rounds only for display. The gate evaluated unrounded values and
checked useful bytes/s alongside operations/s. Overlapping inputs for #349
and #350 count once in the totals. All 1,206,488 baseline and 1,154,457
candidate operations verified with zero refusals, rejections, failures,
timeouts or errors. The mixed transfers also verified 6,037,372,928 and
6,348,865,536 bytes, respectively. The passing control succeeded. Deliberate
regression, incomparable inputs and missing samples were rejected. Replaying
the candidate-release performance check refused the result.

## Combined release decision

The [integration summary](../integration-855c7bd2b.json) and
[performance result](performance.json) have the same candidate commit.
The compatibility peer was `33feac3dd`. The performance baseline was
`0d360c80f`. The [release dry run](../../../mesh-candidate-release.md#failed-performance-check-at-855c7bd2b)
accepted all 43 integration cases and stopped at the failed performance
check. It produced no release bundle.

The private integration records include process output. Their SHA-256
digest is in the summary. The public measurements below reproduce the
performance report and its paired sample digest. Only the original files
can be used as prerequisites for the release command.

## Scope and interpretation

- The [input manifest](comparison.json) pins `0d360c80f9fadf3382c4f9057b96b800fdd6723a`
  and `855c7bd2bec0e8aa837eb3be72c53a89bae8f669` on Rust 1.100.1, macOS 27.0
  and a ten-core Apple M1 Pro. The [budget method](../../../mesh-performance-gate.md#local-macos-arm64-comparison-policy)
  was committed at `e9493ca77` before collection. The local comparison owner
  reviewed the baseline ranges and locked the limits before comparison.
- The same disposable Redis served both binaries in sequence, baseline
  first. Each revision used two connections, one or two callers, 4 KiB
  values and three trials per case. Each trial warmed up for 500 ms and
  measured for 1.5 s. EVAL and EVALSHA switched order between trials.
  The two revision runs did not switch order. The cache and coordination
  sources match. The Redis client changes concern exclusive commands,
  while this workload uses shared connections. Executable digests differ.
  These measurements alone cannot attribute a slowdown to a source change.
- Relay trials alternated revision order across four rounds of all seven
  profiles on each of H2 and H3. Each window ran for six seconds after
  750 ms of warmup. Each used two workers and one loopback connection
  with eight streams. The baseline shared capacity. The candidate reserved
  one RPC slot and seven bulk slots. The load used one RPC caller with
  256-byte requests and 1,024-byte replies, eight 32 KiB bulk workers
  and a 25 ms pause in the stalled-reader profiles. The two revisions
  also differ in transport code, so this comparison cannot separate the
  scheduling effect from other changes.
- The host was shared. A separate relay-engine build overlapped the second round from about 11:28 UTC. Another Cargo workload was visible during the third round from 11:33 UTC and its owner paused new work at 11:34. No samples were excluded. A load check at the beginning or end of a trial cannot rule out contention during it.
- Peak allocation and retired-instruction meters ran in separate release
  binaries. Each scenario records three allocation trials and five
  instruction-count trials. The local verdict is specific to these inputs.

## Redis follow-up

In [four balanced pairs](order-control/README.md), all 2,258,178 operations
verified. The faster revision at p99 changed with run order for six of
eight cases. The candidate still had a higher median paired p99 and lower
median paired throughput in seven cases. Background compilation continued.
The [same-executable control](same-binary/README.md) repeats this schedule
with one binary on both sides. The [relay holdout](../../../mesh-mixed-load.md#eight-stream-holdout)
uses a separate policy fixed after the calibration run. Both diagnostics
leave the original decision unchanged.

## Relay windows

Each pair shows baseline / candidate. Latency and useful throughput
are medians of four windows. Queue depth and charged bytes are peaks
across those windows. All 112 windows passed the native validators with
zero refusals or timeouts. The relay files retain the individual
measurements, including the bulk-only controls.

| Carrier and profile | RPC p99 (ms) | Useful bulk (MiB/s) | Peak queue | Peak charged bytes |
| --- | ---: | ---: | ---: | ---: |
| H2 bulk-down | — | 81.17 / 82.87 | 0 / 8 | 271744 / 271744 |
| H2 bulk-down-paused | — | 8.26 / 7.36 | 0 / 6 | 271744 / 237776 |
| H2 bulk-up | — | 76.89 / 81.52 | 0 / 7 | 271744 / 271744 |
| H2 mixed-down | 9.520 / 8.712 | 82.59 / 83.34 | 2 / 7 | 274224 / 274224 |
| H2 mixed-down-paused | 38.904 / 38.204 | 7.37 / 7.20 | 2 / 4 | 274224 / 274224 |
| H2 mixed-up | 8.337 / 7.278 | 85.14 / 81.45 | 2 / 5 | 274224 / 274224 |
| H2 rpc-only | 1.978 / 1.814 | — | 0 / 0 | 2480 / 2480 |
| H3 bulk-down | — | 17.23 / 23.08 | 0 / 7 | 271744 / 271744 |
| H3 bulk-down-paused | — | 8.60 / 7.39 | 0 / 7 | 271744 / 237776 |
| H3 bulk-up | — | 22.91 / 21.88 | 0 / 7 | 271744 / 271744 |
| H3 mixed-down | 23.263 / 25.039 | 34.03 / 33.28 | 2 / 8 | 274224 / 274224 |
| H3 mixed-down-paused | 6.867 / 3.476 | 8.13 / 8.11 | 2 / 6 | 274224 / 240256 |
| H3 mixed-up | 34.401 / 19.290 | 26.93 / 33.27 | 2 / 7 | 271744 / 274224 |
| H3 rpc-only | 9.393 / 6.715 | — | 0 / 0 | 2480 / 2480 |

During the paused HTTP/3 download, median RPC p99 fell from 6.867 to
3.476 ms. Results changed direction across trials. For example, the
fourth HTTP/2 mixed download delivered 65.7 MiB/s on the candidate and
108 MiB/s on the baseline. Keep isolation opt-in until a fresh holdout
meets the paired limits.

## Replay the decision

Use a checkout containing both revisions. From the repository root, run
the following with Python 3.11 or newer. It expands the original measurements,
rebuilds the two derived inputs for each side and checks their digests.
The inner comparison should return 2. The wrapper succeeds only if the
decision and paired sample digest reproduce.

```sh
evidence=docs/evidence/mesh/performance-855c7bd2b
scratch=$(mktemp -d)
python3 -I -B - "$evidence" "$scratch/replay" <<'PY'
from pathlib import Path
import gzip,hashlib,json,subprocess,sys
source=Path(sys.argv[1])
out=Path(sys.argv[2])
out.mkdir(parents=True,exist_ok=False)
def sha(data):
    return hashlib.sha256(data).hexdigest()
def decoded(name):
    return gzip.decompress((source/(name+'.gz')).read_bytes())
def lines(rows):
    return b''.join((json.dumps(row,sort_keys=True,separators=(',',':'))+'\n').encode() for row in rows)
comparison=json.loads((source/'comparison.json').read_bytes())
(out/'comparison.json').write_bytes((source/'comparison.json').read_bytes())
for side in ('baseline','candidate'):
    raw=decoded(side+'-relay.jsonl')
    relay=list(map(json.loads,raw.splitlines()))
    assert len(relay)==56
    direct=decoded(side+'-cache.jsonl').rstrip(b'\n')+b'\n'
    direct+=lines(r['loads'][0]['measurement'] for r in relay if r['profile']=='rpc-only')
    (out/(side+'-direct.jsonl')).write_bytes(direct)
    (out/(side+'-mixed.jsonl')).write_bytes(lines(r for r in relay if r['profile'].startswith('mixed-')))
    for meter in ('cpu','peak-allocation'):
        filename=side+'-'+meter+'.jsonl'
        (out/filename).write_bytes(decoded(filename))
    for specs in comparison['sources'].values():
        s=specs[side]
        assert sha((out/s['path']).read_bytes())==s['sha256']
cmd=[sys.executable,'-I','-B','scripts/mesh-performance-gate.py','compare',
     '--comparison',str(out/'comparison.json'),'--budgets',str(source/'reviewed-budgets.json'),
     '--report',str(out/'performance.json'),'--benchmark',str(out/'benchmark.jsonl')]
result=subprocess.run(cmd)
report=json.loads((source/'performance.json').read_bytes())
assert result.returncode=={'passed':0,'failed':2}[report['status']]
assert (out/'performance.json').read_bytes()==(source/'performance.json').read_bytes()
assert sha((out/'benchmark.jsonl').read_bytes())==report['raw_results_sha256']
print('Reproduced',report['status'],report['raw_results_sha256'])
PY
```

The eight compressed files contain the native cache, relay, allocation
and instruction-count output for both revisions. The paired
`benchmark.jsonl` regenerated above has SHA-256
`08eec1d6f689b5b8cfa35fd1df65e6106e301bd9ab6de94d97d4de339fbc92be`.

## Candidate manifest

[The manifest](release-manifest.json) uses local review labels. Neither
label denotes a supported release. Its API and rollback baseline is
`33feac3ddb520a01c8e5b4c334cde44a1ec10bfb`. The performance baseline
above serves a different purpose. The [21-profile API report](mesh-compatibility.json)
replaces the local checkout and target prefixes in eight diagnostic tails
with `<candidate>` and `<cargo-target>`. All other data matches the original
report. The manifest binds the distributed copy.

Two clean checkouts generated identical bytes and resolved the eight
packages and three protocol patches at both commits. Verification rejected
a missing package, a different candidate, a changed patch tree, a wrong
predecessor, a mismatched benchmark digest, a missing profile set and a
sample from a different commit. To repeat the positive check after the
replay, use a clean checkout of the candidate as `$candidate_checkout`.

```sh
python3 -I -B scripts/mesh-release-manifest.py \
  --repository "$candidate_checkout" \
  --release candidate-855c7bd2b --candidate 855c7bd2bec0e8aa837eb3be72c53a89bae8f669 \
  --previous-release reviewed-baseline-33feac3dd \
  --previous-commit 33feac3ddb520a01c8e5b4c334cde44a1ec10bfb \
  --notes docs/mesh-release-notes.md \
  --compatibility "$evidence/mesh-compatibility.json" \
  --benchmark "$scratch/replay/benchmark.jsonl" \
  --check "$evidence/release-manifest.json"
```
