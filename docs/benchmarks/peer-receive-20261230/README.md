# Receiving one cluster record

The receive code at [a83c342d4](https://github.com/andymac4182/agentuplink/commit/a83c342d406a7360286bd74691373df1320f6cdc)
keeps a single transport charge for the only reader. When the start of
the input is a complete record at a record boundary, the decoder
validates its body, reserves room and copies it directly. This skips
the vectors for the batch plan, reservations and output. Fragmented
records still use the incremental parser. A cancelled wait preserves
the unread bytes and their transport charge.

## Results on macOS arm64, Rust 1.100.1

Each measurement receives a borrowed contiguous frame through the HTTP
body budget, decodes one record and drops it. Zero payload means a
keepalive. The other records carry device data. The probe excludes
socket I/O, TLS, scheduling, admission waits and application work.

The [allocation run](counted.csv) uses the repository's
[counting allocator](../../../crates/redis-transport/measure/src/live.rs).
Times come from a [separate run](plain.csv) with the default allocator.
These are medians of six runs per variant. The last two columns give the
median of six within-order changes from shared to direct in each trial.
The [repeat](repeat/plain.csv) used a fresh build of the probe and the
same release libraries. The host was also running other tests.

| Payload | Shared batch ns | Owned batch ns | Owned direct ns | Paired change | Repeat |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 0 B | 237.1 | 204.6 | 119.2 | −49.56% | −52.41% |
| 256 B | 289.2 | 260.9 | 157.3 | −45.10% | −46.64% |
| 1 KiB | 330.0 | 288.6 | 197.5 | −40.84% | −41.52% |
| 16 KiB | 954.9 | 897.6 | 822.7 | −12.59% | −18.47% |

The two allocation runs agreed on every total. A nonempty record
required six, five and two allocation calls respectively. A keepalive
required five, four and one. For every payload size the direct path
requested 216 fewer heap bytes than the shared batch path. The owned
chunk required 48 bytes inline compared with 40 for the shared chunk.
No net allocation or outstanding transport or record charge remained
after a loop. These figures measure allocation traffic. Resident memory
and sustained throughput need separate measurements.

## Reproduce

From the repository root, with the pinned toolchain and a private
Cargo target directory, choose a new output directory for each run.

```sh
probe=docs/benchmarks/peer-receive-20261230
python3 -IB "$probe/run.py" "$probe"
python3 -IB "$probe/run.py" "$probe/repeat"
cargo build --locked --release -p tunnel-cluster -p mesh-http \
  --message-format=json-render-diagnostics \
  | python3 -IB "$probe/run.py" --measure "$PWD/peer-samples"
```

The [driver](run.py) compiles [one probe](measure.rs) twice against the
same Cargo artifacts. All six permutations of three paths run once,
with 2,048 warmups per path and permutation. Each sample uses 100,000
iterations up to 1 KiB and 20,000 at 16 KiB. Variants 0, 1 and 2 use
shared batch, owned batch and owned direct respectively. The CSV files
record total allocation calls and requested bytes for each sample,
and elapsed nanoseconds per frame in the timing pass.
