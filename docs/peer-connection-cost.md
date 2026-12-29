# HTTP/3 peer connection cost

Use the ignored `connection_cost` test to measure an authenticated client and
server together on one host. Both share a two-worker Tokio runtime. Each side
uses one UDP endpoint. A different synthetic DNS name per link prevents pool
reuse across links. The test checks the server connection count before and
after idle and after the last response. Each link completes a warmup and
then runs one request at a time, validating every byte of a 1 KiB echo.

## Reproduce on macOS

Build the same test fixture on both revisions. Keep the resulting executables
under distinct names outside the build tree. Cargo reports their paths in its
JSON output.

```sh
cargo build --release --locked -p tunnel-transport --test peer_stalls \
  --message-format=json | python3 -c '
import json, sys
for item in map(json.loads, sys.stdin):
    if item.get("executable") and item["target"]["name"] == "peer_stalls":
        print(item["executable"])'
python3 scripts/peer-connection-cost.py /path/to/before /path/to/after > runs.jsonl
```

Each repetition reverses binary order. Each process warms either one link
or 128, idles for 12 seconds, then runs at least 10,000 total exchanges and
at least 500 per link. The sampler reads Darwin's `proc_pid_rusage`
every 50 ms. For each phase subtract the median one-link footprint from the
median 128-link footprint in the same repetition and divide by 127. This
estimates incremental physical footprint in KiB per pair, including both ends
and allocator retention. It excludes kernel socket buffers. The sampler
also records RSS, which varies with page residency under memory pressure. Active RSS includes the workload tasks and their input buffers.

CPU cores are the change in process CPU seconds divided by sampled wall
seconds. CPU per echo uses that rate and the test's measured throughput.
CPU time includes user and system ticks converted with the Mach timebase. Use longer idle periods for timer studies. The active
phase includes task creation and completion. Handshakes are outside both
phases. Do not extrapolate these results to a relay fleet, WAN, a mounted
filesystem or a full exit session.
