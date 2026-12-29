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

The Pub/Sub slice imports the production pure mode state and wire-label
classifier. Kani candidates cover channel, pattern and shard command names
and frame-label separation, subscription-family exclusivity, and
acknowledgement sequencing. Lean states the same family and transition
properties. Synthetic duplex tests
cover the exclusive pull API, RESP2 pattern and shard frame shapes, bounded
command admission, read-ahead retention, and `PUBLISH` on the shared lane.
These additions do not establish full command compatibility or Redis server
version support; the crate tests and applicable-server matrix remain pending.
