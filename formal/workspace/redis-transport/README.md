# RESP2 reply compatibility and allowance

Lean specifies the minimum wire and value budgets for declared items and
unfinished pipelined replies. Kani compiles both production allowance
functions and checks arbitrary native counters with both scanner item sizes.
It checks their result against widened accounting and reaches exact fit,
shortage, and overflow cases.

The same suite imports the production RESP2 scanner. Kani checks bounded
complete status, error, integer, bulk, null bulk and null array replies,
and that ten top-level RESP3 markers fail with `Syntax`. A separate proof
checks that the production value reader preserves the layers and limits of
a complete nested array. The `ErrorLine` and `Violation` definitions in the
harness are small adapters; the scanner, limits and reply-value reader are
the production source. Lean states the exact five-marker RESP2 set and that
the modeled RESP3 markers are disjoint from it.

Redis transport tests feed the full scanner and both connection modes at
different read boundaries. The suite covers allowance arithmetic used by
the scanner and a finite set of reply shapes. It does not prove arbitrary
nesting, all malformed byte strings, command classification, I/O,
subscription delivery, cluster routing, retry scheduling or connection
reuse. The transport tests cover those runtime paths at their stated scope.
