# RESP reply allowance

Lean specifies the minimum wire and value budgets for declared items and
unfinished pipelined replies. Kani compiles both production allowance
functions and checks arbitrary native counters with both scanner item sizes.
It checks their result against widened accounting and reaches exact fit,
shortage, and overflow cases.

Redis transport tests feed the full scanner and both connection modes at
different read boundaries. The suite covers allowance arithmetic used by
the scanner, with I/O, syntax parsing and connection reuse exercised by
the transport tests.
