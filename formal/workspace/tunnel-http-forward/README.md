# HTTP forward record headers

Kani compiles the production codec and checks all eight-byte headers.
Acceptance matches the independent tag, flag and length rules. Accepted
headers encode to the same bytes, fit within the record limit and
report the correct number of body bytes. Covers exercise every record type,
the maximum plain body, the exact compressed ratio and two rejection
boundaries.

Lean proves record size, compressed expansion and END framing over
natural numbers using the same wire policy. This suite addresses fixed
headers. Payload parsing, compressed frame contents, HTTP stream order,
transport negotiation and decoding under partial input require separate
verification.
