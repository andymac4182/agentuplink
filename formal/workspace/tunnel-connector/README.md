# Capsule integer framing

Lean proves that each unsigned 62-bit payload fits its selected width
and that the leading marker is separate from the payload. Kani uses
the production encoder and decoder for every value in that range and
every proper truncation of its encoding. It checks the minimal width
and the exact recovered value.

The capsule decoder advances its input buffer only when the integer
decoder returns a complete width. The existing connector tests cover
incremental capsule input, datagram bounds and stream termination.
