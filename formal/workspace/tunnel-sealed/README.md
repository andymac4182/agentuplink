# Body compression memory window

Lean proves that the encoder window chosen from a rounded exponent is bounded
and permitted by the decoder limit. Kani compiles the production selection and
checks every optional 64-bit body length. It verifies minimal coverage within
the allowed encoder range, the default window for longer and unknown bodies,
and correct fallback when rounding a large length would overflow.

The suite covers window selection. The packed-body tests exercise zstd
configuration and the streaming encoder and decoder.
