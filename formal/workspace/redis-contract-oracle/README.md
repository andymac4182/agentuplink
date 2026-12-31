# Independent Redis contract oracle formal coverage

This suite covers short RESP bulk-header recognition and decimal-byte
round-tripping for small payload lengths. Select it with
`python3 -I -B formal/workspace/verify.py --tools "$tools" --crate redis-contract-oracle`.

## Properties and correspondence

`Proof.rs` imports the RESP2 codec kept inside
`tests/redis-transport-contract/src/fixture_codec.rs`. The harness calls the
independent test oracle's `decimal_bytes` and `short_bulk_header` functions;
it does not import the production transport parser or encoder.

| Property | Kani harness and domain | Lean statement |
| --- | --- | --- |
| Values from 0 through 999 encode to one, two, or three decimal digits and parse as the matching short bulk length. | `short_bulk_header_round_trips_one_to_three_decimal_digits`: symbolic `usize` constrained to `0..=999`; unwind 6; three cover sites for each digit width. | `three_digit_decimal_reconstruction` proves the arithmetic decomposition; `supported_short_header_length_is_exactly_four_five_or_six` models the three accepted wire-header lengths below 1000. |
| A four-byte candidate with a non-digit after `$` is rejected. | `short_bulk_header_rejects_non_decimal_header_bytes`: symbolic `u8` constrained outside ASCII `0..=9`; unwind 4; one cover site. | No Lean theorem models the parser's byte-pattern match. |

The first harness constructs the complete header from the actual decimal
encoder before calling the actual parser. The second exercises one invalid
byte position in the shortest numeric form.

## Gaps

No large length, nil bulk header, two- or three-digit malformed position,
trailing payload, streaming fallback, frame limits, transport I/O, retry, or
cancellation behavior is covered. Lean proves arithmetic and a length
abstraction, not the Rust parser.

## Local evidence

Lean 4.22.0 compiled both listed theorems. Kani 0.69.0 / CBMC 6.11.0
completed both listed harnesses and reached all four cover sites.
