# `mesh-coordination` initial formal coverage

This suite checks public lease-key construction rules. Redis ownership,
leases, scripts, fencing, and recovery are outside this proof slice.

## Properties and correspondence

`Proof.rs` contains exact projections of these items from
`crates/mesh-coordination/src/lib.rs`: the namespace/name limits, reserved
namespace, `LeaseKeyError`, `LeaseKey` fields, `LeaseKey::new`, and
`valid_segment`. `source.py` checks each production item against its pinned
SHA-256 and requires its `Proof.rs` projection to match. Its self-test makes a
changed-source and changed-projection negative control fail. The surrounding
`Arc<str>` wrapper uses the same standard-library field types as the extracted
items.

| Property | Kani harness and domain | Lean statement |
| --- | --- | --- |
| Empty namespace/name errors take precedence; over-limit lengths are rejected; one-byte public segments are retained; exact maximum lengths proceed to character validation. | `public_lease_key_lengths_and_precedence_are_enforced`: namespace lengths are explicit cases 0, 1, 128, and 129; name lengths are 0, 1, 512, and 513. Maximum-length fixtures start with a space so character validation exits immediately after the length checks; unwind 10; seven cover sites. | `accepted_lengths_are_nonempty_and_bounded`, `maximum_public_lengths_are_accepted`, `empty_namespace_is_rejected`, and `overlong_name_is_rejected` model only the byte-length predicate. |
| The reserved prefix and sampled invalid characters are refused with the corresponding error. | `reserved_namespace_and_invalid_segments_are_refused`: one reserved-prefix string, one namespace containing a space, and one name containing a space; unwind 40; three cover sites. | No Lean theorem models the reserved prefix or character grammar. |

The length harness checks four explicit values per field around and at the
boundaries, not every possible input. Its maximum-length fixtures are rejected
for their first space after proving that the exact limit is not classified as
too long; Kani does not walk a 512-byte valid segment here. The content cases
are ASCII; byte length and the full accepted character set are not
exhaustively enumerated by Kani.

## Gaps

No Redis operation, tenant authorization, owner lease, atomic script, fencing,
recovery, arbitrary Unicode content, allocation failure, or concurrent
behavior is covered. The Lean results prove the length abstraction, not Rust
string processing.

## Local evidence

`source.py --self-test` passed, including its changed-source and
changed-projection negative controls. Lean 4.22.0 compiled all four listed
theorems. Kani 0.69.0 / CBMC 6.11.0 completed both harnesses and reached all
10 cover sites. No claim is made here about Redis or cluster behavior.
