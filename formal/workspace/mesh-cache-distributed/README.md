# `mesh-cache-distributed` formal coverage

This suite checks the two-peer ranking helper and the production read-order
decision that prioritizes discovered holders inside the approved peer set.
It also checks the reference stage and publication size checks.

## Properties and correspondence

The Kani projection contains the exact production items `preferred_pair`
from `read.rs`, `approved_holder` from `engine.rs`, and two reference limits
from `reference.rs`. The source check pins each item and binds the reference
limits to the coordination crate's 64 KiB publication limit.

| Property | Kani harness and domain | Lean statement |
| --- | --- | --- |
| The selected peers are the lowest two distinct `(score, peer ID)` pairs in order, or one when all inputs coincide. | `preferred_pair_returns_distinct_lowest_ranked_peers`: four IDs in `0..3` with replacement and four symbolic `u8` scores, unwind 8. Five covers exercise a tie, a non-first selected peer, unequal selected scores, all IDs equal, and duplicates with a runner-up. | `insertion_keeps_the_pair_sorted`, `insertion_head_is_minimum_of_previous_head_and_candidate`, and `equal_scores_break_ties_by_peer_id` prove the simplified ordered-pair insertion model. |
| Holder lookup returns the canonical approved peer for a bounded exact identifier. | `holder_discovery_resolves_only_canonical_bounded_approved_peers` checks every byte-sized observation and size cap against two canonical peers with distinct route data. Four covers exercise both approved peers, an outsider, and a size refusal. | `preferred_candidates_are_approved` proves every read candidate stays in the caller-approved prefix. |
| A reference stage is admitted only above the existing 64 KiB inline limit, at or below the configured trusted maximum, and when the length fits `usize`. | `reference_stage_admission_excludes_inline_and_oversized_lengths`: arbitrary `u64` expected and maximum lengths; unwind 1; covers inline boundary, accepted length and over-maximum input. | `accepted_reference_stage_is_above_inline_limit` and `accepted_reference_stage_is_within_trusted_maximum` prove the arithmetic model. |
| An encoded caller reference plus its type tag never exceeds the coordination backend's 64 KiB publication limit. | `encoded_reference_and_type_tag_never_exceed_inline_publication_limit`: arbitrary `usize` encoded length; unwind 1; covers accepted and rejected lengths. | `accepted_reference_payload_stays_within_64k` proves the sum bound. |

The harness checks every four-ID sequence and every 8-bit score assignment.
Both selected IDs must occur in the input. Each ID other than the winner
requires a runner-up whose rank is greater than the winner's and at most
that ID's rank. When all IDs coincide the second slot must be empty.

The holder-order harness checks arbitrary observation identities, including
unapproved or oversized IDs and resolves approved ones to the caller's
canonical peer. Engine integration tests check the lookup limits,
duplicate handling, fallback candidates and stable write placement.

## Gaps

Fewer or more than four input positions, a stateful or unstable score
closure, generic `Ord` implementations, placement-score construction,
eligibility filtering, cache lookup, cancellation, and distributed behavior
are not covered. Lean proves an insertion abstraction, not the Rust iterator
or generic ordering implementation.

Reference proofs cover the encoded publication limit and stage admission.
Real storage and coordination behaviors are exercised separately in the
MESH-REF-01 integration cases.

## Local evidence

The source check rejects changes to production items and projections.
The combined suite checked seven Lean theorems and four Kani harnesses
with twelve reached covers. The reference limits cover length and size
inputs and the publication cap. MESH-REF-01 records the isolated Redis
run and outstanding joined peer/disk evidence.
