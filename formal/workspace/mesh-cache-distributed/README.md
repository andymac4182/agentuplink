# `mesh-cache-distributed` formal coverage

This suite checks the two-peer ranking helper and the production read-order
decision that prioritizes discovered holders inside the approved peer set.

## Properties and correspondence

`Proof.rs` contains `preferred_pair` extracted from
`crates/mesh-cache-distributed/src/read.rs` and
`prefer_discovered_peers` extracted from
`crates/mesh-cache-distributed/src/peers.rs`. `source.py` pins both exact
production items by SHA-256 and checks that the marked projections in
`Proof.rs` match them. Its self-test rejects changed source and changed
projection.

| Property | Kani harness and domain | Lean statement |
| --- | --- | --- |
| The selected peers are the two lowest `(score, peer ID)` pairs, are distinct, and are returned in ranking order. | `preferred_pair_returns_distinct_lowest_ranked_peers`: four IDs form an arbitrary permutation of `0..3`; all four scores are symbolic `u8`; unwind 8; three cover sites for a selected-score tie, a non-first selected peer, and unequal scores. | `insertion_keeps_the_pair_sorted`, `insertion_head_is_minimum_of_previous_head_and_candidate`, and `equal_scores_break_ties_by_peer_id` prove the simplified ordered-pair insertion model. |
| Discovered holder IDs only reorder the bounded approved prefix; they cannot add an unapproved peer, duplicate a peer, or remove fallback candidates. | `prefer_discovered_peers_only_reorders_bounded_approved_peers`: four approved IDs, six arbitrary observations, and a symbolic limit from 0 through 4; unwind 16; four cover sites for an outsider, a preferred holder, a narrowed candidate limit, and a duplicate observation. | `preferred_candidates_are_approved` proves every read candidate stays in the caller-approved prefix. |

The harness exhausts all four-peer permutations and all 8-bit score
assignments. The input has exactly four distinct peers, so both returned
slots are populated.

The holder-order harness checks arbitrary observation identities, including
unapproved IDs and duplicates. It proves the result stays within the caller's
approved prefix, remains unique, respects the candidate limit, and keeps all
approved fallback peers in the output.

## Gaps

Duplicate IDs, fewer or more than four peers, a stateful or unstable score
closure, generic `Ord` implementations, placement-score construction,
eligibility filtering, cache lookup, cancellation, and distributed behavior
are not covered. Lean proves an insertion abstraction, not the Rust iterator
or generic ordering implementation.

## Local evidence

`source.py --self-test` passed, including changed-source and
changed-projection negative controls. Lean 4.22.0 compiled the three initial
ranking theorems. Kani 0.69.0 / CBMC 6.11.0 completed the initial ranking
harness and reached all three cover sites. The holder-order property was
added for issue #368; its Lean and Kani runs remain pending the root-owned
proof slot.
