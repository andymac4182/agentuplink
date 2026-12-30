# Shared mesh candidate release dry run

The [manual candidate workflow](../.github/workflows/mesh-candidate-release.yml)
checks one exact Git commit and saves a review bundle. It has read-only
repository and Actions permissions. It does not create tags, push, publish
packages, change release documentation selectors, or deploy. The release tag
and any later publication are separate operator-authorized actions.

Run the workflow from `main` with the full candidate and previous commit IDs,
their release identifiers, and the run ID and artifact name for the completed
qualification bundle. The evidence run must be a successful push CI run on
`main` whose `head_sha` equals the candidate commit. The artifact must contain:

```text
integration.json          #373 machine-readable integration verdict
integration.jsonl         #373 case results named by integration.json
performance.json          #374 metric comparison and negative controls
benchmark.jsonl           #374 raw candidate samples consumed by #380
mesh-msrv.json            #376 output from check-crate-boundaries.py
mesh-compatibility.json   #377 output from check-mesh-api-compatibility.py
rustdoc/                  # complete Rustdoc tree for this candidate
```

The artifact's #373 verdict uses schema 1, `gate: "mesh-integration"`,
`status: "passed"`, full `candidate_commit` and `previous_commit` values,
a non-empty `feature_set`, and `tested_peer_commits` containing both exact
revisions. Its `coverage` object must pass `coordination`, `fault_cases`,
`mixed_version_matrix`, `candidate_to_prior`, `prior_to_candidate`,
`rolling_rollback`, `identity_isolation`, `ownership_fencing`,
`payload_integrity`, and `dispatch_certainty`. Every JSONL case row records
one of those fixed coverage labels, and the rows must cover all ten areas.
`required_cases` must appear in the JSONL case rows. The report hashes those
raw rows. Its negative controls
must report `incompatible_peer: "rejected"` and
`missing_result: "rejected"`.

The #374 report uses schema 1, `gate: "mesh-performance"`, `status:
"passed"`, exact candidate and pinned baseline commits, and a SHA-256 digest of
`benchmark.jsonl`. The pinned baseline must resolve to an ancestor of the
candidate. It contains passing, budgeted comparisons for
`tail_latency`, `verified_throughput`, `allocations`, `cpu`, and
`mixed_workload`. Each comparison records its direction, candidate value,
baseline value, and budget. Candidate timeouts, refusals, and errors must be
zero. Its controls record a passing run and reject a deliberately regressed,
incomparable, and missing-sample run. The #380 manifest checker independently
checks that every raw sample is clean and belongs to the candidate.

The #376 file is the evidence JSON emitted by the existing locked Rust 1.95
standalone-consumer gate. The verifier checks the compiler, workspace and
lockfile digests, exact source-tree digests, all required consumer profiles,
and that no profile is pending. The #377 report and benchmark samples are
passed to the existing #380 manifest generator and checker. The existing
version checker and #379 staged-docs tool also run against the candidate
checkout.

The generated bundle includes `mesh-release.json`, all prerequisite evidence,
the checked local versioned docs, and `candidate.json`. That receipt binds the
four gate reports and raw artifacts to the exact source commit. The candidate
tag name is `agentuplink-mesh-<release-id>`; a present tag is accepted only if
it is annotated, points to the exact commit, and its entire message equals the
candidate receipt's content-bound tag message. The dry run never creates or
changes that tag.

The output directory is installed with one atomic rename. Refiring the same
dry run succeeds only when the already installed bundle has identical
contents. A different report, manifest, docs tree, or receipt under the same
release identifier fails closed. An interrupted process can leave a hidden
temporary directory beside the output; retry writes a fresh temporary bundle
and never treats that partial directory as a release.

This workflow verifies source and report structure. Closing #381 still needs
the real #373/#374/#376/#377 evidence artifacts, a first clean-consumer build
from the qualified immutable release, a supervised failed-gate/interruption
rehearsal, and an operator-owned publication review. This source task does not
claim those release outcomes.

## Failed performance check at 855c7bd2b

The [candidate manifest and input records](evidence/mesh/performance-855c7bd2b/README.md)
resolve both pinned revisions and reproduce the failed decision. Passing
the actual report and raw samples to `check_performance` blocked the
candidate before publication.

The full local dry run then supplied the same candidate's [integration
result](evidence/mesh/integration-855c7bd2b.json), the original integration
JSONL, performance report and samples, MSRV and compatibility files and
the rustdoc directory. It accepted the integration evidence against
`33feac3dd`, then exited with status 1 at the #374 check. No bundle was
created. Checks after that failure, including validation of the MSRV
file by this command, were never reached.

The manifest identifies a local API baseline
and a proposed candidate. The baseline is available for comparison and
does not establish a previously supported library release. No release
tag, consumer recommendation or current documentation pointer changed.
