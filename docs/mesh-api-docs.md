# Shared mesh API documentation staging

This command makes a local, versioned Rustdoc review tree from a verified
[#380 release manifest](../scripts/mesh-release-manifest.py). The manifest's
full source commit must equal a clean, committed `HEAD`. Staging checks package
and protocol-patch trees, lock and notes digests, the predecessor snapshots,
and the required Rust 1.95 consumer profiles against committed source. It
copies the manifest into each version directory so the staged API and the
source identities stay together.

The crate versions and release labels describe Git source. The shared packages
have `publish = false`; this process creates no registry release or hosted
release evidence. A predecessor label in a manifest is not proof that a
previous release was published.

## Candidate commands

Run these after #380 has produced and verified a manifest for a committed
candidate. Keep the manifest and staging output outside the candidate checkout.
Build Rustdoc from that same clean candidate immediately before staging.

```sh
cargo +1.95.0 doc --locked --no-deps --all-features \
  -p meshmallow-cache -p meshmallow-cache-distributed -p meshmallow-coordination \
  -p meshmallow-http -p mesh-transport -p ninep-wire -p redis-transport -p mesh-redis
cargo +1.95.0 test --locked --doc --all-features \
  -p meshmallow-cache -p meshmallow-cache-distributed -p meshmallow-coordination \
  -p meshmallow-http -p mesh-transport -p ninep-wire -p redis-transport -p mesh-redis
python3 -I -B scripts/stage-mesh-docs.py \
  --manifest /path/to/verified-mesh-release.json \
  --rustdoc target/doc \
  --output /path/outside/checkout/mesh-docs
python3 -I -B scripts/stage-mesh-docs.py \
  --check --output /path/outside/checkout/mesh-docs
```

Staging works on a copy of the complete Rustdoc tree. Cargo 1.95 can
omit the root crate index even though its help page links there. In that
case, the stager builds an index from the manifest. Links in embedded crate
READMEs point to files and directories verified at the source commit.
Known references inherited from tracing and Tokio link to docs.rs at the
unique version in that commit's Cargo lockfile. The stager omits an absent
Rustdoc implementor script only for its own trait with an empty list.

The local check follows HTML links and assets and verifies anchors,
including encoded implementation IDs and both endpoints of source ranges.
Missing cross-crate links, unresolved Rust paths and missing required
scripts stop staging. Rechecking the stage reads local files and Git
objects. Check external URLs separately before publication.

`staging.html` lists release labels in lexical order and selects the label
installed by the latest successful stage command. `--check` requires every
selector option to resolve to one staged version and exactly one option to be
selected. Staged version directories are immutable: retrying the same release
requires an identical manifest and Rustdoc tree, and an existing label cannot
be replaced with different contents. Staging a different label preserves all
previous version directories.

## Required Git-source consumer profiles

The staged profile table shows the five profiles #380 requires. Its default
feature names are read from the candidate's Cargo manifests, and its explicit
features and default-feature switches must match those manifests and the
compatibility report.

| Profile | Package | Enabled defaults | Explicit features |
| --- | --- | --- | --- |
| `mesh-cache-default-consumer` | `mesh-cache` | `store` | none |
| `mesh-cache-minimal-consumer` | `mesh-cache` | none | none |
| `mesh-transport-http2-consumer` | `mesh-transport` | none | `http2` |
| `mesh-transport-http3-consumer` | `mesh-transport` | none | `http3` |
| `mesh-transport-http2-http3-consumer` | `mesh-transport` | none | `http2`, `http3` |

The cache minimal profile disables default features and enables no explicit
features. The HTTP/2-only profile disables the transport's default `http3`
feature and enables `http2`. The table is tied to the exact candidate; it does
not describe a registry package.

## Existing examples and scope

The source links on each staged version page point to the candidate's immutable
40-character commit. They include the ownership, trust, deadline, cancellation
and resource guidance, the cache example index and code, the HTTP/2 example
guide and code, and the two Cargo manifests that declare the feature profiles.

The checked-in examples cover a minimal local cache and custom store with no
optional features; disk admission with `disk`; Redis storage with `redis`;
coordinated Redis fills with `coordination` and `redis`; a two-engine cache
stack with `cache-stack-qualification`; and an HTTP/2-only consumer with
`default-features = false` and `http2`. The HTTP/2 example supplies a fixture
identity policy, uses a bounded deadline, and records an effect before
cancellation as an unknown outcome without replay. These are source examples
using synthetic data and loopback fixtures, not hosted service evidence.

Example coverage does not close every broader qualification gate. The cache
examples guide keeps joined transport cancellation and the complete peer
corruption repair controls as separate work. API staging does not qualify a
release or satisfy the integration, performance, source-compatibility,
clean-consumer, immutable-tag or retry-rehearsal gates described by the
[#381 candidate dry run](mesh-candidate-release.md).

## Version and migration information

The version page compares the manifest's predecessor and candidate package
versions. It does not infer source compatibility or feature migrations. The
manifest's candidate notes link is pinned to the candidate; those notes may
include migration instructions when the compatibility review requires them.
The predecessor commit is checked as an ancestor, and its package and protocol
patch snapshots are checked against that exact source tree. A supplied release
label is only a manifest label.

## Candidate documentation at 855c7bd2b

Two staging passes from the same [candidate manifest](evidence/mesh/performance-855c7bd2b/release-manifest.json)
and Rust 1.95 API output produced 694 API pages with the same directory
digest. Both passed the independent stage check. The sole version selector
chose the local candidate. Staging left the top-level release index absent.

The link check followed 116,392 references. Of 537 distinct external URLs,
29 GitHub source references resolved to the intended objects at commits
reachable from main, including the filesystem-store heading. GitHub also
returned issues #355 and #356. All other links resolved across 186 public
pages. The check followed ten Rustdoc redirections and validated anchors
and complete source line ranges at their destinations. These are local
checks of an unpublished candidate. The [performance decision](mesh-performance-gate.md#local-decision-at-855c7bd2b)
prevents promotion.
