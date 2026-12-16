# Verify the HTTP proxy in the published Linux images

The [container workflow](../../.github/workflows/release-containers.yml)
verifies each Linux architecture before publishing shared tags. The build
records the exact BuildKit digests. A separate job with read-only package
access runs [image checks](verify-image.sh) and this
[HTTP rehearsal](verify-http-proxy.py). The final manifest job uses the
same digests directly.

## Run locally

Use Linux Docker or a Docker Desktop Linux VM. Run on the target architecture.
You need host Python 3.11+ and OpenSSL 3.5+ with ML-DSA. Use the repository
root and a clean checkout of the matching release. The preparation helper can
use local debug binaries if they exist.

After verifying the [release provenance and images](README.md), set `RELAY`
and `EXIT_NODE` to the full GHCR references with immutable `@sha256:…`
digests. Load the four images before running the script. The verifier itself
never pulls images.

```bash
set -euo pipefail
: "${RELAY:?set a pinned relay reference}" "${EXIT_NODE:?set a pinned exit-node reference}"
redis='public.ecr.aws/docker/library/redis@sha256:6cbef353e480a8a6e7f10ec545f13d7d3fa85a212cdcc5ffaf5a1c818b9d3798'
fixture='public.ecr.aws/docker/library/python@sha256:e48f59cdba69a3cbd9ed2cf0f348d90d45a8d350d98134cf1070bc106ee9ed90'
for ref in "$RELAY" "$EXIT_NODE" "$redis" "$fixture"; do
  docker pull "$ref"
done
bash deploy/docker/verify-image.sh --component relay --image "$RELAY"
bash deploy/docker/verify-image.sh --component exit-node --image "$EXIT_NODE"
python3 -IB deploy/docker/verify-http-proxy.py \
  --relay-image "$RELAY" --exit-image "$EXIT_NODE" \
  --redis-image "$redis" --fixture-image "$fixture"
```

The verifier exits nonzero for missing images, mismatched runtime identity,
unexpected traffic results or incomplete cleanup. Offline unit tests run with
`python3 -IB deploy/docker/test_verify_http_proxy.py`.

## What a pass means

* One relay, two independent exits, two fixed HTTP origins, a synthetic
  caller and disposable Redis run on an internal Docker network. No host
  port is published. The exit and consumer TLS identities and Redis
  server and client identities use ML-DSA-65. The caller and Redis TLS
  profiles require TLS 1.3 and `X25519MLKEM768`. Redis requires client
  authentication and a separate random password.
* Direct requests reach their respective origins. A shared group reaches
  both. A missing caller token must return 401. An unknown group must be
  refused. Stopping A makes new group requests go to B. Starting A again
  restores its direct route.
* Revoking B's grant removes it from group selection. Both exits stop, the
  relay restarts against the same Redis process and both exits start again.
  A still serves requests and B's grant stays revoked.
* Redis then restarts on its own append-only volume while the relay runs.
  The [single-relay continuity check](../../docs/operator.md) must allow A
  to serve again while B stays revoked. The volume is removed at cleanup.

All identities and bodies are synthetic. The helper with `CAP_CHOWN` has
no network and stages separate volumes for the relay, Redis and each exit.
It never receives the CA or OIDC signing keys. Runtime containers use UID
65532, read-only root filesystems, no new privileges and no capabilities.
The verifier passes the caller token over stdin and discards response
content after extracting a known test label. Cleanup targets only the
generated container, volume and network names.

This exercises a **direct WebSocket** tunnel. Test
[CloudFront mTLS](../../docs/cloudfront.md), your own OIDC issuer,
[optional Envoy](../../examples/envoy/README.md) and recovery from an
off-host backup separately. The [AWS runbook](../../docs/aws-http-production.md)
lists the site-specific checks.
