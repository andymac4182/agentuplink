# syntax=docker/dockerfile:1.10
#
# Runtime-only device image. The context is an extracted, independently
# verified release archive staged by build-release-image.sh; it contains only
# bin/tunnel-exit-node. Source builds use Dockerfile.source instead.
#
# This is the official distroless Debian 13 nonroot multi-architecture index.
# cc (rather than static) is intentional: the advertised Linux binaries are
# glibc-linked and the image supplies libgcc plus the system CA bundle.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd

ARG VERSION=unknown
ARG REVISION=unknown
ARG SOURCE_DATE_EPOCH=0

LABEL org.opencontainers.image.title="Agent Uplink exit node" \
      org.opencontainers.image.description="Minimal authenticated Agent Uplink device client" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.source="https://github.com/andymac4182/agentuplink" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.base.name="gcr.io/distroless/cc-debian13:nonroot" \
      org.opencontainers.image.base.digest="sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd"

# A device image is intentionally one application binary. The optional
# tunnel-deadman helper remains a separate release artifact and is not silently
# bundled into this minimal image.
COPY --chmod=0555 bin/tunnel-exit-node /usr/local/bin/tunnel-exit-node

USER 65532:65532
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/tunnel-exit-node"]
CMD ["--help"]
