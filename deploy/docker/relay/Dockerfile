# syntax=docker/dockerfile:1.10
#
# Runtime-only relay image. The build context is deliberately an extracted,
# independently verified release archive staged by build-release-image.sh; it
# contains only bin/tunnel-relay. Source builds use Dockerfile.source instead.
#
# The digest is the OCI multi-architecture index for the official
# gcr.io/distroless/cc-debian13:nonroot image. It includes glibc, libgcc and
# the Debian CA bundle for the GNU Linux release binaries.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd

ARG VERSION=unknown
ARG REVISION=unknown
ARG SOURCE_DATE_EPOCH=0

LABEL org.opencontainers.image.title="Agent Uplink relay" \
      org.opencontainers.image.description="Minimal authenticated Agent Uplink relay" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.source="https://github.com/andymac4182/agentuplink" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.base.name="gcr.io/distroless/cc-debian13:nonroot" \
      org.opencontainers.image.base.digest="sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd"

# cc-debian13 supplies the CA bundle and libgcc/libstdc++ required by the
# glibc-linked release binary. A scratch image would require a separately
# produced static/musl artifact and would otherwise lose both those libraries
# and the trust store. No shell, package manager or second application binary
# is copied into this image.
COPY --chmod=0555 bin/tunnel-relay /usr/local/bin/tunnel-relay

USER 65532:65532
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/tunnel-relay"]
CMD ["serve", "--config", "/etc/agentuplink/relay.toml"]
