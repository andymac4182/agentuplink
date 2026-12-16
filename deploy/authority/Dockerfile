# syntax=docker/dockerfile:1
# Build from the repository root. No runtime secrets belong in the context.
FROM rust:1.100.1@sha256:df62ac7989cb1de3fe91497ed50fdb5148534baafcb75bdabef0a5f7b965f7a2 AS build
ENV RUSTUP_TOOLCHAIN=1.100.1 CARGO_TERM_COLOR=never
ARG CARGO_BUILD_JOBS=2
# Bind the allowlisted source read-only for this build. It need not occupy a
# separate intermediate image layer; keep generated files in the target cache.
RUN --mount=type=bind,source=.,target=/source,readonly \
    --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/src/target,sharing=locked \
    --mount=type=secret,id=cargo_ca \
    if ! python3 -c 'import argparse, hashlib, json, pathlib, tempfile, tomllib' >/dev/null 2>&1; then \
      apt-get update && apt-get install -y --no-install-recommends python3 \
      && rm -rf /var/lib/apt/lists/*; \
    fi \
 && if [ -f /run/secrets/cargo_ca ]; then export CARGO_HTTP_CAINFO=/run/secrets/cargo_ca; fi \
 && cargo build --manifest-path /source/Cargo.toml --target-dir /src/target \
      --locked --release -p tunnel-authority --bin tunnel-authority \
 && install -m 0755 /src/target/release/tunnel-authority /usr/local/bin/tunnel-authority \
 && python3 /source/scripts/container_notices.py stage --root /source \
      --package tunnel-authority --binary /usr/local/bin/tunnel-authority \
      --output /usr/local/share/licenses/agentuplink

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN useradd --system --uid 10002 --user-group --home-dir /var/lib/agentuplink-authority \
      --shell /usr/sbin/nologin authority \
 && install -d -m 0700 -o authority -g authority /var/lib/agentuplink-authority \
      /var/lib/agentuplink-authority/state /var/lib/agentuplink-authority/secrets
COPY --from=build /usr/local/bin/tunnel-authority /usr/local/bin/tunnel-authority
COPY --from=build /usr/local/share/licenses/agentuplink /usr/local/share/licenses/agentuplink
USER authority:authority
WORKDIR /var/lib/agentuplink-authority
EXPOSE 8444
STOPSIGNAL SIGTERM
# Mount operator-provisioned owner-only secrets read-only and durable state
# read-write. This entrypoint never generates keys, approves a run or initializes.
ENTRYPOINT ["/usr/local/bin/tunnel-authority"]
CMD ["serve", "--config", "/var/lib/agentuplink-authority/secrets/authority.toml"]
