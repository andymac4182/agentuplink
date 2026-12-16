// Build-time body for the "Run in containers" page. The page title/H1 is
// supplied by site/build-docs.cjs; this module deliberately returns only the
// article body.

function render() {
  return `<p class="lede">The Linux container images are single-process wrappers around the authenticated Rust relay and exit-node binaries. They are downstream of the verified native release, so configuration, enrollment, Redis, CloudFront and service backends remain deployment inputs.</p>
    <h2>Supported images</h2>
    <p>The release workflow publishes <code>ghcr.io/andymac4182/agentuplink/tunnel-relay</code> and <code>ghcr.io/andymac4182/agentuplink/tunnel-exit-node</code> for <code>linux/amd64</code> and <code>linux/arm64</code>. It consumes the exact GitHub artifacts <code>release-x86_64-unknown-linux-gnu</code> and <code>release-aarch64-unknown-linux-gnu</code>. Each artifact is checked for <code>agentuplink-{tag}-{target}.tar.gz</code> and its <code>.sha256</code> sidecar; that archive contains <code>release.json</code>. Only the selected executable then enters the Docker context. There are no macOS or Windows images.</p>
    <p>Use a multi-architecture release tag or source-pinned tag:</p>
    <pre><code>ghcr.io/andymac4182/agentuplink/tunnel-relay:RELEASE_TAG
ghcr.io/andymac4182/agentuplink/tunnel-exit-node:RELEASE_TAG
ghcr.io/andymac4182/agentuplink/tunnel-relay:sha-SOURCE_SHA
ghcr.io/andymac4182/agentuplink/tunnel-exit-node:sha-SOURCE_SHA</code></pre>
    <p>The workflow also publishes <code>-amd64</code> and <code>-arm64</code> per-architecture tags. BuildKit provenance and an SBOM are attached; a tag alone is not a release-signature claim. See the <a href="https://github.com/andymac4182/agentuplink/blob/main/deploy/docker/README.md">container runbook</a> and <a href="https://github.com/andymac4182/agentuplink/blob/main/.github/workflows/release-containers.yml">container workflow</a> for the exact boundary.</p>

    <h2>What is in the image</h2>
    <p>Both images use the pinned <code>gcr.io/distroless/cc-debian13:nonroot</code> multi-architecture index, run as UID/GID <code>65532:65532</code>, and contain one application binary. The base supplies glibc, libgcc and the system CA bundle. It has no shell, package manager, init system or <code>tunnel-deadman</code>. The released binaries install the AWS-LC process crypto provider themselves; the image does not override TLS provider selection.</p>
    <pre><code>docker run --read-only --cap-drop=ALL \
  --security-opt=no-new-privileges=true --user 65532:65532 \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,mode=1777 IMAGE --help</code></pre>
    <p><code>deploy/docker/verify-image.sh</code> checks this hardened startup, metadata, the no-shell boundary, the CA bundle, libgcc and the single application binary. It does not replace Redis, catalog, certificate or end-to-end acceptance.</p>

    <h2>Run a relay</h2>
    <p><code>tunnel-relay</code> requires <code>serve --config PATH</code>; the relay image defaults to <code>serve --config /etc/agentuplink/relay.toml</code>. Mount a deployment-created configuration and trust material read-only. Keep Redis URLs, private keys, certificate chains, the device CA and OIDC JWKS outside the image. Production Redis uses <code>rediss://</code>; the relay rejects symlinks and broad private-key permissions.</p>
    <pre><code>docker run --rm --name agentuplink-relay \
  --read-only --cap-drop=ALL \
  --security-opt=no-new-privileges=true --user 65532:65532 \
  --mount type=bind,src="$PWD/relay-files",dst=/etc/agentuplink,readonly \
  --publish 127.0.0.1:8443:8443/tcp \
  --publish 127.0.0.1:9443:9443/tcp \
  --publish 127.0.0.1:9443:9443/udp \
  ghcr.io/andymac4182/agentuplink/tunnel-relay:RELEASE_TAG</code></pre>
    <p>Set <code>consumer_bind = "0.0.0.0:8443"</code> and <code>device_bind = "0.0.0.0:9443"</code> in the mounted TOML. The published host addresses above are loopback-restricted; <code>127.0.0.1</code> inside a container is not the host. Set <code>device_masque = true</code> and publish both TCP and UDP on the device port for direct MASQUE; TCP carries WebSocket and MASQUE-H2, while UDP carries HTTP/3 MASQUE. Omit UDP and leave the option false for WebSocket-only.</p>
    <p>For separate containers, use private Docker-network service names such as <code>relay</code> and <code>redis</code>, not container loopback. The DNS name must be covered by the TLS certificate/SNI and trust bundle. Cluster membership or recovery paths need a separate writable mount owned by UID 65532; keep the configuration and trust material read-only.</p>

    <h2>Run an exit node</h2>
    <p>Mount the enrolled profile and its three credential files read-only. Give the supervisor status socket its own writable runtime directory, because a read-only credential mount cannot hold that socket:</p>
    <pre><code>install -d -m 700 exit-run
chown 65532:65532 exit-run

docker run --rm --name agentuplink-exit-node \
  --read-only --cap-drop=ALL \
  --security-opt=no-new-privileges=true --user 65532:65532 \
  --mount type=bind,src="$PWD/exit-files",dst=/etc/agentuplink,readonly \
  --mount type=bind,src="$PWD/exit-run",dst=/run/agentuplink \
  ghcr.io/andymac4182/agentuplink/tunnel-exit-node:RELEASE_TAG \
  connect --config /etc/agentuplink/client.toml</code></pre>
    <p>Set <code>[supervisor]</code> <code>ipc_path = "/run/agentuplink/supervisor.sock"</code>. Relative credential paths resolve beside <code>client.toml</code>. Use a relay hostname present in its certificate and in the mounted <code>server_ca</code>; an exit node cannot use its own loopback to reach a host process.</p>
    <p>The Linux exit-node release includes the opt-in <code>masque</code> feature. Direct profiles may select <code>transport = "masque"</code>, <code>"masque-h2"</code> or <code>"auto"</code> with mTLS and no HTTP proxy. CloudFront passthrough remains WebSocket plus mTLS; the image does not terminate CloudFront or trust forwarded identity headers. MASQUE is an authenticated device transport, not arbitrary UDP/TCP/IP proxying.</p>

    <h2>Supervision and local builds</h2>
    <p>The images run one foreground process and honor SIGTERM. Use Docker restart policy, Kubernetes or another external supervisor; <code>tunnel-deadman</code> is a separate release artifact and is intentionally not bundled. Distroless has no shell for in-container debugging.</p>
    <p>For local source images, <code>deploy/docker/build-source-image.sh</code> creates an allowlisted context and builds with Rust <code>1.100.1</code> and the locked dependency graph. Release CI uses <code>build-release-image.sh</code> only with an already verified Linux archive and does not build from source.</p>`;
}

module.exports = { render };
