# Agent Uplink Linux container images

These are single-process runtime images for the standalone `tunnel-relay` and
the enrolled `tunnel-exit-node`. They contain no configuration, credentials,
Redis, CloudFront integration, or application backend. The image is only the native
release binary plus the libraries and CA bundle it needs at runtime.

The release workflow consumes the native release artifacts after they have
passed their archive and checksum gates. It does not compile Rust in the
container job, and it never copies the repository, a private key, or an
unselected release binary into a runtime context.

Before publishing the shared Linux tags, the release workflow also runs
a [two-exit HTTP check](verify-http-proxy.md) on native AMD64 and ARM64.
It verifies mTLS, authorization, failover and revocation across relay and
Redis restarts. The [AWS checks](../../docs/aws-http-production.md) cover the
separate CloudFront deployment.

## Platforms and image names

The container workflow builds these two Linux targets:

| image | binary | platforms | native input artifact |
| --- | --- | --- | --- |
| `ghcr.io/andymac4182/agentuplink/tunnel-relay` | `tunnel-relay` | `linux/amd64`, `linux/arm64` | `release-x86_64-unknown-linux-gnu`, `release-aarch64-unknown-linux-gnu` |
| `ghcr.io/andymac4182/agentuplink/tunnel-exit-node` | `tunnel-exit-node` | `linux/amd64`, `linux/arm64` | the same two artifacts |

Each artifact contains exactly `agentuplink-{tag}-{target}.tar.gz` and its
`sha256` sidecar; that archive contains `release.json`. The workflow checks the
target, development channel, source commit, run ID, archive name, checksum,
and executable before staging only the two selected binaries.

The multi-architecture tags are:

```text
ghcr.io/andymac4182/agentuplink/tunnel-relay:RELEASE_TAG
ghcr.io/andymac4182/agentuplink/tunnel-exit-node:RELEASE_TAG
ghcr.io/andymac4182/agentuplink/tunnel-relay:sha-SOURCE_SHA
ghcr.io/andymac4182/agentuplink/tunnel-exit-node:sha-SOURCE_SHA
```

The per-architecture tags add `-amd64` or `-arm64` to the release or source
tag. A release tag currently has the form
`v{major}.{minor}.{patch}-main.{run}.{12-char-source-suffix}`. The published
image also carries the selected binary's SHA-256 as an OCI label. BuildKit
provenance and SBOM attestations are attached by the workflow; an image tag is
not a substitute for verifying the release digest and provenance in a
deployment.

There are no macOS or Windows images. macOS release bundles remain native
desktop binaries, and the Windows bundle is the client half only. The Linux
`aarch64` archive is an additional full Unix release input rather than an
advertised desktop target, but it is the source of the `linux/arm64` images.

## Runtime boundary

Both runtime Dockerfiles use the pinned multi-architecture
`gcr.io/distroless/cc-debian13:nonroot` index. The image runs as UID/GID
`65532:65532`, has one application binary, and has no shell, package manager,
init system, or `tunnel-deadman` helper. The distroless `cc` variant supplies
glibc, libgcc and the system CA bundle required by the GNU Linux artifacts; a
scratch image would require a separately produced static artifact and trust
store.

The released relay and exit-node binaries explicitly install the AWS-LC
process crypto provider at startup. The image does not replace that provider
or add a runtime crypto setting. TLS remains the product's mTLS/key-proof
boundary: the relay owns its listener identities, and the exit node owns its
device identity and relay trust bundle.

The image can be started with the same hardening used by the local verifier:

```sh
docker run --read-only --cap-drop=ALL \
  --security-opt=no-new-privileges=true --user 65532:65532 \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,mode=1777 IMAGE --help
```

`verify-image.sh` checks this startup, the pinned entrypoint and user, the
absence of a shell, the CA bundle and libgcc, and the one-binary boundary.
Pass `--release-binary /path/to/verified/bin/tunnel-relay` or the matching
exit-node path to compare the image contents byte for byte with a verified
native release **before** running it. The publication workflow requires this
comparison for both platforms. Check Redis authority, catalog enrollment,
certificate validity and real traffic separately in the target deployment.

## Relay server

The relay CLI requires `serve --config PATH`. The image default is therefore
`serve --config /etc/agentuplink/relay.toml`; no file is baked into the image.
Run the read-only config check before starting:

```sh
docker run --rm --read-only --cap-drop=ALL \
  --security-opt=no-new-privileges=true --user 65532:65532 \
  --mount type=bind,src="$PWD/relay-files",dst=/etc/agentuplink,readonly \
  ghcr.io/andymac4182/agentuplink/tunnel-relay:RELEASE_TAG \
  check-serve-config --config /etc/agentuplink/relay.toml
```

For a standalone local server, the mounted `relay.toml` should use absolute
paths under `/etc/agentuplink` and bind the listeners to the container
interface, for example:

```toml
consumer_bind = "0.0.0.0:8443"
device_bind = "0.0.0.0:9443"
# Enable only for direct device MASQUE; it adds UDP on the same device port.
device_masque = true

oidc_jwks_path = "/etc/agentuplink/oidc-jwks.json"
redis_url_path = "/etc/agentuplink/redis-url"
device_tls_cert_chain = "/etc/agentuplink/device-cert-chain.pem"
device_tls_private_key = "/etc/agentuplink/device-key.pem"
device_tls_client_ca = "/etc/agentuplink/device-client-ca.pem"
consumer_tls_cert_chain = "/etc/agentuplink/consumer-cert-chain.pem"
consumer_tls_private_key = "/etc/agentuplink/consumer-key.pem"
```

The omitted OIDC, Redis namespace, deployment-incarnation and audience values
are deployment-specific and required by the serving configuration. `rediss://`
is the production Redis scheme. Keep `redis-url` and any Redis private key
owner-only and readable by UID 65532; the relay refuses symlinks and broad
private-key permissions. Keep all certificates, private keys, JWKS and Redis
material outside the image and source tree. The mounted directory may be
read-only, but its files must be accessible to the image user.

Publish only the listeners that the deployment needs. For a host-local test:

```sh
docker run --rm --name agentuplink-relay \
  --read-only --cap-drop=ALL \
  --security-opt=no-new-privileges=true --user 65532:65532 \
  --mount type=bind,src="$PWD/relay-files",dst=/etc/agentuplink,readonly \
  --publish 127.0.0.1:8443:8443/tcp \
  --publish 127.0.0.1:9443:9443/tcp \
  --publish 127.0.0.1:9443:9443/udp \
  ghcr.io/andymac4182/agentuplink/tunnel-relay:RELEASE_TAG
```

`127.0.0.1` in a container is the container's loopback, not the host's. The
example uses `0.0.0.0` in the TOML and restricts host exposure with the
`127.0.0.1` publication. For a service-to-service deployment, put the relay
and its Redis on a private Docker network and use their service names (for
example `relay` and `redis`) in the configuration. The service DNS name must
also be covered by the TLS certificate/SNI and trust bundle; do not substitute
an IP or `localhost` merely because it resolves.

With `device_masque = true`, publish both TCP and UDP for the same device port:
TCP carries WebSocket and MASQUE-H2, while UDP carries HTTP/3 MASQUE. Omit the
UDP publication and leave the option false for a WebSocket-only listener. The
relay does not proxy arbitrary destinations: MASQUE is the authenticated
device transport to the relay-local tunnel service.

Cluster and recovery profiles may name a writable membership or fence path.
Mount only the configured state directory as a separate writable volume or
bind mount owned by UID 65532; keep the configuration and trust material
read-only. A standalone profile with no such path does not need a writable
application directory.

If exits are far from the relay, [raise the TCP buffer
ceilings](../../docs/long-distance-links.md#docker) with `--sysctl` on both
containers.

## Exit node on a desktop or server

The exit-node image has a safe `--help` default. Start the enrolled profile
explicitly, mounting the profile and its three credential files read-only:

```sh
install -d -m 700 exit-run
# The runtime directory must be writable by UID 65532 on the host.
chown 65532:65532 exit-run

docker run --rm --name agentuplink-exit-node \
  --read-only --cap-drop=ALL \
  --security-opt=no-new-privileges=true --user 65532:65532 \
  --mount type=bind,src="$PWD/exit-files",dst=/etc/agentuplink,readonly \
  --mount type=bind,src="$PWD/exit-run",dst=/run/agentuplink \
  ghcr.io/andymac4182/agentuplink/tunnel-exit-node:RELEASE_TAG \
  connect --config /etc/agentuplink/client.toml
```

Set `[supervisor] ipc_path = "/run/agentuplink/supervisor.sock"` in the
profile when using the read-only `/etc/agentuplink` mount. Otherwise the CLI's
default status socket is beside the client key and would try to write into the
read-only credential mount. The same profile and runtime mount are needed by
`status` and `disconnect`. Use a service manager, Docker restart policy or a
Kubernetes controller to supervise this foreground process; this image does
not contain `tunnel-deadman`, an init system or a shell. A SIGTERM is delivered
to the binary for its bounded orderly stop.

The profile's relative credential paths resolve beside `client.toml`; an
absolute path is also valid. For direct WebSocket or MASQUE, use a relay
hostname covered by the relay certificate and the mounted `server_ca`:

```toml
relay_url = "wss://relay:9443/v1/tunnel/control"

[connection]
device_auth = "mtls"
transport = "websocket" # or "masque", "masque-h2", or "auto" in a MASQUE build

[supervisor]
ipc_path = "/run/agentuplink/supervisor.sock"
```

The shipped Linux exit-node release is built with the opt-in `masque` feature.
MASQUE and `auto` require direct mTLS and no HTTP proxy; they are not a way to
carry arbitrary proxy traffic. CloudFront passthrough is a WebSocket/mTLS
deployment: use `transport = "websocket"` and the CloudFront hostname. The
container image does not terminate CloudFront, generate viewer headers, or
weaken certificate/key-proof checks. A TLS terminator must preserve the
documented key-proof boundary, and direct device traffic must not rely on
forwarded identity headers.

When the relay is another container, use its Docker service DNS name rather
than `127.0.0.1`. When the relay is published on the host, use a host-reachable
name supported by the platform (for example `host.docker.internal` where
available) and ensure that name is present in the server certificate. An exit
node in a container cannot reach a host process through its own loopback.

## Local source images

For [isolated packet-delay tests](../../docs/http-load.md#delay-packets-and-acknowledgements-in-docker),
the separate `packet-test` build includes both binaries, Redis, runtime
tools and Linux traffic control. Use it only for synthetic tests.
Deploy the individual relay and exit images for service traffic.

For local development only, the allowlisted source helper creates a temporary
context and builds the selected package with the pinned Rust 1.100.1 toolchain
and `Cargo.lock`, then discards the builder stage:

```sh
./deploy/docker/build-source-image.sh \
  --component relay --tag agentuplink/relay:local --platform linux/amd64
./deploy/docker/build-source-image.sh \
  --component exit-node --tag agentuplink/exit-node:local --platform linux/amd64
./deploy/docker/verify-image.sh --component relay --image agentuplink/relay:local
./deploy/docker/verify-image.sh --component exit-node --image agentuplink/exit-node:local
```

Release CI must use `build-release-image.sh` with an already verified extracted
Linux archive. That helper maps only `x86_64-unknown-linux-gnu` to
`linux/amd64` and `aarch64-unknown-linux-gnu` to `linux/arm64`, and copies only
the selected executable. Neither helper publishes unless `--push` is supplied;
the normal local path loads an image into Docker.
