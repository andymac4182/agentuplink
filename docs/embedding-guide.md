# Integration guide: the relay in a Node server, the client in an Electron app

This guide takes an existing Node web server and an existing Electron application from nothing to a working deployment of `@agentuplink/relay-napi` and `@agentuplink/client-napi`. It assumes you know Node and Electron and have never used this repository.

[embedding.md](embedding.md) is the reference for the two addons' behaviour: every handler rule, buffer bound, event and verification gate. This guide links to it instead of repeating it. Where this guide states something that was read from the source and not run by one of the repository's gates, or that could not be checked at all, it says so in place. [Section 12](#12-a-first-working-setup-on-one-machine) is a complete setup on one machine, with every command, as it was run by hand on 2026-12-11.

Contents:

1. [What you get](#1-what-you-get)
2. [Install](#2-install)
3. [The relay, from zero](#3-the-relay-from-zero)
4. [Cluster mode](#4-cluster-mode)
5. [Load balancer, health, shutdown, limits, observability](#5-load-balancer-health-shutdown-limits-observability)
6. [The Electron client](#6-the-electron-client)
7. [Packaging and signing the Electron application](#7-packaging-and-signing-the-electron-application)
8. [Security model and checklist](#8-security-model-and-checklist)
9. [Troubleshooting](#9-troubleshooting)
10. [Known limits](#10-known-limits)
11. [Samples and publishing](#11-samples-and-publishing)
12. [A first working setup on one machine](#12-a-first-working-setup-on-one-machine)

## 1. What you get

| Package | What it runs | Where it runs |
|---|---|---|
| `@agentuplink/relay-napi` | A cluster relay with **no public listener**. Your Node server owns the HTTP server and hands tunnel requests and WebSocket upgrades to it. | Each instance of your Node server |
| `@agentuplink/client-napi` | The supervised device client: it dials out to your server, proves its key, reconnects with backoff and rotates its data socket. | A `utilityProcess` of your Electron application |

Both are native addons built with napi-rs from the same Rust code as the `tunnel-relay` and `tunnel-exit-node` executables. They contain no protocol logic of their own.

The deployment they are built for:

- TLS ends at a load balancer in front of your Node instances. No client certificate reaches Node, so each device proves possession of its key inside the WebSocket ([protocol.md](protocol.md#key-proof-in-protocol)).
- Every Node instance embeds one relay, and every relay is a full member of a relay cluster: it has its own private UDP peer listener and peer certificate, a signed membership record, access to a separately run membership authority, and the shared Redis over TLS. There is no single-relay embedded mode: a configuration with `[embedded]` and without `[cluster]` is refused.
- A device opens two WebSockets (control and data). The load balancer may place them on different instances; the relays join them over the private peer path.

### Supported platforms

| Package | Prebuilt for |
|---|---|
| `relay-napi` | `darwin-arm64`, `darwin-x64`, `linux-x64`, `linux-arm64` |
| `client-napi` | the same four, plus `win32-x64` |

- Linux builds are glibc only, built against glibc 2.28 (RHEL 8, Debian 10, Ubuntu 20.04, Amazon Linux 2023 and later). **musl (Alpine) is not supported.**
- **There is no Windows relay.** The relay does not run on Windows (task row M6-C83); only the client is built for `win32-x64`. `win32-arm64` is not built for either package.

### Node and Electron versions

- Both addons use Node-API version 8, so one binary serves every Node and Electron version that provides it; nothing is rebuilt for Electron.
- `package.json` declares `"engines": { "node": ">=20" }`.
- CI checks native installation and loading on Node 20 and 24. The installed samples run with Electron 45.7.0 and Node 24 on Linux and macOS, plus Node 26 on Linux. Windows runs the client sample on Node 24. Use Node 24 or later for the separate filesystem SDK.
- The native addon generates and uses ML-DSA-65 keys through AWS-LC. Node 20 can load that addon even though its own `node:crypto` cannot parse the generated key. Pass the PEM directly to the addon and protect it in the trusted process. See the [verification procedure](npm-publishing.md#what-the-workflow-builds-and-what-is-not-covered).

### Versioning

The package version equals the repository's Cargo workspace version (`0.1.0` now). Before 1.0, **a breaking API or configuration change bumps the minor version**: after publication, pin `~0.1.0`, not `^0`, and read the release notes before taking a new minor. For an unpublished local tarball, keep the dependency at its exact version so `scripts/napi-install.cjs` can bind that archive without a registry. Keep the relay and client packages on the same version. The device protocol negotiates its own version separately; a relay and a client that share no protocol major end with `PROTOCOL_ERROR`.

## 2. Install

**Start with the matched tarballs.** Until the first npm publication, registry installation returns `404`. Download the `napi-tarballs` artifact from one `napi packages` workflow run for your revision. Keep its `SHA256SUMS` beside the two archives. Run the installer in a clean working copy of each npm project. It replaces `node_modules` and skips install scripts. After installation, restore the trusted dependency build steps your application needs.

```sh
node /path/to/agentuplink/scripts/napi-install.cjs \
  --project /path/to/node-server \
  --relay-tarball /path/to/agentuplink-relay-napi-0.1.0.tgz \
  --checksums /path/to/SHA256SUMS
node /path/to/agentuplink/scripts/napi-install.cjs \
  --project /path/to/electron-app \
  --client-tarball /path/to/agentuplink-client-napi-0.1.0.tgz \
  --checksums /path/to/SHA256SUMS
```

The installer copies each verified archive to `vendor/agentuplink-napi/`,
records its local `file:` path and integrity in `package-lock.json`, restores
the manifest dependency to its exact version, and proves a clean
`npm ci --ignore-scripts`. Keep those vendor archives with the lock file;
without them `npm ci` fails rather than consulting an unpublished registry.
For a one-off local tarball, omit `--checksums`; the installer still checks
the package name, matched version, exact layout and native object target.

After both packages have been published, you can instead install the matching version from the registry.

```sh
npm install --save-exact @agentuplink/relay-napi@0.1.0     # in the Node server
npm install --save-exact @agentuplink/client-napi@0.1.0    # in the Electron application
```

To make a tarball yourself from a checkout, for the platform you build on, build the library and hand it to the pack tool (`scripts/napi-pack.cjs`; Node built-ins only). It prints the tarball's path as its last line and refuses a library that is not an object file of the platform it is named for:

```sh
if [ "$(uname -s)" = Darwin ]; then export CARGO_PROFILE_RELEASE_STRIP=none; fi
cargo +1.100.1 build --release --locked -p relay-napi -p client-napi
node scripts/napi-pack.cjs --package relay-napi  --prebuild darwin-arm64=target/release/librelay_napi.dylib  --out dist
node scripts/napi-pack.cjs --package client-napi --prebuild darwin-arm64=target/release/libclient_napi.dylib --out dist
```

(On Linux the libraries are `librelay_napi.so` and `libclient_napi.so` and the prebuild name is `linux-x64` or `linux-arm64`; a library built on your own Linux needs that system's glibc or later, not 2.28. On Windows, only `client-napi`/`win32-x64` is supported and the library is `target/release/client_napi.dll`; `win32-arm64` is refused by the loader.) [npm-publishing.md](npm-publishing.md) describes how the published tarballs are built and the publish step.

The packages have no dependencies and **no install scripts**: nothing is downloaded or compiled at install time, and `npm install --ignore-scripts` changes nothing. Each tarball holds `index.js`, `index.d.ts`, `package.json`, `README.md`, `LICENSE` and one binary per supported platform under `prebuilds/<platform>-<arch>/`.

### How the loader picks its binary

`index.js` loads exactly one file, by absolute path inside its own package directory, trying in order:

1. `<name>.node` beside `index.js` (`relay-napi.node` or `client-napi.node`). A published package never contains this file; it exists only when you copy a local `cargo build` there.
2. `prebuilds/${process.platform}-${process.arch}/<name>.node`.

No environment variable, option, `NODE_PATH` entry or package-name lookup can point it at another library. Two errors come from the loader, both thrown by `require()` with a `code`:

| `error.code` | Meaning |
|---|---|
| `UNSUPPORTED_PLATFORM` | Neither file exists for this platform and architecture (the message names it and the supported list), or this is Linux without glibc (Alpine): glibc 2.28 or later is required. |
| `ADDON_VERSION_MISMATCH` | The binary's built-in version differs from the package's `package.json` version: a stale locally built `<name>.node` beside `index.js`, or a package whose files were mixed from two versions. Remove the stray file or reinstall. |

## 3. The relay, from zero

### 3.1 What must exist before `EmbeddedRelay.start` can succeed

The relay needs seven things from outside your server. The project ships command-line tools for some of them and **ships no certificate authority**: every certificate below is signed by an issuer you run.

**Where the command-line tools come from.** They are not in the npm packages. Each release on the repository's GitHub releases page has one archive per platform, named `agentuplink-<tag>-<target>` where the tag has the form `v0.1.0-main.<run>.<commit>` (read from `scripts/package_release.py`):

| Platform | Archive | Executables in it |
|---|---|---|
| macOS, Apple silicon | `agentuplink-<tag>-aarch64-apple-darwin.tar.gz` | `tunnel-relay`, `tunnel-authority`, `tunnel-exit-node`, `tunnel-deadman` |
| macOS, Intel | `agentuplink-<tag>-x86_64-apple-darwin.tar.gz` | the same four |
| Linux x86-64 (glibc) | `agentuplink-<tag>-x86_64-unknown-linux-gnu.tar.gz` | the same four |
| Linux arm64 (glibc) | `agentuplink-<tag>-aarch64-unknown-linux-gnu.tar.gz` | the same four, **only in releases cut after the change that added it** (see below) |
| Windows x64 | `agentuplink-<tag>-x86_64-pc-windows-msvc.zip` | `tunnel-exit-node.exe`, `tunnel-deadman.exe` only: the device half |

**Linux arm64 (Graviton, Ampere, arm containers).** The relay addon has a `linux-arm64` prebuild, and the release workflow now builds the same four executables for `aarch64-unknown-linux-gnu`, checks the unpacked archive on an arm64 runner with the checks the x86-64 Linux archive gets, attests it and publishes it beside the others (task row E1-77). Three things to know:

- Look for the `aarch64-unknown-linux-gnu` asset on your selected release. If the archive is missing from an older release, choose a newer release or build from source.
- It is an *additional* asset, not one of the advertised targets: the downloads page shows a release whether or not it has this archive, and lists the arm64 download only when the release carries it.
- **Its glibc requirement is the Linux x86-64 archive's, not the addon's.** Both Linux archives are built on Ubuntu 24.04 (glibc 2.39) and promise only that baseline (the archive's `README.txt` says so); the addons are built against glibc 2.28. On an older distribution that can load the addon (RHEL 8 or 9, Amazon Linux 2023, Debian 12) the published executables may not start. Run them on a host or container at the Ubuntu 24.04 baseline (provisioning does not have to happen on the machine that runs the relay), or build them from source on the system you have.

To build the tools from a checkout (Rust 1.100.1, pinned by `rust-toolchain.toml`):

```sh
cargo build --release --locked -p tunnel-relay -p tunnel-authority -p tunnel-exit-node -p tunnel-deadman
```

The archives are development builds. The macOS executables are signed and notarised only once [release signing](release-signing.md) is on, and the Windows ones are not Authenticode-signed; the archive's own `README.txt` says which holds for it.

| # | Prerequisite | What it is | Produced with | Detail |
|---|---|---|---|---|
| 1 | Redis over TLS | One Redis primary that every instance and the authority reach with a `rediss://` URL. It is the only shared store: the catalog (tenants, users, devices, services, grants) and the short-lived coordination records. | Your Redis. Durability settings the design asks for: `appendonly yes`, `appendfsync always`, `no-appendfsync-on-rewrite no`, `maxmemory-policy noeviction`. | [redis-tls.md](redis-tls.md), [operator.md section 2.4](operator.md#24-redis-credentials), [cluster.md](cluster.md#redis-durability-backup-and-recovery) |
| 2 | Device certificate authority | An ML-DSA-65 CA that signs each exit node’s ML-DSA-65 certificate. The relay verifies every key proof against the approved device chain. | Your issuer. Each device certificate must be X.509 v3 with client-authentication usage and the URI SAN `urn:agent-tunnel:device:<device UUID>`. | [operator.md section 2.1](operator.md#21-device-credentials) |
| 3 | Relay peer certificates | One ML-DSA-65 certificate and key per instance for private HTTP/3, plus the ML-DSA-65 CA they chain to. | Your issuer. This repository's own fixtures issue them with the URI SAN `urn:agent-tunnel:peer:<node_id>`, a DNS or IP SAN matching the instance's `server_name` in the authority inventory, and both server and client authentication usage. | [cluster.md](cluster.md#relay-trust-bootstrap-and-redis-key-distribution) |
| 4 | Membership authority | A separate process, `tunnel-authority serve`, on a separate host. It signs each relay's membership record into Redis every 20 s and answers each starting relay with a signed checkpoint over HTTPS with hybrid TLS 1.3 and ML-DSA-65 mutual authentication. | `tunnel-authority generate-key --purpose membership`, `initialize-membership`, `check-config`, `serve` | [authority.md](authority.md) |
| 5 | Consumer token key | An RSA key pair owned by your server. Your server signs a short-lived token for each tunnel request; the relay verifies it against the configured local or HTTPS JWKS. | `openssl genrsa` or Node's `crypto.generateKeyPair`; the JWKS file is the public key as JSON (section 3.6). | Section 3.6 |
| 6 | Catalog records | The tenant, users, devices, services and grants the relay authorizes against, in Redis. | `tunnel-relay activate-first-incarnation`, `provision-catalog`, then `add-user`, `add-device`, `add-service`, `set-grant` | [operator.md sections 2.3 and 2.5](operator.md#23-tenant-scoped-authorization-and-the-first-incarnation) |
| 7 | Local relay state | One small file per instance that records the highest membership version the instance has accepted. It must survive restarts and must never be reset or restored from an older copy. | `tunnel-relay initialize --config relay.toml` | [operator.md section 3.3](operator.md#33-a-cluster) |

### 3.2 Order of operations for a first deployment

Run the command-line tools on Linux or macOS. Each step names the document that owns its detail; section 12 is the same order with every command written out.

1. **Choose the identifiers.** One `deployment_id`, one `redis_namespace`, one `deployment_incarnation` for the whole deployment; one `node_id` per instance (section 4.3).
2. **Issue the certificates**: the device CA, the peer CA and one peer certificate per instance, the authority's HTTPS server certificate, and one checkpoint client certificate per instance. An instance may use its peer certificate as its checkpoint client certificate, as this repository's gates and section 12 do; the two approvals are still separate inventory fields.
3. **Generate the authority's membership key** (`tunnel-authority generate-key --purpose membership`). Every relay configuration names the public trust file it emits (`membership_signer_trust_path`), so this comes before the relay files.
4. **Write one `relay.toml` per instance** (section 3.3) and check each: `tunnel-relay check-serve-config --config relay.toml`. It reads the document only, opens no socket and prints `Relay embedded configuration is valid: ...`.
5. **Initialize each instance's local membership state**, once, in a directory only the server's user can read: `tunnel-relay initialize --config relay.toml`. Do this before touching the empty Redis namespace; a second run is refused (`membership state already exists`), which is correct.
6. **Activate the namespace and write the first catalog records**, once for the deployment, with any one instance's file, **before the authority is started for the first time**:

   ```sh
   tunnel-relay activate-first-incarnation --config relay.toml
   tunnel-relay provision-catalog --config relay.toml --records catalog.toml
   ```

   `catalog.toml` holds one tenant, one user (its `oidc_subject` is the `sub` your server will put in tokens), one device with its signed certificate, one service and one grant; section 12 has a complete one. `--dry-run` checks the records without contacting Redis. So the first device must be enrolled (section 6.3) before this step. Later users, devices, services and grants are added with `add-user`, `add-device`, `add-service` and `set-grant` while everything runs.

   The order matters, and it was found by running it. Both commands require a namespace that holds nothing else, and the authority writes its membership records into the same namespace as soon as it serves. After the authority has published, `activate-first-incarnation` is refused with `catalog conflict: namespace is not empty; first activation requires an empty namespace` and `provision-catalog` with `catalog conflict: namespace holds records other than its active incarnation`. There is no command that adds a tenant afterwards.
7. **Set up and start the authority**: write `authority.toml` and the inventory that lists every instance (`node_id`, `peer_endpoint`, `server_name`, the SHA-256 of each peer certificate's public key, the checkpoint client pins), then `initialize-membership`, `check-config`, `serve`, in that order (`check-config` needs the state `initialize-membership` creates). All of this is [authority.md](authority.md).
8. **Start your Node instances.**

This is the supported cluster order in [operator.md](operator.md#23-tenant-scoped-authorization-and-the-first-incarnation): initialize relay state, activate and provision the empty namespace, initialize and start the authority, then start the relays. The authority writes membership records into the same namespace as soon as it serves, so moving activation or provisioning later makes both commands refuse the now-nonempty namespace. The repository's gates seed one catalog through a test fixture and separately run the CLI provisioning commands with non-embedded files; neither replaces this deployment order.

The SHA-256 the inventory wants for a certificate is the digest of its DER-encoded SubjectPublicKeyInfo, lower-case hex:

```sh
openssl x509 -in relay-a-peer.pem -noout -pubkey \
  | openssl pkey -pubin -outform DER | openssl dgst -sha256
```

### 3.3 The relay configuration

`EmbeddedRelay.start(path)` reads one TOML file, the same `ServeConfig` document `tunnel-relay serve` reads, with an `[embedded]` table and without listener TLS material. Unknown keys are refused. **Relative paths resolve from the process's working directory**, not from the file (the relay opens each path as written; nothing in `crates/tunnel-relay/src/config.rs` rebases one on the file's directory); use absolute paths. Secrets are never inline: every key and certificate is a path.

```toml
# relay.toml for one instance.  Values are placeholders.

# --- Consumer tokens (section 3.6) -------------------------------------------
oidc_issuer = "https://app.example.com/"         # required. Must equal the token's `iss` exactly.
oidc_audience = ["agentuplink"]                  # required, at least one. The token's `aud` must be one of them.
oidc_jwks_path = "/etc/agentuplink/jwks.json"    # local RSA keys read at startup, or use 1–8 HTTPS URLs

# --- Redis (the only shared store) --------------------------------------------
redis_url = "rediss://redis.internal:6379/0"   # required. Only rediss:// is accepted. Credentials: see redis-tls.md.
redis_namespace = "agentuplink-prod"             # required. 1..=96 of A-Z a-z 0-9 . - _ ; same on every instance.
# redis_tls_root_ca_path = "/etc/agentuplink/redis-ca.pem"        # optional; see redis-tls.md
# redis_tls_client_cert_path = "/etc/agentuplink/redis-client.pem" # optional, with the key
# redis_tls_client_key_path = "/etc/agentuplink/redis-client.key"

# --- Devices ------------------------------------------------------------------
device_tls_client_ca = "/etc/agentuplink/device-ca.pem"   # required. Key proofs must chain to it.

# --- This instance ------------------------------------------------------------
node_id = "relay-a"                              # required. Unique per instance, stable across restarts (section 4.3).
deployment_incarnation = "prod-1"                # required. Same on every instance (section 4.3).
# Do not set boot_id: cluster mode refuses it and generates a fresh one per process.

# --- Optional limits (defaults shown) -----------------------------------------
# max_devices_per_user = 16                      # 1..=1000000
# max_pending_operations_per_owner = 64          # 1..=128; in-flight consumer operations per (tenant, device)
# max_pending_operations = 128                   # 1..=8192; in-flight consumer operations on the whole relay
# max_waiting_calls = 1024                      # 0..=8192; calls that wait up to 2 s for one of those. 0 refuses at once.
# max_waiting_per_exit = 32                      # 0..=4096; HTTP proxy calls that wait for one full exit
# exit_wait_ms = 1000                            # 0..=5000; how long they wait. 0 in either refuses at once.
# share_exit_between_callers = true              # one caller leaves places on an exit to others. On for small-256, off otherwise.
# new_call_reserve = 16                          # below max_pending_operations; permits kept for calls that did not wait. 0 turns it off.
# exit_groups = "even"                           # or "local-first": prefer this relay's exits in a group (docs/exit-groups.md)
# exit_group_list_ms = 0                       # 0..=1000; how long to choose from what was last read of a group. The chosen exit is always checked afresh.
# exit_group_move = false                      # true: a group's call goes to another exit, once, when the way to its exit's relay failed before anything of it was sent
# max_queue_bytes = 4194304                      # 262144..=67108864
# listener_max_connections = 64                  # 1..=4096. Embedded: the HTTP-phase bound is twice this (section 5.4).

# [rotation]                                     # data-socket rotation policy; defaults shown
# interval_seconds = 300
# handshake_timeout_seconds = 10
# overlap_seconds = 30                           # handshake < overlap < interval

[embedded]                                       # required for an embedded relay
relay_hostnames = ["app.example.com"]            # required, 1..=16, no port. The public names devices dial.
path_prefix = "/tunnel"                          # use a non-empty prefix in a host application; absent = at the root (the sample refuses this)
# drop_request_headers = [...]                  # optional. Absent = a built-in list of proxy and tracing headers; section 3.9

[cluster]                                        # required with [embedded]
deployment_id = "example-prod"                   # required. Same on every instance and in the authority inventory.
peer_bind = "10.42.0.11:8443"                    # required. Address of this instance's private peer listener: UDP, or TCP with another peer_transport.
                                                 # Keep the port below the ephemeral range (section 4.1).
peer_tls_cert_chain = "/etc/agentuplink/relay-a-peer.pem"    # required
peer_tls_private_key = "/etc/agentuplink/relay-a-peer.key"   # required
peer_tls_client_ca = "/etc/agentuplink/peer-ca.pem"          # required. The CA of the other instances' peer certificates.
membership_signer_trust_path = "/etc/agentuplink/membership-public.json"   # required (or the direct-key pair below)
# membership_signer_public_key_path = "..."      # alternative: one raw or hex key ...
# membership_signer_key_id = "membership-1"      # ... which then needs its key id
checkpoint_authority_endpoint = "https://authority.internal:8444/v1/checkpoint"   # required, https only
checkpoint_authority_trust_path = "/etc/agentuplink/authority-ca.pem"              # required. CA of the authority's HTTPS certificate.
checkpoint_authority_client_cert_chain = "/etc/agentuplink/relay-a-peer.pem"       # both or neither; `tunnel-authority serve` requires them
checkpoint_authority_client_private_key = "/etc/agentuplink/relay-a-peer.key"      # mode 0600, regular file, no symlink in the path
membership_version_state_path = "/var/lib/agentuplink/relay-a/membership-version-state.json"   # required. Created by `tunnel-relay initialize`.

[cluster.endpoint_policy]                        # which signed peer endpoints this instance will accept
allowed_ports = [8443]                           # default [8443]; must contain every instance's peer port
# allowed_hosts = []                             # default empty: only private IP literals are accepted
# allowed_server_names = []                      # lower-case names peers' certificates may carry
# require_private_ip = true                      # default; must stay true when allowed_hosts is empty

# What the instances use between them (relay-mesh-http.md). Every instance must accept what the others use.
# peer_transport = "http3"                       # or http2, http1, http2-plain, http1-plain, or a list, the preferred one first
# peer_accept = ["http3"]                        # absent = what peer_transport names
# peer_congestion = "cubic"                      # or bbr, for long links that lose packets

# Optional [cluster] timings; each defaults to its maximum.
# membership_record_lifetime_seconds = 60        # 1..=60
# membership_refresh_seconds = 20                # 1..=20
# membership_reconcile_seconds = 5               # 1..=5
# peer_idle_timeout_seconds = 60                 # 1..=60
# peer_drain_timeout_seconds = 30                # 1..=30
# checkpoint_timeout_seconds = 2                 # 1..=2
# max_clock_skew_seconds = 5                     # 0..=5
# tolerated_unreachable_peers = 31               # 0..=31; with 0, one peer that stops answering stops this one until it is excused
# leave_seconds = 0                              # 0..=30; time to let the exits go to other relays before a stop
# even_out_per_second = 0                        # 0..=300 idle exits per second, disabled at zero

# [http_forward]                                 # only if you serve MCP or ACP services (section 10 first)
# profiles = ["mcp-2025-11-25"]                  # of: mcp-2026-07-28, mcp-2025-11-25, acp-http-v1, computer-v1
# public_url = "https://app.example.com"         # set when the Host header your server sees is not the public one
# request_body_bytes = 1048576                   # default 1 MiB, at most 16 MiB
# response_body_bytes = 67108864                 # default 64 MiB, at most 1 GiB
# deadline_seconds = 300                         # default 300, at most 86400

# [recovery]                                     # only for the operator recovery commands; see recovery-cli.md
# fence_path = "/var/lib/agentuplink/relay-a/recovery-approval-fence.json"
# trusted_keys_path = "/etc/agentuplink/recovery-approval-keys.json"
```

Keys of the same document that an embedded relay must not or need not carry:

| Key | With `[embedded]` |
|---|---|
| `device_tls_cert_chain`, `device_tls_private_key`, `consumer_tls_cert_chain`, `consumer_tls_private_key`, `consumer_tls_client_ca` | **Refused.** An embedded relay opens no public listener. |
| `boot_id` | **Refused** in cluster mode. |
| `redis_restart_continuity_seconds`, `redis_restart_witness_path` | **Refused** with `[cluster]`: they are for a single relay. |
| `consumer_bind`, `device_bind` | Accepted and unused: no listener is bound. Leave them out. |
| `metrics_bind` | **Refused** (`[embedded] opens no listener: remove metrics_bind; the host process serves the relay's metrics itself`). An embedded relay opens no metrics listener; your server serves `relay.metrics()` (section 5.5). |
| `listener_refusal_margin`, `listener_turnover_max_age_seconds`, `listener_turnover_max_requests` | Settings of the relay's own TCP listeners, which an embedded relay does not open. |
| `peer_tls_next_cert_chain`, `peer_tls_next_private_key`, `peer_rekey_*` | Accepted. The successor peer key they name is staged when your code calls `relay.reloadPeerKeys()`; the addon installs no signal handler (section 4.6). |

`tunnel-relay serve` refuses a file that has `[embedded]`; `check-serve-config` and `initialize` accept it.

### 3.4 Wiring into `node:http`

For an existing web server, copy [`host.js`](../examples/node-server/host.js) and
[`consumer-auth.js`](../examples/node-server/consumer-auth.js) into your backend.
These helpers leave process signals and exit decisions with your application.
[`server.js`](../examples/node-server/server.js) is a complete executable example
that owns its listeners, signals and process lifetime.

Pass a `login` callback as described in section 3.6. Supply your existing
request and upgrade handlers for paths outside the tunnel prefix.

```js
const http = require('node:http')
const { EmbeddedRelay } = require('@agentuplink/relay-napi')
const { createConsumerAuthFromEnv } = require('./consumer-auth')
const {
  assertRelayMount, createHostDispatcher, shutdownHost, startRelayWithRetry,
} = require('./host')

async function createServer({ configPath, login, applicationRequest, applicationUpgrade }) {
  if (typeof login !== 'function') throw new TypeError('login is required')
  const auth = createConsumerAuthFromEnv({ login })
  const relay = await startRelayWithRetry({ start: EmbeddedRelay.start, configPath })
  const error = assertRelayMount(relay)
  if (error) {
    await relay.shutdown()
    throw error
  }
  let draining = false
  const dispatcher = createHostDispatcher({
    relay,
    getState: () => draining ? 'stopped' : 'ready',
    authenticate: (req, context) => auth.forRequest(req, context),
    publicOrigin: process.env.CONSUMER_AUTH_PUBLIC_ORIGIN,
    applicationRequest,
    applicationUpgrade,
  })
  const server = http.createServer(dispatcher.handleRequest)
  server.on('upgrade', dispatcher.handleUpgrade)
  return {
    server, relay,
    ready: async () => !draining && await relay.ready(),
    close() {
      draining = true
      return shutdownHost({ servers: [server], relay, tracker: dispatcher.tracker })
    },
  }
}
```

Call `server.listen` with the application's bind settings. Use `ready()` for the
load balancer, monitor `relay.stopped` for a failed instance and await `close()`
before exiting or if binding fails. A `forced` result means the grace period
elapsed. Reconcile in-flight operations before retrying them. To listen during
startup, follow the sample's `getRelay` and `getState` callbacks. The public
probes and metadata bypass login. The two device upgrades use key proof.
Each HTTP consumer request and consumer upgrade runs `login` independently.
Use a distinct, non-empty prefix such as `/tunnel` on a shared server.

The helper retries only `MEMBERSHIP_NOT_READY` within 90 seconds. Validate the
signing key, issuer and audience before advertising readiness. Keep error logs
to allowlisted codes and categories.

**`EmbeddedRelay.start` rejects with an `Error` that has a `code`.** Decide on the code; the message is `CODE: reason` and the reason is for a person.

| `error.code` | When | What to do |
|---|---|---|
| `MEMBERSHIP_NOT_READY` | The relay's cluster membership bootstrap did not reach ready (section 4.5). After a restart this passes by itself; the same code also covers causes that do not (the authority unreachable, this node or its key not in the approved inventory, a missing state file), which the reason's `category=` names (section 9) | Retry after a second or two, **with a deadline**; when the deadline passes, exit and read the reason |
| `CATALOG_UNAVAILABLE` | The Redis catalog connection failed: unreachable, refusing, or the namespace is not activated or provisioned. The reason carries `stage=` and `class=` (section 9) | Not transient in general: exit, fix, restart |
| `CONFIG_ERROR` | The configuration file cannot be read, is refused, or has no `[embedded]` table | Fix the file; `tunnel-relay check-serve-config` gives the same verdict |
| `START_FAILED` | Anything else, for example the peer port in use | Read the reason |

The codes are derived from the relay's typed error values, not from its text. `CONFIG_ERROR` is tested against the real start, the other three against the relay library's own error values through the wrapper (`crates/relay-napi/test/start-codes.test.js`); **A `MEMBERSHIP_NOT_READY` rejection from a real cluster was not observed in any run made for this guide**: the hosts of the samples gate and of the embedded gate (E1-10) retry on it, both gates pass, and neither records whether the refusal occurred.

What the running relay tells you about itself:

| Property or method | Value |
|---|---|
| `relay.pathPrefix` | `[embedded].path_prefix` as the relay mounted it; `''` when there is none. Read-only. A host dispatcher should require a non-empty prefix so the relay cannot claim the application's ordinary routes. |
| `relay.wellKnownPath` | `/.well-known/oauth-protected-resource` followed by the prefix: the one path family outside the prefix that is the relay's (section 3.7). Read-only. |
| `await relay.ready()` | `true` exactly when the relay's own `<prefix>/readyz` would answer `200` (section 5.2); `false` once the relay is stopping. Never rejects. |
| `await relay.metrics()` | The relay's Prometheus text (section 5.5) |
| `await relay.reloadPeerKeys()` | Stages a successor peer key (section 4.6) |
| `relay.stopped` | A promise that resolves when the relay has stopped, with `{ reason: 'shutdown' }` or `{ reason: 'failed', error }` |

What the two handlers promise (the full rules are in [embedding.md](embedding.md#server-handing-traffic-to-the-relay)):

- `handleRequest(req, res, options?)` and `handleUpgrade(req, socket, head, options?)` return promises that **resolve when the exchange is over and do not reject for anything a client sends**. You need not `await` or `catch` them. They throw synchronously only for a programming error: an argument that is not a request, or options that are not valid (a `TypeError` with `code` `INVALID_OPTIONS`, before anything is forwarded).
- **`options` changes the headers the relay is given**: `{ headers: { name: value | [values] }, removeHeaders: [names] }`. A header that is set replaces every header the caller sent under that name, whatever its case; `removeHeaders` removes by name, whatever the case. The change is applied to the header list handed to the relay (for an upgrade, to the request head written to it); `req` is not modified. A name must be an HTTP token and a value must not contain a line break, so nothing can be injected into an upgrade's head; a refused value is never echoed in the error. **Editing `req.headers` has no effect**: the relay is given `req.rawHeaders`.
- Both use `req.originalUrl || req.url` as the request target, so the relay sees the prefix it is configured under.
- An upgrade's request head is otherwise passed to the relay as received. A plain request's hop-by-hop headers are not forwarded in either direction.
- One request is served per handed-in socket. A refused upgrade is answered once with `Connection: close`.
- **The HTTP version is your server's.** A request from Node's `http2` compatibility API is passed to the relay as HTTP/2; from `node:http`, as HTTP/1.1. Only ACP depends on it (section 3.9).

The bridge takes ownership of flow control only after the host hands over the
raw stream. It resumes a request or upgrade socket that was paused during
asynchronous authentication, then pauses it again when a bounded native queue
is full. Do not call `setEncoding()`, parse, decompress or otherwise consume
the body before `handleRequest`; decoded bodies and non-`Buffer` chunks are
refused with `400`, the native operation is cancelled or never opened, and
the input is drained so the host does not stall. If another middleware already
consumed the body, the relay receives an empty body; mount it first. For an
upgrade, pass the original `head` `Buffer` and leave the socket in byte mode.
Slow readers, disconnects and large uploads still need host timeouts and
bounded queues; do not buffer an entire exchange in application middleware.

### 3.5 Wiring into Express

For Express 5, use the same dispatcher from section 3.4. Omit the
`applicationRequest` option so unrelated requests call `next()`. Replace
the server construction with the following lines. See the complete
[Express sample](../examples/node-server/server-express.js).

```js
const express = require('express')
const app = express()
app.use(dispatcher.handleRequest)
app.use(express.json())
// Register application routes here.
const server = http.createServer(app)
server.on('upgrade', dispatcher.handleUpgrade)
```

- **Order relative to body parsers.** `handleRequest` streams the body from the request object. If `express.json()` (or any parser) ran first and read the body to its end, the relay is given an **empty body**, not the parsed one. A body read in part reaches the relay without the part already read. Mount the relay before every body-reading middleware, or scope those middlewares to your own paths.
- **Raw bytes and paused handoffs.** The bridge resumes an `IncomingMessage` paused while an async login runs, then applies its own bounded queue backpressure. It refuses `setEncoding()` bodies and non-`Buffer` chunks with a settled `400` response, draining the request and cancelling any native work; it never waits forever for a body that cannot be decoded back to bytes. Keep compression, decoding and object-mode transforms after the relay (or off the tunnel paths).
- **`originalUrl`.** If you mount the middleware at a path instead (`app.use('/tunnel', ...)`), Express strips the mount path from `req.url`. The wrapper reads `req.originalUrl` first, so the relay still sees `/tunnel/...`. Do not rewrite `originalUrl`.
- **Upgrades never reach Express.** Attach the `upgrade` listener to the `http.Server`.
- **`Expect: 100-continue`** is answered by Node before your handler runs; see [embedding.md](embedding.md#server-handing-traffic-to-the-relay) if you need the relay to refuse an upload before it starts.

### 3.6 Consumer authentication

Supply this callback to `createServer` in section 3.4. Implement
`verifySession` with your application's identity provider. It must accept
the current cookie or bearer on both requests and WebSocket handshakes.
Use the verifier's trusted subject, scopes and expiry. Return `null` for an
invalid login and throw on a provider outage.

```js
async function login(req, { signal }) {
  const session = await verifySession(req, { signal })
  if (!session) return null
  return {
    sub: session.catalogSubject,
    scope: session.allowedScopes,
    hostExpiresAt: session.expiresAtSeconds,
  }
}
```

Set [the sample's signer variables](../examples/node-server/README.md#consumer-login-and-refresh)
on the server. Keep `DEMO_USERS` unset outside isolated demos.
`auth.forRequest(req)` mints a new RS256 token with a unique `jti`, scoped to
the verified principal and capped by the earlier of the host expiry and the
configured lifetime. The dispatcher supplies only the result's `options` to
the relay, replacing authorization and stripping caller credentials.
The host owns session refresh. The relay never receives a refresh token.
Use `refreshAt` and `expiresAt` (Unix seconds) to plan a fresh admission.
A new login cannot change the deadline of an open WebSocket.

For 9P, reopen before the deadline. The device measures its authorization
window from challenge creation, so it can stop a session slightly early.
The relay reports `SESSION_LOST` (1011) for a freshness lapse with a live
token and `AUTH_EXPIRED` (1008) for an expired token or an invalidated
grant. Other transport failures can also produce 1011. Neither code tells
you whether a dispatched write took effect. See the [filesystem error
contract](filesystem-api.md) and the [Node example](../examples/node-server/README.md#consumer-login-and-refresh).

What the relay checks, read from its verifier (`crates/tunnel-catalog/src/oidc.rs`) and JWKS loader:

- The header must carry a `kid` that names a key in the active JWKS, and `alg` `RS256`. The local JWKS file accepts RSA keys only (`"kty": "RSA"`, `alg` absent or `RS256`), modulus 2048 to 4096 bits:

  ```json
  { "keys": [ { "kid": "app-1", "kty": "RSA", "alg": "RS256", "n": "<base64url modulus>", "e": "AQAB" } ] }
  ```

  Node prints it: `crypto.createPublicKey(pem).export({ format: 'jwk' })` gives `n` and `e`.
- Required claims: `iss` (equal to `oidc_issuer`), `aud` (one of `oidc_audience`), `sub`, `exp`. `exp` is strict: a token is refused at the instant it expires. `nbf`, if present, is honoured with 60 s of leeway. `scope` is a space-separated list; a route refuses a token without its operation's scope (`403`).
- **No other claim is read.** The user is found in the catalog by (`iss`, `sub`); the tenant comes from that record, not from the token. A `tenant_id` or `iat` claim is harmless and ignored.
- The local JWKS file is read once at startup. To rotate it, add the new key under a new `kid`, restart every instance, then switch the signer.
- For remote rotation, `oidc_jwks_path` also accepts one HTTPS URL or an array of up to eight distinct HTTPS URLs for the configured issuer. The relay fetches the complete set at startup, refreshes every five minutes and keeps the last complete set for up to 15 minutes if refresh fails. Publish both keys until all instances have refreshed and the old tokens have expired. See [the operator guide](operator.md).
- The default consumer lifetime is at most 60 seconds. Treat that as a bounded admission and operation window, not as permission for an indefinite stream: the relay enforces expiry on active consumer streams, filesystem (9P) sessions and forwarded HTTP. Define the maximum operation time within your host session's authority and reauthenticate explicitly before expiry, minting a fresh token and reopening the request or socket. Do not silently extend an existing token or replay a mutation after a disconnect; keep revocation effective and reconcile an application operation ID (or surface an unknown outcome) before retrying.
- Retry only an operation whose explicit outcome is safe to retry, and honour `Retry-After` on a refusal. A lost response is not proof that a write was not dispatched.

Authorization is the catalog's: a valid token for a user with no grant on the requested service is refused.

### 3.7 Path prefix and the RFC 9728 well-known route

With `path_prefix = "/tunnel"` every relay route lives under it. The prefix is written in the relay's TOML only; your server reads it back as `relay.pathPrefix`. Although the relay format permits an empty prefix, an embedding host should use an explicit non-empty prefix: at the root the relay and application predicates overlap. The sample dispatcher rejects an empty prefix and uses one upgrade dispatcher for all WebSockets.

| Route (under the prefix) | Purpose |
|---|---|
| `GET /livez`, `GET /readyz` | Health, unauthenticated at the relay (section 5.2) |
| `GET /v1/devices`, `GET /v1/devices/{device}/services` | Listing, for an authenticated consumer |
| `POST /v1/devices/{device}/services/{service}/echo`, `GET .../stream` | The echo service and its WebSocket |
| `ANY /v1/devices/{device}/services/{service}/http/{path}` | MCP and ACP over http-forward |
| `ANY /v1/devices/{device}/services/{service}/fs` | Filesystem descriptor and 9P WebSocket |
| `GET /v1/tunnel/control`, `GET /v1/tunnel/data` | Device sockets (WebSocket upgrades) |

One relay path is **outside** the prefix. RFC 9728 fixes the protected-resource metadata of `/tunnel/v1/.../http/...` at `/.well-known/oauth-protected-resource/tunnel/v1/.../http/...`. Hand exactly that path family (`relay.wellKnownPath` and everything under it) to `relay.handleRequest`, before application authentication: it is public metadata. If the public origin differs from the authority Node sees, set `[http_forward].public_url` to the public `https://host[:port]`; otherwise the metadata and its challenge can name the wrong resource. For an unauthenticated host rejection, return a `WWW-Authenticate: Bearer` challenge (including the matching `resource_metadata` URL for MCP), rather than a bare `401`. Every other root path stays yours; the relay answers `404` for anything else it is handed outside the prefix. You need this only when `[http_forward]` is configured.

For example, a host-side refusal for `/tunnel/v1/.../http/mcp` should name the configured public origin, such as `WWW-Authenticate: Bearer realm="agentuplink", resource_metadata="https://app.example.com/.well-known/oauth-protected-resource/tunnel/v1/.../http/mcp"`; do not build that origin from an untrusted forwarded `Host` header.

Any ready instance can serve discovery and accept the 9P WebSocket upgrade when every relay supports the [versioned filesystem profile](crate-data-flow.md#9p-forwarding). The ingress resolves the owner, opens one private HTTP/3 stream and rechecks both grant revision and owner before returning `101`. An ownership change ends the old session. Establish a fresh mount and reconcile any outstanding writes before retrying. The addon needs no public owner lookup.

The prefix must be one or more `/segment` parts of ASCII letters, digits, `.`, `-`, `_` or `~`, at most 128 bytes, with no trailing slash.

### 3.8 `initLogging`

`initLogging()` sends the relay's logs to **stderr as JSON lines**, filtered by the `RUST_LOG` environment variable (default `info`), exactly as the `tunnel-relay` executable does. It is optional; without it the relay logs nothing. Calling it twice is harmless. It installs a process-global logger, so call it once, before `EmbeddedRelay.start`. Logs carry identifiers, phases and counters, not payloads or credentials.

### 3.9 If devices export MCP servers or ACP agents

Two things apply only to the http-forward routes (`.../services/{service}/http/...`). Neither affects the echo, filesystem or device socket routes.

**Headers your infrastructure adds must be in the drop list.** An http-forward route refuses a request that carries a header its profile does not list: `400` with `{"error":{"code":"HTTP_INVALID_HEAD","execution":"not_dispatched","header":"<name>"}}`. That is deliberate: nothing unlisted, and no forwarded-identity header, can reach a device. Behind a load balancer every request carries such headers. `[embedded].drop_request_headers` names the ones to remove from every request, plain or upgrade, before any relay route sees it. **When the key is absent the relay uses a built-in list**: `x-forwarded-for`, `x-forwarded-proto`, `x-forwarded-port`, `x-forwarded-host`, `forwarded`, `via`, `x-request-id`, `traceparent`, `tracestate`, `baggage`. To add your infrastructure's own names, write the whole list, because a list you write replaces the built-in one:

```toml
[embedded]
drop_request_headers = ["x-forwarded-for", "x-forwarded-proto", "x-forwarded-port", "x-forwarded-host",
                        "forwarded", "via", "x-request-id", "traceparent", "tracestate", "baggage"]
```

- At most 32 names, each 1 to 64 bytes of lower-case ASCII letters, digits, `-`, `_` or `.`, none repeated. Names only: no patterns or prefixes. `drop_request_headers = []` drops nothing. Nothing is dropped that is not in the list in force: the `header` field of the refusal tells you which name to add.
- Common ones the built-in list does not have: `x-amzn-trace-id` (AWS), `x-cloud-trace-context` (Google Cloud), `cf-ray` (Cloudflare), `fly-request-id` (Fly.io). [`examples/node-server/relay.example.toml`](../examples/node-server/relay.example.toml) has the list commented out; a test uncomments it and requires the relay to accept it.
- **Headers the relay reads or decides on cannot be listed**; the configuration is refused if one is. Among them `authorization`, `cookie`, `host`, every `content-*`, `mcp-*` and `acp-*` name, and **`origin`**. Because `origin` can never be dropped and no profile lists it, **a browser cannot call an http-forward route directly**: its requests carry `origin` and are refused `400`. Call those routes from your server or from a non-browser client.
- A header only one route of your own adds can also be removed per request with the handlers' `removeHeaders` option (section 3.4).
- See the [header rules](embedding.md#headers-your-infrastructure-adds). The `e1_embedded_node` gate exercises discovery, authentication challenge, initialisation and an MCP echo through Envoy with the explicit drop list. Test any headers added by your own proxy.

**ACP needs HTTP/2 into Node.** The `acp-http-v1` profile admits HTTP/2 consumers only ([acp.md](acp.md)), and the version that counts is the one on the connection into Node, not the one the client spoke to your load balancer. A host on `node:http`, or a load balancer that speaks HTTP/1.1 to its backends, gets `501` with code `HTTP_UNSUPPORTED_FEATURE`, `not_dispatched`, for every ACP request. Serve ACP from a `node:http2` server (`http2.createServer` or `createSecureServer` with a request handler; the compatibility API's request and response objects are accepted by `handleRequest`) that the balancer reaches over HTTP/2, cleartext or TLS. MCP and every other route accept both versions. Device sockets and consumer WebSockets are HTTP/1.1 upgrades and stay on an HTTP/1.1 listener. The installed `node:http` and Express samples each verify ACP rejection on HTTP/1.1 and successful `initialize` with a connection ID on a separate cleartext HTTP/2 listener. Check prompts, permission callbacks, streaming and cancellation through your deployment before enabling those operations.

## 4. Cluster mode

Every embedded relay is a cluster member, including when you run one instance. [cluster.md](cluster.md) is the contract; this section is what an integrator must arrange.

### 4.1 The peer listener

- Each instance binds `[cluster].peer_bind`, a **UDP** socket, and speaks HTTP/3 over QUIC (TLS 1.3, mutual certificate authentication) to the other instances on it. It also opens a second UDP socket on the same IP address with an ephemeral port for its outbound peer connections.
- Allow traffic between every pair of `peer_endpoint` addresses in both directions. HTTP/3 uses UDP. If a path is blocked, another configured transport can keep that peer reachable. Section 4.5 explains when losing a peer affects readiness. For example, `peer_transport = ["http3", "http2"]` on every instance uses HTTP/2 over TCP where UDP does not pass, and `peer_transport = "http2"` needs no UDP at all. `http1`, `http2-plain` and `http1-plain` are the others ([relay-mesh-http.md](relay-mesh-http.md)). What this section says of the UDP port then applies to the TCP port of the same number too.
- Firewall: allow UDP to the peer port from the other instances' addresses, and replies to their ephemeral source ports (a stateful rule on the peer port is enough). Do not expose the peer port to the internet or route it through the public load balancer.
- **Choose a peer port below the operating system's ephemeral range** (Linux 32768 to 60999 by default, macOS and Windows 49152 to 65535). The port is bound without address reuse, and UDP has no `TIME_WAIT`, so it is free the moment the previous process is gone; but while the relay is down the system may hand a port inside that range to any outgoing UDP socket on the host, and the restart then fails with `the cluster peer listener could not bind its UDP socket ([cluster].peer_bind): Address already in use`. The repository's local gate takes its peer ports from that range and once lost a restart this way (task row E1-49, still open: the cause is derived, the occurrence was not reproduced).
- The default accepted peer port is `8443` (`endpoint_policy.allowed_ports`). By default a peer endpoint must be a **private IP literal**; to use DNS names list them in `endpoint_policy.allowed_hosts`.
- Both ends send a QUIC keep-alive every 5 s, and a peer connection that has received nothing for 15 s is closed. That also keeps NAT and stateful-firewall mappings alive.
- In containers, each instance needs a peer address the others can route to; the address it binds and the `peer_endpoint` the authority's inventory lists for it must be the same reachable address.

### 4.2 Peer identities, signed membership and the authority

- An instance's peer certificate proves which node it is; the **authority's inventory** decides which nodes and which keys are members. The inventory lists each node's `node_id`, `peer_endpoint`, `server_name`, peer key digests with validity windows, and checkpoint client pins. A certificate from the right CA that the inventory does not list is refused.
- The authority writes a signed record per node into Redis every 20 s; a record lives 60 s. Relays verify the signature against `membership_signer_trust_path` and accept nothing from Redis that is not signed. Redis is a distribution channel, not a trust root.
- At start, each relay asks the authority for a fresh signed checkpoint over HTTPS with its client certificate. **A relay cannot start while the authority is unreachable.** Running relays keep serving through an authority outage only until their current records expire (60 s plus the 5 s clock-skew allowance); after that they are unready.
- The authority is one process on its own host with its own durable state. It has no active/active mode. Its private signing key never goes on a relay host. Changing the inventory (adding or removing an instance, rotating a key) is stop, `approve-membership`, start ([authority.md](authority.md#change-approval-while-stopped)).
- Clocks: every relay, the authority and Redis must agree within 5 s. A relay more than 5 s from Redis's clock answers `/readyz` `503`. Run NTP everywhere.

### 4.3 `node_id` and `deployment_incarnation`

| Identifier | Rule |
|---|---|
| `node_id` | **Unique per running instance and stable across restarts and redeploys of that instance.** It names the instance's membership record, its peer certificate (`urn:agent-tunnel:peer:<node_id>`), its inventory entry and its local state file. Two live processes must never share one. |
| `boot_id` | Generated fresh by every process; never configured. A restarted instance is the same node with a new boot. |
| `deployment_incarnation` | **The same on every instance, and unchanged by ordinary restarts and redeploys.** It was fixed by `activate-first-incarnation`. It changes only through the operator recovery procedure after Redis was restored or replaced ([recovery-cli.md](recovery-cli.md)); it is not a release number. |
| `deployment_id`, `redis_namespace` | The same on every instance, forever. |

Consequences for a platform that replaces instances (autoscaling groups, containers):

- **Node identifiers are slots, not instance names.** The membership directory holds at most 32 distinct `node_id`s over the namespace's whole lifetime, and removing a node does not free its slot (task row M6-C236). Give a replacement instance the `node_id` of the one it replaces. Do not derive `node_id` from a container id or a hostname that changes on every deploy.
- A node's local state file (`membership_version_state_path`) belongs to that `node_id` and must follow it: put it on storage that survives the instance being replaced. A node started without its state file does not start; `tunnel-relay initialize` creates the file once and is not a repair for a lost one.
- What changes on a redeploy: the process, and so the `boot_id`. What must not: `node_id`, the state file, `deployment_incarnation`, the peer endpoint and key the inventory approves (unless you approve new ones first).
- **One live process per `node_id`.** A rolling deploy stops the old process of a node (`relay.shutdown()`, then exit) **before** it starts the new one: the two would share one peer port, one state file and one membership record. A blue/green deploy that runs old and new processes of the same `node_id` at once is not supported; give the green set its own approved node identifiers, and remember that those are slots (above). If two do run at once, the one started last serves the node's devices (the node boot fence, [cluster.md](cluster.md)); the earlier one notices within seconds, logs one error line with `phase="node_fenced"`, ends its device sessions, and its `relay.ready()` is `false` for as long as the other process holds the node's fence. It does not stop itself, so `relay.stopped` does not resolve. It serves again by itself once the other is gone: within about 5 s after the other's `relay.shutdown()`, within about 67 s after the other was killed. Decide which of the two should run and shut the other down.

### 4.4 Adding and removing an instance

Adding:

1. Pick a `node_id` (reuse a retired one where possible), issue its peer certificate, decide its peer address.
2. Stop the authority; approve a new inventory revision that includes the node; start the authority and wait for a confirmed publication round ([authority.md](authority.md#change-approval-while-stopped)). Checkpoints are unavailable while the authority is stopped, so no instance can start during that window; keep it well under 60 s.
3. If the new peer port or host is outside the other instances' `endpoint_policy`, that needs a configuration change and a restart of those instances first.
4. Write the new instance's `relay.toml`, run `tunnel-relay initialize`, start it, and put it behind the load balancer when `/readyz` answers `200`.

Removing:

1. Take the instance out of the load balancer and call `relay.shutdown()`. An ordered shutdown releases the devices it owned and announces its departure, so the remaining instances stay ready (see section 4.5 for the window).
2. If it is gone for good, approve an inventory revision without it. A node that is in the inventory but not running is tolerated: the others excuse it once its liveness beacon has lapsed, and it is not routable while it is gone.

A member that is in the inventory and **has never been started** is excused the same way, so instances do not wait for the whole inventory before serving.

### 4.5 Restarts, and what the other instances do meanwhile

`EmbeddedRelay.start` rejects with `code` `MEMBERSHIP_NOT_READY` (message `MEMBERSHIP_NOT_READY: cluster membership bootstrap did not reach ready: readiness=... reason=... category=...`) while membership is not ready. A relay keeps the membership version it had already accepted fenced, and the authority publishes a new round every 20 s, so a restarted instance can be refused until the next round. Retry the start as in section 3.4, or let your process manager restart the process. Do not route traffic to the instance until `start` has resolved and `relay.ready()` is `true`. The repository's embedded gate (E1-10) restarts instances with that retry in its host and does not record whether the refusal occurred. In the by-hand run of section 12 a restart 17 s after an ordered shutdown started without a refusal, so do not expect it on every restart.

By default, `cluster.tolerated_unreachable_peers` is 31. A relay can keep serving after probing if it reaches at least as many peers as it misses and the number missing is within the limit. A fresh observation that a peer has no spare streams counts as reaching it. For example, in a group of three the two that can reach each other keep serving. If there is just one other peer, losing it alone also fits the default policy. Set the limit to **0** for strict readiness. All other readiness checks still apply.

| How the instance stopped | The others |
|---|---|
| `relay.shutdown()` completed | **Ready throughout.** The stopping instance keeps answering the others' probes until it has released everything it owned and written its departure marker, and only then closes its peer listener (task row E1-39), so the first probe the others find unanswered finds the marker beside it and they excuse the instance on that one pass. Measured on the repository's three-relay fixture, which runs the same shutdown code, on 2026-12-12: in 10 of 10 ordered stops no instance was unready at any 5 ms sample, the stopping relay still answered a fresh probe at the moment its marker was written (before the fix: unanswered in 10 of 10), and the others had excused it 5.6 to 5.7 s after the stop returned (one probe period plus the fixture's 5 s probe deadline; they are ready for all of it). One exception is in section 10. |
| Killed, crashed, or the host exited without `shutdown()` | Surviving instances within their tolerance can keep serving. With strict readiness they report `503 CLUSTER_UNREADY` after detecting the loss until the beacon expires and two passes confirm absence. In two strict sample runs on 2026-12-11, the survivors reported unready after 6 s and recovered after 21 s and 16 s. Allow about 35 s with default timings. |
| Running but unreachable from its peers | A live beacon prevents the peer from being excused. Until the path recovers, it counts against each affected instance’s tolerance. |

So a rolling deploy must call `relay.shutdown()` and wait for it, one instance at a time. A request for a device whose owner has just been killed is answered `503 PEER_UNAVAILABLE`; the device reconnects by itself and is owned by a surviving instance once the dead instance's ownership has lapsed (up to about 30 s). An instance that is killed and started again under its own `node_id` does not wait for that: the new process takes the node's devices back at their next reconnect.

### 4.6 Rotating an instance's peer key

A live peer-key rotation is the one [operator.md section 3.4](operator.md) describes: configure `cluster.peer_tls_next_cert_chain` and `cluster.peer_tls_next_private_key`, provision the two files, stage them, then have the authority publish a membership record that approves both keys. `tunnel-relay serve` stages on `SIGHUP`. An embedded relay installs no signal handler in your process; your code triggers the same step:

```js
process.on('SIGHUP', async () => {
  try {
    const { spkiSha256, convergenceHoldSeconds } = await relay.reloadPeerKeys()
    console.error(`peer identity staged: ${spkiSha256}; serves once approved for ${convergenceHoldSeconds}s`)
  } catch (error) {
    console.error(error.message)        // "peer rekey refused: ..."; nothing changed
  }
})
```

- It reads the two configured files at the call, validates them and stages them, and resolves with the successor's public key digest: the value the inventory must approve. **Staging serves nothing**: the relay switches only after a signed membership record has approved the key for the convergence hold.
- **Call it from an operator's trigger only** (a signal, an administrative command you authenticate), never from a public route.
- The paths are the ones read at start; the configuration file is not re-read. After a rotation, move the new files to the `peer_tls_cert_chain` and `peer_tls_private_key` paths before the next restart (task row M8-C48).
- Tested in the relay library and, for what the wrapper hands back, against a stand-in. **A rotation triggered through the addon on a real cluster is not tested**; the executable's is (`m8_relay_rekey_process`). The rejections are listed in [embedding.md](embedding.md#rotating-the-peer-key).

## 5. Load balancer, health, shutdown, limits, observability

### 5.1 Load balancer requirements

| Requirement | Why |
|---|---|
| **WebSocket upgrades** (HTTP/1.1 `Upgrade`) passed through to Node for the tunnel paths | Device and consumer sockets are WebSockets, and Node's `upgrade` event is HTTP/1.1. This repository's gate runs Envoy with HTTP/1.1 on both sides; WebSocket over HTTP/2 (RFC 8441) is not exercised. |
| **No request or response buffering** on the tunnel paths | Streams are long-lived and flow-controlled end to end. |
| **Idle timeout above 10 s** for upgraded connections | The relay sends a WebSocket Ping on every device control and data socket every 10 s; that is what keeps an idle device connected. The gate runs with 15 s. If the timeout is 10 s or less, devices reconnect in a loop. |
| **TLS 1.3** offered on the public listener | The client's key-proof profile is TLS 1.3 only. A terminator that negotiates less is retried by the device with code `TLS_VERSION_UNSUPPORTED` and never connects. |
| **A certificate the device trusts** | The client validates the load balancer's certificate against the `serverCaPem` you give it and nothing else: no system trust store is consulted. If the certificate is from a public CA, `serverCaPem` must hold that CA's root. |
| **A per-source connection limit** | The relay never sees client addresses. Unauthenticated sockets can occupy the relay's 32 pending-proof slots (section 5.4); only the load balancer or your server can limit them per source. |
| **No sticky sessions** | Device sockets, HTTP requests and filesystem upgrades can reach any ready instance. Each instance needs a distinct `node_id` and direct private UDP reachability to every possible owner. |
| **No forwarded client certificates** | The relay reads no certificate header. Do not configure the load balancer to forward one, and do not rely on one. |
| **A stream or request timeout that allows long requests** | An http-forward exchange may run up to `http_forward.deadline_seconds` (default 300 s). |

The relay host name the device dials (the host in its `relay_url`) must be listed in `[embedded].relay_hostnames`: it is signed into every key proof and is taken from configuration, never from the `Host` header.

### 5.2 Readiness and health

#### Readiness for your load balancer

Point the load balancer's health check at a route of your own that answers from your server's state (starting, draining) **and** `await relay.ready()`:

```js
if (route === '/readyz') {
  const ready = state === 'ready' && (await relay.ready())
  res.writeHead(ready ? 200 : 503).end()
}
```

`relay.ready()` reads exactly what the relay's own `GET <prefix>/readyz` reads, by the same function, without a request: no login, no consumer token and no trip through your tunnel routes. The samples gate sets `cluster.tolerated_unreachable_peers = 0` to exercise both transitions. It checks, on both sample servers, that the sample's `/readyz`, the relay's own `/tunnel/readyz` and the `tunnel_relay_ready` metric agree, both ready and not ready.

What "ready" means, and what it does not:

- It is `true` when this instance would admit new tunnel work now: membership current, the peer-loss policy satisfied (section 4.5), approved peer keys present, the clock within 5 s of Redis. **It is never ready while the relay would refuse public work for want of cluster readiness** (task row E1-43), so an instance that answers ready is one that would have admitted a request at that instant. After a trust change among the instances it goes unready at once, while admission keeps judging each request on its own route until the relay's next refresh pass (normally a wake-up later): work refused in that interval is `503` `PEER_UNTRUSTED` or `CLUSTER_UNREADY`, both `not_dispatched`.
- It is `false` while Redis or the membership authority is away, when the relay loses more peers than section 4.5 permits, when the clock is off, while another process started with this instance's `node_id` holds the node's fence (section 4.3), and briefly after a trust change among the instances (a peer key withdrawn, retired or re-signed, an instance added or moved): from the moment the relay learns of the change until it has proven the affected peer route again, normally milliseconds.
- **It is a statement about now.** A balancer that checks every few seconds will still send some requests to an instance that has just become unready. Those are refused explicitly: `503`, code `CLUSTER_UNREADY`, `"execution":"not_dispatched"`. Nothing was executed, and the caller may retry, on another instance or the same one.
- With strict readiness, a single crash can make all backends unready together until the loss is confirmed. Decide what the balancer should do when no backend is healthy. The relay’s readiness refusals remain explicit and retryable.
- It says nothing about your server, and nothing about whether a particular device is connected.

The relay also answers two unauthenticated routes through `handleRequest`, like any other route under the prefix; use them when something must probe the relay through HTTP:

| Endpoint | Answers | Use |
|---|---|---|
| `GET /tunnel/livez` | `200 {"status":"live"}` | The relay answers. It consults nothing. Not for routing. |
| `GET /tunnel/readyz` | `200 {"status":"ready"}` or `503 {"status":"unready"}` | The same answer as `relay.ready()`. Three different `503` bodies can come from this path: `{"status":"unready"}`, `CONNECTION_LIMIT` and `RELAY_STOPPED`. |

These paths are public relay routes, not an automatic exemption in your
application. Dispatch `/tunnel/livez` and `/tunnel/readyz` to
`handleRequest` before the generic consumer-authentication branch, and use the
host's root `/readyz` (which also checks your own starting/draining state) for
the load balancer. A probe upgrade is not a WebSocket endpoint; return `404`
without authenticating it. The public metadata family has the same
pre-authentication routing rule.

The relay's lifecycle, as your server sees it:

- **`EmbeddedRelay.start` rejecting** means this instance has no relay. `MEMBERSHIP_NOT_READY` may be retried only until a finite startup deadline (section 3.4); any other code is not transient in general: exit non-zero and fix it. Until `start` resolves there is no relay object, so answer your health route not ready. Log only the typed code and a safe category, not the native reason or configuration paths in a public log.
- **`relay.stopped` resolving with `{ reason: 'failed', error }`** means the relay stopped itself because one of its tasks failed. It does not come back. From that moment `relay.ready()` is `false` and plain requests and upgrades are answered `503` with code `RELAY_STOPPED` and `Retry-After: 1`. Take the instance out of rotation and exit so the process manager starts a new one. `relay.stopped` never rejects; `{ reason: 'shutdown' }` follows your own `shutdown()`.

### 5.3 Shutdown on deploy

1. Fail your health check or otherwise take the instance out of the load balancer. (`relay.ready()` turns `false` by itself as soon as `shutdown()` is called.)
2. `server.close()` and `server.closeIdleConnections()` so no new request arrives. An embedded relay has no listener of its own: **your server is what stops accepting.**
3. `await relay.shutdown()`. It stops admitting, closes device sessions in order, releases device ownership and announces the departure to the other instances. Upgraded sockets are closed by the relay; `server.close()` does not close them.
4. `process.exit()`.

`shutdown()` may be called more than once and gives the same answer each time. It rejects with `the relay's shutdown failed: ...` or, if the relay had already stopped itself, `the relay had already stopped itself: ...`; exit either way. The relay bounds its own ordered shutdown at 10 s internally (`RUNNING_RELAY_SHUTDOWN_TIMEOUT`, read from the source); the total time of `shutdown()` including the tasks joined after it was not measured for this guide. Give the process manager a termination grace period comfortably above that before it kills the process, because a killed instance costs the others the unready window of section 4.5. On a rolling deploy, start the replacement process of a `node_id` only after the old one has exited (section 4.3).

Devices that were connected reconnect by themselves, with backoff, to another instance.

### 5.4 Limits and backpressure

Per relay instance, with the defaults:

| Limit | Value | When it is reached |
|---|---|---|
| Connections in their HTTP phase (plain requests in flight plus upgrades not yet upgraded) | `2 × listener_max_connections` = 128 | `503` `CONNECTION_LIMIT`, `Retry-After: 1`, not queued. An upgraded socket no longer counts. A plain request holds its permit until its response is complete. |
| Device sockets | 2 × 1024 steady slots plus 8 shared data slots during overlap (one for each 128 of `max_devices`, 8 at least). `max_devices` is fixed. | Close `1013 SOCKET_LIMIT` after proof if the role cannot be admitted. The device retries. |
| Sockets still in their key proof | 32, each for at most the 10 s proof deadline | `429 SOCKET_LIMIT` before the upgrade; the device retries with backoff. |
| In-flight consumer operations | 128 per relay, 64 per (tenant, device) (`max_pending_operations_per_owner`) | `429` or `503` with a retry hint; nothing dispatched. |
| Devices per user | 16 (`max_devices_per_user`) | The device's registration is refused. |
| Streams per device | 64 | The stream is refused. |
| Echo request body | 64 KiB | `413`. |
| http-forward bodies | request 1 MiB, response 64 MiB by default (`[http_forward]`) | Typed refusal or reset. |
| Request headers | 100 | `431`, code `BAD_REQUEST`, from the addon. |
| Key proof message | 28 KiB | The socket is closed. |

Backpressure is end to end and every queue is bounded: a consumer that does not read stops the relay reading the device's response, and a slow relay pauses the upload from your server's socket. The per-socket and per-request buffer bounds are in [embedding.md](embedding.md#server-handing-traffic-to-the-relay) ("Buffering"). Two things follow for your server:

- **Set your own HTTP timeouts** (`server.requestTimeout`, `headersTimeout`, socket timeouts). A plain request is not bounded by any relay deadline before it is dispatched, because your server has already read its head; a consumer that never reads its response holds a connection permit until your server ends the connection.
- Clients must honour `Retry-After` on `CONNECTION_LIMIT`. The shipped client does.

### 5.5 Observability

- **Logs.** `initLogging()` (section 3.8) is the only log sink: JSON lines on the process's stderr, level by `RUST_LOG`. Relay refusals carry a `stage` and a fixed reason word; the addon logs connection-limit refusals at `warn`, at most one line a second.
- **Metrics.** An embedded relay opens no metrics listener (`metrics_bind` beside `[embedded]` is refused). `await relay.metrics()` resolves with the Prometheus text (format 0.0.4) the executable's private listener would answer: the same counters, the series [operator.md section 5](operator.md#5-metrics-logs-and-audit-retention) lists, aggregates and fixed labels only. Your server serves it:

  ```js
  // A listener of its own, bound to loopback. NEVER a route of the public server.
  http.createServer(async (req, res) => {
    if (req.method !== 'GET' || req.url !== '/metrics') return res.writeHead(404).end()
    try {
      res.writeHead(200, { 'content-type': 'text/plain; version=0.0.4; charset=utf-8' }).end(await relay.metrics())
    } catch {
      res.writeHead(503, { 'retry-after': '1' }).end()
    }
  }).listen(9464, '127.0.0.1')
  ```

  The text has no authentication of its own and describes the deployment (versions, readiness causes, refusal counts): serve it on a loopback or private address, or behind your own operator authentication. The relay's public routes never answer it (`/metrics` under the prefix is `404`). One scrape runs at a time: `metrics()` rejects while another is running, when the relay does not answer within 2 s, and once the relay is stopping; answer the scraper `503`. Each instance reports its own process: scrape every instance. Both sample servers do exactly this (`METRICS_PORT`, default 9464), and the samples gate requires the Prometheus text on that listener, `404` for `/metrics` and `/tunnel/metrics` on the public one, and no listener on a non-loopback address.
- **What else you can observe:** `relay.ready()` and the `tunnel_relay_ready` series; the relay's log lines; `relay.stopped`; process warnings with code `RELAY_DELIVERY_THREW` (an exception while writing to your response or socket); and your own request metrics around `handleRequest` and `handleUpgrade`, whose promises settle when each exchange ends. The addon's own carrying (requests in flight, upgrade streams held) has no series.
- **On the device side** `client.status()` is a full snapshot (section 6.5).

## 6. The Electron client

### 6.1 Run it in a `utilityProcess`

Keep the native client in an Electron utility process. Copy
[`client-host.js`](../examples/electron-app/client-host.js),
[`client-diagnostics.js`](../examples/electron-app/client-diagnostics.js) and
[`tunnel-worker.js`](../examples/electron-app/tunnel-worker.js) together. The
[headless application](../examples/electron-app/main.js) shows how to take the
single-instance lock before reading credentials and how to handle `--quit` on
either launch. In an existing app, reuse its single-instance and quit handlers.

```js
// Main process, only in the primary instance.
const { app, powerMonitor } = require('electron')
const { createElectronClientHost } = require('./client-host')
const host = createElectronClientHost()

host.on('event', event => {
  if (event.type === 'ready') console.log('Tunnel connected at epoch', event.epoch)
})
host.on('worker-error', ({ code }) => console.error('Tunnel worker failed', code))
async function connect(loadClientOptions) {
  await app.whenReady()
  powerMonitor.on('resume', () => host.reconnectNow('resume'))
  await host.start(await loadClientOptions())
}

let stopping = false
app.on('before-quit', event => {
  if (!host.hasWorker && !host.isReplacing) return
  event.preventDefault()
  if (stopping) return
  stopping = true
  host.close().then(() => app.quit(), () => app.exit(1))
})
```

Call `connect` with your protected credential reader. Catch failures without
logging the options. `start` resolves on worker startup. Wait for its `ready`
event before submitting work. Call `await host.refreshStatus()` for a new
snapshot. The controller serializes replacement, bounds stop and keeps worker
IPC separate from the renderer. The worker handles exactly one native client,
rejects a duplicate start with `INVALID_COMMAND`, and exits explicitly after
`client.wait()` settles. Subscribe to `exit` for the terminal outcome.

`startClient(options, onEvent)` takes exactly these options; any other key is refused with `INVALID_CONFIG`:

| Option | Type | Meaning |
|---|---|---|
| `profileToml` | string, required | The device profile (section 6.2) |
| `certificatePem` | string, required | The device certificate chain, PEM |
| `privateKeyPem` | string, required | The device private key, PEM. Held in memory only. |
| `serverCaPem` | string, required | The CA your load balancer's certificate chains to, PEM |
| `reconnect` | boolean, optional | `false` switches the profile's `[reconnect]` off: the client ends at the first end of session |

Each string must be non-empty and at most 1 048 576 characters. `startClient` throws synchronously with `error.code` `INVALID_CONFIG` (a bad option or a refused profile; the message names the key, never its value) or `CREDENTIAL_ERROR` (PEM that is not a usable certificate, key and CA, or a key that is not the certificate's).

### 6.2 The profile

The profile is the TOML document `tunnel-exit-node` reads. Unknown keys are refused.

```toml
device_id = "33333333-3333-4333-8333-333333333333"   # required. The device's UUID in the relay's catalog (the [device] id it was
                                                     # provisioned or added with); the certificate's SAN names the same UUID.
relay_url = "wss://app.example.com/tunnel/v1/tunnel/control"   # required. wss:// only, must end in /control,
                                                               # prefix included; no query, fragment or credentials.

# Required by the format and NOT read by the addon: the PEM strings are used instead.
# Any three distinct placeholder paths will do.
client_cert = "unused-device-cert.pem"
private_key = "unused-device-key.pem"
server_ca = "unused-server-ca.pem"

[connection]
device_auth = "key-proof"            # required behind a TLS terminator. The default, "mtls", cannot work there.
# proxy = "http://proxy.corp:3128"   # optional HTTP CONNECT proxy (section 6.7)

# One table per service this device serves, named by the service's UUID in the catalog
# (the [service] id it was provisioned or added with).
[exports."44444444-4444-4444-8444-444444444444"]
type = "echo"
device_canary = "my-device"

# Optional; defaults shown.
# [reconnect]
# enabled = true
# initial_delay_ms = 1000            # 100..=300000
# max_delay_ms = 60000               # initial_delay_ms..=300000
# max_attempts = 0                   # 0 = no limit

# [rotation]
# interval_seconds = 300
# handshake_timeout_seconds = 10
# overlap_seconds = 30

# [limits]
# max_streams = 64                   # 1..=64
# max_queue_frames = 128             # 1..=1024
# max_queue_bytes = 8388608          # 262144..=8388608 with the default HTTP window
# http_window_kib = 128              # see the separate larger-window settings
# grant_timeout_ms = 5000            # 1..=5000
# operation_timeout_ms = 30000       # 1..=300000
```

- **The three path lines are required and never read.** The profile parser refuses a document without a client certificate, private key and server CA path (`client certificate path is required`, ...), because it is the `tunnel-exit-node` executable's format. `startClient` pins the PEM strings you pass before anything else, and the client then reads no credential file (read from `crates/client-napi/src/lib.rs` and `crates/tunnel-exit-node/src/credentials.rs`). The same three paths may be written as a `[credentials]` table (`client_certificate`, `client_key`, `server_ca`) instead; both forms are accepted.
- **`device_id` and the `[exports.<uuid>]` names come from the catalog**, not from the client: they are the identifiers the device and its service were given in `catalog.toml` or in the `add-device` and `add-service` records. Your enrolment flow has to hand them to the application together with the certificate.
- The host name in `relay_url` must be one of the relay's `[embedded].relay_hostnames`, and the path must be `<path_prefix>/v1/tunnel/control`.
- If `[exports]` is omitted the profile gets one export named `echo`, which matches no catalog service UUID; always write the table.
- Other export types (`http-forward` with an `mcp` or `acp` table, `fs`) take the same tables the `tunnel-exit-node` executable takes; [mcp.md](mcp.md), [acp.md](acp.md) and [filesystem-api.md](filesystem-api.md) own them, and the example catalog files in `examples/` show the matching export table in their comments. Filesystem exports are refused on Windows. **Computer-control (CUA) exports are never enabled through the addon.**
- The profile's `[supervisor]` table has no effect: the addon runs without the status socket and without a profile lock, so **run one client per device identity** (section 6.6).

For bulk HTTP forwarding, read the [larger window settings](http-forwarding.md#larger-http-windows)
before increasing the exit queue. A larger grant requires support at
both ends and a separate memory budget per session.

### 6.3 PEM credentials and where they come from

A device needs its private key, its certificate chain and the CA bundle for the load balancer. **The only trust roots used to verify the relay are the ones in `serverCaPem`.** Include the relevant root even when a public CA signed the load balancer certificate. The device CA and the load balancer CA may be different. Your application authenticates the device owner and obtains certificates from an external issuer.

1. **Generate a key and certificate signing request (CSR) on the device.** In a trusted utility process use `const { privateKeyPem, csrPem } = require('@agentuplink/client-napi').createDeviceCsr(deviceId)`. The addon returns a new ML-DSA-65 key and CSR in memory. Send only `csrPem` to your issuer. Store the pending key under a new entry in the OS credential store and keep the current pair available until the new connection succeeds. The separate Unix CLI uses `tunnel-exit-node credentials create --config client.toml --csr-out device.csr` for first enrolment.
2. **Sign the CSR with your ML-DSA-65 device CA.** The certificate must be X.509 v3 and carry `extendedKeyUsage = clientAuth` and `subjectAltName = URI:urn:agent-tunnel:device:<device UUID>`. [operator.md section 2.1](operator.md#21-device-credentials) shows a complete `openssl` rehearsal.
3. **Register the device in the catalog** so the relay will admit it, from a host that has the relay configuration:

   ```sh
   tunnel-relay add-device  --config relay.toml --records device.toml    # names the owner user and the certificate file
   tunnel-relay add-service --config relay.toml --records service.toml
   tunnel-relay set-grant   --config relay.toml --records grant.toml
   ```

   These take effect on the next connection with no restart ([operator.md section 2.5](operator.md#25-day-2-catalog-changes-more-users-and-devices-grants-revocation)). There is no HTTP API for them: your enrolment service runs the commands. Keep the `credential=` identifier `add-device` prints; `revoke-credential` needs it and no command lists credentials.
4. **Hand the certificate back to the device** and pass the three PEM strings to `startClient` from the main process over the message port.

To remove a device: `tunnel-relay revoke-device --config relay.toml --tenant <tenant UUID> --device <device UUID>`. A revoked device's client ends with a terminal `CREDENTIAL_ERROR`; how quickly a session that is already live is closed was not measured for this guide.

- **Credentials stay in memory.** The private key is held in one native buffer that is wiped when the client no longer needs it. The JavaScript string you passed is not wiped (V8 owns it): drop your references, and do not log the `start` message.

#### Renew the same device before expiry

1. Generate a **new key** with `createDeviceCsr(deviceId)` and have the issuer sign its CSR for the same device. Keep the pending pair together. The replacement must already be valid, extend the old expiry and chain to the running relay's device CA. Only one overlap is allowed at a time.
2. On the Node server, authorize the operation against your own account and device records. Read the tenant, owner, device and previous credential UUIDs from those trusted records. Pick a new credential UUID and a UTC overlap deadline in the future, within 24 hours and no later than the old expiry. Allow enough time for delivery and an orderly restart. Persist the identifiers and the **public** certificate before dispatch so another process can reconcile a lost response.

   ```js
   const { randomUUID } = require('node:crypto')
   const update = {
     tenantId, ownerUserId, deviceId, previousCredentialId,
     credentialId: randomUUID(), certificatePem, overlapUntil,
   }
   await savePendingRegistration(update) // your durable operator record
   const receipt = await relay.addDeviceCredential(update)
   ```

   This is a trusted operator call on the existing `EmbeddedRelay` instance. Never mount the method directly as a public endpoint. It uses that instance's startup CA and Redis namespace. One atomic catalog change registers the new key and shortens the previous credential's lifetime. It preserves the device's service IDs and grants. The receipt contains `credentialId`, `spkiSha256`, `expiresAt` and `overlapUntil`. Keep the new ID for the next renewal.

3. Deliver the public certificate to the device. In Electron's main process, use the [sample controller](../examples/electron-app/client-host.js) to call `await host.replaceCredentials({ profileToml, certificatePem, privateKeyPem, serverCaPem })`. Keep `profileToml` identical to the running profile. To change profiles, stop the host and start the new configuration explicitly. Stop submitting work first. The running utility process uses `client.preflightCredentials` to check the candidate in memory. A failed or timed-out check leaves the active worker intact. On success the old worker drains and exits before the next starts. Wait for a **new `ready` event** before marking the new pair current. The returned promise covers worker startup, and relay admission happens afterwards. Retire the old material when the transition is confirmed. `reconnectNow()` only shortens backoff for the current pair.
4. In TypeScript, narrow a caught error with `EmbeddedRelay.isDeviceCredentialError(error)`. On `CREDENTIAL_OUTCOME_UNKNOWN` or a host crash, use the saved update with `await relay.isDeviceCredentialActive(update)`. A `true` result confirms the current tenant, owner, device, ID and key. A negative result means that combination is not currently active. A rejected lookup gives no answer. Resolve the registration with the operator before another write. Never replay a write or a user operation whose outcome is unknown. A `CREDENTIAL_CONFLICT` can mean stale ownership, an unusable predecessor, a duplicate key or an overlap already in progress.

Treat the overlap as a delivery window. New registrations with the old key fail at the catalog deadline. A live session closes when the owner next checks its credential. The normal maintenance interval is 500 ms, with at most 64 sessions checked per tick. Stop the old worker deliberately before the deadline. A certificate change cannot undo an operation already admitted.

Each relay accepts up to four credential reads and writes combined. Schedule fairly across tenants in the trusted host and back off on `CREDENTIAL_BUSY`. Calling `shutdown()` closes admission and waits for outstanding credential replies. Keep the saved ID until you have recorded the result. Count all registrations in your device inventory, including expired and revoked credentials. The default catalog limit is 1,024 per device. Plan [re-enrolment](operator.md#21-device-credentials) before reaching it.

If the old key was lost, compromised, revoked or has already expired, use the [operator's revocation and replacement procedure](operator.md#21-device-credentials).

#### Renew a standalone Unix CLI through the same Node server

Run the following steps under the account that owns the profile. Keep the CLI and Electron from connecting simultaneously as the same device. Behind the Node TLS terminator, set `device_auth = "key-proof"` in `[connection]` and point the profile at real credential files. The CLI reads those files. Its supervisor keeps using the current key during renewal.

1. Start [two-stage renewal](runtime.md#credential-renewal) with `tunnel-exit-node credentials renew --config client.toml --csr-out successor.csr`. Keep the pending key on the device. Send the CSR to the same external issuer as the current certificate.
2. Have the trusted Node operator call `relay.addDeviceCredential` and reconcile an uncertain result as above. An operator with the relay configuration can alternatively use `tunnel-relay add-credential`. Confirm registration before delivering the issued public certificate.
3. Stop submitting work and complete the swap with `tunnel-exit-node credentials renew --config client.toml --certificate successor.pem`. Have the service manager restart `connect` once, within the overlap. For a manually supervised process, run `tunnel-exit-node disconnect --config client.toml`, wait for the old process to exit, then run `tunnel-exit-node connect --config client.toml`.
4. Wait for a fresh ready session and verify an existing grant. If the response to an earlier write was lost, check its outcome before retrying.

The application renews its own user login as described in [consumer authentication](#36-consumer-authentication). Keep browser refresh tokens out of the CLI, its profile and its environment.

### 6.4 Events

`onEvent` receives one object per supervisor event: identifiers, phases, counters and codes only.

| `type` | Fields | Meaning |
|---|---|---|
| `ready` | `sessionId`, `epoch`, `generation`, `failurePolicy` | The first session is established |
| `status` | `phase`, `sessionId`, `epoch`, `generation`, `connectionId`, `candidateGeneration`, `rotationId`, `streams` | A rate-limited session snapshot; the first to be dropped under pressure |
| `disconnected` | `attempt`, `sessions`, `sessionId`, `readyMs`, `code`, `message` | A session or attempt ended; `code` says why |
| `backoff` | `attempt`, `sessions`, `code`, `message`, `delayMs` | Waiting before the next attempt |
| `reconnecting` | `attempt`, `sessions` | An attempt is starting |
| `reconnected` | `attempt`, `sessions`, `sessionId` | A later session is established |
| `children_unreaped` | `unreaped`, `boundMs` | Child processes of an export were still running after the 5 s reap wait |
| `renewal_recovered` | `recovery` | From the credential-renewal path of the CLI; not expected with in-memory credentials |
| `ipc_unavailable` | `code`, `message` | From the status-socket path of the CLI; not expected, the addon runs without it |
| `stopped` | `failurePolicy`, `request` | The last event of an ordered stop |

- **The callback must not throw.** If it does, or returns a promise that rejects, the client keeps running and the error is emitted as a process warning (`name` `ClientEventHandlerWarning`, `code` `CLIENT_EVENT_HANDLER_THREW`).
- **The event queue is bounded** at `EVENT_QUEUE_CAPACITY` (128, exported by the package). While the JavaScript thread is busy, events past the bound are dropped: `status` events first, then the oldest. The final `stopped` event is never dropped. `status().events_dropped` counts the drops.
- Every event has been passed to `onEvent` before `wait()` or the promise of `stop()` settles, and none is passed afterwards.
- Show `backoff` events' `code` to the user or your telemetry. `RELAY_UNTRUSTED` and `TLS_VERSION_UNSUPPORTED` usually mean the network the device is on (a captive portal, an intercepting proxy), not the device.

### 6.5 `status`, `stop`, `abort`, `wait`, `reconnectNow`

| Method | Behaviour |
|---|---|
| `status()` | The current snapshot as a JSON **string**, or `null` before the first one exists. Fields include `state` (`starting`, `connecting`, `ready`, `backoff`, `stopping`), `sessions`, `attempt`, `retry_delay_ms`, `last_error_code`, `certificate_expires_at_unix`, `session`, `exports`, `socket_receive_timeouts` and `events_dropped`. After the end it is the last snapshot. |
| `stop()` | Asks for an ordered stop. Idempotent: every call returns the same promise, which resolves when the client has ended and never rejects. |
| `wait()` | Resolves when the client stopped because `stop()` was called, in any phase. **Rejects** with an error whose `code` is the terminal cause when something else ended it. Read `code`; do not parse the message. |
| `abort()` | Stops without waiting for what an ordered stop waits for: a connect attempt in flight or a live session's drain is abandoned, `wait()` rejects `CANCELLED`, and there is no `stopped` event. Valid after `stop()`, to give up on a stop that takes too long. If the client was only waiting to reconnect it behaves as `stop()`. See E1-65 in section 10. |
| `reconnectNow()` | If the client is waiting to reconnect (`state` is `backoff`), ends the wait and starts the next attempt at once. In any other state it does nothing and is not remembered. |

The order for a clean end is `stop()`, then `await wait()`, then `process.exit()`. A `Client` is single-use: once ended, its methods do nothing and `startClient` starts another. Keep the returned object: garbage-collecting it does not stop the client, and without it nothing but the process ending can.

Terminal causes `wait()` rejects with:

| `code` | Meaning for the application |
|---|---|
| `CREDENTIAL_ERROR` | The relay refused the key proof or the certificate on its merits, or the device is revoked or unknown. Enrol again; do not restart with the same credentials. |
| `OWNER_BUSY` | Another client still held this device identity 60 s after this one started (section 6.6). |
| `INVALID_CONFIG`, `CONFIG_ERROR` | The profile is refused, an export cannot be set up, or the proxy demands authentication. |
| `PROTOCOL_ERROR` | The relay and this client share no protocol version. Update one of them. |
| `TRANSPORT_ERROR`, `SESSION_CLOSED`, `DEADLINE_EXCEEDED`, `AUTHORIZATION_STALE`, `RESOURCE_EXHAUSTED`, `RELAY_UNTRUSTED`, `TLS_VERSION_UNSUPPORTED` | Retried while reconnect is on. Terminal only with `reconnect: false` or after the profile's `max_attempts`. |
| `CANCELLED` | `abort()` abandoned something, or an ordered stop's drain did not finish within its bound (handshake timeout plus overlap, 40 s by default). |
| `SUPERVISOR_FAILED` | An internal failure. |

Treat any other string as terminal too. The table of which conditions are retried and which end the client is in [embedding.md](embedding.md#client-electron).

### 6.6 Single-instance lock, quitting, power events

- **Take `app.requestSingleInstanceLock()` before starting the client, and quit if it is refused.** A second application instance would start a second client for the same device identity, which the relay refuses `OWNER_BUSY` for as long as the first holds the device. The lock is per user-data directory.
- A relaunch right after a crash or a forced quit meets its **own previous session**: the relay keeps a dead session's ownership for up to about 30 s. The client therefore retries `OWNER_BUSY` for its first 60 s (you see `backoff` events with that code) and only then ends with a terminal `OWNER_BUSY`.
- **Handle `before-quit`.** Quitting the application ends the utility process with it, and the relay then sees the device vanish instead of leave. Call `event.preventDefault()`, send the stop through your one guard, quit when the utility process has exited, and bound the wait (the repository's test fixture waits 5 s, then kills the utility process).
- **Call `reconnectNow()` on `powerMonitor`'s `resume` event and when the network returns.** The reconnect wait is timed by a monotonic clock that, on macOS, does not advance while the machine sleeps, so after a wake most of a long wait would still be ahead. A session that was live when the machine slept needs no call: the client ends a socket on which nothing has arrived for 25 s and reconnects. The `resume` event actually firing, and a real sleep, are not exercised by this repository's gates (task row E1-56).
- Main-process control channels: make every write to a closed stream non-throwing and install `process.on('uncaughtException')` in the main process, or an exception there leaves Electron sitting in its modal error dialog ([embedding.md](embedding.md#electron-utilityprocess-smoke) describes the two defects this repository hit).

### 6.7 Proxy

```toml
[connection]
device_auth = "key-proof"
proxy = "http://proxy.corp:3128"
```

The client sends `CONNECT` to the proxy and runs TLS to your server inside the tunnel, so the proxy sees only the host name and port. The value must be `http://host:port` and nothing else. **No proxy authentication is supported and no environment variable is read** (`HTTPS_PROXY` is ignored, and so are the system and Electron proxy settings): a proxy that answers `407` ends the client with a terminal `INVALID_CONFIG`. If your application discovers the proxy at run time (for example with Electron's `session.resolveProxy`), write it into the profile text before `startClient`.

## 7. Packaging and signing the Electron application

**None of the configuration in this section is exercised by this repository's CI** (task row E1-56). The repository's packaged gate builds its own `app.asar` and unpacks `*.node` files without electron-builder or Electron Forge, unsigned beyond ad-hoc linker signatures. Treat the snippets as starting points and run the checks at the end of each subsection.

### 7.1 Unpack the native files

A native library must be a real file on disk. Unpack from the asar archive:

- the addon: `node_modules/@agentuplink/client-napi/prebuilds/**` (every `.node` file);
- `tunnel-deadman`, **only if** your profile has exports that start child processes (an MCP stdio server, an ACP agent). It is a small executable that ends those children if the application dies. It is **not in the npm package**: take it from the release archive for the platform (section 3.1) and ship it in your application. It works on Unix only: the Windows archive carries `tunnel-deadman.exe`, but the guard reports the platform unsupported there and arms nothing (read from `crates/tunnel-deadman/src/lib.rs`). Set `TUNNEL_DEADMAN_BIN` in the utility process's environment to the unpacked path (`path.join(process.resourcesPath, 'app.asar.unpacked', ...)`) before starting the client, because the default search looks beside the running executable. This path is not exercised by any gate (E1-56).

Nothing needs to be rebuilt for Electron: the addon is Node-API, and the package has no `binding.gyp` and no install script, so `@electron/rebuild` has nothing to do.

electron-builder (`package.json` `build` or `electron-builder.yml`):

```yaml
asarUnpack:
  - "**/node_modules/@agentuplink/client-napi/prebuilds/**"
  - "**/tunnel-deadman"            # only if you ship it
npmRebuild: false                  # nothing to rebuild
```

Electron Forge (`forge.config.js`):

```js
module.exports = {
  packagerConfig: {
    asar: { unpack: '**/{*.node,tunnel-deadman}' },
  },
  // or: plugins: [{ name: '@electron-forge/plugin-auto-unpack-natives', config: {} }]
}
```

If you bundle the utility process's script with webpack, Vite or esbuild, mark `@agentuplink/client-napi` as **external** so it stays in `node_modules`: its loader resolves the binary relative to its own `index.js`, and a bundled copy of `index.js` would look in the wrong directory.

You may delete the `prebuilds/<platform>-<arch>` directories of platforms you do not ship to reduce size. The loader only ever opens the one for the running platform.

**Check that the unpacking worked.** Left inside the archive the addon still loads, because Electron extracts a temporary copy, so "it works" proves nothing. In the utility process, after `require`:

```js
const mapped = process.report.getReport().sharedObjects.find((p) => /client-napi\.node$/i.test(p))
// Must be under .../app.asar.unpacked/node_modules/@agentuplink/client-napi/
```

The repository's packaged gate makes this check with the library beside `index.js`; the same check with the `prebuilds/` layout under electron-builder or Forge is yours to run.

### 7.2 macOS: signing, hardened runtime, notarisation

- **Sign the addon with the application's own Developer ID (the same Team ID as the application)**, before the bundle is sealed, with the hardened runtime and a secure timestamp. Under the hardened runtime, library validation refuses a library whose Team ID differs from the process that maps it. electron-builder and `@electron/osx-sign` sign Mach-O files they find under `app.asar.unpacked`; verify that they did:

  ```sh
  codesign -dv --verbose=4 "MyApp.app/Contents/Resources/app.asar.unpacked/node_modules/@agentuplink/client-napi/prebuilds/darwin-arm64/client-napi.node"
  # expect: TeamIdentifier=<your team>, flags=...runtime..., a Timestamp line
  codesign --verify --deep --strict --verbose=2 MyApp.app
  spctl -a -t exec -vv MyApp.app
  ```

  Sign `tunnel-deadman` the same way if you ship it.
- **Entitlements.** The addon needs none of its own. Electron needs `com.apple.security.cs.allow-jit`. **Do not add `com.apple.security.cs.disable-library-validation`** for the addon: with the addon signed by your Team ID it is unnecessary, and it turns off the check that makes signing the addon worth doing. What was actually tried in this repository, by hand, is only an **ad-hoc** signature with the hardened runtime: there Electron itself does not start without `disable-library-validation` (an ad-hoc signature has no Team ID), and with `allow-jit` plus `disable-library-validation` the packaged cases pass. That shows the hardened runtime does not stop the utility process or the addon; it does not show a Developer ID build, which nobody here has run.
- **Notarisation.** Notarise the application as usual (`notarytool`, or the packager's notarise step). Every Mach-O in the bundle must be signed with the hardened runtime and a timestamp, the unpacked `.node` files included; an unsigned prebuild for the other macOS architecture left in the bundle will fail notarisation, so sign it or remove it. Not exercised here.
- The published prebuilds are not stripped with Xcode's `strip` (see "mis-aligned LINKEDIT" in section 9). For a locally built macOS archive, export `CARGO_PROFILE_RELEASE_STRIP=none` before `cargo build` (the command in section 2), then pack the unmodified Mach-O with `scripts/napi-pack.cjs`. Do not strip it in a post-build or packaging step; `scripts/napi-install.cjs` can install the resulting archive and verify its layout, but cannot repair a stripped library.

### 7.3 Windows: Authenticode

Sign `client-napi.node` with your Authenticode certificate, like every other executable file in the installer. A `.node` file is a DLL:

```powershell
signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /a path\to\client-napi.node
signtool verify /pa /v path\to\client-napi.node
```

electron-builder signs `.exe` and `.dll` files by default; whether your version signs `.node` files without being told is for you to verify with `signtool verify` on the installed file (electron-builder's `signExts` option adds extensions). Windows does not check the signature when a process loads an unsigned DLL unless a policy (WDAC, AppLocker) says so, so an unsigned addon works on an unmanaged machine and fails on a managed one. Not exercised here: no Authenticode signature is made by this repository.

### 7.4 Universal macOS builds

The one package contains both `prebuilds/darwin-arm64/client-napi.node` and `prebuilds/darwin-x64/client-napi.node`, each a single-architecture Mach-O, and the loader picks by `process.arch` at run time. So a universal application does **not** need a universal (`lipo`'d) addon: both files simply ship, and each slice of the application loads its own.

The difficulty is the merge tool. `@electron/universal` (used by electron-builder's `universal` target and by Forge) compares the x64 and arm64 application builds; a Mach-O file that is identical in both and is not a universal binary is, as far as we understand that tool, an error unless it matches the `x64ArchFiles` pattern. Both prebuild files are present and identical in both builds. **Untested here**; the two approaches we would try, in order:

1. Tell the merge to leave them alone:

   ```yaml
   mac:
     target: [{ target: dmg, arch: universal }]
     x64ArchFiles: "**/node_modules/@agentuplink/client-napi/prebuilds/**"
   ```

   (Forge: `osxUniversal: { x64ArchFiles: '...' }`.) Despite its name the option accepts both single-architecture files.
2. If the merge still refuses, make one universal file and put it where the loader looks first, then remove the two prebuild directories, in an `afterPack`-style hook that runs **before signing**:

   ```sh
   lipo -create prebuilds/darwin-arm64/client-napi.node prebuilds/darwin-x64/client-napi.node \
        -output client-napi.node        # beside the package's index.js
   ```

   The loader's first candidate is `client-napi.node` beside `index.js`, and the version check still applies to it.

Either way, finish with the mapped-library check of section 7.1 under both architectures (`arch -x86_64` on Apple silicon) and `codesign --verify --deep --strict`.

## 8. Security model and checklist

What the relay trusts, and nothing else:

| Input | Trusted for |
|---|---|
| The device CA (`device_tls_client_ca`) | Which keys are devices. Every device socket carries a key proof: a signature over a relay-chosen nonce, the relay host name from configuration, the socket role, the protocol major and the attachment ticket. |
| The catalog in Redis | Which device, user, service and grant exist and are not revoked. Looked up on every connection and request; nothing is cached across them. |
| The local file or HTTPS JWKS sources (`oidc_jwks_path`) | Which key may sign consumer tokens. **Whoever holds the private half can act as any user in the catalog.** |
| The membership signer's public key and the peer CA | Which processes are relays of this deployment. Redis only distributes signed records; a key that merely appears in Redis is not trusted. |
| Its own configuration | The public host names (`relay_hostnames`) and the prefix. Never the `Host` header, never a forwarded certificate header. |

What the relay does **not** do, and your server therefore must:

- It does not authenticate your users. Anything you hand to `handleRequest` or `handleUpgrade` under the prefix with a valid consumer token is served as that token's user.
- It does not see client addresses and applies no per-source limit.
- The key proof is not bound to the TLS channel between the device and the load balancer. Whoever can read plaintext between the load balancer and Node can observe sessions (as under any TLS-terminating design); they cannot mint a proof.

Checklist:

- [ ] Every consumer path under the prefix passes your own authentication **before** `handleRequest` or `handleUpgrade`; only the two device socket paths, `/livez`, `/readyz` and the well-known metadata path skip it.
- [ ] The caller's `Authorization` header and cookies are **removed** and replaced by the minted token, through the handlers' options (section 3.4). Never forward a user's own credential to the relay.
- [ ] Minted tokens live about 60 s, carry only the scopes that user may use, and use a `sub` you map from your own user record, never from request input; explicitly reauthenticate and reopen long-lived work before expiry, and never replay an ambiguous mutation automatically.
- [ ] The token-signing private key, peer keys, checkpoint client keys and the Redis URL (it may hold a password) are in your secret store, mode `0600`, **never in the repository or the image**. The membership signing key and all CA keys are not on any Node host at all.
- [ ] The load balancer or your server limits connections per source address on the tunnel paths.
- [ ] Only the well-known metadata path is handed to the relay outside the prefix. No other root path.
- [ ] `relay.metrics()` is served on a loopback or private listener or behind operator authentication, never by the public server; `relay.reloadPeerKeys()` is reachable only from an operator's trigger.
- [ ] Every header your load balancer adds that you list in `drop_request_headers` is one the relay and devices do not need; nothing a caller could use to assert an identity is forwarded to a device.
- [ ] The UDP peer port and the authority's HTTPS port are reachable only from the instances' private network.
- [ ] `relay_hostnames` lists exactly the public names devices dial.
- [ ] On devices: the private key lives in the OS credential store and reaches the utility process only over the message port; nothing logs the `start` message; `serverCaPem` is pinned to the CA you intend.
- [ ] A revocation path exists and has been tried: `tunnel-relay revoke-device`, and `revoke-grant` for one user's access.
- [ ] Redis runs with TLS, authentication, `appendfsync always` and `noeviction`, and its clock is disciplined like the relays'.

## 9. Troubleshooting

Relay side:

| Symptom | Cause | Action |
|---|---|---|
| `require()` throws, `code` `UNSUPPORTED_PLATFORM` | No prebuilt binary for this platform and architecture, or Linux with musl (Alpine) | Use a supported platform (section 1). For the relay on Windows there is none. |
| `require()` throws, `code` `ADDON_VERSION_MISMATCH` | A stale `<name>.node` beside `index.js`, or mixed package files | Remove the stray file; reinstall the package. |
| `dlopen` fails on macOS mentioning "mis-aligned LINKEDIT" | The library was stripped with Xcode's `strip` (a locally built addon with a strip profile, or a post-processing step of your packager) | Use the published prebuild unmodified; for a local build export `CARGO_PROFILE_RELEASE_STRIP=none` before `cargo build`, then pack without post-processing. |
| `start` rejects, `code` `CONFIG_ERROR`: `relay configuration <path>: ...` | The file cannot be read. Relative paths resolve from the working directory. | Use absolute paths. |
| `start` rejects, `code` `CONFIG_ERROR`, with a message naming a key (`[embedded] requires [cluster]`, `[embedded] opens no public listener: remove ...`, `cluster mode requires a fresh process boot_id ...`, `embedded.relay_hostnames must list ...`, `[embedded] opens no listener: remove metrics_bind ...`) | Configuration refused | `tunnel-relay check-serve-config --config relay.toml` gives the same verdict without starting anything. |
| `start` rejects, `code` `CATALOG_UNAVAILABLE`: `Redis catalog connection failed; stage=... class=...` | Redis unreachable or refusing. `class=unbound`: the namespace was never activated. `class=unprovisioned`: activated, no catalog. `class=run_changed`: Redis restarted. `tls_certificate`, `auth`, `dns`, `timeout` say what they mean. | [operator.md section 2.4](operator.md#24-redis-credentials) lists every stage and class. For a cluster, a Redis restart is recovered with the recovery procedure ([recovery-cli.md](recovery-cli.md)). |
| `start` rejects, `code` `MEMBERSHIP_NOT_READY`: `cluster membership bootstrap did not reach ready: readiness=... reason=... category=...` | Can happen after a restart until the authority's next round (20 s). Persisting: read `category`. `authority`/`checkpoint`: the authority is unreachable, refuses this client certificate, or has no confirmed round. `membership`: this node or its key is not in the approved inventory, or its record expired. `persistence`: the state file is missing or unreadable. `catalog`: Redis. | Retry (section 3.4). If it persists beyond a minute, fix the named category. |
| `start` rejects: `cluster membership contains no approved peer keys` | The inventory approves no usable key | Fix the inventory's key windows; approve a new revision. |
| `start` rejects: `relay departure marker could not be cleared before startup (...)` | Redis did not acknowledge a startup write in three attempts | Check Redis; restart. |
| `start` rejects, `code` `START_FAILED`: `the cluster peer listener could not bind its UDP socket ([cluster].peer_bind): Address already in use` | Another socket holds the peer port now: the previous process of this node has not exited, or the port lies in the ephemeral range and the system gave it to another socket while the relay was down | One live process per `node_id`; a peer port below the ephemeral range (section 4.1). |
| A plain request gets `503` `CONNECTION_LIMIT` | More than `2 × listener_max_connections` requests and not-yet-upgraded sockets at once | Retry after `Retry-After`. Check for consumers holding responses open (your server's timeouts); raise `listener_max_connections`. |
| `503` `RELAY_STOPPED` | The relay is shutting down or stopped itself | During a deploy: expected. Otherwise read `relay.stopped` and the `error` log; exit and restart the process. |
| `503` `CLUSTER_UNREADY` (`not_dispatched`), `relay.ready()` `false` | A required peer is unreachable and not yet excused, membership is stale, or the clock is off | Section 4.5; check UDP reachability between instances, the authority, NTP. |
| `relay.ready()` `false` and staying so, device sessions ended, one error log line with `phase="node_fenced"`, `tunnel_relay_node_fenced 1` | Another process was started with this instance's `node_id` while this one ran | Section 4.3. The newer process is serving; shut one of them down and fix whatever started two. This one serves again by itself once the other has stopped (about 5 s) or died (about 67 s). |
| `503` `PEER_UNAVAILABLE` | The device's owning instance just stopped or was killed | Retry; the device reconnects by itself and is owned by another instance (section 4.5). |
| `400` `BAD_REQUEST` or `431` from the addon | The request target, method or a header is not representable, or more than 100 headers | Fix the client or the middleware that rewrote the request. |
| `502` `relay unavailable` | The relay failed before answering | Read the relay log; if `relay.stopped` resolved, restart. |
| `401` on a consumer request you authenticated, or a bare `401` from the host | The minted token is refused: `iss`/`aud` do not equal the configuration, no `kid` or an unknown one, expired (`exp` is strict; check the clock), or not `RS256`; or the host did not issue an RFC 9728 bearer challenge | Compare the token with section 3.6 and return `WWW-Authenticate: Bearer` (with the matching `resource_metadata` URL for http-forward). The relay logs the stage; the consumer is not told which token check failed. |
| `403` or `404` on a consumer request | The token lacks the route's scope, the user has no grant on the service, or the service's type or http-forward profile is not served | Check `scope`, `set-grant`, and `[http_forward] profiles`. |
| `400` `HTTP_INVALID_HEAD` on an MCP or ACP route, with a `header` field | The http-forward profile refuses a header it does not list, such as one your load balancer added (`x-forwarded-for`, `x-request-id`) or a browser's `origin` | The built-in drop list covers the common proxy headers; for another, write `[embedded].drop_request_headers` with the built-in names plus the one named (section 3.9). `origin` cannot be dropped: browsers cannot call these routes. |
| `501` `HTTP_UNSUPPORTED_FEATURE` on an ACP route | ACP admits HTTP/2 only, and the request reached Node over HTTP/1.1 | Serve ACP from a `node:http2` server the balancer reaches over HTTP/2 (section 3.9). |
| The relay answers a `POST` as if the body were empty | A body parser ran before `handleRequest` | Mount the relay before body parsers (section 3.5). |
| A tunnel request is paused or its body is decoded, then stalls (or gets `400` raw-body refusal) | Async host authentication paused the input, or `setEncoding()`/object-mode middleware changed the byte stream | Hand over the untouched request or socket after authentication; the bridge resumes paused inputs and owns bounded backpressure, but decoded and non-`Buffer` inputs are intentionally refused and drained (section 3.4). |
| Filesystem discovery says `online`, but the upgrade gets `503 BACKEND_UNAVAILABLE` before `101` | The owner may have changed or the private peer stream could not be admitted | Check peer readiness, UDP connectivity and version agreement. Retry discovery and admission after recovery. A lost response after dispatch leaves the write outcome uncertain. |
| `404` for every tunnel path under Express | The relay does not see the prefix: `originalUrl` was rewritten, or the path you mounted at differs from `path_prefix` | Route on `relay.pathPrefix`; leave `originalUrl` alone. |
| `handleRequest` or `handleUpgrade` throws a `TypeError`, `code` `INVALID_OPTIONS` | The options argument has an unknown key, a header name that is not a token, or a value that is not a string or has a line break | The message names the key, never the value. |
| `tunnel-relay activate-first-incarnation`: `catalog conflict: namespace is not empty; first activation requires an empty namespace`; or `provision-catalog`: `catalog conflict: namespace holds records other than its active incarnation` | The authority has already published membership records into the namespace (or the namespace was used before) | Activate and provision before the authority's first `serve` (section 3.2). On a namespace you can discard, start again with a new `redis_namespace`. |
| `tunnel-authority check-config`: `authority state lock is missing, inaccessible or a symlink` | `initialize-membership` has not run yet | Run it first (section 3.2). |
| `relay.metrics()` rejects | Another scrape is running, the relay did not answer within 2 s, or it is stopping | Answer the scraper `503`; it retries. |
| Devices reconnect about every 10 to 60 s | The load balancer's idle timeout is 10 s or less, or it buffers or does not pass WebSocket upgrades | Section 5.1. |
| No logs at all | `initLogging()` was not called, or `RUST_LOG` filters them | Section 3.8. |
| Process warning `RELAY_DELIVERY_THREW` | Writing the relay's bytes to your response or socket threw | That exchange was ended; the relay keeps running. Look at what wraps `res` or the socket. |

Client side (the `code` of `backoff` and `disconnected` events, or of `wait()`'s rejection):

| Symptom | Cause | Action |
|---|---|---|
| `startClient` throws `INVALID_CONFIG` | An option of the wrong type, an unknown key, or a refused profile (`relay_url must be the explicit control endpoint ending in /control`, `server CA path is required`, ...) | The message names the key. The three credential path lines must be present even though they are not read (section 6.2). |
| `startClient` throws `CREDENTIAL_ERROR` | PEM without a certificate or key, a key that is not the certificate's, or an empty CA | Fix the PEM you pass. |
| Backoff with `RELAY_UNTRUSTED` | The endpoint's certificate does not validate against `serverCaPem`: wrong CA, wrong host name, a captive portal or an intercepting proxy | Check `serverCaPem` against the load balancer's chain; otherwise it is the network. Retried at the maximum delay. |
| Backoff with `TLS_VERSION_UNSUPPORTED` | The TLS terminator negotiated less than TLS 1.3 | Enable TLS 1.3 on the load balancer. |
| Terminal `CREDENTIAL_ERROR` | The relay refused the proof on its merits (the host in `relay_url` is not in `relay_hostnames`, the certificate does not chain to the device CA or lacks the device SAN, the device named is not the certificate's), or the device is unknown or revoked in the catalog, or the certificate is expired on the device's own clock | Check `relay_hostnames`, the certificate, `add-device`. The relay's log line `device session refused` names the refusal. |
| Backoff with `OWNER_BUSY`, terminal after 60 s | Another client holds this device identity: a second application instance, the same credentials on two machines, or the previous process's session (up to about 30 s) | Single-instance lock; one identity per installation. |
| Backoff with `TRANSPORT_ERROR` after `429 SOCKET_LIMIT` | The relay's 32 pending-proof slots or its device sockets are all in use | The client retries; limit connections per source at the load balancer. |
| Backoff with `TRANSPORT_ERROR`, sessions lasting seconds | The load balancer idle timeout, a `404` or `401` at the upgrade because your server did not route the device socket paths to `handleUpgrade`, or `503 CLUSTER_UNREADY` | Sections 3.4 and 5.1. |
| Terminal `INVALID_CONFIG` mentioning the proxy | The proxy answered `407` | Proxy authentication is not supported (section 6.7). |
| Terminal `PROTOCOL_ERROR` | No common protocol version | Align the two package versions. |
| `status().socket_receive_timeouts` grows | Sockets went silent for 25 s: sleep, a changed network, a NAT that forgot the flow | Expected after sleep; otherwise check the network path. |
| The utility process never exits | `process.exit()` missing after `wait()` | Section 6.1. |
| The application hangs in a dialog on quit | An uncaught exception in the main process | Section 6.6. |
| macOS: the addon is refused with a Team ID or library-validation message | The `.node` file is unsigned or signed with another identity | Section 7.2. |

## 10. Known limits

Open task rows in [tasks.md](tasks.md) an integrator can meet, and gaps this guide found. Row identifiers are given so each can be followed there.

Platforms and packaging:

- **No Windows relay (M6-C83, closed as a decision).** The relay is not built, tested or shipped for Windows and refuses to start there. Run your Node server's relay on Linux or macOS.
- **The host manages enrolment.** `client-napi` can generate a fresh key and CSR in memory with `createDeviceCsr`. The host protects the key and obtains the signed certificate from an external issuer. Windows applications must manage their own storage because the file-based CLI credential commands require Unix permissions (section 6.3).
- **`tunnel-deadman` is not in the npm package and works on Unix only** (section 7.1). On Windows, child processes an export started are not ended by a guard if the application dies.
- **No musl, no `win32-arm64`.** Alpine-based images cannot load either addon.
- **A signed or notarised Electron application is not exercised (E1-56).** Not covered by any gate: signing with a real Team ID with library validation on, notarisation, Authenticode, the unpacked `tunnel-deadman` and `TUNNEL_DEADMAN_BIN`, a bundle produced by `@electron/packager` or electron-builder, an installer or update, the asar-integrity fuse, a real sleep and `powerMonitor` resume, and reconnect, rotation and a terminal credential error under Electron (those three are covered under plain Node).
- **One relay per process.** Two real relays in one process are not tested, and `initLogging` is process-global.
- **The addon does not perform automatic device-certificate renewal (M6-C56).** Use an external replacement or re-enrolment flow before expiry, with overlap and revocation planned as described in [PEM credentials and where they come from](#63-pem-credentials-and-where-they-come-from).
- **One tenant.** A second tenant, and changing or deactivating a user or a service, are not supported by the catalog commands ([operator.md section 2.5](operator.md#25-day-2-catalog-changes-more-users-and-devices-grants-revocation)).
- **At most 32 distinct `node_id`s per namespace, ever (M6-C236), so autoscaling cannot mint identities.** A `node_id` is a slot: removing a node does not free it and there is no cleanup command. A platform that gives every new instance a new name (an autoscaling group, a container id, a pod name from a Deployment) uses the slots up and then cannot add an instance. Size the deployment as a fixed set of named slots (for example a StatefulSet's ordinals), each with its own state file, peer certificate and inventory entry, and scale within that set. Adding a slot is an inventory change with the authority stopped (section 4.4), not something a scaling event can do.
- **Command-line tools for Linux arm64 exist only in releases cut after task row E1-77's change, and need a newer glibc than the addon.** The relay addon has a `linux-arm64` prebuild; `tunnel-relay` and `tunnel-authority` for `aarch64-unknown-linux-gnu` are built and published by the release workflow from that change on, and no earlier release has them. They are built on Ubuntu 24.04 (glibc 2.39), like the Linux x86-64 archive, while the addon's floor is glibc 2.28; on an older system, or with an earlier release, build them from source (section 3.1).
- **A deployment's first tenant and catalog must be written before the authority first serves** (section 3.2); there is no command that adds a tenant later.
- **No rolling or mixed-version upgrade is supported in general** ([operator.md](operator.md#what-the-alpha-can-and-cannot-do-today); the service-management and upgrade row M6-C23 is open). A deploy that briefly runs two versions of the relay side by side is outside what has been verified.
- **The authority is a single process with no failover** ([authority.md](authority.md)). While it is down no relay can start, and running relays go unready when their records expire.

Embedded relay behaviour:

- **Header bytes outside ASCII on plain requests.** Header values cross between Node and the addon as JavaScript strings. A request header value with bytes `0x80` to `0xFF` reaches the relay re-encoded as UTF-8; a non-ASCII response header value is re-encoded on the way out, and one Node cannot write is answered `502`. Upgraded sockets carry the request head as received.
- **ACP needs HTTP/2 into Node** (section 3.9). The installed samples exercise initialisation over HTTP/2 and the `501` refusal on HTTP/1.1. Verify the rest of the exchange through your proxy.
- **Browsers are refused on http-forward routes.** A request with an `origin` header is answered `400 HTTP_INVALID_HEAD`, and `origin` cannot be put in `drop_request_headers`. MCP and ACP through the tunnel are for servers and non-browser clients.
- **MCP requires a header policy for your load balancer.** The Envoy gate checks the listed headers and an MCP exchange. Check the actual headers added by your proxy and tracing stack (section 3.9).
- **A peer-key rotation triggered with `relay.reloadPeerKeys()` on a real cluster is not tested** (section 4.6), and the configuration file is not re-read for it (M8-C48).
- **A request that races an ordered `shutdown()` can still leave another instance unready for a few seconds (E1-39, what the fix does not cover).** Since E1-39 a stopping relay answers its peers until its departure is announced, and the others stay ready across the stop (section 4.5). What remains: an instance that forwards a request to the stopped one just after its peer listener closed, from a route it looked up up to 5 s earlier, sees the dial fail and is unready until its next probe pass (at most 5 s), which excuses the stopped instance at once. This is read from the code, not constructed by any gate. If the departure cannot be written (Redis is away during the stop), `shutdown()` still completes within its bound and the others fall back to the rule for a killed instance in section 4.5. Nothing is admitted that should not be.
- **The graceful-departure announcement is a deliberate change still awaiting verification (E1-38), with accepted limits (E1-40):** two live processes sharing one `node_id` can race it; a relay handle garbage-collected with the event loop running, and a relay that stopped itself, announce by a path that is read, not tested; requests on already-accepted keep-alive connections are served until the relay's sessions close; and an embedded relay has no listener, so your server must stop accepting.
- **Readiness is a statement about now.** Since the E1-43 change `/readyz` and `relay.ready()` are never ready while the relay would refuse public work for want of cluster readiness (section 5.2), but a caller or balancer that checked a moment ago can still be refused: `503 CLUSTER_UNREADY`, `not_dispatched`. Retry. (The E1-43 row in tasks.md had not been updated to that change when this was written.)
- **Scheduled rotation can back up on a degraded relay (E1-42).** At most 8 scheduled data-socket rotations prepare at once. With several hundred sessions due and candidates failing, a session waits about n / 8 handshake windows before its rotation starts, so socket lifetime grows with the session count. Read, not measured under load.
- **A rotation candidate the load balancer itself answers `429` or `503` (E1-62, item 6).** The client redials a candidate refused before the upgrade on the premise that the relay refused it. An edge that answers so without reaching the relay leaves the ticket unspent, and the redial is right. An edge that answers `503` after the relay accepted the candidate (an upstream reset) makes the redial present a spent ticket: that rotation attempt is lost and ended by the relay at the handshake deadline, and the session survives. Accepted on that reasoning; no edge was tested for it.
- **A residual admission freeze at a rotation deadline (E1-62, item 4).** If the client's own handshake deadline passes before the relay's abort arrives, the session's admission freezes for the delivery time of that abort. Narrowed, not closed, and left as is by decision.
- **A rotation candidate refused or closed after the WebSocket upgrade (E1-41).** Such a candidate used to freeze the session until the candidate deadline; the client now reports the failure so the relay aborts promptly. Implemented, with only partial real-socket evidence (see E1-63).
- **No test runs a relay and a client built before and after the `rotate-candidate-failed-v1` feature against each other (E1-63, item 3).** Compatibility across that boundary rests on the negotiation tests with the feature absent on each side, and on one observation: a client built before the feature rotated normally against a relay built after it on the project's Fly deployment. Accepted: the npm packages' first version already has the feature on both sides.
- **`abort()` during a connect attempt could end as an ordered stop (E1-65).** Seen once in hosted CI: `wait()` resolved and a `stopped` event was delivered where `CANCELLED` is promised. A fix is in and the failure has not recurred in hosted CI since; the cause was derived from the code and never reproduced, so it is closed on non-recurrence, not on proof. `abort()` during a live session's drain through the addon has no test. Treat a resolved `wait()` after `abort()` as an ended client all the same.
- **Allow idle-timeout margin for deployment jitter.** The embedded gate saw `TRANSPORT_ERROR` before rotation at 106 seconds under heavy load and a similar disconnect at 86 seconds on macOS (E1-29). In the latter run Envoy reported `stream_idle_timeout` on both sockets. The client reconnected automatically. Three unchanged reruns passed. The cause of the silence remains open. Exercise your actual proxy with idle and active devices, including suspend and resume.
- **Reserve the peer port.** One restarted host failed with `Address already in use` on its peer port about 30 seconds after the port was freed (E1-49). See [the peer listener](#41-the-peer-listener) for the ephemeral port range.
- **Other open E1 rows concern this repository's test harness, not the addons:** E1-34 and E1-44 (intermittent failures of an ACP cluster scenario; the E1-34 cause is addressed and awaiting verification) and E1-59 (other gates' socket-count assumptions under candidate redials).

Catalog administration follows a separate path.

- **Provisioning and revocation use `tunnel-relay`.** Run those commands from a trusted host with the relay configuration and Redis access. For [same-device renewal](#renew-the-same-device-before-expiry), the Node relay exposes `addDeviceCredential` and `isDeviceCredentialActive` to the trusted host. Your application controls who may request that change.

## 11. Samples and publishing

The sample HTTP and WebSocket listener defaults to `127.0.0.1`. The optional ACP listener also defaults to loopback. Keep the demonstration login and any proxy in front of it local. To accept requests from a remote load balancer, supply your own `login` callback to `main` and set `RELAY_HTTP_HOST` and, for ACP, `ACP_HTTP2_HOST` to the intended private addresses.

- [`examples/node-server/README.md`](../examples/node-server/README.md): `server.js` (with `node:http` only; read this one) and `server-express.js` (the same server for Express 5), `relay.example.toml` with every field explained, and a README. Both servers retry the start on its code, swap credentials through the handlers' options, route on `relay.pathPrefix`, answer `/readyz` from `relay.ready()` and serve `relay.metrics()` on a loopback listener.
- [`examples/electron-app/README.md`](../examples/electron-app/README.md): `main.js` and `tunnel-worker.js`, a minimal Electron application running the client in a `utilityProcess`, with PEM credentials passed over the message port, an ordered stop on quit and the single-instance lock; `client.example.toml`.
- [`scripts/napi-samples-verify.sh`](../scripts/napi-samples-verify.sh) installs both tarballs into separate copies of the samples with `scripts/napi-install.cjs`; that installer records the vendor archives and runs a clean locked `npm ci --ignore-scripts` before the test wrappers exercise both entry points with synthetic logins and credential changes. `--relay-tarball PATH --client-tarball PATH` runs both servers as a cluster with the real authority and the Electron sample through both; `--client-only --client-tarball PATH` runs the Electron sample alone (the mode for Windows). Pass `--checksums SHA256SUMS` to verify a workflow artifact. [examples/README.md](../examples/README.md) lists what it asserts.
- `scripts/napi-pack.cjs` makes the tarballs (section 2); [npm-publishing.md](npm-publishing.md): the release tag form and the publish step.
- [embedding.md](embedding.md): the behavioural reference and the verification gates.

## 12. A first working setup on one machine

This rehearsal runs one instance on localhost with synthetic credentials.
The December 11, 2026 run used an earlier certificate profile on macOS.
The current procedure uses ML-DSA-65 for all four TLS roles. Use OpenSSL
3.5 or newer, Node 26, npm, Python 3, Docker, `redis-cli` and `curl` linked
to an OpenSSL with ML-DSA TLS support, and the four executables from
section 3.1. Check `curl -V` as it may use a different TLS library from your
`openssl` command. Keep the generated material on the test machine only.
The RS256 consumer token key has a separate purpose from TLS authentication.

```sh
umask 077                                  # the authority refuses files others can read
mkdir walkthrough && cd walkthrough
W=$(pwd -P)                                # a canonical path: the authority refuses symlinks (on macOS /tmp is one)
mkdir pki authority relay device
```

**1. Identifiers and certificates.**

```sh
TENANT=$(python3 -c 'import uuid; print(uuid.uuid4())');  USER_ID=$(python3 -c 'import uuid; print(uuid.uuid4())')
DEVICE=$(python3 -c 'import uuid; print(uuid.uuid4())');  SERVICE=$(python3 -c 'import uuid; print(uuid.uuid4())')
NS=walkthrough-$(openssl rand -hex 4)      # the Redis namespace of this rehearsal

cd pki
ca() {       # NAME
  openssl req -x509 -newkey ML-DSA-65 -nodes -days 30 \
    -subj "/CN=walkthrough $1" \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
    -keyout "$1-key.pem" -out "$1.pem"
}
leaf() {     # NAME CA EXTENSION...   writes NAME-key.pem and NAME-chain.pem
  name=$1; issuer=$2; shift 2
  openssl req -new -newkey ML-DSA-65 -nodes \
    -subj "/CN=$name" -keyout "$name-key.pem" -out "$name.csr"
  printf '%s\n' basicConstraints=CA:FALSE keyUsage=digitalSignature "$@" > "$name.ext"
  openssl x509 -req -in "$name.csr" -CA "$issuer.pem" -CAkey "$issuer-key.pem" \
    -CAcreateserial -days 30 -extfile "$name.ext" -out "$name.pem"
  cat "$name.pem" "$issuer.pem" > "$name-chain.pem"
}
ca server-ca       # signs the HTTPS certificates: Redis, the authority, your public endpoint
ca peer-ca         # signs each relay instance's peer certificate
ca device-ca       # signs device certificates
leaf redis     server-ca extendedKeyUsage=serverAuth subjectAltName=DNS:localhost
leaf authority server-ca extendedKeyUsage=serverAuth subjectAltName=DNS:localhost
leaf public    server-ca extendedKeyUsage=serverAuth subjectAltName=DNS:localhost
leaf relay-a   peer-ca   extendedKeyUsage=serverAuth,clientAuth \
  subjectAltName=URI:urn:agent-tunnel:peer:relay-a,DNS:localhost

# The consumer token key (RSA: the relay verifies RS256) and its JWKS.
openssl genrsa -out consumer-jwt-key.pem 2048
node -e "
const crypto = require('node:crypto'), fs = require('node:fs')
const jwk = crypto.createPublicKey(fs.readFileSync('consumer-jwt-key.pem')).export({ format: 'jwk' })
console.log(JSON.stringify({ keys: [{ kid: 'host-app-1', alg: 'RS256', ...jwk }] }))
" > consumer-jwks.json
cd ..
```

The peer certificate names its node in a URI SAN (`urn:agent-tunnel:peer:<node_id>`), carries the DNS name the inventory gives as `server_name`, and allows both server and client authentication; it is also used as the instance's checkpoint client certificate below.

**2. Redis over TLS, and the authority's account in it.** The relay and the authority accept `rediss://` only.

```sh
mkdir redis-tls && cp pki/redis-chain.pem redis-tls/chain.pem && cp pki/redis-key.pem redis-tls/key.pem
chmod 755 redis-tls && chmod 644 redis-tls/*.pem          # the container's redis user must read them
docker create --name walkthrough-redis -p 127.0.0.1:16390:6379 redis:8.4.0-alpine@sha256:4eec4565e45aa0b3966554c866bc73211e281b0b3d89fe9a33c982e6faca809d redis-server \
  --port 0 --tls-port 6379 --tls-protocols TLSv1.3 --tls-cert-file /tls/chain.pem --tls-key-file /tls/key.pem \
  --tls-auth-clients no --appendonly yes --appendfsync always
docker cp redis-tls/. walkthrough-redis:/tls && docker start walkthrough-redis
redis-cli --tls --cacert pki/server-ca.pem -h localhost -p 16390 ping      # PONG, after a few seconds

# A named user that can write only this namespace's membership records (authority.md).
PUBLISHER_PASSWORD=$(openssl rand -hex 16)
redis-cli --tls --cacert pki/server-ca.pem -h localhost -p 16390 \
  ACL SETUSER "$NS-publisher" reset on ">$PUBLISHER_PASSWORD" \
  "~tunnel-catalog:$NS:membership:operator:*" +ping +info +eval +hget +hlen +hset +expire
printf 'rediss://%s' "$NS-publisher:$PUBLISHER_PASSWORD@localhost:16390/0" > authority/redis-url
```

*What was run instead on 2026-12-11:* the machine already had a plaintext Redis for the repository's tests, so the container was not used for the full run. That Redis was put behind the repository's TLS forwarder (`python3 scripts/adapters-demo-tls-forward.py 16390 pki/redis-chain.pem pki/redis-key.pem 127.0.0.1 63790`), and everything from the `ping` on ran as written, against port 16390. The container commands above were run separately on the same day as far as the `PONG`. The relay's own Redis account here is the default user without a password; a real deployment gives the relay an account as well ([redis-tls.md](redis-tls.md), [operator.md section 2.4](operator.md#24-redis-credentials)).

**3. The authority's membership key.** The relay configuration names its public half, so it comes first.

```sh
A=$W/authority
tunnel-authority generate-key --purpose membership --key-id membership-1 \
  --private-key "$A/membership.der" --public-keys "$A/membership-public.json"
```

**4. Configure the relay, initialize local membership state and activate the namespace.**

```sh
R=$W/relay
cp pki/consumer-jwks.json pki/device-ca.pem pki/server-ca.pem pki/peer-ca.pem \
   pki/relay-a-chain.pem pki/relay-a-key.pem authority/membership-public.json "$R/"
cat > "$R/relay.toml" <<TOML
oidc_issuer = "https://app.example.com/"
oidc_audience = ["agent-tunnel"]
oidc_jwks_path = "$R/consumer-jwks.json"
redis_url = "rediss://localhost:16390/0"
redis_tls_root_ca_path = "$R/server-ca.pem"
redis_namespace = "$NS"
device_tls_client_ca = "$R/device-ca.pem"
node_id = "relay-a"
deployment_incarnation = "incarnation-1"

[cluster]
deployment_id = "walkthrough"
peer_bind = "127.0.0.1:17443"
peer_tls_cert_chain = "$R/relay-a-chain.pem"
peer_tls_private_key = "$R/relay-a-key.pem"
peer_tls_client_ca = "$R/peer-ca.pem"
membership_signer_trust_path = "$R/membership-public.json"
checkpoint_authority_endpoint = "https://localhost:8444/v1/checkpoint"
checkpoint_authority_trust_path = "$R/server-ca.pem"
checkpoint_authority_client_cert_chain = "$R/relay-a-chain.pem"
checkpoint_authority_client_private_key = "$R/relay-a-key.pem"
membership_version_state_path = "$R/membership-version-state.json"

[cluster.endpoint_policy]
allowed_hosts = ["127.0.0.1"]
allowed_server_names = ["localhost"]
allowed_ports = [17443]
require_private_ip = false

[embedded]
relay_hostnames = ["localhost"]
path_prefix = "/tunnel"
TOML
tunnel-relay check-serve-config --config "$R/relay.toml"
# Relay embedded configuration is valid: relay_hostnames=1 path_prefix=/tunnel drop_request_headers=10 cluster=configured ...
tunnel-relay initialize --config "$R/relay.toml"
# Initialized membership version state for deployment walkthrough node relay-a.
tunnel-relay activate-first-incarnation --config "$R/relay.toml"
# Activated deployment incarnation incarnation-1 as the first incarnation of namespace walkthrough-...
```

**5. Enrol the device and write the catalog.** The profile's three path lines name the files the Electron sample reads; `credentials create` writes the key to the second and `credentials import` writes the other two. (On Windows these two commands refuse; section 6.3.)

```sh
D=$W/device
cat > "$D/client.toml" <<TOML
device_id = "$DEVICE"
relay_url = "wss://localhost:8443/tunnel/v1/tunnel/control"
client_cert = "device-cert.pem"
private_key = "device-key.pem"
server_ca = "relay-ca.pem"

[connection]
device_auth = "key-proof"

[exports.$SERVICE]
type = "echo"
device_canary = "hello-from-the-device:"
TOML
tunnel-exit-node credentials create --config "$D/client.toml" --csr-out device.csr
# The device CA signs the request. The certificate names the device.
printf '%s\n' basicConstraints=CA:FALSE keyUsage=digitalSignature extendedKeyUsage=clientAuth \
  "subjectAltName=URI:urn:agent-tunnel:device:$DEVICE" > pki/device.ext
openssl x509 -req -in "$D/device.csr" -CA pki/device-ca.pem -CAkey pki/device-ca-key.pem \
  -CAcreateserial -days 30 -extfile pki/device.ext -out "$D/issued.pem"
tunnel-exit-node credentials import --config "$D/client.toml" --certificate issued.pem --server-ca "$W/pki/server-ca.pem"
# Imported 1 client certificate(s) and 1 server CA certificate(s).

cat > relay/catalog.toml <<TOML
[tenant]
id = "$TENANT"
display_name = "Walkthrough tenant"

[user]
id = "$USER_ID"
display_name = "Alice"
oidc_subject = "alice"
role = "member"

[device]
id = "$DEVICE"
display_name = "Walkthrough device"
certificate = "$D/device-cert.pem"

[service]
id = "$SERVICE"
type = "echo"
display_name = "Echo"
operations = ["echo:invoke"]

[grant]
operations = ["echo:invoke"]
TOML
tunnel-relay provision-catalog --config relay/relay.toml --records relay/catalog.toml
# Provisioned namespace walkthrough-... tenant=... user=... device=... credential=... service=... service_type=echo ... grant_operations=echo:invoke.
```

**6. The authority.** Its files must be mode `0600` in a `0700` directory (the `umask` above), named by canonical absolute paths.

```sh
cp pki/server-ca.pem pki/authority-chain.pem pki/authority-key.pem pki/peer-ca.pem "$A/"
cat > "$A/authority.toml" <<TOML
schema_version = 1
bind = "127.0.0.1:8444"
state_path = "$A/authority-state.json"
signing_key_path = "$A/membership.der"
redis_url_path = "$A/redis-url"
redis_ca_path = "$A/server-ca.pem"
tls_cert_chain = "$A/authority-chain.pem"
tls_private_key = "$A/authority-key.pem"
tls_client_ca = "$A/peer-ca.pem"

[endpoint_policy]
allowed_hosts = ["127.0.0.1"]
allowed_server_names = ["localhost"]
allowed_ports = [17443]
TOML
# The inventory: the one instance, its peer address, and the SHA-256 of its peer
# certificate's public key (also approved as its checkpoint client).
SPKI=$(openssl x509 -in pki/relay-a.pem -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256 -r | cut -d' ' -f1)
PUBLISHER_KEY=$(node -p "require('$A/membership-public.json').keys[0].public_key")
NOT_BEFORE=$(date -u -v-1M +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d '1 minute ago' +%Y-%m-%dT%H:%M:%SZ)
EXPIRES=$(date -u -v+29d +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d '29 days' +%Y-%m-%dT%H:%M:%SZ)
cat > "$A/inventory.json" <<JSON
{
  "schema_version": 1,
  "deployment_id": "walkthrough",
  "redis_namespace": "$NS",
  "deployment_incarnation": "incarnation-1",
  "revision": 1,
  "publisher_key_id": "membership-1",
  "publisher_public_key": "$PUBLISHER_KEY",
  "nodes": [
    {
      "node_id": "relay-a",
      "peer_endpoint": "127.0.0.1:17443",
      "server_name": "localhost",
      "keys": [
        { "key_id": "relay-a-1", "spki_sha256": "$SPKI",
          "not_before": "$NOT_BEFORE", "expires_at": "$EXPIRES", "revoked": false }
      ],
      "checkpoint_client_spkis": ["$SPKI"]
    }
  ]
}
JSON
# The run id of the Redis process the authority may publish to: 40 characters.
RUN_ID=$(redis-cli --tls --cacert pki/server-ca.pem -h localhost -p 16390 INFO server | tr -d '\r' | sed -n 's/^run_id://p')
tunnel-authority initialize-membership --config "$A/authority.toml" \
  --inventory "$A/inventory.json" --expected-redis-run-id "$RUN_ID"
tunnel-authority check-config --config "$A/authority.toml"
tunnel-authority serve --config "$A/authority.toml"        # leave it running; use another terminal from here
# authority_started: readiness=pending_publication
# authority_publication_confirmed
```

In a real deployment the run id is one you verified independently, not one read with the credentials being approved ([authority.md](authority.md)).

**7. Check membership publication.** Wait for `authority_publication_confirmed`. In the next terminal use the same `W`, `TENANT`, `DEVICE` and `SERVICE` values. The instance keeps the local state created in step 4 across restarts.

**8. The sample server**, from the tarball, and something that stands for your load balancer: the sample has no TLS, and a device dials `wss://`.

```sh
mkdir "$W/app" && cd "$W/app"
cp /path/to/agentuplink/examples/node-server/server.js \
   /path/to/agentuplink/examples/node-server/server-express.js \
   /path/to/agentuplink/examples/node-server/host.js \
   /path/to/agentuplink/examples/node-server/consumer-auth.js \
   /path/to/agentuplink/examples/node-server/package.json \
   /path/to/agentuplink/examples/node-server/package-lock.json .
node /path/to/agentuplink/scripts/napi-install.cjs --project . \
  --relay-tarball /path/to/agentuplink-relay-napi-0.1.0.tgz \
  --checksums /path/to/SHA256SUMS
RELAY_CONFIG="$W/relay/relay.toml" \
CONSUMER_JWT_KEY="$W/pki/consumer-jwt-key.pem" CONSUMER_JWT_KID=host-app-1 \
CONSUMER_JWT_ISSUER=https://app.example.com/ CONSUMER_JWT_AUDIENCE=agent-tunnel \
DEMO_USERS="{\"alice\":{\"sub\":\"alice\",\"tenant_id\":\"$TENANT\",\"scope\":\"echo:invoke\"}}" \
RELAY_LOGS=1 node server.js
# {"at":"...","event":"listening","port":3000,"metrics_port":9464}
# {"at":"...","event":"relay_ready","path_prefix":"/tunnel"}
```

In a third terminal, a TLS terminator on 8443 in front of port 3000, and the first checks:

```sh
cd "$W" && cat > terminator.js <<'JS'
const fs = require('node:fs'), net = require('node:net'), tls = require('node:tls')
tls.createServer({ cert: fs.readFileSync('pki/public-chain.pem'), key: fs.readFileSync('pki/public-key.pem') }, (socket) => {
  const upstream = net.connect(3000, '127.0.0.1')
  socket.pipe(upstream).pipe(socket)
  for (const end of [socket, upstream]) end.on('error', () => { socket.destroy(); upstream.destroy() })
}).listen(8443, '127.0.0.1')
JS
node terminator.js &
curl -s --cacert pki/server-ca.pem https://localhost:8443/readyz       # ready
curl -s localhost:9464/metrics | grep '^tunnel_relay_ready'            # tunnel_relay_ready 1
curl -s -o /dev/null -w '%{http_code}\n' localhost:3000/metrics       # 404: not on the public listener
```

**9. The sample Electron application**, with the device directory of step 5 as its configuration directory. It opens no window and logs one JSON line per event.

```sh
mkdir "$W/desktop" && cd "$W/desktop"
cp /path/to/agentuplink/examples/electron-app/main.js \
   /path/to/agentuplink/examples/electron-app/tunnel-worker.js \
   /path/to/agentuplink/examples/electron-app/client-host.js \
   /path/to/agentuplink/examples/electron-app/client-diagnostics.js \
   /path/to/agentuplink/examples/electron-app/package.json \
   /path/to/agentuplink/examples/electron-app/package-lock.json .
node /path/to/agentuplink/scripts/napi-install.cjs --project . \
  --client-tarball /path/to/agentuplink-client-napi-0.1.0.tgz \
  --checksums /path/to/SHA256SUMS
node node_modules/electron/install.js        # downloads Electron (about 130 MB) unless cached
AGENTUPLINK_CONFIG_DIR="$W/device" npm start
# {"at":"...","type":"ready","sessionId":"...","epoch":1,"generation":1,...}
# {"at":"...","type":"status","phase":"active",...}
```

**10. Ask the device something through your server**, as the sample's logged-in user, and without the login:

```sh
curl -s --cacert "$W/pki/server-ca.pem" -H 'x-demo-user: alice' --data hello \
  "https://localhost:8443/tunnel/v1/devices/$DEVICE/services/$SERVICE/echo"
# hello-from-the-device:hello
curl -s -o /dev/null -w '%{http_code}\n' --cacert "$W/pki/server-ca.pem" --data hello \
  "https://localhost:8443/tunnel/v1/devices/$DEVICE/services/$SERVICE/echo"
# 401
```

**11. Stop in order.** `npx electron . --quit` in `$W/desktop` (the application logs `stopped`, `client_ended` with `"ok":true`, and exits 0); Ctrl-C or `SIGTERM` to the server (it logs `stopping`, then `stopped` with `"relay":"shutdown"`); then the terminator and the authority; `docker rm -f walkthrough-redis`.

What this rehearsal did not cover: a second instance (the samples gate runs three), a real load balancer, MCP or ACP services, a restart that meets `MEMBERSHIP_NOT_READY`, an inventory change, a packaged or signed application, Linux, and Windows.
