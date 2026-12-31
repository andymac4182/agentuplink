# Operator-configured Redis TLS

The relay can use an operator-installed Redis trust bundle and optional client
certificate for the authoritative catalog. The material stays in files and is
loaded at `serve` startup through `tunnel_relay::redis_connection::connect_profile`.
Store the paths in TOML and keep the private material in the files.

The default profile below is a standalone Redis primary. For Redis Cluster or
cluster-mode-enabled Valkey, use the explicit `[redis_cluster]` partition
profile in [redis-cluster.md](redis-cluster.md). It still requires verified
TLS and database 0.

A self-hosted catalog can use a dedicated CA and a relay client identity.

```toml
redis_url = "rediss://redis.example.test:6379/0"
redis_tls_root_ca_path = "/etc/agent-tunnel/redis/ca-chain.pem"
redis_tls_client_cert_path = "/etc/agent-tunnel/redis/relay-client-chain.pem"
redis_tls_client_key_path = "/etc/agent-tunnel/redis/relay-client-key.pem"
```

When the three certificate paths are omitted, the client uses its normal
server trust roots and sends no client certificate. A root CA path may be supplied by itself to replace the default trust
roots. The client certificate and private key paths must be supplied together;
their pair enables Redis mTLS. Supplying any Redis TLS material selects the
verified `rediss://` profile and rejects `redis://` and the redis-rs
`#insecure` URL fragment before a connection is attempted.

Each PEM file is bounded to 1 MiB and must be a regular file with no symlink in
its path. On Unix, the client private-key file must be owner-only with mode
`0600`, matching the existing credential and persisted-state handling. The
loader reads the bytes into bounded catalog TLS options and never includes
paths, URLs, PEM data, or backend error details in `Debug` or user-facing
errors.

## Pick the TLS policy for this connection

The tunnel and the catalog have separate TLS sessions. For the self-hosted
AWS demo, [the issuer](../deploy/aws/prepare.py) generates a separate
ML-DSA-65 CA and ML-DSA-65 server and client identities. Its private
[OpenSSL build](../deploy/aws/build-openssl.sh) restricts the Redis listener
to TLS 1.3, `X25519MLKEM768` and `mldsa65`. This policy applies only to the
dedicated demo Redis service. No system library is replaced.

Verify a new configuration on a disposable database with the same library
and a native Redis linked to `libssl.so.3`. Run these commands in a subshell
from the root of a Linux checkout after the [demo setup](../deploy/aws/README.md).
The verifier creates its own credentials and selects a free loopback port.
It checks a successful authenticated PING and requires refusal of a classical
key exchange and a client without a certificate.

```sh
(
  tls=/opt/agentuplink/runtime/openssl-3.5.10
  export PATH="$tls/bin:$PATH" LD_LIBRARY_PATH="$tls/lib"
  python3 -I -B deploy/aws/verify-redis-tls.py
)
```

## Amazon ElastiCache for Valkey

For the standalone profile, use a node-based replication group with cluster mode disabled and in-transit
encryption required. Use the primary endpoint's DNS name on database 0, a
password-authenticated ACL user and the standard CA roots. Reader,
`clustercfg` and Serverless endpoints do not fit the single-writer model.
AWS [documents the current TLS limits](https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/in-transit-encryption.html)
for hybrid key exchange and mutual TLS. Do not attach the demo's Redis client
certificate or its private CA to that connection. IAM token refresh and
transparent failover are outside this profile. For a cluster-mode configuration
endpoint, follow the [partition requirements](redis-cluster.md) and verify
the managed service's topology commands and certificate names before use.

Put the complete `rediss://` URL, with percent-encoded credentials, in a
regular owner-only file managed by the deployment. A final newline is allowed.
Set exactly one of `redis_url_path` and `redis_url`. Never log the secret URL.

```toml
redis_url_path = "/run/agentuplink/redis.url"
redis_namespace = "production"
```

Require no eviction. A new Redis run ID fences admission. Follow
[recovery and restart checks](operator.md#4-service-installation-upgrade-backup-and-recovery) before resuming traffic.
The relay's catalog ACL needs both `EVAL` and
[`EVALSHA`](https://valkey.io/commands/evalsha/) in addition to the
commands used inside the scripts. Check existing custom ACLs before
upgrading. Amazon lists both in its
[ElastiCache command reference](https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/SupportedCommands.html).
Keep the operator's separate membership writer on its own permissions.

The relay uses script identifiers for nine fixed reads. Four resolve
the caller, list devices, check a grant or read an owner. Five combine
related checks using the same catalog records.

* A local HTTP proxy can resolve a caller and read its pinned device
  and service grant in one command. Redis derives the tenant from current
  memberships before reading the service. A service cannot disambiguate
  a caller with multiple active memberships.
* For a local group it can resolve that same caller and list devices
  in one command. If the whole listing contains one or two standard group
  registrations it also checks permission and current ownership for each.
  A larger or unfamiliar listing returns in full for separate checks.
  The relay still reserves exactly one ready member and rechecks that
  member's service and grant before opening a stream.
* For an HTTP service UUID the relay reads the indexed visible device
  and the requested grant together. It still checks the tenant, device,
  service type, capabilities, permission and deadline. Looking up a label
  retains the full ambiguity check before fetching the chosen grant.
* For each member of a local exit group, the script checks the operation
  before it reads current ownership. A denial reveals no presence. The
  relay rechecks the grant in Rust. The signed peer lookup used by a
  cluster stays separate. Selection never authorizes dispatch by itself.
* A tunnel challenge evaluates the grant, owner and device credential
  in **one atomic operation**.
  It uses the tenant from the authenticated principal, the service and exit
  from the stream, and the credential fingerprint from the tunnel session.

These checks run on authorization connections so session maintenance and
lease renewals keep their own queues.

The relay needs a readable answer to the combined check before it can
resolve the service type. A valid grant for a different type still
returns `SERVICE_NOT_FOUND` on the HTTP route. An unreadable grant
or a failed Redis command can instead return `AUTHORIZATION_UNAVAILABLE`
before the type check. Neither outcome dispatches a request. When several
records are malformed, the first reported error can depend on which
part of the combined read failed.

The server evaluates current state on every call. No authorization result
is cached. A [script cache miss](https://redis.io/docs/latest/develop/programmability/eval-intro/)
(`NOSCRIPT`) sends the same source once with `EVAL` on the same
connection, with the same run fence and remaining deadline. This needs
no `SCRIPT LOAD` or `SCRIPT FLUSH` permission. A denied command or
timeout fails the read. Writes keep their existing execution rules.

The selected-device lookup requires `SISMEMBER` on the tenant's device
and service indices and `HMGET` for catalog fields inside the Lua script. Test the chosen
engine, ACL and parameter group before production. Run a direct request and
a group request, revoke one grant, then confirm the revoked member receives
no new calls.
[Local Valkey tests](../scripts/test-valkey-tls.py) cover a named ACL user,
CA verification, durable catalog writes, revocation and restart with a
disposable container. A live managed endpoint is a separate acceptance step.

## Rust API

Resolve `redis_url_path` through `ServeConfig::redis_endpoint` so deployments
using a secret file and inline URLs follow the same validation rules.

```rust
let endpoint = config.redis_endpoint()?;
let redis_tls = RedisTlsMaterialPaths {
    root_ca_path: config.redis_tls_root_ca_path.clone(),
    client_cert_path: config.redis_tls_client_cert_path.clone(),
    client_key_path: config.redis_tls_client_key_path.clone(),
};
let catalog = tunnel_relay::redis_connection::connect_profile(
    &endpoint,
    &config.redis_namespace,
    &config.deployment_incarnation,
    &redis_tls,
    config.redis_cluster.as_ref(),
)
.await?;
```

With no cluster setting this uses the standalone connection path. With a
partition it discovers the primary for the selected slot, verifies its TLS
identity and checks the partition's active authority before returning.
