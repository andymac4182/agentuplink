# T3 Connect server

[T3 Code](https://github.com/pingdotgg/t3code) can be used from other devices
through T3 Connect: a server that knows which machines belong to an account,
gives each a public name and hands out short-lived credentials for them.
`t3-connect-server` is that server on Agent Uplink. A machine running T3 Code,
called a host below, is reached through an Agent Uplink tunnel instead of a
Cloudflare one, and its state is in your Redis.

It was written against T3 Code `fa1b6d7f`, whose contract is
`packages/contracts/src/relay.ts` and whose own server is `infra/relay`.

- [What works](#what-works)
- [Set it up](#set-it-up)
- [Design](#design)
- [Not supported](#not-supported)
- [How it is tested](#how-it-is-tested)

## What works

T3 Code needs no change on the host. The host reads the server's address from
its environment, and `T3CODE_CLOUDFLARED_PATH` names the program it runs as its
connector. `t3-connect-connector` takes the arguments and prints the lines that
T3 Code expects of `cloudflared`.

| T3 Code part | Can it use this server? |
| --- | --- |
| Host (`t3 serve`, the background service) | Yes, with environment variables on a released build. |
| Web app | Yes, in your own build. The address and the Clerk key are fixed when it is built, so app.t3.codes cannot be pointed elsewhere. |
| Desktop app | Yes, in your own build, for the same reason. |
| Mobile app (`apps/mobile`) | Yes, in your own build. Push notifications and Live Activities do not arrive. |
| Newer mobile app (`apps/mobile-nitro`) | Only after editing `src/cloud/config.ts`, where T3's address and Clerk key are written in the source. |

Sign-in is Clerk's in every T3 Code app, so you need a Clerk application of
your own. The server itself accepts any OpenID issuer with RS256 keys.

## Set it up

You need:

- a Linux or macOS machine with a public address and TCP port 443;
- Redis 7 or later, with persistence;
- a name for the server, `connect.example.com` here, and a wildcard name for
  the tunnels, `*.tunnels.example.com` here, both resolving to the machine;
- a certificate for both names, from any public CA. A wildcard needs a DNS
  challenge;
- a [Clerk](https://clerk.com) application.

### 1. Clerk

T3 Code's `docs/operations/02_connect-setup.md` has the details of each step.

1. Create a JWT template named `t3-relay` with the claims
   `{ "aud": "t3-code-relay" }`.
2. Create a public OAuth application for the command line, with the redirect
   URI `http://127.0.0.1:34338/callback`, the scopes `openid`, `profile`,
   `email` and `offline_access`, and the device authorization grant. Have it
   issue JWT access tokens. If it issues opaque ones, set
   `clerk_secret_key_file` below.
3. Note the publishable key, the OAuth client ID and the Frontend API URL.

### 2. The server

Build it with `cargo build --release --locked -p t3-connect-server`, and write
`/etc/t3-connect/server.toml`:

```toml
relay_url = "https://connect.example.com"
tunnel_domain = "tunnels.example.com"
state_dir = "/var/lib/t3-connect"
# max_tunnels_per_user = 16

[listen]
address = "0.0.0.0:443"
tls_cert_chain = "/etc/t3-connect/fullchain.pem"
tls_private_key = "/etc/t3-connect/privkey.pem"

[redis]
url = "redis://127.0.0.1:6379/"     # or T3_CONNECT_REDIS_URL
# root_ca, client_cert and client_key are for rediss://

[identity]
issuer = "https://clerk.example.com" # Clerk's Frontend API URL
oauth_client_ids = ["the OAuth client ID"]
# clerk_secret_key_file = "/etc/t3-connect/clerk-secret"

[[identity.user]]
subject = "user_..."                 # Clerk's user ID
emails = ["you@example.com"]         # optional; see "Approving a machine"
```

Only the users listed here can use the server. Taking one off the list and
restarting the server also cuts off that user's machines. When someone else signs in, the
log names the user ID it refused, which is also how to find your own.
`allow_any_user = true` accepts everyone your Clerk application signs in.

```sh
t3-connect-server init --config /etc/t3-connect/server.toml   # once
t3-connect-server serve --config /etc/t3-connect/server.toml
```

`init` writes the server's keys to `state_dir`. Back that directory up and let
nobody else read it: with a new mint key every machine must be linked again.

Renewed certificate files are picked up within an hour. Behind a TLS
terminator, leave out both `tls_` settings, listen on an address only the
terminator can reach, and set `client_ip_header` to the header it puts the
client's address in. The terminator must pass WebSockets through and keep the
`Host` header.

### 3. A host

Build the connector for the host's platform with
`cargo build --release --locked -p t3-connect-connector`, copy it there, and
give T3 Code these variables:

```sh
export T3CODE_RELAY_URL=https://connect.example.com
export T3CODE_CLERK_PUBLISHABLE_KEY=pk_live_...
export T3CODE_CLERK_CLI_OAUTH_CLIENT_ID=...
export T3CODE_CLOUDFLARED_PATH=/usr/local/bin/t3-connect-connector
# For a certificate of a private CA: NODE_EXTRA_CA_CERTS

t3 connect link --headless
t3 serve
```

They must be set for every later start as well. The background service reads
them from `~/.t3/service.env`, one `KEY=VALUE` a line and without `export`.
`T3CODE_HOSTED_APP_URL` is the address of your own web build, which
sign-in without `--headless` opens.

A machine linked to T3's own server must run `t3 connect unlink` before the
variables change, because the new server cannot end that link.

### 4. An app

In a T3 Code checkout, put the same values in `.env` before you build the web,
desktop or mobile app:

```dotenv
T3CODE_RELAY_URL=https://connect.example.com
T3CODE_CLERK_PUBLISHABLE_KEY=pk_live_...
T3CODE_CLERK_JWT_TEMPLATE=t3-relay
T3CODE_CLERK_CLI_OAUTH_CLIENT_ID=...
```

Clerk accepts sign-ins only from the origins its application allows, so add the
address you serve the web build from.

### Approving a machine

A machine without a browser or an account can ask a user, by address, to add
it, and the user approves it in their app. The server must know which addresses
are whose: list them under `emails`, or set `clerk_secret_key_file` and it asks
Clerk for the user's verified ones.

### When Redis restarts

The server keeps running through a restart of Redis only with
`restart_continuity_seconds = 10` under `[redis]`, which needs `appendonly yes`
and `appendfsync always`. Otherwise, or when both were down, it refuses to use
a Redis that restarted, because one restored from an older copy could bring a
revoked tunnel back. If Redis kept its data, run
`t3-connect-server accept-redis-restart --config ...` once and start the server
again.

## Design

```text
 app ── sign-in, list, connect ──► t3-connect-server ──► Redis
  │                                 │  API
  └── https://t3-<key>.<domain> ──► │  edge ─► embedded relay ◄── WebSocket ── t3-connect-connector
                                    │                                               │ loopback
                                                                                  T3 Code
```

One listener has three jobs. The host name decides: the server's own name is
the API and the connectors' socket, and a name under `tunnel_domain` is a
tunnel.

### Crates

| Crate | What it has |
| --- | --- |
| `t3-connect-core` | The contract without I/O: wire types, error bodies, signed tokens, DPoP, and the rules for host requests and agent activity. |
| `t3-connect-store` | The Redis model. |
| `t3-connect-tunnel` | What the server and the connector must agree on: the connector token, enrolment, the forwarding profile and the byte stream. |
| `t3-connect-connector` | The program a host runs in place of `cloudflared`. |
| `t3-connect-server` | The API, the edge, the embedded relay and the program. |

### Flows

- **Link.** A signed-in client gets a challenge, a JWT of five minutes that
  names the account and the capabilities it asked for. The host signs it with
  its Ed25519 key. The server checks both, records the environment and answers
  with an endpoint, a credential for the host and a connector token.
- **Tunnel.** The connector sends its token to the server and gets a device
  certificate for this session, then opens an Agent Uplink session.
- **Connect.** A client exchanges its Clerk session for a 30-minute token bound
  to its own P-256 key (DPoP). For a connect, the server sends the host a signed
  request through the tunnel. The host answers with a one-time credential for
  that key, signed with the key it linked with. The client spends it at the
  host's public name. The server never holds a credential that works by itself.
- **Status.** The same signed exchange, asking only whether the host is there.
- **Unlink.** The account's record goes first, which stops the name at once.
  The tunnel's device is then revoked; a revocation that fails is kept and
  retried every minute.
- **Release and recovery.** A host that stops releases its tunnel, which
  revokes its connector token. When it comes back it proves its key and gets
  the same name with a new token.
- **Webhooks.** A host can ask to have webhooks held while it is offline. They
  wait for up to a day, 100 for each webhook, and one that the host has no room
  for keeps its place.

### The data path

The edge looks a name up in Redis, opens one Agent Uplink stream per connection
to the host and speaks HTTP/1.1 inside it, so WebSockets, streaming responses
and uploads pass through unchanged. Connections are reused as a reverse proxy
would. A name whose host is away answers 530, and one whose T3 Code does not
answer 502, as T3 Code expects of Cloudflare.

The edge sets `x-forwarded-for`, `x-forwarded-proto`, `x-forwarded-host` and
`cf-ray` and removes any the client sent. T3 Code treats a request from
loopback without them as local, which none of these is.

### Shares

The relay carries 512 streams for everyone, and anyone who knows a tunnel's
name can open one, because T3 Code signs users in behind it. So every open
request counts against several shares, and one over any of them gets 503:

| Share | Streams |
| --- | --- |
| All clients | 384 |
| One account's hosts | 128 |
| One host, of the 64 it takes | 48 |
| One client, an IPv4 address or an IPv6 /64 | 96 |
| One client at one host | 32 |

What is left over is for the server's own requests to hosts, so a host that is
busy still counts as online. A client also gets 256 connections. A socket that
says it is a connector and has not proved a key counts against its network's
share when a connector has enrolled from there, and against one small share for
all other networks when none has.

The provider kind stays `cloudflare_tunnel`. The contract has others, but T3
Code's host and apps refuse them.

### Redis

Keys start with `{t3-connect:<namespace>}:` and name accounts, environments and
addresses by digest. What must change together is one JSON document: an account
with its environments and tunnels, an environment identity, or the requests to
one address. A change is computed in Rust and written by one script only if
every document it was computed from is unchanged; otherwise it is computed
again. Replay guards, rate limits, activity and held webhooks have their own
keys, all with an expiry.

The relay's catalog is beside it, under `<namespace>-tunnels`: one tenant, one
user per account that owns its devices, and one more, the edge, which is the
only consumer.

### Identity and keys

- **Users** come from the issuer's RS256 keys. Session tokens need the audience
  `t3-code-relay`. OAuth access tokens count only from the listed clients, and
  cannot be exchanged for DPoP tokens.
- **Mint key**: one Ed25519 key signs everything a host or client checks. The
  contract lets a server publish manifests that move hosts to a new key. This
  one publishes an empty list, so the key cannot be rotated yet.
- **Connector secrets** are derived from a server secret and the tunnel's ID.
  Redis holds nothing that opens a tunnel.
- **Device certificates** come from the server's own ML-DSA-65 authority, one
  for each session.

### DPoP and replay

A proof must be for this method and address, at most five minutes old, signed
by the key in the token's `cnf.jkt`, and carry the token's hash. Its key and
`jti` are written to Redis with an expiry past the proof's own, so a second use
is refused by any process. Link proofs, host requests, activity and recovery
proofs are single-use in the same way.

## Not supported

These answer 501 with `not_supported`, or do what the table says. Each has a
row in [the task tracker](tasks.md).

| Part | What happens |
| --- | --- |
| Push notifications, Live Activities | Devices register and activity is kept and shown in the app, but nothing is sent to Apple or Google. That needs T3's app signing keys, or yours in your own build. |
| T3 Chat link | 501. It is a private agreement between T3's services. |
| Mobile telemetry, Clerk's account-deletion webhook | 501. Unlink a deleted user's machines first. |
| Mint key rotation | No manifests. |
| More than one server process | One process only. The API keeps nothing in memory, but the embedded relay is not clustered. |
| Location of a host request | Always unknown; there is no location database. |

Limits to know:

- a WebSocket or other stream closes after 24 hours, and T3 Code reconnects;
- the numbers under [Shares](#shares), and at most 64 tunnels for an account;
- clients reach the edge over HTTP/1.1.

## How it is tested

`crates/t3-connect-server/tests/deployment.rs` runs the server, a connector and
a stand-in host over real sockets:

```sh
export TUNNEL_CATALOG_REDIS_URL=redis://127.0.0.1:6379/
cargo test --locked -p t3-connect-store -p t3-connect-server -- --ignored
```

`scripts/t3-connect/verify.mjs` runs an unmodified T3 Code checkout against the
server. It needs the Node version T3 Code pins, its dependencies, and
`openssl`:

```sh
(cd ../t3code && pnpm install --frozen-lockfile)
cargo build --locked -p t3-connect-server -p t3-connect-connector
node scripts/t3-connect/verify.mjs ../t3code
```

It checks that:

1. every operation of T3 Code's contract is there;
2. `LiveStage.e2e.test.ts`, the test T3 Code has for a deployed relay, passes;
3. `t3 connect link` and `t3 serve` link the machine and bring it online;
4. T3 Code's client library lists it, checks its status, signs in to it and
   gets an answer from it over its WebSocket;
5. the host comes back under the same name after the server restarts and after
   its own restart, and is gone after it is unlinked.

A stand-in for Clerk signs the tokens there, and the tunnel's names are routed
to the server without DNS. Not tested: a real Clerk application, a public
deployment, and the web, desktop and mobile apps themselves.
