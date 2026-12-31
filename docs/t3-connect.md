# T3 Connect

[T3 Code](https://github.com/pingdotgg/t3code) can be used from other devices
through T3 Connect: a server that knows which machines belong to an account,
gives each a public name and hands out short-lived credentials for them. An
Agent Uplink relay can be that server. People sign in with passkeys or your
own identity provider, and the state is in your Redis.

It is an adapter over [public addresses and sign-in](public-services.md), which
any service can use without T3 Code. This page has only what is T3 Code's.

The contract is T3 Code's `packages/contracts/src/relay.ts`, and T3's own server
is its `infra/relay`.

- [What works](#what-works)
- [Set it up](#set-it-up)
- [Design](#design)
- [Not supported](#not-supported)
- [How it is tested](#how-it-is-tested)

[T3 Connect API](t3-connect-api.md) lists every operation, who may call it and
what its errors mean. [What has to hold before anyone is
invited](t3-connect-acceptance.md) is the list to go through on a deployed relay.

## What works

T3 Code starts a program that keeps a machine's tunnel open. With one small
change it starts `tunnel-exit-node` and reads its
[events](public-services.md#connector-protocol). The change is on `main` of
[our fork](https://github.com/andymac4182/t3code) and not in T3's releases yet:
a released T3 Code host refuses the provider kind `t3_relay` that this server
answers with.

T3 Code derives its sign-in addresses from the domain inside a Clerk key. The
relay answers at those addresses itself, asks for a passkey or sends people on
to your provider, so the key a host is given holds the tenant's own domain and
no Clerk account is involved.

| T3 Code part | Can it use this server? |
| --- | --- |
| Host (`t3 serve`, `t3 connect`, the background service) | Yes, from our fork, with a few environment variables. No Clerk. |
| Web, desktop and mobile apps as T3 publishes them | No. Their server and Clerk key are fixed when they are built. |
| The same apps, changed to sign in at an address a person types | Yes. They need [the relay's sign-in](#signing-in) in place of Clerk's. |

The published apps can still add one host by its address and a pairing code.
That uses the tunnel and none of the rest. `t3 auth pairing create` prints a
code. In the app, add an environment and type both. The app T3 publishes for
phones ignores a pairing link that is tapped.

## Set it up

[Set up a relay](public-services.md#set-up-a-relay) with a tenant, and add this
to the tenant's file:

```toml
[adapter]
kind = "t3-connect"
# web_origins = ["https://code.example.com"]   # web apps that may sign in here
```

[`examples/public-t3-connect-tenant.toml`](../examples/public-t3-connect-tenant.toml)
is a whole one. `tunnel-relay public add` then also prints the variables for
each host.

### A host

Copy the release's `tunnel-exit-node` to the machine and give T3 Code the
variables that `add` printed, and that program:

```sh
export T3CODE_RELAY_URL=https://home.example.com
export T3CODE_HOSTED_APP_URL=https://home.example.com
export T3CODE_CLERK_PUBLISHABLE_KEY=pk_live_...
export T3CODE_CLERK_CLI_OAUTH_CLIENT_ID=t3-code-cli
export T3CODE_RELAY_CONNECTOR_PATH=/usr/local/bin/tunnel-exit-node

t3 connect link        # or with --headless, or t3 connect --for you@example.com
t3 serve
```

Without `T3CODE_RELAY_CONNECTOR_PATH`, T3 Code looks for `t3-relay-connector` on
its `PATH`, and older builds for `tunnel-exit-node`. The program works under
either name, so a link will do for `t3 serve`. `t3 connect link` still offers to
download cloudflared unless the variable is set:

```sh
ln -s /usr/local/bin/tunnel-exit-node /usr/local/bin/t3-relay-connector
```

The variables must be set for every later start as well. The background service reads
them from `~/.t3/service.env`, one `KEY=VALUE` a line and without `export`.
`t3 service install` does not copy `T3CODE_RELAY_CONNECTOR_PATH` there; add it by
hand. A server with a certificate of a private CA also needs
`NODE_EXTRA_CA_CERTS`, and a host that reaches the internet through an HTTP proxy
needs `RELAY_CONNECTOR_PROXY=http://host:port`.

A machine linked to T3's own server must run `t3 connect unlink` before the
variables change, because the new server cannot end that link.

### Passkeys

T3 Code's sign-in page asks for [the relay's passkeys](public-services.md#passkeys)
without a change. To let a person approve `t3 connect --for`, which names an
email address, give `invite` their `--email`. After a stolen device, revoke it in
T3 Code on each machine: an app that was connected has that machine's own token
for an hour, and longer if it was paired there.

### Encrypted alerts for phones

Only a server with the app's own Apple and Google credentials can push to T3
Code on a phone. Name that server, and machines can have alerts passed on that
neither it nor this relay can read ([how](encrypted-push.md)):

```toml
[adapter.sealed_push]
gateway = "https://push.example.com"
# ca_file = "push-ca.pem"   # a private CA, in the secrets directory
```

It must be the T3 Connect server your build of the phone app was made with, and
that server must have the change that takes encrypted alerts. The app turns
alerts on only then. `tunnel-relay public add` and `update` warn when the
gateway does not answer.

### Managed phones

A tenant can let only phones that your device management (MDM) set up reach its
machines. Add this to the tenant's file and `update` it:

```toml
[managed_devices]
required = false                 # first enroll the phones; then remove this line
# token_days = 30                # how long a token waits to be used
# allow_web_and_desktop = false  # those apps cannot be given a token
```

With `required = false` phones enroll and nobody is kept out. Send every phone
its token:

```sh
tunnel-relay public device-tokens --config relay.toml --label work --devices phones.txt > tokens.csv
```

Import `tokens.csv` into your MDM and send each phone its own token as the app
setting `enrollmentToken`. The app takes it only together with `organization`,
your organization's name, and `connectServerUrl`, this tenant's address. Your
MDM must be able to send each phone a different value: Microsoft Intune fills in
only values it already knows, such as a serial number, so there it takes one app
configuration per phone. Treat the file as a list of passwords until every
phone has enrolled, then delete it. The app shows the token once, when someone
signs in, and the relay ties it to that phone's key.

When `devices --label work` shows that the phones you expect are enrolled,
remove `required = false` and `update` the tenant. From then on every other
phone is refused at its next request and, unless you allow them, so are the web
and desktop apps, also for people who are signed in.

Someone who opens the web or desktop app then reads "Your organization has not
authorized this device. Contact your administrator.", or in a T3 Code from
before managed phones "Relay rejected the authenticated request." The log names
no device, and the metric counts it as not enrolled. To let these apps in, set
`allow_web_and_desktop = true` and `update` the tenant. **That gives up part of
the rule:** the relay knows an app only by the name it gives, so an unmanaged
phone also gets in with the web app, or with any app that says it is the web
app. People still have to sign in.

| What the app is told | Why | What to do |
| --- | --- | --- |
| `not_enrolled` | The phone never showed a token, or was removed. | Send it a token. |
| `token_unknown` | The token was replaced by a newer one, or is not this tenant's. | Send the newest one. |
| `token_expired` | It waited longer than `token_days`. | Issue another. |
| `token_used` | Another key has it: the app was copied, restored to another phone or installed again. | If the phone is yours, issue another. |

Issuing again for a phone that works does not cut it off: its key counts until
the new token is used. The metric
`tunnel_relay_public_managed_devices_total` counts every outcome, and the
log names the device.

This keeps unmanaged devices out of T3 Connect. It does not cover other
[public addresses](public-services.md) of the tenant, or stop a phone that
was paired with a machine directly, on the same network or by its tunnel
address, because the machine itself lets that phone in. Someone signed in on an
unmanaged device can also still see the names of their own machines, and link or
unlink them.

## Design

### Signing in

[The relay's sign-in](public-services.md#signing-in) with T3 Code's apps as its
clients:

| Client | Redirect address | Its token can be exchanged for DPoP as |
| --- | --- | --- |
| `t3-code-cli` | `http://127.0.0.1:<port>/callback`, or the device flow | nothing |
| `t3-web` | `<origin>/connect/callback` for each of `web_origins`, and loopback | `t3-web` |
| `t3-desktop` | `http://127.0.0.1:<port>/callback` | `t3-web` |
| `t3-mobile` | `com.t3tools.t3code.connect:/oauth/callback`, `dev.agentuplink.t3code:/oauth/callback` | `t3-mobile` |

An app starts from `https://<tenant>/.well-known/openid-configuration`. Its
`t3_connect` member says that this is such a server, and what it is called.

### Managed devices

The token is spent at `POST /v1/client/managed-device`, with a sign-in and a
proof of the app's key. After that only the key counts. The exchange for a DPoP
token and every route that takes one ask whether the key is a managed device's,
whichever app the caller says it is, because a client ID is public. A refusal is
the contract's `not_authorized` with a `deviceFailureReason` that older apps
ignore.

One document per device holds its token's digest and its key. A token and the
key it enrolls are written together, so of two phones that show one token, one
gets in. A key belongs to one device: enrolling it as another takes it from the
first.

### Flows

- **Link.** A signed-in client gets a challenge, a JWT of five minutes that
  names the account and the capabilities it asked for. The host signs it with
  its Ed25519 key. An ordinary link can create a missing record. A host restart
  sends `renewOnly: true` and may update only the active link generation it
  observed. If that link was removed or replaced, the server returns
  `link_removed` and leaves the current account record alone. A successful
  renewal keeps `linkedAt`; linking again after removal starts a new generation.
  Redis keeps the last issued timestamp with the account, so a new link
  gets a distinct wire value even after a same-millisecond removal.
  The server answers with an endpoint, a credential for the host and a
  connector token.
- **Tunnel.** The host starts the exit node with the token, and it
  [joins](public-services.md#joining) as any device does.
- **Connect.** A client exchanges its sign-in for a 30-minute token bound to its
  own P-256 key (DPoP). For a connect, the server sends the host a signed
  request through the tunnel. The host answers with a one-time credential for
  that key, signed with the key it linked with. The client spends it at the
  host's public name. The server never holds a credential that works by itself.
- **Status.** The same signed exchange, asking only whether the host is there.
  The host descriptor is forwarded as JSON, including capability fields this
  relay does not interpret.
- **Unlink.** Redis removes the account link and its ownership records with a
  compare-and-set. A client may send the row's `linkedAt` as a conditional
  generation fence. A stale value answers
  `{ "ok": false }` and cannot remove a newer Redis link. A stale preflight
  returns before endpoint cleanup. Both forms of unlink capture the catalog
  device before comparing the account and device assignment in Redis. Only
  a successful removal can end that device. A relink gets a new device ID
  even if the previous device still holds the same public name.
- **Cloud machines.** Every join gets a fresh identifier, including a second
  join of the same machine. The account records it when linking and retains
  it through renewal. The unlink transaction removes a machine association
  only if the machine and join identifier still match. A manager notification
  for a superseded association cannot remove the link. Two records from
  before the upgrade can match each other when neither has an identifier.
- **Release and recovery.** A host that stops releases its tunnel, which
  revokes its device and frees its name. When it comes back it proves its key and gets
  the same name with a new token.
- **Webhooks.** They arrive at the tenant's address, and
  [wait](public-services.md#requests-that-wait) if the host asked for that. The
  adapter only signs the envelope T3 Code expects around one.

### Names and errors

A host's address is `<key>--<tenant>.<domain>`, with a key of sixteen hex digits
that the relay derives from the account and the environment. Nobody can `join`
under a name of that form, also while the host is shut down. Its access is
`service`, because T3 Code signs people in itself. The provider kind is
`t3_relay`.

T3 Code has neutral names for what any server's tunnel needs, and its builds from
before 26 December 2026 read ours. The relay therefore uses both: it marks a
request with `x-t3-relay-request` and `x-agent-uplink-request`, and answers the
phone's sign-in at `com.t3tools.t3code.connect:/oauth/callback` and
`dev.agentuplink.t3code:/oauth/callback`.

When the relay answers in the host's place it says so in `x-t3-relay-error` and
`agent-uplink-error`. T3 Code treats a request from loopback without
forwarding headers as local, and the edge always sets them.

### Redis and keys

The environment's record names its address. The catalog owns the route.
T3 Connect keeps the assigned device ID beside the account. An existing
managed link with no assignment can adopt its pre-upgrade device. A released
or provisional assignment cannot. A new reservation first claims its own
ID, then inserts the address only if the name is free. Publishing the ID and
link is one conditional Redis write. A renewal moves an existing origin or
disables an existing address only after that write succeeds.

The catalog and account are separate writes. A lost reply can leave a
provisional device or an already published assignment. Only a definite
comparison failure allows rollback of the caller's fresh device. A later
request can replace an abandoned reservation. Cleanup always addresses
the captured device ID, so a delayed operation cannot end its successor.

T3 Connect
adds two uses of the tenant's derived keys: the mint key signs what a host or
client checks, and the sign-in key signs access and ID tokens. The contract lets
a server publish manifests that move hosts to a new mint key. This one publishes
an empty list, so a new `key_generation` means linking again.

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
| Push notifications, Live Activities | Devices register and activity is kept and shown in the app, but nothing is sent to Apple or Google. That needs T3's app signing keys, or yours in your own build. A tenant with a [push gateway](#encrypted-alerts-for-phones) has alerts passed on that only the phone can read. |
| T3 Chat link | 501. It is a private agreement between T3's services. An app that is refused a machine at the limit still suggests a paid T3 Chat plan, which changes nothing here. |
| Mobile telemetry, Clerk's account-deletion webhook | 501. Unlink a deleted user's machines first. |
| Moving hosts to a new mint key | No manifests. |
| Location of a host request | Always unknown; there is no location database. |

[The limits of public addresses](public-services.md#limits) apply too.

## How it is tested

`crates/tunnel-relay/tests/public.rs` runs a relay, connectors, a stand-in
host and a provider that can be told to misbehave over real sockets. Its
`tenants` module takes everything one tenant gives out to another one, and its
`passkeys` module signs people in with 1Password's
[`passkey-authenticator`](https://crates.io/crates/passkey-authenticator), also
one that signs what no browser would:

```sh
export TUNNEL_CATALOG_REDIS_URL=redis://127.0.0.1:6379/
cargo test --locked -p tunnel-public -p t3-connect --test redis_store -- --ignored
cargo test --locked -p t3-connect --lib -- --ignored
cargo test --locked -p tunnel-relay --test public -- --ignored
T3_CONNECT_TEST_CLOUDFRONT=1 cargo test --locked -p tunnel-relay --test public -- --ignored
T3_CONNECT_TEST_BYTE_STREAMS=1 cargo test --locked -p tunnel-relay --test public -- --ignored
```

The Redis library tests hold a device ID or a pending batch across another
operation. They exercise delayed teardown, a renewal losing its comparison,
key rotation, abandoned reservations, legacy records and a second machine
join. The [Lean and Kani checks](../formal/workspace/t3-connect/README.md)
cover the ownership predicates.

`T3_CONNECT_TEST_CLOUDFRONT=1` puts the relay behind a local stand-in for
CloudFront. `T3_CONNECT_TEST_BYTE_STREAMS=1` disables the HTTP proxy for
T3 Connect tenants so the tests use byte streams. The `cloudfront` module
checks missing and wrong client certificates, both pins, forged address
headers and idle sockets in any case.

`scripts/t3-connect/verify.mjs` runs a checkout of our T3 Code against the
relay's program, with people who sign in at
[`oidc-provider`](https://www.npmjs.com/package/oidc-provider), a certified
OpenID provider. It needs the Node version T3 Code pins, its dependencies,
`openssl` and `python3`:

```sh
(git clone https://github.com/andymac4182/t3code ../t3code && cd ../t3code && pnpm install --frozen-lockfile)
(mkdir -p ../provider && cd ../provider && npm init -y && npm install oidc-provider@9.16.3)
cargo build --locked -p tunnel-relay -p tunnel-exit-node
node scripts/t3-connect/verify.mjs ../t3code ../provider/node_modules/oidc-provider
node scripts/t3-connect/verify.mjs ../t3code --cloudfront   # with passkeys
```

The second run opens an invitation and does everything below with a passkey,
behind a stand-in for CloudFront. It runs the scripts of the relay's pages as
they are served, with a passkey in software in place of the browser's.

It checks that:

1. every operation of T3 Code's contract is there;
2. `LiveStage.e2e.test.ts`, the test T3 Code has for a deployed relay, passes;
3. `t3 connect login` signs in with a browser on the same machine, and
   `t3 connect link --headless` with one elsewhere;
4. `t3 serve` links the machine and brings it online;
5. T3 Code's client library lists it, checks its status, signs in to it and
   gets an answer from it over its WebSocket;
6. an app adds the host by its tunnel address and a pairing code;
7. the host comes back under the same name after the relay restarts and after
   its own restart, and is gone after it is unlinked;
8. a signed-in user approves `t3 connect --for` for that same host. The new link has a different `linkedAt`. Unlinking with the old timestamp returns `{ "ok": false }` and the new host remains reachable.

[Local results for both sign-in methods](t3-connect-acceptance.md#december-31-replacing-a-machine-link) cover this last check.

`.github/workflows/t3-code.yml` runs it against a pinned commit of our fork for
each change, and against the fork's newest one every day.

Forms and redirects are followed by a script there, not by a real browser, and
the names have no DNS.

`scripts/t3-connect/accept.mjs` has two people use one relay while things break:
[the list](t3-connect-acceptance.md) says what it checks, and how to run it.

`scripts/t3-connect/managed.mjs` shows [managed phones](#managed-phones) in the
same way. It needs a T3 Code checkout that reads managed app settings. Phones
made of its client library and the settings an MDM would send enroll, connect to
a machine and are refused, and it prints what each is told:

```sh
node scripts/t3-connect/managed.mjs ../t3code
```

No phone, app screen or MDM is part of it.

On the AWS demo, behind the real CloudFront, only its [first
answers](../deploy/aws/t3-connect.md#what-was-tested) were tested. Nobody has signed
in there. Not tested at all: a commercial provider, a real browser or phone with a
passkey, and the web, desktop and mobile apps themselves.
