# T3 Connect

[T3 Code](https://github.com/pingdotgg/t3code) can be used from other devices
through T3 Connect: a server that knows which machines belong to an account,
gives each a public name and hands out short-lived credentials for them. An
Agent Uplink relay can be that server. A machine running T3 Code, called a host
below, is reached through an Agent Uplink tunnel instead of a Cloudflare one,
people sign in with passkeys or your own identity provider, and the state is in
your Redis.

One relay serves many T3 Connect tenants beside its other services. It is off
until the relay's configuration has a `[t3_connect]` table.

It was written against T3 Code `fa1b6d7f`, whose contract is
`packages/contracts/src/relay.ts` and whose own server is `infra/relay`.

- [What works](#what-works)
- [Set it up](#set-it-up)
- [Run it](#run-it)
- [Design](#design)
- [Not supported](#not-supported)
- [How it is tested](#how-it-is-tested)

## What works

T3 Code needs no change on the host. The host reads the server's address from
its environment, and `T3CODE_CLOUDFLARED_PATH` names the program it runs as its
connector. `t3-connect-connector` takes the arguments and prints the lines that
T3 Code expects of `cloudflared`.

T3 Code derives its sign-in addresses from the domain inside a Clerk key. The
relay answers at those addresses itself, asks for a passkey or sends people on
to your provider, so the key a host is given holds the tenant's own domain and
Clerk is not involved.

| T3 Code part | Can it use this server? |
| --- | --- |
| Host (`t3 serve`, `t3 connect`, the background service) | Yes, a released build with a few environment variables. No Clerk. |
| Web, desktop and mobile apps as T3 publishes them | No. Their server and Clerk key are fixed when they are built. |
| The same apps, built by you with your own Clerk application | Yes, for a tenant with a `[clerk]` table. |
| The same apps, changed to sign in at an address a person types | Yes, for any tenant. They need [the relay's sign-in](#signing-in) in place of Clerk's. |

The published apps can still add one host by its tunnel address and a pairing
code. That uses the tunnel and none of the rest. The host's log has the first
label of the address as `tunnelName`, and `t3 auth pairing create` prints a code
there. In the app, add an environment and type both. The app T3 publishes for
phones ignores a pairing link that is tapped.

## Set it up

You need:

- a relay's machine with a public address, on Linux or macOS;
- Redis 7 or later over TLS, with persistence;
- a domain for T3 Connect, `t3.example.com` here, whose wildcard name
  `*.t3.example.com` resolves to the machine. Every tenant and every host gets
  a name one label below it;
- a certificate for that one wildcard name, from any public CA. It needs a DNS
  challenge;
- for sign-in, nothing more with passkeys, or an identity provider: anything
  with OpenID Connect or OAuth 2.0.

### 1. The relay

Add a table to the relay's configuration:

```toml
[t3_connect]
domain = "t3.example.com"
# bind = "0.0.0.0:443"
tls_cert_chain = "/etc/tunnel/t3/fullchain.pem"
tls_private_key = "/etc/tunnel/t3/privkey.pem"
state_dir = "/var/lib/tunnel/t3"
```

A relay that serves nothing else leaves out every setting of its own listeners
(`oidc_*`, `device_tls_*`, `consumer_tls_*`) and has no other listener.
[`examples/t3-connect-relay.toml`](../examples/t3-connect-relay.toml) is a whole
configuration for one. Then create the keys and start:

```sh
tunnel-relay t3-connect init --config relay.toml   # once
tunnel-relay serve --config relay.toml
```

`init` writes T3 Connect's keys to `state_dir`. For a relay with nothing else
it also sets up the Redis namespace; any other relay has one already. Back the
directory up and let nobody else read it: without it every host must be linked
again.

If the port is taken, set `bind` to another one and `public_port` to the port
clients use. It then belongs to every address, as in
`https://home.t3.example.com:8444`. To change it later, link every host again.

Behind a TLS terminator, leave out both `tls_` settings, listen on an address
only the terminator can reach, and set `client_ip_header` to the header it puts
the client's address in. The terminator must pass WebSockets through and keep
the `Host` header. For CloudFront, see [Behind CloudFront](#behind-cloudfront).

### 2. A tenant

A tenant is a group of people with their own address, sign-in, keys and hosts.
One is enough for a household or a team. With passkeys that you hand out
yourself, this is a whole file for it:

```toml
label = "home"                  # https://home.t3.example.com; never changes
name = "Our machines"           # what people see when they sign in
[passkeys]
```

And this is one with an identity provider, and what else can be set:

```toml
label = "home"                  # https://home.t3.example.com; never changes
name = "Our machines"           # what people see when they sign in
# max_tunnels_per_user = 16      # machines an account may link; the apps show it
# session_days = 90
# web_origins = ["https://code.example.com"]   # web apps that may sign in here

[provider]
issuer = "https://login.example.com"
client_id = "..."
client_secret_file = "home-client-secret"

[access]                        # any one of these lets a person in
emails = ["you@example.com"]
# email_domains = ["example.com"]
# subjects = ["the provider's own ID of a person"]
# any_user = true
# blocked = ["leaver@example.com"]   # or an ID; out, whatever else lets them in
```

On a relay with devices of its own, `max_tunnels_per_user` can be at most the
relay's `max_devices_per_user`.

Files it names, such as `client_secret_file`, are in `state_dir/secrets`, or in
`secrets_dir` when `[t3_connect]` sets one. Redis holds their names and never
what is in them.

```sh
tunnel-relay t3-connect add --config relay.toml --tenant home.toml
```

This works while the relay serves, and the tenant is there within seconds. It
prints the variables to set on each host. For a provider it also prints the
redirect address to register there, and says so if the provider cannot be used
yet.

### 3. Sign-in

#### Passkeys

`[passkeys]` lets in whoever you invite, and nobody else. There are no
passwords.

```sh
tunnel-relay t3-connect invite --config relay.toml --label home --person andy
```

This prints a link. Open it in the browser of the phone or computer that should
have the passkey, and press **Add a passkey**. The link works once, for an hour,
and whoever opens it first can sign in as that person, so send it only to them.
Looking at it does not use it up. From then on T3 Code's sign-in page asks for
the passkey.

- **Another device.** Passkeys usually follow a person to their other devices
  through Apple, Google or a password manager. For one they do not reach, run
  `invite` for the same name again: it adds a passkey to the same person, and
  says that they are there already. So two people need two names. A
  person cannot add one alone. Do it early, so that losing one device locks
  nobody out.
- **A lost device.** `people` lists each person's passkeys, and
  `remove-passkey` removes one. It also signs the person out of every app and
  terminal, because whoever has the device has those too. Their machines stay
  linked. Then invite them again if they have no other passkey.
- **A stolen device.** An app that was connected to a machine also has that
  machine's own token, which T3 Code gives out for an hour, and may have been
  paired there for longer. The relay cannot take those back. Revoke the device
  in T3 Code on each machine, or use `remove-person`, which unlinks them all,
  and invite the person anew. Look through the linked machines too: one that
  was added with the stolen sign-in stays until it is unlinked.
- **Someone who leaves.** `remove-person` ends what they have open, and unlinks
  their machines. A person invited under the same name later is a new one. If it
  is interrupted, run it again: `invite` refuses the name until it is done.
- **Requests by address.** `t3 connect --for` names an email address. To let a
  person approve those, give `invite` their `--email`. The relay takes your
  word for it and sends no mail.

The passkey is for the tenant's own address, so a new `label` or `domain` means
inviting everyone again. The port is not part of it.

`[passkeys]` can be used with `[provider]`. The sign-in page then offers both,
and someone who uses both has two accounts. `[access]` is about the provider's
people; of its settings only `blocked` counts for passkeys, by a person's name
or address.

#### An identity provider

Register a confidential web application with the redirect address that `add`
printed, `https://home.t3.example.com/oauth/callback`. Everything else comes
from the provider's discovery document: Google, Microsoft Entra, Okta, Auth0,
Keycloak, Authentik, Zitadel and others have one. Addresses under `[access]`
count only when the provider says that they are verified.

| Provider | Also set |
| --- | --- |
| Without a client secret | Leave `client_secret_file` out. The relay always uses PKCE. |
| Does not say whether an address is verified, as Microsoft Entra | `access.subjects`, or `trust_unverified_email = true` if nobody can choose their own address there |
| Private CA | `ca_file`, a PEM in the secrets directory |
| OAuth 2.0 without OpenID | `authorization_endpoint`, `token_endpoint`, `userinfo_endpoint`, `subject_claim` and `scopes` |

GitHub is one of the last kind:

```toml
[provider]
name = "GitHub"
issuer = "https://github.com"
client_id = "..."
client_secret_file = "github"
scopes = ["read:user", "user:email"]
authorization_endpoint = "https://github.com/login/oauth/authorize"
token_endpoint = "https://github.com/login/oauth/access_token"
userinfo_endpoint = "https://api.github.com/user"
emails_endpoint = "https://api.github.com/user/emails"
subject_claim = "id"
```

`issuer` is part of every account there. Another value makes everyone a new
person.

### 4. A host

Build the connector for the host's platform with
`cargo build --release --locked -p t3-connect-connector`, copy it there, and
give T3 Code the variables that `add` printed, and the connector:

```sh
export T3CODE_RELAY_URL=https://home.t3.example.com
export T3CODE_HOSTED_APP_URL=https://home.t3.example.com
export T3CODE_CLERK_PUBLISHABLE_KEY=pk_live_...
export T3CODE_CLERK_CLI_OAUTH_CLIENT_ID=t3-code-cli
export T3CODE_CLOUDFLARED_PATH=/usr/local/bin/t3-connect-connector

t3 connect link        # or with --headless, or t3 connect --for you@example.com
t3 serve
```

They must be set for every later start as well. The background service reads
them from `~/.t3/service.env`, one `KEY=VALUE` a line and without `export`.
A server with a certificate of a private CA also needs `NODE_EXTRA_CA_CERTS`,
and a host that reaches the internet through an HTTP proxy needs
`T3_CONNECT_PROXY=http://host:port`.

A machine linked to T3's own server must run `t3 connect unlink` before the
variables change, because the new server cannot end that link.

### With Clerk

A tenant can also accept a Clerk application's tokens, which T3 Code's own apps
send when you build them with your Clerk key. Use `[clerk]` beside `[provider]`
or in place of it:

```toml
[clerk]
issuer = "https://clerk.example.com"      # the Frontend API URL
oauth_client_ids = ["..."]                # the command line's OAuth client
users = ["user_..."]                      # or any_user = true
# secret_key_file = "clerk"  # for opaque tokens and verified addresses
```

T3 Code's `docs/operations/02_connect-setup.md` describes the application: a
JWT template with the audience `t3-code-relay`, and a public OAuth client.
Without `[provider]` and `[passkeys]`, hosts keep Clerk's own values and only
`T3CODE_RELAY_URL` is the tenant's.

## Behind CloudFront

A CloudFront distribution can stand in front, so that addresses are plain host
names on port 443 while the relay listens on any port. Keep both `tls_` settings,
leave out `client_ip_header`, and add the client certificate that the
distribution presents, as for the relay's own [`[cloudfront]`](cloudfront.md):

```toml
[t3_connect.cloudfront]
origin_client_ca = "/etc/tunnel/t3/origin-client-ca.pem"
# SHA-256 of its public key; a second one while you change it
origin_client_spki_sha256 = ["0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"]
```

The listener then ends every connection that does not hold that key before it
reads a request. Use a key of its own, not the one of the device listener. T3's
apps have no client certificates: people sign in, apps prove their DPoP key, and
a machine's connector proves its device key inside its WebSocket. CloudFront
ends TLS on both sides, so it can read what passes through it.

The [AWS template](../deploy/aws/t3-connect.yaml) has all of these:

| Setting | Why |
| --- | --- |
| Alternate name `*.t3.example.com`, with an ACM certificate | One name for every tenant and tunnel. |
| Managed policies `CachingDisabled` and `AllViewer`, all methods, no function | Answers belong to one person, and `CachingDisabled` also stops one viewer's answer from serving another's request. The relay needs `Host`, `Origin`, `Sec-Fetch-Site`, cookies and `Authorization`. |
| Origin `t3-origin.t3.example.com`, with the relay's wildcard certificate | AWS wants a certificate for the origin's name or the forwarded `Host`. This one is for both. No tenant can take the name, because labels cannot start with `t3-`. |
| Response timeout 120 s, one connection attempt, keep-alive 20 s | The longest there is; a repeated request would repeat its proof; less than the 30 s after which the relay closes. |
| Error caching 0 s | A machine that is back should not stay away for ten seconds more. |
| Viewer HTTP/2 and 1.1 | Browsers open WebSockets over HTTP/1.1 either way. HTTP/3 would add a protocol and nothing T3 Code uses. |

Who a client is comes from the last address in `X-Forwarded-For`. CloudFront
[appends](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/RequestAndResponseBehaviorCustomOrigin.html)
the address of the viewer's own connection there, whatever the viewer sent and
whichever policy is set. `CloudFront-Viewer-Address` is there only if the policy
names it, and AWS does not say what happens to one that a viewer sends.
Connections are counted for each address until CloudFront has shown its key;
after that requests are, by the viewer's address, up to 256 at once. The listener
takes 4,096 connections in all.

What CloudFront changes for T3 Code:

| What | Behind CloudFront |
| --- | --- |
| A response that sends nothing for 120 s | Ends with 504, or is cut off. T3 Code's event streams send something every 20 s. The relay's own answers take under 10 s. |
| A WebSocket on which the machine sends nothing for 10 minutes | Closed. T3 Code sends a heartbeat every 20 s, and the relay pings connectors every 10 s. A page that a machine serves through its tunnel with a silent WebSocket of its own loses it. |
| A `GET` with a body | 403. T3 Code sends none. |
| Addresses over 8,192 bytes, or 32 KB with all headers | 414 or 494. |
| `Range` on a response without a length | The whole response. |

## Run it

| Command, after `tunnel-relay t3-connect` | What it does |
| --- | --- |
| `check --config … --tenant FILE` | Reads a tenant's file and the files it names. Changes nothing. |
| `add`, `update` `--config … --tenant FILE` | Adds a tenant, or replaces its settings. `update` also makes the relay read the secret files again. |
| `suspend`, `resume` `--config … --label NAME` | Stops and starts serving a tenant. Its hosts keep their links. |
| `remove --config … --label NAME` | Deletes a suspended tenant with every account, link and session. |
| `list --config …` | Shows every tenant with its state and address. |
| `invite --config … --label NAME --person NAME [--email ADDRESS]` | Prints a link that adds one passkey for a person, new or known. A newer link replaces it. |
| `people --config … --label NAME` | Shows who was invited, and their passkeys. |
| `remove-passkey --config … --label NAME --person NAME --passkey ID` | Removes a lost passkey and ends its person's sign-ins. |
| `remove-person --config … --label NAME --person NAME` | Puts a person out and unlinks their machines. Can be repeated if it was interrupted. |

Relays follow a change within seconds and need no restart. Putting someone out
counts from the next request. The connections to the tenant's machines are
closed within seconds, everyone's, and those who are still let in connect again.

Taking a person off
`[access]` ends their sessions and closes the connections to their hosts. The
provider is asked only when someone signs in. So with `any_user` or
`email_domains`, a person who was disabled there stays until you name them in
`blocked`.

When the relay refuses someone, its log names the ID and address it refused,
which is what to add.

`key_generation` in a tenant's file replaces its keys, for when one may have
leaked. Every tunnel's name goes dead with the old ones. Link each host of that
tenant again, and it gets a new name.

Renewed certificate files are picked up within an hour. A restart of Redis is
[the relay's usual matter](operator.md).

## Design

```text
 app ── sign-in, list, connect ─► relay                                    ─► Redis
  │                                 │ home.t3.example.com    API, sign-in ─► identity provider
  └── t3-<tag>-<key>.t3... ───────► │ edge ─► consumer routes ─► actor ◄── WebSocket ── connector
                                    │ relay.t3.example.com   device routes ◄┘               │ loopback
                                                                                         T3 Code
```

One listener has three jobs, and the host name decides which: a tenant's
address, a tunnel, or `relay.<domain>`, where every connector keeps its session.

### In the relay

The relay has one actor, one catalog and one Redis. A T3 Connect tenant is a
tenant of the catalog, an account there is a user that owns its devices, and
the tenant's edge is one more user and the only consumer.

`t3-connect-server` does not depend on the relay's crate. The relay gives it
two routers over the running actor, built from the same code as its own:

- consumer routes that take only a token the edge signs for one tenant, and
  serve only T3 Connect's forwarding profile. They are never on a socket;
- device routes that take only key proofs under T3 Connect's own device
  authority, for `relay.<domain>`.

The relay's public routes know neither the edge's key nor that authority nor
the profile, and T3 Connect's know nothing of the relay's provider or device
CA. So neither side's credentials mean anything to the other, and a relay
without the table runs what it ran before.

They share a listener with each other and not with the relay's own. Those ask
devices for a client certificate, or are dedicated to a proxy that takes any
host name, and would have to give that up.

The relay's `oidc_*` settings are not used for sign-in. They only say whose
tokens to accept. Signing people in takes a client registered with a provider,
and each tenant has its own.

`relay-napi` is built without the `t3-connect` feature, because an embedded
relay has no listener for it.

### Tenants

Each tenant has its own address. Four layouts were compared against what T3
Code does:

| | 1. An address each | 2. One address, tenant from the sign-in | 3. A path or client ID each | 4. A relay each |
| --- | --- | --- | --- | --- |
| Works with T3 Code as it is | Yes | Partly: a host asking to be added names only an email address, before anyone has signed in | No: a relay URL must be an origin, and requests carry no client ID | Yes |
| Names and certificates | One wildcard of each | One name, and one wildcard for tunnels | As 2 | One of each per tenant |
| Adding a tenant | One command | One command, and a rule for who belongs to it | As 2 | A machine, a Redis, names and certificates |
| Set on each host and app | The tenant's address | The same address for everyone | An address and an ID | The tenant's address |
| One person in two tenants | Two accounts, told apart by address | A choice at every sign-in, carried in every token | As 2 | Two accounts |
| A leaked signing key reaches | One tenant | Everyone, or needs a key each as in 1 | As 2 | One tenant |
| A bug in a check reaches | One tenant: the address decides before anything else is read | Whatever the check guarded, in every tenant | As 2 | One tenant |
| Moving or removing one | Its records are apart from the others' | Its records are among the others' | As 2 | Simple |

Deploying is as easy in 1 as in 2, because one wildcard covers every tenant and
every tunnel. The goals pull apart in one place: 2 gives everyone the same
address to type, and 1 gives each tenant its own. Security won. What a request
may touch follows from where it was sent, and not from a check in every
operation: the tenant's settings, keys, Redis prefix and catalog tenant are
all chosen by the host name.

What it costs:

- a tenant's address is in every link its hosts have. To rename a tenant, link
  its hosts again;
- tenants and tunnels are sibling names, so to a browser they are one site.
  The sign-in cookie is a `__Host-` cookie, which a sibling can neither set nor
  read, and every form checks the origin it was sent from. Tenants that must
  not share a site need separate relays.

A tunnel's name is `t3-<tag>-<key>`: eight hex digits of the tenant and sixteen
of the host. Both are looked up, so a key under another tenant's tag is nobody.

### Signing in

The relay is an OAuth server to T3 Code and a client of the tenant's provider.
Apps see one sign-in whatever the provider is, and what a provider lacks (a
device flow, public clients, OpenID) is made up for in between.

| Client | Redirect address | Its token can be exchanged for DPoP as |
| --- | --- | --- |
| `t3-code-cli` | `http://127.0.0.1:<port>/callback`, or the device flow | nothing |
| `t3-web` | `<origin>/connect/callback` for each of `web_origins`, and loopback | `t3-web` |
| `t3-desktop` | `http://127.0.0.1:<port>/callback` | `t3-web` |
| `t3-mobile` | `dev.agentuplink.t3code:/oauth/callback` | `t3-mobile` |

An app starts from `https://<tenant>/.well-known/openid-configuration`. Its
`t3_connect` member says that this is such a server, and what it is called.

- **To the provider**: authorization code with PKCE, `state` and `nonce`, each
  used once. An answer counts only in the browser that began the sign-in, and
  only when `iss`, if the provider sends it, names that provider. ID tokens may
  be signed with RSA, RSA-PSS, ECDSA or EdDSA keys. Issuer, audience,
  authorized party, expiry and nonce are checked, and user information must be
  about the same person. The provider's own tokens are used once and dropped.
- **To the app**: the redirect address is compared before anything else, and a
  page asks the person whether to let that app in. Codes last a minute and work
  once; a second use ends the sign-in it made.
- **Access tokens** are signed JWTs of an hour, and also looked up, so a
  revoked one stops at once. **Refresh tokens** change with each use. The one
  before still works until the app has used the access token that came with
  the new one, and for a minute at least, because a phone can lose an answer
  and stay offline. One older than that ends the sign-in. A sign-in ends after 30 days without use, and
  after `session_days`.
- **An account** is a digest of the provider's issuer and its ID of the person.
  The same address at two providers is two accounts. One with passkeys has a
  name of another form.
- **Who is let in** is checked again at every request, against the settings of
  that moment.

### Passkeys

The relay is a WebAuthn relying party for each tenant that has `[passkeys]`,
and does the checks with
[`webauthn-rs`](https://crates.io/crates/webauthn-rs).

- **Whom a passkey is for.** The relying party is the tenant's own host name,
  and an answer must come from the tenant's exact origin, with its port. The
  domain above it is never used: tunnels are sibling names, and T3 Code or
  whatever else runs on a host could otherwise ask for the same passkeys.
- **What is asked for.** A passkey that is kept with its person's ID, so that
  nobody types a name, and that the person unlocks each time (user
  verification). No attestation is asked for, because any maker's will do. A
  signature counter that goes backwards is refused and logged; most passkeys
  have none.
- **An invitation** is 244 random bits after the `#` of its link, which no
  server, proxy or link preview receives. Redis has its digest. It is spent in
  the one write that keeps the passkey, so of two browsers one gets in, and a
  failed attempt costs nothing. Each person has at most one, for an hour.
- **A person** is one document: name, address, passkeys and the invitation.
  Every request with one of their tokens asks for it, so deleting it is all it
  takes to put them out. Signing them out everywhere is a time in it, and what
  they were given before that counts no more, a host request they approved
  included. The operator's command sets that time, so its clock has to agree
  with the relay's. Their account is a random ID, so neither a provider's
  person nor a later one of the same name can become them.
- **The pages** have the rules of the other sign-in pages: this very origin,
  the browser that was asked, once, within ten minutes, and the same limits on
  size, time and attempts. A page carries its question and sends the answer in
  a form. Its one script is allowed by its hash, and it fetches nothing. A page
  that whoever opened it could swap under someone's finger, for an invitation
  or a device code, is cut off from them (`Cross-Origin-Opener-Policy`).
- **The apps** need no change. T3 Code opens the relay's sign-in page in a
  browser, and the relay answers the app only after the usual question. A
  browser that is part of an app must be the system's (as
  `ASWebAuthenticationSession` and Custom Tabs are): an embedded web view has
  no passkeys.

`webauthn-rs` is the most used library for this, and its licence is MPL-2.0,
which `deny.toml` allows for its five crates by name. `webauthn_rp` has a
licence the repository allows already, but needs a version of `rsa` with a
known weakness (RUSTSEC-2023-0071) and is used by few. `passkey-auth` and
`structured-webauthn` pass both checks and are months old. What is stored are
standard public keys, so the library can be replaced.

### Flows

- **Link.** A signed-in client gets a challenge, a JWT of five minutes that
  names the account and the capabilities it asked for. The host signs it with
  its Ed25519 key. The server checks both, records the environment and answers
  with an endpoint, a credential for the host and a connector token.
- **Tunnel.** The connector sends its token to the server and gets a device
  certificate for this session, then opens an Agent Uplink session.
- **Connect.** A client exchanges its sign-in for a 30-minute token bound to its
  own P-256 key (DPoP). For a connect, the server sends the host a signed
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

The provider kind stays `cloudflare_tunnel`. The contract has others, but T3
Code's host and apps refuse them.

### Shares

T3 Connect's routes admit 512 streams, apart from what the relay's own routes
admit, so neither can use up the other's. Anyone who knows a tunnel's name can
open a stream, because T3 Code signs users in behind it. So every open request
counts against several shares, and one over any of them gets 503:

| Share | Streams |
| --- | --- |
| All clients | 384 |
| Kept for each tenant | 32, or an equal part of half of them all when there are more than six tenants |
| One account's hosts | 128 |
| One host, of the 64 it takes | 48 |
| One client, an IPv4 address or an IPv6 /64 | 96 |
| One client at one host | 32 |

What is left over is for the server's own requests to hosts, so a host that is
busy still counts as online. A client also gets 256 connections. A socket that
says it is a connector and has not proved a key counts against its network's
share when a connector has enrolled from there, and against one small share for
all other networks when none has.

Connectors are devices of the relay and count against its `max_devices`. On a
relay with other devices they can have three quarters of it.

### Redis

T3 Connect's keys start with `{t3-connect:<namespace>:<tenant>}:` and name
accounts, environments and addresses by digest. What must change together is
one JSON document: an account with its environments and tunnels, an environment
identity, the requests to one address, a person with their passkeys, or the
directory of tenants. A change is
computed in Rust and written by one script only if every document it was
computed from is unchanged; otherwise it is computed again. Sign-ins, replay
guards, rate limits, activity and held webhooks have their own keys with an
expiry. The relay's catalog is beside them, in the same namespace.

### Keys

Everything is derived from one secret in `state_dir` with the tenant's ID and
`key_generation`, so a tenant needs no key files of its own:

- **the mint key** signs what a host or client checks;
- **the sign-in key** signs access and ID tokens;
- **connector secrets** belong to one tunnel each. Redis holds nothing that
  opens a tunnel.

Device certificates come from T3 Connect's own ML-DSA-65 authority, one for
each session. The contract lets a server publish manifests that move hosts to a
new mint key. This one publishes an empty list, so a new `key_generation` means
linking again.

### DPoP and replay

A proof must be for this method and address, at most five minutes old, signed
by the key in the token's `cnf.jkt`, and carry the token's hash. Its key and
`jti` are written to Redis with an expiry past the proof's own, so a second use
is refused by any process. Link proofs, host requests, activity and recovery
proofs are single-use in the same way.

### Crates

| Crate | What it has |
| --- | --- |
| `t3-connect-core` | The contract without I/O: wire types, error bodies, signed tokens, DPoP, and the rules for host requests and agent activity. |
| `t3-connect-store` | The Redis model. |
| `t3-connect-tunnel` | What the server and the connector must agree on: the connector token, enrolment, the forwarding profile and the byte stream. |
| `t3-connect-connector` | The program a host runs in place of `cloudflared`. |
| `t3-connect-server` | Tenants, sign-in, the API and the edge, as a library for the relay. |

## Not supported

These answer 501 with `not_supported`, or do what the table says. Each has a
row in [the task tracker](tasks.md).

| Part | What happens |
| --- | --- |
| Push notifications, Live Activities | Devices register and activity is kept and shown in the app, but nothing is sent to Apple or Google. That needs T3's app signing keys, or yours in your own build. [Encrypted alerts](encrypted-push.md) through a server that has them are designed. |
| T3 Chat link | 501. It is a private agreement between T3's services. An app that is refused a machine at the limit still suggests a paid T3 Chat plan, which changes nothing here. |
| Mobile telemetry, Clerk's account-deletion webhook | 501. Unlink a deleted user's machines first. |
| Moving hosts to a new mint key | No manifests. |
| A clustered relay | `[t3_connect]` and `[cluster]` together are refused at startup. T3 Connect keeps nothing in memory that matters, but a cluster's relays pass each other only requests that their one OIDC provider and one set of profiles know, and the edge's are neither. |
| A limit on a tenant's hosts altogether | Only one for each account. A tenant with `any_user` can take the places of others' devices. |
| Connectors of a suspended tenant, or of someone who was taken off | They stay connected and count against `max_devices`, but nothing is sent to them. |
| Adding a second passkey by yourself, or getting back in without one | An operator invites the person again. |
| Location of a host request | Always unknown; there is no location database. |

Limits to know:

- a WebSocket or other stream closes after 24 hours, and T3 Code reconnects;
- the numbers under [Shares](#shares), and at most 64 tunnels for an account;
- clients reach the edge over HTTP/1.1.

## How it is tested

`crates/tunnel-relay/tests/t3_connect.rs` runs a relay, connectors, a stand-in
host and a provider that can be told to misbehave over real sockets. Its
`tenants` module takes everything one tenant gives out to another one, and its
`passkeys` module signs people in with 1Password's
[`passkey-authenticator`](https://crates.io/crates/passkey-authenticator), also
one that signs what no browser would:

```sh
export TUNNEL_CATALOG_REDIS_URL=redis://127.0.0.1:6379/
cargo test --locked -p t3-connect-store -- --ignored
cargo test --locked -p tunnel-relay --test t3_connect -- --ignored
```

`scripts/t3-connect/verify.mjs` runs an unmodified T3 Code checkout against the
relay's program, with people who sign in at
[`oidc-provider`](https://www.npmjs.com/package/oidc-provider), a certified
OpenID provider. It needs the Node version T3 Code pins, its dependencies,
`openssl` and `script`:

```sh
(cd ../t3code && pnpm install --frozen-lockfile)
(mkdir -p ../provider && cd ../provider && npm init -y && npm install oidc-provider@9.16.3)
cargo build --locked -p tunnel-relay -p t3-connect-connector
node scripts/t3-connect/verify.mjs ../t3code ../provider/node_modules/oidc-provider
node scripts/t3-connect/verify.mjs ../t3code      # with passkeys and no provider
```

The second run opens an invitation and does everything below with a passkey. It
runs the scripts of the relay's pages as they are served, with a passkey in
software in place of the browser's.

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
8. `t3 connect --for` files a request that a signed-in person approves.

Forms and redirects are followed by a script there, not by a real browser, and
the names have no DNS.

With `--cloudfront` at the end, all of that goes through a stand-in for
CloudFront that does to requests what AWS documents, on port 443 if it may. The
Rust tests have one of their own:

```sh
T3_CONNECT_TEST_CLOUDFRONT=1 cargo test --locked -p tunnel-relay --test t3_connect -- --ignored
```

puts every test behind it, and the `cloudfront` module checks missing and wrong
client certificates, both pins, forged address headers and idle sockets in any
case. Not tested: CloudFront itself, a public deployment, a commercial provider,
a real Clerk application, a real browser or phone with a passkey, and the web,
desktop and mobile apps themselves.
