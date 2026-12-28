# Public addresses, sign-in and joining

A service on a machine that only dials out can have a public address on an
Agent Uplink relay, such as `https://app--home.example.com`. People sign in to
it with passkeys or your identity provider, and a machine joins with one command. All of it
is off until the relay's configuration has a `[public]` table.

[T3 Connect](t3-connect.md) is an adapter over this: it translates T3 Code's
contract and adds nothing to how addresses, sign-in or tunnels work.

- [Give a service an address](#give-a-service-an-address)
- [Set up a relay](#set-up-a-relay)
- [Behind CloudFront](#behind-cloudfront)
- [Run it](#run-it)
- [Public addresses](#public-addresses)
- [Joining](#joining)
- [Connector protocol](#connector-protocol)
- [Design](#design)
- [Limits](#limits)

[Decisions made on the way](public-services-decisions.md) are listed apart. The
sign-in and joining operations are in the [T3 Connect API](t3-connect-api.md#signing-in).

## Give a service an address

On the machine that runs it:

```sh
tunnel-exit-node join https://home.example.com --to 127.0.0.1:3000 --name app
```

It prints a page to open, a code, and the fingerprint of a key it just made.
Sign in there, compare both and choose Yes. The service is then at
`https://app--home.example.com` for as long as the command runs. The same
command starts it again later without asking.

| Option | What it does |
| --- | --- |
| `--access owner` | The default. Only you can open it, after signing in. |
| `--access members` | Everyone who may sign in to the tenant can open it. |
| `--access service` | Anyone can. The service has to sign people in itself. |
| `--webhooks /hooks` | Anyone can `POST` below this path. Requests wait while the machine is away. |
| `--sealed on` | An experiment, off by default: also take [connections that the relay cannot read](end-to-end-encryption.md#the-machines-end). `only` refuses all others. |

`tunnel-exit-node leave https://home.example.com --name app` ends the address and
frees its name. The key and the token are in `~/.agent-uplink`, or in
`AGENT_UPLINK_HOME`. `NODE_EXTRA_CA_CERTS` names a private CA to trust and
`RELAY_CONNECTOR_PROXY` an HTTP proxy.

To reach something else on the machine as its owner, such as its screen, see
[Connect to other services on a device](connect.md).

## Set up a relay

You need:

- a relay's machine with a public address, on Linux or macOS;
- Redis 7 or later over TLS, with persistence;
- a domain whose wildcard name, `*.example.com` here, resolves to the machine.
  Every tenant and every address gets a name one label below it;
- a certificate for that one wildcard name, from any public CA. It needs a DNS
  challenge;
- for sign-in, nothing more with passkeys, or an identity provider: anything
  with OpenID Connect or OAuth 2.0.

### The relay

Add a table to the relay's configuration:

```toml
[public]
domain = "example.com"
# bind = "0.0.0.0:443"
tls_cert_chain = "/etc/tunnel/public/fullchain.pem"
tls_private_key = "/etc/tunnel/public/privkey.pem"
state_dir = "/var/lib/tunnel/public"
```

A relay that serves nothing else leaves out every setting of its own listeners
(`oidc_*`, `device_tls_*`, `consumer_tls_*`) and has no other listener.
[`examples/public-relay.toml`](../examples/public-relay.toml) is a whole
configuration for one. Then create the keys and start:

```sh
tunnel-relay public init --config relay.toml   # once
tunnel-relay serve --config relay.toml
```

`init` writes the keys to `state_dir`. For a relay with nothing else
it also sets up the Redis namespace; any other relay has one already. Back the
directory up and let nobody else read it: without it every device must join
again.

If the port is taken, set `bind` to another one and `public_port` to the port
clients use. It then belongs to every address, as in
`https://home.example.com:8444`. To change it later, every
device has to join again.

For a single relay, also set `redis_restart_continuity_seconds = 5` at the top
of the file, and Redis to `appendonly yes`, `appendfsync always` and
`no-appendfsync-on-rewrite no`. Then the relay goes on by itself after Redis
restarts, also when both restart together. Without it, someone has to run
`tunnel-relay rebind-redis-run` each time. An empty, older or other Redis is
refused either way. The relay has to be
able to write a file for this. See [what an existing server
needs](operator.md#an-existing-server).

A machine far from the relay needs wide windows, or one upload or download
moves only 128 KiB for each round trip between the two: about 0.4 MB/s from
Australia to the US East coast. A relay that serves nothing else has them by
itself, unless its file changes one of these keys. A relay with listeners of its
own needs all of them at the top of its file, except `http_open_reservations`,
which is on by default:

```toml
http_open_profile = "small-256"
http_open_reservations = true
http_window_kib = 1024
http_window_large_pool = true
max_streams_per_device = 256
max_pending_operations = 512
max_pending_operations_per_owner = 256
max_queue_messages = 512
max_queue_bytes = 67108864
```

They let the relay hold up to 64 MiB for one device while someone reads
slowly. Its other exit nodes keep the standard limits unless [their
own files](http-forwarding.md#long-distance-http-profiles) ask for more. Connectors
ask for the wide windows by themselves. One from before they did (T3C-58)
keeps 128 KiB at any relay, so update both ends.

All requests to one device share 32 MiB of such windows, and each keeps its
part until it ends. A WebSocket can stay open for days, so it starts with 256 KiB
and not 1 MiB. One that carries 2 MiB within four seconds gets 1 MiB for what
the device sends, as long as new requests still find a whole window.

Behind a TLS terminator, leave out both `tls_` settings, listen on an address
only the terminator can reach, and set `client_ip_header` to the header it puts
the client's address in. The terminator must pass WebSockets through and keep
the `Host` header. For CloudFront, see [Behind CloudFront](#behind-cloudfront).

Two more settings are for several servers that share a domain, with something in
front that sends each tenant's names to the one that has it. See
[Shards](shards.md):

| Setting | What it does |
| --- | --- |
| `relay_name` | The host name that connectors open their sessions at, instead of `relay.example.com`. It leads to this server alone. |
| `nested_addresses` | With `true`, an address is `<name>.<tenant>.example.com` instead of `<name>--<tenant>.example.com`, so one wildcard covers all of a tenant's. The other form goes on working. It needs DNS and a certificate for `*.<tenant>.example.com`, for each tenant. Apps show the new form once a machine is linked again. |

### A tenant

A tenant is a group of people with their own address, sign-in, keys and devices.
One is enough for a household or a team. With passkeys that you hand out
yourself, this is a whole file for it:

```toml
label = "home"                  # https://home.example.com; never changes
name = "Our machines"           # what people see when they sign in
[passkeys]
```

And this is one with an identity provider, and what else can be set:

```toml
label = "home"                  # https://home.example.com; never changes
name = "Our machines"           # what people see when they sign in
# max_tunnels_per_user = 16      # addresses an account may have, up to 1000000
# session_days = 90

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

[`examples/public-tenant.toml`](../examples/public-tenant.toml) is a file to start
from. A label is at most 29 lower-case letters, digits and single hyphens. An
`[adapter]` table adds the contract of another program, as
[T3 Connect](t3-connect.md) does.

On a relay with devices of its own, `max_tunnels_per_user` can be at most the
relay's `max_devices_per_user`.

Files it names, such as `client_secret_file`, are in `state_dir/secrets`, or in
`secrets_dir` when `[public]` sets one. Redis holds their names and never
what is in them.

```sh
tunnel-relay public add --config relay.toml --tenant home.toml
```

This works while the relay serves, and the tenant is there within seconds. For a
provider it prints the redirect address to register there, and says so if the
provider cannot be used yet.

### Passkeys

`[passkeys]` lets in whoever you invite, and nobody else. There are no
passwords.

```sh
tunnel-relay public invite --config relay.toml --label home --person andy
```

This prints a link. Open it in the browser of the phone or computer that should
have the passkey, and press **Add a passkey**. The link works once, for an hour,
and whoever opens it first can sign in as that person, so send it only to them.
Looking at it does not use it up. From then on the tenant's sign-in page asks
for the passkey.

- **Another device.** Passkeys usually follow a person to their other devices
  through Apple, Google or a password manager. For one they do not reach, run
  `invite` for the same name again: it adds a passkey to the same person, and
  says that they are there already. So two people need two names. A
  person cannot add one alone. Do it early, so that losing one device locks
  nobody out.
- **A lost device.** `people` lists each person's passkeys, and
  `remove-passkey` removes one. It also signs the person out of every app and
  terminal, because whoever has the device has those too. Their machines keep
  their addresses. Then invite them again if they have no other passkey.
- **A stolen device.** A service that signs people in itself, such as T3 Code,
  may know the device and let it in without the relay. End its sessions there,
  or use `remove-person`, which ends every address of the person, and invite
  them anew. Look through `addresses` too: one that was added with the stolen
  sign-in stays until it is removed.
- **Someone who leaves.** `remove-person` ends what they have open, and the addresses
  of their machines. A person invited under the same name later is a new one. If it
  is interrupted, run it again: `invite` refuses the name until it is done.
- **An address.** `--email` says which mail address is the person's, for an
  adapter that asks. The relay takes your word for it and sends no mail.

The passkey is for the tenant's own address, so a new `label` or `domain` means
inviting everyone again. The port is not part of it.

`[passkeys]` can be used with `[provider]`. The sign-in page then offers both,
and someone who uses both has two accounts. `[access]` is about the provider's
people; of its settings only `blocked` counts for passkeys, by a person's name
or address.

### An identity provider

Register a confidential web application with the redirect address that `add`
printed, `https://home.example.com/oauth/callback`. Everything else comes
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

## Behind CloudFront

A CloudFront distribution can stand in front, so that addresses are plain host
names on port 443 while the relay listens on any port. Keep both `tls_` settings,
leave out `client_ip_header`, and add the client certificate that the
distribution presents, as for the relay's own [`[cloudfront]`](cloudfront.md):

```toml
[public.cloudfront]
origin_client_ca = "/etc/tunnel/public/origin-client-ca.pem"
# SHA-256 of its public key; a second one while you change it
origin_client_spki_sha256 = ["0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"]
```

The listener then ends every connection that does not hold that key before it
reads a request. Use a key of its own, not the one of the device listener. Apps
and browsers have no client certificates: people sign in, and a device proves
its key inside its WebSocket. CloudFront
ends TLS on both sides, so it can read what passes through it.

The [AWS template](../deploy/aws/t3-connect.yaml) has all of these:

| Setting | Why |
| --- | --- |
| Alternate name `*.example.com`, with an ACM certificate | One name for every tenant and address. |
| Managed policies `CachingDisabled` and `AllViewer`, all methods, no function | Answers belong to one person, and `CachingDisabled` also stops one viewer's answer from serving another's request. The relay needs `Host`, `Origin`, `Sec-Fetch-Site`, cookies and `Authorization`. |
| Origin `t3-origin.example.com`, with the relay's wildcard certificate | AWS wants a certificate for the origin's name or the forwarded `Host`. This one is for both. No tenant can take that name. |
| Response timeout 120 s, one connection attempt, keep-alive 20 s | The longest there is; a repeated request would repeat its proof; less than the 30 s after which the relay closes. |
| Error caching 0 s | A machine that is back should not stay away for ten seconds more. |
| Viewer HTTP/2 and 1.1 | Browsers open WebSockets over HTTP/1.1 either way. HTTP/3 would add a protocol and nothing these need. |

Who a client is comes from the last address in `X-Forwarded-For`. CloudFront
[appends](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/RequestAndResponseBehaviorCustomOrigin.html)
the address of the viewer's own connection there, whatever the viewer sent and
whichever policy is set. `CloudFront-Viewer-Address` is there only if the policy
names it, and AWS does not say what happens to one that a viewer sends.
Connections are counted for each address until CloudFront has shown its key;
after that requests are, by the viewer's address, up to 256 at once. The listener
takes 4,096 connections of clients in all. A connector counts among them only
until it has proved its key.

What CloudFront changes. T3 Code is the example, because it was tried:

| What | Behind CloudFront |
| --- | --- |
| A response that sends nothing for 120 s | Ends with 504, or is cut off. T3 Code's event streams send something every 20 s. The relay's own answers take under 10 s. |
| A WebSocket on which the machine sends nothing for 10 minutes | Closed. T3 Code sends a heartbeat every 20 s, and the relay pings connectors every 10 s. A page that a machine serves through its tunnel with a silent WebSocket of its own loses it. |
| A `GET` with a body | 403. T3 Code sends none. |
| Addresses over 8,192 bytes, or 32 KB with all headers | 414 or 494. |
| `Range` on a response without a length | The whole response. |

## Run it

| Command, after `tunnel-relay public` | What it does |
| --- | --- |
| `check --config … --tenant FILE` | Reads a tenant's file and the files it names. Changes nothing. |
| `add`, `update` `--config … --tenant FILE` | Adds a tenant, or replaces its settings. `update` also makes the relay read the secret files again. |
| `check --config …` | Says whether this version of the relay can open every tenant that Redis holds, and names each one that it can't, with the reason. Exits 1 then. Changes nothing, so run the new version's before an update. |
| `suspend`, `resume` `--config … --label NAME` | Stops and starts serving a tenant. Its devices keep their addresses. |
| `remove --config … --label NAME` | Deletes a suspended tenant with every account, address and session. Refuses while it has [cloud machines](cloud-machines.md). |
| `export --config … --label NAME --out FILE` | Writes a suspended tenant with its keys and records to a file, for [another server](shards.md#move-a-customer). This one no longer serves it. |
| `import --config … --in FILE` | Takes it in, suspended. Run it at every relay of a cluster. |
| `take-back --config … --label NAME` | Serves an exported tenant here again, when it was not resumed elsewhere. |
| `list --config …` | Shows every tenant: its label, state, address, ID and number of addresses. One that this version cannot open is `not-open`, and the reason goes to standard error. |
| `addresses --config … --label NAME` | Shows the addresses in a tenant, their owners and who may open them. |
| `remove-address --config … --label NAME --name ADDRESS` | Ends an address and revokes its device. |
| `invite --config … --label NAME --person NAME [--email ADDRESS]` | Prints a link that adds one passkey for a person, new or known. A newer link replaces it. |
| `people --config … --label NAME` | Shows who was invited, and their passkeys. |
| `remove-passkey --config … --label NAME --person NAME --passkey ID` | Removes a lost passkey and ends its person's sign-ins. |
| `remove-person --config … --label NAME --person NAME` | Puts a person out, ends their addresses and pauses their [cloud machines](cloud-machines.md). Can be repeated if it was interrupted. |
| `device-tokens --config … --label NAME (--device NAME \| --devices FILE)` | Prints a one-time token for one device, or for each line of a file, as CSV. For a tenant with [`[managed_devices]`](t3-connect.md#managed-phones). |
| `devices --config … --label NAME` | Shows each device, whether it is enrolled, and its token's state. Never a token. |
| `remove-device --config … --label NAME --device NAME` | Keeps a lost or retired device out from its next request. |

Relays follow a change within seconds and need no restart. Putting someone out
counts from the next request. The connections to the tenant's devices are
closed within seconds, everyone's, and those who are still let in connect again.

Taking a person off
`[access]` ends their sessions and closes the connections to their devices. The
provider is asked only when someone signs in. So with `any_user` or
`email_domains`, a person who was disabled there stays until you name them in
`blocked`.

When the relay refuses someone, its log names the ID and address it refused,
which is what to add.

`key_generation` in a tenant's file replaces its keys, for when one may have
leaked. Every address of that tenant ends with the old ones, and its devices have to
join again. The names are free for them.

Renewed certificate files are picked up within an hour. A restart of Redis is
[the relay's usual matter](operator.md).

## Public addresses

A public address is a catalog record: a name, a tenant, an account, a device,
its service and who may open it. The same atomic scripts write and remove it as
the device and the service, so revoking a device ends its address with it and
nothing has to be reconciled later.

A request for an `owner` or `members` address needs a session of its own there.
A browser is sent to the tenant's sign-in and back; anything else gets 401. The
session is a `__Host-` cookie that the service never sees. Other addresses are
the same site to a browser, so a request that another origin sent is refused,
and so is a page of another site that shows the address in a frame.
Who may enter is checked again at every request.

Unless a tenant's devices are [services of the HTTP
proxy](#as-a-service-of-the-http-proxy), requests are HTTP/1.1 over one tunnel
stream for each connection, so
WebSockets, streaming and large bodies pass through unchanged. The stream
service dials one fixed loopback address on the device. The caller cannot
choose it. Only [connecting through a device](connect.md) names a target, and
that is off by default, for the owner alone, and closed by rules on the device.

The edge calls the relay's own consumer routes with a short-lived credential
that it signs itself. Its key is derived from the shared `state_dir`, so every
relay of a cluster recognises it. No public or consumer listener accepts it.
When a request arrives at a relay that does not own the device, that relay
forwards it as it does any other. The owner then verifies the credential and
checks the grant in the catalog again, and allows only the byte-stream and
HTTP proxy profiles.

The edge sets `x-forwarded-for`, `x-forwarded-proto`, `x-forwarded-host` and
`x-agent-uplink-request`, an opaque ID, and removes any the client sent. The ID
is in `x-t3-relay-request` too, the name T3 Code reads for any server's tunnel.

When the edge itself answers, the response has `agent-uplink-error`, and the
same in `x-t3-relay-error` for T3 Code:

| Status | `agent-uplink-error` | Meaning |
| --- | --- | --- |
| 503 | `device_offline` | No device is connected for this name, or the name is unknown |
| 502 | `service_unreachable` | The device is there and its service does not accept |
| 401 | `sign_in_required` | Not a browser, and not signed in |
| 403 | `other_origin` | Another site sent the request with a person's cookie |
| 504 | `device_timeout` | The device did not answer in time |
| 503 | `busy` | A share is used up; `retry-after` is set |
| 408 | `client_stalled` | The request came too slowly while others waited for [its place](#when-no-place-is-left); `retry-after` is set |

An unknown name and an offline device are deliberately the same answer.

### Timeouts and kept connections

How a relay reaches the services is in a table of its own. Every setting is
optional, and these are the defaults:

```toml
[public.http_forward]
open_timeout_seconds = 7   # 1 to 60
idle_timeout_seconds = 4   # 1 to 300
idle_connections = 8       # 0 to 16
device_return_seconds = 0  # 0 to 10
```

| Setting | What it does | When to change it |
| --- | --- | --- |
| `open_timeout_seconds` | How long a device has to connect to its service. After it, the answer is 504 `device_timeout`. | Raise it for devices far from the relay. A device gives up on its service after five seconds, so below six a service that does not answer shows as 504 and not 502. |
| `idle_timeout_seconds` | How long a connection to a service stays open for the next request. | Keep it below the time after which the service closes an idle connection: five seconds for Node. Above it, more requests meet a closed connection, and a POST that does gets 502. |
| `idle_connections` | How many idle connections each relay keeps for one device. With 0, every request opens one. | Lower it for a service that takes few connections. |
| `device_return_seconds` | How long an app that opens a WebSocket waits for a device that is on its way back. With 0 it is refused at once. | Set it to 5 for T3 Code, whose app otherwise waits longer each time it is refused. See [Apps that are faster than their device](#apps-that-are-faster-than-their-device). |

The first request on a connection goes along with what opens the connection and
takes two trips to the device: one for its check of the request, one for the
answer. A request on a kept connection takes one.

A change needs a restart of the relay. In a cluster, give every relay the same
values. A webhook has eight seconds for its whole delivery, whatever
`open_timeout_seconds` says.

These limits are fixed:

| Limit | Why |
| --- | --- |
| A stream closes after 24 hours | It is a limit on the connection, not on one request as `deadline_seconds` of the relay's own `[http_forward]` is. A shorter one would cut requests off on a connection that is reused. |
| A device's dial, 5 seconds, and a stalled stream, 10 minutes | They are the device's, or the same at both ends |
| A TLS handshake, 10 seconds, a request's headers, 30 seconds, and 4,096 connections | They protect the listener that all tenants share |
| The numbers under [Shares](#shares) | They add up to what a relay and a device admit |
| A webhook's times and sizes | A waiting webhook is claimed for 30 seconds, which must outlast its delivery |

### Apps that are faster than their device

After a restart of the relay, or a break in the network, a device is back within
about three seconds. Its app asks sooner, hears `device_offline`, and waits
before it asks again. With `device_return_seconds = 5` the relay keeps the app's
request until the device is there.

- **What waits:** the opening of a WebSocket, and with T3 Connect an app's
  request for a credential, which comes before it. A page, a webhook and an
  environment's status are answered at once, as without the setting.
- **For which device:** one that left this relay in the last 5 seconds, or, in
  the relay's own first 5 seconds, any that has not been here yet. For a device
  that is off the answer is as fast as ever.
- **How long:** until 5 seconds after the device left or the relay started,
  whenever the request came. After that it goes on as it would have.
- **How many:** 16 for a device, 512 for a tenant and 1,024 for the relay.
  Overflow skips the return wait and continues through ordinary routing.
  A request that waits holds its connection and none of the places under
  [Shares](#shares). The separate cloud readiness option can still apply.

For WebSockets, only an opening with no request body is eligible. The relay wakes
its waiters once it hands the active writer to a socket task. If that handoff
fails, an activated recovery socket can still wake them. Failed joins and
replacing an active socket do not restart the clock.

The relay remembers at most `max_devices` recent departures and as many
devices seen during startup. When the startup list fills, only known recent
departures can make a request wait. Each device event removes up to 256
expired records. The deadline applies even before a record is removed.

Stopping the relay or ending a tenant's streams cancels its pending waits.
Before sending a delayed request, the relay checks the address and access
again. The same device can register a new local port. For a delayed credential
request the relay also checks the client grant, sign-out, device enrollment,
account, machine, link and key again before signing one mint request.

A T3 Connect request has up to five seconds from API entry for readiness, even
if the device return setting is longer. When the separate [cloud machine
check](cloud-machines.md#opening-a-machine-during-startup) is enabled, the
return wait uses at most the first four seconds of those five. That leaves
time for signed health even if a peer report never arrives. The next three
seconds cover access checks and the single mint. A lost mint reply is
ambiguous and the relay does not repeat the request. Status and ordinary
connections keep their own answer timeouts.

In a cluster each relay remembers its own recent departures. Concurrent
waiters share a lookup, with a second between unsuccessful checks while the
lookup stays active. Taking over a cancelled lookup can start one sooner.
Ownership alone cannot wake them. A relay with returning enabled reports a
successful data handoff for the same tenant, device, process, epoch and
session. One bounded writer holds up to 1,024 reports and a Redis record
lasts at most ten seconds. A stale or missing record, an older peer or a full
queue leaves the wait on its existing deadline. Routing and admission still
check ownership. A request cannot wait at a relay that is not listening yet.

`tunnel_relay_public_edge_total{outcome="device_waited_for"}` counts the
requests whose device came. An older relay refuses a file with this setting, so
take the line out before you go back to one.

### As a service of the HTTP proxy

The relay's [HTTP proxy](http-proxy.md) can carry the requests in place of byte
streams. For a tenant with [T3 Connect](t3-connect.md) it does without a setting.
To go back to byte streams, add this to the tenant's file and run
`tunnel-relay public update`:

```toml
[http_proxy]
enabled = false
```

Every device is back within seconds, connected or not, and what is open stays
open. Take the table out to turn it on again.

Any other tenant has byte streams until its file has a table with the [settings
of a service](http-proxy.md#settings-of-a-service). For one with T3 Connect the
table replaces the settings that come with it:

```toml
[http_proxy]
pass_through = true   # required: the service reads its clients' own headers
websockets = true
# request_body_bytes = 104857600
```

Bodies then cross the tunnel [compressed](http-proxy.md#compress-bodies-inside-the-tunnel).
Headers, sign-in and token answers, answers that set a cookie, WebSockets and
bodies that have a coding already are always left alone. If the service answers
with a secret beside text that an outsider can choose, put
`http_body_zstd = false` at the top of the tenant's file, beside `label`. The next
call follows it. Upgrade every relay first: an older one refuses the file.

A device takes the settings when it connects. One that is connected already, or
whose program is older, goes on with byte streams, and nobody has to join again.
After a change of the settings, a device uses byte streams until it reconnects.

**A cluster with relays of two versions.** A request goes through the proxy only
if the relay that the device is connected to has said in Redis that it knows it.
So you can update relays one by one: devices at an older one have byte streams.
The relay asks again right before it opens the request at the other one. If the
device has just gone to an older relay, the caller gets 503 and nothing is sent
there. A further try of a request that waits for the device begins only before its
wait ends. This limit is for further tries: the first one can begin a moment after
it, if its answer from Redis came just in time.

**Going back to an older relay.** Without the table and `http_body_zstd` there is
nothing to undo. Take both out first, also `enabled = false`: an older relay does
not know them and stops serving that tenant, with the reason in its log, until they
are gone. The same holds in a cluster while one relay is older.

`idle_timeout_seconds` and `idle_connections` are about byte streams only.
[Why, what it costs and what comes next](t3-on-http-proxy.md).

### Is the relay well?

`https://relay.example.com/health` answers 200 `{"ok":true}` while the relay
can use its Redis, and otherwise 503:

```json
{"ok": false, "error": "authority_unavailable", "reason": "run_changed"}
```

Watch this address from outside. A page of an app, or a port that is open, says
nothing about the relay. It asks Redis every two seconds, not once for each
request, whether it answers and is still the one this relay was let in to. It
does not try a write.

A relay that cannot use its Redis when it starts does not end; one whose
files or addresses cannot be used does. It gives this
answer to every request for every name, tries again every three seconds, and
starts when it can. The log says what to do. The reasons to know:

| `reason` | Meaning |
| --- | --- |
| `run_changed` | Redis restarted, and nothing here proves that it kept its data |
| `continuity` | Redis does not hold what this relay last wrote: an older copy, or another Redis |
| `persistence` | Redis does not make every write durable |
| `unbound` | The namespace is empty |
| `refused`, `io`, `timeout`, `dns` | Redis cannot be reached |
| `auth`, `noperm`, `reply`, `catalog` | Redis answers, but refuses what the relay asks |
| `check_ended` | The relay's own check ended; restart the relay |

### Requests that wait

A `POST` below an address's `--webhooks` path needs no sign-in. While the device
is away it is answered 202 and kept: for up to a day, 100 for each webhook and
8 MiB for the address, in order. A webhook is the first part of the path after the prefix. One that the
service answers with 429, 500 or 502 to 504, or not within 8 seconds, keeps its
place and is sent again. It holds up no other webhook. One that timed out may arrive twice; relays claim
each webhook before they send it, so nothing else sends it again.
Any other answer ends the wait. What waits belongs to the device it was sent to:
whoever has the name next does not get it.
Only the method, the path, the body and headers that are safe to repeat are
kept. Each carries `x-agent-uplink-delivery`, an ID that stays the same when it
is delivered again, and `x-agent-uplink-received-at`.

## Joining

A **connector token** names a relay, a tenant and a device, and carries a
secret, which the relay does not store. A device uses it like this:

1. It creates its key locally. The private key never leaves the device and the
   relay never derives or sees it.
2. It sends a digest of the token's secret, and a certificate request signed
   with its key.
3. The relay registers that key for the device and answers with a certificate,
   the service to export and the address to connect to.

A device joins before every session, so its certificate is always fresh.
Joining with another key replaces the device's key and revokes the one before,
in one step in the catalog. A key that was replaced is never accepted again,
so of two machines with one token the later one stays and the other is told
`key_replaced`. A token is therefore as sensitive as the device. Revoking the
device ends the token.

A person gets a token in one of two ways:

- `tunnel-exit-node join` shows a code, and a signed-in person approves it in a
  browser after comparing the code and the key's fingerprint;
- an adapter issues one after its own proof, as a T3 Code link does.

After a yes, the address is made when the device comes for it. A command that
was stopped in the meantime leaves nothing behind. Names that an adapter gives
out by itself cannot be asked for with `join`.

Relays whose operator signs certificates offline keep doing so. Joining is off
until the relay has a device authority of its own to sign with.

## Connector protocol

For a program that starts the exit node itself. Version 1.

```sh
tunnel-exit-node connector            # run
tunnel-exit-node connector --version  # {"protocol":1,"version":"..."}
```

| Environment | Meaning |
| --- | --- |
| `RELAY_CONNECTOR_TOKEN` | The connector token. Never an argument, which other users can read |
| `RELAY_CONNECTOR_STATE_DIR` | A private directory for the device's key |
| `RELAY_CONNECTOR_PROXY` | Optional, `http://host:port` |
| `NODE_EXTRA_CA_CERTS` | Optional PEM, trusted beside the public CAs |
| `RELAY_CONNECTOR_SEALED` | Optional: `off` (the default), `on` or `only`. Take [connections that the relay cannot read](end-to-end-encryption.md#the-machines-end), an experiment |
| `RELAY_CONNECTOR_SEALED_ORIGIN` | The loopback address those lead to, such as `127.0.0.1:3000`. Needed unless that is off |
| `RELAY_CONNECTOR_DIRECT` | Optional, when those are `on` or `only`: an address and a port of this machine, such as `0.0.0.0:7443`, to take them [without the relay](end-to-end-encryption.md#without-the-relay) too. On a café's Wi-Fi strangers can try to connect there, so a computer that travels should have its Tailscale address here, or nothing |
| `RELAY_CONNECTOR_DIRECT_FROM` | Optional: `near` (the default), for [addresses that look near](end-to-end-encryption.md#without-the-relay), or `anywhere` |
| `RELAY_CONNECTOR_DIRECT_AT` | Optional: hosts with ports that lead there as well, with commas between, for apps to be told |

Standard output has one JSON object on each line and nothing else. Standard
error is text for people and has no meaning. A reader ignores events and
members it does not know, so version 1 can grow.

| `event` | Members | When |
| --- | --- | --- |
| `started` | `protocol`, `version` | First line |
| `connected` | `hostname`, `origin` | A session is ready to serve |
| `disconnected` | `code`: `relay_unavailable`, `session_failed` or `session_ended`; `retryInMs` | The session ended; the connector retries by itself |
| `origin` | `origin` | The relay moved the service to another loopback address |
| `rejected` | `code`: `token_unknown`, `device_revoked`, or `key_replaced` when another machine joined with this token later | Only a new token helps. The connector keeps retrying slowly |
| `sealed` | `key`, `only` | The machine takes connections that the relay cannot read. `key` is the fingerprint of its key |
| `direct` | `at` | It takes them itself too. These are the hosts and ports that it tells the apps it let in |
| `app_approved` | `id`, `name` | An app used an invite. The name is what the app calls itself |
| `heartbeat` | `connected` | Every 15 seconds. Three missing ones mean that it hangs |

The connector ends on `SIGTERM`, or when its standard input closes if it was
started with `--stop-on-stdin-close`, which is how to stop it on Windows.

## Design

One listener has three jobs, and the host name decides which: a tenant's
address, a public address, or `relay.<domain>`, where every connector keeps its
session.

| Native, in `tunnel-public` | An adapter, such as `t3-connect` |
| --- | --- |
| Public names, the listener, forwarding, shares | The other program's API and errors |
| Tenants: directory, settings, commands | Its own table in a tenant's file |
| Sign-in: the OAuth server and the provider client | Its client IDs and scopes, as data |
| Joining, connector tokens, the connector protocol | Whatever ends in a connector token |
| Requests held while a device is away | The envelope the program expects around one |

An adapter depends on the native crates, so Cargo refuses a dependency the
other way round.

### In the relay

The relay has one actor, one catalog and one Redis. A tenant here is a
tenant of the catalog, an account there is a user that owns its devices, and
the tenant's edge is one more user and the only consumer.

`tunnel-public` does not depend on the relay's crate. The relay gives it
routers over the running actor, built from the same code as its own:

- consumer routes that take only a token the edge signs for one tenant: one
  set serves only the byte-stream profile, the other is the dedicated HTTP
  proxy. They are never on a socket;
- device routes that take only key proofs under the public services' own
  device authority, for `relay.<domain>`.

The relay's public routes know neither the edge's key nor that authority nor
the profile, and these know nothing of the relay's provider or device
CA. So neither side's credentials mean anything to the other, and a relay
without the table runs what it ran before.

They share a listener with each other and not with the relay's own. Those ask
devices for a client certificate, or are dedicated to a proxy that takes any
host name, and would have to give that up.

The relay's `oidc_*` settings are not used for sign-in. They only say whose
tokens to accept. Signing people in takes a client registered with a provider,
and each tenant has its own.

`relay-napi` is built without the `public` feature, because an embedded
relay has no listener for it.

### Tenants

Each tenant has its own address. Four layouts were compared, and what T3
Code does was one of the measures:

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

- a tenant's address is in every token its devices have. To rename a tenant,
  its devices join again;
- tenants and addresses are sibling names, so to a browser they are one site.
  The sign-in cookie is a `__Host-` cookie, which a sibling can neither set nor
  read, and every form checks the origin it was sent from. Tenants that must
  not share a site need separate relays.

The tenant's label is part of an address's name, so a name leads to one tenant
before anything is looked up.

### Signing in

The relay is an OAuth server and a client of the tenant's provider.
Apps see one sign-in whatever the provider is, and what a provider lacks (a
device flow, public clients, OpenID) is made up for in between.

Its clients are the addresses themselves, devices that show a code, and
whatever apps an adapter names, each with the redirect addresses it may use.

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
  before works until the app has used the access token that came with its
  replacement, and for a minute at least, because an answer can be lost for as
  long as a phone is offline. An older one ends the sign-in. A sign-in ends
  after 30 days without use, and after `session_days`.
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
  domain above it is never used: addresses are sibling names, and whatever
  runs behind one could otherwise ask for the same passkeys.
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
  they were given before that counts no more, a visit to an address or a request
  they approved included. The operator's command sets that time, so its clock has to agree
  with the relay's. Their account is a random ID, so neither a provider's
  person nor a later one of the same name can become them.
- **The pages** have the rules of the other sign-in pages: this very origin,
  the browser that was asked, once, within ten minutes, and the same limits on
  size, time and attempts. A page carries its question and sends the answer in
  a form. Its one script is allowed by its hash, and it fetches nothing. A page
  that whoever opened it could swap under someone's finger, for an invitation
  or a device code, is cut off from them (`Cross-Origin-Opener-Policy`).
- **The apps** need no change. One opens the relay's sign-in page in a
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

### Shares

The public routes admit `max_streams` streams, apart from what the relay's own
routes admit, so neither can use up the other's. Unless `[public]` sets it
(512 to 65,536), that is one for each device the relay has room for
(`max_devices`), and 512 at least. The numbers below are for 512; a larger
number raises only the first two. Anyone who knows the name of a
`service` address can open a stream, because the service signs people in. So every open request
counts against several shares, and one over any of them gets 503:

| Share | Streams |
| --- | --- |
| All clients | 384 |
| Kept for each tenant | 32, or an equal part of half of them all when there are more than six tenants |
| One account's devices | 128 |
| One device, of the 64 it takes | 48 |
| One client, an IPv4 address or an IPv6 /64 | 96 |
| One client at one device | 32 |

Clients have three quarters of the streams. What is left over is for the relay's own requests, held webhooks among them. A client also gets 256 connections. A WebSocket gives its stream back once
its service has ended it, whether or not the client takes notice. A socket that
says it is a connector and has not proved a key counts against its network's
share when a connector has enrolled from there, and against one small share for
all other networks when none has. Once the key is proved, the socket counts
against neither, nor against its address, so a site may have any number of
machines behind one address.

#### When no place is left

A client can hold a place without using it: it starts an upload and stops, or asks for a file and doesn't read it.
That is fine while there are others. When a request finds none, such a place goes to it at once:

- It has to be the client's turn, to send more or to read more. Whoever waits for the service is left alone, as with a
  chat, an event stream, a WebSocket or a long question.
- First those go whose client did nothing for three seconds, or less than 8 KiB a second. So on a full device a client
  with a link below 64 kbit/s can lose its place in the middle of a big transfer.
- After them, one of a site that has four places at the device or more, and more than the one that asks. A site is an
  IPv4 address or an IPv6 /48. A site with eight places or more gets nobody else's.

Whoever loses a place gets 408 `client_stalled`, or an answer that breaks off. Many sites that each have few places
and keep moving can still fill a device.

Connectors are devices of the relay and count against its `max_devices`. On a
relay with other devices they can have three quarters of it.

### Redis and keys

The keys start with `{public:<namespace>:<tenant>}:`. What must change together
is one JSON document. A change is computed in Rust and written by one script
only if every document it was computed from is unchanged; otherwise it is
computed again. Sign-ins, replay guards, rate limits and held requests have
their own keys with an expiry. The relay's catalog, with the addresses, is
beside them in the same namespace.

Every other key is derived from one secret in `state_dir` with the tenant's ID
and `key_generation`, so a tenant needs no key files of its own. Redis holds
nothing that opens a tunnel. Device certificates come from the public services'
own ML-DSA-65 authority, one for each session.

## Limits

- A person cannot add a second passkey alone, or get back in without one: an
  operator invites them again.
- A WebSocket or other stream closes after 24 hours.
- The numbers under [Shares](#shares).
- Clients reach the edge over HTTP/1.1.
- Each relay of a cluster counts its own clients and streams, so a cluster of
  two allows twice as many. Every relay needs `[public]` with the same `domain`
  and the same files in `state_dir`.
- There is no limit on a tenant's devices altogether, only on each account's. A
  tenant with `any_user` can take the places of others' devices.
- Connectors of a suspended tenant, or of someone who was taken off, stay
  connected and count against `max_devices`, but nothing is sent to them.
