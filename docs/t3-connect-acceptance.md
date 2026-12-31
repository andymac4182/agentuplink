# T3 Connect: what has to hold before anyone is invited

One list for the whole path, from an invitation to a server that restarts.
Nobody but the operator gets an invitation to a relay until every line has passed
on that relay.

| Column | Where a line was tried |
| --- | --- |
| **AWS** | The deployed demo: real CloudFront, DNS, certificates and devices |
| **Copy** | The demo as `deploy/aws` lays it out, with its scripts and Redis settings, on one Linux machine. Stand-ins take the place of CloudFront, DNS and AWS's own services |
| **Check** | [`scripts/t3-connect/accept.mjs`](../scripts/t3-connect/accept.mjs), which anyone can run. It has the same stand-in for CloudFront |

`yes` passed, `no` failed, `open` was not tried there, and `—` cannot be shown
there. In the last two, T3 Code's own host and client library run from a checkout
of [our fork](https://github.com/andymac4182/t3code), and passkeys are made in
software. No app has a screen there. Results are from 26 December 2026, a relay
built from `7c38717d` and T3 Code `459857a9`; the copy ran `2bd98b22` and T3 Code
`71e1e655`. Every line of the check passed again later that day with the published
files of `v0.1.0-main.51872468459.634a94ffe06f`, the first release in which line 24
passes, and line 24 on the copy too.

T3 Connect answers on the AWS demo, behind the real CloudFront, since 26
December. The [six questions](../deploy/aws/t3-connect-check.sh) put to it there
passed: its addresses, what it refuses, and that a machine can open a WebSocket.
None of them is a line of this list. Nobody has signed in there yet.

## Standard T3 Connect parity

T3C-74 uses [T3 Code v0.1.18](https://github.com/pingdotgg/t3code/tree/54edf6af83e72fefa86c2977afdd762b9075101c)
as the initial stable source baseline for the client, host and reference relay.
The upstream deployment's running build still needs to be identified. A source
comparison found 41 reference method and path pairs in the Agent Uplink OpenAPI
specification. Each operation still needs response, state and failure checks
against both deployments.

| Surface | Initial acceptance scope |
| --- | --- |
| Account and entitlement | Sign-in and sign-out, account switching, device listing, host limits, and linking or unlinking T3 Chat. |
| Host setup and lifecycle | Desktop and headless setup, unattended startup, join requests, approval codes, notice preferences, cancellation, rename, unlink, re-enroll and reconnect. |
| Access and transport | New-device approval, device revocation and scoped access, automatic direct routes, route ordering and direct pairing, preview forwarding and reconnection on route changes. |
| Environment settings | Account discovery, per-client environment visibility, local environment settings, routing preferences and load balancing. |
| Activity and automations | Push, mobile activity, webhook forwarding and offline handling, account lifecycle events and the reference telemetry behavior. |
| Settings lifecycle | Each client and server setting's name, default, accepted values, validation errors, persistence across restarts and compatibility across upgrades. |

[Reference user workflows](https://github.com/pingdotgg/t3code/blob/54edf6af83e72fefa86c2977afdd762b9075101c/docs/user/remote-access.md)
and the [reference relay contract](https://github.com/pingdotgg/t3code/blob/54edf6af83e72fefa86c2977afdd762b9075101c/packages/contracts/src/relay.ts)
seed the inventory. Agent Uplink already documents three operations that return
501, covering T3 Chat link requests, mobile telemetry ingest and Clerk account
webhooks. Track each as a behavior gap and verify the settings and workflows on
the deployed relay with supported web, desktop, CLI and mobile clients.
[Agent Uplink API](t3-connect-api.md#not-supported)

### Initial settings inventory

| Reference setting | Default at the pinned revision | Parity check on upgraded and fresh installations |
| --- | --- | --- |
| `requireConnectDeviceApproval` | Off | Persist the host choice. Check managed policy, older hosts and approval and revocation from desktop and phone. |
| `enablePreviewTunnel` | On | Persist the host choice. Check managed overrides, capability detection and forwarded previews after reconnect. |
| `environmentName` | Empty, which uses the machine name | Match validation and propagate the name to linked clients, including after relinking. |
| `hostRequestNotificationsEnabled` | On | Persist the per-client toggle and verify notification muting and pending requests independently. |
| `notificationMode`, `inAppNotificationsEnabled` and `notificationsOnlyWhenNeeded` | `off`, off and off | Verify the four notification modes and the two independent client preferences. Check delivery with the app active, in the background and after reconnect. |
| `loadBalancingEnabled` and `loadBalancingWeights` | Off and an empty map. An unweighted candidate uses 50. | Preserve integer weights from 0 to 100 and reject out-of-range or fractional values. Verify weight zero excludes automatic routing while manual selection still works. |
| Managed tunnel | Unlinked on a fresh host. Ordinary `t3 connect link` requests a managed tunnel. `--publish-only` requests an activity-only link. | Verify both link modes, scope checks for switching and relinking, and loss and restoration of reachability. Exercise the case where activity publication requires a relink from the host. |
| Disabled and removed environments on a client | Empty disabled list and no removal entries | Verify that a disabled environment stays disconnected on that client. A removed environment stays out of discovery until explicitly added again or the user signs out. Exercise another client on the same account. |
| Saved route order and remembered last route | Responsive route selection and no remembered route on a fresh client | Reorder saved routes, reconnect through the remembered route, and verify that an explicit reorder clears that preference. Check fallback and return to a higher-priority route during an active session. Compare invalid route-list errors. |
| Desktop `localEnvironmentEnabled` | On | With the local environment off, verify that remote hosts remain usable through restart and upgrade while the desktop leaves the local server and incoming connections off. |
| `publishAgentActivity` | Off on an unconfigured host | Test enabling, disabling, persistence, authorization and behavior when the managed tunnel changes. |
| `holdWebhooksWhileOffline` | Off on an unconfigured host | Check support detection and persistence. Verify bounded delivery after reconnect and cancellation after unlink. |

The baseline comes from the [reference settings schema](https://github.com/pingdotgg/t3code/blob/54edf6af83e72fefa86c2977afdd762b9075101c/packages/contracts/src/settings.ts),
[host link state](https://github.com/pingdotgg/t3code/blob/54edf6af83e72fefa86c2977afdd762b9075101c/apps/server/src/cloud/CloudLink.ts),
[access settings](https://github.com/pingdotgg/t3code/blob/54edf6af83e72fefa86c2977afdd762b9075101c/packages/client-runtime/src/accessSettings.ts),
[stored connection settings](https://github.com/pingdotgg/t3code/blob/54edf6af83e72fefa86c2977afdd762b9075101c/packages/client-runtime/src/platform/storageDocument.ts),
[route registry](https://github.com/pingdotgg/t3code/blob/54edf6af83e72fefa86c2977afdd762b9075101c/packages/client-runtime/src/connection/registry.ts),
and [desktop settings](https://github.com/pingdotgg/t3code/blob/54edf6af83e72fefa86c2977afdd762b9075101c/apps/desktop/src/settings/DesktopAppSettings.ts).
Agent Uplink advertises the link-preferences route. Verify behavior through the
host and clients in addition to the relay route.

The December 29 AWS discovery check at
[the demo tenant](https://andymac4182.t3.agentuplink.dev/.well-known/openid-configuration)
confirmed T3 Connect v1, OAuth discovery, authorization code and device
grants, refresh tokens, and S256 PKCE. The tenant advertises
`push_notifications: false` and `managed_devices: false`. Unauthenticated
device listing in v1 and v2, environment listing, T3 Chat link status, and
host-request listing all returned 401. This records current availability
and authorization behavior. Authenticated settings and workflow parity
still need separate verification.

### Deployed host settings check

On 29 December, a temporary tenant on the AWS demo (`8a1dcbc8`) linked a
clean T3 Code fork snapshot at `9c005d9c4c` using the release's macOS
connector. An authorized client read and wrote settings through the host's
WebSocket RPC. Approval started off, previews started on, and the
environment name was empty. The host trimmed a valid name and rejected a
65-character name while preserving the saved values.

After a restart the synthetic host kept the same environment ID, the changed
name, and the disabled preview setting. The client then enabled and read
back the device approval setting and restored the three original values.
A second isolated tenant exercised the preview toggle against a synthetic
HTTP service bound to the test host's loopback address. With previews on,
the remote client received HTTP 200 and the expected response bytes. Switching
previews off closed the active preview on the client and at the service.
A new preview was refused before reaching the service, while the client's
ordinary settings calls still worked. Re-enabling previews restored the
expected response. The temporary tenant was then removed.

A third isolated tenant enabled device approval using the host setting. A
synthetic mobile client was held before sign-in to the host, and the
verification code matched the host's pending request. Approval from the
host CLI let the same device key access the host. Revocation closed its
active WebSocket and refused its next connection. The owner's existing
access still worked. The temporary tenant was removed.

Managed policy overrides and the remaining settings and clients in the
parity matrix still need their own checks.

### Managed and activity-only link discovery

On 30 December the AWS demo advertised a managed host as `t3_relay`, and
the pinned T3 Code fork at `9c005d9c4c` reached that host through the
connector. A separate host using `--publish-only` advertised a `manual`
loopback endpoint for its own account. It started no managed connector,
and the other account's machine list stayed separate. The temporary tenant
was removed.

The pinned stock T3 Code v0.1.18 contract accepts `t3_relay` on the wire,
but its [managed-tunnel setting logic](https://github.com/pingdotgg/t3code/blob/54edf6af83e72fefa86c2977afdd762b9075101c/packages/client-runtime/src/t3ConnectState.ts)
recognizes only `cloudflare_tunnel` as a managed provider when discovery
supplies a provider. Evaluating both pinned helpers with the demo's
`t3_relay` value returned false in stock and true in the fork. This
leaves stock-client managed-tunnel settings parity open. Activity delivery
itself remains a separate acceptance check.

## Self-service passkey signup

T3C-75 is open. On the public trial, a first-time tester can create an account
by registering a passkey and enter their own test environment. Signup requires
no email address, name, other personal details, invitation, operator-created
account or manual approval. Test this from a fresh browser, then sign out and
use the registered passkey to return. Confirm that a second tester receives
separate access and cannot view the first tester's test data.

## Signing in

| | Line | What proves it | AWS | Copy | Check |
| --- | --- | --- | --- | --- | --- |
| 1 | An invitation adds a passkey, once | The second use of a link is refused | yes | yes | yes |
| 2 | The passkey signs a person in again | A new sign-in without an invitation | yes | yes | yes |
| 3 | A real passkey does both | A phone or laptop, in its browser, with its own prompt | open | — | — |
| 4 | The desktop and phone apps sign in | Each app, built from the fork, comes back from its browser signed in | open | — | — |

## Machines

| | Line | What proves it | AWS | Copy | Check |
| --- | --- | --- | --- | --- | --- |
| 5 | `t3 connect link` links a machine and it comes online | T3 Code lists it, and its client calls it over its WebSocket | yes | yes | yes |
| 6 | The same on a Mac, with the released files | The connector of the release, as macOS lets it run | open | — | — |
| 7 | A pairing code adds an app without an account, once | The second use is refused | yes | yes | yes |
| 8 | Web, desktop and phone open the machine and work on it | A turn with an agent, a terminal and a diff, in each | open | — | — |

After a new machine's first `t3 serve`, up to 30 seconds pass before it is
online: T3 Code waits a random time, so that many machines do not register at
once. It does not wait when it starts again on the same port.

## Two people in one tenant

| | Line | What proves it | AWS | Copy | Check |
| --- | --- | --- | --- | --- | --- |
| 9 | Each sees only their own machine | Both lists | yes | yes | yes |
| 10 | Neither gets to the other's | Status, connect and unlink with the other's machine id are refused, and its address says `authenticated: false` | yes | yes | yes |
| 11 | A person who is removed loses everything at once | What they had open closes within 10 seconds. Signing in, listing and connecting are refused | yes | yes | yes |
| 12 | Nobody else loses anything by it | The other person's app works again at once | yes | yes | yes |

For line 12: the relay cannot tell whose an open connection is, so a removal ends
every open connection of the tenant. The apps open theirs again by themselves,
which took under two seconds.

## Size

| | Line | What proves it | AWS | Copy | Check |
| --- | --- | --- | --- | --- | --- |
| 13 | A long conversation opens and is read to its beginning | 200 messages, 12 MB: its end shows within a second, all of it within five | yes | yes | yes |
| 14 | A file of 50 MiB, the largest T3 Code takes here, is uploaded | The host takes it. One of 60 MiB is refused with a reason | [yes](#december-29-deployed-smoke) | yes | yes |
| 15 | An app stays usable when it is left open for a day | Past the hour a sign-in token lasts, and the 24 hours a stream may | open | — | — |

## When things break

An app is open with a terminal that counts. Nobody helps. The app has to work
again within 60 seconds, and the terminal has to have gone on. The time is how
long that took after the fault was over, in the check.

| | Line | Took | AWS | Copy | Check |
| --- | --- | --- | --- | --- | --- |
| 16 | The relay restarts | 2 s | yes | yes | yes |
| 17 | CloudFront closes every connection | 2 s | yes | yes | yes |
| 18 | The exit node on a machine is killed | 2 s | yes | yes | yes |
| 19 | T3 Code's host is killed and started again; it keeps its address | — | yes | yes | yes |
| 20 | A machine has no network for 20 s, and for 100 s | 2 s | yes | yes | yes |
| 21 | A machine sleeps for 60 s | 3 s | yes | open | yes |
| 22 | A phone changes from Wi-Fi to mobile data, and a laptop's lid is closed | — | open | — | — |
| 23 | Redis restarts and keeps its data | 2 to 12 s | yes | yes | yes |
| 24 | The server restarts: Redis and the relay | 2 to 29 s | yes | yes | yes |
| 25 | An unattended package upgrade on the server | — | open | — | — |

- **Line 23** needs `redis_restart_continuity_seconds` in `relay.toml`. `prepare.py`
  and `t3-connect.sh enable` set it since 26 December. A relay that was set up
  before has to be given it.
- **Line 24** was M6-C82 in [tasks.md](tasks.md), which took the AWS demo down
  from 24 to 26 December, when an automatic upgrade restarted both. It passes
  with the file in which a relay keeps its last token. `install-services.sh` and
  `t3-connect.sh enable` set it up, `enable` also on a server that has T3 Connect
  already. By hand it takes [these settings](operator.md#an-existing-server).
  Without them an operator runs
  `rebind-redis-run --redis-restarted-in-place`.

## The run on AWS

On 26 December 2026 the check ran against the AWS demo, on
`v0.1.0-main.51872468459.634a94ffe06f`, in the tenant `check`, with every part.
Both people and their machines were on one Mac in Australia, with the release's
connector for macOS and T3 Code `459857a9`; the relay is in us-east-1. 14 of its
15 steps passed, which are 17 of the 18 lines.

- **Line 14 failed.** The upload of 50 MiB was not done within the 120 seconds
  the check gives it. With 900 seconds, and nothing else changed, it passed: the
  step took 167 seconds, and the larger file was refused with its reason. So it
  is slow over that distance and not stuck. [Where the time
  goes](#where-the-time-goes-from-far-away) was measured afterwards.
- **Line 13 passed, but not in the time the line names.** The end of the
  conversation showed after 4 and 7 seconds, all of it after 30 and 34.
- **How long each took to work again**, after the fault was over, and counted
  from when the app was cut off:

  | Line | | After the fault | After the cut |
  | --- | --- | --- | --- |
  | 16 | The relay restarts | 10 s | 17 s |
  | 17 | CloudFront closes every connection | 11 s | 17 s |
  | 18 | The exit node is killed | 11 s | 11 s |
  | 20 | No network for 20 s | 11 s | 11 s |
  | 20 | No network for 100 s | 14 s | 84 s |
  | 21 | Asleep for 60 s | 15 s | 45 s |
  | 23 | Redis restarts | 9 s | 14 s |
  | 24 | Redis and the relay restart | 10 s | 19 s |

  The terminal went on in each. These are five times the check's own on one
  machine; most of it is the app noticing and connecting again from far away.
- **What others saw.** A probe asked the demo's relay and another tenant every
  two seconds through the 14 minutes. Each missed answers once, for at most 9
  seconds, at line 24. The three shorter breaks fell between two questions.
  Afterwards the other tenant answered its
  [six questions](../deploy/aws/t3-connect-check.sh) and the demo its own check.
- **The tenant is gone.** `end` deleted it both times; `list` shows the other
  tenant alone, with its file and the relay's keys unchanged.

Lines 3, 4, 6, 8, 14, 15, 22 and 25 were open after that run.

### December 29 deployed smoke

Against `v0.1.0-main.52474551617.8a1dcbc88d0a`, the invitation and passkey
sign-in, link and connect, two-user machine isolation, and one-time pairing-code
checks passed using the released macOS connector and T3 Code fork
`9c005d9c4c`. The 50 MiB upload again exceeded the 120-second step deadline.
The six-minute harness deadline expired before it reported a conversation
history result. The run used its own temporary tenant and caused no relay or
Redis restarts. After removal, the temporary tenant returned 421 and the
demo relay still reported ready.

The single-machine diagnostic on the same release returned HTTP 204 for
1 MiB in 3.9 seconds and for 50 MiB in 116.4 seconds. The earlier 120-second
deadline miss and this result left little margin. A separate 60 MiB retry
reported an HTTP/2 stream reset after 2.2 seconds before receiving an HTTP
status.

The demo serves both T3 Connect and the relay's own listeners. Its relay
configuration omitted the [wide-window settings](public-services.md) for
that mode. After checking the candidate configuration, backing up the
original and restarting the relay, the same diagnostic returned HTTP 204
for 1 MiB in 2.5 seconds and for 50 MiB in 18.7 seconds. The 60 MiB request
still closed its HTTP/2 stream before the client observed the required 413
and reason. The guest smoke passed
after the restart, the temporary tenant was removed, and the relay reported
ready.

A follow-up on the same release used separate signed upload URLs for each
60 MiB request. Curl received HTTP 413 and the origin's size-limit message
over HTTP/1.1 in 2.1 seconds and over HTTP/2 in 1.8 seconds. An HTTP/1.1
request with `Expect: 100-continue` also received the message in 1.9 seconds.
An isolated Chrome 159 probe using Playwright then exercised both sides
of line 14 in one browser session over HTTP/2. The 50 MiB request returned
HTTP 204 in 17.9 seconds. The 60 MiB request returned HTTP 413 and the
size-limit message in 2.2 seconds. The session used a temporary tenant,
which returned 421 after removal. The older Node 26.0.0 fetch harness had
reported stream closure on the oversized request.

### December 29 hosted T3 Code integration

The [hosted T3 Code job](https://github.com/andymac4182/agentuplink/actions/runs/52528617371)
passed at Agent Uplink `31752ea0` against the pinned T3 Code fork
`061f64d7`. It exercised a real T3 Code host with Redis in both the direct
fixture and the CloudFront stand-in. Browser sign-in, machine linking,
WebSocket calls, pairing, reconnect after relay restart, keeping a machine's
address across a host restart, and unlinking passed in both fixtures. The
CloudFront stand-in also matched 45 operations in the pinned fork's contract.
[Standard T3 Connect parity](#standard-t3-connect-parity) remains open.

### December 31 replacing a machine link

Agent Uplink `de3042e66` passed all 14 checks in each of two local runs
with T3 Code `6140f856e3`, Node 26.15.1 and disposable Redis. One used the
OpenID provider and one used a software passkey behind the CloudFront
stand-in. Both checked 45 operations, signed in, connected over WebSocket,
paired an app, restarted the relay and host, then removed the link.

In each run a signed-in user approved the same host again. The test kept
the timestamp from the first link, sent a conditional delete with that
value and required the relay to return `ok: false`. The client listed the
replacement with the new timestamp and made another call to the host.
A separate control exercised both matching and stale timestamps.
These results cover the fork and the local fixtures. They do not establish
hosted edge behavior or parity with every T3 Code release.

## The released files on a Mac

On 26 December 2026 the connector of `v0.1.0-main.51887027534.fd4de2bdaca8` for
Apple silicon was tried on macOS 27.0 as someone gets it who downloads it with a
browser. **macOS did not let it run**, so line 6 stays open and no machine was
linked.

| What | Result |
| --- | --- |
| The checksum | matches |
| The mark of a browser's download, set by hand on the archive | `tar` in a terminal passed it on to the programs in it |
| Signature | ad hoc, from the linker; no Apple developer |
| `spctl --assess --type execute` | `rejected` |
| `tunnel-exit-node --version` | killed at once, exit 137. The log says that a prompt was shown, of the kind `NotDeveloperID` |

That try stopped at the block, and no security setting was changed.

**Without the mark, the same file runs.** Later that day the owner downloaded it with
`curl`, cleared its attributes with `xattr -cr`, and ran it. Its programs, compared
byte for byte with the archive's, then passed the 10 steps of `accept.mjs use machine`
on that Mac, with a relay of the same release: two machines linked and opened, the
connector killed, the network gone for 20 and for 100 seconds, a machine asleep, and
T3 Code's host started again. A connector and relay built on that Mac from `afc0a901` passed
the same 10. Neither is line 6, which is about a copy from a browser.

On 29 December, Gatekeeper also rejected the connector from both macOS
archives of the newer demo release `v0.1.0-main.52474551617.8a1dcbc88d0a`.
The Apple silicon connector had an ad hoc signature and the Intel connector
had no signature. The repository's signing environment now allows only
`main`. Line 6 still needs a Developer ID signed, notarized archive and a
browser-download test ([release-signing.md](release-signing.md), T3C-57).

## The web app on AWS

On 26 December 2026 T3 Code's web app, from the fork at `c7ce4ce1`, was driven
against the AWS demo in a real Chrome without a screen, with a passkey device
made in software for each of two people, again in the tenant `check`. This is
the web third of lines 4 and 8, without a person's own passkey; the Mac and
phone apps are not in it, so both lines stay open.

| What | Result |
| --- | --- |
| An invitation adds a passkey in the browser; the used link is refused | yes |
| `t3 connect link`, approved in the browser with the passkey | yes: "Authorized as one", and other devices could reach the machine |
| **Use your own server**, **Sign in**, **Use a passkey**, **Yes, sign in** | yes: the app came back signed in by itself, and listed the machine as connected |
| A project on the machine, a message, and its answer | yes: the answer showed 4 s after sending |
| A terminal on the machine, and the diff | yes: `ls` ran there, and the diff showed the new file |
| The second person, signed in the same way, sees no machine | yes |
| The second person opens the address of the first's conversation | yes: nothing of it is shown, and their app does not go to that machine |
| The machine's own address, for either person's browser | `authenticated: false` |

The web app ran on a T3 Code host that was not the linked machine, so everything
it showed of that machine came through the relay.

- **Anyone who has a machine's address can read its description** without
  signing in: `/.well-known/t3/environment` there answers with the name the
  machine was given, which by default is the computer's own, its system, and
  T3 Code's version. T3 Code decides that, not the relay. The address has 16
  random characters and is shown to its owner only.
- After the tenant was deleted, the app said that the machine was reconnecting
  and that T3 Connect returned an error.

### Where the time goes from far away

Measured on 26 December 2026 on one Linux machine, with every packet between
CloudFront's stand-in and the relay held for 103 ms each way, no loss, and T3
Code `fcc9fa13`. **Nearly all of it was waiting.** A stream could have 128 KiB
under way, so it moved that much for each round trip, whatever the line could
carry. The relay has had wider windows for public addresses, but the connector
never asked for them. Since T3C-58 it does:

| | Before | After | No delay, before |
| --- | --- | --- | --- |
| A file of 50 MiB, 21 times in a row after | 141 s | 15 to 18 s | under 13 s, with the refusal of a larger one |
| The conversation: its end | 3.0 s | 2.5 to 3.0 s | 0.5 s |
| The conversation: all of it | 20.5 s | 9.5 to 10 s | 3.5 s |
| A small call during the upload, median and 95th percentile | 471 and 699 ms (on the slower line below) | 470 and 716 ms | |

- **Both ends have to be new.** With only the relay or only the connector
  changed, 10 MiB still took 28 s.
- **The line's own speed stays.** With 20 Mbit/s up and 50 down, 50 MiB took
  30 s, and 23 s over plain TCP. An upload that fills a line makes the
  other calls on it wait: there the 95th percentile was 2.0 s. Before, it never
  got that fast.
- **The conversation is still over the five seconds of line 13.** T3 Code asks
  for its six pages one after the other, and each waits for a few round trips.
- **An upload moves one window of 1 MiB for each round trip**, about 4 MB/s
  here, after two seconds in which the connection picks up speed. The exit node
  also stops reading while it
  [renews its permission](protocol.md#authorization-deadlines-during-transfer),
  but a trial that read on was no faster: 15.8 and 14.5 s for 50 MiB.
- **Apps that were only open took room** until T3C-70. Each kept 1 MiB, so
  with three of them every new request started with half a window. With
  seven more apps open, 20 MiB took 13.0 s, and now 7.6 s, as with none. A
  preview, which T3 Code sends over a WebSocket, pays for it with about 1.4 s
  at its start: 9.4 to 10.1 s for 20 MiB, before 8.1 to 8.7 s.

## Only the deployed relay or a real device can show

Lines 3, 4, 6, 8, 15, 22 and 25: [the run sheet](t3-connect-run-sheet.md) says
how to go through them. Of the others, CloudFront, DNS, the
certificates and their renewal, and the release's own build for the server's
processor are new there, so every line is run again on it.

## Run the check

It needs what [`verify.mjs --cloudfront`](t3-connect.md#how-it-is-tested) needs,
and `redis-server` in place of a running Redis. It takes about seven minutes.

```sh
cargo build --locked -p tunnel-relay -p tunnel-exit-node
node scripts/t3-connect/accept.mjs ../t3code                # everything
node scripts/t3-connect/accept.mjs ../t3code redis reboot   # joining, and these parts
```

One part, `day`, goes alone and takes 25 hours, or as long as `--hours` says:

```sh
node scripts/t3-connect/accept.mjs ../t3code day > day.log
```

It is line 15 without a screen: T3 Code's client library holds one connection with
a terminal that counts, and renews its sign-in every 55 minutes. Whatever closes or
stands still is written down with its time and opened again. It fails at the end if
anything took longer than 60 seconds, or stood still without the app being told.

Day-long runs are on hold. The only one so far was stopped after 5 h 55 min on
2026-12-26: five hourly closes, each working again in 2 to 3 seconds. It did not reach
the 24 hours of a stream, so line 15 stays open.

`limits` shows the limits of a day in under 20 minutes. It also goes alone, and needs
programs built with the feature `short-limits`, which a release build refuses:

```sh
cargo build --locked -p tunnel-relay -p tunnel-exit-node \
  --features tunnel-relay/short-limits,tunnel-exit-node/short-limits
node scripts/t3-connect/accept.mjs ../t3code limits
T3_CONNECT_TEST_BYTE_STREAMS=1 node scripts/t3-connect/accept.mjs ../t3code limits
```

A connection then lasts 90 seconds in place of 24 hours, a sign-in's token 2 minutes
in place of an hour, and a session of T3 Code's host on the second machine 45 seconds
in place of an hour. Two apps load pages of 1 MiB without a pause while CloudFront
closes everything, 200 apps vanish in the middle of opening, a connector is killed,
Redis restarts and a machine loses its network, five times each; then the relay is
killed. It fails if

- an app does not work again within 60 seconds,
- a line of a terminal is missing or comes twice within a connection,
- a page comes with other bytes, or is cut off when nothing was, or
- memory, open files or lasting keys in Redis grow from the first round to the last.

On 2026-12-26 it passed 10 of 10 on one Mac on each path. The hour was T3 Code's own
host all along: it gives an app that comes through T3 Connect a session of an hour that
cannot be renewed. Two things it cannot show are what grows only over days, and T3 Code's
screen.

**A restart of Redis may cut every app off for a few seconds.** The relay ends a
machine's session as soon as one check of its ownership fails, and Redis is away for
about a second. Whether a check falls into that second is chance: in 6 of 10 restarts
an app was cut off, and it was back within 7 seconds. A new request is refused meanwhile.

The other parts are `use`, `work`, `path`, `machine`, `cloudfront`, `relay`, `redis`,
`remove` and `reboot`, and run in that order. Every run joins two people and links their
machines first, which is lines 1, 2, 5, 7, 9 and 10.

| Part | Lines | What it breaks |
| --- | --- | --- |
| `use` | 13, 14 | Nothing |
| `work` | Part of 8: changed files, a diff, and a web server of the machine in the preview. No screen, and no turn with an agent | Nothing |
| `path` | None: a linked machine moves [between byte streams and the HTTP proxy](t3-on-http-proxy.md) | Its own tenant's file, so not at a deployed relay |
| `machine` | 18, 19, 20, 21 | Its own two machines |
| `cloudfront` | 17 | Every connection between CloudFront and the relay |
| `relay`, `redis`, `reboot` | 16, 23, 24 | What they say, for every tenant |
| `remove` | 11, 12 | Its own second person |
| `day` | 15, without an app's screen | Nothing |
| `limits` | 15 and 16, with shorter limits and without an app's screen | Its own relay, Redis and machines |

## Run it against a deployed relay

The same check goes to a deployed relay by its real address, and runs its two
people and their two machines on your computer, a Mac or Linux, in a temporary
directory. It needs a checkout of T3 Code with its dependencies, the Node that
pins, `python3`, and the `tunnel-exit-node` of the relay's release. By itself it
runs only `use`, `work` and `machine`, which nobody else at the relay notices.

**It has a tenant of its own, `check`, which exists only for the run.** It refuses
to run against any other, and stops when one of its people has a machine already.

| | A temporary tenant | Test people in a tenant that is used |
| --- | --- | --- |
| Whom a mistake can reach | Its own two people | Everyone in that tenant |
| Line 11, removing a person | Closes the connections of `check` | Closes everyone's in that tenant, on purpose |
| What `list` and `addresses` show the operator | Nothing of the check among real machines | The check's machines beside real ones |
| Adding and removing it | One command each | One for each person |
| What stays | About 30 small records of its revoked devices in the catalog | The same |

Neither needs a change of DNS, certificates or CloudFront, or costs anything: one
wildcard covers every tenant.

On the relay's host, in a session of its own (`aws ssm start-session`), because
`begin` prints invitations. Each works once, within an hour:

```sh
cd /root/agentuplink-setup
sh source/deploy/aws/t3-connect-accept.sh begin
```

The script is newer than that release: copy it from `main` into
`source/deploy/aws` first if it is not there.

Save what it printed to a file that only you can read, on the computer that runs
the check, and then:

```sh
export T3_CONNECT_CHECK_BINARIES=/path/to/the/release/bin   # has tunnel-exit-node
node scripts/t3-connect/accept.mjs ../t3code --deployed check.txt
```

It prints no invitation, code or token, unlinks its machines at the end and deletes
its directory. After a failure it keeps the directory, which holds keys, and says
where.

**The parts that break something at the relay need two things: their name, and
`--on-host`**, a command that runs its last word on the relay's host. They cut off
every tenant and the demo for some seconds, so agree on a time first. With
Systems Manager, as `on-host.sh`:

```sh
id=$(aws ssm send-command --instance-ids "$INSTANCE" --document-name AWS-RunShellScript \
  --parameters "commands=sh /root/agentuplink-setup/source/deploy/aws/t3-connect-accept.sh $1" \
  --query Command.CommandId --output text)
sleep 2   # until the command is known there
aws ssm wait command-executed --command-id "$id" --instance-id "$INSTANCE"
```

```sh
export INSTANCE=i-...
node scripts/t3-connect/accept.mjs ../t3code --deployed check.txt \
  --on-host 'sh on-host.sh' cloudfront relay redis remove reboot
```

A second run needs new invitations: `end`, then `begin`. What each part does on the host:

| Part | Command there |
| --- | --- |
| `cloudfront` | `ss -K state established "( sport = :9444 )"` |
| `relay` | `systemctl restart agentuplink-relay.service` |
| `redis` | `systemctl restart agentuplink-redis.service` |
| `reboot` | `systemctl stop` of both, then `systemctl start` of both |
| `remove` | `tunnel-relay public remove-person --label check --person two` |

At the end, whatever happened, on the host:

```sh
sh source/deploy/aws/t3-connect-accept.sh end
```

It deletes the tenant with its people, machines and addresses, and lists the
tenants that are left.

This was tried on the copy, beside another tenant with a person and a linked
machine. Every part passed, with the published files of
`v0.1.0-main.51872468459.634a94ffe06f`, and the other tenant was afterwards as it
had been.
