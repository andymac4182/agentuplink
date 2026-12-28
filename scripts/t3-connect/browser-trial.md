# Open a cloud machine in an isolated browser

[Switchyard item 14](../../docs/tasks.md) uses the combined local Mac relay and **only**
the `cloud-machines` build of the [T3 Code fork at 3a5f5b5b](https://github.com/andymac4182/t3code/tree/3a5f5b5bad6f721b695833e987bc76dd1176957c).
The commands below assume the root of the checkout. The default command checks
local prerequisites. Only `--run` builds a disposable image and launches headless Chrome.

## Why step 6 can fail

1. [The machine](../../packages/machine-manager/machine/start.mjs) runs
   `t3 connect --for` before starting `t3 serve`. During [admission](../../crates/t3-connect/src/host_requests.rs),
   [the relay](../../crates/t3-connect/src/machines.rs) reports the environment ID to
   [the manager](../../packages/machine-manager/src/manager.ts). A running machine with
   that ID can already show [Open](https://github.com/andymac4182/t3code/blob/3a5f5b5bad6f721b695833e987bc76dd1176957c/apps/web/src/components/settings/CloudMachinesSettings.tsx#L303-L312).
2. [Linking](../../crates/t3-connect/src/link.rs) reserves the address, saves the link,
   then returns the connector settings. The fork's
   [waitForCloudMachineLink](https://github.com/andymac4182/t3code/blob/3a5f5b5bad6f721b695833e987bc76dd1176957c/packages/client-runtime/src/relay/cloudMachines.ts#L143-L152)
   waits for that account record in `GET /v1/environments`. At that point the
   tunnel can still be down, or its local T3 Code origin can be unreachable.
3. The fork's [bootstrap](https://github.com/andymac4182/t3code/blob/3a5f5b5bad6f721b695833e987bc76dd1176957c/packages/client-runtime/src/authorization/service.ts#L393)
   [posts](https://github.com/andymac4182/t3code/blob/3a5f5b5bad6f721b695833e987bc76dd1176957c/packages/client-runtime/src/relay/managedRelay.ts#L1157-L1186)
   to `/v1/environments/{id}/connect`. By default the [API](../../crates/t3-connect/src/api.rs)
   asks the [linked device](../../crates/t3-connect/src/environment.rs) to mint a credential
   immediately. The first host request can therefore fail before T3 Code sees it.
4. [Several 502 responses](../../crates/t3-connect/src/contract/error.rs) share
   [“Relay could not reach the environment endpoint”](https://github.com/andymac4182/t3code/blob/3a5f5b5bad6f721b695833e987bc76dd1176957c/packages/client-runtime/src/relay/errorPresentation.ts#L77).
   A later Connected state can hide the first failure. The reported occurrence has
   no captured subtype. Record the first response before attributing it to a down
   tunnel, an unreachable origin or an invalid answer.

The [opt-in relay change](../../docs/cloud-machines.md#opening-a-machine-during-startup)
checks signed health before **one mint per relay request**. A client retry
starts another request, including after a lost reply. The [Rust checks](../../docs/testing.md#cloud-machine-first-open)
exercise both modes independently of the fork. The ordinary machine acceptance
script waits for a descriptor first, so it misses this ordering.

## Checks without a browser or Docker

Use Git and Node 24 or newer. The tests use built-in modules, synthetic DOM
events, a temporary Git fixture without a remote, a simulated Docker
inventory and a child Node process on loopback.

```sh
node --test --test-timeout=5000 scripts/t3-connect/trial-*.test.mjs
node scripts/t3-connect/browser-trial.mjs --check
```

Exit 2 lists missing inputs. No download, build, Docker call or service startup
happens in the preflight. Check local image tags separately with
`docker --context desktop-linux image ls --format '{{.Repository}}:{{.Tag}}'`
only after verifying that context uses the local Docker Desktop socket.

## Inputs for the execution pass

Set `TRIAL_INPUTS` to the private, read-only fixture directory supplied by the
builder. The default is `work/browser-inputs/` under this checkout. The
preflight reads the revision and checks the connector's SHA-256. The marker
alone cannot establish the provenance of the web and T3 builds.

| Under that directory | Required contents |
| --- | --- |
| `REVISION` | `3a5f5b5bad6f721b695833e987bc76dd1176957c` |
| `web/` | Static build including `index.html` and assets, with `VITE_HOSTED_APP_CHANNEL=nightly` and `T3CODE_WEB_SOURCEMAP=false` |
| `t3/` | Unpacked matching Linux ARM64 build with executable `t3`, bundled client, locked runtime packages, native `node-pty`, resource monitor and `libatomic` available |
| `tunnel-exit-node` | Executable Linux ARM64 connector from agentuplink, binary SHA-256 `749c3e91375daf095cbf98e5dbd52cb7a6a5b6d6558eeafdd19f6b4e85bd7095` |

Also needed are the local Docker Desktop Unix socket, Git, OpenSSL, redis-server,
Google Chrome in Applications, the manager's locked dependencies, Playwright
Core 1.64.1 in `work/browser-driver/` and the combined item 7 and 14 relay.
Install the driver only in this worktree. Leave the four fixture entries,
existing images and other checkouts alone.

Set `RELAY` to the directory containing the approved `tunnel-relay` binary,
or use `$CARGO_TARGET_DIR/debug` in the integrated checkout. Record the
binary's revision separately from the harness revision. The combined build
needs the concrete health future and the tagged `t3_connect::environment`
debug events from the [integrated relay at d594885c](https://github.com/andymac4182/agentuplink/blob/d594885c/crates/t3-connect/src/environment.rs#L328-L334)
or a compatible revision. Health waits, mint preparation and mint verification
must include `trace_id` and `open_id`. The standalone browser branch's
untagged events cannot establish readiness. Preflight checks only for the
binary. Once builds are allowed, reuse one fresh target for all Cargo
commands in the integrated checkout.

```sh
# In the integrated checkout with TRIAL_INPUTS set. Skip the build when using RELAY.
export CARGO_TARGET_DIR="$(mktemp -d /private/tmp/codex-jay-switchyard-browser.XXXXXXXX)"
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0
cargo build --locked -p tunnel-relay --bin tunnel-relay
npm ci --prefix packages/machine-manager --omit=dev --ignore-scripts --no-audit --no-fund
mkdir -p "$PWD/work/browser-driver"
npm install --prefix "$PWD/work/browser-driver" --no-save --package-lock=false --ignore-scripts --no-audit --no-fund playwright-core@1.64.1
node scripts/t3-connect/browser-trial.mjs --check
```

## Run only after the preflight passes

The focused run seeds the synthetic admin settings locally, then executes
steps 5 and 6. In each held run the [gate](trial-gate.mjs) pauses actual
connector streams before the stdio bridge opens its proxy connection. An
absent or closed stream cannot establish a hold. The trial permits one
machine, caps pending streams at 32 and reads at most 1 MiB of relay logs.

The first command is a **negative control**. It expects the first POST to return the typed
`RelayEnvironmentEndpointUnavailableError` 502 with code
`environment_endpoint_unavailable`, reason `endpoint_request_failed` and
failure `tunnel_down`. A conflicting code, extra `error` field, upstream
status, earlier retry, selected traffic or premature Connected invalidates the
control. Immediately before release the observer checks the selection and
traffic again. A stream must have been blocked by the earliest headers of
that first 502 and still be waiting when the typed body has been read.
A stream that arrives during the body cannot explain the failure. Require
`connector.cause` of `typed_502` and `connector.ordered` in the final report.
Later timing evidence can invalidate the order even after release. The first
failed POST still makes this run exit 1. Exit 1 alone does not establish the
control.

The second command releases the connector on a fresh `TunnelDown` health
event for the selected POST. The gate samples that request's count once a
live stream is blocked and both its route and request callbacks have arrived.
The count must increase before any mint or response headers. The gate
rechecks the selection, stream and trace after reading the UI. An old event,
a partial line at arming, a second connect or a withdrawn link cannot satisfy
the gate. Require `connector.cause` of `offline_probe` and `connector.ordered`.
The third command uses natural startup timing and covers all twelve steps.
The harness never sleeps before Open, calls status for the app or retries a
failed POST.

```sh
node scripts/t3-connect/browser-trial.mjs --run --focus --hold-connector
node scripts/t3-connect/browser-trial.mjs --run --focus --hold-connector --wait-for-ready
node scripts/t3-connect/browser-trial.mjs --run --wait-for-ready
```

On the combined relay, repeat the two focused commands
with `--device-return`. This enables `[public.http_forward] device_return_seconds = 1`
for that trial. The relay must be at least a second old before Start, and the
machine must be new. Record the relay age in the negative control too. There
is no extra wait to age the relay. Run the [four-mode socket checks](../../docs/testing.md#cloud-machine-first-open)
separately with both forwarding transports. These cold starts do not exercise
a previously connected machine returning after departure.

| Steps | What to check |
| --- | --- |
| 1–4 | Empty admin, local Docker, invalid and valid limits, synthetic provider rejection and masking after reload |
| 5 | Change the memory estimate and start `example/app` |
| 6 | Click Open at the first opportunity. See Connecting then Connected, one matching POST returning 200, a successful first device HTTP exchange, a frame on the first selected device socket and no transient endpoint error. With readiness enabled expect one prepared mint and one verified reply |
| 7–9 | Wait for setup consent, check the setup user, close, pause, resume, cancel deletion of one unsaved file, then confirm deletion |
| 10–12 | Observe old settings on an open page and after reload, resave the old size, then check creation is enabled |

## Reading step 6

The [observer](trial-open.mjs) captures trusted Start and Open clicks before
the page handles them. It matches the machine returned by `POST /v1/machines`
to its running row in the machine list or changes feed. The selected
`environmentId` and machine ID must occur together in the app's own link
list before its first matching POST. Full lists replace earlier records.
Changes normally update only the rows they name. A reset clears the
selection until a full list reaches the highest observed cursor before
Open. A newer machine version alone cannot establish freshness. A reset
after Open invalidates the trial. The owner, machine version history and
unique link must agree. Withdrawal, reassignment or a changed `linkedAt`
invalidates the trial even if the same endpoint returns. A pre-click connect,
status request, device HTTP request or device socket for the selection also
invalidates the trial.

Only `--wait-for-ready` adds a fresh W3C `traceparent` per connect POST.
The [trace reader](trial-trace.mjs) matches the selected request's
`trace_id` and requires one relay-generated `open_id` throughout. Any health
waits must precede exactly one prepared mint and one verified reply, in
order. `machine.atReply` freezes that evidence at the first response
notification for that request, including a completion event if it arrives
first. Later log entries cannot supply missing proof. The final trace must
still agree. The observer counts each Playwright Request once, starting at
its first callback.
`routedRequests` counts routed POSTs. In readiness runs every route must
pair with its own page request. A nonzero `unmatchedRequests` invalidates
release and the final verdict, including during route cleanup.

A connect 200 must name the same environment and endpoint and contain a credential.
The first HTTPS request to that device, excluding CORS preflight, must
start after the credential reply (`credentialBeforeHttp`) and complete with
a 2xx status before the WebSocket. If the app requests environment status,
the first such request for the selection must also succeed. The observer
reports `firstHttp` and `firstStatus` without reading response content.
A second request cannot substitute for a failed, lost, cancelled or pending
first one. HTTP success alone says nothing about the reported health.
The selected device must complete one POST to `/oauth/token`, then one
to `/api/auth/websocket-ticket`, each returning 200. The sole socket to
that device must use `/ws`, follow the completed ticket response, receive
a server frame and stay open through the final UI read. The observer
records frame arrival without inspecting content. Connecting must be
visible on the selected row. The observer samples text and visibility
together on each batch of DOM changes and at final capture. If an error
appears only in replaced or removed text, `errorVisibilityUncertain` records
that gap. The trial cannot establish a visible symptom or a clean Open from
that history. Even a visible DOM sample cannot prove a frame reached the
screen. Connected must follow the first socket frame and remain visible on
the original controls.

Times are milliseconds from Start. Compare `postDurationMs` with
`socketToFrameMs` to separate credential acquisition from socket startup.
`headersMs` bounds the first POST's headers using the earliest callback
or earlier browser timing. At completion the observer refreshes each
connect, status and device request's timing. This can reveal an intervening
request or move the header bound earlier without changing the frozen mint
evidence. `responseMs` uses browser response end or, for a connect without
that timing, the end of the JSON read. A later `responseEnd` for that POST
can correct `responseMs` and tighten `headersMs` even without a
`responseStart`. The final report checks the hold again with those times.

`connectingMs`, `flashedMs` and `connectedMs` mark each first observed DOM
transition. `firstUi` records the first visible result. If the endpoint error
and Connected first appear in the same sample, their order is `uncertain`.
A premature Connected remains a failure even if a later check at `observedMs`
would have succeeded. Observation waits up to 25 seconds for the first
result in request order and up to 30 seconds for Connected. The observer
keeps listening through route cleanup. At shutdown it gives already
observed machine and link responses up to 250 ms to finish decoding.
An unresolved response leaves `pending_update` and fails selection.

`retries` adds extra selected connect POSTs (`connectRetries`), token and
ticket attempts (`bootstrap.retries`) and selected sockets (`socketRetries`).
A successful trial requires zero retries. `retryResults` shows the first
four connect retries. `bootstrap.token`, `bootstrap.ticket` and `socketResults`
show up to four attempts each. Status and other HTTP requests are reported
separately. Exceeding 32 records per collection fails the trial. An absence
of observed retries says nothing about later activity.

In the held controls, compare `connector.blockedMs`, `armedMs` (positive
only) and `releasedMs` with the first response, first retry and UI times.
The observer checks order before rounding. A late event whose request started
before release invalidates the sequence. `symptomObserved` requires the
typed first 502 followed by the selected row's endpoint error as its first
result, with no intervening selected retry, status, device HTTP or socket
attempt (`interveningAttempts`). `recovered` separately requires an ordered
negative release, a later matching credential reply before successful first
device HTTP, a live first socket with a frame and the selected Connected
transition. A recovery can occur without a visible error. Record both flags
and the timings independently.

`repliesBeforeSocket` counts matching credential replies completed before the
first selected socket. Exactly one such reply yields a one-based
`soleReplyAttempt`. A value of 2 after an initial 502 places the successful
retry before the socket. Zero or several replies leave the attempt unknown.
Timing alone cannot establish which credential the client used.

| Redacted outcome | Interpretation |
| --- | --- |
| 502 with `endpoint_request_failed` | Inspect `failure` for `tunnel_down`, `origin_unreachable` or another known endpoint failure |
| 504 with `environment_endpoint_timed_out` | The relay returned the typed endpoint timeout |
| 504 with `relay_request_deadline_exceeded` | The outer API deadline elapsed |
| `no_matching_post`, `pending`, `no_response`, `unreadable_response` | The observer could not establish a complete HTTP result. Check selection, ordering and retry counts |

Unrelated relay traces cannot supply mint evidence. Another browser connect
makes the readiness trial ambiguous and fails it. A lost reply leaves
issuance unknown. The synthetic host tests count issuance directly.
Keep only known codes, match flags, timings and counts.
Never retain identifiers, URLs, tickets, credentials, frame data, screenshots,
traces or raw responses with the evidence.

## Isolation and cleanup

- The runner generates disposable local credentials, signs in to its own
  loopback relay and runs its own non-persistent Redis on a fresh port.
  GitHub and Anthropic are local stand-ins. No account, provider key, paid
  driver, SSH, remote machine or installed T3 Code is used.
- Playwright uses a fresh headless profile, the trial certificate's public
  key pin, loopback name mapping, HTTP and WebSocket allowlists and no
  service workers. The static site exposes no fixture or shell commands.
- Only the `machine` stage of the [Dockerfile](../../packages/machine-manager/machine/Dockerfile)
  is built. BuildKit may resolve the official Node 24 trixie base when
  execution is authorized. The runner refuses an existing base or trial tag.
  Build commands and the guest have networking disabled. A [stdio bridge](trial-loopback.mjs)
  connects the guest only to the three local relay, connector proxy and Git
  fixtures. No host port, host directory or Docker socket is mounted in it.
- The runner prints its unique image tag. At exit it closes its own browser,
  servers, bridge and Redis, removes containers carrying that run's label,
  removes its labelled image and checks for leftovers. If interrupted, check
  that exact label `dev.agentuplink.browser-trial=<UUID from tag>` on both
  container and image lists. Never prune or remove another run's resources.
- After all Rust and browser work is finished, run
  `cargo clean --locked --target-dir "$CARGO_TARGET_DIR"` on this run's
  target alone. Remove only inputs created for this trial. Preserve any
  read-only source artifacts.
