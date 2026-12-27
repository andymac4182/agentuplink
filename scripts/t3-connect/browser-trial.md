# Open a cloud machine in an isolated browser

[Switchyard item 14](../../docs/tasks.md) uses the Mac relay from this checkout and **only**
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
checks signed health before **one** mint. The [Rust checks](../../docs/testing.md#cloud-machine-first-open)
exercise both modes independently of the fork. The ordinary machine acceptance
script waits for a descriptor first, so it misses this ordering.

## Checks without a browser or Docker

Use Git and Node 24 or newer. The tests use built-in modules, synthetic DOM
events, a temporary Git fixture without a remote, a simulated Docker
inventory and a child Node process on loopback.

```sh
node --test scripts/t3-connect/trial-*.test.mjs
node scripts/t3-connect/browser-trial.mjs --check
```

Exit 2 lists missing inputs. No download, build, Docker call or service startup
happens in the preflight. Check local image tags separately with
`docker --context desktop-linux image ls --format '{{.Repository}}:{{.Tag}}'`
only after verifying that context uses the local Docker Desktop socket.

## Inputs for the execution pass

Use a dedicated, ignored `work/browser-inputs/` directory (`TRIAL_INPUTS`).
Stage only known builds from the pinned fork. The revision file records
provenance supplied by the builder. It cannot verify a binary by itself.

| Under that directory | Required contents |
| --- | --- |
| `REVISION` | `3a5f5b5bad6f721b695833e987bc76dd1176957c` |
| `web/` | Static nightly web build, including `index.html` |
| `t3/` | Unpacked matching Linux ARM64 machine build, with executable `t3` |
| `tunnel-exit-node` | Matching Linux ARM64 connector built from agentuplink |
| `node_modules/playwright-core/` | Version 1.64.1, using the installed Chrome executable |

Also needed are the local Docker Desktop Unix socket, Git, OpenSSL, redis-server,
Google Chrome in Applications, the manager's locked dependencies and a relay
binary from this branch. Leave existing images and other checkouts alone.
Once builds are allowed, reuse one fresh target for all Cargo commands.

```sh
export TRIAL_INPUTS="$PWD/work/browser-inputs"
export CARGO_TARGET_DIR="$(mktemp -d /private/tmp/codex-jay-switchyard-browser.XXXXXXXX)"
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0
cargo build --locked -p tunnel-relay --bin tunnel-relay
npm ci --prefix packages/machine-manager --omit=dev --ignore-scripts --no-audit --no-fund
npm install --prefix "$TRIAL_INPUTS" --no-save --package-lock=false --ignore-scripts --no-audit --no-fund playwright-core@1.64.1
node scripts/t3-connect/browser-trial.mjs --check
```

## Run only after the preflight passes

The focused run seeds the synthetic admin settings locally, then executes
steps 5 and 6. The first command is a **negative control**. It deliberately
withholds the connector and expects the first POST to return 502 with
`endpoint_request_failed` and `tunnel_down`. It then releases the connector
to observe any automatic recovery. The failed first POST still makes this
run exit 1. Any other failure needs investigation. The second run releases the connector only on the
relay's first logged `TunnelDown` health result. The third uses natural startup
timing and covers all twelve steps. Neither timing mode sleeps before Open,
calls status for the app or retries a failed POST in the harness.

```sh
node scripts/t3-connect/browser-trial.mjs --run --focus --hold-connector
node scripts/t3-connect/browser-trial.mjs --run --focus --hold-connector --wait-for-ready
node scripts/t3-connect/browser-trial.mjs --run --wait-for-ready
```

| Steps | What to check |
| --- | --- |
| 1–4 | Empty admin, local Docker, invalid and valid limits, synthetic provider rejection and masking after reload |
| 5 | Change the memory estimate and start `example/app` |
| 6 | Click Open at the first opportunity. See Connecting then Connected, with exactly one POST returning 200 and no transient endpoint error |
| 7–9 | Wait for setup consent, check the setup user, close, pause, resume, cancel deletion of one unsaved file, then confirm deletion |
| 10–12 | Observe old settings on an open page and after reload, resave the old size, then check creation is enabled |

Record the step number, time from Start to the Open click, link-list response
when seen, first POST and response, and Connected (all in ms from Start).
Keep only status codes, known failure names and counts. A mutation observer
also checks text removed within the same frame. No screenshots, traces,
browser logs, private keys, account grants or raw responses belong in Git.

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
