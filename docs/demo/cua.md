# Demo: computer use (CUA) through a local relay

This demo runs on a disposable Linux guest (M5-C20 through M5-C28).
The [macOS guest procedure](cua-macos-vm.md) covers separate permission
and display probes. See [What is not covered](#what-is-not-covered).

## Reuse an already prepared synthetic guest

`scripts/m5-cua-demo-reuse.sh` uses an existing running Tart Linux fixture VM;
it never clones, stops or deletes that VM. It needs the same ARM64 client built
with `--features cua`, deadman, host relay, existing probe SSH identity and
fixture provisioning as the original demo. It starts its own dedicated Redis
using an existing `redis-server` binary. Do not run it against a personal desktop.

Before setting `CUA_REUSE_APPROVED=1`, approve the specific VM, IP and new guest
workspace, ephemeral test PKI and loopback listeners. Certificates last one day,
tokens 15 minutes; keys and bearer headers stay in the run's protected secrets
directory. The guest workspace must not exist already. Host ports are fixed:
consumer 18443, device 18444, Redis 16398 and Redis TLS 18445. The temporary SSH
reverse forward binds guest `127.0.0.1:18444` to host `127.0.0.1:18444` and uses
the existing login. No system trust, firewall, SSH policy or autostart changes.

```bash
CUA_REUSE_APPROVED=1 CUA_VM=approved-fixture-vm \
CUA_GUEST_IP=192.168.64.25 CUA_GUEST_WORKSPACE=/home/cua/cua-demo-reuse \
TEST_REDIS_URL=redis://127.0.0.1:16398/0 \
REDIS_BIN=/path/to/existing/redis-server GUEST_BIN_DIR=/path/to/arm64/binaries \
RELAY_BIN=/path/to/tunnel-relay scripts/m5-cua-demo-reuse.sh /path/to/evidence
```

For the M5-04 live cancellation case, add `M5_CUA_CANCEL_AFTER_DISPATCH=1`
to this command and choose a new guest workspace and evidence directory. The
runner reuses the approved running guest; it does not clone, boot, stop or
delete it. A separate guest wrapper arms a nonce-scoped adapter checkpoint
after the real backend reports the click succeeded. The host then terminates
the real HTTP/2 curl request before releasing the adapter. Evidence records
that the caller received no response, while the guest counter and adapter
prove one successful click dispatch. After an 11-second observation window,
the same relay path must return a fresh capture and release the input lease.
This records the caller's disconnection separately from the side effect
confirmed by the guest; it does not claim the disconnected caller saw a result.
The case is separate from M5-C23 backend recovery and the cluster lost-answer
run.

The runner first requires HTTP 401 for an unauthenticated request at the exact
relay route. The consumer calls only the relay's HTTP/2 computer route. It checks fixture
markers before input, both unleased and post-release refusal, lease acquire and
release, exact application text/click state, and superseded-capture refusal.
`--reset-entry` replaces an already populated synthetic Tk entry for repeat runs.
The runner supervises curl process groups, bounds each guest command to 30
seconds, and stops host jobs before guest cleanup. It cleans up its own
processes, forwards and credentials on exit or INT/TERM, retaining the guest
workspace when cleanup cannot be verified or ownership cannot be established. SIGKILL
or loss of guest access requires inspecting the task-owned resources before
reusing that workspace. Offline CI checks do not access a desktop; VM acceptance
remains a separate local gate, with no rotation, cluster or full-M5 claim.

A consumer on your Mac takes a screenshot of a synthetic app, clicks it and
types into it. The app runs in a **disposable Linux VM**, and every request
goes consumer → local `tunnel-relay` → `tunnel-exit-node` in the VM → the pinned
`cua-computer-server` 0.3.46 on the VM's loopback. The consumer never talks
to the CUA server directly.

```text
host (macOS)                                     guest (Tart clone of cua-golden)
curl --http2 ──► tunnel-relay                    tunnel-exit-node --features cua
 (consumer)      consumer 127.0.0.1:C            AGENT_TUNNEL_CUA_LANE_B=1
                 device   127.0.0.1:D ◄─ ssh -R ── 127.0.0.1:G (mTLS WSS)
                                                      │ supervises
                                                      ▼
                                         cua-computer-server 0.3.46 (127.0.0.1)
                                                      │ XTest / ImageGrab
                                                      ▼
                                         Xorg + fixture app (state.json)
```

The relay listens on **host loopback only**. The guest reaches the relay's
device port through an SSH *reverse* forward over Tart's private network,
authenticated by the guest's own host key. So the macOS application
firewall, which silently dropped the guest's direct connection in demo run 4,
needs no exception, and no host security setting is changed.

## Safety: read this first

- **Computer control runs only inside the Tart guest** (a clone of
  `cua-golden`, deleted when the demo exits). Nothing on the host captures the
  screen or sends input. **Do not grant Screen Recording or Accessibility to
  any host process**: nothing here needs them.
- The CUA export exists only in a `tunnel-exit-node` built with the non-default
  `cua` feature, and even that build refuses to serve it unless
  `AGENT_TUNNEL_CUA_LANE_B=1` is set. Release binaries do not have the
  feature.
- Before the first request, the script checks that the relay is the **only**
  listener on its consumer and device ports. Before any input, a screenshot
  taken **through the tunnel** must show the fixture's five marker colours;
  otherwise the consumer sends no input and the run fails.
- All data is synthetic. Tokens and keys live in a `0700` temporary directory
  that is deleted on exit. The bearer token is passed to `curl` in a header
  file, never on a command line. Typed text is never logged.

> **Grant scope: read this before exporting anything but this demo VM.**
> The relay grants `http:invoke` on the whole service. It does not grant
> individual operations, so **every principal granted the service may use
> every operation the export lists** (task row M5-C28, a blocker for any
> hosted or non-VM use). An input-capable export must list only operations
> that every grantee may use. For read-only access, list only `describe`,
> `capture`, `screen_info` and `cursor_position`.

## Prerequisites

| What | Why | Check |
| --- | --- | --- |
| Apple Silicon Mac | Tart runs Linux arm64 guests | `uname -m` prints `arm64` |
| Tart **2.38.0** | the VM; the script refuses other versions | `~/.local/bin/tart --version` |
| `cua-golden` built by `scripts/m5-cua-vm.sh golden` | the hardened, hash-locked image | `tart list` shows `cua-golden` |
| ≥ 20 GiB free after the step | the scripts' disk floor | `df -h ~/.tart` |
| A disposable plaintext Redis | the relay's catalog; a TLS terminator is put in front of it | `redis-cli -p 63790 ping` |
| `openssl`, `python3`, `curl` with HTTP/2 | PKI, helper tools, the consumer | `curl -V` lists `HTTP2` |

Building `cua-golden` downloads about 5 GB and takes about 30 minutes; see
[testing.md, Disposable Linux CUA VM](../testing.md#disposable-linux-cua-vm-apple-silicon-host).

## Run it

From the repository root:

```sh
# 1. The golden image (once; --rebuild replaces an existing one).
PATH="$HOME/.local/bin:$PATH" scripts/m5-cua-vm.sh golden --rebuild

# 2. The guest binaries: tunnel-exit-node with the cua feature, and the
#    tunnel-deadman sentinel, built INSIDE a disposable clone (same Ubuntu,
#    same glibc as the guest). Committed code only (git archive HEAD).
cargo fetch --locked
PATH="$HOME/.local/bin:$PATH" scripts/m5-cua-vm.sh build-client /tmp/cua-guest-bin

# 3. The host relay.
cargo build --locked -p tunnel-relay --bin tunnel-relay

# 4. The demo: clone, relay, device, consumer, verdict, teardown.
PATH="$HOME/.local/bin:$PATH" TART="$HOME/.local/bin/tart" \
TEST_REDIS_URL=redis://127.0.0.1:63790/0 GUEST_BIN_DIR=/tmp/cua-guest-bin \
RELAY_BIN="${CARGO_TARGET_DIR:-target}/debug/tunnel-relay" \
  scripts/m5-cua-demo.sh /tmp/cua-demo-evidence
```

`build-client` takes about 20 minutes on 4 vCPU. The host needs Python
3.11 or later and Cargo's default crates.io sparse registry. The script
selects one commit for the source and lockfile. It checks each locked
crates.io archive against its checksum and sends the archives and their
sparse index entries. A fresh offline Cargo home also needs the public
registry descriptor. The script generates that file from the two public
crates.io URLs and leaves host configuration and credentials on the host.
The clone downloads `rustup` and Rust
1.100.1 from the official distribution, then builds with `--offline --locked`. A Docker cross-build (`rust:1.95.0`, Debian 13, glibc
2.41) was tried first. It is not recommended: its I/O through bind mounts
stalled, and its glibc is newer than the guest's 2.39.

### Check competing callers in a new guest

Set `M5_CUA_CONTROLLERS=1` for the fresh guest runner. It adds two
synthetic members to the same tenant. All three tokens use the same
issuer, audience and scope. Only the original user and the second
member receive the service grant.

Once the five fixture markers match and the original user holds the
lease, the second member must be able to read screen information.
Acquiring the lease and pressing a key must both return
`lease_held_by_another_session`. The third member must authenticate
successfully, see an empty device list and receive catalog refusals for
both capture and input. The check requires HTTP/2 for these requests.
A missing grant, invalid token and unavailable backend are different
outcomes. The last two fail this check.

Review `controllers.json` alongside `verdict.json`. The caller check
records booleans and status codes. The ordinary demo still checks the
contents of the text field and exactly one button click. Both checks
run in the same disposable guest. The service grant covers the entire
export, so this does not establish separate read and input permissions.

### Run through a non-owner relay and rotation

[`scripts/m5-cua-cluster.sh`](../../scripts/m5-cua-cluster.sh) is an opt-in
Linux lane that runs this consumer twice through relay-b while the device is
owned by relay-a. It requires the production cluster fixture binary and proves
the forwarded exchange, committed same-session rotation, both controller
refusals, the five markers, and exactly one application click per run. See the
[cluster CUA procedure](cua-cluster.md) for setup and evidence details. The
single-relay command above remains the default.

### Exercise backend replacement in the guest

Set `M5_C23_RECOVERY=1` on the demo command above to add the recovery
check. The default stays off. The same switch works with the separate
[reuse runner](../../scripts/m5-cua-demo-reuse.sh) under its existing
approval and isolation requirements. Use a new evidence directory per run.

For a fresh synthetic guest, set `M5_CUA_CANCEL_AFTER_DISPATCH=1` on
`scripts/m5-cua-demo.sh` or `scripts/m5-cua-cluster.sh`. The cluster
entry point runs cancellation after the ordinary exchanges and committed
rotation, through the non-owner relay. Both commands record
`tunnel-cancel/validation.json` and include its verdict in the run result.
Use a separate guest run for lost-answer, revocation, or M5-C23 recovery.

The live cluster run reached generation 2 on the same owner session with
runner `7419ee38`, relay harness `15c9b7351` and guest binaries `55c2d04aa`.
The HTTP/2 caller received no reply after aborting. The guest recorded
one dispatch and one click, with no duplicate observed over 11 seconds.
Fresh capture, lease release and guest cleanup passed.
[Live cancellation receipt](../evidence/mesh/m5-cua-cancellation-7419ee38.json).

For backend process loss, set `M5_CUA_PROCESS_LOSS=1` on
`scripts/m5-cua-demo.sh`. After the ordinary exchange, the guest adapter
confirms one synthetic click and signals the supervisor while holding the
reply. The consumer must receive an explicit non-retryable unknown outcome.
The runner checks that the same device process survives, the backend
generation changes, the old lease is gone, and a fresh capture and lease
work. The guest click counter must advance once. The fault verdict is
written to `process-loss/validation.json`.

The live run used runner `29dfcbf4`, relay `15c9b735`,
and guest binaries `55c2d04a`. The caller
received `unknown_transport_lost` with `retryable=false`. The replacement
backend served a fresh capture under a fresh lease on the same connector
process. The fixture recorded one click and the guest was removed.
[Live backend-loss receipt](../evidence/mesh/m5-cua-backend-loss-29dfcbf4.json).

The consumer acquires a lease and captures the fixture through the relay.
A file scoped to this run asks the guest wrapper to stop its own child.
The check requires a matching exit record, a new backend generation on
a different loopback port, a closed old listener and an unchanged device
process. It checks that the old lease and capture no longer work, acquires
a fresh lease, and verifies the fixture markers again. Both lease responses
must warn about possible prior input. The stale input
request must be refused before dispatch. A missing or failed recovery
verdict fails the demo. Inspect `m5-c23/verdict.json` alongside the ordinary
fixture verdict. This covers one backend replacement on a live session.

For relay owner loss, set `M5_CUA_CLUSTER_OWNER_LOSS=1` on
`scripts/m5-cua-cluster.sh` with a fresh dedicated synthetic Linux guest.
The runner waits for a successful backend click with the reply held and
matches one live request across the non-owner ingress and the owner before
stopping the owner relay. The HTTP/2 caller must receive gateway HTTP 502
with `HTTP_STREAM_INTERRUPTED` and `execution=unknown`. The guest must
record one click through recovery, and the replacement owner must handle
a fresh capture and lease release. The route and guest assertions are
recorded in `cluster-final-proof.json` and `owner-loss/validation.json`.
[Live owner-loss receipt](../evidence/mesh/m5-cua-owner-loss.json).

## What the script does

1. **Clones and boots** `cua-demo-<nonce>` from `cua-golden`, and waits until a
   root capture *inside the guest* shows the fixture's red marker.
2. **Makes synthetic PKI** on the host: a server CA and a relay certificate
   for `relay.cua-demo.test`, `localhost` and `127.0.0.1`, a device CA, and an RSA identity issuer with a JWKS. All keys stay in a
   `0700` temporary directory, which is deleted on exit.
3. **Starts a TLS terminator** in front of the plaintext Redis
   (`tunnel-relay serve` requires `rediss://`).
4. **Enrols the device inside the guest** as the `cua` user:
   `tunnel-exit-node credentials create` makes the key and CSR in the guest (the
   private key never leaves it); the host signs the CSR with the device CA,
   adding `URI:urn:agent-tunnel:device:<uuid>`; `credentials import` installs
   it. The guest's `/etc/hosts` maps `relay.cua-demo.test` to its own loopback,
   and, once the relay is serving, an `ssh -R` forward carries that port to
   the relay's device listener. The script refuses to go on unless `sshd` is
   the only listener on the guest port.
5. **Provisions and starts the relay** with
   [`examples/m6-catalog-cua.toml`](../../examples/m6-catalog-cua.toml)
   (`http_forward_profile = "computer-v1"`) and `[http_forward] profiles =
   ["computer-v1"]`: dry run, `activate-first-incarnation`,
   `provision-catalog`, `serve`.
6. **Starts the device**: `tunnel-exit-node connect` with
   `AGENT_TUNNEL_CUA_LANE_B=1` and this export table:

   ```toml
   [exports."77777777-7777-4777-8777-777777777777"]
   type = "http-forward"

   [exports."77777777-7777-4777-8777-777777777777".cua]
   profile = "computer-v1"
   point_width = 1280
   point_height = 800
   operations = ["describe", "capture", "screen_info", "cursor_position", "click",
                 "double_click", "move", "drag", "scroll", "type_text", "press_key", "hotkey"]

   [exports."77777777-7777-4777-8777-777777777777".cua.backend]
   command = "/opt/cua-fixture/cua-backend-supervised.sh"
   args = ["/home/cua/cua-export/backend.address"]
   workspace = "/home/cua/cua-export"
   address_file = "/home/cua/cua-export/backend.address"
   env = { PATH = "/usr/local/bin:/usr/bin:/bin", HOME = "/home/cua" }
   startup_seconds = 90
   ```

   On the first request, the export starts
   [`cua-backend-supervised.sh`](../../tests/cua-fixture/cua-backend-supervised.sh).
   The wrapper binds the server to a free guest-loopback port and publishes
   the address only once `/status` answers. The export then probes
   `screen_info` (read-only, never a click) and reads `/commands` and
   `version`. It negotiates the operation set, and it declares the point space
   only if `get_screen_size` equals it.
7. **Runs the consumer**
   ([`scripts/m5-cua-demo.py consumer`](../../scripts/m5-cua-demo.py)), which
   `POST`s `computer.v1` bodies over HTTP/2 to
   `https://127.0.0.1:<port>/v1/devices/<device>/services/<service>/http/computer`:
   `describe`, `screen_info`, `cursor_position`, `capture` (with the marker
   check), a click **without** the lease (it must be refused), then
   `acquire_input_lease`. With the lease it clicks the text field, runs
   `type_text`, and clicks the button. It then takes a new `capture`, clicks
   on the **old** capture (it must be refused as superseded), and runs
   `release_input_lease`.
8. **Reads the verdict from the app's own state file** in the guest
   (`/tmp/cua-fixture/state.json`): exactly one more click, and the text
   field holds exactly the typed text.
9. **M5-C09a probe (guest only, after the device has stopped).** It holds the
   left button and Shift through the server's `mouse_down`/`key_down`, then
   reads the X server's pointer mask and keymap in three states: after the
   HTTP client has gone, after the server is `SIGKILL`ed, and after a
   guest-side `xdotool` cleanup.
10. **Tears down** on any exit: the device, relay and terminator stop, the
    Redis namespace is deleted, and the clone is stopped and deleted.

## Expected output

A passing run, abridged (demo run 8, nonce `5b9a30fd13f1`, recorded in
[`tests/cua-fixture/evidence/2026-09-26-linux-aarch64-tunnel-demo/`](../../tests/cua-fixture/evidence/2026-09-26-linux-aarch64-tunnel-demo/)).
Ports, addresses and timings vary. The first `describe` is slow because it
starts the backend:

```text
m5-cua-vm: cua-demo-5b9a30fd13f1: X session up, fixture mapped, root capture shows the markers
m5-cua-demo: guest 192.168.64.20 on Tart's private network
m5-cua-demo: relay 5688 owns consumer 127.0.0.1:56015 and device 127.0.0.1:56016
m5-cua-demo: guest 127.0.0.1:33497 forwards to the relay's device listener over SSH
m5-cua-demo: device session ready
consumer describe: http=200 2 outcome=answered_locally code=None ms=10121
consumer screen_info: http=200 2 outcome=ok code=None ms=469
consumer cursor_position: http=200 2 outcome=ok code=None ms=236
consumer capture: http=200 2 outcome=ok code=None ms=366
consumer click: http=200 2 outcome=not_dispatched code=lease_not_held ms=281
consumer acquire_input_lease: http=200 2 outcome=answered_locally code=None ms=257
consumer click: http=200 2 outcome=ok code=None ms=604
consumer type_text: http=200 2 outcome=ok code=None ms=581
consumer click: http=200 2 outcome=ok code=None ms=208
consumer capture: http=200 2 outcome=ok code=None ms=443
consumer click: http=200 2 outcome=not_dispatched code=capture_superseded ms=239
consumer release_input_lease: http=200 2 outcome=answered_locally code=None ms=408
m5-cua-demo: M5-C09a residue probe (guest-local, native backend)
m5-cua-demo verdict: {"clicks_after": 1, "clicks_before": 0, "consumer_exit": 0, "markers_match_fixture": true, "ok": true, "stale_click": "capture_superseded", "text_before_chars": 0, "text_matches": true, "unleased_click": "lease_not_held"}
redis-clean namespace=m5-cua-demo-5b9a30fd13f1 deleted=23
m5-cua-vm: cua-demo-5b9a30fd13f1 deleted
```

The script exits 0 only if `verdict.json` has `"ok": true`. That requires
all of these: exactly one more click in the app, the field equal to the typed
text, the markers matched, the unleased click refused `lease_not_held`, and
the stale click refused `capture_superseded`. The `Terminated` line after
teardown is the Redis TLS terminator being stopped. In `OUTDIR` the typed
text is replaced by its length and SHA-256.

`OUTDIR` holds `consumer.json` (every call's outcome and timing; for each
capture, the image's SHA-256, size and marker colours instead of the image),
`screenshot-tunnel.png` (the synthetic frame as the consumer received it),
`fixture-state-before.json` and `fixture-state-after.json`, `manifest.json`
(the guest's OS, display, keyboard and package versions), `residue-probe.json`,
`verdict.json`, and the relay and device logs.

## The wire, by example

The relay can refuse a request before it reaches the device. For an
HTTP 200 answer from the device, read `outcome` in the `computer.v1` body.
On every successful acquisition, check `result.prior_input_residue`. A
previous action may have left a button down, a key held or an effect
partially applied. The device cannot establish a clean input state.
A missing warning from an older device gives no such assurance either.

```sh
# describe: answered from the negotiated set, no backend exchange
{"version":"computer.v1","operation":"describe","params":{}}
# -> {"outcome":"answered_locally","result":{"operations":[...],"endpoint_is_loopback":true},...}

# the input lease has a wire form in this export (task row M5-C20)
{"version":"computer.v1","operation":"acquire_input_lease","params":{}}
# -> {"outcome":"answered_locally","result":{"held":true,"lease":1,"target":"primary",
#     "prior_input_residue":{"pointer_button_may_be_down":true,"key_may_be_held":true,
#                            "effect_may_be_partial":true}},...}

# capture: the device reads the PNG's dimensions and issues a capture id
{"version":"computer.v1","operation":"capture","params":{}}
# -> {"outcome":"ok","result":{"capture":1,"display":0,"image_data":"<base64 PNG>","format":"png",...}}

# click: coordinates are pixels of a named capture
{"version":"computer.v1","operation":"click","params":{"capture":1,"x":180,"y":180}}
# -> {"outcome":"ok",...}
```

| `outcome` | Meaning | Retry? |
| --- | --- | --- |
| `ok` | dispatched and succeeded | n/a |
| `answered_locally` | answered by the device, nothing sent to the backend | safe |
| `not_dispatched` | refused before dispatch, for example `lease_not_held`, `capture_superseded`, `capture_scale_undeclared`, `not_permitted`, `backend_unavailable` or `principal_binding_missing` (no relay principal binding; never through the relay) | `error.retryable` says |
| `failed` | dispatched and the backend reported failure | only for reads |
| `unknown` | dispatched, and the effect is not known | **never** |

## If it fails

| Symptom | Cause and fix |
| --- | --- |
| `tart ... is not the pinned 2.38.0` | Put Tart 2.38.0 first on `PATH`, or set `TART`. |
| `aborting: free space would drop below 20 GiB` | Free disk space, or run `scripts/m5-cua-vm.sh destroy-golden` and rebuild later. |
| `X session / fixture did not start` | Guest boot problem: `KEEP_VM=1` keeps the clone; inspect `~/.local/state/agentuplink-m5-cua-vm/logs/`. |
| `port N listeners are '...', expected only the relay` | Something else is listening on the chosen port. Rerun (ports are chosen per run); never skip the check. |
| `device not ready` with `TLS/WebSocket handshake deadline exceeded` | The device cannot reach the relay. The script uses an SSH reverse forward for exactly this reason; check that `~/.local/state/agentuplink-m5-cua-vm/id_ed25519` exists (made by `golden`). Do not open a host firewall port. |
| `device not ready`, other | Read `OUTDIR/connect.log`. `this tunnel-exit-node was built without the cua feature` means `GUEST_BIN_DIR` holds the wrong build; `set AGENT_TUNNEL_CUA_LANE_B=1` means the opt-in did not reach the process. |
| `Redis root CA path contains a symlink` | The relay refuses symlinked TLS paths; the script resolves its work directory with `pwd -P`. If you changed `TMPDIR`, keep it a physical path. |
| every call `not_permitted` | Negotiation found nothing. On a current branch this means the backend's `/commands` was unreadable (M5-C27). Read the server log in the guest (`KEEP_VM=1`). |
| `backend_unavailable` on the first call | The supervised server did not come up within `startup_seconds`. Read `/tmp/cua-server-*.log` in the guest (`KEEP_VM=1`). |
| `frame is not the fixture; no input will be sent` | The screenshot did not show the markers (for example the black-root-framebuffer defect in testing.md). No input was sent; that is the gate working. |
| `capture_scale_undeclared` on a click | `point_width`/`point_height` disagree with the guest's `get_screen_size` (M5-C19): the export refused to declare them. Fix the export table. |
| A leftover `cua-demo-*` VM | `tart list`, then `scripts/m5-cua-vm.sh destroy <name>`. |
| Leftover Redis keys | `python3 scripts/m5-cua-demo.py redis-clean 127.0.0.1:63790 0 m5-cua-demo-<nonce>`. |

## What is not covered

- **macOS and Windows through the relay** (M5-03). The opt-in cluster lane
  covers a Linux guest only. The separate macOS probes measured
  permission-denied guests; testing granted access still requires a person to
  approve Screen Recording and Accessibility inside a disposable guest
  (M5-C31). Windows needs an interactive desktop.
- **A non-identity display scale through the relay** (M5-C19). The Linux
  guest runs at 1x. The 2x evidence comes from the synthetic fixture and
  dimension measurements on a macOS guest without permissions (M5-C33).
- **Session eviction in a guest** (M5-C29). The synthetic fixture exercises
  a full table, the [five-minute idle rule](../integrations.md), active
  input and lost replies. This single-principal VM run does not exercise
  competing leases.
- **Backend replacement through the relay** (M5-C23). The export checks
  [backend health](../integrations.md#supervising-the-backend). Killing
  and replacing a guest backend mid-session requires a separate run.
- **Grant revision delivery** (M5-C05) and **per-operation grants** (M5-C28).
- **Real desktops in CI**. The hosted Linux job runs the opt-in
  `--features cua` library tests against synthetic fixtures (M5-C24).
  This demo requires a disposable guest.
- **Cancellation, lost-answer, unsupported-capability and permission-denied
  fixtures over the tunnel** (M5-03, M5-04), and the `vnc` and `cua-driver`
  backends through the tunnel (M5-C02).
- **Competing callers in the original recording**. Use the separate
  [caller check](#check-competing-callers-in-a-new-guest) for new runs.
