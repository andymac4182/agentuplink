# Agent Uplink integration review for Electron and Node

Reviewed [4a9fe482](https://github.com/andymac4182/agentuplink/tree/4a9fe48277281733d57f1d16a6e42696a698a223) on 14 December 2026. This covers the provider repository and its examples. The destination app, identity provider, installer and production network were unavailable.

**Proceed with a controlled pilot for echo and short MCP calls. Hold production rollout.** The first architectural decision is where to run the relay. A pool of interchangeable Node web workers cannot share one relay identity. If the application needs filesystem access, a connection through a healthy but different relay can fail even when the file export is online.

I would run one dedicated, long-lived Node relay process per stable node identity, behind the application's authenticated gateway. Keep the Electron tunnel in a utility process. Start with one relay for a filesystem pilot if its availability trade-off is acceptable. A single embedded relay still requires the cluster services [described below](#deployment-and-failure-recovery).

## Changes since this review

The filesystem restriction observed at this revision has been removed.
A [versioned private HTTP/3 stream](crate-data-flow.md#9p-forwarding) now
lets a consumer use any ready relay. The installed sample checks a descriptor
and upgrade on different nodes. An owner change still requires a new session.

The measurements below describe the reviewed commit. For the implementation and current instructions see [the embedded guide](embedding-guide.md), [device renewal](embedding-guide.md#renew-the-same-device-before-expiry), [Node login and refresh](../examples/node-server/README.md#consumer-login-and-refresh) and the [Electron controller](../examples/electron-app/README.md#rotate-device-credentials). The [task tracker](tasks.md) records the scope verified for each issue. Use the local tarball installer until the corresponding packages are published.

## What worked and where it broke

These are local observations. The extra probes used temporary copies of the [sample harness](../crates/tunnel-test-harness/tests/e1_samples/cluster.rs) with synthetic data. Each service used its own catalog grant and matching Electron export.

| Path | Result | Consequence |
|---|---|---|
| Fresh install | Both public npm lookups and both examples' `npm ci` returned 404. Locally packed addons installed and loaded. | Pin matched tarballs and regenerate the consuming project's lockfile. |
| Electron → Node and Express | Control and data landed on separate relays. Both served the device echo. Anonymous and wrong-scope requests received 401 and 403. | Basic embedding and cross-relay echo worked. |
| Two continuously active consumer WebSockets | Both ended after 60.47 s and 119 replies each. Fresh echo requests succeeded on both servers. | Plan for consumer token expiry even while the device remains connected. |
| MCP over HTTP/1.1 | Both hosts returned 200 for initialise, tool list and synthetic echo invocation, 202 for initialised and 204 for delete. | Node `fetch` worked. Adding `Origin` or `x-amzn-trace-id` separately gave 400 on each host. |
| ACP | Both stock HTTP/1.1 servers returned 501. A temporary HTTP/2 listener on the third Node host returned 200, protocol version and a connection ID. | Preserve HTTP/2 all the way to Node for ACP. Only initialisation was exercised. |
| Filesystem over 9P | Both hosts reported `online`. The owner returned 101 and read the expected bytes. The other host returned 503 `DEVICE_NOT_OWNED_HERE`. | Route the upgrade to the device owner. Consumer stickiness alone cannot select it. |
| Health and shutdown | Root `/readyz` tracked relay health. Anonymous `/tunnel/livez` and `/tunnel/readyz` returned 401 on both hosts. Ordered Electron quit and both Node SIGTERMs succeeded. | Use root `/readyz` for the samples. Test other application traffic during shutdown. |
| Loss of one relay | Both survivors became unready 5.13–5.24 s after a bystander was killed and were ready again 20.17 s after the kill in the stock run. | Budget for a period with no ready backends. This test killed the bystander after Electron exited. |

## Service routing and time limits

### Filesystem ownership

**Blocker for randomly balanced filesystem traffic, M4-76.** The [load balancer guidance](embedding-guide.md#51-load-balancer-requirements) says any request can land anywhere. The [filesystem handler](../crates/tunnel-relay-engine/src/http/fs.rs#L463) deliberately reports a remotely owned device as online for discovery, then [rejects its upgrade](../crates/tunnel-relay-engine/src/http/fs.rs#L610). The SDK reported `BACKEND_UNAVAILABLE` with outcome `not_started`. This is an ownership constraint independent of Express.

Use one owner for the pilot or implement a supported, authenticated owner-aware ingress with fencing on reconnect. The addon has no public lookup for routing a given device. Avoid deriving ownership from the data socket, a cached descriptor, or a caller-supplied destination. Require a test where ownership changes between discovery and upgrade. Preserve the 9P grant revision, revocation and ambiguous write outcomes. See [the filesystem contract](filesystem-api.md) and M4-01/05/06.

**The SDK needs a host adapter, M4-77.** The relay addon serves HTTP and upgrades. The [separate filesystem SDK](../packages/client/package.json#L2) is private `@agent-tunnel/client`, requires Node 24+, and exports TypeScript source even after a build. An installed `npm pack` archive failed to import on Node 26 with `ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING`. Bundle workspace source or ship compiled JavaScript and declarations for all subpaths. See [Node's TypeScript dependency rules](https://nodejs.org/api/typescript.html#type-stripping-in-dependencies).

The SDK calls its token supplier for [descriptor GET](../packages/client/src/filesystem.ts#L1313) and again for [WebSocket upgrade](../packages/client/src/filesystem.ts#L1439), despite the once-per-connect comment. Both need the same authorised principal. It sends a bearer token and adds `x-agent-tunnel-grant-revision` on upgrade. Direct bearer-only requests to the demo returned 401. For the read test a loopback adapter mapped one synthetic bearer to the demo login. Use a real verifier on both production paths. The SDK does not automatically reconnect.

### Consumer lifetime

**High, E1-82.** [Node](../examples/node-server/server.js#L80) says the token only has to survive the in-process hop. [Express](../examples/node-server/server-express.js#L38) uses the same 60 s lifetime. The relay enforces expiry on [active streams](../crates/tunnel-relay-engine/src/http.rs#L1783), [9P sessions](../crates/tunnel-relay-engine/src/http/fs.rs#L921) and [forwarded HTTP](../crates/tunnel-relay-engine/src/http/forward.rs#L2200). Only echo WebSocket expiry was timed in the samples. The other two conclusions follow from enforcement code.

Define a maximum operation time, issue a bounded token within the host session's authority, and design explicit reauthentication and reconnection at expiry. Keep revocation effective. The [device HTTP bridge](../crates/tunnel-http-bridge/src/lib.rs#L77) also defaults to an absolute 300 s deadline, independent of a higher relay setting. M4-72/73/74 track that bound, differing 502/504 outcomes and a possible silent SSE interruption. A larger load balancer timeout alone cannot keep a stream alive.

Only retry when the operation and the explicit outcome allow it. Honour `Retry-After`. After a lost response or ambiguous mutation, reconcile using an application operation ID or surface an unknown outcome. A transport acknowledgement does not establish that a tool call or write completed.

### MCP and ACP

**High when used, E1-75 and E1-91.** The [HTTP profiles](embedding-guide.md#39-if-devices-export-mcp-servers-or-acp-agents) require matching relay configuration, catalog profile, grant and device export. Use Node or an authenticated backend for calls carrying credentials. Renderer requests that send `Origin` fail with `HTTP_INVALID_HEAD`. That header cannot be configured away.

- Inventory headers introduced by the real proxy, tracing and login stack. `drop_request_headers` replaces the default list. Retain necessary defaults and add only approved infrastructure names. Strip host credentials through the handler options. Preserve the original path, HTTP version and allowed protocol headers. Disable body and SSE buffering.
- Serve public `/.well-known/oauth-protected-resource/tunnel/…` metadata at the origin root. Configure `http_forward.public_url` for the public origin when the internal Host differs. Both samples returned the expected metadata but their login check returned a bare 401 without the [relay challenge](../crates/tunnel-relay-engine/src/http/forward.rs#L2050). If clients discover login from `WWW-Authenticate`, issue the appropriate challenge at the host boundary.
- Give ACP its own HTTP/2 backend route using `node:http2`'s compatibility API. Keep device and consumer WebSocket upgrades on HTTP/1.1. The temporary HTTP/2 test used cleartext loopback and the same request handler. A full ACP prompt, permission callback, SSE and cancellation through the intended proxy remain unverified.

## Installing and packaging

**Distribution, E1-74/81/90.** As of the review date neither `@agentuplink/client-napi` nor `@agentuplink/relay-napi` resolved publicly. The sample manifests name 0.1.0 and the checked-in locks omit the addons. The [sample gate](../scripts/napi-samples-verify.sh#L121) adds a tarball with `npm install`. Pin both archives by revision and digest in your own build, install them as runtime dependencies and prove clean `npm ci` from the resulting lock. See [npm publishing](npm-publishing.md).

- Both addons declare Node ≥20 and Node-API 8. Test with the Node version embedded in the shipping Electron build as well as the server runtime. macOS and glibc Linux support x64 and arm64. Windows x64 is client only. The [client manifest](../crates/client-napi/package.json#L15) admits Windows arm64 but the [loader](../crates/client-napi/index.js#L66) rejects it. Alpine/musl is unsupported. Test the separate Linux provisioning and authority executables on the target image since their glibc requirement can exceed the addons' 2.28 floor.
- For a macOS release build use `CARGO_PROFILE_RELEASE_STRIP=none` from the [workflow](../.github/workflows/napi.yml#L150). The [manual example](../examples/README.md#L26) omits this workaround for a previous Mach-O load failure. I used local development builds and did not reproduce the strip failure.
- Externalise both native packages from JS bundlers. Keep their package manifests, loaders and matching `prebuilds/<platform>-<arch>/*.node` intact. Include the utility entry script at its runtime path and unpack native libraries outside ASAR. A stray adjacent `*.node` takes precedence. Verify the mapped path, version, signing identity and actual installed update. The local unsigned macOS archive mapped the tarball under `app.asar.unpacked`. Signed installer behaviour is open under E1-56/75. See [packaging checks](embedding-guide.md#7-packaging-and-signing-the-electron-application).

**TypeScript and ESM, E1-86.** A strict NodeNext fixture compiled with TypeScript 5.9.3. Node 26's native ESM loader rejected named `version` imports from each package. [Client declarations](../crates/client-napi/index.d.ts#L59) export a class that [runtime exports](../crates/client-napi/index.js#L306) omit. [Relay declarations](../crates/relay-napi/index.d.ts#L52) allow `new EmbeddedRelay()` but [the getter](../crates/relay-napi/index.js#L295) then dereferences an undefined native handle. Use CommonJS `require` or `createRequire` from ESM, `import type` for `Client`, and the factories `startClient` and `await EmbeddedRelay.start(configPath)`. Compile **and execute** packed-package consumers in CI.

## Electron client

### Enrolment and connectivity

- **Bring an enrolment service.** [The addon](../crates/client-napi/src/lib.rs#L363) requires a profile and PEM strings. Generate a per-device key, issue a client-auth certificate with the correct device UUID URI SAN, register the device, export UUIDs and per-user grants via an operator service, and keep credential IDs for revocation. There is no self-service endpoint. [Catalog provisioning](../crates/tunnel-relay/src/provisioning.rs#L500) extracts identity but does not prove that [runtime trust validation](../crates/tunnel-transport/src/tls.rs#L387) will pass. Verify chain, purpose, dates and live proof before marking an enrolment usable.
- Protect the key in the OS credential store, pass it in memory to the utility process and keep profiles and keys out of renderer IPC, telemetry and arguments. A non-exportable hardware-key handle alone cannot satisfy the PEM interface. Windows lacks the shipped CLI create/import flow and filesystem exports. The addon disables computer-control exports.
- **Plan replacement before expiry.** There is no end-to-end renewal for the existing identity (M6-C56). [The operator procedure](operator.md#L38) replaces device and service IDs, migrates grants, switches callers and revokes the old device. Exercise logout, removal and replacement with a second, ungranted user.
- Configure `device_auth = "key-proof"` under `[connection]` for TLS termination, a `wss://` URL ending in `/tunnel/v1/tunnel/control`, an approved relay hostname and TLS 1.3. Trust comes exclusively from `serverCaPem`. Rehearse CA changes. The [proxy implementation](embedding-guide.md#67-proxy) accepts an explicitly configured unauthenticated HTTP CONNECT proxy. Electron proxy settings, PAC and `HTTPS_PROXY` are not inherited. A 407 is terminal.

### Logging and process lifetime

**High, E1-84.** A deliberately malformed profile with a synthetic marker produced `INVALID_CONFIG` containing the offending line. The [Rust formatter](../crates/tunnel-exit-node/src/config.rs#L957) includes the parser diagnostic, [the addon](../crates/client-napi/src/lib.rs#L61) preserves it, the [worker](../examples/electron-app/tunnel-worker.js#L70) forwarded the marker and [main](../examples/electron-app/main.js#L174) logs the message. A malformed secret-bearing line could enter log collection. No real credential was tested. Return only safe field/position information at source, as the [relay parser](../crates/tunnel-relay/src/config.rs#L1917) does, and allowlist stable codes and counters in the host.

**Lifecycle, E1-85 and E1-56.** [The sample](../examples/electron-app/main.js#L55) is a headless agent. Launching it alone with `--quit` and unusable test credentials started the worker and exited 1 with `CREDENTIAL_ERROR`. Only the second-instance handler checks the flag. A newly elected primary receiving `--quit` should exit before reading credentials.

- Hold the client reference. Enforce one owner per device across profiles, including other CLI processes. Electron's single-instance lock is scoped to user data. Monitor `wait()` and the latest status since events can drop. The example worker ignores the guide's `status` command. `reconnectNow()` only shortens backoff. On revocation offer re-enrolment and keep the rest of the app usable.
- Handle worker errors, closed IPC and loss of the parent. Guard both directions of `postMessage` and make termination independent of message delivery. These races were identified in code. The [sample quit path](../examples/electron-app/main.js#L107) aborts after 5 s, then kills a second later, inside a default 40 s native drain. Record unfinished work and test shutdown during connect, rotation and writes.
- Coordinate the final quit with the host and updater. `app.exit()` skips normal quit handling, and Windows shutdown can skip `before-quit`. Follow [Electron app lifecycle](https://www.electronjs.org/docs/latest/api/app#appexitexitcode) and [update events](https://www.electronjs.org/docs/latest/api/auto-updater#event-before-quit-for-update). Test real suspend, network changes, forced exit, immediate relaunch and competing owners.
- For stdio MCP or ACP, ship `tunnel-deadman` separately, unpack and sign it, set `TUNNEL_DEADMAN_BIN` and test orphan cleanup after a hard crash. The npm package omits it and the guard does not arm on Windows. The local successful invocations supplied the Unix helper. They did not prove crash containment.

## Node host

### Authentication and dispatch

**Required before exposing either sample.** [Plain Node](../examples/node-server/server.js#L68) and [Express](../examples/node-server/server-express.js#L31) trust caller-selected `x-demo-user`. Replace this stub on requests **and** upgrades. A WebSocket upgrade bypasses Express middleware. Resolve the authenticated principal to a catalog user, mint the correctly scoped RS256 token and replace raw credentials through `headers` and `removeHeaders`. Editing `req.headers` alone is ineffective. The relay resolves tenancy from issuer and subject. A JWT `tenant_id` cannot select a tenant. Check issuer, audience, key ID and JWKS at startup. Stage overlapping verification keys and restart all verifiers before switching signers.

| Route | Host responsibility |
|---|---|
| Exact control and data upgrades under `/tunnel/v1/tunnel/` | Preserve the original headers, `head` bytes and data attachment bearer ticket. The relay verifies device key proof. |
| Consumer HTTP and upgrades | Authenticate on both. Enforce service grants plus `echo:invoke`, `http:invoke` or `fs:connect` and specific filesystem capabilities. |
| Metadata and probes | Explicitly route the public metadata family. Decide which health routes are exposed. Keep metrics private. |
| Other paths | Dispatch to the existing application's routers, including its other WebSockets. |

**Route conflicts, E1-87.** Use an explicit nonempty prefix such as `/tunnel`. With `pathPrefix === ''`, both [sample predicates](../examples/node-server/server-express.js#L105) claim every ordinary path. Both upgrade handlers actively refuse unrelated sockets. Use one upgrade dispatcher. The [health checklist](embedding-guide.md#L1034) differs from the samples, whose [test](../crates/tunnel-test-harness/tests/e1_samples/cluster.rs#L675) passes login even to the relay readiness route. The public root `/healthz` only indicates process liveness.

### Middleware and backpressure

**High, E1-83.** Additional probes used the repository's native test relay with real Node sockets. An untouched five-byte POST reached `/sink`. Calling `req.setEncoding('utf8')` first yielded zero response bytes and one live request after 700 ms. The [native write](../crates/relay-napi/src/lib.rs#L1031) expects bytes. The [JS catch](../crates/relay-napi/index.js#L386) sets discard and skips end-of-body without cancelling the waiting request.

`req.pause()` before asynchronous handoff produced the same stall. A paused upgrade socket completed the 101 handshake but delivered no echo. Explicit resume restored both flows. The [upgrade bridge](../crates/relay-napi/index.js#L549) resumes after backpressure or shutdown but does not take over a pre-existing pause.

Mount ahead of body parsers, compression and encoding changes. Pass raw, unread streams. Bound asynchronous login time and handle disconnects during it. Let the bridge own flow control at handoff. Fix the bridge to reject decoded bodies explicitly, settle native work and take ownership of paused inputs while respecting its queue limits. Test slow readers, disconnects and large uploads.

### Startup and shutdown

**High, E1-88.** The [Node](../examples/node-server/server.js#L140) and [Express](../examples/node-server/server-express.js#L76) startup loops retry `MEMBERSHIP_NOT_READY` every two seconds indefinitely and lose the reason. A permanent inventory or authority problem can leave liveness green and readiness red forever. Bound retries as in [the guide](embedding-guide.md#L277), surface a safe category and fail startup on expiry. The examples read key ID, issuer and audience at first token mint and do not handle listener bind errors through their startup promises. Validate all three up front and fail cleanly if either port is occupied.

On deploy, withdraw readiness and allow the load balancer to drain. [Both samples](../examples/node-server/server.js#L272) call `server.close()` then exit after waiting for the relay alone. In a shared app this risks truncating unrelated requests. Await [Node listener closure](https://nodejs.org/api/http.html#serverclosecallback), the relay and separate application upgrades with a bounded grace period. Monitor `relay.stopped` for terminal failure. These startup and drain risks are from source inspection.

## Deployment and failure recovery

1. **Provision before first publication.** Even one embedded instance requires [cluster mode](cluster.md), one durable TLS Redis primary, separate `tunnel-authority` with signed membership and mTLS checkpoints, per-node certificates, stable local membership state and private UDP/HTTP/3 between peers. There is no TCP fallback. Keep the plaintext sample listener private behind TLS. Use the [embedded walkthrough](embedding-guide.md#32-order-of-operations-for-a-first-deployment) for the first device and catalog. The [operator guide](operator.md#L652) places local initialisation earlier. Both require activation and first catalog provisioning before the authority writes to the namespace. Initialise each node's state once before starting Node.
2. **Size by identity and failure domain.** Current catalog commands support one tenant per namespace and multiple users. The cluster has a lifetime limit of 32 node IDs per namespace. Avoid ephemeral workers, shared PM2/cluster IDs and overlapping restarts. The [latest boot fences its predecessor](cluster.md#L331), which stays alive and unready. Mixed versions and automatic Redis/authority failover are outside the supported deployment model. Alert on membership age, unready duration, certificate expiry and retry causes.
3. **Leave room for rotation, E1-89.** Defaults include 128 HTTP-phase permits, 32 pending proofs, 64 streams per device and 16 devices per user. At one ingress, [2,048 device socket permits](../crates/tunnel-relay-engine/src/http.rs#L1026) are exhausted by 1,024 colocated pairs. A [replacement after proof](../crates/tunnel-relay-engine/src/http/device_proof.rs#L486) also needs a permit while the old pair drains. This follows from the permit counts. Saturation was not exercised. Load-test with skew and the eight-preparation cap (E1-42). Preserve two steady sockets, bounded temporary overlap and sequence fences.
4. **Exercise real failure modes.** Apply per-source limits, HTTP head and body deadlines, slow-reader limits and WebSocket idle time comfortably above the 10 s device ping. Test quiet SSE independently. Check consumer behaviour with every backend unready, Redis or authority loss, and live owner loss during a mutation. Keep private metrics and payload-free logs. A ready relay does not guarantee a connected device.

## Verification boundary

- **Local** on macOS arm64, Rust 1.95.0, Node 26.15.0, npm 11.21.3, Electron 45.6.1 with Node 24.23.0. Formatting and strict workspace Clippy passed. `cargo test --workspace --locked` reported 3,666 passed, 148 ignored. Selected additional suites passed with 121 Node bridge and packaging tests, 19 client addon tests, 7 Electron utility tests, 12 key-proof tests, 19 embedded ingress tests and two targeted expiry tests. The suites overlap.
- **Repeatable baseline** from [the sample gate](../scripts/napi-samples-verify.sh) with matched development tarballs, disposable Redis and a TLS forwarder, real authority, three embedded relays and windowless Electron. The extended stream, header, filesystem, HTTP/2, packaging and middleware probes were one-off local experiments outside the checkout. They are recorded as open work in [the tracker](tasks.md). No application code changed.
- **Hosted** [CI on this revision](https://github.com/andymac4182/agentuplink/actions/runs/48937257328) passed, including Linux embedded integration and Electron utility jobs. It did not run these custom probes or demonstrate a signed product release. The full acceptance matrix was not rerun locally.

**Before rollout**, require clean installation on each selected platform, signed install and update, real login and revocation with an ungranted second user, a representative operation through the production proxy, an expiry and reconnect cycle, and an interrupted write with an explicit outcome. Keep filesystem and ACP disabled where their routing requirements cannot be met.
