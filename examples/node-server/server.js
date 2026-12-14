'use strict'
// A Node web server that embeds the agentuplink relay, using only node:http.
//
// This stands for your existing server.  It keeps its own HTTP server, its
// own routes and its own login; everything under /tunnel (and one
// well-known path) is handed to the relay, which opens no listener of its
// own.  TLS is terminated before this process (a load balancer), so the
// server speaks plain HTTP and no client certificate ever reaches it.
//
// Configuration (see README.md):
//   PORT                   port to listen on (default 3000)
//   RELAY_HTTP_HOST        bind address (default 127.0.0.1, demo stays local)
//   METRICS_PORT           loopback port the relay's metrics are served on
//                          (default 9464)
//   RELAY_CONFIG           path of the relay's TOML file (default ./relay.toml)
//   CONSUMER_JWT_KEY       path of the RSA private key (PEM) this server signs
//                          consumer tokens with
//   CONSUMER_JWT_KID       the key id the relay's JWKS file lists for that key
//   CONSUMER_JWT_ISSUER    must equal `oidc_issuer` in the relay's TOML
//   CONSUMER_JWT_AUDIENCE  must be one of `oidc_audience` in the relay's TOML
//   DEMO_USERS             JSON for the stub login below
//   CONSUMER_AUTH_CHALLENGE trusted complete WWW-Authenticate value (optional)
//   CONSUMER_AUTH_PUBLIC_ORIGIN trusted HTTPS origin for metadata challenges
//   CONSUMER_AUTH_TIMEOUT_MS host authentication budget (default 5000)
//   ACP_HTTP2_PORT         optional clear-text HTTP/2 listener for ACP
//   ACP_HTTP2_HOST         bind host for the optional HTTP/2 listener
//   RELAY_START_TIMEOUT_MS bounded startup deadline (default 90000)
//   RELAY_START_RETRY_MS   membership retry delay (default 2000)
//   RELAY_SHUTDOWN_GRACE_MS bounded shutdown grace (default 15000)
//   RELAY_LOGS=1           print the relay's own log (JSON lines, on stderr,
//                          filtered by RUST_LOG)

const http = require('node:http')
const http2 = require('node:http2')
const { EmbeddedRelay, initLogging } = require('@agentuplink/relay-napi')
const { createConsumerAuthFromEnv } = require('./consumer-auth')
const {
  DEFAULT_AUTH_TIMEOUT_MS,
  DEFAULT_SHUTDOWN_GRACE_MS,
  DEFAULT_START_RETRY_MS,
  DEFAULT_START_TIMEOUT_MS,
  assertRelayMount,
  createHostDispatcher,
  listen,
  sampleBindHost,
  normalizePublicOrigin,
  pathOf,
  safeErrorFields,
  shutdownHost,
  startRelayWithRetry,
} = require('./host')

const log = (event, fields = {}) => console.log(JSON.stringify({ at: new Date().toISOString(), event, ...fields }))

// ---------------------------------------------------------------------------
// Your login.  Replace the provider in `createConsumerAuthFromEnv` with your
// own verifier in a real host.  The sample's DEMO_USERS path is deliberately
// explicit and is never used as a fallback when a provider is supplied.
//
//   sub        the user's name as the relay's catalog knows it
//   tenant_id  the tenant that user belongs to in the catalog
//   scope      what this user may do through the tunnel, space separated
//              (`echo:invoke` for the echo service used in the README)
//
// The stub trusts an `x-demo-user` header.  Never ship that.
// ---------------------------------------------------------------------------
let consumerAuth = null
function authenticate(req, context) {
  return consumerAuth ? consumerAuth.forRequest(req, context) : null
}

// ---------------------------------------------------------------------------
// ConsumerAuth returns a request-bound result.  The dispatcher hands only its
// relay options to the native bridge, replacing all caller credential headers
// while leaving the IncomingMessage itself untouched.
// ---------------------------------------------------------------------------
const relayOptions = (authenticated) => authenticated && authenticated.options
let readyHook = null

// ---------------------------------------------------------------------------
// The relay's lifecycle, as this server sees it.
//
//   starting  the HTTP server is up, the relay is not yet: nothing is the
//             tunnel's yet and /readyz says not ready
//   ready     tunnel paths are handed to the relay
//   stopped   the relay is going or gone and will not come back in this
//             process: tunnel paths answer 503
// ---------------------------------------------------------------------------
let relay = null
let state = 'starting'
let exiting = false

// Start the relay, retrying while cluster membership is not ready.  The
// helper bounds the retry window and logs only the typed/safe category; the
// native error message can contain deployment details that do not belong in
// the sample's public logs.
async function startRelay(configPath) {
  return startRelayWithRetry({
    start: EmbeddedRelay.start,
    configPath,
    retryable: (error) => {
      if (error.code !== 'MEMBERSHIP_NOT_READY') return false
      return true
    },
    shouldStop: () => exiting,
    deadlineMs: Number(process.env.RELAY_START_TIMEOUT_MS || DEFAULT_START_TIMEOUT_MS),
    retryMs: Number(process.env.RELAY_START_RETRY_MS || DEFAULT_START_RETRY_MS),
    log,
  })
}
let starting = Promise.resolve(null)

// What /readyz reports: this server's own state, then the relay's.
// `relay.ready()` is what the relay's own `<prefix>/readyz` answers (cluster
// membership current, every other instance reachable or known to be gone,
// the clock within bounds), read without a request, so the health check
// needs no login and no round trip through the tunnel routes.
async function readiness() {
  if (state !== 'ready') return state
  return (await relay.ready()) ? 'ready' : 'unready'
}

const applicationRequest = (req, res) => {
  const route = pathOf(req)

  // Liveness: this process is running.  It says nothing about the relay, so
  // a process manager does not kill an instance that is only waiting for
  // membership.
  if (route === '/healthz') {
    res.writeHead(200, { 'content-type': 'text/plain' })
    res.end('ok\n')
    return
  }
  // Readiness: point the load balancer's health check here.  An instance
  // whose relay has not started, is not ready, has stopped, or is shutting
  // down must get no new device sockets.  'unready' is the relay's own
  // answer: for instance, on every instance, for some seconds after another
  // instance died without shutting down.
  if (route === '/readyz') {
    readiness().then((now) => {
      res.writeHead(now === 'ready' ? 200 : 503, { 'content-type': 'text/plain' })
      res.end(`${now}\n`)
    })
    return
  }

  // Your own routes.
  if (route === '/') {
    res.writeHead(200, { 'content-type': 'text/plain' })
    res.end('the host application\n')
    return
  }
  res.writeHead(404, { 'content-type': 'text/plain' })
  res.end('not found\n')
}

// The dispatcher is shared with the Express sample.  It routes the relay's
// public metadata and probe paths without host login, awaits host login for
// consumer requests (including upgrades), and leaves unrelated application
// routes to this server.
const dispatcher = createHostDispatcher({
  getRelay: () => relay,
  getState: () => state,
  authenticate,
  consumerOptions: relayOptions,
  applicationRequest,
  authTimeoutMs: Number(process.env.CONSUMER_AUTH_TIMEOUT_MS || DEFAULT_AUTH_TIMEOUT_MS),
  challenge: process.env.CONSUMER_AUTH_CHALLENGE,
  publicOrigin: process.env.CONSUMER_AUTH_PUBLIC_ORIGIN,
  log,
})

const server = http.createServer((req, res) => dispatcher.handleRequest(req, res))

// WebSocket upgrades never reach the request handler above: Node emits
// `upgrade` instead, with the raw socket.
server.on('upgrade', (req, socket, head) => dispatcher.handleUpgrade(req, socket, head))

// Optional clear-text HTTP/2 listener for ACP.  Device and consumer
// WebSockets stay on the HTTP/1.1 listener above; ACP is the only profile
// whose relay route requires the incoming version to remain HTTP/2.
let acpHttp2Server = null
if (process.env.ACP_HTTP2_PORT !== undefined && process.env.ACP_HTTP2_PORT !== '') {
  acpHttp2Server = http2.createServer((req, res) => dispatcher.handleRequest(req, res))
}

// The relay's metrics, for your Prometheus.  The relay opens no metrics
// listener when it is embedded; `relay.metrics()` resolves with the text and
// this server serves it.  The text has no authentication of its own and
// describes the deployment, so it goes on a listener of its own, bound to
// loopback, and never on the public server above.  (Scrape it through a
// sidecar or your own authenticated operator route if the scraper is on
// another host.)
const metricsServer = http.createServer(async (req, res) => {
  if (req.method !== 'GET' || pathOf(req) !== '/metrics') return res.writeHead(404).end()
  try {
    // Rejects while the relay is not up, is stopping, or is still answering
    // another scrape: the scraper tries again at its next interval.
    if (relay === null) throw new Error('the relay has not started')
    const text = await relay.metrics()
    res.writeHead(200, { 'content-type': 'text/plain; version=0.0.4; charset=utf-8' }).end(text)
  } catch {
    res.writeHead(503, { 'retry-after': '1' }).end()
  }
})

// Ordered shutdown, for a deploy or a scale-down.  The order matters:
//   1. stop being ready, so the load balancer sends nothing new here;
//   2. stop accepting connections and let existing application requests drain;
//   3. let the relay close its sessions and release the devices it owns, so
//      they reconnect to another instance at once instead of waiting for a
//      lease to run out.  From this call on the relay answers 503 itself;
//   4. bound the whole drain and exit.
let shutdownPromise = null
async function shutdown(reason, exitCode) {
  if (shutdownPromise) return shutdownPromise
  shutdownPromise = (async () => {
    exiting = true
    state = 'stopped'
    log('stopping', { reason })
    // A start still in flight is handed to shutdownHost. The retry helper
    // observes `exiting` and closes a relay that happens to finish startup;
    // shutdown itself never waits past its own grace period for membership.
    const started = relay
    let outcome = 'never_started'
    let drain = { forced: false }
    try {
      drain = await shutdownHost({
        servers: [server, metricsServer, acpHttp2Server],
        relay: started,
        relayPromise: starting,
        tracker: dispatcher.tracker,
        graceMs: Number(process.env.RELAY_SHUTDOWN_GRACE_MS || DEFAULT_SHUTDOWN_GRACE_MS),
        log,
      })
    } catch {
      exitCode = 1
    }
    const endedRelay = drain.started || started
    if (drain.forced) {
      outcome = 'shutdown_timeout'
    } else if (endedRelay && endedRelay.stopped) {
      outcome = (await Promise.resolve(endedRelay.stopped).catch(() => ({ reason: 'failed' }))).reason
    }
    log('stopped', { relay: outcome })
    process.exit(exitCode)
  })()
  return shutdownPromise
}
process.on('SIGTERM', () => { void shutdown('SIGTERM', 0) })
process.on('SIGINT', () => { void shutdown('SIGINT', 0) })

function portFromEnvironment(name, defaultValue) {
  const raw = process.env[name]
  if (raw === undefined || raw === '') return defaultValue
  const port = Number(raw)
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    const error = new Error(`${name} must be an integer port`)
    error.code = 'HOST_CONFIG_ERROR'
    throw error
  }
  return port
}

async function main(options = {}) {
  if (process.env.RELAY_LOGS === '1') initLogging()
  if (options === null || typeof options !== 'object') throw new TypeError('main options must be an object')
  if (options.login !== undefined) {
    if (typeof options.login !== 'function') throw new TypeError('main.login must be a function')
  }
  if (options.onReady !== undefined) {
    if (typeof options.onReady !== 'function') throw new TypeError('main.onReady must be a function')
  }
  readyHook = options.onReady || null
  const publicOrigin = process.env.CONSUMER_AUTH_PUBLIC_ORIGIN
  if (publicOrigin !== undefined && publicOrigin !== '' && !normalizePublicOrigin(publicOrigin)) {
    const error = new Error('CONSUMER_AUTH_PUBLIC_ORIGIN must be an HTTPS origin')
    error.code = 'HOST_CONFIG_ERROR'
    throw error
  }
  // Validate the signer, issuer, audience and demo/provider configuration
  // before publishing readiness or starting relay work.  Invalid settings
  // therefore fail through the same bounded startup path as a bind failure.
  consumerAuth = createConsumerAuthFromEnv(options.login ? { login: options.login } : {})

  // Listen first: /healthz answers while the relay is still starting.
  const port = portFromEnvironment('PORT', 3000)
  const metricsPort = portFromEnvironment('METRICS_PORT', 9464)
  const host = sampleBindHost(options.login, process.env.RELAY_HTTP_HOST)
  const acpHost = acpHttp2Server && sampleBindHost(options.login, process.env.ACP_HTTP2_HOST)
  await listen(server, { port, host })
  // Loopback only: see `metricsServer` above.
  await listen(metricsServer, { port: metricsPort, host: '127.0.0.1' })
  if (acpHttp2Server) {
    await listen(acpHttp2Server, {
      port: portFromEnvironment('ACP_HTTP2_PORT', 0),
      host: acpHost,
    })
  }
  const listening = { port: server.address().port, metrics_port: metricsServer.address().port }
  if (acpHttp2Server) listening.acp_http2_port = acpHttp2Server.address().port
  log('listening', listening)

  starting = startRelay(process.env.RELAY_CONFIG || 'relay.toml')
  relay = await starting
  // Asked to stop while the relay was starting: `shutdown` has it from here.
  if (relay === null || exiting) return
  const mountError = assertRelayMount(relay)
  if (mountError) throw mountError
  state = 'ready'
  log('relay_ready', { path_prefix: relay.pathPrefix, metadata_path: relay.wellKnownPath })
  if (readyHook) await readyHook(relay)

  // To rotate this instance's peer key without a restart, an operator's
  // trigger (a signal, an authenticated administrative command; never a
  // public route) calls `relay.reloadPeerKeys()`.  Not shown here:
  // docs/embedding.md, "Rotating the peer key".

  // The relay can stop by itself, when one of its tasks fails.  It does not
  // come back: leave rotation and exit, and let the process manager start a
  // fresh process.  (`stopped` also resolves after our own `shutdown()`;
  // that case is already being handled above.)
  relay.stopped.then(({ reason, error }) => {
    if (reason === 'failed') {
      log('relay_failed', safeErrorFields(error))
      void shutdown('relay_failed', 1)
    }
  })
}

async function run() {
  try {
    await main()
  } catch (error) {
    const fields = safeErrorFields(error)
    log('start_failed', fields)
    await shutdown('startup_failed', 1)
  }
}

module.exports = {
  main,
  shutdown,
}

if (require.main === module) void run()
