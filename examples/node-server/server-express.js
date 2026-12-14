'use strict'
// server.js again, for an Express application.  Same configuration, same
// behaviour; server.js carries the longer explanations.  What is particular
// to Express:
//
//   * the relay is mounted BEFORE any body parser (`express.json()` and the
//     like).  The relay streams the request body from `req`; a parser that
//     already read it leaves the relay an empty body;
//   * the prefix comes from the running relay (`relay.pathPrefix`), so the
//     tunnel is one middleware with no mount path, placed first.  If you
//     mount it instead (`app.use('/tunnel', ...)`), Express strips the mount
//     path from `req.url`; that is fine: the relay reads `req.originalUrl`,
//     which still has it;
//   * WebSocket upgrades do not pass through Express at all.  They arrive on
//     the `http.Server`, so the server is created explicitly and the
//     `upgrade` handler is attached to it, not to `app`.
//
// The optional host settings are the same as server.js: CONSUMER_AUTH_CHALLENGE
// (a trusted complete challenge), CONSUMER_AUTH_PUBLIC_ORIGIN (an HTTPS origin
// for metadata challenges), CONSUMER_AUTH_TIMEOUT_MS, ACP_HTTP2_PORT and
// ACP_HTTP2_HOST, RELAY_HTTP_HOST, RELAY_START_TIMEOUT_MS, RELAY_START_RETRY_MS and
// RELAY_SHUTDOWN_GRACE_MS.

const http = require('node:http')
const http2 = require('node:http2')
const express = require('express')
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

// Your login; replace the provider in `createConsumerAuthFromEnv` in a real
// host.  The sample's DEMO_USERS path is explicit and never a fallback when
// a provider is installed.
let consumerAuth = null
function authenticate(req, context) {
  return consumerAuth ? consumerAuth.forRequest(req, context) : null
}

// ConsumerAuth returns a request-bound result; only its relay options cross
// the native bridge, replacing all caller credential headers.
const relayOptions = (authenticated) => authenticated && authenticated.options
let readyHook = null

// 'starting' until the relay is up, then 'ready', then 'stopped' for good.
let relay = null
let state = 'starting'
let exiting = false

// Retried only while cluster membership is not ready.  The shared helper
// bounds this loop and logs only the safe category from the typed error.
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

const app = express()

// Liveness (the process runs) and readiness (this server's state, then the
// relay's own: `relay.ready()` is what its `<prefix>/readyz` answers).  The
// load balancer's health check belongs on /readyz.
app.get('/healthz', (req, res) => res.type('text/plain').send('ok\n'))
app.get('/readyz', async (req, res) => {
  const now = state !== 'ready' ? state : (await relay.ready()) ? 'ready' : 'unready'
  res.status(now === 'ready' ? 200 : 503).type('text/plain').send(`${now}\n`)
})

// The relay dispatcher is before every body parser.  It reads the prefix and
// RFC 9728 metadata path from the running relay, leaves public probes and
// metadata unauthenticated, and awaits the host verifier for consumers.
const dispatcher = createHostDispatcher({
  getRelay: () => relay,
  getState: () => state,
  authenticate,
  consumerOptions: relayOptions,
  applicationRequest: (req, res, next) => {
    if (typeof next === 'function') return next()
    res.writeHead(404, { 'content-type': 'text/plain' })
    res.end('not found\n')
  },
  authTimeoutMs: Number(process.env.CONSUMER_AUTH_TIMEOUT_MS || DEFAULT_AUTH_TIMEOUT_MS),
  challenge: process.env.CONSUMER_AUTH_CHALLENGE,
  publicOrigin: process.env.CONSUMER_AUTH_PUBLIC_ORIGIN,
  log,
})
app.use((req, res, next) => dispatcher.handleRequest(req, res, next))

// Your own middleware and routes come after.
app.use(express.json())
app.get('/', (req, res) => res.type('text/plain').send('the host application\n'))

const server = http.createServer(app)
server.on('upgrade', (req, socket, head) => dispatcher.handleUpgrade(req, socket, head))

// Optional h2c listener for ACP.  The regular HTTP/1.1 server remains the
// only listener that receives device or consumer WebSocket upgrades.
let acpHttp2Server = null
if (process.env.ACP_HTTP2_PORT !== undefined && process.env.ACP_HTTP2_PORT !== '') {
  // Do not pass Express itself to the compatibility API: Express augments
  // the HTTP/2 request/response prototypes before the relay bridge can read
  // the original byte stream. ACP uses the same dispatcher as HTTP/1.1;
  // unrelated application paths on this listener are an explicit 404.
  acpHttp2Server = http2.createServer((req, res) => dispatcher.handleRequest(req, res))
}

// The relay's metrics on a listener of their own, bound to loopback: they
// have no authentication and must never be a route of the public server.
const metricsServer = http.createServer(async (req, res) => {
  if (req.method !== 'GET' || req.url.split('?')[0] !== '/metrics') return res.writeHead(404).end()
  try {
    if (relay === null) throw new Error('the relay has not started')
    const text = await relay.metrics()
    res.writeHead(200, { 'content-type': 'text/plain; version=0.0.4; charset=utf-8' }).end(text)
  } catch {
    res.writeHead(503, { 'retry-after': '1' }).end()
  }
})

// Not ready, no new connections, the relay's own ordered shutdown, bounded
// drain, then exit.  Application upgrades are tracked by the shared
// dispatcher so they are not silently truncated by `server.close()`.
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
  // Validate signer, issuer, audience and host-login settings before the
  // listener can become ready.
  consumerAuth = createConsumerAuthFromEnv(options.login ? { login: options.login } : {})
  const port = portFromEnvironment('PORT', 3000)
  const metricsPort = portFromEnvironment('METRICS_PORT', 9464)
  const host = sampleBindHost(options.login, process.env.RELAY_HTTP_HOST)
  const acpHost = acpHttp2Server && sampleBindHost(options.login, process.env.ACP_HTTP2_HOST)
  await listen(server, { port, host })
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
  if (relay === null || exiting) return
  const mountError = assertRelayMount(relay)
  if (mountError) throw mountError
  state = 'ready'
  log('relay_ready', { path_prefix: relay.pathPrefix, metadata_path: relay.wellKnownPath })
  if (readyHook) await readyHook(relay)

  // A relay that stopped itself does not come back: exit and be restarted.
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
    log('start_failed', safeErrorFields(error))
    await shutdown('startup_failed', 1)
  }
}

module.exports = {
  main,
  shutdown,
}

if (require.main === module) void run()
