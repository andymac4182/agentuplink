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

const crypto = require('node:crypto')
const fs = require('node:fs')
const http = require('node:http')
const express = require('express')
const { EmbeddedRelay, initLogging } = require('@agentuplink/relay-napi')

const required = (name) => {
  const value = process.env[name]
  if (!value) throw new Error(`${name} is required`)
  return value
}
const log = (event, fields = {}) => console.log(JSON.stringify({ at: new Date().toISOString(), event, ...fields }))

// Your login; replace it.  The stub trusts an `x-demo-user` header.
const demoUsers = JSON.parse(process.env.DEMO_USERS || '{}')
function authenticate(req) {
  const name = req.headers['x-demo-user']
  return typeof name === 'string' && Object.hasOwn(demoUsers, name) ? demoUsers[name] : null
}

// The 60 second RS256 token the relay accepts from a consumer, minted after
// your login accepted the caller.
const jwtKey = crypto.createPrivateKey(fs.readFileSync(required('CONSUMER_JWT_KEY')))
const base64url = (value) => Buffer.from(value).toString('base64url')
function mintConsumerToken(user) {
  const now = Math.floor(Date.now() / 1000)
  const header = base64url(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: required('CONSUMER_JWT_KID') }))
  const claims = base64url(
    JSON.stringify({
      iss: required('CONSUMER_JWT_ISSUER'),
      aud: required('CONSUMER_JWT_AUDIENCE'),
      sub: user.sub,
      tenant_id: user.tenant_id,
      scope: user.scope,
      iat: now,
      exp: now + 60,
    }),
  )
  const signature = crypto.sign('RSA-SHA256', Buffer.from(`${header}.${claims}`), jwtKey)
  return `${header}.${claims}.${base64url(signature)}`
}

// The caller's own credentials out, the relay's token in: the handlers apply
// this to the headers the relay is given.  (Editing `req.headers` would do
// nothing.)
const asConsumer = (user) => ({
  headers: { authorization: `Bearer ${mintConsumerToken(user)}` },
  removeHeaders: ['cookie', 'x-demo-user'],
})

// 'starting' until the relay is up, then 'ready', then 'stopped' for good.
let relay = null
let state = 'starting'
let exiting = false

// Retried only while cluster membership is not ready (normal for about 20 s
// after a restart; `start` rejects it with the code MEMBERSHIP_NOT_READY);
// any other failure is thrown.
async function startRelay(configPath) {
  while (!exiting) {
    try {
      return await EmbeddedRelay.start(configPath)
    } catch (error) {
      if (error.code !== 'MEMBERSHIP_NOT_READY') throw error
      log('relay_waiting_for_membership')
      await new Promise((resolve) => setTimeout(resolve, 2000))
    }
  }
  return null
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

// The tunnel, before every body parser.  Which paths are the relay's is the
// relay's to say: everything under `relay.pathPrefix` (from
// `[embedded].path_prefix`), and the public RFC 9728 metadata under
// `relay.wellKnownPath`.  Until the relay has started nothing is.
const under = (base, route) => route === base || route.startsWith(`${base}/`)
app.use((req, res, next) => {
  if (relay === null) return next()
  const metadata = req.path.startsWith(`${relay.wellKnownPath}/`)
  if (!metadata && !under(relay.pathPrefix, req.path)) return next()
  if (state !== 'ready') {
    return res.status(503).set('retry-after', '1').type('text/plain').send('the tunnel is not available on this instance\n')
  }
  // `handleRequest` never rejects for anything a client sent: nothing to catch.
  if (metadata) return void relay.handleRequest(req, res)
  const user = authenticate(req)
  if (!user) return res.status(401).type('text/plain').send('log in first\n')
  relay.handleRequest(req, res, asConsumer(user))
})

// Your own middleware and routes come after.
app.use(express.json())
app.get('/', (req, res) => res.type('text/plain').send('the host application\n'))

const server = http.createServer(app)

const refuse = (socket, status) => socket.end(`HTTP/1.1 ${status}\r\nconnection: close\r\ncontent-length: 0\r\n\r\n`)
server.on('upgrade', (req, socket, head) => {
  const route = req.url.split('?')[0]
  if (relay === null) return refuse(socket, '503 Service Unavailable')
  if (!route.startsWith(`${relay.pathPrefix}/`)) return refuse(socket, '404 Not Found')
  if (state !== 'ready') return refuse(socket, '503 Service Unavailable')
  // Device sockets authenticate themselves to the relay; no login here.
  if (route === `${relay.pathPrefix}/v1/tunnel/control` || route === `${relay.pathPrefix}/v1/tunnel/data`) {
    return relay.handleUpgrade(req, socket, head)
  }
  const user = authenticate(req)
  if (!user) return refuse(socket, '401 Unauthorized')
  relay.handleUpgrade(req, socket, head, asConsumer(user))
})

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

// Not ready, no new connections, the relay's own ordered shutdown, exit.
async function shutdown(reason, exitCode) {
  if (exiting) return
  exiting = true
  state = 'stopped'
  log('stopping', { reason })
  server.close()
  server.closeIdleConnections()
  metricsServer.close()
  metricsServer.closeIdleConnections()
  const started = await starting.catch(() => null)
  let outcome = 'never_started'
  if (started) {
    try {
      await started.shutdown()
    } catch (error) {
      log('relay_shutdown_failed', { message: String(error.message) })
      exitCode = 1
    }
    outcome = (await started.stopped).reason
  }
  log('stopped', { relay: outcome })
  process.exit(exitCode)
}
process.on('SIGTERM', () => shutdown('SIGTERM', 0))
process.on('SIGINT', () => shutdown('SIGINT', 0))

async function main() {
  if (process.env.RELAY_LOGS === '1') initLogging()
  const port = Number(process.env.PORT || 3000)
  await new Promise((resolve) => server.listen(port, resolve))
  await new Promise((resolve) => metricsServer.listen(Number(process.env.METRICS_PORT || 9464), '127.0.0.1', resolve))
  log('listening', { port: server.address().port, metrics_port: metricsServer.address().port })

  starting = startRelay(process.env.RELAY_CONFIG || 'relay.toml')
  relay = await starting
  if (relay === null || exiting) return
  state = 'ready'
  log('relay_ready', { path_prefix: relay.pathPrefix })

  // A relay that stopped itself does not come back: exit and be restarted.
  relay.stopped.then(({ reason, error }) => {
    if (reason === 'failed') {
      log('relay_failed', { message: error })
      shutdown('relay_failed', 1)
    }
  })
}

main().catch((error) => {
  log('start_failed', { message: String(error && error.message) })
  process.exit(1)
})
