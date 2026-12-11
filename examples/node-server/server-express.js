'use strict'
// server.js again, for an Express application.  Same configuration, same
// behaviour; server.js carries the longer explanations.  What is particular
// to Express:
//
//   * the relay is mounted BEFORE any body parser (`express.json()` and the
//     like).  The relay streams the request body from `req`; a parser that
//     already read it leaves the relay an empty body;
//   * `app.use('/tunnel', ...)` strips the mount path from `req.url`.  That
//     is fine: the relay reads `req.originalUrl`, which still has it;
//   * WebSocket upgrades do not pass through Express at all.  They arrive on
//     the `http.Server`, so the server is created explicitly and the
//     `upgrade` handler is attached to it, not to `app`.

const crypto = require('node:crypto')
const fs = require('node:fs')
const http = require('node:http')
const express = require('express')
const { EmbeddedRelay, initLogging } = require('@agentuplink/relay-napi')

// Must equal `[embedded].path_prefix` in the relay's TOML.
const PREFIX = '/tunnel'
// Device sockets authenticate themselves to the relay; no login here.
const DEVICE_SOCKETS = new Set([`${PREFIX}/v1/tunnel/control`, `${PREFIX}/v1/tunnel/data`])
// RFC 9728 metadata for resources under the prefix: public, at the root.
const WELL_KNOWN = `/.well-known/oauth-protected-resource${PREFIX}`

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

// The relay is given `req.rawHeaders`, so that is the list to edit: the
// caller's own credentials out, the relay's token in.
const STRIPPED = new Set(['authorization', 'cookie', 'x-demo-user'])
function replaceCredentials(req, user) {
  const raw = []
  for (let index = 0; index + 1 < req.rawHeaders.length; index += 2) {
    if (!STRIPPED.has(req.rawHeaders[index].toLowerCase())) raw.push(req.rawHeaders[index], req.rawHeaders[index + 1])
  }
  raw.push('authorization', `Bearer ${mintConsumerToken(user)}`)
  req.rawHeaders = raw
}

// 'starting' until the relay is up, then 'ready', then 'stopped' for good.
let relay = null
let state = 'starting'
let exiting = false

// Retried only while cluster membership is not ready (normal for about 20 s
// after a restart); any other failure is thrown.
async function startRelay(configPath) {
  while (!exiting) {
    try {
      return await EmbeddedRelay.start(configPath)
    } catch (error) {
      if (!/membership bootstrap did not reach ready/.test(String(error.message))) throw error
      log('relay_waiting_for_membership')
      await new Promise((resolve) => setTimeout(resolve, 2000))
    }
  }
  return null
}
let starting = Promise.resolve(null)

const app = express()

// Liveness (the process runs) and readiness (the relay serves).  The load
// balancer's health check belongs on /readyz.
app.get('/healthz', (req, res) => res.type('text/plain').send('ok\n'))
app.get('/readyz', (req, res) => res.status(state === 'ready' ? 200 : 503).type('text/plain').send(`${state}\n`))

// The tunnel, before every body parser.
const whenReady = (req, res, next) => {
  if (state === 'ready') return next()
  res.status(503).set('retry-after', '1').type('text/plain').send('the tunnel is not available on this instance\n')
}
const login = (req, res, next) => {
  const user = authenticate(req)
  if (!user) return res.status(401).type('text/plain').send('log in first\n')
  replaceCredentials(req, user)
  next()
}
// `handleRequest` never rejects for anything a client sent: nothing to catch.
const toRelay = (req, res) => {
  relay.handleRequest(req, res)
}
app.use(WELL_KNOWN, whenReady, toRelay)
app.use(PREFIX, whenReady, login, toRelay)

// Your own middleware and routes come after.
app.use(express.json())
app.get('/', (req, res) => res.type('text/plain').send('the host application\n'))

const server = http.createServer(app)

const refuse = (socket, status) => socket.end(`HTTP/1.1 ${status}\r\nconnection: close\r\ncontent-length: 0\r\n\r\n`)
server.on('upgrade', (req, socket, head) => {
  const route = req.url.split('?')[0]
  if (!route.startsWith(`${PREFIX}/`)) return refuse(socket, '404 Not Found')
  if (state !== 'ready') return refuse(socket, '503 Service Unavailable')
  if (!DEVICE_SOCKETS.has(route)) {
    const user = authenticate(req)
    if (!user) return refuse(socket, '401 Unauthorized')
    replaceCredentials(req, user)
  }
  relay.handleUpgrade(req, socket, head)
})

// Not ready, no new connections, the relay's own ordered shutdown, exit.
async function shutdown(reason, exitCode) {
  if (exiting) return
  exiting = true
  state = 'stopped'
  log('stopping', { reason })
  server.close()
  server.closeIdleConnections()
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
  log('listening', { port: server.address().port })

  starting = startRelay(process.env.RELAY_CONFIG || 'relay.toml')
  relay = await starting
  if (relay === null || exiting) return
  state = 'ready'
  log('relay_ready')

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
