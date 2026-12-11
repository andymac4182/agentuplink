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
//   RELAY_CONFIG           path of the relay's TOML file (default ./relay.toml)
//   CONSUMER_JWT_KEY       path of the RSA private key (PEM) this server signs
//                          consumer tokens with
//   CONSUMER_JWT_KID       the key id the relay's JWKS file lists for that key
//   CONSUMER_JWT_ISSUER    must equal `oidc_issuer` in the relay's TOML
//   CONSUMER_JWT_AUDIENCE  must be one of `oidc_audience` in the relay's TOML
//   DEMO_USERS             JSON for the stub login below
//   RELAY_LOGS=1           print the relay's own log (JSON lines, on stderr,
//                          filtered by RUST_LOG)

const crypto = require('node:crypto')
const fs = require('node:fs')
const http = require('node:http')
const { EmbeddedRelay, initLogging } = require('@agentuplink/relay-napi')

// Where the relay is mounted.  It must equal `[embedded].path_prefix` in the
// relay's TOML: the relay answers only paths that start with its prefix, and
// puts the prefix into the URLs it hands out.
const PREFIX = '/tunnel'

// The two device sockets.  A device authenticates itself to the relay (it
// proves its private key in the protocol), so these are passed through
// without this server's login.  Everything else under the prefix is a
// consumer call and goes through the login.
const DEVICE_SOCKETS = new Set([`${PREFIX}/v1/tunnel/control`, `${PREFIX}/v1/tunnel/data`])

// RFC 9728 fixes where the metadata of a protected resource lives: at the
// origin root, outside the prefix.  Needed only if you serve MCP through the
// tunnel; it is public by definition, so it gets no login and no token.
const WELL_KNOWN = `/.well-known/oauth-protected-resource${PREFIX}/`

const required = (name) => {
  const value = process.env[name]
  if (!value) throw new Error(`${name} is required`)
  return value
}
const log = (event, fields = {}) => console.log(JSON.stringify({ at: new Date().toISOString(), event, ...fields }))

// ---------------------------------------------------------------------------
// Your login.  Replace this with whatever your server already does (a
// session cookie, your own bearer token, ...).  It returns what the tunnel
// needs to know about the user, or null.
//
//   sub        the user's name as the relay's catalog knows it
//   tenant_id  the tenant that user belongs to in the catalog
//   scope      what this user may do through the tunnel, space separated
//              (`echo:invoke` for the echo service used in the README)
//
// The stub trusts an `x-demo-user` header.  Never ship that.
// ---------------------------------------------------------------------------
const demoUsers = JSON.parse(process.env.DEMO_USERS || '{}')
function authenticate(req) {
  const name = req.headers['x-demo-user']
  return typeof name === 'string' && Object.hasOwn(demoUsers, name) ? demoUsers[name] : null
}

// ---------------------------------------------------------------------------
// The relay's consumer token.  The relay does not know your login.  It
// accepts one thing from a consumer: an RS256 JWT whose issuer, audience and
// signing key match its own configuration (`oidc_issuer`, `oidc_audience`,
// and the public key in the file `oidc_jwks_path` names).  So after your
// login has accepted the caller, mint that token here, for this one request.
//
// It lives 60 seconds: it only has to survive the hop from this function to
// the relay in the same process, and a short life means a token that leaks
// into a log is useless almost at once.
// ---------------------------------------------------------------------------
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

// Swap the caller's credentials for the relay's token.
//
// The relay is given `req.rawHeaders` (the header list exactly as received),
// not `req.headers`, so that is the list to edit.  The caller's own
// `authorization` and `cookie` are removed: they are your server's business
// and must never travel on to the relay or to a device.
const STRIPPED = new Set(['authorization', 'cookie', 'x-demo-user'])
function replaceCredentials(req, user) {
  const raw = []
  for (let index = 0; index + 1 < req.rawHeaders.length; index += 2) {
    if (!STRIPPED.has(req.rawHeaders[index].toLowerCase())) raw.push(req.rawHeaders[index], req.rawHeaders[index + 1])
  }
  raw.push('authorization', `Bearer ${mintConsumerToken(user)}`)
  req.rawHeaders = raw
}

// ---------------------------------------------------------------------------
// The relay's lifecycle, as this server sees it.
//
//   starting  the HTTP server is up, the relay is not yet: tunnel paths
//             answer 503 and /readyz says not ready
//   ready     tunnel paths are served
//   stopped   the relay is gone and will not come back in this process
// ---------------------------------------------------------------------------
let relay = null
let state = 'starting'
let exiting = false

// Start the relay, retrying while cluster membership is not ready.
//
// A relay that restarts must not act on membership older than what it had
// already accepted, so it refuses to start until the membership authority
// has published its next round (about every 20 s).  That refusal is normal
// after every restart and deploy; any other failure is a configuration
// fault that retrying will not fix, so it is thrown.  Resolves with null if
// the process was asked to stop before the relay started.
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

const unavailable = (res) => {
  // What the relay itself answers while it is stopping; a client retries.
  res.writeHead(503, { 'content-type': 'text/plain', 'retry-after': '1' })
  res.end('the tunnel is not available on this instance\n')
}
const pathOf = (req) => req.url.split('?')[0]

const server = http.createServer((req, res) => {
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
  // whose relay has not started, has stopped, or is shutting down must get
  // no new device sockets.
  if (route === '/readyz') {
    res.writeHead(state === 'ready' ? 200 : 503, { 'content-type': 'text/plain' })
    res.end(`${state}\n`)
    return
  }

  // The tunnel.  These routes come before anything that reads a request
  // body: the relay streams the body from `req`, and a body parser that
  // already consumed it would leave the relay an empty one.
  if (route.startsWith(WELL_KNOWN)) {
    if (state !== 'ready') return unavailable(res)
    relay.handleRequest(req, res)
    return
  }
  if (route === PREFIX || route.startsWith(`${PREFIX}/`)) {
    if (state !== 'ready') return unavailable(res)
    const user = authenticate(req)
    if (!user) {
      res.writeHead(401, { 'content-type': 'text/plain' })
      res.end('log in first\n')
      return
    }
    replaceCredentials(req, user)
    // The promise settles when the exchange is over and never rejects for
    // anything a client sent, so there is nothing to catch or await.
    relay.handleRequest(req, res)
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
})

// WebSocket upgrades never reach the request handler above: Node emits
// `upgrade` instead, with the raw socket.
const refuse = (socket, status) => socket.end(`HTTP/1.1 ${status}\r\nconnection: close\r\ncontent-length: 0\r\n\r\n`)
server.on('upgrade', (req, socket, head) => {
  const route = pathOf(req)
  if (!route.startsWith(`${PREFIX}/`)) return refuse(socket, '404 Not Found')
  if (state !== 'ready') return refuse(socket, '503 Service Unavailable')
  if (!DEVICE_SOCKETS.has(route)) {
    // A consumer WebSocket: your login, then the relay's token.
    const user = authenticate(req)
    if (!user) return refuse(socket, '401 Unauthorized')
    replaceCredentials(req, user)
  }
  relay.handleUpgrade(req, socket, head)
})

// Ordered shutdown, for a deploy or a scale-down.  The order matters:
//   1. stop being ready, so the load balancer sends nothing new here;
//   2. stop accepting connections and close the idle ones;
//   3. let the relay close its sessions and release the devices it owns, so
//      they reconnect to another instance at once instead of waiting for a
//      lease to run out.  From this call on the relay answers 503 itself;
//   4. exit.
async function shutdown(reason, exitCode) {
  if (exiting) return
  exiting = true
  state = 'stopped'
  log('stopping', { reason })
  server.close()
  server.closeIdleConnections()
  // A start still in flight is awaited, not abandoned: a relay that came up
  // a moment after the signal is shut down in order like any other.
  const started = await starting.catch(() => null)
  let outcome = 'never_started'
  if (started) {
    try {
      await started.shutdown()
    } catch (error) {
      // Also what a relay that had already stopped itself answers.
      log('relay_shutdown_failed', { message: String(error.message) })
      exitCode = 1
    }
    // How the relay ended, from the relay: 'shutdown' after an ordered one.
    outcome = (await started.stopped).reason
  }
  log('stopped', { relay: outcome })
  process.exit(exitCode)
}
process.on('SIGTERM', () => shutdown('SIGTERM', 0))
process.on('SIGINT', () => shutdown('SIGINT', 0))

async function main() {
  if (process.env.RELAY_LOGS === '1') initLogging()

  // Listen first: /healthz answers while the relay is still starting.
  const port = Number(process.env.PORT || 3000)
  await new Promise((resolve) => server.listen(port, resolve))
  log('listening', { port: server.address().port })

  starting = startRelay(process.env.RELAY_CONFIG || 'relay.toml')
  relay = await starting
  // Asked to stop while the relay was starting: `shutdown` has it from here.
  if (relay === null || exiting) return
  state = 'ready'
  log('relay_ready')

  // The relay can stop by itself, when one of its tasks fails.  It does not
  // come back: leave rotation and exit, and let the process manager start a
  // fresh process.  (`stopped` also resolves after our own `shutdown()`;
  // that case is already being handled above.)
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
