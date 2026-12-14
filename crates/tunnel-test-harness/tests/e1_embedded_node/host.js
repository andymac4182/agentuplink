'use strict'
// A host web application that embeds the relay (task row E1-10).
//
// It stands for the owner's existing Node server: its own HTTP server, its
// own routes and its own user login.  TLS is terminated before it.  Tunnel
// traffic arrives under /tunnel and is forwarded into the relay addon;
// nothing else here knows the tunnel protocol.
//
// Consumer authentication (design point 3): the host authenticates its own
// user -- here a stub, the `x-stub-user` header -- and then signs a 60 second
// RS256 token the relay's ordinary OIDC verifier accepts.  The relay is not
// changed and never sees the host's own credential.
//
// Synthetic data only.  Configuration is by environment:
//   PORT, INSTANCE, RELAY_CONFIG, PUBLIC_ORIGIN,
//   JWT_KEY_PATH, JWT_KID, JWT_ISSUER, JWT_AUDIENCE, STUB_USERS (JSON)

const crypto = require('node:crypto')
const fs = require('node:fs')
const http = require('node:http')

const env = (name) => {
  const value = process.env[name]
  if (!value) throw new Error(`${name} is required`)
  return value
}

// The harness copies this file beside a `node_modules` directory holding
// the assembled package, so the addon is loaded by name.
const { EmbeddedRelay, initLogging } = require('@agentuplink/relay-napi')
const instance = env('INSTANCE')
const jwtKey = crypto.createPrivateKey(fs.readFileSync(env('JWT_KEY_PATH')))
// The host's user directory: login name -> { sub, tenant_id }.
const users = JSON.parse(env('STUB_USERS'))

const PREFIX = '/tunnel'
const DEVICE_SOCKETS = new Set([`${PREFIX}/v1/tunnel/control`, `${PREFIX}/v1/tunnel/data`])
const PUBLIC_ORIGIN = process.env.PUBLIC_ORIGIN || 'https://localhost'
const MCP_RESOURCE_ROUTE = new RegExp(
  `^${PREFIX}/v1/devices/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/services/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/http/mcp$`,
  'i',
)

const base64url = (value) => Buffer.from(value).toString('base64url')

/** A consumer token for one request: one minute, signed by this host. */
function mintConsumerToken(user) {
  const now = Math.floor(Date.now() / 1000)
  const header = base64url(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: env('JWT_KID') }))
  const claims = base64url(
    JSON.stringify({
      iss: env('JWT_ISSUER'),
      aud: env('JWT_AUDIENCE'),
      sub: user.sub,
      tenant_id: user.tenant_id,
      // What this user may do through the tunnel: the host decides.
      scope: user.scope,
      iat: now,
      exp: now + 60,
    }),
  )
  const signature = crypto.sign('RSA-SHA256', Buffer.from(`${header}.${claims}`), jwtKey)
  return `${header}.${claims}.${base64url(signature)}`
}

/**
 * The host's own login check.  Returns the user, or null.  Whatever
 * `authorization` the caller sent is the host's business and is never
 * forwarded: the relay only ever sees the token minted here.
 */
function authenticate(req) {
  const name = req.headers['x-stub-user']
  return typeof name === 'string' && Object.hasOwn(users, name) ? users[name] : null
}

/** The caller's credentials out, the relay's token in. */
const asConsumer = (user) => ({
  headers: { authorization: `Bearer ${mintConsumerToken(user)}` },
  removeHeaders: ['x-stub-user'],
})

const pathOf = (req) => req.url.split('?')[0]

// The application owns the authentication boundary.  For a protected MCP
// resource it also names the public RFC 9728 document so a client can retry
// after login; other host routes retain the application's generic challenge.
function challengeFor(route) {
  if (MCP_RESOURCE_ROUTE.test(route)) {
    return `Bearer realm="agentuplink", resource_metadata="${PUBLIC_ORIGIN}/.well-known/oauth-protected-resource${route}"`
  }
  return 'Bearer realm="agentuplink"'
}

/**
 * Start the relay, retrying while cluster membership is not ready.
 *
 * A relay that restarts keeps the membership version it had already accepted
 * fenced, and is ready again only once the membership authority has published
 * its next round (every 20 seconds).  Until then the start is refused; a
 * deploy therefore retries, here or by letting the process manager restart
 * the process.  Anything else is a configuration fault and is not retried.
 */
async function startRelay() {
  const deadline = Date.now() + 90_000
  for (;;) {
    try {
      return await EmbeddedRelay.start(env('RELAY_CONFIG'))
    } catch (error) {
      const waiting = error.code === 'MEMBERSHIP_NOT_READY'
      if (!waiting || Date.now() > deadline) throw error
      console.log(JSON.stringify({ event: 'waiting_for_membership', instance }))
      await new Promise((resolve) => setTimeout(resolve, 2_000))
    }
  }
}

// E1-29: this process's own scheduling stalls, on stderr beside the relay's
// log, so a failure under CPU pressure shows whether this host was starved.
function reportEventLoopStalls() {
  let lastTick = Date.now()
  setInterval(() => {
    const now = Date.now()
    const late = now - lastTick - 1_000
    lastTick = now
    if (late >= 500) console.error(JSON.stringify({ event: 'event_loop_late', instance, at: now, ms: late }))
  }, 1_000).unref()
}

async function main() {
  if (process.env.RELAY_LOGS === '1') initLogging()
  reportEventLoopStalls()
  const relay = await startRelay()
  // What this instance carried, for the harness to see where sockets landed.
  const seen = { instance, pid: process.pid, draining: process.env.START_DRAINING === '1', upgrades: [], tunnelRequests: 0, ownRequests: 0 }

  const server = http.createServer((req, res) => {
    const route = pathOf(req)
    if (route === PREFIX || route.startsWith(`${PREFIX}/`)) {
      const user = authenticate(req)
      if (!user) {
        res.writeHead(401, { 'content-type': 'text/plain', 'www-authenticate': challengeFor(route) })
        res.end('log in first\n')
        return
      }
      seen.tunnelRequests += 1
      relay.handleRequest(req, res, asConsumer(user)).catch(() => res.destroy())
      return
    }
    // RFC 9728 metadata for resources under the prefix lives at the origin
    // root.  It is public: no login, no consumer token.
    if (route.startsWith(`/.well-known/oauth-protected-resource${PREFIX}/`)) {
      relay.handleRequest(req, res).catch(() => res.destroy())
      return
    }
    // The host's own routes.
    seen.ownRequests += 1
    if (route === '/app/hello') {
      // Also the load balancer's health check: a draining host answers 503
      // and receives no new balanced connections, as before a deploy.
      res.writeHead(seen.draining ? 503 : 200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ app: 'host', instance, draining: seen.draining }))
    } else if (route === '/app/drain' || route === '/app/undrain') {
      seen.draining = route === '/app/drain'
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ instance, draining: seen.draining }))
    } else if (route === '/app/seen') {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(seen))
    } else {
      res.writeHead(404, { 'content-type': 'text/plain' })
      res.end('not found\n')
    }
  })

  server.on('upgrade', (req, socket, head) => {
    const route = pathOf(req)
    let options
    if (DEVICE_SOCKETS.has(route)) {
      // A device socket: the device proves its own key to the relay.
      seen.upgrades.push({ path: route.slice(PREFIX.length), at: Date.now() })
    } else if (route.startsWith(`${PREFIX}/`)) {
      // A consumer socket: the host's login, then the relay's token.
      const user = authenticate(req)
      if (!user) {
        socket.end(`HTTP/1.1 401 Unauthorized\r\nconnection: close\r\ncontent-length: 0\r\nwww-authenticate: ${challengeFor(route)}\r\n\r\n`)
        return
      }
      options = asConsumer(user)
    } else {
      socket.end('HTTP/1.1 404 Not Found\r\nconnection: close\r\ncontent-length: 0\r\n\r\n')
      return
    }
    relay.handleUpgrade(req, socket, head, options).catch(() => socket.destroy())
  })

  let stopping = false
  const stop = async (signal) => {
    if (stopping) return
    stopping = true
    console.log(JSON.stringify({ event: 'stopping', instance, signal }))
    // Stop taking traffic, then let the relay release its sessions and
    // ownership leases in order.
    server.close()
    server.closeIdleConnections()
    try {
      await relay.shutdown()
      console.log(JSON.stringify({ event: 'stopped', instance }))
      process.exit(0)
    } catch (error) {
      console.error(JSON.stringify({ event: 'shutdown_failed', instance, message: String(error.message) }))
      process.exit(1)
    }
  }
  process.on('SIGTERM', () => stop('SIGTERM'))
  process.on('SIGINT', () => stop('SIGINT'))

  server.listen(Number(env('PORT')), '0.0.0.0', () => {
    console.log(JSON.stringify({ event: 'listening', instance, port: server.address().port }))
  })
}

main().catch((error) => {
  console.error(JSON.stringify({ event: 'start_failed', instance, message: String(error && error.message) }))
  process.exit(1)
})
