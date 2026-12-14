'use strict'

// The relay is an ingress component of an application server, rather than a
// server in its own right.  Keep the small amount of host policy here so the
// node:http and Express examples cannot quietly grow different routing or
// shutdown behaviour.  This module deliberately has no dependency on the
// native addon; the unit tests can drive it with a small fake relay.

const { DEFAULT_CREDENTIAL_HEADERS } = require('./consumer-auth')

const DEFAULT_AUTH_TIMEOUT_MS = 5_000
const DEFAULT_START_TIMEOUT_MS = 90_000
const DEFAULT_START_RETRY_MS = 2_000
const DEFAULT_SHUTDOWN_GRACE_MS = 15_000
const DEFAULT_UPGRADE_REFUSAL_GRACE_MS = 1_000

const PUBLIC_PROBE_NAMES = new Set(['livez', 'readyz'])
const HOST_RESERVED_ROOTS = new Set(['/healthz', '/readyz', '/metrics'])
const KNOWN_ERROR_CODES = new Set([
  'MEMBERSHIP_NOT_READY',
  'CATALOG_UNAVAILABLE',
  'CONFIG_ERROR',
  'START_FAILED',
  'INVALID_CONFIG',
  'HOST_CONFIG_ERROR',
  'HOST_AUTH_ERROR',
  'HOST_AUTH_TIMEOUT',
  'HOST_AUTH_UNAVAILABLE',
  'HOST_START_TIMEOUT',
])
const SAFE_MEMBERSHIP_CATEGORIES = new Set([
  'authority',
  'checkpoint',
  'membership',
  'persistence',
  'catalog',
  'unknown',
])

const sleep = (milliseconds) => new Promise((resolve) => setTimeout(resolve, milliseconds))

function startAttemptWithTimeout(start, configPath, milliseconds) {
  let timedOut = false
  let timer
  const attempt = Promise.resolve().then(() => start(configPath))
  // A native start that finishes after the host's deadline may still have
  // acquired leases or sockets. Close that late relay rather than abandoning
  // it after the caller has already been told startup failed.
  attempt.then((relay) => {
    if (!timedOut || !relay || typeof relay.shutdown !== 'function') return
    Promise.resolve().then(() => relay.shutdown()).catch(() => {})
  }, () => {})
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => {
      timedOut = true
      const error = new Error('relay startup timed out')
      error.code = 'HOST_START_TIMEOUT'
      reject(error)
    }, Math.max(1, milliseconds))
  })
  return Promise.race([attempt, timeout]).finally(() => clearTimeout(timer))
}

function pathOf(request) {
  const target = request && (request.originalUrl || request.url)
  if (typeof target !== 'string' || target.length === 0) return '/'
  const question = target.indexOf('?')
  return question === -1 ? target : target.slice(0, question)
}

function under(base, route) {
  return typeof base === 'string' && base.length > 0 && (route === base || route.startsWith(`${base}/`))
}

function childPath(base, name) {
  return `${base}/${name}`
}

function isDeviceSocket(relay, route) {
  if (!relay || typeof relay.pathPrefix !== 'string' || relay.pathPrefix === '') return false
  return route === childPath(relay.pathPrefix, 'v1/tunnel/control') || route === childPath(relay.pathPrefix, 'v1/tunnel/data')
}

function isPublicProbe(relay, route) {
  if (!relay || typeof relay.pathPrefix !== 'string' || relay.pathPrefix === '') return false
  for (const name of PUBLIC_PROBE_NAMES) {
    if (route === childPath(relay.pathPrefix, name)) return true
  }
  return false
}

function isMetadata(relay, route) {
  return Boolean(relay && under(relay.wellKnownPath, route))
}

function isTunnel(relay, route) {
  return Boolean(relay && under(relay.pathPrefix, route))
}

function assertRelayMount(relay) {
  if (!relay || typeof relay.pathPrefix !== 'string' || relay.pathPrefix === '') {
    const error = new Error('embedded relay requires a non-empty path prefix; the relay would conflict with host routes')
    error.code = 'HOST_CONFIG_ERROR'
    return error
  }
  if (!relay.pathPrefix.startsWith('/') || relay.pathPrefix.endsWith('/') || relay.pathPrefix.includes('?')) {
    const error = new Error('embedded relay returned an invalid path prefix')
    error.code = 'HOST_CONFIG_ERROR'
    return error
  }
  if (HOST_RESERVED_ROOTS.has(relay.pathPrefix) || relay.pathPrefix === '/.well-known' || relay.pathPrefix.startsWith('/.well-known/')) {
    const error = new Error('embedded relay path prefix conflicts with a host-owned route')
    error.code = 'HOST_CONFIG_ERROR'
    return error
  }
  if (typeof relay.wellKnownPath !== 'string' || !relay.wellKnownPath.startsWith('/')) {
    const error = new Error('embedded relay returned an invalid metadata path')
    error.code = 'HOST_CONFIG_ERROR'
    return error
  }
  return null
}

function membershipCategory(error) {
  const message = error && typeof error.message === 'string' ? error.message : ''
  const match = /(?:^|\s)category=([A-Za-z0-9_.-]+)/.exec(message)
  const value = match ? match[1].toLowerCase() : 'unknown'
  return SAFE_MEMBERSHIP_CATEGORIES.has(value) ? value : 'unknown'
}

function safeErrorFields(error) {
  const rawCode = error && typeof error.code === 'string' ? error.code : 'START_FAILED'
  return {
    code: KNOWN_ERROR_CODES.has(rawCode) ? rawCode : 'START_FAILED',
    category: rawCode === 'MEMBERSHIP_NOT_READY' ? membershipCategory(error) : 'unknown',
  }
}

/**
 * Start a relay, retrying only the one explicitly transient startup code.
 * `shouldStop` is checked before and after each bounded wait so a shutdown
 * during a membership wait never leaves a retry loop behind.
 */
async function startRelayWithRetry({
  start,
  configPath,
  shouldStop = () => false,
  deadlineMs = DEFAULT_START_TIMEOUT_MS,
  retryMs = DEFAULT_START_RETRY_MS,
  log = () => {},
  wait = sleep,
  now = Date.now,
  retryable = (error) => Boolean(error && error.code === 'MEMBERSHIP_NOT_READY'),
}) {
  if (typeof start !== 'function') throw new TypeError('start must be a function')
  const startedAt = now()
  const deadline = startedAt + Math.max(1, Number(deadlineMs) || DEFAULT_START_TIMEOUT_MS)
  const delay = Math.max(1, Number(retryMs) || DEFAULT_START_RETRY_MS)
  let lastRetryableError = null

  while (!shouldStop()) {
    try {
      const remaining = deadline - now()
      if (remaining <= 0) {
        if (lastRetryableError) throw lastRetryableError
        const error = new Error('relay startup timed out')
        error.code = 'HOST_START_TIMEOUT'
        throw error
      }
      const relay = await startAttemptWithTimeout(start, configPath, remaining)
      if (shouldStop()) {
        if (relay && typeof relay.shutdown === 'function') {
          try {
            await relay.shutdown()
          } catch {
            // The caller is already stopping; it will report its own outcome.
          }
        }
        return null
      }
      return relay
    } catch (error) {
      if (!retryable(error)) throw error
      lastRetryableError = error
      const remaining = deadline - now()
      if (remaining <= 0) {
        // Preserve the native typed error and its safe category for callers;
        // callers must not log its free-form message.
        throw error
      }
      const fields = safeErrorFields(error)
      log('relay_waiting_for_membership', { category: fields.category, retry_ms: Math.min(delay, remaining) })
      await wait(Math.min(delay, remaining))
    }
  }
  return null
}

// The optional demo login trusts a header, so keep it on numeric loopback
// addresses. A network listener needs a real login provider and an explicit
// address. A proxy must never expose a demo listener to remote callers.
function sampleBindHost(login, configuredHost) {
  const host = configuredHost || '127.0.0.1'
  if (typeof login !== 'function' && host !== '127.0.0.1' && host !== '::1') {
    const error = new Error('a non-loopback listener requires a login provider')
    error.code = 'HOST_CONFIG_ERROR'
    throw error
  }
  return host
}

function listen(server, options) {
  return new Promise((resolve, reject) => {
    let settled = false
    const onError = (error) => {
      if (settled) return
      settled = true
      server.removeListener('listening', onListening)
      server.removeListener('error', onError)
      reject(error)
    }
    const onListening = () => {
      if (settled) return
      settled = true
      server.removeListener('error', onError)
      resolve(server.address())
    }
    server.once('error', onError)
    server.once('listening', onListening)
    try {
      server.listen(options)
    } catch (error) {
      onError(error)
    }
  })
}

function closeListener(server) {
  if (!server || !server.listening) return Promise.resolve()
  return new Promise((resolve) => {
    let settled = false
    const done = () => {
      if (settled) return
      settled = true
      resolve()
    }
    try {
      server.close(done)
    } catch {
      done()
    }
  })
}

function createUpgradeTracker() {
  const sockets = new Set()
  const track = (socket) => {
    if (!socket || typeof socket.once !== 'function') return socket
    sockets.add(socket)
    socket.once('close', () => sockets.delete(socket))
    socket.once('error', () => sockets.delete(socket))
    return socket
  }
  const end = () => {
    for (const socket of sockets) {
      try {
        if (!socket.destroyed) socket.end()
      } catch {
        // The socket may have closed between iteration and end().
      }
    }
  }
  const destroy = () => {
    for (const socket of sockets) {
      try {
        if (!socket.destroyed) socket.destroy()
      } catch {
        // Best effort during a forced grace-period expiry.
      }
    }
    sockets.clear()
  }
  const wait = (milliseconds) => {
    if (sockets.size === 0) return Promise.resolve(true)
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        clearInterval(interval)
        resolve(false)
      }, Math.max(0, milliseconds))
      if (typeof timer.unref === 'function') timer.unref()
      const interval = setInterval(() => {
        if (sockets.size !== 0) return
        clearTimeout(timer)
        clearInterval(interval)
        resolve(true)
      }, 10)
      if (typeof interval.unref === 'function') interval.unref()
    })
  }
  return { track, end, destroy, wait, get size() { return sockets.size } }
}

function refusalHeaders(challenge) {
  return typeof challenge === 'string' && challenge.length > 0 && !/[\r\n\0]/u.test(challenge)
    ? { 'www-authenticate': challenge }
    : {}
}

function refuseUpgrade(socket, status, headers = {}, graceMs = DEFAULT_UPGRADE_REFUSAL_GRACE_MS) {
  if (!socket || socket.destroyed) return
  const lines = [`HTTP/1.1 ${status}`, 'connection: close', 'content-length: 0']
  for (const [name, value] of Object.entries(headers)) {
    if (value === undefined || value === null) continue
    lines.push(`${name}: ${String(value)}`)
  }
  const timer = setTimeout(() => {
    try { socket.destroy?.() } catch {}
  }, Math.max(1, Number(graceMs) || DEFAULT_UPGRADE_REFUSAL_GRACE_MS))
  timer.unref?.()
  const clear = () => clearTimeout(timer)
  socket.once?.('close', clear)
  try {
    // A socket paused while host authentication was pending may not flush a
    // half-close by itself. Resume it for the refusal, then destroy it at the
    // bounded grace deadline if the peer keeps the half-open connection.
    socket.resume?.()
    if (typeof socket.end === 'function') socket.end(`${lines.join('\r\n')}\r\n\r\n`)
    else socket.destroy?.()
  } catch {
    clear()
    try { socket.destroy?.() } catch {}
  }
}

function normalizePublicOrigin(value) {
  if (value === undefined || value === null || value === '') return null
  if (typeof value !== 'string' || value.length > 512 || /[\r\n\0]/u.test(value)) return null
  try {
    const parsed = new URL(value)
    if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.pathname !== '/' || parsed.search || parsed.hash) return null
    return parsed.origin
  } catch {
    return null
  }
}

function validMetadataPath(relay) {
  const path = relay && relay.wellKnownPath
  // The native relay derives this from its fixed RFC 9728 segment and the
  // validated embedded prefix. Never put an arbitrary request target into a
  // challenge, even when a test double or a future adapter is malformed.
  return typeof path === 'string' && /^\/\.well-known\/oauth-protected-resource(?:\/[A-Za-z0-9._~-]+)+$/u.test(path)
    ? path
    : null
}

function verifiedMcpMetadataPath(relay, route) {
  const base = validMetadataPath(relay)
  const prefix = relay && relay.pathPrefix
  if (!base || typeof prefix !== 'string' || typeof route !== 'string' || !route.startsWith(`${prefix}/`)) return null
  const suffix = route.slice(prefix.length)
  const match = /^\/v1\/devices\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\/services\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\/http\/(mcp)$/iu.exec(suffix)
  if (!match) return null
  return `${base}/v1/devices/${match[1].toLowerCase()}/services/${match[2].toLowerCase()}/http/${match[3].toLowerCase()}`
}

function defaultChallenge(relay, publicOrigin, route) {
  const origin = normalizePublicOrigin(publicOrigin)
  const metadataPath = verifiedMcpMetadataPath(relay, route)
  if (!origin || !metadataPath) return 'Bearer realm="agentuplink"'
  return `Bearer realm="agentuplink", resource_metadata="${origin}${metadataPath}"`
}

function challengeFor(options, request, relay, route) {
  if (typeof options.challenge === 'function') {
    const value = options.challenge(request, relay, route)
    return refusalHeaders(value)['www-authenticate'] || defaultChallenge(relay, options.publicOrigin, route)
  }
  if (typeof options.challenge === 'string' && options.challenge.length > 0 && !/[\r\n\0]/u.test(options.challenge)) return options.challenge
  return defaultChallenge(relay, options.publicOrigin, route)
}

function defaultUnavailable(res) {
  if (res.headersSent || res.destroyed) return
  res.writeHead(503, { 'content-type': 'text/plain', 'retry-after': '1' })
  res.end('the tunnel is not available on this instance\n')
}

function hostAuthFailure(res, challenge, status = 401, body = 'log in first\n') {
  if (res.headersSent || res.destroyed) return
  res.writeHead(status, { 'content-type': 'text/plain', ...refusalHeaders(challenge) })
  res.end(body)
}

function pauseStream(stream) {
  try { stream?.pause?.() } catch {}
}

function resumeStream(stream) {
  try { stream?.resume?.() } catch {}
}

function classifyRoute(relay, route) {
  if (!relay) return 'application'
  if (isMetadata(relay, route)) return 'metadata'
  if (!isTunnel(relay, route)) return 'application'
  if (route === relay.pathPrefix) return 'tunnel-root'
  if (isPublicProbe(relay, route)) return 'probe'
  if (isDeviceSocket(relay, route)) return 'device'
  return 'consumer'
}

function callApplicationUpgrade(applicationUpgrade, request, socket, head, tracker) {
  if (typeof applicationUpgrade !== 'function') {
    refuseUpgrade(socket, '404 Not Found')
    return
  }
  tracker.track(socket)
  try {
    const result = applicationUpgrade(request, socket, head)
    if (result && typeof result.catch === 'function') {
      result.catch(() => {
        if (!socket.destroyed) refuseUpgrade(socket, '500 Internal Server Error')
      })
    }
  } catch {
    refuseUpgrade(socket, '500 Internal Server Error')
  }
}

/**
 * Build the request and upgrade dispatcher shared by both sample hosts.
 * `authenticate` and `consumerOptions` may be synchronous or asynchronous.
 * The relay handler is called only after both have settled, and the caller's
 * raw request headers are never modified here.
 */
function createHostDispatcher(options = {}) {
  const getRelay = typeof options.getRelay === 'function' ? options.getRelay : () => options.relay
  const getState = typeof options.getState === 'function' ? options.getState : () => options.state || 'ready'
  const authenticate = typeof options.authenticate === 'function' ? options.authenticate : async () => null
  const consumerOptions = typeof options.consumerOptions === 'function' ? options.consumerOptions : (auth) => auth?.options
  const applicationRequest = typeof options.applicationRequest === 'function'
    ? options.applicationRequest
    : (request, response, next) => (typeof next === 'function' ? next() : response.writeHead(404).end())
  const applicationUpgrade = options.applicationUpgrade
  const tracker = options.upgradeTracker || createUpgradeTracker()
  const budget = Number(options.authTimeoutMs)
  const authTimeoutMs = Number.isSafeInteger(budget) && budget > 0 ? budget : DEFAULT_AUTH_TIMEOUT_MS
  const log = typeof options.log === 'function' ? options.log : () => {}
  const challenge = options.challenge
  const publicOrigin = options.publicOrigin
  const unavailable = typeof options.unavailable === 'function' ? options.unavailable : defaultUnavailable

  const handleFailure = (error, request, response, socket) => {
    // Authentication can finish before the relay has taken ownership of the
    // input. Drain a rejected request so a caller that uploaded a body cannot
    // strand the HTTP connection; the native bridge owns flow control after a
    // successful handoff.
    if (response) resumeStream(request)
    if (error && error.code === 'HOST_AUTH_TIMEOUT') {
      log('consumer_auth_timeout')
      if (response) return hostAuthFailure(response, undefined, 503, 'authentication timed out\n')
      return refuseUpgrade(socket, '503 Service Unavailable', { 'retry-after': '1' })
    }
    log('consumer_auth_failed', { code: safeErrorFields(error).code })
    if (response) return hostAuthFailure(response, undefined, 503, 'authentication unavailable\n')
    refuseUpgrade(socket, '503 Service Unavailable', { 'retry-after': '1' })
  }

  // Cover the entire paused interval with one deadline. Node no longer
  // supplies an HTTP error handler for a socket after its upgrade event.
  const dispatchConsumer = async (relay, route, request, response, socket, head) => {
    const input = socket || request
    const output = socket || response
    const controller = new AbortController()
    const context = { signal: controller.signal }
    let disconnected = false
    let rejectLogin
    const cancelled = new Promise((resolve, reject) => { rejectLogin = reject })
    const disconnect = () => {
      disconnected = true
      rejectLogin(new Error('caller disconnected'))
      controller.abort()
    }
    const onError = () => {
      disconnect()
      input.destroy?.()
    }
    const timer = setTimeout(() => {
      const error = new Error('host authentication timed out')
      error.code = 'HOST_AUTH_TIMEOUT'
      rejectLogin(error)
      controller.abort()
    }, authTimeoutMs)
    timer.unref?.()
    input.once?.('error', onError)
    request.once?.('aborted', disconnect)
    output.once?.('close', disconnect)
    try {
      const prepare = Promise.resolve().then(async () => {
        if (context.signal.aborted) return null
        const user = await authenticate(request, context)
        if (!user || context.signal.aborted) return null
        const edits = await consumerOptions(user, request, context)
        // A missing replacement must never fall through to the caller's
        // original bearer. Always strip host credentials, even with a custom
        // token provider. The bridge applies header replacements last.
        const authorization = edits?.headers?.authorization
        if (typeof authorization !== 'string' || !/^Bearer \S+$/u.test(authorization) ||
            (edits.removeHeaders !== undefined && !Array.isArray(edits.removeHeaders))) {
          const error = new Error('host authentication did not produce relay credential edits')
          error.code = 'HOST_AUTH_ERROR'
          throw error
        }
        const removeHeaders = [...new Set([...DEFAULT_CREDENTIAL_HEADERS, ...(edits.removeHeaders || [])])]
        return { ...edits, removeHeaders }
      })
      const pending = Promise.race([prepare, cancelled])
      pauseStream(input)
      if (input.destroyed || output.destroyed || request.aborted) disconnect()
      const edits = await pending
      if (disconnected || output.destroyed || output.writableEnded) return
      if (!edits) {
        const value = challengeFor({ challenge, publicOrigin }, request, relay, route)
        if (socket) return refuseUpgrade(socket, '401 Unauthorized', refusalHeaders(value))
        resumeStream(input)
        return hostAuthFailure(response, value)
      }
      if (getState() !== 'ready' || getRelay() !== relay) {
        if (socket) return refuseUpgrade(socket, '503 Service Unavailable', { 'retry-after': '1' })
        resumeStream(input)
        return unavailable(response)
      }
      const handled = socket
        ? relay.handleUpgrade(request, socket, head, edits)
        : relay.handleRequest(request, response, edits)
      handled?.catch?.(error => handleFailure(error, request, response, socket))
    } catch (error) {
      if (!disconnected) handleFailure(error, request, response, socket)
    } finally {
      clearTimeout(timer)
      input.off?.('error', onError)
      request.off?.('aborted', disconnect)
      output.off?.('close', disconnect)
    }
  }

  const handleRequest = (request, response, next) => {
    const relay = getRelay()
    const route = pathOf(request)
    const kind = classifyRoute(relay, route)
    if (kind === 'application') return applicationRequest(request, response, next)
    if (getState() !== 'ready') return unavailable(response)
    if (kind === 'metadata' || kind === 'probe' || kind === 'device') {
      try {
        const handled = relay.handleRequest(request, response)
        if (handled && typeof handled.catch === 'function') {
          handled.catch((error) => handleFailure(error, request, response))
        }
        return handled
      } catch (error) {
        return handleFailure(error, request, response)
      }
    }
    return dispatchConsumer(relay, route, request, response)
  }

  const handleUpgrade = (request, socket, head) => {
    const relay = getRelay()
    const route = pathOf(request)
    const kind = classifyRoute(relay, route)
    if (kind === 'application') return callApplicationUpgrade(applicationUpgrade, request, socket, head, tracker)
    if (kind === 'tunnel-root' || kind === 'metadata' || kind === 'probe') return refuseUpgrade(socket, '404 Not Found')
    if (getState() !== 'ready') return refuseUpgrade(socket, '503 Service Unavailable', { 'retry-after': '1' })
    if (kind === 'device') {
      try {
        const handled = relay.handleUpgrade(request, socket, head)
        if (handled && typeof handled.catch === 'function') {
          handled.catch(() => refuseUpgrade(socket, '503 Service Unavailable', { 'retry-after': '1' }))
        }
        return handled
      } catch {
        return refuseUpgrade(socket, '503 Service Unavailable', { 'retry-after': '1' })
      }
    }
    return dispatchConsumer(relay, route, request, null, socket, head)
  }

  return {
    handleRequest,
    handleUpgrade,
    classifyRoute: (route, relay = getRelay()) => classifyRoute(relay, route),
    assertRelayMount,
    tracker,
  }
}

async function shutdownHost({
  servers = [],
  relay,
  relayPromise,
  tracker,
  graceMs = DEFAULT_SHUTDOWN_GRACE_MS,
  log = () => {},
}) {
  const listeners = Array.isArray(servers) ? servers.filter(Boolean) : [servers].filter(Boolean)
  for (const server of listeners) {
    try {
      server.closeIdleConnections?.()
    } catch {
      // A listener that never bound is already closed.
    }
  }
  tracker?.end?.()
  let started = relay || null
  const relayShutdown = Promise.resolve(relayPromise || relay)
    .catch(() => null)
    .then((value) => {
      started = value || started
      if (value && typeof value.shutdown === 'function') return value.shutdown()
      return undefined
    })
  const operations = [
    ...listeners.map((server) => closeListener(server)),
    tracker?.wait?.(Math.max(0, Number(graceMs) || DEFAULT_SHUTDOWN_GRACE_MS)) || Promise.resolve(true),
    relayShutdown,
  ]
  const bounded = Promise.allSettled(operations)
  let forced = false
  let graceTimer
  const timer = new Promise((resolve) => {
    graceTimer = setTimeout(() => {
      forced = true
      tracker?.destroy?.()
      for (const server of listeners) {
        try { server.closeAllConnections?.() } catch {}
      }
      resolve()
    }, Math.max(1, Number(graceMs) || DEFAULT_SHUTDOWN_GRACE_MS))
  })
  await Promise.race([bounded, timer])
  if (!forced) clearTimeout(graceTimer)
  // Once the grace bound has elapsed, the host must be able to exit even if
  // an application request or relay task is wedged.  `allSettled` already
  // owns rejection handling for the in-flight operations; do not await it a
  // second time on the forced path.
  if (forced) return { forced: true, started }
  const settled = await bounded
  const failed = settled.find((result) => result.status === 'rejected')
  if (failed) {
    log('relay_shutdown_failed', { code: safeErrorFields(failed.reason).code })
    throw failed.reason
  }
  return { forced, started }
}

module.exports = {
  DEFAULT_AUTH_TIMEOUT_MS,
  DEFAULT_START_TIMEOUT_MS,
  DEFAULT_START_RETRY_MS,
  DEFAULT_SHUTDOWN_GRACE_MS,
  DEFAULT_UPGRADE_REFUSAL_GRACE_MS,
  pathOf,
  under,
  isDeviceSocket,
  isPublicProbe,
  isMetadata,
  isTunnel,
  classifyRoute,
  assertRelayMount,
  membershipCategory,
  safeErrorFields,
  startRelayWithRetry,
  listen,
  sampleBindHost,
  closeListener,
  createUpgradeTracker,
  refuseUpgrade,
  verifiedMcpMetadataPath,
  defaultUnavailable,
  normalizePublicOrigin,
  createHostDispatcher,
  shutdownHost,
}
