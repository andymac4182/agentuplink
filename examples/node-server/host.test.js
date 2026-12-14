'use strict'

const assert = require('node:assert/strict')
const { EventEmitter } = require('node:events')
const net = require('node:net')
const test = require('node:test')

const {
  assertRelayMount,
  createHostDispatcher,
  createUpgradeTracker,
  listen,
  sampleBindHost,
  membershipCategory,
  normalizePublicOrigin,
  refuseUpgrade,
  shutdownHost,
  startRelayWithRetry,
} = require('./host')

const relayShape = (overrides = {}) => ({
  pathPrefix: '/tunnel',
  wellKnownPath: '/.well-known/oauth-protected-resource/tunnel',
  handleRequest(request, response, options) {
    response.calls.push({ request, options })
    response.writeHead(200)
    response.end('relay\n')
  },
  handleUpgrade(request, socket, head, options) {
    socket.upgrade = { request, head, options }
  },
  ...overrides,
})

const response = () => ({
  calls: [],
  headersSent: false,
  destroyed: false,
  writableEnded: false,
  writeHead(status, headers) {
    this.status = status
    this.headers = headers
    this.headersSent = true
  },
  end(body) {
    this.body = body
    this.writableEnded = true
  },
})

const request = (url, headers = {}) => ({
  method: 'GET',
  url,
  headers,
  rawHeaders: Object.entries(headers).flat(),
  httpVersion: '1.1',
})

const settle = () => new Promise((resolve) => setTimeout(resolve, 10))

test('relay mounts must be explicit and non-empty', () => {
  assert.equal(assertRelayMount(relayShape()), null)
  assert.equal(assertRelayMount(relayShape({ pathPrefix: '' })).code, 'HOST_CONFIG_ERROR')
  assert.equal(assertRelayMount(relayShape({ pathPrefix: '/' })).code, 'HOST_CONFIG_ERROR')
  assert.equal(assertRelayMount(relayShape({ pathPrefix: '/readyz' })).code, 'HOST_CONFIG_ERROR')
  assert.equal(assertRelayMount(relayShape({ wellKnownPath: '' })).code, 'HOST_CONFIG_ERROR')
})

test('metadata and relay probes are public, while consumer HTTP awaits async login', async () => {
  const relay = relayShape()
  const loginCalls = []
  const dispatcher = createHostDispatcher({
    relay,
    state: 'ready',
    authenticate: async (req) => {
      loginCalls.push(req.url)
      await new Promise((resolve) => setImmediate(resolve))
      return req.headers['x-user'] === 'alice' ? { id: 'alice' } : null
    },
    consumerOptions: async (user) => ({
      headers: { authorization: `Bearer ${user.id}` },
      removeHeaders: ['cookie', 'x-user'],
    }),
    applicationRequest: (_req, res) => {
      res.writeHead(404)
      res.end('application\n')
    },
  })

  const metadata = response()
  dispatcher.handleRequest(request('/.well-known/oauth-protected-resource/tunnel/v1/x'), metadata)
  assert.equal(metadata.calls.length, 1)
  assert.equal(metadata.calls[0].options, undefined)

  const probe = response()
  dispatcher.handleRequest(request('/tunnel/readyz'), probe)
  assert.equal(probe.calls.length, 1)
  assert.equal(probe.calls[0].options, undefined)

  const anonymous = response()
  dispatcher.handleRequest(request('/tunnel/v1/devices/x', { cookie: 'private' }), anonymous)
  await settle()
  assert.equal(anonymous.status, 401)
  assert.match(anonymous.headers['www-authenticate'], /^Bearer /)

  const consumer = response()
  dispatcher.handleRequest(request('/tunnel/v1/devices/x', { 'x-user': 'alice', cookie: 'private' }), consumer)
  await settle()
  assert.equal(consumer.status, 200)
  assert.equal(consumer.calls.length, 1)
  assert.deepEqual(consumer.calls[0].options, {
    headers: { authorization: 'Bearer alice' },
    removeHeaders: [...require('./consumer-auth').DEFAULT_CREDENTIAL_HEADERS, 'x-user'],
  })
  assert.deepEqual(loginCalls, ['/tunnel/v1/devices/x', '/tunnel/v1/devices/x'])
})

test('default auth challenges never reflect request values', async () => {
  const relay = relayShape()
  assert.equal(normalizePublicOrigin('http://public.example'), null)
  assert.equal(normalizePublicOrigin('https://public.example/'), 'https://public.example')

  const defaultDispatcher = createHostDispatcher({
    relay,
    state: 'ready',
    authenticate: async () => null,
  })
  const anonymous = response()
  defaultDispatcher.handleRequest(request('/tunnel/v1/evil%0d%0a', {
    host: 'attacker.example',
    cookie: 'session=secret',
  }), anonymous)
  await settle()
  assert.equal(anonymous.headers['www-authenticate'], 'Bearer realm="agentuplink"')
  assert.doesNotMatch(anonymous.headers['www-authenticate'], /attacker|evil|secret/u)

  const configured = createHostDispatcher({
    relay,
    state: 'ready',
    publicOrigin: 'https://public.example',
    authenticate: async () => null,
  })
  const withMetadata = response()
  const deviceId = '01234567-89ab-cdef-0123-456789abcdef'
  const serviceId = 'fedcba98-7654-3210-fedc-ba9876543210'
  configured.handleRequest(request(`/tunnel/v1/devices/${deviceId}/services/${serviceId}/http/mcp`, { host: 'attacker.example' }), withMetadata)
  await settle()
  assert.equal(
    withMetadata.headers['www-authenticate'],
    `Bearer realm="agentuplink", resource_metadata="https://public.example/.well-known/oauth-protected-resource/tunnel/v1/devices/${deviceId}/services/${serviceId}/http/mcp"`,
  )
  assert.doesNotMatch(withMetadata.headers['www-authenticate'], /attacker|evil/u)

  const nonMcp = response()
  configured.handleRequest(request(`/tunnel/v1/devices/${deviceId}/services/${serviceId}/echo`, { host: 'attacker.example' }), nonMcp)
  await settle()
  assert.equal(nonMcp.headers['www-authenticate'], 'Bearer realm="agentuplink"')

  const explicit = createHostDispatcher({
    relay,
    state: 'ready',
    publicOrigin: 'http://not-trusted.example',
    challenge: 'Bearer realm="trusted", resource_metadata="https://public.example/metadata"',
    authenticate: async () => null,
  })
  const explicitResponse = response()
  explicit.handleRequest(request('/tunnel/v1/evil', { host: 'attacker.example' }), explicitResponse)
  await settle()
  assert.equal(explicitResponse.headers['www-authenticate'], 'Bearer realm="trusted", resource_metadata="https://public.example/metadata"')
})

test('denied paused upgrades close even if the peer holds its write side open', async (t) => {
  const server = net.createServer({ allowHalfOpen: true })
  const closed = new Promise(resolve => server.once('connection', socket => {
    socket.once('close', resolve)
    socket.pause()
    refuseUpgrade(socket, '401 Unauthorized', { 'www-authenticate': 'Bearer realm="agentuplink"' }, 50)
  }))
  try {
    await new Promise((resolve, reject) => {
      server.once('error', reject)
      server.listen(0, '127.0.0.1', resolve)
    })
  } catch (error) {
    if (error && error.code === 'EPERM') {
      t.skip('loopback sockets are unavailable in this sandbox')
      return
    }
    throw error
  }
  const client = net.connect({ host: '127.0.0.1', port: server.address().port, allowHalfOpen: true })
  let response = ''
  let timeout
  try {
    const received = new Promise((resolve, reject) => {
      client.once('error', reject)
      client.on('data', chunk => { response += chunk.toString() })
      client.once('end', resolve)
    })
    await Promise.race([
      Promise.all([received, closed]),
      new Promise((_, reject) => { timeout = setTimeout(() => reject(new Error('refused upgrade stayed open')), 2000) }),
    ])
    assert.match(response, /^HTTP\/1\.1 401 Unauthorized\r\n/u)
    assert.equal(client.writableEnded, false)
  } finally {
    clearTimeout(timeout)
    client.destroy()
    await new Promise(resolve => server.close(resolve))
  }
})

test('unrelated upgrades go to the application and relay upgrades await async login', async () => {
  const relay = relayShape()
  const application = []
  const dispatcher = createHostDispatcher({
    relay,
    state: 'ready',
    authenticate: async () => ({ id: 'alice' }),
    consumerOptions: async () => ({ headers: { authorization: 'Bearer relay' } }),
    applicationUpgrade: (req, socket, head) => application.push({ req, socket, head }),
  })
  const appSocket = new EventEmitter()
  appSocket.destroyed = false
  dispatcher.handleUpgrade(request('/app/socket'), appSocket, Buffer.from('head'))
  assert.equal(application.length, 1)
  assert.equal(dispatcher.tracker.size, 1)

  const socket = new EventEmitter()
  socket.destroyed = false
  dispatcher.handleUpgrade(request('/tunnel/v1/consumer'), socket, Buffer.alloc(0))
  await settle()
  assert.equal(socket.upgrade.options.headers.authorization, 'Bearer relay')
})

test('an error while login is pending cancels the provider and releases stream listeners', async () => {
  for (const upgrade of [false, true]) {
    let signal
    const dispatcher = createHostDispatcher({
      relay: relayShape(),
      authenticate: (_request, context) => {
        signal = context.signal
        return new Promise(() => {})
      },
    })
    const req = Object.assign(new EventEmitter(), request('/tunnel/v1/devices'))
    const res = Object.assign(new EventEmitter(), response())
    const socket = new EventEmitter()
    const operation = upgrade
      ? dispatcher.handleUpgrade(req, socket, Buffer.alloc(0))
      : dispatcher.handleRequest(req, res)
    await new Promise(resolve => setImmediate(resolve))
    const input = upgrade ? socket : req
    input.emit('error', new Error('synthetic disconnect'))
    await operation
    assert.ok(signal.aborted)
    assert.equal(res.calls.length, 0)
    assert.equal(socket.upgrade, undefined)
    assert.equal(input.listenerCount('error'), 0)
    assert.equal(req.listenerCount('aborted'), 0)
    assert.equal((upgrade ? socket : res).listenerCount('close'), 0)
  }
})

test('host authentication has one cancellable deadline across both callbacks', async () => {
  let signal
  const dispatcher = createHostDispatcher({
    relay: relayShape(),
    authTimeoutMs: 15,
    authenticate: () => ({ id: 'alice' }),
    consumerOptions: (_user, _request, context) => {
      signal = context.signal
      return new Promise(() => {})
    },
  })
  const res = response()
  const keepAlive = setTimeout(() => {}, 1000)
  try {
    await dispatcher.handleRequest(request('/tunnel/v1/devices'), res)
    assert.equal(res.status, 503)
    assert.ok(signal.aborted)
    assert.equal(res.calls.length, 0)
  } finally {
    clearTimeout(keepAlive)
  }
})

test('missing credential edits never forward the application bearer', async () => {
  for (const edits of [undefined, {}, { headers: { authorization: '' } }]) {
    const dispatcher = createHostDispatcher({
      relay: relayShape(),
      authenticate: () => ({ options: edits }),
    })
    const res = response()
    dispatcher.handleRequest(request('/tunnel/v1/devices', { authorization: 'Bearer caller' }), res)
    await new Promise(resolve => setImmediate(resolve))
    assert.equal(res.status, 503)
    assert.equal(res.calls.length, 0)
  }
})

test('draining or replacing a relay during login refuses both HTTP and upgrades', async () => {
  for (const replace of [false, true]) {
    let state = 'ready'
    let relay = relayShape()
    let finishLogin
    const login = new Promise(resolve => { finishLogin = resolve })
    const dispatcher = createHostDispatcher({
      getRelay: () => relay,
      getState: () => state,
      authenticate: () => login,
    })
    const res = response()
    const socket = new EventEmitter()
    socket.end = value => { socket.refusal = value; socket.emit('close') }
    dispatcher.handleRequest(request('/tunnel/v1/devices'), res)
    dispatcher.handleUpgrade(request('/tunnel/v1/devices/a/echo'), socket, Buffer.alloc(0))
    await new Promise(resolve => setImmediate(resolve))
    if (replace) relay = relayShape()
    else state = 'stopped'
    finishLogin({ options: { headers: { authorization: 'Bearer relay' } } })
    await new Promise(resolve => setImmediate(resolve))
    assert.equal(res.status, 503)
    assert.equal(res.calls.length, 0)
    assert.match(socket.refusal, /^HTTP\/1\.1 503/u)
    assert.equal(socket.upgrade, undefined)
  }
})

test('demo listeners stay on numeric loopback and wider binds require a login provider', () => {
  for (const value of [undefined, '', '127.0.0.1']) {
    assert.equal(sampleBindHost(undefined, value), '127.0.0.1')
  }
  assert.equal(sampleBindHost(undefined, '::1'), '::1')
  for (const host of ['0.0.0.0', '::', '10.0.0.4', 'localhost']) {
    assert.throws(() => sampleBindHost(undefined, host), { code: 'HOST_CONFIG_ERROR' })
    assert.equal(sampleBindHost(async () => null, host), host)
  }
  assert.equal(sampleBindHost(async () => null), '127.0.0.1')
})

test('partial startup closes bound listeners and releases bind error handlers', async t => {
  const first = net.createServer()
  const second = net.createServer()
  const options = { host: '127.0.0.1', port: 0 }
  try {
    const address = await listen(first, options)
    await assert.rejects(listen(second, { ...options, port: address.port }), { code: 'EADDRINUSE' })
    await assert.rejects(listen(first, options), { code: 'ERR_SERVER_ALREADY_LISTEN' })
    for (const server of [first, second]) {
      assert.equal(server.listenerCount('listening'), 0)
      assert.equal(server.listenerCount('error'), 0)
    }
  } catch (error) {
    if (error.code !== 'EPERM') throw error
    t.skip('loopback sockets are unavailable in this sandbox')
  } finally {
    const result = await shutdownHost({ servers: [first, second], graceMs: 1000 })
    assert.equal(result.forced, false)
    assert.equal(first.listening, false)
    assert.equal(second.listening, false)
  }
})

test('membership retry is bounded, logs a safe category, and stops cleanly', async () => {
  let attempts = 0
  const events = []
  await assert.rejects(
    startRelayWithRetry({
      start: async () => {
        attempts += 1
        const error = new Error('MEMBERSHIP_NOT_READY: category=authority secret=redacted')
        error.code = 'MEMBERSHIP_NOT_READY'
        throw error
      },
      deadlineMs: 7,
      retryMs: 2,
      log: (...args) => events.push(args),
      wait: async () => {},
    }),
    (error) => error.code === 'MEMBERSHIP_NOT_READY',
  )
  assert.ok(attempts > 0)
  assert.ok(events.some(([event, fields]) => event === 'relay_waiting_for_membership' && fields.category === 'authority'))
})

test('a hanging relay start is bounded and a late relay is shut down', async () => {
  let resolveStart
  let shutdowns = 0
  const start = new Promise((resolve) => { resolveStart = resolve })
  await assert.rejects(
    startRelayWithRetry({ start: () => start, deadlineMs: 5 }),
    (error) => error.code === 'HOST_START_TIMEOUT',
  )
  resolveStart({ shutdown: async () => { shutdowns += 1 } })
  await new Promise((resolve) => setImmediate(resolve))
  assert.equal(shutdowns, 1)
})

test('permanent startup failures are not retried', async () => {
  let attempts = 0
  const error = Object.assign(new Error('catalog is unavailable'), { code: 'CATALOG_UNAVAILABLE' })
  await assert.rejects(
    startRelayWithRetry({
      start: async () => {
        attempts += 1
        throw error
      },
      deadlineMs: 100,
      wait: async () => { throw new Error('permanent failure was retried') },
    }),
    (received) => received === error,
  )
  assert.equal(attempts, 1)
})

test('startup interruption closes a relay that resolves after the stop request', async () => {
  let stopping = false
  let shutdowns = 0
  const relay = { shutdown: async () => { shutdowns += 1 } }
  const result = await startRelayWithRetry({
    start: async () => {
      stopping = true
      return relay
    },
    shouldStop: () => stopping,
  })
  assert.equal(result, null)
  assert.equal(shutdowns, 1)
})

test('membership categories are allowlisted and diagnostics never echo the reason', () => {
  const error = new Error('category=redis password=should-not-log')
  assert.equal(membershipCategory(error), 'unknown')
})

test('upgrade tracker removes closed application sockets', async () => {
  const tracker = createUpgradeTracker()
  const socket = new EventEmitter()
  socket.destroyed = false
  tracker.track(socket)
  assert.equal(tracker.size, 1)
  socket.emit('close')
  assert.equal(tracker.size, 0)
  await tracker.wait(1)
})

test('concurrent application upgrades drain together within shutdown grace', async () => {
  const tracker = createUpgradeTracker()
  const sockets = [new EventEmitter(), new EventEmitter(), new EventEmitter()]
  for (const socket of sockets) {
    socket.destroyed = false
    socket.end = () => {
      socket.writableEnded = true
      queueMicrotask(() => socket.emit('close'))
    }
    socket.destroy = () => {
      socket.destroyed = true
      socket.emit('close')
    }
    tracker.track(socket)
  }
  const result = await shutdownHost({ tracker, graceMs: 50 })
  assert.equal(result.forced, false)
  assert.equal(tracker.size, 0)
  assert.deepEqual(sockets.map((socket) => socket.writableEnded), [true, true, true])
})

test('long unrelated host responses are forcibly bounded at shutdown grace', async () => {
  let forceClosed = 0
  const server = {
    listening: true,
    closeIdleConnections() {},
    close() {},
    closeAllConnections() { forceClosed += 1 },
  }
  const started = Date.now()
  const result = await shutdownHost({ servers: [server], graceMs: 10 })
  assert.equal(result.forced, true)
  assert.equal(forceClosed, 1)
  assert.ok(Date.now() - started < 500)
})

test('shutdown does not wait forever for a relay still retrying startup', async () => {
  let resolveStart
  const start = new Promise((resolve) => { resolveStart = resolve })
  const result = await shutdownHost({ relayPromise: start, graceMs: 5 })
  assert.equal(result.forced, true)
  resolveStart(null)
})
