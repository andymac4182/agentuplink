'use strict'

const assert = require('node:assert/strict')
const { execFileSync } = require('node:child_process')
const { mkdtempSync, readFileSync, rmSync } = require('node:fs')
const { once } = require('node:events')
const { join } = require('node:path')
const { tmpdir } = require('node:os')
const https = require('node:https')
const test = require('node:test')

const {
  MAX_RESPONSE_BODY_BYTES,
  RelayClientError,
  createRelayCallPool,
  createRelayClient,
} = require('@agentuplink/sdk/client')
const exitNode = require('@agentuplink/sdk/exit-node')
const relayRole = require('@agentuplink/sdk/relay')

const EXIT_NODE = '33333333-3333-4333-8333-333333333333'
const GROUP = '77777777-7777-4777-8777-777777777777'
const SERVICE = '88888888-8888-4888-8888-888888888888'
const SECRET = 'synthetic-access-token-that-must-not-escape'

function deferred() {
  let resolve
  const promise = new Promise(value => {
    resolve = value
  })
  return { promise, resolve }
}

function waitForSocketClose(socket) {
  if (socket.destroyed) return Promise.resolve()
  return new Promise(resolve => {
    socket.once('close', resolve)
    if (socket.destroyed) resolve()
  })
}

function certificate() {
  const directory = mkdtempSync(join(tmpdir(), 'agentuplink-sdk-'))
  const keyPath = join(directory, 'key.pem')
  const certPath = join(directory, 'cert.pem')
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'ML-DSA-65', '-noenc',
    '-keyout', keyPath, '-out', certPath, '-days', '1',
    '-subj', '/CN=localhost',
    '-addext', 'subjectAltName=IP:127.0.0.1,DNS:localhost',
  ], { stdio: 'ignore' })
  return {
    directory,
    key: readFileSync(keyPath),
    cert: readFileSync(certPath),
  }
}

async function startServer(t, options = {}) {
  const tls = certificate()
  const { requestHandler, ...tlsOptions } = options
  const requests = []
  const connections = []
  const secureConnections = []
  const server = https.createServer({ key: tls.key, cert: tls.cert, ...tlsOptions }, (request, response) => {
    const record = { method: request.method, url: request.url, headers: request.headers, body: Buffer.alloc(0) }
    requests.push(record)
    const chunks = []
    request.on('data', chunk => chunks.push(Buffer.from(chunk)))
    request.on('end', () => {
      record.body = Buffer.concat(chunks)
      if (typeof requestHandler === 'function' && requestHandler(request, response, record) === true) return
      if (request.url === '/redirect') {
        response.writeHead(302, { location: '/should-not-follow' })
        response.end()
        return
      }
      if (request.url === '/too-large') {
        response.writeHead(200, { 'content-length': String(16 * 1024 * 1024 + 1) })
        response.end()
        return
      }
      if (request.url === '/slow') {
        setTimeout(() => response.end('late'), 500)
        return
      }
      if (request.url.endsWith('/fs')) {
        response.setHeader('content-type', 'application/json')
        response.end(JSON.stringify({ schema: 'agent-tunnel.fs.v1', synthetic: true }))
        return
      }
      response.setHeader('content-type', 'application/octet-stream')
      response.end('ok')
    })
  })
  server.on('connection', socket => connections.push(socket))
  server.on('secureConnection', socket => secureConnections.push(socket))
  server.on('clientError', () => {})
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {
    server.close()
    server.closeAllConnections()
    rmSync(tls.directory, { recursive: true, force: true })
  })
  return {
    requests,
    connections,
    secureConnections,
    url: `https://127.0.0.1:${server.address().port}`,
    cert: tls.cert,
  }
}

test('package exports are native-free until an optional role is used', () => {
  const packageJson = require('../package.json')
  assert.equal(packageJson.name, '@agentuplink/sdk')
  assert.equal(packageJson.version, '0.1.0')
  assert.equal(packageJson.engines.node, '>=22')
  assert.deepEqual(packageJson.dependencies, undefined)

  const root = require('@agentuplink/sdk')
  const client = require('@agentuplink/sdk/client')
  assert.equal(root.createRelayClient, client.createRelayClient)
  assert.equal(root.createRelayCallPool, client.createRelayCallPool)
  assert.equal(typeof exitNode.startExitNode, 'function')
  assert.equal(typeof relayRole.EmbeddedRelay.start, 'function')
  assert.equal(relayRole.EmbeddedRelay.isDeviceCredentialError(new Error('synthetic')), false)
})

test('optional native role failures are stable and do not echo paths', async () => {
  assert.throws(
    () => exitNode.startExitNode({ profileToml: SECRET }),
    error => error.code === 'NATIVE_CLIENT_UNAVAILABLE' && !error.message.includes(SECRET),
  )
  await assert.rejects(
    () => relayRole.startRelay('/synthetic/relay.toml'),
    error => error.code === 'NATIVE_RELAY_UNAVAILABLE' && !error.message.includes('relay.toml'),
  )
})

test('requires TLS 1.3 and can require hybrid exchange independently of the ML-DSA certificate', async (t) => {
  const call = async (server, requireHybrid) => createRelayClient({
    origin: server.url,
    ca: server.cert,
    requireHybrid,
    token: () => SECRET,
  }).call({ exitNodeId: EXIT_NODE, serviceId: SERVICE, path: '/probe' })
  const hybrid = await startServer(t, { minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768' })
  assert.equal((await call(hybrid, true)).status, 200)
  assert.equal((await call(hybrid, false)).status, 200)
  const classical = await startServer(t, { minVersion: 'TLSv1.3', ecdhCurve: 'X25519' })
  await assert.rejects(call(classical, true), { code: 'NETWORK_ERROR' })
  assert.equal(classical.requests.length, 0)
  assert.equal((await call(classical, false)).status, 200)
  const legacy = await startServer(t, { maxVersion: 'TLSv1.2' })
  await assert.rejects(call(legacy, false), { code: 'NETWORK_ERROR' })
  assert.equal(legacy.requests.length, 0)
  await assert.rejects(call(classical, 'yes'), { code: 'INVALID_CONFIG' })
})

test('HTTPS proxy calls preserve the target and isolate credentials', async (t) => {
  const server = await startServer(t)
  let tokenCalls = 0
  const client = createRelayClient({
    origin: server.url,
    ca: server.cert,
    timeoutMs: 5000,
    token: async () => {
      tokenCalls += 1
      return SECRET
    },
  })
  const response = await client.call({
    exitNodeId: EXIT_NODE,
    serviceId: SERVICE,
    path: '/echo/%2Ejson?x=a%2Bb&y=1',
    method: 'POST',
    headers: { 'content-type': 'application/octet-stream' },
    body: Buffer.from('hello'),
    workloadToken: 'synthetic-workload-token',
  })
  assert.equal(response.status, 200)
  assert.equal(response.body.toString(), 'ok')
  assert.equal(tokenCalls, 1)
  assert.equal(server.requests.length, 1)
  const request = server.requests[0]
  assert.equal(request.url, '/echo/%2Ejson?x=a%2Bb&y=1')
  assert.equal(request.headers.authorization, `Bearer ${SECRET}`)
  assert.equal(request.headers['x-authorization'], 'Bearer synthetic-workload-token')
  assert.equal(request.headers['x-exit-node-id'], EXIT_NODE)
  assert.equal(request.headers['x-exit-node-group-id'], undefined)
  assert.equal(request.headers['x-service-id'], SERVICE)
  assert.equal(request.body.toString(), 'hello')

  await assert.rejects(
    () => client.call({
      exitNodeId: EXIT_NODE,
      serviceId: SERVICE,
      path: '/echo',
      headers: { Authorization: 'caller-controlled' },
    }),
    error => error.code === 'INVALID_REQUEST',
  )
  assert.equal(tokenCalls, 1)
})

test('call pools reuse hybrid TLS, isolate calls, and leave direct transports fresh', async (t) => {
  const server = await startServer(t, {
    minVersion: 'TLSv1.3',
    ecdhCurve: 'X25519MLKEM768',
  })
  let tokenCalls = 0
  const client = createRelayClient({
    origin: server.url,
    ca: server.cert,
    requireHybrid: true,
    token: () => `pool-access-${++tokenCalls}`,
  })
  const pool = createRelayCallPool(client, 2)
  assert.equal(Object.isFrozen(pool), true)
  assert.equal(typeof pool.call, 'function')
  assert.equal(typeof pool.close, 'function')

  await pool.call({
    exitNodeId: EXIT_NODE,
    serviceId: SERVICE,
    path: '/pool/node',
    method: 'POST',
    headers: { 'content-type': 'application/octet-stream' },
    body: 'node-body',
    workloadToken: 'workload-node',
  })
  await pool.call({
    exitNodeGroupId: GROUP,
    serviceId: SERVICE,
    path: '/pool/group',
    headers: { accept: 'application/octet-stream' },
    workloadToken: 'workload-group',
  })

  assert.equal(tokenCalls, 2)
  assert.equal(server.secureConnections.length, 1)
  const node = server.requests.find(request => request.url === '/pool/node')
  const group = server.requests.find(request => request.url === '/pool/group')
  assert.equal(node.headers.authorization, 'Bearer pool-access-1')
  assert.equal(node.headers['x-exit-node-id'], EXIT_NODE)
  assert.equal(node.headers['x-exit-node-group-id'], undefined)
  assert.equal(node.headers['x-service-id'], SERVICE)
  assert.equal(node.headers['x-authorization'], 'Bearer workload-node')
  assert.equal(node.body.toString(), 'node-body')
  assert.equal(group.headers.authorization, 'Bearer pool-access-2')
  assert.equal(group.headers['x-exit-node-id'], undefined)
  assert.equal(group.headers['x-exit-node-group-id'], GROUP)
  assert.equal(group.headers['x-service-id'], SERVICE)
  assert.equal(group.headers['x-authorization'], 'Bearer workload-group')

  pool.close()
  await client.call({ exitNodeId: EXIT_NODE, serviceId: SERVICE, path: '/fresh/one' })
  await client.call({ exitNodeId: EXIT_NODE, serviceId: SERVICE, path: '/fresh/two' })
  assert.equal(server.secureConnections.length, 3)

  const acp = client.acp({ deviceId: EXIT_NODE, serviceId: SERVICE })
  await acp.request()
  await acp.request()
  assert.equal(server.secureConnections.length, 5)
})

test('call pools bound admission while tokens wait and close only after drain', { timeout: 10_000 }, async (t) => {
  const tokenGate = deferred()
  const requestSeen = deferred()
  const responseGate = deferred()
  const server = await startServer(t, {
    requestHandler: (request, response) => {
      if (request.url !== '/hold') return false
      requestSeen.resolve()
      responseGate.promise.then(() => {
        if (!response.destroyed) response.end('released')
      })
      return true
    },
  })
  let tokenCalls = 0
  const client = createRelayClient({
    origin: server.url,
    ca: server.cert,
    token: () => {
      tokenCalls += 1
      return tokenCalls === 1 ? tokenGate.promise : `access-${tokenCalls}`
    },
  })
  const pool = createRelayCallPool(client, 1)
  const admitted = pool.call({ exitNodeId: EXIT_NODE, serviceId: SERVICE, path: '/hold' })
  assert.equal(tokenCalls, 1)

  await assert.rejects(
    () => pool.call({ exitNodeId: EXIT_NODE, serviceId: SERVICE, path: '/busy-before-token' }),
    error => error.code === 'POOL_BUSY' && error.uncertain !== true,
  )
  assert.equal(tokenCalls, 1)
  assert.equal(server.requests.length, 0)

  tokenGate.resolve('access-one')
  await requestSeen.promise
  await assert.rejects(
    () => pool.call({ exitNodeId: EXIT_NODE, serviceId: SERVICE, path: '/busy-in-flight' }),
    error => error.code === 'POOL_BUSY' && error.uncertain !== true,
  )
  assert.equal(tokenCalls, 1)

  assert.equal(pool.close(), undefined)
  await assert.rejects(
    () => pool.call({ exitNodeId: EXIT_NODE, serviceId: SERVICE, path: '/closed' }),
    error => error.code === 'POOL_CLOSED' && error.uncertain !== true,
  )
  responseGate.resolve()
  const response = await admitted
  assert.equal(response.body.toString(), 'released')
  assert.equal(pool.close(), undefined)

  const connections = server.connections.slice()
  await Promise.all(connections.map(waitForSocketClose))
  assert.equal(connections.length, 1)
  assert.equal(connections.every(socket => socket.destroyed), true)
})

test('call pool sizes are bounded and invalid values use INVALID_CONFIG', () => {
  assert.throws(() => createRelayCallPool({ call() {} }, 1), TypeError)
  const client = createRelayClient({ origin: 'https://relay.example.test', token: () => 'access' })
  for (const size of [0, -1, 1.5, 17, NaN, Infinity, '1', null, undefined]) {
    assert.throws(
      () => createRelayCallPool(client, size),
      error => error.code === 'INVALID_CONFIG',
    )
  }
  for (const size of [1, 16]) {
    const pool = createRelayCallPool(client, size)
    assert.equal(Object.isFrozen(pool), true)
    pool.close()
  }
})

test('call pools release capacity after errors and in-flight cancellation', { timeout: 10_000 }, async (t) => {
  const seen = deferred()
  const server = await startServer(t, {
    requestHandler(request) {
      if (request.url !== '/cancel') return false
      seen.resolve()
      return true
    },
  })
  let tokens = 0
  const client = createRelayClient({
    origin: server.url,
    ca: server.cert,
    token() {
      if (++tokens === 1) throw new Error('unavailable')
      return 'access'
    },
  })
  const pool = createRelayCallPool(client, 1)
  t.after(() => pool.close())
  const input = { exitNodeId: EXIT_NODE, serviceId: SERVICE, path: '/clean' }
  await assert.rejects(pool.call({ ...input, exitNodeGroupId: GROUP }), { code: 'INVALID_REQUEST' })
  await assert.rejects(pool.call({ ...input, signal: AbortSignal.abort() }), { code: 'ABORTED' })
  await assert.rejects(pool.call(input), { code: 'TOKEN_PROVIDER_FAILED' })
  assert.equal(tokens, 1)
  assert.equal(server.connections.length, 0)
  const abort = new AbortController()
  const pending = pool.call({ ...input, path: '/cancel', signal: abort.signal })
  await seen.promise
  abort.abort()
  await assert.rejects(pending, { code: 'ABORTED', uncertain: true })
  await assert.rejects(pool.call({ ...input, path: '/too-large' }), { code: 'RESPONSE_TOO_LARGE' })
  assert.equal((await pool.call(input)).status, 200)
  assert.equal(tokens, 4)
  assert.deepEqual(server.requests.map(record => record.url), ['/cancel', '/too-large', '/clean'])
})

test('call pools do not replay an ambiguous POST after loss and stay usable', async (t) => {
  const server = await startServer(t, {
    requestHandler: (request) => {
      if (request.url !== '/drop') return false
      request.socket.destroy()
      return true
    },
  })
  let tokenCalls = 0
  const client = createRelayClient({
    origin: server.url,
    ca: server.cert,
    token: () => `access-${++tokenCalls}`,
  })
  const pool = createRelayCallPool(client, 1)

  await assert.rejects(
    () => pool.call({
      exitNodeId: EXIT_NODE,
      serviceId: SERVICE,
      path: '/drop',
      method: 'POST',
      headers: { 'content-type': 'application/octet-stream' },
      body: 'must-run-once',
    }),
    error => error.code === 'NETWORK_ERROR' && error.uncertain === true,
  )
  const dropped = server.requests.filter(request => request.url === '/drop')
  assert.equal(dropped.length, 1)
  assert.equal(dropped[0].body.toString(), 'must-run-once')
  assert.equal(tokenCalls, 1)

  const clean = await pool.call({ exitNodeId: EXIT_NODE, serviceId: SERVICE, path: '/clean' })
  assert.equal(clean.status, 200)
  assert.equal(server.requests.filter(request => request.url === '/clean').length, 1)
  assert.equal(tokenCalls, 2)

  const redirect = await pool.call({ exitNodeId: EXIT_NODE, serviceId: SERVICE, path: '/redirect' })
  assert.equal(redirect.status, 302)
  assert.equal(server.requests.filter(request => request.url === '/should-not-follow').length, 0)
  pool.close()
})

test('pooled responses keep exact bytes across lengths, truncation and empty bodies', { timeout: 15_000 }, async (t) => {
  const payload = Buffer.alloc(128 * 1024 + 7, 0x65)
  payload[0] = 0
  payload[payload.length - 1] = 0xff
  const server = await startServer(t, {
    requestHandler(request, response) {
      switch (request.url) {
        case '/empty':
          response.writeHead(204).end()
          break
        case '/truncated':
          response.writeHead(200, { 'content-length': payload.length, connection: 'close' })
          response.end(payload.subarray(0, 3))
          break
        case '/overflow':
          response.write(payload.subarray(0, 1))
          response.end(Buffer.alloc(MAX_RESPONSE_BODY_BYTES))
          break
        default:
          if (request.url === '/fixed') response.setHeader('content-length', String(payload.length))
          if (request.method === 'HEAD') response.end()
          else {
            response.write(payload.subarray(0, 17))
            response.end(payload.subarray(17))
          }
      }
      return true
    },
  })
  const client = createRelayClient({ origin: server.url, ca: server.cert, token: () => 'access' })
  const pool = createRelayCallPool(client, 1)
  t.after(() => pool.close())
  const get = (path, method = 'GET') => pool.call({ exitNodeId: EXIT_NODE, serviceId: SERVICE, path, method })
  const first = await get('/fixed')
  assert(first.body.equals(payload))
  assert.equal((await get('/fixed', 'HEAD')).body.length, 0)
  assert.equal((await get('/empty')).body.length, 0)
  const chunked = await get('/chunked')
  assert.equal(chunked.headers['content-length'], undefined)
  assert(chunked.body.equals(payload))
  await assert.rejects(get('/truncated'), { code: 'NETWORK_ERROR', uncertain: true })
  await assert.rejects(get('/overflow'), { code: 'RESPONSE_TOO_LARGE', uncertain: true })
  const last = await get('/fixed')
  assert(last.body.equals(payload))
  last.body.fill(0)
  assert(first.body.equals(payload) && chunked.body.equals(payload))
})

test('cancellation and timeout keep their cause after the first response bytes', { timeout: 15_000 }, async (t) => {
  const server = await startServer(t, {
    requestHandler(request, response) {
      if (request.url === '/ok') return false
      response.writeHead(200, { 'content-length': 32 })
      response.write('prefix')
      return true
    },
  })
  const controller = new AbortController()
  const received = []
  // Observe a real response after the SDK has attached its listeners.
  // A server-side write alone cannot prove that the caller read the prefix.
  const request = https.request
  t.mock.method(https, 'request', (options, callback) => {
    const req = request(options, callback)
    req.once('response', response => response.once('data', () => {
      received.push(options.path)
      if (options.path === '/cancel') controller.abort()
    }))
    return req
  })
  const client = createRelayClient({
    origin: server.url,
    ca: server.cert,
    token: () => 'access',
    timeoutMs: 1500,
  })
  const pool = createRelayCallPool(client, 1)
  t.after(() => pool.close())
  const target = { exitNodeId: EXIT_NODE, serviceId: SERVICE }
  await assert.rejects(pool.call({ ...target, path: '/cancel', signal: controller.signal }),
    { code: 'ABORTED', uncertain: true })
  await assert.rejects(pool.call({ ...target, path: '/timeout' }), { code: 'TIMEOUT', uncertain: true })
  const response = await pool.call({ ...target, path: '/ok' })
  assert.equal(response.body.toString(), 'ok')
  assert.deepEqual(received, ['/cancel', '/timeout', '/ok'])
  assert.deepEqual(server.requests.map(record => record.url), received)
})

test('group selectors, redirects and response limits fail closed', async (t) => {
  const server = await startServer(t)
  const client = createRelayClient({ origin: server.url, ca: server.cert, token: () => 'access' })
  await client.call({ exitNodeGroupId: GROUP, serviceId: SERVICE, path: '/group' })
  assert.equal(server.requests[0].headers['x-exit-node-group-id'], GROUP)
  assert.equal(server.requests[0].headers['x-exit-node-id'], undefined)

  const redirect = await client.call({ exitNodeId: EXIT_NODE, serviceId: SERVICE, path: '/redirect' })
  assert.equal(redirect.status, 302)
  assert.equal(server.requests.filter(request => request.url === '/should-not-follow').length, 0)

  await assert.rejects(
    () => client.call({ exitNodeId: EXIT_NODE, serviceId: SERVICE, path: '/too-large' }),
    error => error.code === 'RESPONSE_TOO_LARGE' && error.uncertain === true,
  )
})

test('cancellation and token-provider failures are bounded without secret text', async (t) => {
  const server = await startServer(t)
  const controller = new AbortController()
  const client = createRelayClient({
    origin: server.url,
    ca: server.cert,
    timeoutMs: 5000,
    token: () => 'access',
  })
  const pending = client.call({ exitNodeId: EXIT_NODE, serviceId: SERVICE, path: '/slow', signal: controller.signal })
  setTimeout(() => controller.abort(), 20)
  await assert.rejects(
    pending,
    error => error.code === 'ABORTED' && error.uncertain === true,
  )

  const failing = createRelayClient({
    origin: server.url,
    token: () => { throw new Error(SECRET) },
  })
  await assert.rejects(
    () => failing.call({ exitNodeId: EXIT_NODE, serviceId: SERVICE, path: '/never' }),
    error => error.code === 'TOKEN_PROVIDER_FAILED' && !error.message.includes(SECRET),
  )
})

test('scoped ACP, computer, MCP and filesystem endpoints use explicit active paths', async (t) => {
  const server = await startServer(t)
  const client = createRelayClient({ origin: server.url, ca: server.cert, token: () => 'access' })
  const scope = { deviceId: EXIT_NODE, serviceId: SERVICE }

  const acp = client.acp(scope)
  assert.equal(acp.pathname, `/v1/devices/${EXIT_NODE}/services/${SERVICE}/http/acp`)
  await acp.request({ method: 'POST', body: '{}' })
  const computer = client.computer(scope)
  assert.equal(computer.pathname, `/v1/devices/${EXIT_NODE}/services/${SERVICE}/http/computer`)
  await computer.request()
  const mcp = client.mcp({ ...scope, path: '/mcp' })
  assert.equal(mcp.pathname, `/v1/devices/${EXIT_NODE}/services/${SERVICE}/http/mcp`)
  const fetchResponse = await mcp.fetch(mcp.url, { method: 'POST', body: '{}' })
  assert.equal(fetchResponse.status, 200)
  const filesystem = client.filesystem(scope)
  assert.equal(filesystem.webSocketUrl.startsWith('wss://'), true)
  const discovered = await filesystem.discover()
  assert.equal(discovered.descriptor.schema, 'agent-tunnel.fs.v1')

  const paths = server.requests.map(request => request.url)
  assert.deepEqual(paths, [acp.pathname, computer.pathname, mcp.pathname, filesystem.pathname])
})

test('invalid fixed origins and selectors never open a socket', async () => {
  assert.throws(
    () => createRelayClient({ origin: 'http://relay.example.test', token: () => 'access' }),
    error => error.code === 'INVALID_CONFIG',
  )
  const client = createRelayClient({ origin: 'https://relay.example.test', token: () => 'access' })
  await assert.rejects(
    () => client.call({ exitNodeId: EXIT_NODE, exitNodeGroupId: GROUP, serviceId: SERVICE, path: '/x' }),
    error => error.code === 'INVALID_REQUEST',
  )
  await assert.rejects(
    () => client.call({ exitNodeId: EXIT_NODE, serviceId: SERVICE, path: 'https://other.example/x' }),
    error => error.code === 'INVALID_REQUEST',
  )
})

test('RelayClientError is the stable public error type', () => {
  const error = new RelayClientError('SYNTHETIC', 'synthetic')
  assert.equal(error.code, 'SYNTHETIC')
  assert.equal(error.name, 'RelayClientError')
})
