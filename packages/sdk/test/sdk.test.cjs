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
  RelayClientError,
  createRelayClient,
} = require('@agentuplink/sdk/client')
const exitNode = require('@agentuplink/sdk/exit-node')
const relayRole = require('@agentuplink/sdk/relay')

const EXIT_NODE = '33333333-3333-4333-8333-333333333333'
const GROUP = '77777777-7777-4777-8777-777777777777'
const SERVICE = '88888888-8888-4888-8888-888888888888'
const SECRET = 'synthetic-access-token-that-must-not-escape'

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
  const requests = []
  const server = https.createServer({ key: tls.key, cert: tls.cert, ...options }, (request, response) => {
    const record = { method: request.method, url: request.url, headers: request.headers, body: Buffer.alloc(0) }
    requests.push(record)
    const chunks = []
    request.on('data', chunk => chunks.push(Buffer.from(chunk)))
    request.on('end', () => {
      record.body = Buffer.concat(chunks)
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
  server.on('clientError', () => {})
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {
    server.close()
    rmSync(tls.directory, { recursive: true, force: true })
  })
  return {
    requests,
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
