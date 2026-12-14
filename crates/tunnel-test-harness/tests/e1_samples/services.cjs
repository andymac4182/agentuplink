'use strict'

// Use node:http directly for the MCP allowlist. Browser fetch adds Origin and
// other headers which a strict http-forward profile intentionally refuses.
const assert = require('node:assert/strict')
const http = require('node:http')
const http2 = require('node:http2')
const nodeFs = require('node:fs')
const path = require('node:path')
const { createRequire } = require('node:module')
const { pathToFileURL } = require('node:url')
const { base, mcp, acp, fs: fsService, ports, owner, changedRevision, mcpWorkspace } = JSON.parse(process.argv[2])
const mcpPath = base + '/' + mcp + '/http/mcp'
const acpPath = base + '/' + acp + '/http/acp'
const fsPath = base + '/' + fsService + '/fs'
const jsonHeaders = { 'content-type': 'application/json', accept: 'application/json' }
const login = { 'x-demo-user': 'alice' }
const version = '2025-11-25'
const rpc = (method, params, id) => JSON.stringify({ jsonrpc: '2.0', method, params, id })
const delay = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds))

let step = 'startup'
let lastStatus

async function loadFilesystemClient() {
  if (!process.env.E1_FS_SDK) return import('../../../../packages/client/src/index.ts')
  const packageRequire = createRequire(path.join(process.env.E1_FS_SDK, 'package.json'))
  const entry = packageRequire.resolve('@agent-tunnel/client')
  return import(pathToFileURL(entry).href)
}

function fixtureInvocationCount(tool) {
  try {
    return nodeFs.readFileSync(path.join(mcpWorkspace, 'invocations.log'), 'utf8')
      .split(/\r?\n/u).filter(line => line === tool).length
  } catch (error) {
    if (error.code === 'ENOENT') return 0
    throw error
  }
}

async function waitForFixtureInvocation(tool, expected) {
  const deadline = Date.now() + 2_000
  for (;;) {
    const count = fixtureInvocationCount(tool)
    if (count >= expected) return count
    if (Date.now() >= deadline) return count
    await delay(25)
  }
}

function collect(res, resolve, reject, status = res.statusCode, headers = res.headers) {
  lastStatus = status
  let body = ''
  res.setEncoding('utf8')
  res.on('data', chunk => {
    if (body.length + chunk.length > 1024 * 1024) return res.destroy(new Error('fixture response too large'))
    body += chunk
  })
  res.on('error', reject)
  res.on('end', () => resolve({ status, headers, body }))
}

function send(port, path, method, headers, body) {
  step = (path.endsWith('/mcp') ? 'MCP' : path.endsWith('/acp') ? 'ACP' : 'FS')
    + ' ' + (body ? JSON.parse(body).method : method) + ' ' + (headers.origin ? 'origin' : headers['x-amzn-trace-id'] ? 'trace' : headers['x-demo-user'] ? 'login' : headers.authorization ? 'bearer' : 'anonymous')
  lastStatus = undefined
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path, method, headers: { host: 'localhost', ...headers } },
      res => collect(res, resolve, reject))
    req.on('error', reject)
    req.end(body)
  })
}

async function freshMcpEcho(port, label) {
  const headers = { ...jsonHeaders, accept: 'application/json, text/event-stream', ...login, traceparent: 'fixture-fresh' }
  const init = rpc('initialize', {
    protocolVersion: version, clientInfo: { name: 'fixture-fresh', version: '1' }, capabilities: {},
  }, 101)
  const started = await send(port, mcpPath, 'POST', headers, init)
  assert.equal(started.status, 200, 'fresh MCP initialize after expiry')
  assert.ok(started.headers['mcp-session-id'], 'fresh MCP session after expiry')
  headers['mcp-session-id'] = started.headers['mcp-session-id']
  headers['mcp-protocol-version'] = version
  const post = body => send(port, mcpPath, 'POST', headers, body)
  assert.equal((await post(rpc('notifications/initialized', {}))).status, 202)
  const result = await post(rpc('tools/call', { name: 'echo', arguments: { message: label } }, 102))
  assert.equal(result.status, 200, 'fresh MCP tool after expiry')
  assert.ok(result.body.includes(label), 'fresh MCP tool returned the wrong result')
  assert.equal((await send(port, mcpPath, 'DELETE', headers)).status, 204)
}

async function checkMcpExpiry(port, index) {
  const headers = {
    ...jsonHeaders,
    accept: 'application/json, text/event-stream',
    authorization: 'Bearer sample-short-login-' + (index + 1),
    traceparent: 'fixture-expiry',
  }
  const init = rpc('initialize', {
    protocolVersion: version, clientInfo: { name: 'fixture-expiry', version: '1' }, capabilities: {},
  }, 91)
  const started = await send(port, mcpPath, 'POST', headers, init)
  assert.equal(started.status, 200, 'short-lived MCP initialize')
  assert.ok(started.headers['mcp-session-id'], 'short-lived MCP session')
  headers['mcp-session-id'] = started.headers['mcp-session-id']
  headers['mcp-protocol-version'] = version
  const post = body => send(port, mcpPath, 'POST', headers, body)
  assert.equal((await post(rpc('notifications/initialized', {}))).status, 202)
  const before = fixtureInvocationCount('sleep')
  const expired = await post(rpc(
    'tools/call',
    { name: 'sleep', arguments: { label: 'e1-expiry-' + (index + 1) } },
    92,
  ))
  assert.ok(expired.status === 502 || expired.status === 504, 'MCP expiry must be a gateway error')
  const body = JSON.parse(expired.body)
  const error = body.error || body
  assert.ok(
    error.code === 'HTTP_DEADLINE_EXCEEDED' || error.code === 'HTTP_STREAM_INTERRUPTED',
    'MCP expiry must preserve an explicit gateway code',
  )
  assert.equal(error.execution, 'unknown', 'expired MCP call must not claim completion')
  assert.equal(await waitForFixtureInvocation('sleep', before + 1), before + 1,
    'expired MCP call must reach the fixture exactly once')
  await freshMcpEcho(port, 'e1-fresh-after-expiry-' + (index + 1))
  assert.equal(fixtureInvocationCount('sleep'), before + 1,
    'fresh MCP admission must not replay the expired sleep call')
}

async function checkMcp(port) {
  const metadata = await send(port, '/.well-known/oauth-protected-resource' + mcpPath, 'GET', {})
  assert.equal(metadata.status, 200, 'public MCP discovery')
  assert.equal(JSON.parse(metadata.body).resource, 'https://localhost' + mcpPath)
  const headers = { ...jsonHeaders, accept: 'application/json, text/event-stream' }
  const init = rpc('initialize', {
    protocolVersion: version, clientInfo: { name: 'fixture', version: '1' }, capabilities: {},
  }, 1)
  const unauthorized = await send(port, mcpPath, 'POST', headers, init)
  assert.equal(unauthorized.status, 401)
  const advertised = unauthorized.headers['www-authenticate']?.match(/resource_metadata="([^"]+)"/u)
  assert.equal(advertised?.[1], 'https://localhost/.well-known/oauth-protected-resource' + mcpPath,
    'login challenge must point to the public metadata response checked above')
  Object.assign(headers, login)
  for (const name of ['origin', 'x-amzn-trace-id']) {
    const denied = await send(port, mcpPath, 'POST', { ...headers, [name]: 'https://example.invalid' }, init)
    assert.equal(denied.status, 400, 'unapproved header ' + name)
    assert.equal(JSON.parse(denied.body).error.header, name)
  }
  const started = await send(port, mcpPath, 'POST', { ...headers, traceparent: 'fixture' }, init)
  assert.equal(started.status, 200, 'MCP initialize')
  assert.ok(started.headers['mcp-session-id'], 'missing MCP session')
  headers['mcp-session-id'] = started.headers['mcp-session-id']
  headers['mcp-protocol-version'] = version
  const post = body => send(port, mcpPath, 'POST', headers, body)
  assert.equal((await post(rpc('notifications/initialized', {}))).status, 202)
  const listed = await post(rpc('tools/list', {}, 2))
  assert.equal(listed.status, 200)
  assert.ok(listed.body.includes('echo'), 'missing echo tool')
  const result = await post(rpc('tools/call', { name: 'echo', arguments: { message: 'e1-tool-echo' } }, 3))
  assert.equal(result.status, 200)
  assert.ok(result.body.includes('e1-tool-echo'), 'wrong MCP tool result')
  assert.equal((await send(port, mcpPath, 'DELETE', headers)).status, 204)
}

async function checkAcp(port, h2Port) {
  const headers = { ...jsonHeaders, ...login }
  const body = rpc('initialize', { protocolVersion: 1, clientCapabilities: {} }, 1)
  assert.equal((await send(port, acpPath, 'POST', headers, body)).status, 501, 'ACP over HTTP/1')
  step = ports[0][1] === h2Port ? 'node ACP h2' : 'express ACP h2'
  lastStatus = undefined
  const client = http2.connect('http://127.0.0.1:' + h2Port)
  try {
    const response = await new Promise((resolve, reject) => {
      client.once('error', reject)
      const req = client.request({ ':authority': 'localhost', ':method': 'POST', ':path': acpPath, ...headers })
      req.on('response', head => collect(req, resolve, reject, head[':status'], head))
      req.on('error', reject)
      req.end(body)
    })
    assert.equal(response.status, 200, 'ACP over HTTP/2')
    assert.ok(response.headers['acp-connection-id'], 'missing ACP connection')
    assert.equal(JSON.parse(response.body).result.protocolVersion, 1)
  } finally {
    client.destroy()
  }
}

function upgradeStatus(port, revision) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1', port, path: fsPath,
      headers: {
        host: 'localhost', ...login, connection: 'Upgrade', upgrade: 'websocket',
        'sec-websocket-key': require('node:crypto').randomBytes(16).toString('base64'),
        'sec-websocket-version': '13', 'sec-websocket-protocol': 'agent-tunnel.9p.v1',
        'x-agent-tunnel-grant-revision': revision,
      },
    })
    req.on('upgrade', (res, socket) => {
      socket.destroy()
      resolve(res.statusCode)
    })
    req.on('response', res => { res.resume(); resolve(res.statusCode) })
    req.on('error', reject)
    req.end()
  })
}

async function checkFs() {
  const { connectFilesystem } = await loadFilesystemClient()
  const granted = []
  let owners = 0
  for (const [port] of ports) {
    const descriptor = await send(port, fsPath, 'GET', login)
    assert.equal(descriptor.status, 200)
    const parsed = JSON.parse(descriptor.body)
    assert.equal(parsed.availability, 'online')
    granted.push(parsed.grantRevision)
    if (changedRevision !== null) {
      assert.equal(parsed.grantRevision, String(changedRevision))
      assert.equal(await upgradeStatus(port, String(changedRevision - 1)), 409, 'stale grant accepted')
    }
    const endpoint = 'http://127.0.0.1:' + port + fsPath
    step = ports[0][0] === port ? 'node filesystem admission' : 'express filesystem admission'
    let tokens = 0
    const connect = token => connectFilesystem({ endpoint, allowInsecureLoopback: true, token })
    await assert.rejects(connect(() => 'not-logged-in'), { code: 'UNAUTHENTICATED' })
    try {
      const client = await connect(() => 'sample-login-' + ++tokens)
      try {
        assert.equal(port, ports[owner][0], 'filesystem opened at a non-owner')
        step = 'filesystem read'
        assert.equal(Buffer.from(await client.readFile('/probe.txt')).toString(), 'e1 filesystem probe')
        owners++
      } finally {
        await client.close()
      }
    } catch (error) {
      if (error.code !== 'BACKEND_UNAVAILABLE') throw error
      assert.notEqual(port, ports[owner][0], 'filesystem unavailable at the owner')
      assert.equal(error.outcome, 'not_started')
    }
    assert.equal(tokens, 2, 'separate descriptor and upgrade logins')
  }
  assert.ok(granted[0])
  assert.equal(granted[0], granted[1])
  assert.equal(owners, 1, 'only the device owner accepts 9P')
  // Explicitly split discovery and upgrade, as a load balancer can.
  assert.equal(await upgradeStatus(ports[1 - owner][0], granted[owner]), 503)
  assert.equal(await upgradeStatus(ports[owner][0], granted[1 - owner]), 101)

  const endpoint = 'http://127.0.0.1:' + ports[owner][0] + fsPath
  let shortTokens = 0
  const shortClient = await connectFilesystem({
    endpoint,
    allowInsecureLoopback: true,
    token: () => 'sample-short-login-' + (++shortTokens),
  })
  // The device can end its conservative challenge window just before the
  // relay's absolute deadline. The Rust harness checks the exact reset and
  // token state at the owner for either ordering.
  await delay(3_500)
  step = 'filesystem expired read'
  assert.equal(shortClient.state, 'closed')
  const close = shortClient.closedWith
  assert.equal(close?.local, false)
  assert.ok(close.code === 1008 || close.code === 1011)
  assert.equal(close.reason, close.code === 1008 ? 'AUTH_EXPIRED' : 'SESSION_LOST')
  await assert.rejects(shortClient.readFile('/probe.txt'), error => {
    assert.equal(error.code, close.reason)
    assert.equal(error.closeCode, close.code)
    assert.equal(error.retryable, close.code === 1011)
    assert.equal(error.outcome, 'not_started')
    return true
  })
  await shortClient.close()
  assert.equal(shortTokens, 2, 'short-lived filesystem connect uses fresh logins')

  let freshTokens = 0
  const freshClient = await connectFilesystem({
    endpoint,
    allowInsecureLoopback: true,
    token: () => 'sample-login-' + (++freshTokens),
  })
  try {
    assert.equal(Buffer.from(await freshClient.readFile('/probe.txt')).toString(), 'e1 filesystem probe')
  } finally {
    await freshClient.close()
  }
  assert.equal(freshTokens, 2, 'fresh filesystem admission uses fresh logins')
  return close.code
}

async function main() {
  for (const [index, [port, h2Port]] of ports.entries()) {
    await checkMcp(port)
    await checkMcpExpiry(port, index)
    await checkAcp(port, h2Port)
  }
  const close = await checkFs()
  console.log('sample services ok', close)
}

main().catch(error => {
  // No raw requests, tokens or service payloads in CI logs.
  console.error('sample service probe failed', step, lastStatus, error.code, error.stack?.split('\n').filter(line => line.includes('services.cjs')))
  process.exitCode = 1
})
