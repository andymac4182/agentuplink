'use strict'

const assert = require('node:assert/strict')
const { EventEmitter } = require('node:events')
const fs = require('node:fs')
const path = require('node:path')
const test = require('node:test')
const vm = require('node:vm')

const diagnostics = require('./client-diagnostics')

function loadWorker({ startClient }) {
  const port = new EventEmitter()
  port.sent = []
  port.postMessage = (message) => port.sent.push(message)
  const processHandlers = new Map()
  const processStub = {
    parentPort: port,
    exitCode: null,
    exit(code) {
      this.exitCode = code
    },
    on(type, handler) {
      processHandlers.set(type, handler)
    },
  }
  const source = fs.readFileSync(path.join(__dirname, 'tunnel-worker.js'), 'utf8')
  vm.runInNewContext(source, {
    clearTimeout,
    console,
    process: processStub,
    require(name) {
      if (name === '@agentuplink/client-napi') return { startClient }
      if (name === './client-diagnostics') return diagnostics
      throw new Error(`unexpected module ${name}`)
    },
    setTimeout,
  }, { filename: 'tunnel-worker.js' })
  return { port, processStub, processHandlers }
}

test('worker forwards only safe event/status fields and supports commands', () => {
  let callback
  const client = {
    wait: () => new Promise(() => {}),
    status: () => JSON.stringify({ phase: 'ready', last_error_message: 'credential-marker', sessions: 1 }),
    reconnectNow: () => {},
    stop: () => {},
    abort: () => {},
  }
  const { port } = loadWorker({
    startClient: (_options, onEvent) => {
      callback = onEvent
      return client
    },
  })

  port.emit('message', { data: { type: 'start', options: { privateKeyPem: 'credential-marker' } } })
  callback({
    type: 'backoff',
    attempt: 1,
    sessions: 0,
    code: 'TRANSPORT_ERROR',
    delayMs: 50,
    message: 'credential-marker',
  })
  port.emit('message', { data: { type: 'status' } })
  port.emit('message', { data: { type: 'reconnect-now', reason: 'resume' } })

  assert.deepEqual(JSON.parse(JSON.stringify(port.sent[0])), {
    type: 'event',
    event: { type: 'backoff', attempt: 1, sessions: 0, code: 'TRANSPORT_ERROR', delayMs: 50 },
  })
  assert.deepEqual(JSON.parse(JSON.stringify(port.sent[1])), {
    type: 'status',
    status: { phase: 'ready', sessions: 1 },
  })
  assert.deepEqual(JSON.parse(JSON.stringify(port.sent[2])), { type: 'reconnect-now', started: true })
  assert.equal(JSON.stringify(port.sent).includes('credential-marker'), false)
})

test('worker turns synchronous native startup errors into stable diagnostics', () => {
  const { port, processStub } = loadWorker({
    startClient: () => {
      const error = new Error('profile line contains credential-marker')
      error.code = 'INVALID_CONFIG'
      throw error
    },
  })
  port.emit('message', { data: { type: 'start', options: {} } })
  assert.deepEqual(JSON.parse(JSON.stringify(port.sent)), [{ type: 'failed', code: 'INVALID_CONFIG', terminal: true }])
  assert.equal(processStub.exitCode, null)
  port.emit('message', { data: { type: 'terminal-received' } })
  assert.equal(processStub.exitCode, 1)
  assert.equal(JSON.stringify(port.sent).includes('credential-marker'), false)
})

test('a lost parent or a closed port cannot leave a terminal worker waiting', () => {
  for (const failPost of [true, false]) {
    const { port, processStub, processHandlers } = loadWorker({ startClient: assert.fail })
    if (failPost) port.postMessage = () => { throw new Error('closed') }
    port.emit('message', { data: { type: 'abort' } })
    if (!failPost) {
      processHandlers.get('SIGINT')()
      assert.equal(processStub.exitCode, null)
      port.emit('close')
    }
    assert.equal(processStub.exitCode, 1)
  }
})

test('the worker checks the next key without stopping the current client or returning any input', () => {
  let stopped = false
  const client = {
    wait: () => new Promise(() => {}),
    stop() { stopped = true },
    abort() { stopped = true },
    preflightCredentials(options) {
      if (options.privateKeyPem !== 'valid-marker') {
        throw Object.assign(new Error('private-marker'), { code: options.privateKeyPem })
      }
    },
  }
  const { port, processStub } = loadWorker({ startClient: () => client })
  function check(requestId, privateKeyPem) {
    port.emit('message', { data: { type: 'preflight', requestId, options: { privateKeyPem } } })
  }
  check(0, 'invalid-marker')
  check(1, 'no-client')
  port.emit('message', { data: { type: 'start', options: {} } })
  check(2, 'CERTIFICATE_KEY_MISMATCH')
  check(3, 'private-marker')
  check(4, 'valid-marker')
  delete client.preflightCredentials
  check(5, 'missing-method')
  assert.deepEqual(JSON.parse(JSON.stringify(port.sent)), [
    { type: 'preflight', requestId: 1, ok: false, code: 'CREDENTIAL_PREFLIGHT_FAILED' },
    { type: 'preflight', requestId: 2, ok: false, code: 'CERTIFICATE_KEY_MISMATCH' },
    { type: 'preflight', requestId: 3, ok: false, code: 'CREDENTIAL_PREFLIGHT_FAILED' },
    { type: 'preflight', requestId: 4, ok: true },
    { type: 'preflight', requestId: 5, ok: false, code: 'CREDENTIAL_PREFLIGHT_FAILED' },
  ])
  assert.equal(stopped, false)
  assert.equal(processStub.exitCode, null)
})
