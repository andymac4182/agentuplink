'use strict'

const assert = require('node:assert/strict')
const { EventEmitter } = require('node:events')
const test = require('node:test')

const { ClientHost, preflightCredentials } = require('./client-host')
const { sanitizeEvent, sanitizeStatus } = require('./client-diagnostics')

class FakeWorker extends EventEmitter {
  constructor(index, { stopExits = true, statusReplies = true } = {}) {
    super()
    this.index = index
    this.stopExits = stopExits
    this.statusReplies = statusReplies
    this.messages = []
    this.killed = false
    this.pid = 4100 + index
  }

  postMessage(message) {
    this.messages.push(message)
    if (message.type === 'status' && this.statusReplies) {
      this.emit('message', {
        type: 'status',
        status: JSON.stringify({
          state: 'ready',
          phase: 'ready',
          sessionId: `session-${this.index}`,
          sessions: 1,
          events_dropped: 0,
          // This must not cross the host boundary.
          last_error_message: 'private-key-marker',
        }),
      })
    } else if (message.type === 'stop' && this.stopExits) {
      this.emit('message', {
        type: 'event',
        event: { type: 'stopped', failurePolicy: 'stop', request: 'shutdown' },
      })
      this.emit('message', { type: 'ended', ok: true })
      this.emit('exit', 0, null)
    } else if (message.type === 'reconnect-now') {
      this.emit('message', { type: 'reconnect-now', started: true })
    }
  }

  kill() {
    this.killed = true
    this.emit('exit', 1, 'SIGTERM')
  }
}

class FakeFactory {
  constructor(options) {
    this.options = options
    this.workers = []
  }

  fork() {
    const worker = new FakeWorker(this.workers.length + 1, this.options)
    this.workers.push(worker)
    return worker
  }
}

function options(marker) {
  return {
    profileToml: `profile-${marker}`,
    certificatePem: `cert-${marker}`,
    privateKeyPem: `secret-${marker}`,
    serverCaPem: `ca-${marker}`,
  }
}

function tick() {
  return new Promise((resolve) => setImmediate(resolve))
}

function hostFor(factory, extra = {}) {
  return new ClientHost({
    workerFactory: factory,
    workerPath: '/fake/tunnel-worker.js',
    credentialPreflight: () => ({ ok: true }),
    ...extra,
  })
}

test('sanitizes native event, status, and error diagnostics', () => {
  const event = sanitizeEvent({
    type: 'backoff',
    attempt: 2,
    sessions: 0,
    code: 'TRANSPORT_ERROR',
    delayMs: 100,
    message: 'private-key-marker',
  })
  assert.deepEqual(event, {
    type: 'backoff',
    attempt: 2,
    sessions: 0,
    code: 'TRANSPORT_ERROR',
    delayMs: 100,
  })
  assert.deepEqual(sanitizeEvent({ type: 'backoff', code: 'private-key-marker', message: 'secret' }), {
    type: 'backoff',
  })
  assert.deepEqual(sanitizeStatus(JSON.stringify({
    phase: 'ready',
    last_error_message: 'private-key-marker',
    exports: [{ name: 'service-1', kind: 'echo', canary: 'private-key-marker' }],
    session: {
      phase: 'ready',
      session_id: 'session-1',
      streams: 2,
      queue_bytes: 100,
      secret: 'private-key-marker',
    },
  })), {
    phase: 'ready',
    exports: [{ name: 'service-1', kind: 'echo' }],
    session: {
      phase: 'ready',
      session_id: 'session-1',
      streams: 2,
      queue_bytes: 100,
    },
  })
})

test('starts, reports status/reconnect commands, and replaces credentials in order', async () => {
  const factory = new FakeFactory()
  const preflighted = []
  const host = hostFor(factory, {
    credentialPreflight: (incoming) => {
      preflighted.push(incoming.privateKeyPem)
      return { ok: true }
    },
  })
  const events = []
  host.on('event', (event) => events.push(event))

  const first = host.start(options('one'))
  const workerOne = factory.workers[0]
  workerOne.emit('spawn')
  await first
  assert.deepEqual(workerOne.messages[0], { type: 'start', options: options('one') })
  assert.equal(host.workerRecord.startOptions, null)

  assert.equal(host.reconnectNow('resume'), true)
  assert.deepEqual(workerOne.messages.at(-1), { type: 'reconnect-now', reason: 'resume' })
  const status = await host.refreshStatus()
  assert.equal(status.phase, 'ready')
  assert.equal(status.sessionId, 'session-1')
  assert.equal(Object.hasOwn(status, 'last_error_message'), false)

  const replacementOptions = options('two')
  const replacement = host.replaceCredentials(replacementOptions)
  // The trusted main-process snapshot must be independent of a mutable
  // caller-owned object while preflight and worker shutdown are in flight.
  replacementOptions.profileToml = 'profile-mutated'
  replacementOptions.certificatePem = 'cert-mutated'
  replacementOptions.privateKeyPem = 'secret-mutated'
  replacementOptions.serverCaPem = 'ca-mutated'
  await assert.rejects(host.start(options('three')), { code: 'REPLACEMENT_BUSY' })
  await assert.rejects(host.replaceCredentials(options('three')), { code: 'REPLACEMENT_BUSY' })
  await tick()
  assert.deepEqual(preflighted, ['secret-two'])
  assert.deepEqual(workerOne.messages.at(-1), { type: 'stop' })
  await tick()
  const workerTwo = factory.workers[1]
  assert.ok(workerTwo)
  workerTwo.emit('spawn')
  await replacement
  assert.deepEqual(workerTwo.messages[0], { type: 'start', options: options('two') })
  assert.equal(host.workerRecord.startOptions, null)
  assert.equal(host.hasWorker, true)
  assert.equal(events.at(-1).type, 'stopped')

  await host.close()
  assert.equal(host.hasWorker, false)
  assert.equal(host.state, 'closed')
})

test('credential preflight runs before the old worker is drained', async () => {
  const factory = new FakeFactory()
  const host = new ClientHost({
    workerFactory: factory,
    workerPath: '/fake/tunnel-worker.js',
    credentialPreflight: () => {
      throw Object.assign(new Error('certificate-marker'), { code: 'CERTIFICATE_KEY_MISMATCH' })
    },
  })
  const start = host.start(options('one'))
  const worker = factory.workers[0]
  worker.emit('spawn')
  await start
  await assert.rejects(host.replaceCredentials(options('bad')), { code: 'CERTIFICATE_KEY_MISMATCH' })
  assert.deepEqual(worker.messages, [{ type: 'start', options: options('one') }])
  assert.equal(host.hasWorker, true)
  assert.equal(host.state, 'running')
})

test('worker shutdown is bounded and kill remains independent of IPC', async () => {
  const factory = new FakeFactory({ stopExits: false })
  const host = new ClientHost({
    workerFactory: factory,
    workerPath: '/fake/tunnel-worker.js',
    stopBoundMs: 5,
    killGraceMs: 0,
  })
  const bound = []
  host.on('stop-bound-exceeded', (event) => bound.push(event))
  const start = host.start(options('one'))
  const worker = factory.workers[0]
  worker.emit('spawn')
  await start
  await host.stop()
  assert.deepEqual(bound, [{ boundMs: 5 }])
  assert.equal(worker.killed, true)
})

test('a replacement starts with a fresh status snapshot', async () => {
  const factory = new FakeFactory()
  const host = hostFor(factory)
  const start = host.start(options('one'))
  const first = factory.workers[0]
  first.emit('spawn')
  await start
  await host.refreshStatus()
  assert.equal(host.status().sessionId, 'session-1')

  const replacement = host.replaceCredentials(options('two'))
  await tick()
  await tick()
  const second = factory.workers[1]
  second.emit('spawn')
  await replacement
  assert.equal(host.status(), null)
})

test('coalesces status requests and resolves a missing response at a bound', async () => {
  const factory = new FakeFactory({ statusReplies: false })
  const host = hostFor(factory, { statusTimeoutMs: 5 })
  const start = host.start(options('one'))
  const worker = factory.workers[0]
  worker.emit('spawn')
  await start

  const first = host.refreshStatus()
  const second = host.refreshStatus()
  assert.strictEqual(first, second)
  assert.equal(await first, null)
  assert.equal(factory.workers[0].messages.filter((message) => message.type === 'status').length, 1)

  const third = host.refreshStatus()
  assert.notStrictEqual(third, first)
  assert.equal(await third, null)
  assert.equal(factory.workers[0].messages.filter((message) => message.type === 'status').length, 2)

  await host.close()
})

test('closed, failed, and forced-drain hosts reject replacement', async () => {
  const closedFactory = new FakeFactory()
  const closed = hostFor(closedFactory)
  const closedStart = closed.start(options('closed'))
  const closedWorker = closedFactory.workers[0]
  closedWorker.emit('spawn')
  await closedStart
  await closed.close()
  await assert.rejects(closed.replaceCredentials(options('new')), { code: 'HOST_CLOSED' })

  const failedFactory = new FakeFactory()
  const failed = hostFor(failedFactory)
  const failedStart = failed.start(options('failed'))
  const failedWorker = failedFactory.workers[0]
  failedWorker.emit('spawn')
  await failedStart
  failedWorker.emit('error', Object.assign(new Error('native-marker'), { code: 'SUPERVISOR_FAILED' }))
  await tick()
  await assert.rejects(failed.replaceCredentials(options('new')), { code: 'REPLACEMENT_UNAVAILABLE' })

  const forcedFactory = new FakeFactory({ stopExits: false })
  const forced = hostFor(forcedFactory, { stopBoundMs: 5, killGraceMs: 0 })
  const forcedStart = forced.start(options('forced'))
  const forcedWorker = forcedFactory.workers[0]
  forcedWorker.emit('spawn')
  await forcedStart
  await assert.rejects(forced.replaceCredentials(options('new')), { code: 'REPLACEMENT_UNAVAILABLE' })
  assert.equal(forcedFactory.workers.length, 1)
})

test('real preflight rejects malformed credentials without exposing details', () => {
  assert.throws(
    () => preflightCredentials({
      certificatePem: 'certificate-marker',
      privateKeyPem: 'private-key-marker',
      serverCaPem: 'ca-marker',
    }),
    (error) => error.code === 'CERTIFICATE_INVALID' && !error.message.includes('marker'),
  )
})

test('worker failures expose only stable codes', async () => {
  const factory = new FakeFactory()
  const host = hostFor(factory)
  const failures = []
  host.on('worker-error', (event) => failures.push(event))
  const start = host.start(options('one'))
  const worker = factory.workers[0]
  worker.emit('spawn')
  await start
  worker.emit('message', {
    type: 'failed',
    code: 'CREDENTIAL_ERROR',
    message: 'private-key-marker',
  })
  worker.emit('error', Object.assign(new Error('private-key-marker'), { code: 'CREDENTIAL_ERROR' }))
  assert.deepEqual(failures, [{ code: 'CREDENTIAL_ERROR' }, { code: 'CREDENTIAL_ERROR' }])
  assert.equal(JSON.stringify(failures).includes('private-key-marker'), false)
})
