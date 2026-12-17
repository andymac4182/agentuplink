'use strict'

const assert = require('node:assert/strict')
const { EventEmitter } = require('node:events')
const test = require('node:test')

const { ClientHost, MAX_TIMER_MS } = require('./client-host')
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

function options(marker, profileMarker = marker) {
  return {
    profileToml: `profile-${profileMarker}`,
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

  const replacementOptions = options('two', 'one')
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
  assert.deepEqual(workerOne.messages.slice(-2), [{ type: 'stop' }, { type: 'terminal-received' }])
  await tick()
  const workerTwo = factory.workers[1]
  assert.ok(workerTwo)
  workerTwo.emit('spawn')
  await replacement
  assert.deepEqual(workerTwo.messages[0], { type: 'start', options: options('two', 'one') })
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
  await assert.rejects(host.replaceCredentials(options('bad', 'one')), { code: 'CERTIFICATE_KEY_MISMATCH' })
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

test('stop and close settle a start that has not spawned yet', async () => {
  const stopFactory = new FakeFactory({ stopExits: false })
  const stopping = hostFor(stopFactory)
  const pendingStopStart = stopping.start(options('one'))
  const stopWorker = stopFactory.workers[0]
  const stop = stopping.stop()
  await assert.rejects(pendingStopStart, { code: 'CANCELLED' })
  stopWorker.emit('spawn')
  stopWorker.emit('exit', 0, null)
  await stop
  assert.equal(stopping.state, 'stopped')

  const closeFactory = new FakeFactory({ stopExits: false })
  const closing = hostFor(closeFactory)
  const pendingCloseStart = closing.start(options('one'))
  const closeWorker = closeFactory.workers[0]
  const close = closing.close()
  await assert.rejects(pendingCloseStart, { code: 'HOST_CLOSED' })
  closeWorker.emit('spawn')
  closeWorker.emit('exit', 0, null)
  await close
  assert.equal(closing.state, 'closed')
})

test('a stop in the starting callback cancels the start and sends no credentials', async () => {
  const factory = new FakeFactory()
  const host = hostFor(factory)
  let stop
  host.once('state', state => {
    assert.equal(state, 'starting')
    stop = host.stop()
  })
  const start = host.start(options('one'))
  const worker = factory.workers[0]
  worker.emit('spawn')
  await assert.rejects(Promise.race([start, tick()]), { code: 'CANCELLED' })
  await stop
  assert.deepEqual(worker.messages, [{ type: 'stop' }, { type: 'terminal-received' }])
  assert.equal(host.state, 'stopped')
})

test('a stop in the replacing callback prevents a successor from starting', async () => {
  const factory = new FakeFactory()
  const host = hostFor(factory)
  const started = host.start(options('one'))
  factory.workers[0].emit('spawn')
  await started
  let stop
  host.once('state', state => {
    assert.equal(state, 'replacing')
    stop = host.stop()
  })
  const replacement = host.replaceCredentials(options('two', 'one'))
  await assert.rejects(Promise.race([replacement, tick()]), { code: 'REPLACEMENT_UNAVAILABLE' })
  await stop
  assert.equal(factory.workers.length, 1)
  assert.equal(host.state, 'stopped')
})

test('a close in the stopping callback shares one ordered stop', async () => {
  const factory = new FakeFactory()
  const host = hostFor(factory)
  const started = host.start(options('one'))
  const worker = factory.workers[0]
  worker.emit('spawn')
  await started
  let close
  host.once('state', state => {
    assert.equal(state, 'stopping')
    close = host.close()
  })
  const stop = host.stop()
  assert.equal(stop, close)
  await stop
  assert.equal(host.state, 'closed')
  assert.equal(worker.messages.filter(m => m.type === 'stop').length, 1)
})

test('a worker started in the stopped callback owns a new stop promise', async () => {
  const factory = new FakeFactory()
  const host = hostFor(factory)
  const started = host.start(options('one'))
  factory.workers[0].emit('spawn')
  await started
  let nextStart
  let nextStop
  function restart(state) {
    if (state !== 'stopped') return
    host.off('state', restart)
    nextStart = host.start(options('two'))
    factory.workers[1].emit('spawn')
    nextStop = host.stop()
  }
  host.on('state', restart)
  const stop = host.stop()
  assert.ok(nextStop)
  assert.notEqual(stop, nextStop)
  await Promise.all([stop, nextStart, nextStop])
  assert.equal(host.hasWorker, false)
  assert.deepEqual(factory.workers[1].messages.slice(-2), [{ type: 'stop' }, { type: 'terminal-received' }])
})

test('public stop always cancels replacement and validates command bounds', async () => {
  const factory = new FakeFactory()
  const host = hostFor(factory, {
    credentialPreflight: async () => {
      await tick()
      return { ok: true }
    },
  })
  const start = host.start(options('one'))
  const worker = factory.workers[0]
  worker.emit('spawn')
  await start

  const replacement = host.replaceCredentials(options('two', 'one'))
  const stop = host.stop({ reason: 'credential-replacement' })
  await stop
  await assert.rejects(replacement, { code: 'REPLACEMENT_UNAVAILABLE' })
  assert.equal(factory.workers.length, 1)

  const freshFactory = new FakeFactory()
  const fresh = hostFor(freshFactory)
  const freshStart = fresh.start(options('one'))
  const freshWorker = freshFactory.workers[0]
  freshWorker.emit('spawn')
  await freshStart
  await assert.rejects(fresh.command('stop', { boundMs: MAX_TIMER_MS + 1 }), { code: 'INVALID_CONFIG' })
  await assert.rejects(fresh.command('stop', { boundMs: -1 }), { code: 'INVALID_CONFIG' })
  await fresh.close()
})

test('invalid shutdown options leave an accepted replacement intact', async () => {
  const factory = new FakeFactory()
  const host = hostFor(factory)
  const start = host.start(options('one'))
  factory.workers[0].emit('spawn')
  await start
  const replacement = host.replaceCredentials(options('two', 'one'))
  await assert.rejects(host.stop({ boundMs: -1 }), { code: 'INVALID_CONFIG' })
  await assert.rejects(host.close({ boundMs: Infinity }), { code: 'INVALID_CONFIG' })
  await tick()
  assert.equal(factory.workers.length, 2)
  factory.workers[1].emit('spawn')
  await replacement
  assert.equal(host.state, 'running')
  await host.close()
})

test('constructor timer options are finite and capped', () => {
  const factory = new FakeFactory()
  const host = hostFor(factory, {
    stopBoundMs: MAX_TIMER_MS + 1,
    killGraceMs: MAX_TIMER_MS + 1,
    statusTimeoutMs: Number.POSITIVE_INFINITY,
  })
  assert.equal(host.stopBoundMs, MAX_TIMER_MS)
  assert.equal(host.killGraceMs, MAX_TIMER_MS)
  assert.equal(host.statusTimeoutMs, 2000)
})

test('replacement validates the profile and known options before draining', async () => {
  const factory = new FakeFactory()
  const host = hostFor(factory)
  const start = host.start(options('one'))
  const worker = factory.workers[0]
  worker.emit('spawn')
  await start

  await assert.rejects(host.replaceCredentials(options('two', 'different-profile')), { code: 'INVALID_CONFIG' })
  await assert.rejects(host.replaceCredentials({ ...options('two', 'one'), unexpected: true }), { code: 'INVALID_CONFIG' })
  await assert.rejects(host.replaceCredentials({ ...options('two', 'one'), reconnect: 'yes' }), { code: 'INVALID_CONFIG' })
  await assert.rejects(host.replaceCredentials({ ...options('two', 'one'), privateKeyPem: '' }), { code: 'INVALID_CONFIG' })
  assert.deepEqual(worker.messages, [{ type: 'start', options: options('one') }])
  assert.equal(host.state, 'running')

  await host.stop()
  const restarted = host.start(options('two', 'different-profile'))
  const replacementWorker = factory.workers[1]
  replacementWorker.emit('spawn')
  await restarted
  assert.deepEqual(replacementWorker.messages[0], { type: 'start', options: options('two', 'different-profile') })
  await host.close()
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

  const replacement = host.replaceCredentials(options('two', 'one'))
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
  await assert.rejects(failed.replaceCredentials(options('new', 'failed')), { code: 'REPLACEMENT_UNAVAILABLE' })

  const forcedFactory = new FakeFactory({ stopExits: false })
  const forced = hostFor(forcedFactory, { stopBoundMs: 5, killGraceMs: 0 })
  const forcedStart = forced.start(options('forced'))
  const forcedWorker = forcedFactory.workers[0]
  forcedWorker.emit('spawn')
  await forcedStart
  await assert.rejects(forced.replaceCredentials(options('new', 'forced')), { code: 'REPLACEMENT_UNAVAILABLE' })
  assert.equal(forcedFactory.workers.length, 1)
})

async function startNativeHost(overrides = {}) {
  const factory = new FakeFactory()
  const host = new ClientHost({ workerFactory: factory, workerPath: '/fake/tunnel-worker.js', ...overrides })
  const ready = host.start(options('first'))
  const worker = factory.workers[0]
  worker.emit('spawn')
  await ready
  return { factory, host, worker }
}

test('only the active worker can approve the matching immutable replacement', async () => {
  const { factory, host, worker } = await startNativeHost()
  await host.refreshStatus()
  const rejected = host.replaceCredentials(options('bad', 'first'))
  await tick()
  const { requestId } = worker.messages.at(-1)
  assert.equal(worker.messages.at(-1).type, 'preflight')
  worker.emit('message', { type: 'preflight', requestId, ok: false, code: 'CERTIFICATE_INVALID', message: 'private-marker' })
  await assert.rejects(rejected, (e) => e.code === 'CERTIFICATE_INVALID' && !e.message.includes('marker'))
  assert.equal(host.status().sessionId, 'session-1')
  assert.equal(host.state, 'running')
  const next = options('next', 'first')
  const replacing = host.replaceCredentials(next)
  next.privateKeyPem = 'mutated'
  await tick()
  const check = worker.messages.at(-1)
  assert.notEqual(check.requestId, requestId)
  assert.deepEqual(check.options, options('next', 'first'))
  worker.emit('message', { type: 'preflight', requestId, ok: true })
  await tick()
  assert.equal(factory.workers.length, 1)
  assert.equal(worker.messages.some(({ type }) => type === 'stop'), false)
  worker.emit('message', { type: 'preflight', requestId: check.requestId, ok: true })
  await tick()
  assert.deepEqual(worker.messages.slice(-2), [{ type: 'stop' }, { type: 'terminal-received' }])
  factory.workers[1].emit('spawn')
  await replacing
  assert.deepEqual(factory.workers[1].messages[0], { type: 'start', options: options('next', 'first') })
  await host.close()
})

test('a stalled worker cannot accumulate new key checks or authorize a late replacement', async () => {
  const { host, worker } = await startNativeHost({ statusTimeoutMs: 5 })
  await assert.rejects(host.replaceCredentials(options('timeout', 'first')), { code: 'CREDENTIAL_PREFLIGHT_FAILED' })
  await assert.rejects(host.replaceCredentials(options('new', 'first')), { code: 'REPLACEMENT_BUSY' })
  assert.equal(worker.messages.filter((m) => m.type === 'preflight').length, 1)
  worker.emit('message', { type: 'preflight', requestId: worker.messages.at(-1).requestId, ok: true })
  assert.equal(host.state, 'running')
  assert.equal(worker.messages.some((m) => m.type === 'stop'), false)
  worker.postMessage = () => { throw new Error('private-marker') }
  await assert.rejects(host.replaceCredentials(options('third', 'first')), { code: 'IPC_UNAVAILABLE' })
  assert.equal(host.hasWorker, true)
  delete worker.postMessage
  await host.close()
})

test('shutdown or loss of the worker cancels an outstanding native check', async () => {
  for (const why of ['close', 'stop', 'exit', 'error']) {
    const { host, worker, factory } = await startNativeHost()
    const replacing = host.replaceCredentials(options('next', 'first'))
    await tick()
    const { requestId } = worker.messages.at(-1)
    const rejected = assert.rejects(replacing, { code: why === 'close' ? 'HOST_CLOSED' : 'REPLACEMENT_UNAVAILABLE' })
    if (why === 'exit') worker.emit('exit', 1, null)
    else if (why === 'error') worker.emit('error', new Error('private-marker'))
    else await host[why]()
    worker.emit('message', { type: 'preflight', requestId, ok: true })
    await rejected
    assert.equal(factory.workers.length, 1)
    assert.equal(host.hasWorker, false)
  }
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

test('only the final failure gets a receipt, once, and shutdown still waits for exit', async () => {
  const factory = new FakeFactory({ stopExits: false })
  const host = hostFor(factory)
  const start = host.start(options('one'))
  const worker = factory.workers[0]
  worker.emit('spawn')
  await start
  worker.emit('message', { type: 'failed', code: 'STATUS_UNAVAILABLE' })
  assert.equal(worker.messages.length, 1)
  const stopping = host.stop()
  const failed = { type: 'failed', code: 'INVALID_CONFIG', terminal: true }
  worker.emit('message', failed)
  worker.emit('message', failed)
  assert.deepEqual(worker.messages.slice(1), [{ type: 'stop' }, { type: 'terminal-received' }])
  assert.equal(host.hasWorker, true)
  worker.emit('exit', 1, null)
  await stopping
  assert.equal(host.state, 'failed')
})
