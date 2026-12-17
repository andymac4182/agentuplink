'use strict'

const { EventEmitter } = require('node:events')
const path = require('node:path')

const { errorCode, sanitizeEvent, sanitizeStatus, safeCode } = require('./client-diagnostics')

const DEFAULT_STOP_BOUND_MS = 5000
const DEFAULT_KILL_GRACE_MS = 1000
const DEFAULT_STATUS_TIMEOUT_MS = 2000
const MAX_TIMER_MS = 60_000

function noop() {}

function safeCall(fn) {
  try {
    return fn()
  } catch {
    return undefined
  }
}

/**
 * A small, Electron-independent controller for a client utility process.
 *
 * The application owns this object in its main process.  Renderer code must
 * not receive it or call `replaceCredentials`: that operation is deliberately
 * a trusted-main-process API because its argument contains the private key.
 * `workerFactory` is injected both for tests and for applications that wrap
 * Electron's `utilityProcess`.
 */
class ClientHost extends EventEmitter {
  constructor({
    workerFactory,
    workerPath,
    serviceName = 'agentuplink tunnel',
    stopBoundMs = DEFAULT_STOP_BOUND_MS,
    killGraceMs = DEFAULT_KILL_GRACE_MS,
    statusTimeoutMs = DEFAULT_STATUS_TIMEOUT_MS,
    setTimeoutFn = setTimeout,
    clearTimeoutFn = clearTimeout,
    logger = noop,
    credentialPreflight,
    nowFn = Date.now,
  } = {}) {
    super()
    if (!workerFactory || typeof workerFactory.fork !== 'function') {
      throw new TypeError('workerFactory.fork is required')
    }
    if (typeof workerPath !== 'string' || workerPath.length === 0) {
      throw new TypeError('workerPath is required')
    }
    this.workerFactory = workerFactory
    this.workerPath = workerPath
    this.serviceName = serviceName
    this.stopBoundMs = normalizeTimerOption(stopBoundMs, DEFAULT_STOP_BOUND_MS)
    this.killGraceMs = normalizeTimerOption(killGraceMs, DEFAULT_KILL_GRACE_MS)
    this.statusTimeoutMs = normalizeTimerOption(statusTimeoutMs, DEFAULT_STATUS_TIMEOUT_MS)
    this.setTimeout = setTimeoutFn
    this.clearTimeout = clearTimeoutFn
    this.logger = typeof logger === 'function' ? logger : noop
    this.credentialPreflight = typeof credentialPreflight === 'function' ? credentialPreflight : null
    this.nowFn = typeof nowFn === 'function' ? nowFn : Date.now

    this.worker = null
    this.workerRecord = null
    this.lastStatus = null
    this.lastEvent = null
    this.state = 'idle'
    this.replacePromise = null
    this.closed = false
    this.failed = false
    this.forcedDrain = false
    this.replacementCancelled = false
    this.generation = 0
  }

  get hasWorker() {
    return Boolean(this.workerRecord && !this.workerRecord.exited)
  }

  get isReplacing() {
    return this.state === 'replacing' || this.replacePromise !== null
  }

  /**
   * Start one single-use client process.  The returned promise resolves after
   * the child has spawned and received its in-memory credentials.  Native
   * startup errors arrive as a safe `worker-error` event because they can
   * occur after the child has spawned.
   */
  start(options) {
    if (this.closed) return Promise.reject(safeError('HOST_CLOSED'))
    if (this.replacePromise || this.state === 'replacing') return Promise.reject(safeError('REPLACEMENT_BUSY'))
    if (this.workerRecord && !this.workerRecord.exited) {
      return Promise.reject(new Error('client host is already running'))
    }
    let startOptions
    try {
      startOptions = snapshotClientOptions(options)
      validateClientOptions(startOptions)
    } catch (error) {
      return Promise.reject(clientOptionsError(error))
    }
    return this.#spawn(startOptions)
  }

  /**
   * Replace the client's in-memory credentials without taking down the host.
   * The new certificate/key are preflighted before the old utility process is
   * stopped in order; only then is a fresh single-use process started.
   */
  replaceCredentials(options) {
    if (this.closed) return Promise.reject(safeError('HOST_CLOSED'))
    if (this.replacePromise || this.state === 'replacing') return Promise.reject(safeError('REPLACEMENT_BUSY'))
    if (this.failed || this.forcedDrain) return Promise.reject(safeError('REPLACEMENT_UNAVAILABLE'))
    let replacementOptions
    try {
      replacementOptions = snapshotClientOptions(options)
      validateClientOptions(replacementOptions)
    } catch (error) {
      return Promise.reject(clientOptionsError(error))
    }
    const current = this.workerRecord
    if (!current || current.exited) return Promise.reject(safeError('REPLACEMENT_UNAVAILABLE'))
    if (current.stopRequested || !current.profileAccepted) return Promise.reject(safeError('REPLACEMENT_BUSY'))
    if (replacementOptions.profileToml !== current.profileToml) {
      // A profile change is a different client configuration, not a
      // credential rotation.  Keep the current worker intact; callers should
      // stop/close it explicitly and start a new host generation.
      return Promise.reject(safeError('INVALID_CONFIG'))
    }
    const previousState = this.state
    this.replacementCancelled = false
    this.state = 'replacing'
    const operation = Promise.resolve()
      .then(() => this.#runCredentialPreflight(current, replacementOptions))
      .then(() => {
        this.#requireActiveWorker(current)
        // Once the new credentials are known to be usable, the old snapshot
        // is no longer a truthful view of the generation being installed.
        this.lastStatus = null
        this.lastEvent = null
        return this.#stopWorker({ reason: 'credential-replacement', replacementDrain: true })
      })
      .then(() => {
        if (this.closed) throw safeError('HOST_CLOSED')
        if (this.replacementCancelled || this.failed || this.forcedDrain) throw safeError('REPLACEMENT_UNAVAILABLE')
        return this.#spawn(replacementOptions)
      })
    const tracked = operation.finally(() => {
      if (this.replacePromise === tracked) this.replacePromise = null
      if (this.state === 'replacing') {
        if (this.closed) this.state = 'closed'
        else if (this.failed || this.forcedDrain) this.state = 'failed'
        else if (this.hasWorker) this.state = 'running'
        else this.state = previousState === 'stopped' ? 'stopped' : 'idle'
        this.emit('state', this.state)
      }
    })
    // EventEmitter calls listeners synchronously. A listener that stops the
    // host here must be able to cancel this replacement before it can spawn.
    this.replacePromise = tracked
    this.emit('state', this.state)
    return tracked
  }

  /**
   * Request an ordered stop.  It always settles when the utility process has
   * gone away, including a worker crash or a bounded abort; callers do not
   * need to keep a second kill path.
   */
  stop(options = {}) {
    return this.#requestStop(options, false)
  }

  #requestStop(options, close) {
    const normalized = normalizeStopOptions(options, this.stopBoundMs)
    if (!normalized.ok) return Promise.reject(normalized.error)
    if (close) this.closed = true
    if (this.replacePromise) this.replacementCancelled = true
    return this.#stopWorker(normalized.value)
  }

  #stopWorker({ reason = 'shutdown', boundMs = this.stopBoundMs, replacementDrain = false } = {}) {
    if (!this.workerRecord || this.workerRecord.exited) {
      const state = this.closed ? 'closed' : 'stopped'
      if (this.state !== state) {
        this.state = state
        this.emit('state', this.state)
      }
      return Promise.resolve()
    }
    const record = this.workerRecord
    // A stopped listener can start and stop a successor before the previous
    // generation's promise callbacks run. Each worker owns its own stop.
    if (record.stopPromise) return record.stopPromise
    record.stopRequested = true
    this.#finishPreflight(record, this.closed ? 'HOST_CLOSED' : 'REPLACEMENT_UNAVAILABLE')
    record.stopReason = safeReason(reason)
    record.replacementDrain = replacementDrain === true
    record.startOptions = null
    if (!record.startSettled) this.#rejectStart(record, this.closed ? 'HOST_CLOSED' : 'CANCELLED')
    record.stopPromise = new Promise((resolve) => {
      record.stopResolve = resolve
      record.stopTimer = this.setTimeout(() => {
        if (record.exited) return
        record.forced = true
        this.forcedDrain = true
        this.failed = true
        this.state = 'failed'
        this.emit('state', this.state)
        this.emit('stop-bound-exceeded', { boundMs })
        this.logger('stop_bound_exceeded', { boundMs })
        this.#post(record, { type: 'abort' }, 'abort')
        record.killTimer = this.setTimeout(() => {
          if (record.exited) return
          this.emit('worker-kill-requested')
          safeCall(() => record.worker.kill())
        }, this.killGraceMs)
      }, boundMs)
    })
    this.state = 'stopping'
    this.emit('state', this.state)
    this.emit('stop-requested', { reason: record.stopReason })
    this.#sendStop(record)
    return record.stopPromise
  }

  #sendStop(record) {
    if (!record.spawned || record.exited || record.stopSent) return
    record.stopSent = true
    this.#post(record, { type: 'stop' }, 'stop')
  }

  /**
   * Return the latest safe snapshot.  `refreshStatus()` asks the utility
   * process for a fresh one and resolves when its status response arrives.
   */
  status() {
    return this.lastStatus
  }

  refreshStatus() {
    const record = this.workerRecord
    if (!record || record.exited) return Promise.resolve(this.lastStatus)
    if (record.statusPromise) return record.statusPromise
    let resolveStatus
    const promise = new Promise((resolve) => {
      resolveStatus = resolve
    })
    record.statusResolve = resolveStatus
    record.statusPromise = promise
    record.statusTimer = this.setTimeout(() => {
      if (record.exited) return
      record.statusRequested = false
      this.#resolveStatusRequest(record)
    }, this.statusTimeoutMs)
    record.statusRequested = true
    if (!this.#post(record, { type: 'status' }, 'status')) {
      record.statusRequested = false
      this.#resolveStatusRequest(record)
    }
    // A worker may answer synchronously (as a fake worker can, and as a
    // utility process can after a very short round trip).  Keep returning the
    // promise created above even if the response already cleared the record.
    return promise
  }

  reconnectNow(reason = 'host') {
    const record = this.workerRecord
    if (!record || record.exited || record.stopRequested) return false
    return this.#post(record, { type: 'reconnect-now', reason: safeReason(reason) }, 'reconnect-now')
  }

  /** Send one of the intentionally small command vocabulary to the worker. */
  command(type, fields = {}) {
    if (type === 'status') return this.refreshStatus()
    const input = fields && typeof fields === 'object' ? fields : {}
    if (type === 'reconnect-now' || type === 'reconnect') return this.reconnectNow(input.reason)
    if (type === 'stop') return this.stop(fields)
    return false
  }

  /** Stop and prevent any future worker from being started. */
  close(options = {}) {
    return this.#requestStop(options, true)
  }

  #requireActiveWorker(record) {
    if (this.closed) throw safeError('HOST_CLOSED')
    if (this.replacementCancelled || this.failed || record !== this.workerRecord ||
        record.stopRequested || record.exited || record.ended) throw safeError('REPLACEMENT_UNAVAILABLE')
  }

  #runCredentialPreflight(record, options) {
    this.#requireActiveWorker(record)
    if (!this.credentialPreflight) return this.#checkInWorker(record, options)
    let result
    try {
      result = this.credentialPreflight(options, { now: this.nowFn() })
    } catch (error) {
      return Promise.reject(preflightError(error))
    }
    return Promise.resolve(result).then(
      (value) => {
        if (value === false || (value && typeof value === 'object' && value.ok === false)) {
          throw preflightError(value)
        }
        return value
      },
      (error) => {
        throw preflightError(error)
      },
    )
  }

  #checkInWorker(record, options) {
    if (record.preflight) throw safeError('REPLACEMENT_BUSY')
    const requestId = ++record.nextPreflightId
    return new Promise((resolve, reject) => {
      const timer = this.setTimeout(() => {
        if (record.preflight?.requestId !== requestId) return
        // Leave just the identifier until the worker replies or exits. A
        // stalled worker must not accumulate queued credential messages.
        record.preflight = { requestId }
        reject(safeError('CREDENTIAL_PREFLIGHT_FAILED'))
      }, this.statusTimeoutMs)
      record.preflight = {
        requestId,
        finish: (code) => {
          this.#clearTimer(timer)
          if (code) reject(safeError(code))
          else resolve()
        },
      }
      if (!this.#post(record, { type: 'preflight', requestId, options }, 'preflight')) {
        this.#finishPreflight(record, 'IPC_UNAVAILABLE')
      }
    })
  }

  #finishPreflight(record, code) {
    const pending = record.preflight
    record.preflight = null
    pending?.finish?.(code)
  }

  #spawn(options) {
    // Every native client is single-use.  A new generation gets a fresh
    // status/error view and does not inherit a prior process's terminal
    // outcome.
    this.lastStatus = null
    this.lastEvent = null
    this.failed = false
    this.forcedDrain = false
    const generation = ++this.generation
    let worker
    try {
      worker = this.workerFactory.fork(this.workerPath, [], { serviceName: this.serviceName })
    } catch {
      this.state = 'failed'
      this.emit('state', this.state)
      this.emit('worker-error', { code: 'WORKER_UNAVAILABLE' })
      return Promise.reject(safeError('WORKER_UNAVAILABLE'))
    }
    const record = {
      generation,
      worker,
      exited: false,
      ended: false,
      nextPreflightId: 0,
      preflight: null,
      spawned: false,
      stopRequested: false,
      stopSent: false,
      stopReason: null,
      replacementDrain: false,
      forced: false,
      stopTimer: null,
      killTimer: null,
      stopResolve: null,
      stopPromise: null,
      statusRequested: false,
      statusTimer: null,
      statusResolve: null,
      statusPromise: null,
      startOptions: options,
      profileToml: options.profileToml,
      profileAccepted: false,
      startResolve: null,
      startReject: null,
      startPromise: null,
      startSettled: false,
    }
    this.worker = worker
    this.workerRecord = record
    this.state = 'starting'
    record.startPromise = new Promise((resolve, reject) => {
      record.startResolve = resolve
      record.startReject = reject
    })
    this.#listen(record)
    if (!record.exited) this.emit('state', this.state)
    return record.startPromise
  }

  #listen(record) {
    const worker = record.worker
    if (!worker || typeof worker.on !== 'function') {
      this.#workerFailure(record, 'WORKER_UNAVAILABLE')
      return
    }
    worker.on('spawn', () => {
      if (record.exited) return
      record.spawned = true
      this.emit('spawn', { generation: record.generation, pid: safePid(worker.pid) })
      if (record.exited) return
      if (record.stopRequested) {
        this.#sendStop(record)
      } else if (this.#post(record, { type: 'start', options: record.startOptions }, 'start') && !record.exited) {
        // Do not retain PEM strings in the host once the structured-clone hand
        // off has completed.  The utility process owns its copy.
        record.startOptions = null
        record.profileAccepted = true
        this.state = 'running'
        this.#resolveStart(record)
        this.emit('state', this.state)
      } else {
        record.startOptions = null
        if (!record.startSettled) this.#rejectStart(record, record.exited ? 'WORKER_EXITED' : 'IPC_UNAVAILABLE')
        if (!record.exited) safeCall(() => worker.kill())
      }
    })
    worker.on('message', (message) => this.#message(record, message))
    worker.on('error', (error) => this.#workerError(record, error))
    worker.on('exit', (code, signal) => this.#exit(record, code, signal))
  }

  #message(record, message) {
    if (record.exited || !message || typeof message !== 'object') return
    const type = message.type
    if (type === 'preflight') {
      if (!record.preflight || record.preflight.requestId !== message.requestId) return
      const code = message.ok === true && message.code === undefined
        ? null : safeCode(message.code, 'CREDENTIAL_PREFLIGHT_FAILED')
      this.#finishPreflight(record, code)
      return
    }
    if (type === 'event') {
      const event = sanitizeEvent(message.event)
      this.lastEvent = event
      if (event.type === 'status') this.lastStatus = statusFromEvent(event, this.lastStatus)
      this.emit('event', event)
      if (event.type === 'status') this.emit('status', this.lastStatus)
      return
    }
    if (type === 'status') {
      this.lastStatus = sanitizeStatus(message.status)
      this.emit('status', this.lastStatus)
      record.statusRequested = false
      this.#resolveStatusRequest(record)
      return
    }
    if (type === 'ended' || (type === 'failed' && message.terminal === true)) {
      if (record.ended) return
      record.ended = true
      this.#finishPreflight(record, 'REPLACEMENT_UNAVAILABLE')
      // Only the worker that supplied the final result may exit on this receipt.
      this.#post(record, { type: 'terminal-received' }, 'terminal-received')
    }
    if (type === 'ended') {
      const ended = {
        ok: message.ok === true,
        ...(message.ok === true ? {} : { code: safeCode(message.code, 'WORKER_ERROR') }),
      }
      if (!ended.ok) {
        this.failed = true
        this.state = 'failed'
        this.emit('state', this.state)
      }
      this.emit('ended', ended)
      return
    }
    if (type === 'failed') {
      const failed = { code: safeCode(message.code, 'WORKER_ERROR') }
      this.emit('worker-error', failed)
      return
    }
    if (type === 'reconnect-now' || type === 'reconnect_now') {
      this.emit('reconnect', { started: message.started === true })
      return
    }
    // Unknown messages are intentionally not copied into diagnostics.
    this.emit('worker-message-ignored', { code: 'INVALID_COMMAND' })
  }

  #workerError(record, error) {
    if (record.exited) return
    this.#finishPreflight(record, 'REPLACEMENT_UNAVAILABLE')
    this.failed = true
    const diagnostic = { code: errorCode(error, 'WORKER_ERROR') }
    this.emit('worker-error', diagnostic)
    if (!record.spawned && !record.exited) {
      this.#rejectStart(record, diagnostic.code)
      safeCall(() => record.worker.kill())
    } else if (!record.stopRequested) {
      // Electron's `error` is a process-level failure, not a native client
      // retry signal.  End the faulty utility process and let the host decide
      // whether to surface the failure or replace its credentials.
      safeCall(() => record.worker.kill())
    }
  }

  #workerFailure(record, code) {
    this.failed = true
    this.emit('worker-error', { code })
    this.#rejectStart(record, code)
    safeCall(() => record.worker.kill())
    if (!record.exited) this.#exit(record, 1, null)
  }

  #exit(record, code, signal) {
    if (record.exited) return
    record.exited = true
    this.#finishPreflight(record, 'REPLACEMENT_UNAVAILABLE')
    this.#clearTimer(record.stopTimer)
    this.#clearTimer(record.killTimer)
    record.startOptions = null
    record.statusRequested = false
    this.#resolveStatusRequest(record)
    if (!record.startSettled) {
      this.#rejectStart(record, record.stopRequested ? (this.closed ? 'HOST_CLOSED' : 'CANCELLED') : 'WORKER_EXITED')
    }
    if (record.stopResolve) record.stopResolve()

    if (!record.stopRequested || record.forced || code !== 0) this.failed = true

    const current = this.workerRecord === record
    if (current) {
      this.worker = null
      this.workerRecord = null
      if (this.failed || this.forcedDrain) this.state = 'failed'
      else if (this.replacePromise && record.replacementDrain) this.state = 'replacing'
      else if (!this.closed && !record.stopRequested) this.state = 'failed'
      else this.state = this.closed ? 'closed' : 'stopped'
      this.emit('state', this.state)
    }
    this.emit('exit', {
      code: Number.isInteger(code) ? code : null,
      signal: safeSignal(signal),
      ordered: record.stopRequested && code === 0,
      reason: record.stopReason,
      generation: record.generation,
    })
  }

  #resolveStart(record) {
    if (record.startSettled) return
    record.startSettled = true
    const resolve = record.startResolve
    record.startResolve = null
    record.startReject = null
    if (resolve) resolve()
  }

  #rejectStart(record, code) {
    if (record.startSettled) return
    record.startSettled = true
    const reject = record.startReject
    record.startResolve = null
    record.startReject = null
    if (reject) reject(safeError(code))
  }

  #resolveStatusRequest(record) {
    this.#clearTimer(record.statusTimer)
    record.statusTimer = null
    const resolve = record.statusResolve
    record.statusResolve = null
    const promise = record.statusPromise
    record.statusPromise = null
    if (resolve) resolve(this.lastStatus)
    return promise
  }

  #clearTimer(timer) {
    if (timer !== null && timer !== undefined) safeCall(() => this.clearTimeout(timer))
  }

  #post(record, message, command) {
    if (!record || record.exited || !record.worker || typeof record.worker.postMessage !== 'function') {
      this.emit('ipc-error', { code: 'IPC_UNAVAILABLE', command })
      return false
    }
    try {
      record.worker.postMessage(message)
      return true
    } catch {
      this.emit('ipc-error', { code: 'IPC_UNAVAILABLE', command })
      return false
    }
  }
}

const CLIENT_OPTION_FIELDS = [
  'profileToml',
  'certificatePem',
  'privateKeyPem',
  'serverCaPem',
  'reconnect',
]

/**
 * Take a trusted-main-process snapshot before any asynchronous preflight or
 * worker IPC.  The caller may retain and mutate its input object, but that
 * must not change the credentials eventually handed to the child.
 */
function snapshotClientOptions(options) {
  if (!options || typeof options !== 'object') return options
  const snapshot = {}
  // Keep unknown fields in the snapshot too.  The native client's own
  // validation must still reject a typo such as `reconect`; silently dropping
  // it here would turn a useful INVALID_CONFIG into a misleading start.
  let fields
  try {
    fields = new Set([...CLIENT_OPTION_FIELDS, ...Object.keys(options)])
  } catch {
    throw safeError('CREDENTIAL_PREFLIGHT_FAILED')
  }
  for (const field of fields) {
    try {
      const value = options[field]
      if (value !== undefined) {
        // `defineProperty` keeps a hostile-but-plain `__proto__` key as an
        // own option so validation rejects it instead of changing the
        // snapshot's prototype.
        Object.defineProperty(snapshot, field, {
          configurable: true,
          enumerable: true,
          value,
          writable: true,
        })
      }
    } catch {
      throw safeError('CREDENTIAL_PREFLIGHT_FAILED')
    }
  }
  return snapshot
}

function normalizeTimerOption(value, fallback) {
  if (value === undefined) return fallback
  if (!Number.isSafeInteger(value) || value < 0) return fallback
  return Math.min(value, MAX_TIMER_MS)
}

function normalizeStopOptions(options, defaultBound) {
  if (!options || typeof options !== 'object' || Array.isArray(options)) {
    return { ok: false, error: safeError('INVALID_CONFIG') }
  }
  try {
    const boundMs = options.boundMs === undefined ? defaultBound : options.boundMs
    if (!Number.isSafeInteger(boundMs) || boundMs < 0 || boundMs > MAX_TIMER_MS) {
      return { ok: false, error: safeError('INVALID_CONFIG') }
    }
    return {
      ok: true,
      value: {
        boundMs,
        reason: options.reason === undefined ? 'shutdown' : safeReason(options.reason),
      },
    }
  } catch {
    return { ok: false, error: safeError('INVALID_CONFIG') }
  }
}

function validateClientOptions(options) {
  if (!options || typeof options !== 'object' || Array.isArray(options)) throw safeError('INVALID_CONFIG')
  for (const key of Object.keys(options)) {
    if (!CLIENT_OPTION_FIELDS.includes(key)) throw safeError('INVALID_CONFIG')
  }
  for (const field of ['profileToml', 'certificatePem', 'privateKeyPem', 'serverCaPem']) {
    const value = options[field]
    if (typeof value !== 'string' || value.length === 0 || value.length > 1_048_576) {
      throw safeError('INVALID_CONFIG')
    }
  }
  if (options.reconnect !== undefined && typeof options.reconnect !== 'boolean') {
    throw safeError('INVALID_CONFIG')
  }
  return options
}

function clientOptionsError() {
  return safeError('INVALID_CONFIG')
}

function safePid(pid) {
  return Number.isInteger(pid) && pid > 0 ? pid : undefined
}

function safeSignal(signal) {
  return typeof signal === 'string' && /^[A-Z0-9_]+$/.test(signal) ? signal : null
}

function safeReason(reason) {
  return typeof reason === 'string' && /^[A-Za-z0-9._:-]{1,64}$/.test(reason) ? reason : 'host'
}

function safeError(code) {
  const error = new Error(code)
  error.code = safeCode(code, 'WORKER_ERROR')
  return error
}

function preflightError(error) {
  if (error && typeof error.code === 'string') {
    return safeError(errorCode(error, 'CREDENTIAL_PREFLIGHT_FAILED'))
  }
  return safeError('CREDENTIAL_PREFLIGHT_FAILED')
}

function statusFromEvent(event, previous) {
  // Event status is intentionally a compact view.  Do not pretend it is the
  // complete `client.status()` snapshot; retain the safe counters already
  // known while exposing the new phase/session identifiers.
  return {
    ...(previous || {}),
    ...(event.phase === undefined ? {} : { phase: event.phase }),
    ...(event.sessionId === undefined ? {} : { sessionId: event.sessionId }),
    ...(event.epoch === undefined ? {} : { epoch: event.epoch }),
    ...(event.generation === undefined ? {} : { generation: event.generation }),
    ...(event.connectionId === undefined ? {} : { connectionId: event.connectionId }),
    ...(event.candidateGeneration === undefined ? {} : { candidateGeneration: event.candidateGeneration }),
    ...(event.rotationId === undefined ? {} : { rotationId: event.rotationId }),
    ...(event.streams === undefined ? {} : { streams: event.streams }),
  }
}

module.exports = {
  ClientHost,
  DEFAULT_KILL_GRACE_MS,
  DEFAULT_STOP_BOUND_MS,
  DEFAULT_STATUS_TIMEOUT_MS,
  MAX_TIMER_MS,
  EmbeddedClientHost: ClientHost,
  createElectronClientHost,
  safeError,
}

/**
 * Convenience factory for a normal Electron main process.  `electron` is
 * loaded lazily so this module remains usable under plain `node:test` with a
 * fake worker factory.
 */
function createElectronClientHost({
  workerPath = path.join(__dirname, 'tunnel-worker.js'),
  serviceName = 'agentuplink tunnel',
  stopBoundMs = DEFAULT_STOP_BOUND_MS,
  killGraceMs = DEFAULT_KILL_GRACE_MS,
  logger,
} = {}) {
  const { utilityProcess } = require('electron')
  return new ClientHost({
    workerFactory: utilityProcess,
    workerPath,
    serviceName,
    stopBoundMs,
    killGraceMs,
    logger,
  })
}
