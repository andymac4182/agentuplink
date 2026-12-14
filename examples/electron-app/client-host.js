'use strict'

const { EventEmitter } = require('node:events')
const crypto = require('node:crypto')
const path = require('node:path')
const tls = require('node:tls')

const { errorCode, sanitizeEvent, sanitizeStatus, safeCode } = require('./client-diagnostics')

const DEFAULT_STOP_BOUND_MS = 5000
const DEFAULT_KILL_GRACE_MS = 1000
const DEFAULT_STATUS_TIMEOUT_MS = 2000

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
    this.stopBoundMs = Number.isFinite(stopBoundMs) && stopBoundMs >= 0 ? stopBoundMs : DEFAULT_STOP_BOUND_MS
    this.killGraceMs = Number.isFinite(killGraceMs) && killGraceMs >= 0 ? killGraceMs : DEFAULT_KILL_GRACE_MS
    this.statusTimeoutMs = Number.isFinite(statusTimeoutMs) && statusTimeoutMs >= 0 ? statusTimeoutMs : DEFAULT_STATUS_TIMEOUT_MS
    this.setTimeout = setTimeoutFn
    this.clearTimeout = clearTimeoutFn
    this.logger = typeof logger === 'function' ? logger : noop
    this.credentialPreflight = typeof credentialPreflight === 'function' ? credentialPreflight : preflightCredentials
    this.nowFn = typeof nowFn === 'function' ? nowFn : Date.now

    this.worker = null
    this.workerRecord = null
    this.lastStatus = null
    this.lastEvent = null
    this.state = 'idle'
    this.stopPromise = null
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
    return this.#spawn(snapshotClientOptions(options))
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
    } catch (error) {
      return Promise.reject(preflightError(error))
    }
    const previousState = this.state
    this.replacementCancelled = false
    this.state = 'replacing'
    this.emit('state', this.state)
    const operation = Promise.resolve()
      .then(() => this.#runCredentialPreflight(replacementOptions))
      .then(() => {
        // Once the new credentials are known to be usable, the old snapshot
        // is no longer a truthful view of the generation being installed.
        this.lastStatus = null
        this.lastEvent = null
        return this.stop({ reason: 'credential-replacement' })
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
    this.replacePromise = tracked
    return tracked
  }

  /**
   * Request an ordered stop.  It always settles when the utility process has
   * gone away, including a worker crash or a bounded abort; callers do not
   * need to keep a second kill path.
   */
  stop({ reason = 'shutdown', boundMs = this.stopBoundMs } = {}) {
    if (this.replacePromise && reason !== 'credential-replacement') this.replacementCancelled = true
    if (!this.workerRecord || this.workerRecord.exited) {
      this.state = this.closed ? 'closed' : 'stopped'
      this.emit('state', this.state)
      return Promise.resolve()
    }
    if (this.stopPromise) return this.stopPromise

    const record = this.workerRecord
    record.stopRequested = true
    record.stopReason = reason
    this.state = 'stopping'
    this.emit('state', this.state)
    this.emit('stop-requested', { reason })

    this.stopPromise = new Promise((resolve) => {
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
    }).finally(() => {
      if (this.stopPromise === record.stopPromise) this.stopPromise = null
    })
    record.stopPromise = this.stopPromise
    // Install the resolver before posting.  A fake (and, in practice, a very
    // fast child) may synchronously emit `exit` when the stop command lands.
    this.#post(record, { type: 'stop' }, 'stop')
    return this.stopPromise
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
    if (type === 'stop') return this.stop(input)
    return false
  }

  /** Stop and prevent any future worker from being started. */
  close(options) {
    this.closed = true
    return this.stop(options)
  }

  #runCredentialPreflight(options) {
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
      spawned: false,
      stopRequested: false,
      stopReason: null,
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
      startResolve: null,
      startReject: null,
      startPromise: null,
    }
    this.worker = worker
    this.workerRecord = record
    this.state = 'starting'
    this.emit('state', this.state)

    record.startPromise = new Promise((resolve, reject) => {
      record.startResolve = resolve
      record.startReject = reject
    })
    this.#listen(record)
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
      if (record.stopRequested) {
        this.#post(record, { type: 'stop' }, 'stop')
      } else if (this.#post(record, { type: 'start', options: record.startOptions }, 'start')) {
        // Do not retain PEM strings in the host once the structured-clone hand
        // off has completed.  The utility process owns its copy.
        record.startOptions = null
        this.state = 'running'
        this.emit('state', this.state)
        record.startResolve()
      } else {
        record.startOptions = null
        record.startReject(safeError('IPC_UNAVAILABLE'))
        safeCall(() => worker.kill())
      }
    })
    worker.on('message', (message) => this.#message(record, message))
    worker.on('error', (error) => this.#workerError(record, error))
    worker.on('exit', (code, signal) => this.#exit(record, code, signal))
  }

  #message(record, message) {
    if (record.exited || !message || typeof message !== 'object') return
    const type = message.type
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
    this.failed = true
    const diagnostic = { code: errorCode(error, 'WORKER_ERROR') }
    this.emit('worker-error', diagnostic)
    if (!record.spawned && !record.exited) {
      record.startReject(safeError(diagnostic.code))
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
    if (record.startReject) record.startReject(safeError(code))
    safeCall(() => record.worker.kill())
    if (!record.exited) this.#exit(record, 1, null)
  }

  #exit(record, code, signal) {
    if (record.exited) return
    record.exited = true
    this.#clearTimer(record.stopTimer)
    this.#clearTimer(record.killTimer)
    record.startOptions = null
    record.statusRequested = false
    this.#resolveStatusRequest(record)
    if (record.startReject && !record.spawned) record.startReject(safeError('WORKER_EXITED'))
    if (record.stopResolve) record.stopResolve()

    if (!record.stopRequested || record.forced || code !== 0) this.failed = true

    const current = this.workerRecord === record
    if (current) {
      this.worker = null
      this.workerRecord = null
      if (this.failed || this.forcedDrain) this.state = 'failed'
      else if (this.replacePromise && record.stopReason === 'credential-replacement') this.state = 'replacing'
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

/**
 * Validate replacement credentials before stopping the currently connected
 * client.  This intentionally returns only stable codes: neither a PEM nor a
 * parser/OpenSSL diagnostic belongs in an application log or a renderer
 * error.  `credentialPreflight` is injectable for tests and for hosts that
 * obtain a credential from a platform keystore abstraction.
 */
function preflightCredentials(options, { now = Date.now() } = {}) {
  if (!options || typeof options !== 'object') throw safeError('CREDENTIAL_PREFLIGHT_FAILED')
  const certificatePem = firstCertificatePem(options.certificatePem)
  if (!certificatePem) throw safeError('CERTIFICATE_INVALID')

  let certificate
  try {
    certificate = new crypto.X509Certificate(certificatePem)
  } catch {
    throw safeError('CERTIFICATE_INVALID')
  }

  let privateKey
  try {
    privateKey = crypto.createPrivateKey(options.privateKeyPem)
  } catch {
    throw safeError('CERTIFICATE_KEY_MISMATCH')
  }
  try {
    if (!certificate.checkPrivateKey(privateKey)) throw safeError('CERTIFICATE_KEY_MISMATCH')
  } catch (error) {
    if (error && error.code === 'CERTIFICATE_KEY_MISMATCH') throw error
    throw safeError('CERTIFICATE_KEY_MISMATCH')
  }

  const notBefore = Date.parse(certificate.validFrom)
  const notAfter = Date.parse(certificate.validTo)
  if (!Number.isFinite(notBefore) || !Number.isFinite(notAfter) || notAfter <= notBefore) {
    throw safeError('CERTIFICATE_INVALID')
  }
  const nowMs = typeof now === 'number' && Number.isFinite(now) ? now : Date.now()
  if (nowMs < notBefore) throw safeError('CERTIFICATE_NOT_YET_VALID')
  if (nowMs >= notAfter) throw safeError('CERTIFICATE_EXPIRED')

  const serverCaPem = firstCertificatePem(options.serverCaPem)
  if (!serverCaPem) {
    throw safeError('SERVER_CA_INVALID')
  }
  try {
    new crypto.X509Certificate(serverCaPem)
    tls.createSecureContext({ ca: options.serverCaPem })
  } catch {
    throw safeError('SERVER_CA_INVALID')
  }
  return { certificateExpiresAt: notAfter }
}

function firstCertificatePem(value) {
  if (typeof value !== 'string') return null
  const match = value.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/)
  return match ? match[0] : null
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
  const fields = new Set([...CLIENT_OPTION_FIELDS, ...Object.keys(options)])
  for (const field of fields) {
    try {
      if (options[field] !== undefined) snapshot[field] = options[field]
    } catch {
      throw safeError('CREDENTIAL_PREFLIGHT_FAILED')
    }
  }
  return snapshot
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
  EmbeddedClientHost: ClientHost,
  createElectronClientHost,
  preflightCredentials,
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
