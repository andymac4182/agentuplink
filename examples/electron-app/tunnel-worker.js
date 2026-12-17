'use strict'

// The utility process: the tunnel client, and nothing else.
//
// The main process owns credentials and sends them over process.parentPort:
//   in   { type: 'start', options }
//        { type: 'preflight', requestId, options }
//        { type: 'stop' }
//        { type: 'abort' }
//        { type: 'status' }
//        { type: 'reconnect-now', reason }
//        { type: 'terminal-received' }
//   out  { type: 'event', event }       safe event fields only
//        { type: 'preflight', requestId, ok, code? }
//        { type: 'status', status }     safe status fields only
//        { type: 'ended', ok, code }    no human-readable error text
//        { type: 'failed', code, terminal? } no human-readable error text

const { errorCode, sanitizeEvent, sanitizeStatus, safeCode } = require('./client-diagnostics')

const port = process.parentPort
let client = null
let parentAlive = true
let ending = false
let parentLossTimer = null
let terminalCode = null
let receiptTimer = null

function post(message) {
  if (!parentAlive || !port || typeof port.postMessage !== 'function') return false
  try {
    port.postMessage(message)
    return true
  } catch {
    parentAlive = false
    return false
  }
}

function exit(code) {
  if (ending) return
  ending = true
  if (parentLossTimer !== null) clearTimeout(parentLossTimer)
  if (receiptTimer !== null) clearTimeout(receiptTimer)
  process.exit(code)
}

// Electron can drop a queued postMessage on process.exit. Each worker has
// one terminal result. Only a receipt from its own main process releases it.
function finish(result, code) {
  if (ending || terminalCode !== null) return
  terminalCode = code
  receiptTimer = setTimeout(() => exit(1), 1500)
  if (!post(result)) exit(1)
}

function stopAfterParentLoss() {
  if (ending) return
  if (terminalCode !== null) return exit(1)
  if (!client) {
    exit(0)
    return
  }
  try {
    // The parent is gone, so this is best effort.  Give the native client a
    // short opportunity to send its graceful departure before ending this
    // process; termination must not depend on a message delivery succeeding.
    ignoreRejection(client.stop())
  } catch {
    exit(1)
    return
  }
  parentLossTimer = setTimeout(() => exit(1), 2000)
}

function reportFailed(code) {
  post({ type: 'failed', code: safeCode(code, 'WORKER_ERROR') })
}

function finishFailed(code) {
  finish({ type: 'failed', code: safeCode(code, 'WORKER_ERROR'), terminal: true }, 1)
}

function start(options) {
  if (client) {
    reportFailed('INVALID_COMMAND')
    return
  }
  try {
    // Load lazily so an unsupported platform or a missing prebuild is
    // reported through the safe worker protocol instead of an uncaught
    // module-loader stack trace.
    const { startClient } = require('@agentuplink/client-napi')
    // `startClient` validates the profile and PEMs synchronously.  Do not
    // forward its message: parser diagnostics can contain a profile line or
    // another secret-bearing value.
    client = startClient(options, (event) => {
      post({ type: 'event', event: sanitizeEvent(event) })
    })
  } catch (error) {
    finishFailed(errorCode(error, 'WORKER_ERROR'))
    return
  }

  Promise.resolve()
    .then(() => client.wait())
    .then(
      () => finish({ type: 'ended', ok: true }, 0),
      (error) => finish({ type: 'ended', ok: false, code: errorCode(error, 'WORKER_ERROR') }, 1),
    )
}

function status() {
  if (!client) {
    post({ type: 'status', status: null })
    return
  }
  try {
    const value = client.status()
    post({ type: 'status', status: sanitizeStatus(value) })
  } catch {
    reportFailed('STATUS_UNAVAILABLE')
  }
}

// Refusing a candidate must never abort the active client or forward a
// parser diagnostic containing input. Validation is synchronous and local.
function preflight({ requestId, options }) {
  if (!Number.isSafeInteger(requestId) || requestId < 1) return
  const response = { type: 'preflight', requestId }
  try {
    if (!client || typeof client.preflightCredentials !== 'function') {
      post({ ...response, ok: false, code: 'CREDENTIAL_PREFLIGHT_FAILED' })
      return
    }
    client.preflightCredentials(options)
    post({ ...response, ok: true })
  } catch (error) {
    post({ ...response, ok: false, code: errorCode(error, 'CREDENTIAL_PREFLIGHT_FAILED') })
  }
}

function handleMessage(data) {
  if (terminalCode !== null) {
    if (data?.type === 'terminal-received') exit(terminalCode)
    return
  }
  if (data?.type === 'terminal-received') return
  if (!data || typeof data !== 'object') {
    reportFailed('INVALID_COMMAND')
    return
  }
  try {
    if (data.type === 'start') {
      start(data.options)
    } else if (data.type === 'preflight') {
      preflight(data)
    } else if (data.type === 'status') {
      status()
    } else if (data.type === 'reconnect-now' || data.type === 'reconnect') {
      if (client) client.reconnectNow()
      post({ type: 'reconnect-now', started: client !== null })
    } else if (data.type === 'stop' || data.type === 'abort') {
      if (client) ignoreRejection(data.type === 'stop' ? client.stop() : client.abort())
      else finish({ type: 'ended', ok: true }, 0)
    } else {
      reportFailed('INVALID_COMMAND')
    }
  } catch (error) {
    abortOnError(errorCode(error, 'WORKER_ERROR'))
  }
}

if (!port || typeof port.on !== 'function') {
  // This file is only a utility-process entry point.  Keep the failure code
  // stable and do not dereference a missing parent port.
  process.exit(1)
} else {
  port.on('message', (message) => handleMessage(message && message.data))
  // Electron's MessagePort exposes `close`; the guard keeps this compatible
  // with the minimal fake used by the node:test suite.
  try {
    port.on('close', () => {
      parentAlive = false
      stopAfterParentLoss()
    })
  } catch {
    // A port implementation without close notifications is still usable.
  }
}

function abortOnError(kind) {
  if (ending || terminalCode !== null) return
  if (!client) return finishFailed(kind)
  try {
    ignoreRejection(client.abort())
  } catch {
    return finishFailed(kind)
  }
  // wait() will supply the final result after the abort.
  reportFailed(kind)
}

process.on('uncaughtException', () => abortOnError('UNCAUGHT_EXCEPTION'))
process.on('unhandledRejection', () => abortOnError('UNHANDLED_REJECTION'))

function signal() {
  if (ending || terminalCode !== null) return
  if (!client) {
    exit(0)
    return
  }
  try {
    ignoreRejection(client.stop())
  } catch {
    exit(1)
  }
}

process.on('SIGTERM', signal)
process.on('SIGINT', signal)

function ignoreRejection(promise) {
  if (promise && typeof promise.catch === 'function') promise.catch(() => {})
}
