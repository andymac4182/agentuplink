'use strict'

// Electron main process of an application that keeps a device connected to
// the agentuplink relay.  The reusable lifecycle controller lives in
// client-host.js; this file is the small stock headless application used by
// the sample gate.
//
// The tunnel client does not run here.  It runs in tunnel-worker.js, so it
// cannot stall a UI and a native fault is isolated from the main process.
// Credentials are read by this trusted process and handed to the worker over
// its message port.  Renderer code must never receive the private key or the
// `ClientHost` object.

const fs = require('node:fs')
const path = require('node:path')
const { app, utilityProcess, powerMonitor } = require('electron')

const { ClientHost, EmbeddedClientHost } = require('./client-host')
const { errorCode, sanitizeEvent, safeCode } = require('./client-diagnostics')

const QUIT_STOP_BOUND_MS = 5000
const WORKER_KILL_GRACE_MS = 1000

// One line per event on stdout.  Only identifiers, phases, counters and
// stable codes are emitted.  In particular, `message`, stack traces, profile
// text and PEM values never cross this logging boundary.
function log(type, fields = {}) {
  const safe = safeLogFields(type, fields)
  try {
    console.log(JSON.stringify({ at: new Date().toISOString(), type, ...safe }))
  } catch {
    // A closed stdout must not become an exception in the main process.
  }
}

function safeLogFields(type, fields) {
  if (!fields || typeof fields !== 'object') return {}
  if (type === 'ready' || type === 'status' || type === 'disconnected' || type === 'backoff' || type === 'reconnecting' || type === 'reconnected' || type === 'children_unreaped' || type === 'renewal_recovered' || type === 'ipc_unavailable' || type === 'stopped') {
    const event = sanitizeEvent({ type, ...fields })
    delete event.type
    return event
  }
  const output = {}
  for (const [key, value] of Object.entries(fields)) {
    if (key === 'message' || key === 'stack' || key === 'error' || key === 'payload' || key === 'credential' || key === 'privateKey' || key === 'certificatePem' || key === 'serverCaPem') continue
    if (key === 'code') {
      if (Number.isInteger(value) && value >= 0) output.code = value
      else output.code = safeCode(value, 'UNKNOWN')
    } else if (key === 'ok' || key === 'ordered') {
      if (typeof value === 'boolean') output[key] = value
    } else if (key === 'boundMs' || key === 'pid' || key === 'generation' || key === 'exitCode') {
      if (Number.isInteger(value) && value >= 0) output[key] = value
    } else if (key === 'command' || key === 'reason' || key === 'signal') {
      if (typeof value === 'string' && /^[A-Za-z0-9._:-]{1,64}$/.test(value)) output[key] = value
    } else if (key === 'sessionId') {
      if (typeof value === 'string' && /^[A-Za-z0-9._:/+-]{1,160}$/.test(value)) output[key] = value
    }
  }
  return output
}

process.stdout.on('error', () => {})
process.stderr.on('error', () => {})

// The sample is headless.  A fatal main-process exception must not leave an
// Electron modal dialog or an orphan utility process behind.  The diagnostic
// is intentionally code-only.
let activeHost = null
let fatalMainError = false
process.on('uncaughtException', () => {
  fatalMainError = true
  log('main_uncaught', { code: 'UNCAUGHT_EXCEPTION' })
  if (activeHost && (activeHost.hasWorker || activeHost.isReplacing)) {
    activeHost.close({ reason: 'uncaught-exception', boundMs: 1000 }).finally(() => app.exit(1))
  } else {
    app.exit(1)
  }
})

function readClientOptions() {
  const directory = process.env.AGENTUPLINK_CONFIG_DIR || app.getPath('userData')
  const read = (name) => fs.readFileSync(path.join(directory, name), 'utf8')
  return {
    profileToml: read('client.toml'),
    certificatePem: read('device-cert.pem'),
    privateKeyPem: read('device-key.pem'),
    serverCaPem: read('relay-ca.pem'),
  }
}

function createClientHost(options = {}) {
  return new ClientHost({
    workerFactory: options.workerFactory || utilityProcess,
    workerPath: options.workerPath || path.join(__dirname, 'tunnel-worker.js'),
    serviceName: options.serviceName || 'agentuplink tunnel',
    stopBoundMs: options.stopBoundMs === undefined ? QUIT_STOP_BOUND_MS : options.stopBoundMs,
    killGraceMs: options.killGraceMs === undefined ? WORKER_KILL_GRACE_MS : options.killGraceMs,
  })
}

function main() {
  if (app.dock) app.dock.hide()
  // A headless agent remains alive without a BrowserWindow.
  app.on('window-all-closed', () => {})

  const host = createClientHost()
  activeHost = host
  let hostState = host.state
  let shutdownRequested = false
  let exitInitiated = false

  const finishAfterWorker = (exitCode) => {
    if (fatalMainError || exitInitiated) return
    exitInitiated = true
    // `app.exit` is deliberate here: `before-quit` already ran and would
    // otherwise re-enter the ordered-stop guard.
    app.exit(exitCode)
  }

  const requestShutdown = (reason = 'shutdown') => {
    if (shutdownRequested) return
    shutdownRequested = true
    if (!host.hasWorker && !host.isReplacing) {
      finishAfterWorker(0)
      return
    }
    host
      .close({ reason })
      .catch(() => {})
      .then(() => {
        // During credential replacement there can be a short interval with
        // no worker between the old exit and the new spawn.  There is no
        // worker `exit` event left to finish a quit in that interval.
        if (!host.hasWorker) finishAfterWorker(0)
      })
  }

  // Every normal application quit, including SIGTERM/SIGINT, uses the same
  // ordered stop.  The controller bounds abort/kill independently of IPC
  // success, so a closed worker channel cannot hang shutdown.
  app.on('before-quit', (event) => {
    if (!host.hasWorker && !host.isReplacing) return
    event.preventDefault()
    requestShutdown('shutdown')
  })
  // Some platform shutdown paths do not deliver `before-quit`; `will-quit`
  // is the last Electron lifecycle hook available for an orderly departure.
  app.on('will-quit', (event) => {
    if (!host.hasWorker && !host.isReplacing) return
    event.preventDefault()
    requestShutdown('will-quit')
  })

  const signal = (name) => {
    log('signal_received', { signal: name })
    requestShutdown(name.toLowerCase())
  }
  process.on('SIGTERM', () => signal('SIGTERM'))
  process.on('SIGINT', () => signal('SIGINT'))

  host.on('state', (state) => {
    hostState = state
  })
  host.on('stop-requested', ({ reason }) => log('stop_requested', { reason }))
  host.on('stop-bound-exceeded', ({ boundMs }) => log('stop_bound_exceeded', { boundMs }))
  host.on('worker-kill-requested', () => log('worker_kill_requested'))
  host.on('spawn', ({ pid }) => log('worker_spawned', { pid }))
  host.on('event', (event) => {
    const safe = sanitizeEvent(event)
    log(safe.type, safe)
  })
  host.on('status', () => {
    // Status replies are consumed by the application API.  A status event
    // from the native supervisor is logged by the `event` listener above;
    // this listener intentionally emits no duplicate line.
  })
  host.on('ended', (ended) => log('client_ended', ended))
  host.on('worker-error', ({ code }) => log('worker_error', { code }))
  host.on('ipc-error', ({ code, command }) => log('ipc_error', { code, command }))
  host.on('reconnect', () => {})
  host.on('exit', (result) => {
    log('worker_exit', { code: result.code, signal: result.signal, ordered: result.ordered })
    // A credentials replacement is the one expected path where the old
    // worker exits while the host remains alive.
    if (hostState === 'replacing') return
    if (shutdownRequested) {
      finishAfterWorker(result.ordered ? 0 : 1)
    } else {
      finishAfterWorker(result.code === 0 ? 0 : 1)
    }
  })

  // A resume can happen during a backoff wait.  `reconnectNow` is harmless in
  // every other client state and is safe when the worker has already exited.
  const reconnect = (reason) => {
    host.reconnectNow(reason)
  }
  if (powerMonitor && typeof powerMonitor.on === 'function') {
    powerMonitor.on('resume', () => reconnect('resume'))
    powerMonitor.on('shutdown', () => requestShutdown('system-shutdown'))
  }

  app.whenReady().then(() => {
    if (shutdownRequested) return
    let options
    try {
      options = readClientOptions()
    } catch {
      log('credentials_unavailable', { code: 'CREDENTIALS_UNAVAILABLE' })
      finishAfterWorker(1)
      return
    }

    // Once start has sent the structured-clone message the host drops its
    // reference.  A real application can call `host.replaceCredentials(next)`
    // from trusted main-process enrolment code; the old worker is stopped in
    // order and the new one starts without exiting Electron.
    if (shutdownRequested) return
    host.start(options).catch((error) => {
      log('worker_error', { code: errorCode(error, 'WORKER_ERROR') })
      if (shutdownRequested) return
      if (host.hasWorker) {
        host.close({ reason: 'startup-failed' }).catch(() => {})
      } else {
        finishAfterWorker(1)
      }
    })
  })

  return host
}

// A first launch with `--quit` must not read credentials or start a worker.
// A second launch is handled by the primary instance's `second-instance`
// event below; the secondary can exit immediately.
const quitRequested = process.argv.includes('--quit')
const gotLock = app.requestSingleInstanceLock()
if (!gotLock) {
  app.quit()
} else if (quitRequested) {
  log('quit_requested')
  app.once('ready', () => app.exit(0))
} else {
  // `second-instance` is registered before the first app is ready so a fast
  // updater relaunch cannot be missed.
  app.on('second-instance', (event, argv) => {
    if (Array.isArray(argv) && argv.includes('--quit')) {
      log('quit_requested')
      app.quit()
    }
  })
  main()
}

// Existing Electron applications can import the controller and use the same
// lifecycle API from their trusted main process.  They should not expose the
// host or `replaceCredentials` to a renderer.
module.exports = {
  ClientHost,
  EmbeddedClientHost,
  createClientHost,
  getActiveClientHost: () => activeHost,
  readClientOptions,
}
