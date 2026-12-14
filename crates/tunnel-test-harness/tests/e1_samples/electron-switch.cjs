'use strict'

// Test-only launcher for the packaged Electron sample.  It requires the real
// installed main.js and adds one private Unix-domain command socket so the
// harness can exercise the trusted-main-process replaceCredentials() API.  No
// credential, error message or request payload is logged or returned.

const fs = require('node:fs')
const net = require('node:net')

const sampleMain = process.env.E1_ELECTRON_SWITCH_MAIN
const socketPath = process.env.E1_ELECTRON_SWITCH_SOCKET
const quitLaunch = process.argv.includes('--quit')
const REPLACE_BOUND_MS = 30_000
const MAX_COMMAND_BYTES = 2 * 1024 * 1024

const safeCode = (value, fallback = 'REPLACE_FAILED') => (
  typeof value === 'string' && /^[A-Z0-9_.:-]{1,64}$/u.test(value) ? value : fallback
)

const safeString = (value) => (
  typeof value === 'string' && value.length > 0 && value.length <= 160
    && /^[A-Za-z0-9._:/+-]+$/u.test(value)
    ? value
    : undefined
)

const safeReady = (event) => {
  const ready = { type: 'ready' }
  const sessionId = safeString(event && event.sessionId)
  if (sessionId !== undefined) ready.sessionId = sessionId
  for (const field of ['epoch', 'generation']) {
    const value = event && event[field]
    if (Number.isInteger(value) && value >= 0) ready[field] = value
  }
  if (typeof event?.failurePolicy === 'string' && /^[A-Za-z0-9._:-]{1,64}$/u.test(event.failurePolicy)) {
    ready.failurePolicy = event.failurePolicy
  }
  return ready
}

const failure = (code) => ({ ok: false, code: safeCode(code) })

const sleep = (milliseconds) => new Promise((resolve) => setTimeout(resolve, milliseconds))

async function waitFor(predicate) {
  const deadline = Date.now() + REPLACE_BOUND_MS
  while (!predicate()) {
    if (Date.now() >= deadline) throw new Error('REPLACE_TIMEOUT')
    await sleep(10)
  }
}

function validateOptions(options) {
  if (!options || typeof options !== 'object' || Array.isArray(options)) return false
  for (const field of ['profileToml', 'certificatePem', 'privateKeyPem', 'serverCaPem']) {
    if (typeof options[field] !== 'string' || options[field].length === 0 || options[field].length > MAX_COMMAND_BYTES) return false
  }
  return true
}

function startTriggerServer(host) {
  const server = net.createServer({ allowHalfOpen: true }, (socket) => {
    let bytes = 0
    let input = ''
    let answered = false
    let processing = false
    socket.setEncoding('utf8')
    const answer = (value) => {
      if (answered) return
      answered = true
      socket.end(`${JSON.stringify(value)}\n`)
    }
    socket.on('data', (chunk) => {
      if (answered || processing) return
      bytes += Buffer.byteLength(chunk)
      if (bytes > MAX_COMMAND_BYTES) {
        answer(failure('REQUEST_TOO_LARGE'))
        return
      }
      input += chunk
      const newline = input.indexOf('\n')
      if (newline < 0) return
      let request
      try {
        request = JSON.parse(input.slice(0, newline))
      } catch {
        answer(failure('INVALID_REQUEST'))
        return
      }
      processing = true
      void handleRequest(host, request).then(answer, () => answer(failure('REPLACE_FAILED')))
    })
    socket.on('end', () => { if (!processing && !answered) socket.destroy() })
    socket.on('error', () => {})
  })
  server.on('error', error => stopLauncher('bind', error))
  server.listen(socketPath, () => {
    try {
      fs.chmodSync(socketPath, 0o600)
    } catch (error) {
      stopLauncher('permissions', error)
    }
  })
  return server
}

let currentGeneration = 0
let lastReady = null
let replacementBusy = false

async function handleRequest(host, request) {
  if (!request || request.type !== 'replace' || !validateOptions(request.options)) {
    return failure('INVALID_REQUEST')
  }
  if (host.isReplacing || host.state !== 'running') return failure('HOST_NOT_RUNNING')
  if (replacementBusy) return failure('REPLACE_IN_PROGRESS')
  const oldGeneration = currentGeneration
  const oldSession = lastReady?.sessionId
  if (!Number.isInteger(oldGeneration) || oldGeneration < 1) return failure('WORKER_NOT_READY')
  replacementBusy = true

  let oldExit = null
  let newGeneration = null
  let freshReady = null
  let newFailure = null
  const onSpawn = (event) => {
    if (Number.isInteger(event?.generation) && event.generation > oldGeneration) {
      newGeneration = event.generation
    }
  }
  const onExit = (event) => {
    if (event?.generation === oldGeneration) oldExit = event
    else if (newGeneration !== null && event?.generation === newGeneration && !freshReady) {
      newFailure = 'WORKER_EXITED'
    }
  }
  const onEvent = (event) => {
    // The previous ingress has a warm local route. A retry after its cache
    // TTL must not hide a missed handshake on the new owner's data ticket.
    if (newGeneration === null || freshReady) return
    if (event?.type === 'disconnected' && event.code === 'DEADLINE_EXCEEDED') {
      newFailure = 'HANDOFF_DEADLINE_EXCEEDED'
    }
    if (event?.type === 'ready') freshReady = safeReady(event)
  }
  const onWorkerError = (event) => {
    if (newGeneration !== null && !freshReady) newFailure = safeCode(event?.code, 'WORKER_ERROR')
  }
  host.on('spawn', onSpawn)
  host.on('exit', onExit)
  host.on('event', onEvent)
  host.on('worker-error', onWorkerError)
  try {
    try {
      await host.replaceCredentials(request.options)
    } catch (error) {
      return failure(error && error.code)
    }
    await waitFor(() => oldExit !== null || newFailure !== null)
    if (newFailure !== null) return failure(newFailure)
    await waitFor(() => newFailure !== null || (newGeneration !== null && freshReady !== null))
    if (newFailure !== null) return failure(newFailure)
    if (oldExit === null || oldExit.code !== 0 || oldExit.ordered !== true) {
      return failure('WORKER_REPLACEMENT_UNORDERED')
    }
    if (newGeneration <= oldGeneration) return failure('WORKER_GENERATION_NOT_MONOTONIC')
    if (!freshReady.sessionId || freshReady.sessionId === oldSession) {
      return failure('SESSION_NOT_REPLACED')
    }
    return {
      ok: true,
      oldWorker: {
        code: oldExit.code,
        ordered: true,
        generation: oldGeneration,
      },
      newWorkerGeneration: newGeneration,
      ready: freshReady,
    }
  } catch (error) {
    return failure(error && error.message)
  } finally {
    replacementBusy = false
    host.off('spawn', onSpawn)
    host.off('exit', onExit)
    host.off('event', onEvent)
    host.off('worker-error', onWorkerError)
  }
}

function stopLauncher(stage, error) {
  fs.writeSync(2, `launcher ` + stage + ' ' + safeCode(error?.code, 'FAILED') + '\n')
  process.exit(1)
}

if (typeof sampleMain !== 'string' || sampleMain.length === 0) process.exit(1)
if (!quitLaunch && (typeof socketPath !== 'string' || socketPath.length === 0)) process.exit(1)
if (!quitLaunch) {
  try {
    fs.rmSync(socketPath, { force: true })
  } catch (error) {
    stopLauncher('unlink', error)
  }
}

let sample
try {
  // The module path is the installed sample, not this launcher.  Its own
  // __dirname therefore still resolves client-host.js and tunnel-worker.js.
  sample = require(sampleMain)
} catch (error) {
  const source = error?.stack?.split('\n').slice(1).map(line => line.match(/([\w-]+\.js:\d+:\d+)/)?.[1]).find(Boolean)
  stopLauncher('load ' + (source || 'unknown'), error)
}

const host = sample && typeof sample.getActiveClientHost === 'function'
  ? sample.getActiveClientHost()
  : null
if (quitLaunch) return
if (!host) stopLauncher('primary')
host.on('spawn', (event) => {
  if (Number.isInteger(event?.generation)) currentGeneration = event.generation
})
host.on('event', (event) => {
  if (event?.type === 'ready') lastReady = safeReady(event)
})

let triggerServer = null
if (!quitLaunch) triggerServer = startTriggerServer(host)

const cleanup = () => {
  if (triggerServer) {
    try { triggerServer.close() } catch {}
    try { fs.rmSync(socketPath, { force: true }) } catch {}
  }
}
process.once('exit', cleanup)
