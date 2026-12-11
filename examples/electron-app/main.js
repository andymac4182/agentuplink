'use strict'
// Electron main process of an application that keeps a device connected to
// the agentuplink relay.
//
// The tunnel client does not run here.  It runs in a utility process
// (tunnel-worker.js): it then cannot stall the UI, and a fault in native
// code cannot take the application down.  This file owns everything around
// it: one instance per device, the device's credentials, and getting the
// client stopped in order before the application quits.
//
// The sample opens no window, so it also runs on a machine with no display
// session to speak of; `createWindow` marks where yours goes.
//
// Configuration (see README.md):
//   AGENTUPLINK_CONFIG_DIR  the directory holding client.toml and the three
//                           PEM files (default: Electron's userData directory)

const fs = require('node:fs')
const path = require('node:path')
const { app, utilityProcess, powerMonitor } = require('electron')

// How long an ordered stop may hold up a quit before the worker is killed.
// The client's own drain is bounded as well (40 s by default); this is how
// much of it you are willing to make the user wait for.
const QUIT_STOP_BOUND_MS = 5000

// One line per event on stdout.  Events carry identifiers, phases, counters
// and codes only: never payloads or credentials, so they are safe to log.
const log = (type, fields = {}) => {
  try {
    console.log(JSON.stringify({ at: new Date().toISOString(), type, ...fields }))
  } catch {
    // A closed stdout must not become an exception in the main process.
  }
}
process.stdout.on('error', () => {})
process.stderr.on('error', () => {})

// An uncaught exception in the main process otherwise opens a modal dialog
// and the application sits behind it.  Decide what yours does; a background
// agent logs and exits so that whatever supervises it can restart it.
process.on('uncaughtException', (error) => {
  log('main_uncaught', { message: String(error && error.message) })
  app.exit(1)
})

// ---------------------------------------------------------------------------
// One instance per device identity.
//
// A second instance would start a second client with the same device
// certificate.  The relay lets one client own a device, so the newcomer is
// refused `OWNER_BUSY` (and gives up after 60 s).  The lock is per userData
// directory.  Take it before anything else.
// ---------------------------------------------------------------------------
if (!app.requestSingleInstanceLock()) {
  // The first instance is told through its `second-instance` event below.
  app.quit()
} else {
  main()
}

// ---------------------------------------------------------------------------
// The device's credentials.
//
// The sample reads three PEM files.  In a real application the private key
// does not belong in a plain file: keep it in the operating system's
// credential store and read it here, in the main process, for example
//
//   const { safeStorage } = require('electron')          // after app `ready`
//   const privateKeyPem = safeStorage.decryptString(fs.readFileSync(sealedKeyPath))
//
// (written once, at enrolment, with `safeStorage.encryptString`), or a
// keychain module of your choice.  The client takes the PEM text itself and
// never reads the credential paths named in the profile, so nothing has to
// be written back to disk.
// ---------------------------------------------------------------------------
function readClientOptions() {
  const directory = process.env.AGENTUPLINK_CONFIG_DIR || app.getPath('userData')
  const read = (name) => fs.readFileSync(path.join(directory, name), 'utf8')
  return {
    // Which relay, which device, what it exports: client.example.toml.
    profileToml: read('client.toml'),
    // The device's certificate chain and its private key.
    certificatePem: read('device-cert.pem'),
    privateKeyPem: read('device-key.pem'),
    // The CA the relay's public TLS certificate chains to.  The client
    // trusts this and nothing else: not the system's root store.
    serverCaPem: read('relay-ca.pem'),
  }
}

function main() {
  // No window, so no Dock icon.  Remove this when you add one.
  if (app.dock) app.dock.hide()
  // Without a window Electron would quit as soon as "all windows are
  // closed"; a background agent keeps running.
  app.on('window-all-closed', () => {})

  let worker = null
  let workerExited = false
  let stopRequested = false
  let stopTimer = null

  // Every path that stops the client comes through here, so the worker is
  // asked exactly once however many things ask (a quit, a second quit, a
  // log-out).  A client is single-use; there is nothing to stop twice.
  const stopInOrder = () => {
    if (stopRequested || !worker || workerExited) return
    stopRequested = true
    log('stop_requested')
    worker.postMessage({ type: 'stop' })
    // The bound: if the ordered stop has not finished, tell the client to
    // abandon it, and a second later end the worker whatever it is doing.
    // The relay then sees the device vanish and frees it when its lease
    // runs out (about 30 s) instead of at once.
    stopTimer = setTimeout(() => {
      log('stop_bound_exceeded', { boundMs: QUIT_STOP_BOUND_MS })
      worker.postMessage({ type: 'abort' })
      stopTimer = setTimeout(() => worker.kill(), 1000)
    }, QUIT_STOP_BOUND_MS)
  }

  // Quitting (the menu, Cmd-Q, a log-out, an updater) ends the utility
  // process with the application, with no ordered stop: the relay would see
  // the device disappear rather than leave.  So hold the quit, stop the
  // client, and quit for real when the worker has exited.
  app.on('before-quit', (event) => {
    if (!worker || workerExited) return
    event.preventDefault()
    stopInOrder()
  })

  // Another launch of the application.  Usually you would focus your window
  // here.  `--quit` asks the running instance to leave in order, which is
  // what an updater or an uninstaller wants, and it works on every platform
  // (Windows has no SIGTERM to send).
  app.on('second-instance', (event, argv) => {
    if (argv.includes('--quit')) {
      log('quit_requested')
      app.quit()
    }
  })

  app.whenReady().then(() => {
    let options
    try {
      options = readClientOptions()
    } catch (error) {
      // Not enrolled yet, or the files are unreadable: nothing to connect.
      log('credentials_unavailable', { code: error.code })
      app.exit(1)
      return
    }

    worker = utilityProcess.fork(path.join(__dirname, 'tunnel-worker.js'), [], {
      serviceName: 'agentuplink tunnel',
    })
    // The credentials go over the message port, in memory: not through the
    // environment or the command line, where other processes can read them.
    worker.once('spawn', () => {
      worker.postMessage({ type: 'start', options })
      // Drop this process's copy of the key; the worker holds the only one.
      options = null
    })

    worker.on('message', (message) => {
      // `event` is one supervisor event: ready, status, disconnected,
      // backoff, reconnecting, reconnected, stopped.  This is where a real
      // application updates its tray icon or tells its renderer.
      if (message.type === 'event') log(message.event.type, message.event)
      // `ended` says how the client ended; `code` is set when it was not an
      // ordered stop.  CREDENTIAL_ERROR means re-enrol, not retry.
      else if (message.type === 'ended') log('client_ended', { ok: message.ok, code: message.code })
      else log(`worker_${message.type}`, { code: message.code, message: message.message })
    })

    // The wait before a reconnect is timed by a clock that, on macOS, does
    // not advance while the machine sleeps: after a wake most of a long wait
    // would still be ahead.  Tell the client the network may be back.  It
    // does nothing unless the client is in that wait.  A renderer's `online`
    // event, forwarded over IPC, is the other moment to do this.
    powerMonitor.on('resume', () => {
      if (worker && !workerExited && !stopRequested) worker.postMessage({ type: 'reconnect-now' })
    })

    worker.on('exit', (code) => {
      workerExited = true
      if (stopTimer) clearTimeout(stopTimer)
      log('worker_exit', { code })
      // The worker exits 0 only after an ordered stop.  Anything else is a
      // terminal cause (see `client_ended`) or a crash: a real application
      // would show it and offer to re-enrol or retry; the sample exits.
      app.exit(stopRequested && code === 0 ? 0 : 1)
    })

    // createWindow()   <- your BrowserWindow, if the application has one.
  })
}
