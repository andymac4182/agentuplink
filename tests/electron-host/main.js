'use strict'
// Electron main process for the E1-15 utilityProcess smoke test.  Driven by
// crates/tunnel-test-harness/tests/e1_electron_utility.rs; not an example
// application.  It creates no window, forks one utility process that runs
// the client addon, relays everything that process says over its message
// port as JSON lines on stdout, and quits by itself.  Synthetic credentials
// only.
//
// Environment: USER_DATA_DIR, PROFILE_PATH, DEVICE_CERT_PATH,
// DEVICE_KEY_PATH, SERVER_CA_PATH, HARD_TIMEOUT_MS, DRIVER_PORT.  Nothing in the
// environment says where the addon is: the utility process requires
// `@agentuplink/client-napi`.  START_ON_COMMAND=1 holds the client back
// until a `start` command, for the test of commands that arrive first.
//
// The driver's channel is a loopback TCP connection to DRIVER_PORT, where
// the test listens.  Not stdin: Electron on Windows is a GUI-subsystem
// program, and its main process saw a piped stdin end at once (measured on
// windows-latest: `close` 2 ms after `ready`, before anything was sent).
// The connection carries the commands and is the driver's liveness: the
// operating system closes it when the driver dies, however it dies.
//
// Commands, one per line: `start`, `status`, `stop`, `reconnect-now` (what
// `powerMonitor`'s `resume` does), and `quit`, which is `app.quit()`: what
// the application menu, Cmd-Q or a log-out do.  A connection that ends,
// fails or cannot be made is `stop` first and a kill two seconds later, so
// a vanished driver leaves nothing; the `driver_gone` line says which of
// those it was.  `stop`, `quit` and a lost driver all ask through one
// guard: the utility process is asked to stop once, whichever came first
// and however many follow.
//
// Exit codes: 0 the utility process exited 0 after an ordered stop; 4 it
// exited otherwise; 5 the hard timeout; 6 the driver vanished; 7 another
// instance already runs for this user-data directory; 8 an uncaught
// exception in the main process.

const fs = require('node:fs')
const net = require('node:net')
const path = require('node:path')
const readline = require('node:readline')
const { app, utilityProcess, powerMonitor, BrowserWindow } = require('electron')

const env = (name) => {
  const value = process.env[name]
  if (!value) throw new Error(`${name} is required`)
  return value
}
// Never throws: when the driver has died its end of stdout is closed, and
// a write that threw (or an unhandled `error` on the stream) would stop
// whatever was about to end this process -- measured: the main process
// outlived a killed driver until this was guarded.
process.stdout.on('error', () => {})
process.stderr.on('error', () => {})
const say = (message, written) => {
  try {
    process.stdout.write(`${JSON.stringify({ at: Date.now(), ...message })}\n`, written)
  } catch {
    // Nobody is listening; what matters is that the caller goes on.
    written?.()
  }
}

// An exception nobody caught: Electron's main process would otherwise show
// a modal dialog and stay until someone dismissed it (measured: a main
// process that outlived its killed driver was sitting in that dialog).  A
// headless fixture says it, leaves a file -- stdout may be what failed --
// and ends.  Exit code 8.
process.on('uncaughtException', (error) => {
  const detail = { message: String(error && error.message), code: error && error.code, stack: String(error && error.stack) }
  say({ type: 'main_uncaught', ...detail })
  try {
    fs.appendFileSync(path.join(env('USER_DATA_DIR'), 'main-uncaught.json'), `${JSON.stringify(detail)}\n`)
  } catch {
    // Best effort.
  }
  app.exit(8)
})

// How long an ordered stop may take once the application is quitting; after
// it the utility process is killed.  The client's own drain is bounded too
// (the profile's rotation handshake timeout plus overlap, 40 s by default);
// an application chooses how much of that it is willing to wait at quit.
const QUIT_STOP_BOUND_MS = 5000

// Nothing of this run lands in the user's own Electron profile, and no Dock
// icon or menu bar is shown.
app.setPath('userData', env('USER_DATA_DIR'))

// One instance per device identity.  A second instance would start a second
// client for the same device, and the relay refuses that one `OWNER_BUSY`,
// which is terminal for it.  The lock is per user-data directory, so it is
// taken after `setPath` above.
if (!app.requestSingleInstanceLock()) {
  say({ type: 'second_instance_refused' })
  app.exit(7)
} else {
  main()
}

function main() {
  app.disableHardwareAcceleration()
  if (app.dock) app.dock.hide()
  if (process.platform === 'darwin') app.setActivationPolicy('prohibited')
  // With no window, Electron would otherwise quit when "all" windows closed.
  app.on('window-all-closed', () => {})

  let child = null
  let childExited = false
  let stopRequested = false
  const finish = (code) => {
    say({ type: 'main_exit', code, windows: BrowserWindow.getAllWindows().length })
    app.exit(code)
  }

  const hardTimeout = setTimeout(() => {
    say({ type: 'hard_timeout' })
    if (child) child.kill()
    finish(5)
  }, Number(env('HARD_TIMEOUT_MS')))

  // Ask the client to stop in order, once: every path that stops it -- the
  // `stop` command, a quit, a vanished driver -- comes through here, so the
  // utility process is asked once however many of them happen.  (The
  // addon's `stop()` is idempotent as well; an application should not need
  // that to be true.)  The utility process answers by exiting after
  // `wait()` settles; `finish` runs then.
  const stopInOrder = () => {
    if (stopRequested || !child || childExited) return
    stopRequested = true
    say({ type: 'stop_requested' })
    child.postMessage({ type: 'stop' })
  }
  // Bound the stop, once: the first bound asked for is the one that holds.
  let stopBound = null
  const boundStop = (boundMs) => {
    if (stopBound !== null) return
    stopBound = setTimeout(() => {
      if (childExited) return
      say({ type: 'stop_bound_exceeded', boundMs })
      child.kill()
    }, boundMs)
  }

  // Quitting (the menu, Cmd-Q, a log-out) would otherwise end the utility
  // process with the application, with no ordered stop: the relay would see
  // the device vanish instead of leave.  Hold the quit, stop the client,
  // and let the utility process's exit finish it.
  app.on('before-quit', (event) => {
    if (!child || childExited) return
    event.preventDefault()
    say({ type: 'quit_held_for_stop' })
    stopInOrder()
    boundStop(QUIT_STOP_BOUND_MS)
  })

  app.whenReady().then(() => {
    say({
      type: 'main_ready',
      pid: process.pid,
      electron: process.versions.electron,
      node: process.versions.node,
      processType: process.type,
      // What tells a packaged application from one run from a directory.
      packaged: app.isPackaged,
      defaultApp: process.defaultApp === true,
      appPath: app.getAppPath(),
    })
    child = utilityProcess.fork(path.join(__dirname, 'utility.js'), [], {
      serviceName: 'agentuplink client smoke',
      stdio: 'pipe',
    })
    for (const stream of ['stdout', 'stderr']) {
      readline
        .createInterface({ input: child[stream] })
        .on('line', (line) => say({ type: 'utility_output', stream, line }))
    }
    // The main process holds the credentials (from the operating system's
    // store in a real application) and hands them over the message port.
    const start = () =>
      child.postMessage({
        type: 'start',
        options: {
          profileToml: fs.readFileSync(env('PROFILE_PATH'), 'utf8'),
          certificatePem: fs.readFileSync(env('DEVICE_CERT_PATH'), 'utf8'),
          privateKeyPem: fs.readFileSync(env('DEVICE_KEY_PATH'), 'utf8'),
          serverCaPem: fs.readFileSync(env('SERVER_CA_PATH'), 'utf8'),
        },
      })
    child.on('spawn', () => {
      say({ type: 'utility_spawned', pid: child.pid })
      if (process.env.START_ON_COMMAND !== '1') start()
    })
    // Everything the utility process sends arrives here, over its message
    // port, and nowhere else.
    child.on('message', (message) => {
      const terminal = message.type === 'ended' || message.type === 'failed'
      // Confirm receipt after forwarding the result, so the worker's exit
      // cannot take the main process down with the line still buffered.
      say({ type: 'utility_message', message }, terminal ? () => {
        if (!childExited) child.postMessage({ type: 'terminal-received' })
      } : undefined)
    })
    child.on('error', (type, location) => say({ type: 'utility_error', error: type, location }))
    // The client's wait to reconnect is timed by a clock that, on macOS,
    // does not advance while the machine sleeps: after a wake most of a
    // long wait would still be ahead.  Tell it the network may be back.  It
    // does nothing unless the client is in that wait.  (A renderer's
    // `online` event, forwarded over IPC, is the other moment to do this.)
    const reconnectNow = (reason) => {
      if (!child || childExited || stopRequested) return
      child.postMessage({ type: 'reconnect-now', reason })
    }
    powerMonitor.on('resume', () => reconnectNow('resume'))
    child.on('exit', (code) => {
      childExited = true
      clearTimeout(hardTimeout)
      if (stopBound !== null) clearTimeout(stopBound)
      say({ type: 'utility_exit', code })
      finish(code === 0 ? 0 : 4)
    })

    // The driver: commands in, and its liveness.  Whatever ends the
    // connection is said once, with the event and the error that did it.
    let driverGone = false
    const driverLost = (reason, error) => {
      if (driverGone) return
      driverGone = true
      say({
        type: 'driver_gone',
        reason,
        code: error ? (error.code ?? null) : null,
        message: error ? String(error.message) : null,
        connected: driverConnected,
        bytesRead: driver.bytesRead,
      })
      stopInOrder()
      setTimeout(() => {
        if (!childExited) child.kill()
        finish(6)
      }, 2000)
    }
    let driverConnected = false
    const driver = net.connect({ host: '127.0.0.1', port: Number(env('DRIVER_PORT')) })
    driver.on('connect', () => {
      driverConnected = true
      say({ type: 'driver_connected' })
    })
    // `error` comes before its `close`; `end` is the driver's own close.
    driver.on('error', (error) => driverLost('error', error))
    driver.on('end', () => driverLost('end', null))
    driver.on('close', (hadError) => driverLost(hadError ? 'close_after_error' : 'close', null))
    const commands = readline.createInterface({ input: driver })
    // readline passes its input's `error` on to itself; unheard there it is
    // an uncaught exception (measured: `read ECONNRESET` when the driver was
    // killed, which the listener on the socket alone did not stop).
    commands.on('error', (error) => driverLost('error', error))
    commands.on('line', (line) => {
      const command = line.trim()
      if (command === 'start') start()
      else if (command === 'status') child.postMessage({ type: command })
      else if (command === 'stop') stopInOrder()
      else if (command === 'reconnect-now') reconnectNow('command')
      else if (command === 'quit') app.quit()
    })
  })
}
