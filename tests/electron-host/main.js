'use strict'
// Electron main process for the E1-15 utilityProcess smoke test.  Driven by
// crates/tunnel-test-harness/tests/e1_electron_utility.rs; not an example
// application.  It creates no window, forks one utility process that runs
// the client addon, relays everything that process says over its message
// port as JSON lines on stdout, and quits by itself.  Synthetic credentials
// only.
//
// Environment: USER_DATA_DIR, PROFILE_PATH, DEVICE_CERT_PATH,
// DEVICE_KEY_PATH, SERVER_CA_PATH, HARD_TIMEOUT_MS.  Nothing in the
// environment says where the addon is: the utility process requires
// `@agentuplink/client-napi`.
//
// Commands, one per line on stdin: `status`, `stop`.  End of input is `stop`
// first and a kill two seconds later, so a vanished driver leaves nothing.
//
// Exit codes: 0 the utility process exited 0 after an ordered stop; 4 it
// exited otherwise; 5 the hard timeout; 6 the driver vanished.

const fs = require('node:fs')
const path = require('node:path')
const readline = require('node:readline')
const { app, utilityProcess, BrowserWindow } = require('electron')

const env = (name) => {
  const value = process.env[name]
  if (!value) throw new Error(`${name} is required`)
  return value
}
const say = (message) => process.stdout.write(`${JSON.stringify({ at: Date.now(), ...message })}\n`)

// Nothing of this run lands in the user's own Electron profile, and no Dock
// icon or menu bar is shown.
app.setPath('userData', env('USER_DATA_DIR'))
app.disableHardwareAcceleration()
if (app.dock) app.dock.hide()
if (process.platform === 'darwin') app.setActivationPolicy('prohibited')
// With no window, Electron would otherwise quit when "all" windows closed.
app.on('window-all-closed', () => {})

let child = null
const finish = (code) => {
  say({ type: 'main_exit', code, windows: BrowserWindow.getAllWindows().length })
  app.exit(code)
}

const hardTimeout = setTimeout(() => {
  say({ type: 'hard_timeout' })
  if (child) child.kill()
  finish(5)
}, Number(env('HARD_TIMEOUT_MS')))

app.whenReady().then(() => {
  say({
    type: 'main_ready',
    pid: process.pid,
    electron: process.versions.electron,
    node: process.versions.node,
    processType: process.type,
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
  child.on('spawn', () => {
    say({ type: 'utility_spawned', pid: child.pid })
    // The main process holds the credentials (from the operating system's
    // store in a real application) and hands them over the message port.
    child.postMessage({
      type: 'start',
      options: {
        profileToml: fs.readFileSync(env('PROFILE_PATH'), 'utf8'),
        certificatePem: fs.readFileSync(env('DEVICE_CERT_PATH'), 'utf8'),
        privateKeyPem: fs.readFileSync(env('DEVICE_KEY_PATH'), 'utf8'),
        serverCaPem: fs.readFileSync(env('SERVER_CA_PATH'), 'utf8'),
      },
    })
  })
  // Everything the utility process sends arrives here, over its message
  // port, and nowhere else.
  child.on('message', (message) => say({ type: 'utility_message', message }))
  child.on('error', (type, location) => say({ type: 'utility_error', error: type, location }))
  child.on('exit', (code) => {
    clearTimeout(hardTimeout)
    say({ type: 'utility_exit', code })
    finish(code === 0 ? 0 : 4)
  })

  readline
    .createInterface({ input: process.stdin })
    .on('line', (line) => {
      const command = line.trim()
      if (command === 'status' || command === 'stop') child.postMessage({ type: command })
    })
    .on('close', () => {
      say({ type: 'driver_gone' })
      child.postMessage({ type: 'stop' })
      setTimeout(() => {
        child.kill()
        finish(6)
      }, 2000)
    })
})
