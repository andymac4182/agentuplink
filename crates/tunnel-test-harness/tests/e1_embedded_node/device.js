'use strict'
// A headless device for the E1-10 harness: the client addon, as an Electron
// utility process would run it.  It holds the device credentials in memory,
// prints every supervisor event as one JSON line, and stops in order on
// SIGTERM.  Synthetic credentials only.
//
// The harness copies this file beside a `node_modules` directory holding
// the assembled `@agentuplink/client-napi` package, so the addon is loaded
// by name, as an application loads it.
//
// Environment: PROFILE_PATH, DEVICE_CERT_PATH, DEVICE_KEY_PATH,
// SERVER_CA_PATH.

const fs = require('node:fs')

const env = (name) => {
  const value = process.env[name]
  if (!value) throw new Error(`${name} is required`)
  return value
}

const { startClient } = require('@agentuplink/client-napi')

const client = startClient(
  {
    profileToml: fs.readFileSync(env('PROFILE_PATH'), 'utf8'),
    certificatePem: fs.readFileSync(env('DEVICE_CERT_PATH'), 'utf8'),
    privateKeyPem: fs.readFileSync(env('DEVICE_KEY_PATH'), 'utf8'),
    serverCaPem: fs.readFileSync(env('SERVER_CA_PATH'), 'utf8'),
  },
  (event) => console.log(JSON.stringify({ at: Date.now(), ...event })),
)

// E1-29: this process's own scheduling stalls, as events, so a failure under
// CPU pressure shows whether the device was starved.  A one-second timer
// that fires half a second late or more is reported; nothing otherwise.
let lastTick = Date.now()
setInterval(() => {
  const now = Date.now()
  const late = now - lastTick - 1_000
  lastTick = now
  if (late >= 500) console.log(JSON.stringify({ at: now, type: 'event_loop_late', ms: late }))
}, 1_000).unref()

process.on('SIGTERM', () => client.stop())
process.on('SIGINT', () => client.stop())

client.wait().then(
  () => {
    console.log(JSON.stringify({ at: Date.now(), type: 'exit', ok: true }))
    process.exit(0)
  },
  (error) => {
    console.log(JSON.stringify({ at: Date.now(), type: 'exit', ok: false, message: String(error.message) }))
    process.exit(3)
  },
)
