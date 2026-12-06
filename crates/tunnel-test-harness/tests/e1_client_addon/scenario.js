'use strict'
// Shared by the scenarios of e1_client_addon.rs.  Synthetic credentials only.

const assert = require('node:assert')
const fs = require('node:fs')

const env = (name) => {
  const value = process.env[name]
  if (!value) throw new Error(`${name} is required`)
  return value
}

/** The options every scenario starts the client with. */
const options = (extra = {}) => ({
  profileToml: fs.readFileSync(env('PROFILE_PATH'), 'utf8'),
  certificatePem: fs.readFileSync(env('DEVICE_CERT_PATH'), 'utf8'),
  privateKeyPem: fs.readFileSync(env('DEVICE_KEY_PATH'), 'utf8'),
  serverCaPem: fs.readFileSync(env('SERVER_CA_PATH'), 'utf8'),
  ...extra,
})

/** The scenario's profile with its `[reconnect]` delays replaced. */
const profileWithDelays = (initialMs, maxMs) =>
  fs
    .readFileSync(env('PROFILE_PATH'), 'utf8')
    .replace(/initial_delay_ms = \d+/, `initial_delay_ms = ${initialMs}`)
    .replace(/max_delay_ms = \d+/, `max_delay_ms = ${maxMs}`)

/** The scenario's profile dialling `authority` (host:port) instead. */
const profileDialling = (authority) =>
  fs.readFileSync(env('PROFILE_PATH'), 'utf8').replace(/wss:\/\/localhost:\d+\//, `wss://${authority}/`)

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

/** Resolve when `accept()` is truthy; fail the scenario after `ms`. */
const until = async (label, accept, ms = 20000) => {
  const deadline = Date.now() + ms
  for (;;) {
    const value = accept()
    if (value) return value
    if (Date.now() > deadline) throw new Error(`${label}: not within ${ms} ms`)
    await sleep(10)
  }
}

/** Run a scenario: `ok` as the last line and exit 0, or the failure and 1. */
const run = (body) => {
  body().then(
    () => {
      console.log('ok')
      process.exit(0)
    },
    (error) => {
      console.error(error && error.stack ? error.stack : error)
      process.exit(1)
    },
  )
}

module.exports = { assert, options, profileWithDelays, profileDialling, sleep, until, run }
