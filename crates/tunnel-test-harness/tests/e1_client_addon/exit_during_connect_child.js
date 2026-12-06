'use strict'
// The child of exit_during_connect.js: start the client, let its first
// connect attempt get under way, and call `process.exit()` with no stop.

const { options, profileDialling } = require('./scenario')
const { startClient } = require('@agentuplink/client-napi')

const dial = process.env.DIAL
const client = startClient(dial ? options({ profileToml: profileDialling(dial) }) : options(), () => {})
setTimeout(() => {
  const state = JSON.parse(client.status()).state
  console.log(`state ${state}`)
  console.log(`exiting at ${Date.now()}`)
  process.exit(0)
}, 400)
