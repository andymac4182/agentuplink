'use strict'
// Run the tunnel client inside a Node or Electron application (task row
// E1-09).  The addon is `client-napi.node` beside this file, or the file
// CLIENT_NAPI_BINARY names (a `cargo build -p client-napi` output, renamed).
//
// In Electron, load this in a utilityProcess, not the main process: the
// client then cannot stall the user interface and a fault in it cannot take
// the application down.  See docs/embedding.md.

const path = require('node:path')

const native = require(process.env.CLIENT_NAPI_BINARY || path.join(__dirname, 'client-napi.node'))

/**
 * Start the supervised client.  It dials the relay itself and keeps the
 * device connected -- reconnecting with backoff as the profile says -- until
 * `stop()` is called or a terminal cause ends it.
 */
function startClient(options, onEvent) {
  return native.startClient(options, (error, json) => {
    if (error || !onEvent) return
    onEvent(JSON.parse(json))
  })
}

module.exports = { startClient }
