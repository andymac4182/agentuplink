'use strict'
// The utility process: the tunnel client, and nothing else.
//
// It talks only to the main process, over `process.parentPort`:
//
//   in   { type: 'start', options }   start the client (once)
//        { type: 'stop' }             stop in order
//        { type: 'abort' }            stop now, abandoning what is in flight
//        { type: 'reconnect-now' }    the network may be back
//   out  { type: 'event', event }     one supervisor event
//        { type: 'ended', ok, code }  how the client ended; then this exits
//        { type: 'failed', message }  a message could not be handled

const { startClient } = require('@agentuplink/client-napi')

const port = process.parentPort
let client = null

function start(options) {
  // `startClient` throws at once, with a `code`, when the options or the
  // profile are refused (INVALID_CONFIG) or the PEM text is not a usable
  // credential (CREDENTIAL_ERROR); the message handler below reports it.
  //
  // The callback gets every supervisor event.  It must not throw; this one
  // only forwards.  The client never waits for it.
  client = startClient(options, (event) => port.postMessage({ type: 'event', event }))

  // `wait()` settles when the client has ended, after its last event:
  //   resolved  `stop()` was called and the stop was in order;
  //   rejected  a terminal cause ended it.  Read `error.code`; do not parse
  //             the message.  The client has already retried everything
  //             that can be retried, so do not restart it in a loop.
  //
  // The explicit `process.exit()` is required: an Electron utility process
  // does not exit by itself when it has nothing left to do.
  client.wait().then(
    () => {
      port.postMessage({ type: 'ended', ok: true })
      process.exit(0)
    },
    (error) => {
      port.postMessage({ type: 'ended', ok: false, code: error.code })
      process.exit(1)
    },
  )
}

port.on('message', ({ data }) => {
  try {
    if (data.type === 'start') {
      // A client is single-use and this process runs one.  A duplicated
      // `start` is ignored rather than allowed to disturb the running one.
      if (!client) start(data.options)
    } else if (data.type === 'stop') {
      // Ordered: the relay is told the device is leaving.  Idempotent.
      // `wait()` above resolves when it is done.
      if (client) client.stop()
      else process.exit(0)
    } else if (data.type === 'abort') {
      // The ordered stop took too long: give up what it was waiting for (a
      // connect attempt in flight, a session's drain).  `wait()` then
      // rejects CANCELLED.  Valid after `stop()`.
      if (client) client.abort()
      else process.exit(0)
    } else if (data.type === 'reconnect-now') {
      // Ends the wait before the next connect attempt; does nothing in any
      // other state.
      if (client) client.reconnectNow()
    }
  } catch (error) {
    port.postMessage({ type: 'failed', code: error.code, message: String(error.message) })
    process.exit(1)
  }
})
