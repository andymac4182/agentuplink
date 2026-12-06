'use strict'
// Run the tunnel client inside a Node or Electron application (task row
// E1-09).  The addon is `client-napi.node` beside this file (a
// `cargo build -p client-napi` output, renamed) and nothing else: no
// environment variable or option names another library, so whatever can set
// a packaged application's environment cannot make it load one.
//
// In Electron, load this in a utilityProcess, not the main process: the
// client then cannot stall the user interface and a fault in it cannot take
// the application down.  See docs/embedding.md.

const path = require('node:path')

const native = require(path.join(__dirname, 'client-napi.node'))

/**
 * Report an error from the host's `onEvent` without letting it escape.  An
 * exception thrown into the native callback would be an uncaught exception
 * of the whole process, ending the client with no ordered stop; so it is
 * caught and emitted as a process warning (`process.on('warning', ...)`)
 * named `ClientEventHandlerWarning`, code `CLIENT_EVENT_HANDLER_THREW`, with
 * the thrown value as its `cause`.  The client keeps running.
 */
function reportHandlerError(thrown) {
  const detail = thrown instanceof Error ? thrown.message : String(thrown)
  const warning = new Error(`the onEvent callback threw; the client keeps running: ${detail}`)
  warning.name = 'ClientEventHandlerWarning'
  warning.code = 'CLIENT_EVENT_HANDLER_THREW'
  warning.cause = thrown
  process.emitWarning(warning)
}

/**
 * A running supervised client.  A thin wrapper over the native object: it
 * turns the terminal cause `wait()` reports into a rejection with a `code`.
 */
class Client {
  #native

  constructor(native) {
    this.#native = native
  }

  /** Ask the client to stop in order.  A second call abandons the drain. */
  stop() {
    this.#native.stop()
  }

  /**
   * Resolves when the client has stopped because `stop()` was called, in
   * whatever phase that was.  Rejects when a terminal cause ended it, with an
   * Error whose `code` is the cause code (`CREDENTIAL_ERROR`, `OWNER_BUSY`,
   * `TRANSPORT_ERROR`, ...) and whose message is `CODE: message`.
   */
  async wait() {
    const failure = await this.#native.wait()
    if (failure) {
      const error = new Error(`${failure.code}: ${failure.message}`)
      error.code = failure.code
      throw error
    }
  }

  /** The supervisor status snapshot as JSON, or null before it exists. */
  status() {
    return this.#native.status()
  }
}

/**
 * Start the supervised client.  It dials the relay itself and keeps the
 * device connected -- reconnecting with backoff as the profile says -- until
 * `stop()` is called or a terminal cause ends it.  Throws, with the cause
 * code as `code`, when the options are refused.
 */
function startClient(options, onEvent) {
  const native_client = native.startClient(options, (error, json) => {
    if (error || !onEvent) return
    try {
      const returned = onEvent(JSON.parse(json))
      // An `async` callback: its rejection would otherwise be unhandled.
      if (returned && typeof returned.then === 'function') {
        returned.then(undefined, reportHandlerError)
      }
    } catch (thrown) {
      reportHandlerError(thrown)
    }
  })
  return new Client(native_client)
}

module.exports = {
  startClient,
  // The most events held in native memory for a JavaScript thread that is
  // not taking them; see `startClient` in index.d.ts.
  EVENT_QUEUE_CAPACITY: native.EVENT_QUEUE_CAPACITY,
}
