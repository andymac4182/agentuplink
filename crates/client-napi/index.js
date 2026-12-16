'use strict'
// Run the tunnel client inside a Node or Electron application (task row
// E1-09).  The addon is a library inside this package and nothing else
// (`loadNative` below): no environment variable or option names another
// library, so whatever can set a packaged application's environment cannot
// make it load one.
//
// In Electron, load this in a utilityProcess, not the main process: the
// client then cannot stall the user interface and a fault in it cannot take
// the application down.  See docs/embedding.md.

const path = require('node:path')

// The platforms a published package carries a prebuilt library for, as
// `${process.platform}-${process.arch}`.  Linux means glibc 2.28 or later.
const SUPPORTED = ['darwin-arm64', 'darwin-x64', 'linux-arm64', 'linux-x64', 'win32-x64']
const MIN_GLIBC = [2, 28]

function loadError(code, message) {
  const error = new Error(message)
  error.code = code
  return error
}

/** The module at `file`, or undefined when there is no such file. */
function requireIfPresent(file) {
  try {
    return require(file)
  } catch (error) {
    // Only absence falls through.  A library that is there and does not
    // load (a wrong architecture, a missing system library) is that error.
    if (error && error.code === 'MODULE_NOT_FOUND') return undefined
    throw error
  }
}

/** Why this Linux cannot load the prebuilt library, or null if it can. */
function glibcFault() {
  let version
  try {
    version = process.report.getReport().header.glibcVersionRuntime
  } catch {
    version = undefined
  }
  if (typeof version !== 'string') return 'this system does not use glibc (musl, as on Alpine, is not supported)'
  const [major, minor] = version.split('.').map(Number)
  if (major > MIN_GLIBC[0] || (major === MIN_GLIBC[0] && minor >= MIN_GLIBC[1])) return null
  return `this system has glibc ${version}`
}

/**
 * Load the native library.  The candidates are two fixed paths inside this
 * package and nothing else: no environment variable, option, package name or
 * search path takes part.
 *
 * 1. `client-napi.node` beside this file: a local `cargo build -p client-napi`
 *    output, renamed.  A published package never contains it.
 * 2. `prebuilds/<platform>-<arch>/client-napi.node`: what a published package
 *    carries, for the platforms in `SUPPORTED`.
 *
 * Throws `UNSUPPORTED_PLATFORM` when there is no library for this platform,
 * and `ADDON_VERSION_MISMATCH` when the library found was built as another
 * version than this package's.
 */
function loadNative() {
  const { version } = require(path.join(__dirname, 'package.json'))
  let native = requireIfPresent(path.join(__dirname, 'client-napi.node'))
  if (native === undefined) {
    const target = `${process.platform}-${process.arch}`
    const supported = `supported: ${SUPPORTED.join(', ')} (Linux: glibc ${MIN_GLIBC.join('.')} or later)`
    if (!SUPPORTED.includes(target)) {
      throw loadError('UNSUPPORTED_PLATFORM', `@agentuplink/client-napi has no prebuilt library for ${target}; ${supported}`)
    }
    if (process.platform === 'linux') {
      const fault = glibcFault()
      if (fault !== null) {
        throw loadError(
          'UNSUPPORTED_PLATFORM',
          `@agentuplink/client-napi: glibc ${MIN_GLIBC.join('.')} or later is required on Linux, and ${fault}; ${supported}`,
        )
      }
    }
    native = requireIfPresent(path.join(__dirname, 'prebuilds', target, 'client-napi.node'))
    if (native === undefined) {
      throw loadError(
        'UNSUPPORTED_PLATFORM',
        `@agentuplink/client-napi: this installation has no library for ${target} (prebuilds/${target}/client-napi.node is missing); ${supported}`,
      )
    }
  }
  if (native.ADDON_VERSION !== version) {
    const built = typeof native.ADDON_VERSION === 'string' ? native.ADDON_VERSION : 'an unknown version'
    throw loadError(
      'ADDON_VERSION_MISMATCH',
      `@agentuplink/client-napi ${version} found a native library built as ${built}; reinstall the package, or rebuild the library from the same source`,
    )
  }
  return { native, version }
}

const { native, version } = loadNative()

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

/** What `startClient` throws for options it refuses before anything runs. */
function invalid(message) {
  const error = new Error(message)
  error.code = 'INVALID_CONFIG'
  return error
}

// The longest option accepted, in UTF-16 code units: far above any profile
// or certificate chain, and small enough that a mistake -- a file's
// contents where a path was meant, say -- is refused, not copied.
const MAX_OPTION_LENGTH = 1024 * 1024

// `tunnel-exit-node` validates the UUID again in native code.  Keeping this
// narrow check in the JavaScript boundary makes wrong-type and malformed
// requests deterministic even before a native call, while never echoing the
// supplied identifier in an error.  Both canonical and hyphen-less UUID
// spellings are accepted by Rust's UUID parser.
const DEVICE_ID = /^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{32})$/i

const TEXT_OPTIONS = ['profileToml', 'certificatePem', 'privateKeyPem', 'serverCaPem']
const KNOWN_OPTIONS = new Set([...TEXT_OPTIONS, 'reconnect'])

/**
 * Check `options` and `onEvent` and return the options the addon is given:
 * a new object holding the five known keys, each read once.  Every refusal
 * names the key and its fault, and never the value: three of the four
 * strings are credentials.
 */
function validated(options, onEvent) {
  if (options === null || typeof options !== 'object' || Array.isArray(options)) {
    throw invalid('options must be an object')
  }
  if (onEvent !== undefined && typeof onEvent !== 'function') {
    throw invalid('onEvent must be a function, or omitted')
  }
  // Own keys only: what the host wrote, not what its prototype carries.
  for (const key of Object.keys(options)) {
    if (!KNOWN_OPTIONS.has(key)) {
      // The key is the host's own spelling; bounded and printable all the same.
      const shown = key.length > 64 ? `${key.slice(0, 64)}...` : key
      throw invalid(`options.${JSON.stringify(shown).slice(1, -1)} is not an option`)
    }
  }
  const checked = {}
  for (const key of TEXT_OPTIONS) {
    const value = options[key]
    if (typeof value !== 'string') throw invalid(`options.${key} must be a string`)
    if (value.length === 0) throw invalid(`options.${key} must not be empty`)
    if (value.length > MAX_OPTION_LENGTH) {
      throw invalid(`options.${key} must be at most ${MAX_OPTION_LENGTH} characters`)
    }
    checked[key] = value
  }
  const reconnect = options.reconnect
  if (reconnect !== undefined) {
    if (typeof reconnect !== 'boolean') throw invalid('options.reconnect must be a boolean, or omitted')
    checked.reconnect = reconnect
  }
  return checked
}

/**
 * A running supervised client.  A thin wrapper over the native object: it
 * turns the terminal cause `wait()` reports into a rejection with a `code`,
 * and holds `wait()` until every event has been passed to `onEvent`.
 *
 * Single-use: once it has ended it stays ended.  Start another with
 * `startClient`.
 */
class Client {
  #native
  #delivered
  #ended = null
  #closed = null

  constructor(native, delivered) {
    this.#native = native
    this.#delivered = delivered
  }

  /** The native outcome, once, after the last event has been handed over. */
  #end() {
    this.#ended ??= this.#native.wait().then(async (failure) => {
      await this.#delivered
      return failure
    })
    return this.#ended
  }

  /** Resolves when the client has ended, however it ended.  Never rejects. */
  #close() {
    this.#closed ??= this.#end().then(() => undefined)
    return this.#closed
  }

  /**
   * Ask the client to stop in order.  Idempotent: every call is the same
   * request and returns the same promise, which resolves -- it never
   * rejects -- once the client has ended.  How it ended is `wait()`'s to
   * say.  Calling it after the end does nothing.
   */
  stop() {
    this.#native.stop()
    return this.#close()
  }

  /**
   * Stop without waiting for what an ordered stop waits for.  A connect
   * attempt in flight, or a live session's drain, is abandoned: `wait()`
   * then rejects `CANCELLED` and there is no `stopped` event.  With nothing
   * in flight -- the client was waiting to reconnect -- it is `stop()`.
   * Idempotent, valid after `stop()`, and returns the promise `stop()`
   * returns.
   */
  abort() {
    this.#native.abort()
    return this.#close()
  }

  /**
   * End the wait before the next connect attempt, if the client is in one
   * (`status().state` is `backoff`).  Otherwise -- connecting, connected,
   * stopping or ended -- it does nothing, and the call is not remembered.
   * Call it when the host learns the network may be back: the system
   * resumed from sleep, or came online.
   */
  reconnectNow() {
    this.#native.reconnectNow()
  }

  /**
   * Resolves when the client has stopped because `stop()` was called, in
   * whatever phase that was.  Rejects when a terminal cause ended it, with an
   * Error whose `code` is the cause code (`CREDENTIAL_ERROR`, `OWNER_BUSY`,
   * `TRANSPORT_ERROR`, ...) and whose message is `CODE: message`.
   *
   * Every event -- the final `stopped` of an ordered stop last -- has been
   * passed to `onEvent` before this settles, and none is passed after.
   */
  async wait() {
    const failure = await this.#end()
    if (failure) {
      const error = new Error(`${failure.code}: ${failure.message}`)
      error.code = failure.code
      throw error
    }
  }

  /**
   * The supervisor status snapshot as JSON, or null before it exists.  After
   * the end it is the last snapshot the client published.
   */
  status() {
    return this.#native.status()
  }

  // Parse with the same AWS-LC implementation as startClient. Electron's
  // crypto backend may reject an ML-DSA encoding that the addon accepts.
  preflightCredentials(options) {
    this.#native.preflightCredentials(validated(options))
  }
}

/**
 * Start the supervised client.  It dials the relay itself and keeps the
 * device connected -- reconnecting with backoff as the profile says -- until
 * `stop()` is called or a terminal cause ends it.  Throws, with the cause
 * code as `code`, when the options are refused: `INVALID_CONFIG` for an
 * option of the wrong type, a missing or empty one, an unknown key or a
 * profile the client refuses; `CREDENTIAL_ERROR` for PEM text that is not a
 * usable credential.
 */
function startClient(options, onEvent) {
  const checked = validated(options, onEvent)
  let handedOver
  // Resolved by the addon's end marker: nothing follows it.
  const delivered = new Promise((resolve) => {
    handedOver = resolve
  })
  const native_client = native.startClient(checked, (error, json) => {
    if (error) return
    if (json === '') {
      handedOver()
      return
    }
    if (!onEvent) return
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
  return new Client(native_client, delivered)
}

/**
 * Create a fresh device key and CSR synchronously, entirely in memory.  The
 * returned private key is intentionally present only in the caller's result;
 * it is never sent through the client's event stream.
 */
function createDeviceCsr(deviceId) {
  if (typeof deviceId !== 'string') throw invalid('deviceId must be a string')
  if (!DEVICE_ID.test(deviceId)) throw invalid('deviceId must be a UUID')
  return native.createDeviceCsr(deviceId)
}

// Keep these as direct assignments rather than an object literal. Node's
// CommonJS-to-ESM named-export analysis recognizes these assignments, so
// `import { createDeviceCsr, startClient, version } from '@agentuplink/client-napi'` works on
// the native ESM loader while the same object remains available to require().
exports.createDeviceCsr = createDeviceCsr
exports.startClient = startClient
// The most events held in native memory for a JavaScript thread that is
// not taking them; see `startClient` in index.d.ts.
exports.EVENT_QUEUE_CAPACITY = native.EVENT_QUEUE_CAPACITY
// This package's version; the native library's is checked against it at load.
exports.version = version
