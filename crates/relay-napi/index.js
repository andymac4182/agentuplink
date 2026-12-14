'use strict'
// Embed the relay in an existing Node web server (task row E1-08).
//
// This file is glue between Node's HTTP objects and the addon: it carries
// bytes and nothing else.  The relay authenticates, authorizes and routes.
//
// The addon is a library inside this package and nothing else (`loadNative`
// below): no environment variable or option names another library, so
// whatever can set the server's environment cannot make it load one.

const path = require('node:path')

// The platforms a published package carries a prebuilt library for, as
// `${process.platform}-${process.arch}`.  Linux means glibc 2.28 or later.
const SUPPORTED = ['darwin-arm64', 'darwin-x64', 'linux-arm64', 'linux-x64']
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
 * 1. `relay-napi.node` beside this file: a local `cargo build -p relay-napi`
 *    output, renamed.  A published package never contains it.
 * 2. `prebuilds/<platform>-<arch>/relay-napi.node`: what a published package
 *    carries, for the platforms in `SUPPORTED`.
 *
 * Throws `UNSUPPORTED_PLATFORM` when there is no library for this platform,
 * and `ADDON_VERSION_MISMATCH` when the library found was built as another
 * version than this package's.
 */
function loadNative() {
  const { version } = require(path.join(__dirname, 'package.json'))
  let native = requireIfPresent(path.join(__dirname, 'relay-napi.node'))
  if (native === undefined) {
    const target = `${process.platform}-${process.arch}`
    const supported = `supported: ${SUPPORTED.join(', ')} (Linux: glibc ${MIN_GLIBC.join('.')} or later)`
    if (!SUPPORTED.includes(target)) {
      throw loadError('UNSUPPORTED_PLATFORM', `@agentuplink/relay-napi has no prebuilt library for ${target}; ${supported}`)
    }
    if (process.platform === 'linux') {
      const fault = glibcFault()
      if (fault !== null) {
        throw loadError(
          'UNSUPPORTED_PLATFORM',
          `@agentuplink/relay-napi: glibc ${MIN_GLIBC.join('.')} or later is required on Linux, and ${fault}; ${supported}`,
        )
      }
    }
    native = requireIfPresent(path.join(__dirname, 'prebuilds', target, 'relay-napi.node'))
    if (native === undefined) {
      throw loadError(
        'UNSUPPORTED_PLATFORM',
        `@agentuplink/relay-napi: this installation has no library for ${target} (prebuilds/${target}/relay-napi.node is missing); ${supported}`,
      )
    }
  }
  if (native.ADDON_VERSION !== version) {
    const built = typeof native.ADDON_VERSION === 'string' ? native.ADDON_VERSION : 'an unknown version'
    throw loadError(
      'ADDON_VERSION_MISMATCH',
      `@agentuplink/relay-napi ${version} found a native library built as ${built}; reinstall the package, or rebuild the library from the same source`,
    )
  }
  return { native, version }
}

const { native, version } = loadNative()

// How long an upgraded socket whose stream the relay has ended is given to
// end its own side before it is destroyed.
const CLOSE_GRACE_MS = 2000

// Headers that describe the consumer's connection with the host, not the
// request (RFC 9110 section 7.6.1, and the Proxy-* family): never forwarded
// on a plain request.  The relay's answer is filtered the same way natively.
const HOP_BY_HOP = new Set(['connection', 'keep-alive', 'transfer-encoding', 'upgrade', 'te', 'trailer'])

/** The end-to-end headers of a plain request, as `[name, value]` pairs. */
function endToEndHeaders(rawHeaders) {
  // `Connection` nominates further hop-by-hop headers by name.
  const nominated = new Set()
  for (let index = 0; index + 1 < rawHeaders.length; index += 2) {
    if (rawHeaders[index].toLowerCase() !== 'connection') continue
    for (const name of rawHeaders[index + 1].split(',')) nominated.add(name.trim().toLowerCase())
  }
  return headerPairs(rawHeaders, (name) => !HOP_BY_HOP.has(name) && !name.startsWith('proxy-') && !nominated.has(name))
}

function headerPairs(rawHeaders, keep) {
  const pairs = []
  for (let index = 0; index + 1 < rawHeaders.length; index += 2) {
    if (keep(rawHeaders[index].toLowerCase())) pairs.push([rawHeaders[index], rawHeaders[index + 1]])
  }
  return pairs
}

/**
 * The headers of a plain request as the relay is given them.  An HTTP/2
 * request (Node's `http2` compatibility API) lists its pseudo-headers among
 * `rawHeaders`: they are not header fields and are left out, and its
 * `:authority` is what `Host` is in HTTP/1.1, so it is passed as `host`
 * when the request has none.
 */
function requestHeaders(rawHeaders) {
  const pairs = endToEndHeaders(rawHeaders)
  if (!pairs.some(([name]) => name.startsWith(':'))) return pairs
  const fields = pairs.filter(([name]) => !name.startsWith(':'))
  const authority = pairs.find(([name]) => name === ':authority')
  if (authority && !fields.some(([name]) => name.toLowerCase() === 'host')) fields.unshift(['host', authority[1]])
  return fields
}

/**
 * Write the relay's response head.  Node's HTTP/1 response takes the flat
 * `[name, value, ...]` list as it is; its HTTP/2 response takes an object,
 * with a repeated header's values as an array, and refuses the headers
 * that describe an HTTP/1 connection (the `Connection: close` of an answer
 * the addon gives itself), which HTTP/2 does not have.
 */
function writeHead(res, head, http2) {
  if (!http2) {
    res.writeHead(head.status, head.headers.flat())
    return
  }
  const headers = {}
  for (const [name, value] of head.headers) {
    if (HOP_BY_HOP.has(name) || name.startsWith('proxy-')) continue
    if (headers[name] === undefined) headers[name] = value
    else if (Array.isArray(headers[name])) headers[name].push(value)
    else headers[name] = [headers[name], value]
  }
  res.writeHead(head.status, headers)
}

// A header field name (RFC 9110 token).
const TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/
// What a header value may not hold: it would end the line it is written on.
const LINE_BREAK = /[\r\n\0]/

function invalidOptions(message) {
  const error = new TypeError(message)
  error.code = 'INVALID_OPTIONS'
  return error
}

/**
 * The header changes a handler's `options` ask for, checked: the lower-case
 * names to remove and the `[name, value]` pairs to add, or null for none.
 * Every refusal names the key and its fault and never a value: the header a
 * host sets here is a credential.
 */
function headerEdits(options) {
  if (options === undefined) return null
  if (options === null || typeof options !== 'object' || Array.isArray(options)) {
    throw invalidOptions('options must be an object, or omitted')
  }
  for (const key of Object.keys(options)) {
    if (key !== 'headers' && key !== 'removeHeaders') throw invalidOptions('options has an unknown key; known: headers, removeHeaders')
  }
  const remove = new Set()
  const add = []
  const named = (name, where) => {
    if (typeof name !== 'string' || !TOKEN.test(name)) throw invalidOptions(`${where} must name header fields (RFC 9110 tokens)`)
    return name.toLowerCase()
  }
  const { headers, removeHeaders } = options
  if (removeHeaders !== undefined) {
    if (!Array.isArray(removeHeaders)) throw invalidOptions('options.removeHeaders must be an array of header names, or omitted')
    for (const name of removeHeaders) remove.add(named(name, 'options.removeHeaders'))
  }
  if (headers !== undefined) {
    if (headers === null || typeof headers !== 'object' || Array.isArray(headers)) {
      throw invalidOptions('options.headers must be an object of header names and values, or omitted')
    }
    for (const [name, value] of Object.entries(headers)) {
      const lower = named(name, 'options.headers')
      const values = Array.isArray(value) ? value : [value]
      for (const one of values) {
        if (typeof one !== 'string' || LINE_BREAK.test(one)) {
          throw invalidOptions(`options.headers.${lower} must be a string, or an array of strings, without line breaks`)
        }
        add.push([name, one])
      }
      // Setting a header replaces what the request carried under that name.
      remove.add(lower)
    }
  }
  return remove.size === 0 ? null : { remove, add }
}

/**
 * `rawHeaders` (Node's flat `[name, value, ...]` list) with `edits` applied:
 * every header whose name is removed or set, in any case, is left out, and
 * the headers set are appended.  The request's own list is not changed.
 */
function editedHeaders(rawHeaders, edits) {
  if (edits === null) return rawHeaders
  const edited = []
  for (let index = 0; index + 1 < rawHeaders.length; index += 2) {
    if (!edits.remove.has(rawHeaders[index].toLowerCase())) edited.push(rawHeaders[index], rawHeaders[index + 1])
  }
  for (const [name, value] of edits.add) edited.push(name, value)
  return edited
}

// The codes `EmbeddedRelay.start` rejects with (`error.code`).
const START_CODES = new Set(['CONFIG_ERROR', 'CATALOG_UNAVAILABLE', 'MEMBERSHIP_NOT_READY', 'START_FAILED'])

/**
 * Give a rejection of the native start its `code`.  The native message is
 * `CODE: reason`; anything else (it should not happen) is `START_FAILED`.
 */
function startError(error) {
  const message = error instanceof Error ? error.message : String(error)
  const separator = message.indexOf(': ')
  const code = separator === -1 ? '' : message.slice(0, separator)
  const coded = error instanceof Error ? error : new Error(message)
  coded.code = START_CODES.has(code) ? code : 'START_FAILED'
  return coded
}

/**
 * Report an exception thrown while the relay's bytes were being written to
 * the host's response or socket: a process warning with code
 * `RELAY_DELIVERY_THREW`, the thrown value as its `cause`.  That one
 * exchange is ended; the relay keeps running.
 */
function reportDeliveryError(thrown) {
  const detail = thrown instanceof Error ? thrown.message : String(thrown)
  const warning = new Error(`writing the relay's bytes to the host threw; that exchange was ended: ${detail}`)
  warning.name = 'RelayDeliveryWarning'
  warning.code = 'RELAY_DELIVERY_THREW'
  warning.cause = thrown
  process.emitWarning(warning)
}

// A host middleware that has decoded a request body has already destroyed the
// byte-for-byte contract of this bridge.  Answer it locally rather than
// handing a string to napi (which would throw from the data event and leave
// the native request waiting for an END it can never receive).
const RAW_BODY_REFUSAL = Buffer.from('the relay requires an unread request body of raw bytes\n')

function refuseRawBody(res) {
  if (res.destroyed) return
  try {
    if (res.headersSent) {
      res.destroy()
      return
    }
    res.writeHead(400, {
      'content-type': 'text/plain',
      'content-length': RAW_BODY_REFUSAL.length,
      connection: 'close',
    })
    res.end(RAW_BODY_REFUSAL)
  } catch {
    // A response can disappear between the checks above.  The handler still
    // has to settle, and there is no useful answer left to write.
    try { res.destroy() } catch {}
  }
}

const RAW_UPGRADE_REFUSAL = Buffer.from(
  `HTTP/1.1 400 Bad Request\r\ncontent-type: text/plain\r\ncontent-length: ${RAW_BODY_REFUSAL.length}\r\nconnection: close\r\n\r\n${RAW_BODY_REFUSAL.toString('latin1')}`,
  'latin1',
)

function refuseRawUpgrade(socket) {
  socket.on('error', () => {})
  try {
    socket.end(RAW_UPGRADE_REFUSAL)
    // `destroySoon` preserves the refusal while guaranteeing that a peer
    // which keeps its read side open cannot keep the host handler pending.
    if (typeof socket.destroySoon === 'function') socket.destroySoon()
    else socket.destroy()
  } catch {
    try { socket.destroy() } catch {}
  }
}

const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const credentialErrors = new Set([
  'INVALID_CREDENTIAL', 'CREDENTIAL_CONFLICT', 'CREDENTIAL_BUSY', 'RELAY_STOPPED', 'CREDENTIAL_OUTCOME_UNKNOWN', 'CREDENTIAL_UNAVAILABLE',
])

// Snapshot the documented fields once. Never copy credentials, a CA or a
// configuration path from extra properties to the native control plane.
function credentialInput(input, writing) {
  const invalid = () => loadError('INVALID_CREDENTIAL', 'Invalid device credential update')
  if (!input || typeof input !== 'object') throw invalid()
  const { tenantId, ownerUserId, deviceId, credentialId,
    certificatePem } = input
  for (const id of [tenantId, ownerUserId, deviceId, credentialId]) {
    if (typeof id !== 'string' || !uuidPattern.test(id)) throw invalid()
  }
  if (typeof certificatePem !== 'string' || !certificatePem ||
      Buffer.byteLength(certificatePem) > 256 * 1024 || certificatePem.includes('PRIVATE KEY')) throw invalid()
  const key = { tenantId, ownerUserId, deviceId, credentialId, certificatePem }
  if (!writing) return key
  const { previousCredentialId, overlapUntil } = input
  if (typeof previousCredentialId !== 'string' || !uuidPattern.test(previousCredentialId) ||
      typeof overlapUntil !== 'string' || !overlapUntil || overlapUntil.length > 64) throw invalid()
  return { ...key, previousCredentialId, overlapUntil }
}

class EmbeddedRelay {
  #closing = false
  #credentialOperations = new Set()

  /** Narrow a caught rejection without exposing the underlying native error. */
  static isDeviceCredentialError(error) {
    if (!(error instanceof Error) || !credentialErrors.has(error.code)) return false
    if (error.credentialId === undefined) return error.code === 'INVALID_CREDENTIAL'
    return typeof error.credentialId === 'string' && uuidPattern.test(error.credentialId)
  }

  /**
   * Start a relay from a ServeConfig file with an `[embedded]` table.
   * Rejects with an Error whose `code` says what to do and whose message is
   * `CODE: reason`:
   *
   *   MEMBERSHIP_NOT_READY  cluster membership is not ready.  Normal for up
   *                         to about 20 s after a restart: retry.
   *   CATALOG_UNAVAILABLE   Redis could not be reached, refused the
   *                         connection, or holds no provisioned catalog.
   *   CONFIG_ERROR          the file could not be read or its document was
   *                         refused.  Retrying changes nothing.
   *   START_FAILED          anything else (a file the configuration names,
   *                         the peer port, the authority's refusal).
   *
   * @param {string} configPath
   */
  static async start(configPath) {
    try {
      return new EmbeddedRelay(await native.startRelay(configPath))
    } catch (error) {
      throw startError(error)
    }
  }

  constructor(relay) {
    this.relay = relay
  }

  /**
   * The path prefix the relay is mounted under: `[embedded].path_prefix` of
   * the configuration it started from, `''` when there is none.  It never
   * ends with `/`.  Route `pathPrefix` itself and everything under
   * `pathPrefix + '/'` to the handlers.
   */
  get pathPrefix() {
    return this.relay.pathPrefix()
  }

  /**
   * The one path family outside the prefix that is the relay's: the RFC 9728
   * protected-resource metadata of its http-forward (MCP, ACP) resources,
   * `/.well-known/oauth-protected-resource` followed by the prefix.  Route
   * everything under `wellKnownPath + '/'` to `handleRequest`, without your
   * authentication: it is public metadata.
   */
  get wellKnownPath() {
    return this.relay.wellKnownPath()
  }

  /**
   * Whether the relay's own `GET <prefix>/readyz` would answer 200 now: the
   * same decision read from the same state, with no request made.  Resolves
   * false once the relay is stopping or has stopped; never rejects.
   */
  async ready() {
    return this.relay.ready()
  }

  /**
   * Forward one plain request to the relay and write its response.
   * `req.originalUrl` (Express) is used when present, so the relay sees the
   * path prefix it is configured under.  The relay is told the HTTP version
   * your server received the request in (`req.httpVersion`); a request of
   * Node's `http2` compatibility API is passed as HTTP/2.
   *
   * `options` changes the headers the relay is given, and nothing else:
   * `removeHeaders` names headers to leave out, `headers` sets headers
   * (replacing what the request carried under those names), both matched
   * without regard to case.  It is how the caller's own credentials are
   * replaced by the consumer token: `{ headers: { authorization: 'Bearer
   * ...' }, removeHeaders: ['cookie'] }`.  `req` is not modified.  Options
   * that are not valid throw a TypeError with code `INVALID_OPTIONS`.
   */
  handleRequest(req, res, options) {
    return this.#request(req, res, headerEdits(options))
  }

  async #request(req, res, edits) {
    // Nobody to answer: the consumer is gone already.
    if (res.destroyed) return
    // A request destroyed before its body ended can never be completed.
    // (After `end`, Node itself marks a request destroyed: that one is fine.)
    if (req.destroyed && !req.readableEnded) {
      res.destroy()
      return
    }
    // `setEncoding` is sticky on a Node readable.  If it was applied before
    // asynchronous authentication handed the request to us, no byte stream
    // remains to forward.  Refuse it before opening native work, then take
    // ownership of the input so a paused request cannot hold the connection.
    if (typeof req.readableEncoding === 'string') {
      req.on('error', () => {})
      req.resume()
      refuseRawBody(res)
      return
    }
    const request = this.relay.request({
      method: req.method,
      target: req.originalUrl || req.url,
      headers: requestHeaders(editedHeaders(req.rawHeaders, edits)),
      httpVersion: req.httpVersion,
    })
    let finished = false
    let aborted = false
    const abort = () => {
      if (finished || aborted) return
      aborted = true
      request.abort().catch(() => {})
    }
    // The consumer went away before the answer was complete: cancel the
    // relay's side rather than let it run.  Nothing else aborts: the relay
    // not reading the body is not a failure of the request.
    res.once('close', abort)
    // Request body to the relay.  The calls that do not wait are tried first;
    // a full queue pauses the consumer's upload until the relay has room.
    // Once the relay stops reading (it may answer without reading the body
    // at all: 401, 413) the rest is read and discarded, so the answer is
    // never held up or cut by a body still arriving.
    let discard = false
    const drain = () => {
      discard = true
      req.resume()
    }
    req.on('error', () => {})
    let bodyRejected = false
    const rejectBody = () => {
      if (bodyRejected) return
      bodyRejected = true
      // Mark this exchange terminal before writing the refusal.  A response
      // close caused by the refusal must not race a second abort, while the
      // native response watcher still observes the cancellation below.
      drain()
      abort()
      finished = true
      refuseRawBody(res)
    }
    // A write waiting for room in the relay's queue.  Node can still emit
    // `end` (and, across a resume, `data`) while it waits, so whatever
    // follows goes behind it: the relay sees the body in order.
    let waiting = null
    req.on('data', (chunk) => {
      if (discard) return
      // IncomingMessage emits Buffer objects unless a host called
      // setEncoding.  Do not coerce another value: coercion would silently
      // change the bytes the relay sees.
      if (!Buffer.isBuffer(chunk)) {
        rejectBody()
        return
      }
      try {
        if (waiting === null && request.tryWriteBody(chunk)) return
      } catch {
        // The relay may answer without reading its body (401/413), or may
        // have stopped.  Its response owns the outcome; drain the input and
        // let the response path settle the native request.
        drain()
        return
      }
      req.pause()
      const write = (waiting || Promise.resolve()).then(() => request.writeBody(chunk))
      waiting = write
      write.then(() => {
        if (waiting !== write) return
        waiting = null
        req.resume()
      }, drain)
    })
    const ended = () => {
      const end = () => {
        if (!discard && !request.tryEndBody()) request.endBody().catch(() => {})
      }
      if (waiting === null) end()
      else waiting.then(end, () => {})
    }
    // A body already read to its end (a body parser ran before this handler)
    // emits nothing more: the relay is given an empty body rather than left
    // waiting for one.  Mount the relay before anything that reads bodies.
    if (req.readableEnded) ended()
    else {
      req.once('end', ended)
      // A host may have paused this request while it awaited authentication.
      // The bridge owns flow control from this point: resume only after the
      // listeners above are installed, and pause again whenever the native
      // queue is full.
      if (waiting === null) req.resume()
    }
    try {
      const head = await request.response()
      if (bodyRejected) return
      // The consumer left while the relay was answering.  Its `close` has
      // been and gone, so nothing later would say so.
      if (res.destroyed) {
        abort()
        finished = true
        return
      }
      writeHead(res, head, req.httpVersionMajor >= 2)
      if (head.ended) {
        // The whole answer is here: head and body leave in one write.
        finished = true
        res.end(head.body)
        drain()
      } else {
        // Send the head now: a streamed response may wait long for a first chunk.
        if (head.body) res.write(head.body)
        else res.flushHeaders()
        // The rest is pushed by the relay, a bounded number of chunks ahead
        // of their acknowledgement, so a consumer that is not reading stops
        // the relay's body being read.  Ends with the body, or with the
        // consumer going away (its `close` has already aborted the relay's
        // side; a destroyed response never emits `drain`).
        await new Promise((resolve, reject) => {
          res.once('close', resolve)
          request.pumpBody((error, chunk) => {
            try {
              // The last call is always an error or the end, so this settles
              // even if the consumer's `close` was missed.
              if (error) reject(error)
              else if (chunk === null) resolve()
              else if (res.destroyed) return
              else if (res.write(chunk)) request.ackBody()
              else res.once('drain', () => request.ackBody())
            } catch (thrown) {
              // Thrown here it would be an uncaught exception of the whole
              // process, with the chunk never acknowledged.
              reportDeliveryError(thrown)
              reject(thrown)
            }
          })
        })
        if (bodyRejected) return
        finished = true
        res.end()
        drain()
      }
    } catch (error) {
      if (bodyRejected) return
      abort()
      finished = true
      drain()
      if (res.headersSent) res.destroy(error)
      else {
        res.writeHead(502, { 'content-type': 'text/plain' })
        res.end('relay unavailable\n')
      }
    }
  }

  /**
   * Hand an upgrade to the relay: for `server.on('upgrade', ...)`.
   * The request head is written to the relay as received, then the socket's
   * bytes go both ways.  Resolves when the socket is finished.
   *
   * `options` is as for `handleRequest`: the header changes are made in the
   * request head written to the relay.
   */
  handleUpgrade(req, socket, head, options) {
    const edits = headerEdits(options)
    // A socket that disappeared while the host authenticated it cannot be
    // handed to the relay.  Likewise, a host encoding the socket has changed
    // the bytes and must be refused before native stream work is opened.
    if (socket.destroyed) {
      socket.destroy()
      return Promise.resolve()
    }
    if (typeof socket.readableEncoding === 'string' || (head && !Buffer.isBuffer(head))) {
      refuseRawUpgrade(socket)
      return Promise.resolve()
    }
    return new Promise((resolve) => {
      let stream
      let done = false
      // Releases the relay's side and the socket.  `flush` keeps what was
      // already written to the socket (the relay's last bytes, a refusal):
      // it is destroyed once that is out.
      let grace = null
      const finish = (flush) => {
        if (done) return
        done = true
        clearTimeout(grace)
        stream.close()
        if (flush === true) socket.destroySoon()
        else socket.destroy()
        resolve()
      }
      // The stream is finished when both sides have ended theirs.
      let relayEnded = false
      let peerEnded = false
      const ended = () => {
        if (relayEnded && peerEnded) finish(true)
      }
      try {
        // Relay to socket.  The relay delivers a bounded number of chunks
        // ahead of their acknowledgement, so a socket that is not draining
        // stops the relay's writes.
        stream = this.relay.connect((error, chunk) => {
          if (done) return
          try {
            deliver(error, chunk)
          } catch (thrown) {
            // As for a response: not an uncaught exception, not a stream
            // left waiting for an acknowledgement.
            reportDeliveryError(thrown)
            finish()
          }
        })
        const deliver = (error, chunk) => {
          if (error) finish()
          else if (chunk === null) {
            // The relay is finished with the stream: it reads nothing more
            // and has nothing more to send.  The socket's write side is
            // ended; what the peer still sends is discarded, so the relay's
            // last bytes (a refusal, a close frame) are not lost to a reset.
            // A peer that then neither ends nor closes is not waited for
            // beyond the grace.
            relayEnded = true
            socket.end()
            stopSending()
            grace = setTimeout(finish, CLOSE_GRACE_MS)
            grace.unref()
            ended()
          } else if (!Buffer.isBuffer(chunk)) rejectUpgrade()
          else if (socket.write(chunk)) stream.ack()
          else socket.once('drain', () => stream.ack())
        }
      } catch {
        if (stream) stream.close()
        socket.destroy()
        resolve()
        return
      }
      // Socket to relay.  `tryWrite` does not wait; when the relay's queue is
      // full the socket is paused until the waiting `write` is through.  A
      // relay that has stopped reading (it refused the upgrade, or its side
      // ended) is not a failure: what the peer still sends is discarded and
      // the relay's answer, still on its way, is what ends the socket.
      let sending = true
      let waiting = null
      const stopSending = () => {
        sending = false
        socket.resume()
      }
      const rejectUpgrade = () => {
        if (done) return
        stopSending()
        finish()
      }
      const forward = (chunk) => {
        if (!sending) return
        if (!Buffer.isBuffer(chunk)) {
          rejectUpgrade()
          return
        }
        try {
          if (waiting === null && stream.tryWrite(chunk)) return
        } catch {
          // A relay that refused the stream closes its read side before its
          // refusal bytes are delivered.  Stop sending, but leave the stream
          // alive so `deliver` can carry that answer to the peer.
          stopSending()
          return
        }
        socket.pause()
        const write = (waiting || Promise.resolve()).then(() => stream.write(chunk))
        waiting = write
        write.then(() => {
          if (waiting !== write) return
          waiting = null
          socket.resume()
        }, stopSending)
      }
      let lines = `${req.method} ${req.originalUrl || req.url} HTTP/1.1\r\n`
      for (const [name, value] of headerPairs(editedHeaders(req.rawHeaders, edits), () => true)) lines += `${name}: ${value}\r\n`
      forward(Buffer.from(lines + '\r\n', 'latin1'))
      if (head && head.length) forward(head)
      socket.on('error', () => {})
      socket.on('data', forward)
      const peerEnd = () => {
        if (peerEnded) return
        peerEnded = true
        // The relay may still send: it is told the peer is done sending.
        if (sending) (waiting || Promise.resolve()).then(() => stream.end()).catch(stopSending)
        ended()
      }
      socket.once('end', peerEnd)
      // The socket closing, for any reason, ends both directions.
      socket.once('close', () => finish())
      if (socket.readableEnded) {
        peerEnd()
      } else if (sending && waiting === null) {
        // The host may have paused this socket while it awaited
        // authentication.  Resume only after the head and any initial bytes
        // are queued; if that queue was full, the pending write owns resume.
        socket.resume()
      }
    })
  }

  /**
   * Shut the relay down in order: it stops admitting, closes sessions and
   * releases its ownership leases.  Resolves when that is done; calling it
   * again, or after the relay stopped, gives the same answer and is safe.
   * Rejects if the shutdown failed, and if the relay had already stopped
   * itself, with the reason.  From the call on, requests and upgrades are
   * answered 503.
   */
  async shutdown() {
    // Close admission in the same JS turn, even before the native shutdown
    // future is polled. Deliver outstanding replies on either shutdown path.
    this.#closing = true
    const drained = Promise.allSettled(this.#credentialOperations)
    try {
      return await this.relay.shutdown()
    } finally {
      await drained
    }
  }

  /**
   * The relay's metrics in the Prometheus text format (version 0.0.4): the
   * text `tunnel-relay serve` answers `GET /metrics` with on its private
   * `metrics_bind` listener, from the same counters.  Aggregates and fixed
   * labels only; at most 1 MiB.  Serve it on a private route of your own:
   * it has no authentication and must not be public.  One scrape runs at a
   * time; rejects while another is running, when the relay does not answer
   * within 2 s, and once the relay is stopping or has stopped.
   */
  metrics() {
    return this.relay.metrics()
  }

  // Bound outstanding JS promises and PEM copies before crossing N-API.
  // Rust independently enforces this limit for every native caller.
  async #credentialOperation(method, request) {
    if (this.#closing) throw new Error('RELAY_STOPPED')
    if (this.#credentialOperations.size >= 4) throw new Error('CREDENTIAL_BUSY')
    const operation = Promise.resolve(this.relay[method](request))
    this.#credentialOperations.add(operation)
    try {
      return await operation
    } finally {
      this.#credentialOperations.delete(operation)
    }
  }

  /** Trusted host operation. Reconcile an unknown outcome by credential ID before retrying. */
  async addDeviceCredential(input) {
    const update = credentialInput(input, true)
    try {
      return await this.#credentialOperation('addDeviceCredential', update)
    } catch (error) {
      // Only fixed native codes may leave this boundary. Treat an unexpected
      // rejection as ambiguous and expose the public ID for reconciliation.
      const code = credentialErrors.has(error?.message) ? error.message : 'CREDENTIAL_OUTCOME_UNKNOWN'
      const failure = loadError(code, code === 'CREDENTIAL_OUTCOME_UNKNOWN'
        ? 'Device credential write outcome unknown. Reconcile the credential ID before retrying.'
        : 'Device credential update refused')
      failure.credentialId = update.credentialId
      throw failure
    }
  }

  /** Confirm the saved credential ID and public key after an uncertain write. */
  async isDeviceCredentialActive(input) {
    const key = credentialInput(input, false)
    try {
      return await this.#credentialOperation('isDeviceCredentialActive', key)
    } catch (error) {
      const code = credentialErrors.has(error?.message) ? error.message : 'CREDENTIAL_UNAVAILABLE'
      const failure = loadError(code, 'Could not verify the device credential')
      // The lookup is dispatched only after credentialInput has accepted the
      // request. Keep the public ID for correlation without carrying any PEM
      // or backend diagnostic across the boundary.
      failure.credentialId = key.credentialId
      throw failure
    }
  }

  /**
   * Stage the successor peer identity the configuration names
   * (`cluster.peer_tls_next_cert_chain` and `cluster.peer_tls_next_private_key`):
   * what `tunnel-relay serve` does on `SIGHUP`.  The files are read at the
   * call.  Staging serves nothing: the relay switches to the staged key once
   * a signed membership record has approved it for the convergence hold.
   * Resolves with the staged key's public digest; rejects with the reason
   * when nothing was staged.  Call it from an operator's trigger (a signal
   * handler, an administrative command), never from a public route.
   */
  reloadPeerKeys() {
    return this.relay.reloadPeerKeys()
  }

  /**
   * Resolves when the relay has stopped, for any reason, and never rejects:
   * `{ reason: 'shutdown' }` after `shutdown()` (with `error` if it failed),
   * or `{ reason: 'failed', error }` when the relay stopped itself because
   * one of its tasks failed.  A relay that stopped itself does not come back:
   * exit and let the process manager start a new one.
   */
  get stopped() {
    if (!this.stopping) {
      this.stopping = this.relay.stopped().then(({ reason, error }) => (error == null ? { reason } : { reason, error }))
    }
    return this.stopping
  }
}

// Keep these as direct assignments rather than an object literal. Node's
// CommonJS-to-ESM named-export analysis recognizes these assignments, so
// named imports work on the native ESM loader while the same object remains
// available to require().
exports.EmbeddedRelay = EmbeddedRelay
exports.initLogging = native.initLogging
exports.version = version
