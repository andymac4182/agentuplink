'use strict'
// Test-only: a host web server around the bench stand-in relay, wired the
// way docs/embedding.md shows, and a raw HTTP client.

const http = require('node:http')
const net = require('node:net')
const { load } = require('./addon')

const addon = load()

/**
 * Start a host.  Handlers are called exactly as the documented snippet calls
 * them, with nothing catching what they return, so a rejection is an
 * unhandled rejection of the test process.  `settled` counts handler promises
 * that have settled, `started` those begun.
 */
async function startHost(serverOptions = {}, hooks = {}) {
  const bench = addon.native.startBenchRelay(...(hooks.benchArguments || []))
  const relay = new addon.EmbeddedRelay(bench)
  const calls = { started: 0, settled: 0 }
  const track = (promise) => {
    calls.started += 1
    promise.finally(() => (calls.settled += 1))
  }
  // `hooks.request` / `hooks.upgrade` stand for a host that does something
  // of its own before (or instead of) handing over; `forward()` hands over.
  const server = http.createServer(serverOptions, (req, res) => {
    const forward = (options) => track(relay.handleRequest(req, res, options))
    if (hooks.request) hooks.request(req, res, forward)
    else forward()
  })
  server.on('upgrade', (req, socket, head) => {
    const forward = (leftover = head, options) => track(relay.handleUpgrade(req, socket, leftover, options))
    if (hooks.upgrade) hooks.upgrade(req, socket, head, forward)
    else forward()
  })
  server.maxHeadersCount = 0
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  const port = server.address().port
  return {
    relay,
    bench,
    calls,
    port,
    server,
    counters() {
      const [produced, consumed, liveStreamParts, liveRequests] = addon.native.benchCounters()
      return { produced, consumed, liveStreamParts, liveRequests }
    },
    async close() {
      server.closeAllConnections()
      await new Promise((resolve) => server.close(resolve))
      await relay.shutdown().catch(() => {})
    },
  }
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

// Keep the deadline live for a stuck operation, then let the worker exit.
async function within(promise, ms, what) {
  let timer
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`${what} did not happen within ${ms} ms`)), ms)
  })
  try {
    return await Promise.race([promise, timeout])
  } finally {
    clearTimeout(timer)
  }
}

/** Poll `read` until `done(value)`, for at most `ms`; returns the last value. */
async function until(read, done, ms = 5000) {
  const deadline = Date.now() + ms
  for (;;) {
    const value = await read()
    if (done(value) || Date.now() > deadline) return value
    await sleep(20)
  }
}

/** Parse one HTTP/1.1 response from the start of `bytes`, or null if incomplete. */
function parseResponse(bytes) {
  const end = bytes.indexOf('\r\n\r\n')
  if (end === -1) return null
  const [statusLine, ...lines] = bytes.subarray(0, end).toString('latin1').split('\r\n')
  const headers = {}
  for (const line of lines) {
    const colon = line.indexOf(':')
    headers[line.slice(0, colon).toLowerCase()] = line.slice(colon + 1).trim()
  }
  const status = Number(statusLine.split(' ')[1])
  const rest = bytes.subarray(end + 4)
  if (headers['content-length'] !== undefined) {
    const length = Number(headers['content-length'])
    if (rest.length < length) return null
    return { status, headers, body: rest.subarray(0, length) }
  }
  if (/chunked/i.test(headers['transfer-encoding'] || '')) {
    const chunks = []
    let at = 0
    for (;;) {
      const lineEnd = rest.indexOf('\r\n', at)
      if (lineEnd === -1) return null
      const size = parseInt(rest.subarray(at, lineEnd).toString('latin1'), 16)
      if (rest.length < lineEnd + 2 + size + 2) return null
      if (size === 0) return { status, headers, body: Buffer.concat(chunks) }
      chunks.push(rest.subarray(lineEnd + 2, lineEnd + 2 + size))
      at = lineEnd + 2 + size + 2
    }
  }
  return { status, headers, body: rest }
}

/**
 * A raw client connection.  `response()` resolves with the first complete
 * response, or rejects if the connection ends or `ms` pass without one.
 */
function connect(port) {
  const socket = net.connect({ host: '127.0.0.1', port })
  const received = []
  let closed = false
  let notify = () => {}
  socket.on('data', (chunk) => {
    received.push(chunk)
    notify()
  })
  socket.on('error', () => {})
  socket.on('close', () => {
    closed = true
    notify()
  })
  return {
    socket,
    get closed() {
      return closed
    },
    bytes: () => Buffer.concat(received),
    response(ms = 5000) {
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          notify = () => {}
          reject(new Error(`no complete response in ${ms} ms; received ${Buffer.concat(received).length} bytes: ${JSON.stringify(Buffer.concat(received).subarray(0, 200).toString('latin1'))}`))
        }, ms)
        notify = () => {
          const parsed = parseResponse(Buffer.concat(received))
          if (!parsed && !closed) return
          clearTimeout(timer)
          notify = () => {}
          if (parsed) resolve(parsed)
          else reject(new Error(`connection closed before a complete response; received ${JSON.stringify(Buffer.concat(received).subarray(0, 200).toString('latin1'))}`))
        }
        notify()
      })
    },
  }
}

module.exports = { addon, startHost, connect, sleep, until, within }
