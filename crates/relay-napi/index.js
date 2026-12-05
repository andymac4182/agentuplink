'use strict'
// Embed the relay in an existing Node web server (task row E1-08).
//
// This file is glue between Node's HTTP objects and the addon: it carries
// bytes and nothing else.  The relay authenticates, authorizes and routes.
//
// The addon is `relay-napi.node` beside this file, or the file
// RELAY_NAPI_BINARY names (a `cargo build -p relay-napi` output, renamed).

const path = require('node:path')

const native = require(process.env.RELAY_NAPI_BINARY || path.join(__dirname, 'relay-napi.node'))

// Headers that describe the host's own connection, not the request.
const HOP_BY_HOP = new Set(['connection', 'keep-alive', 'proxy-connection', 'transfer-encoding', 'upgrade', 'te'])

function headerPairs(rawHeaders, keep) {
  const pairs = []
  for (let index = 0; index + 1 < rawHeaders.length; index += 2) {
    if (keep(rawHeaders[index].toLowerCase())) pairs.push([rawHeaders[index], rawHeaders[index + 1]])
  }
  return pairs
}

class EmbeddedRelay {
  /** @param {string} configPath a relay ServeConfig file with an [embedded] table */
  static async start(configPath) {
    return new EmbeddedRelay(await native.startRelay(configPath))
  }

  constructor(relay) {
    this.relay = relay
  }

  /**
   * Forward one plain request to the relay and write its response.
   * `req.originalUrl` (Express) is used when present, so the relay sees the
   * path prefix it is configured under.
   */
  async handleRequest(req, res) {
    const request = await this.relay.request({
      method: req.method,
      target: req.originalUrl || req.url,
      headers: headerPairs(req.rawHeaders, (name) => !HOP_BY_HOP.has(name)),
    })
    let finished = false
    const abort = () => {
      if (!finished) request.abort().catch(() => {})
    }
    // The consumer went away: cancel the relay's side rather than let it run.
    res.once('close', abort)
    const upload = (async () => {
      try {
        for await (const chunk of req) await request.writeBody(chunk)
        await request.endBody()
      } catch {
        // The relay answered without reading the body, or the upload broke.
        if (!req.complete) abort()
      }
    })()
    try {
      const head = await request.response()
      res.writeHead(head.status, head.headers.flat())
      // Send the head now: a streamed response may wait long for a first chunk.
      res.flushHeaders()
      for (;;) {
        const chunk = await request.readBody()
        if (chunk === null) break
        if (!res.write(chunk)) await new Promise((resolve) => res.once('drain', resolve))
      }
      finished = true
      res.end()
    } catch (error) {
      finished = true
      request.abort().catch(() => {})
      if (res.headersSent) res.destroy(error)
      else {
        res.writeHead(502, { 'content-type': 'text/plain' })
        res.end('relay unavailable\n')
      }
    }
    await upload
  }

  /**
   * Hand an upgrade to the relay: for `server.on('upgrade', ...)`.
   * The request head is written to the relay as received, then the socket
   * is piped both ways.
   */
  async handleUpgrade(req, socket, head) {
    let stream
    try {
      stream = await this.relay.connect()
    } catch {
      socket.destroy()
      return
    }
    let lines = `${req.method} ${req.originalUrl || req.url} HTTP/1.1\r\n`
    for (const [name, value] of headerPairs(req.rawHeaders, () => true)) lines += `${name}: ${value}\r\n`
    const toRelay = (async () => {
      await stream.write(Buffer.from(lines + '\r\n', 'latin1'))
      if (head && head.length) await stream.write(head)
      // Async iteration pauses the socket while a write is pending.
      for await (const chunk of socket) await stream.write(chunk)
      await stream.end()
    })()
    const fromRelay = (async () => {
      for (;;) {
        const chunk = await stream.read()
        if (chunk === null) break
        if (!socket.write(chunk)) await new Promise((resolve) => socket.once('drain', resolve))
      }
      socket.end()
    })()
    socket.on('error', () => {})
    // Either direction failing ends both: destroying the socket ends the
    // iteration above, and ending the stream closes the relay's side.
    await Promise.allSettled([
      toRelay.catch(() => stream.end().catch(() => {})),
      fromRelay.catch(() => {}),
    ])
    socket.destroy()
  }

  /** Shut the relay down in order. */
  shutdown() {
    return this.relay.shutdown()
  }
}

module.exports = { EmbeddedRelay, initLogging: native.initLogging }
