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

// Node's `rawHeaders` (names and values alternating) without the hop-by-hop
// ones; the same array when there is nothing to remove.
function endToEnd(rawHeaders) {
  let kept = null
  for (let index = 0; index + 1 < rawHeaders.length; index += 2) {
    if (HOP_BY_HOP.has(rawHeaders[index].toLowerCase())) {
      if (kept === null) kept = rawHeaders.slice(0, index)
    } else if (kept !== null) kept.push(rawHeaders[index], rawHeaders[index + 1])
  }
  return kept === null ? rawHeaders : kept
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
    const request = this.relay.request({
      method: req.method,
      target: req.originalUrl || req.url,
      headers: endToEnd(req.rawHeaders),
    })
    let finished = false
    const abort = () => {
      if (!finished) request.abort().catch(() => {})
    }
    // The consumer went away: cancel the relay's side rather than let it run.
    res.once('close', abort)
    const upload = (async () => {
      try {
        // The calls that do not wait are tried first; the relay's queue being
        // full is what makes this loop, and so the consumer's upload, wait.
        for await (const chunk of req) if (!request.tryWriteBody(chunk)) await request.writeBody(chunk)
        if (!request.tryEndBody()) await request.endBody()
      } catch {
        // The relay answered without reading the body, or the upload broke.
        if (!req.complete) abort()
      }
    })()
    try {
      const head = await request.response()
      res.writeHead(head.status, head.headers)
      if (head.ended) {
        // The whole answer is here: head and body leave in one write.
        finished = true
        res.end(head.body)
      } else {
        // Send the head now: a streamed response may wait long for a first chunk.
        if (head.body) res.write(head.body)
        else res.flushHeaders()
        for (;;) {
          const chunk = await request.readBody()
          if (chunk === null) break
          if (!res.write(chunk)) await new Promise((resolve) => res.once('drain', resolve))
        }
        finished = true
        res.end()
      }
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
   * The request head is written to the relay as received, then the socket's
   * bytes go both ways.  Resolves when the socket is finished.
   */
  handleUpgrade(req, socket, head) {
    return new Promise((resolve) => {
      let stream
      let open = 2 // directions not yet ended
      let done = false
      const finish = () => {
        if (done) return
        done = true
        // Ends the relay's side both ways; a no-op when it already ended.
        stream.close()
        socket.destroy()
        resolve()
      }
      const ended = () => {
        if (--open === 0) finish()
      }
      try {
        // Relay to socket.  The relay delivers a bounded number of chunks
        // ahead of their acknowledgement, so a socket that is not draining
        // stops the relay's writes.
        stream = this.relay.connect((error, chunk) => {
          if (done) return
          if (error) finish()
          else if (chunk === null) {
            socket.end()
            ended()
          } else if (socket.write(chunk)) stream.ack()
          else socket.once('drain', () => stream.ack())
        })
      } catch {
        socket.destroy()
        resolve()
        return
      }
      // Socket to relay.  `tryWrite` does not wait; when the relay's queue is
      // full the socket is paused until the waiting `write` is through.
      let waiting = null
      const forward = (chunk) => {
        try {
          if (waiting === null && stream.tryWrite(chunk)) return
        } catch {
          finish() // the relay closed the stream
          return
        }
        socket.pause()
        const write = (waiting || Promise.resolve()).then(() => stream.write(chunk))
        waiting = write
        write.then(() => {
          if (waiting !== write) return
          waiting = null
          socket.resume()
        }, finish)
      }
      let lines = `${req.method} ${req.originalUrl || req.url} HTTP/1.1\r\n`
      const headers = req.rawHeaders
      for (let index = 0; index + 1 < headers.length; index += 2) lines += `${headers[index]}: ${headers[index + 1]}\r\n`
      forward(Buffer.from(lines + '\r\n', 'latin1'))
      if (head && head.length) forward(head)
      socket.on('error', () => {})
      socket.on('data', forward)
      socket.once('end', () => (waiting || Promise.resolve()).then(() => stream.end()).then(ended, finish))
      // Either direction failing ends both.
      socket.once('close', finish)
    })
  }

  /** Shut the relay down in order. */
  shutdown() {
    return this.relay.shutdown()
  }
}

module.exports = { EmbeddedRelay, initLogging: native.initLogging }
