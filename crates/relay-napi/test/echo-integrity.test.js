'use strict'
// A request body reaches the relay whole and in order, and so does the
// response body on its way back, whatever the pace of either side: the echo
// route returns exactly the bytes sent.

const assert = require('node:assert')
const crypto = require('node:crypto')
const http = require('node:http')
const { test, after } = require('node:test')
const { startHost } = require('./support/host')

let host
const ready = startHost().then((started) => (host = started))
after(() => host.close())

/** POST `bytes` patterned bytes to the echo route in `piece`-sized writes; resolves the digests. */
function echo(agent, bytes, piece, chunked) {
  return new Promise((resolve, reject) => {
    const sent = crypto.createHash('sha256')
    const received = crypto.createHash('sha256')
    let count = 0
    const headers = chunked ? {} : { 'content-length': bytes }
    const req = http.request({ agent, port: host.port, host: '127.0.0.1', method: 'POST', path: '/echo', headers }, (res) => {
      res.on('data', (chunk) => {
        count += chunk.length
        received.update(chunk)
      })
      res.on('end', () => resolve({ status: res.statusCode, count, sent: sent.digest('hex'), received: received.digest('hex') }))
      res.on('error', reject)
    })
    req.on('error', reject)
    let at = 0
    const pump = () => {
      while (at < bytes) {
        const size = Math.min(piece, bytes - at)
        const chunk = Buffer.allocUnsafe(size)
        // Position-dependent, so a reordered chunk changes the digest.
        chunk.fill(at & 0xff)
        for (let i = 0; i + 4 <= size; i += 4) chunk.writeUInt32LE(at + i, i)
        at += size
        sent.update(chunk)
        if (!req.write(chunk)) return req.once('drain', pump)
      }
      req.end()
    }
    pump()
  })
}

for (const chunked of [false, true]) {
  test(`echoed bodies come back whole and in order (${chunked ? 'chunked' : 'content-length'})`, async () => {
    await ready
    const agent = new http.Agent({ keepAlive: true, maxSockets: 4 })
    try {
      const sizes = []
      // Bodies well past every queue on the way, ending in tails of every
      // kind, written in pieces both larger and smaller than a socket read.
      for (let round = 0; round < 12; round += 1) sizes.push(6 * 1024 * 1024 + round * 7919 + 1)
      for (const piece of [1 << 20, 64 * 1024, 4096 + 17]) {
        const results = await Promise.all(sizes.map((bytes) => echo(agent, bytes, piece, chunked).then((r) => ({ bytes, ...r }))))
        for (const result of results) {
          assert.strictEqual(result.status, 200)
          assert.strictEqual(result.count, result.bytes, `echoed length for a ${result.bytes}-byte body in ${piece}-byte writes`)
          assert.strictEqual(result.received, result.sent, `echoed content for a ${result.bytes}-byte body in ${piece}-byte writes`)
        }
      }
    } finally {
      agent.destroy()
    }
  })
}
