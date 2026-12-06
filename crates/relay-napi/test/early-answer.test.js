'use strict'
// The relay's answer reaches the client whole, whatever the request body is
// still doing: an early refusal (401 before authentication, 413) is answered
// without the body being read.

const assert = require('node:assert')
const { test, after } = require('node:test')
const { startHost, connect, sleep } = require('./support/host')

let host
const ready = startHost().then((started) => (host = started))
after(() => host.close())

const MIB = 1024 * 1024

/** Write `total` body bytes as fast as the socket takes them; never throws. */
function pour(socket, total) {
  const chunk = Buffer.alloc(64 * 1024, 0x61)
  let left = total
  const pump = () => {
    while (left > 0 && !socket.destroyed) {
      const piece = left < chunk.length ? chunk.subarray(0, left) : chunk
      left -= piece.length
      if (!socket.write(piece)) return socket.once('drain', pump)
    }
  }
  pump()
}

function assertRefusal(response, bytes) {
  assert.strictEqual(response.status, 401)
  assert.strictEqual(response.headers['www-authenticate'], 'Bearer realm="bench"')
  assert.strictEqual(response.body.length, bytes)
  assert.ok(response.body.every((byte) => byte === 0x5a))
}

for (const [name, query, bytes] of [
  ['a small body', 'bytes=20', 20],
  ['a 1 MiB body sent whole', `bytes=${MIB}`, MIB],
  ['a 1 MiB body sent in chunks', `bytes=${MIB}&stream=true`, MIB],
]) {
  test(`an early answer with ${name} arrives whole while a large upload is still arriving`, async () => {
    await ready
    const client = connect(host.port)
    // Far more than the addon queues toward the relay.
    client.socket.write(`POST /early?${query} HTTP/1.1\r\nHost: test\r\nContent-Length: ${32 * MIB}\r\n\r\n`)
    pour(client.socket, 32 * MIB)
    assertRefusal(await client.response(), bytes)
    client.socket.destroy()
  })

  test(`an early answer with ${name} arrives whole when the body comes after it`, async () => {
    await ready
    const client = connect(host.port)
    client.socket.write(`POST /early?${query} HTTP/1.1\r\nHost: test\r\nContent-Length: ${2 * MIB}\r\n\r\n`)
    client.socket.write(Buffer.alloc(1024, 0x61))
    const response = await client.response()
    assertRefusal(response, bytes)
    // The rest of the body arrives after the answer: it is discarded, and
    // the connection is not reset under the client.
    pour(client.socket, 2 * MIB - 1024)
    await sleep(200)
    assert.strictEqual(client.closed, false, 'the connection stays usable while the unread body drains')
    client.socket.destroy()
  })
}
