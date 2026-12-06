'use strict'
// Hop-by-hop headers describe one connection: the consumer's with the host,
// or the relay's answer as if it had a connection of its own.  Neither kind
// crosses on a plain request, in either direction; end-to-end headers do.

const assert = require('node:assert')
const { test, after } = require('node:test')
const { startHost, connect } = require('./support/host')

let host
const ready = startHost().then((started) => (host = started))
after(() => host.close())

test('hop-by-hop request headers, and those Connection nominates, do not reach the relay', async () => {
  await ready
  const client = connect(host.port)
  client.socket.write(
    'GET /headers HTTP/1.1\r\nHost: test\r\n' +
      'Connection: keep-alive, X-Nominated, x-also-nominated\r\n' +
      'X-Nominated: 1\r\nX-Also-Nominated: 1\r\n' +
      'Keep-Alive: timeout=5\r\nProxy-Authorization: Basic c3ludGhldGlj\r\nProxy-Connection: keep-alive\r\n' +
      'TE: trailers\r\nTrailer: x-later\r\n' +
      'X-Kept: yes\r\nAuthorization: Bearer synthetic\r\n\r\n',
  )
  const response = await client.response()
  assert.strictEqual(response.status, 200)
  assert.deepStrictEqual(JSON.parse(response.body.toString()).sort(), ['authorization', 'host', 'x-kept'])
  client.socket.destroy()
})

test('hop-by-hop response headers, and those Connection nominates, do not reach the consumer', async () => {
  await ready
  const client = connect(host.port)
  client.socket.write('GET /hop HTTP/1.1\r\nHost: test\r\n\r\n')
  const response = await client.response()
  assert.strictEqual(response.status, 200)
  assert.strictEqual(response.body.toString(), 'hop')
  assert.strictEqual(response.headers['x-kept'], 'yes')
  for (const name of ['x-nominated', 'proxy-authenticate', 'proxy-connection', 'te', 'trailer', 'upgrade']) {
    assert.strictEqual(response.headers[name], undefined, `${name} crossed`)
  }
  // The host's own connection headers are Node's, not the relay's.
  assert.strictEqual(response.headers.connection, 'keep-alive')
  assert.notStrictEqual(response.headers['keep-alive'], 'timeout=5, bench')
  client.socket.destroy()
})

test('an answer the addon itself gives still closes the connection when it says so', async () => {
  await ready
  const client = connect(host.port)
  let head = 'GET /small HTTP/1.1\r\nHost: test\r\n'
  for (let index = 0; index < 100; index += 1) head += `x-h${index}: v\r\n`
  client.socket.write(`${head}\r\n`)
  const response = await client.response()
  assert.strictEqual(response.status, 431)
  assert.strictEqual(response.headers.connection, 'close')
  client.socket.destroy()
})
