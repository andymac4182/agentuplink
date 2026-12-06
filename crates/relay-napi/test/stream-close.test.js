'use strict'
// When the relay ends an upgrade stream, the host ends the socket and lets
// go of the stream.

const assert = require('node:assert')
const { test, after } = require('node:test')
const { startHost, connect, until } = require('./support/host')

let host
const ready = startHost().then((started) => (host = started))
after(() => host.close())

test('an upgrade the relay answers without upgrading is closed after the answer', async () => {
  await ready
  const client = connect(host.port)
  // No Sec-WebSocket-Key: the relay answers 400 and closes its side.
  client.socket.write('GET /ws-echo HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n')
  const response = await client.response()
  assert.strictEqual(response.status, 400)
  // The client does nothing more: the host must close the socket itself.
  assert.strictEqual(await until(() => client.closed, Boolean, 3000), true, 'the host closed the socket')
  assert.strictEqual(await until(() => host.calls.settled, (settled) => settled === host.calls.started, 3000), host.calls.started, 'the handler settled')
  assert.strictEqual((await until(() => host.counters(), (now) => now.liveStreamParts === 0, 3000)).liveStreamParts, 0, 'the stream is released')
})

test('a peer that stays silent and half-open after the relay ended the stream is closed after a grace', async () => {
  await ready
  const net = require('node:net')
  const started = host.calls.started
  // Unlike Node's default client, this one does not end its side when the
  // server ends: a peer that is simply silent.
  const socket = net.connect({ host: '127.0.0.1', port: host.port, allowHalfOpen: true })
  let received = ''
  let serverEnded = false
  socket.on('data', (chunk) => (received += chunk.toString('latin1')))
  socket.on('end', () => (serverEnded = true))
  socket.on('error', () => {})
  socket.write('GET /ws-echo HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n')
  assert.strictEqual(await until(() => serverEnded, Boolean, 3000), true, 'the host ended its side')
  assert.match(received, /^HTTP\/1\.1 400 /)
  // Nothing more from the peer.  The host lets go by itself.
  assert.strictEqual(await until(() => host.calls.settled - started, (settled) => settled === 1, 6000), 1, 'the handler settled')
  const connections = await until(() => new Promise((resolve) => host.server.getConnections((_, count) => resolve(count))), (count) => count === 0, 2000)
  assert.strictEqual(connections, 0, 'the socket is closed')
  socket.destroy()
})
