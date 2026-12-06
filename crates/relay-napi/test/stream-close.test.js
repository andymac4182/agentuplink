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
