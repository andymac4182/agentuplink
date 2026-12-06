'use strict'
// What is in flight when the relay is shut down ends with it: shutdown()
// resolves, a response still streaming is cut (the consumer sees the
// connection close, not a clean end), an open upgraded socket is closed, and
// nothing is left held.

const assert = require('node:assert')
const { test } = require('node:test')
const { startHost, connect, until } = require('./support/host')

const UPGRADE = 'Host: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n'

const within = (promise, ms, what) =>
  Promise.race([promise, new Promise((_, reject) => setTimeout(() => reject(new Error(`${what} did not happen within ${ms} ms`)), ms))])

test('a response still streaming when the relay is shut down is cut', async () => {
  const host = await startHost()
  try {
    const client = connect(host.port)
    client.socket.write('GET /drip HTTP/1.1\r\nHost: test\r\n\r\n')
    await until(() => client.bytes().toString('latin1'), (text) => text.includes('drip'))
    await within(host.relay.shutdown(), 3000, 'shutdown()')
    assert.strictEqual(await until(() => client.closed, Boolean, 3000), true, 'the consumer\'s connection was closed')
    // Chunked, and cut: no terminating chunk.
    assert.ok(!client.bytes().toString('latin1').endsWith('0\r\n\r\n'), 'the response must not look complete')
    assert.strictEqual(await until(() => host.calls.settled, (settled) => settled === host.calls.started, 3000), host.calls.started, 'the handler settled')
    assert.strictEqual(await until(() => host.counters().liveRequests, (count) => count === 0, 3000), 0, 'the request is released')
  } finally {
    await host.close()
  }
})

test('a request not yet answered when the relay is shut down is answered 503', async () => {
  const host = await startHost()
  try {
    const client = connect(host.port)
    // The stand-in never answers this one: it holds the body unread.
    client.socket.write('POST /stall HTTP/1.1\r\nHost: test\r\nContent-Length: 4\r\n\r\nbody')
    await until(() => host.counters().liveRequests, (count) => count === 1)
    await within(host.relay.shutdown(), 3000, 'shutdown()')
    const response = await client.response(3000)
    assert.strictEqual(response.status, 503)
    assert.strictEqual(JSON.parse(response.body.toString()).code, 'RELAY_STOPPED')
    assert.strictEqual(await until(() => host.counters().liveRequests, (count) => count === 0, 3000), 0, 'the request is released')
    client.socket.destroy()
  } finally {
    await host.close()
  }
})

test('an upgraded socket open when the relay is shut down is closed', async () => {
  const host = await startHost()
  try {
    const client = connect(host.port)
    client.socket.write(`GET /ws-echo HTTP/1.1\r\n${UPGRADE}`)
    await until(() => client.bytes().toString('latin1'), (text) => text.startsWith('HTTP/1.1 101') && text.includes('\r\n\r\n'))
    await within(host.relay.shutdown(), 3000, 'shutdown()')
    assert.strictEqual(await until(() => client.closed, Boolean, 4000), true, 'the socket was closed')
    assert.strictEqual(await until(() => host.calls.settled, (settled) => settled === host.calls.started, 3000), host.calls.started, 'the handler settled')
    assert.strictEqual(await until(() => host.counters().liveStreamParts, (count) => count === 0, 3000), 0, 'the stream is released')
  } finally {
    await host.close()
  }
})
