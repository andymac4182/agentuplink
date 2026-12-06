'use strict'
// Shapes of traffic the other tests do not send: bytes that arrive with an
// upgrade's head, answers that have no body, a body that fails after its
// head, and more than one relay in a process.

const assert = require('node:assert')
const http = require('node:http')
const { test } = require('node:test')
const { startHost, connect, until } = require('./support/host')

const UPGRADE = 'Host: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n'

/** One unfragmented, zero-masked binary WebSocket frame from a client. */
function frame(payload) {
  assert.ok(payload.length < 126)
  return Buffer.concat([Buffer.from([0x82, 0x80 | payload.length, 0, 0, 0, 0]), payload])
}

test('bytes that arrive with the upgrade request reach the relay after its head', async () => {
  let leftover = -1
  const host = await startHost({}, {
    upgrade(req, socket, head, forward) {
      leftover = head.length
      forward()
    },
  })
  try {
    const client = connect(host.port)
    // The request and the first frame in one write: Node hands the frame to
    // the upgrade listener as `head`.
    const payload = Buffer.from('with the head')
    client.socket.write(Buffer.concat([Buffer.from(`GET /ws-echo HTTP/1.1\r\n${UPGRADE}`, 'latin1'), frame(payload)]))
    const echoed = Buffer.concat([Buffer.from([0x82, payload.length]), payload])
    const received = await until(() => client.bytes(), (bytes) => bytes.includes(echoed), 3000)
    assert.ok(received.toString('latin1').startsWith('HTTP/1.1 101'), 'upgraded')
    assert.ok(received.includes(echoed), 'the frame sent with the head was echoed')
    assert.strictEqual(leftover, frame(payload).length, 'the frame did arrive as the upgrade\'s head')
    client.socket.destroy()
  } finally {
    await host.close()
  }
})

function get(port, method, path) {
  return new Promise((resolve, reject) => {
    const req = http.request({ port, host: '127.0.0.1', method, path, agent: false }, (res) => {
      let length = 0
      res.on('data', (chunk) => (length += chunk.length))
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, length }))
      res.on('error', reject)
    })
    req.on('error', reject)
    req.end()
  })
}

test('answers without a body: HEAD, 204 and 304', async () => {
  const host = await startHost()
  try {
    const head = await get(host.port, 'HEAD', '/small')
    assert.strictEqual(head.status, 200)
    assert.strictEqual(head.length, 0)
    assert.strictEqual(head.headers['content-length'], '2', 'a HEAD answer keeps the length of the body it stands for')
    for (const code of [204, 304]) {
      const response = await get(host.port, 'GET', `/status?code=${code}`)
      assert.strictEqual(response.status, code)
      assert.strictEqual(response.length, 0)
      assert.strictEqual(response.headers.etag, '"bench"')
      assert.strictEqual(response.headers['transfer-encoding'], undefined, `a ${code} has no body framing`)
    }
    // The connection is still usable after each: keep-alive framing held.
    const client = connect(host.port)
    client.socket.write('HEAD /small HTTP/1.1\r\nHost: test\r\n\r\nGET /status?code=304 HTTP/1.1\r\nHost: test\r\n\r\nGET /small HTTP/1.1\r\nHost: test\r\n\r\n')
    const text = await until(() => client.bytes().toString('latin1'), (text) => text.endsWith('\r\n\r\nok'), 3000)
    assert.deepStrictEqual(text.match(/HTTP\/1\.1 \d+/g), ['HTTP/1.1 200', 'HTTP/1.1 304', 'HTTP/1.1 200'])
    assert.ok(text.endsWith('\r\n\r\nok'))
    client.socket.destroy()
    assert.strictEqual(await until(() => host.counters().liveRequests, (count) => count === 0), 0)
  } finally {
    await host.close()
  }
})

test('a body that fails after its head destroys the response rather than ending it', async () => {
  const host = await startHost()
  try {
    const client = connect(host.port)
    client.socket.write('GET /broken HTTP/1.1\r\nHost: test\r\n\r\n')
    assert.strictEqual(await until(() => client.closed, Boolean, 3000), true, 'the connection was closed')
    const text = client.bytes().toString('latin1')
    assert.ok(text.startsWith('HTTP/1.1 200'), 'the head had been sent')
    assert.ok(text.includes('first'), 'and the first chunk')
    assert.ok(!text.endsWith('0\r\n\r\n'), 'the response must not look complete')
    assert.strictEqual(await until(() => host.calls.settled, (settled) => settled === host.calls.started), host.calls.started, 'the handler settled')
    assert.strictEqual(await until(() => host.counters().liveRequests, (count) => count === 0), 0)
  } finally {
    await host.close()
  }
})

test('two relays in one process serve side by side and stop separately', async () => {
  const first = await startHost()
  const second = await startHost()
  try {
    for (const host of [first, second]) assert.strictEqual((await get(host.port, 'GET', '/small')).status, 200)
    await first.relay.shutdown()
    assert.strictEqual((await get(first.port, 'GET', '/small')).status, 503)
    assert.strictEqual((await get(second.port, 'GET', '/small')).status, 200)
    assert.deepStrictEqual(await first.relay.stopped, { reason: 'shutdown' })
    const still = await Promise.race([second.relay.stopped, new Promise((resolve) => setTimeout(() => resolve('running'), 200))])
    assert.strictEqual(still, 'running')
  } finally {
    await first.close()
    await second.close()
  }
})
