'use strict'
// E1-83: the host may authenticate asynchronously while a request or an
// upgrade is explicitly paused.  Once handed over, the addon owns flow
// control and only byte chunks are accepted.

const assert = require('node:assert')
const { EventEmitter } = require('node:events')
const { Readable } = require('node:stream')
const { test } = require('node:test')
const { addon, startHost, connect, until, sleep } = require('./support/host')

const HANDSHAKE = 'GET /ws-echo HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\r\n'

function binaryFrame(payload) {
  assert.ok(payload.length < 126)
  // Client frames must be masked.  A zero mask keeps the fixture bytes
  // readable while still exercising the real WebSocket parser.
  return Buffer.concat([Buffer.from([0x82, 0x80 | payload.length, 0, 0, 0, 0]), payload])
}

test('a paused request is resumed after asynchronous authentication', async () => {
  const host = await startHost({}, {
    request(req, res, forward) {
      req.pause()
      setTimeout(forward, 60)
    },
  })
  try {
    const client = connect(host.port)
    client.socket.write('POST /echo HTTP/1.1\r\nHost: test\r\nContent-Length: 5\r\n\r\nhello')
    const response = await client.response(3000)
    assert.strictEqual(response.status, 200)
    assert.deepStrictEqual(response.body, Buffer.from('hello'))
    assert.strictEqual(await until(() => host.counters().liveRequests, (count) => count === 0, 3000), 0)
    client.socket.destroy()
  } finally {
    await host.close()
  }
})

test('a paused upgrade is resumed after asynchronous authentication', async () => {
  const host = await startHost({}, {
    upgrade(req, socket, head, forward) {
      socket.pause()
      setTimeout(() => forward(head), 60)
    },
  })
  try {
    const client = connect(host.port)
    client.socket.write(HANDSHAKE)
    // This arrives while the host's authentication pause is still active.
    await sleep(10)
    const payload = Buffer.from('paused')
    client.socket.write(binaryFrame(payload))
    const response = await client.response(3000)
    assert.strictEqual(response.status, 101)
    await until(() => client.bytes(), (bytes) => bytes.includes(payload), 3000)
    assert.ok(client.bytes().includes(payload), 'the echoed frame reached the paused peer')
    client.socket.destroy()
    assert.strictEqual(await until(() => host.counters().liveStreamParts, (count) => count === 0, 3000), 0)
  } finally {
    await host.close()
  }
})

test('a decoded request body is refused and does not open native work', async () => {
  const host = await startHost({}, {
    request(req, res, forward) {
      req.setEncoding('utf8')
      req.pause()
      setTimeout(forward, 40)
    },
  })
  try {
    const client = connect(host.port)
    client.socket.write('POST /echo HTTP/1.1\r\nHost: test\r\nContent-Length: 5\r\n\r\nhello')
    const response = await client.response(3000)
    assert.strictEqual(response.status, 400)
    assert.match(response.body.toString(), /raw bytes/)
    assert.strictEqual(await until(() => host.counters().liveRequests, (count) => count === 0, 3000), 0)
    assert.strictEqual(await until(() => host.calls.settled, (count) => count === host.calls.started, 3000), host.calls.started)
    client.socket.destroy()
  } finally {
    await host.close()
  }
})

class FakeResponse extends EventEmitter {
  constructor() {
    super()
    this.destroyed = false
    this.headersSent = false
    this.body = Buffer.alloc(0)
  }

  writeHead(status, headers) {
    this.statusCode = status
    this.headers = headers
    this.headersSent = true
  }

  end(body) {
    if (body) this.body = Buffer.from(body)
    this.destroyed = true
    this.emit('close')
  }

  destroy() {
    this.destroyed = true
    this.emit('close')
  }
}

test('an unsupported body chunk is refused and releases the native request', async () => {
  const relay = new addon.EmbeddedRelay(addon.native.startBenchRelay())
  const req = Readable.from([{ not: 'bytes' }], { objectMode: true })
  Object.assign(req, {
    method: 'POST',
    url: '/echo',
    rawHeaders: ['Host', 'test'],
    httpVersion: '1.1',
    httpVersionMajor: 1,
  })
  const res = new FakeResponse()
  try {
    await relay.handleRequest(req, res)
    assert.strictEqual(res.statusCode, 400)
    assert.match(res.body.toString(), /raw bytes/)
    assert.strictEqual(await until(() => addon.native.benchCounters()[3], (count) => count === 0, 3000), 0)
  } finally {
    await relay.shutdown()
  }
})
