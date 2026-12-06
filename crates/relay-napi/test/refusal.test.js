'use strict'
// An upgrade the relay does not serve (its connection limit is reached, or
// it is shutting down) is answered 503, as the relay's own listener answers
// at its limit; the device is never left with a bare end of stream.

const assert = require('node:assert')
const { test, after } = require('node:test')
const { startHost, connect, until } = require('./support/host')

const hosts = []
after(() => Promise.all(hosts.map((host) => host.close())))

const UPGRADE = 'Host: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\r\n'

for (const [kind, code] of [
  ['limit', 'CONNECTION_LIMIT'],
  ['shutdown', 'RELAY_STOPPED'],
]) {
  test(`a stream refused for "${kind}" is answered 503 ${code} and closed`, async () => {
    const host = await startHost()
    hosts.push(host)
    host.bench.refuseStreams(kind)
    const client = connect(host.port)
    // Bytes follow the request at once: the relay's side is already gone
    // when the host forwards them, and that must not cost the answer.
    client.socket.write(Buffer.concat([Buffer.from(`GET /ws-echo HTTP/1.1\r\n${UPGRADE}`), Buffer.alloc(1024 * 1024, 0x61)]))
    const response = await client.response()
    assert.strictEqual(response.status, 503)
    assert.strictEqual(response.headers['content-type'], 'application/json')
    assert.strictEqual(response.headers['retry-after'], '1')
    assert.strictEqual(response.headers.connection, 'close')
    const body = JSON.parse(response.body.toString())
    assert.strictEqual(body.code, code)
    assert.strictEqual(body.execution, 'not_dispatched')
    assert.strictEqual(body.retryable, true)
    assert.strictEqual(await until(() => client.closed, Boolean, 3000), true, 'the host closed the socket')
    assert.strictEqual(await until(() => host.calls.settled, (settled) => settled === 1, 3000), 1, 'the handler settled')
    assert.strictEqual((await until(() => host.counters(), (now) => now.liveStreamParts === 0, 3000)).liveStreamParts, 0)

    // Served again once the refusal is over.
    host.bench.refuseStreams('')
    const next = connect(host.port)
    next.socket.write(`GET /ws-echo HTTP/1.1\r\n${UPGRADE}`)
    assert.strictEqual((await next.response()).status, 101)
    next.socket.destroy()
  })
}
