'use strict'
// A request whose body is already over when the host hands it to the relay:
// read to its end by something mounted before the relay, or destroyed.

const assert = require('node:assert')
const { test } = require('node:test')
const { startHost, connect, until } = require('./support/host')

/** Block the event loop, so what the relay does meanwhile is all queued. */
function block(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
}

async function settled(host) {
  const calls = await until(() => host.calls, (calls) => calls.started > 0 && calls.settled === calls.started, 3000)
  assert.strictEqual(calls.settled, calls.started, 'the handler settled')
  assert.ok(calls.started > 0, 'the handler was called')
  const live = await until(() => host.counters().liveRequests, (count) => count === 0, 3000)
  assert.strictEqual(live, 0, 'the relay released the request')
}

test('a request whose body the host already consumed is forwarded with an empty body', async () => {
  const host = await startHost({}, {
    async request(req, res, forward) {
      // What a body parser mounted before the relay does.
      for await (const chunk of req) void chunk
      forward()
    },
  })
  try {
    const client = connect(host.port)
    client.socket.write('POST /echo HTTP/1.1\r\nHost: test\r\nContent-Length: 5\r\n\r\nhello')
    const response = await client.response(3000)
    assert.strictEqual(response.status, 200)
    assert.strictEqual(response.body.length, 0)
    await settled(host)
    client.socket.destroy()
  } finally {
    await host.close()
  }
})

test('a request the host destroyed before handing it over', async () => {
  const host = await startHost({}, {
    request(req, res, forward) {
      req.destroy()
      setImmediate(forward)
    },
  })
  try {
    const client = connect(host.port)
    client.socket.write('POST /echo HTTP/1.1\r\nHost: test\r\nContent-Length: 5\r\n\r\nhe')
    await settled(host)
    await until(() => client.closed, (closed) => closed, 3000)
    assert.ok(client.closed, 'the connection was closed')
  } finally {
    await host.close()
  }
})
