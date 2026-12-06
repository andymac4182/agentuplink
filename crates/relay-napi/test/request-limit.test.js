'use strict'
// Plain requests are bounded like handed-in streams: each holds one of the
// relay's connection permits until its response is over, and one more is
// answered 503, not queued.

const assert = require('node:assert')
const { test } = require('node:test')
const { startHost, connect, until } = require('./support/host')

test('a plain request over the connection limit is answered 503 and a finished one frees its permit', async () => {
  const host = await startHost({}, { benchArguments: [2] })
  try {
    // Two responses that never end hold both permits.
    const held = [connect(host.port), connect(host.port)]
    for (const client of held) client.socket.write('GET /drip HTTP/1.1\r\nHost: test\r\n\r\n')
    await until(() => host.counters().liveRequests, (count) => count === 2)

    const refused = connect(host.port)
    refused.socket.write('GET /small HTTP/1.1\r\nHost: test\r\n\r\n')
    const response = await refused.response()
    assert.strictEqual(response.status, 503)
    assert.strictEqual(response.headers['retry-after'], '1')
    assert.strictEqual(JSON.parse(response.body.toString()).code, 'CONNECTION_LIMIT')
    refused.socket.destroy()

    // A consumer leaving returns the permit.
    held[0].socket.destroy()
    await until(() => host.counters().liveRequests, (count) => count === 1)
    // A complete response returns it too: many more requests than permits,
    // one after the other.
    for (let round = 0; round < 8; round += 1) {
      const served = connect(host.port)
      served.socket.write('GET /small HTTP/1.1\r\nHost: test\r\n\r\n')
      assert.strictEqual((await served.response()).status, 200)
      served.socket.destroy()
    }
    held[1].socket.destroy()
    assert.strictEqual(await until(() => host.counters().liveRequests, (count) => count === 0), 0)
  } finally {
    await host.close()
  }
})

test('more request headers than the relay\'s own listener accepts are answered 431', async () => {
  const host = await startHost()
  try {
    const head = (count) => {
      let lines = 'GET /small HTTP/1.1\r\nHost: test\r\n'
      for (let index = 1; index < count; index += 1) lines += `x-h${index}: v\r\n`
      return `${lines}\r\n`
    }
    const within = connect(host.port)
    within.socket.write(head(100))
    assert.strictEqual((await within.response()).status, 200)
    within.socket.destroy()
    const over = connect(host.port)
    over.socket.write(head(101))
    const response = await over.response()
    assert.strictEqual(response.status, 431)
    assert.strictEqual(JSON.parse(response.body.toString()).code, 'BAD_REQUEST')
    over.socket.destroy()
  } finally {
    await host.close()
  }
})
