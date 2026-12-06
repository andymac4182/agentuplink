'use strict'
// handleRequest settles, and the relay's side is released, whatever state
// the host's request and response are in when it is called and whenever the
// consumer leaves.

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

test('a consumer that closes after the relay answered and before the body is pumped', async () => {
  const host = await startHost({}, {
    request(req, res, forward) {
      forward()
      // The relay answers (a streamed body, so not ended with the head)
      // while this blocks; the response then closes before the handler sees
      // the answer.
      block(300)
      res.destroy()
    },
  })
  try {
    const client = connect(host.port)
    client.socket.write('GET /drip HTTP/1.1\r\nHost: test\r\n\r\n')
    await settled(host)
    client.socket.destroy()
  } finally {
    await host.close()
  }
})

test('a response already closed when the request is handed over', async () => {
  const host = await startHost({}, {
    request(req, res, forward) {
      res.destroy()
      setImmediate(forward)
    },
  })
  try {
    const client = connect(host.port)
    client.socket.write('GET /drip HTTP/1.1\r\nHost: test\r\n\r\n')
    await settled(host)
  } finally {
    await host.close()
  }
})

// The native half of the same promise: the body callback's last call is the
// end or an error, whenever the request is aborted.
for (const order of ['abort, then pumpBody', 'pumpBody, then abort']) {
  test(`the body callback gets a last call: ${order}`, async () => {
    const host = await startHost()
    try {
      const request = host.bench.request({ method: 'GET', target: '/drip', headers: [] })
      const head = await request.response()
      assert.strictEqual(head.ended, false)
      const last = new Promise((resolve) => {
        const pump = () =>
          request.pumpBody((error, chunk) => {
            if (error) resolve('error')
            else if (chunk === null) resolve('end')
            else request.ackBody()
          })
        if (order.startsWith('abort')) request.abort().then(() => setTimeout(pump, 50))
        else {
          pump()
          setTimeout(() => request.abort(), 120)
        }
      })
      const outcome = await Promise.race([last, new Promise((resolve) => setTimeout(() => resolve('no last call'), 3000))])
      assert.strictEqual(outcome, 'error')
    } finally {
      await host.close()
    }
  })
}
